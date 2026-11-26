//! `ai-sshclient monitor`: receives JSON-line events on a loopback TCP port and serves them to
//! browsers as Server-Sent Events, plus a single-page viewer at `/`.
//!
//! No authentication by design: both listeners bind to 127.0.0.1 only, and HTTP requests whose
//! `Host` header is not a loopback name are refused (blocks DNS-rebinding pages from reading
//! command output through the browser).

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::broadcast;

const INDEX_HTML: &str = include_str!("index.html");

const MAX_LINE: usize = 1024 * 1024;
const MAX_EVENTS: usize = 5000;
const MAX_BYTES: usize = 32 * 1024 * 1024;
const MAX_REQUEST: usize = 16 * 1024;
const KEEPALIVE: Duration = Duration::from_secs(15);

type Event = (u64, Arc<String>);

struct Ring {
    events: VecDeque<Event>,
    bytes: usize,
    next_seq: u64,
}

pub struct Hub {
    ring: Mutex<Ring>,
    tx: broadcast::Sender<Event>,
    /// Instance id baked into SSE ids, so a browser reconnecting with an id from a previous
    /// monitor process gets a full replay instead of waiting for a seq it will never see.
    boot: u64,
}

impl Default for Hub {
    fn default() -> Self {
        Self::new()
    }
}

impl Hub {
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(1024);
        Hub {
            ring: Mutex::new(Ring {
                events: VecDeque::new(),
                bytes: 0,
                next_seq: 1,
            }),
            tx,
            boot: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis() as u64)
                .unwrap_or(0),
        }
    }

    /// Validate one ingest line (a JSON object with a string `type`), store and broadcast it.
    pub fn ingest(&self, line: &str) -> bool {
        let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(line) else {
            return false;
        };
        if !obj.get("type").is_some_and(Value::is_string) {
            return false;
        }
        let Ok(text) = serde_json::to_string(&Value::Object(obj)) else {
            return false;
        };
        let text = Arc::new(text);
        let mut ring = self.ring.lock().unwrap_or_else(|e| e.into_inner());
        let seq = ring.next_seq;
        ring.next_seq += 1;
        ring.bytes += text.len();
        ring.events.push_back((seq, text.clone()));
        while ring.events.len() > MAX_EVENTS || (ring.bytes > MAX_BYTES && ring.events.len() > 1) {
            if let Some((_, old)) = ring.events.pop_front() {
                ring.bytes -= old.len();
            }
        }
        // Send while holding the lock so subscribers never see a seq gap vs. the snapshot.
        let _ = self.tx.send((seq, text));
        true
    }

    /// Buffered events with seq > `after`.
    fn since(&self, after: u64) -> Vec<Event> {
        let ring = self.ring.lock().unwrap_or_else(|e| e.into_inner());
        ring.events
            .iter()
            .filter(|(seq, _)| *seq > after)
            .cloned()
            .collect()
    }

    fn subscribe_with_snapshot(&self, after: u64) -> (broadcast::Receiver<Event>, Vec<Event>) {
        let ring = self.ring.lock().unwrap_or_else(|e| e.into_inner());
        let rx = self.tx.subscribe();
        let snap = ring
            .events
            .iter()
            .filter(|(seq, _)| *seq > after)
            .cloned()
            .collect();
        (rx, snap)
    }

    /// Seq to resume after for a `Last-Event-ID` value (`{boot}-{seq}`); anything foreign,
    /// stale or from the future means "replay everything buffered".
    pub fn resume_after(&self, last_event_id: Option<&str>) -> u64 {
        let Some((boot, seq)) = last_event_id.and_then(|v| v.split_once('-')) else {
            return 0;
        };
        let (Ok(boot), Ok(seq)) = (boot.parse::<u64>(), seq.parse::<u64>()) else {
            return 0;
        };
        let next = self.ring.lock().unwrap_or_else(|e| e.into_inner()).next_seq;
        if boot == self.boot && seq < next {
            seq
        } else {
            0
        }
    }

    pub fn len(&self) -> usize {
        self.ring
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .events
            .len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Bind both listeners on 127.0.0.1 and serve until Ctrl-C.
pub async fn run(http_port: u16, ingest_port: u16) -> anyhow::Result<()> {
    let http = TcpListener::bind(("127.0.0.1", http_port))
        .await
        .map_err(|e| anyhow::anyhow!("bind 127.0.0.1:{http_port}: {e}"))?;
    let ingest = TcpListener::bind(("127.0.0.1", ingest_port))
        .await
        .map_err(|e| anyhow::anyhow!("bind 127.0.0.1:{ingest_port}: {e}"))?;
    eprintln!(
        "ai-sshclient monitor: open http://localhost:{http_port}  (ingest 127.0.0.1:{ingest_port}, Ctrl-C to stop)"
    );
    if ingest_port != super::DEFAULT_INGEST_PORT {
        eprintln!(
            "  clients must use {}={ingest_port}",
            super::publisher::ENV_MONITOR_VAR
        );
    }
    tokio::select! {
        r = serve(http, ingest, Arc::new(Hub::new())) => r,
        _ = tokio::signal::ctrl_c() => Ok(()),
    }
}

/// Serve on already-bound listeners (tests use ephemeral ports).
pub async fn serve(http: TcpListener, ingest: TcpListener, hub: Arc<Hub>) -> anyhow::Result<()> {
    let ingest_hub = hub.clone();
    let ingest_task = tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = ingest.accept().await else {
                continue;
            };
            let hub = ingest_hub.clone();
            tokio::spawn(handle_ingest(sock, hub));
        }
    });
    let http_task = tokio::spawn(async move {
        loop {
            let Ok((sock, _)) = http.accept().await else {
                continue;
            };
            let hub = hub.clone();
            tokio::spawn(async move {
                let _ = handle_http(sock, hub).await;
            });
        }
    });
    let _ = tokio::try_join!(ingest_task, http_task)?;
    Ok(())
}

async fn handle_ingest(mut sock: TcpStream, hub: Arc<Hub>) {
    let mut buf = vec![0u8; 64 * 1024];
    let mut line: Vec<u8> = Vec::new();
    let mut skipping = false;
    loop {
        let n = match sock.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        let mut chunk = &buf[..n];
        while let Some(pos) = chunk.iter().position(|&b| b == b'\n') {
            if !skipping {
                line.extend_from_slice(&chunk[..pos]);
                if let Ok(text) = std::str::from_utf8(&line) {
                    hub.ingest(text);
                }
            }
            line.clear();
            skipping = false;
            chunk = &chunk[pos + 1..];
        }
        if !skipping {
            line.extend_from_slice(chunk);
            if line.len() > MAX_LINE {
                line.clear();
                skipping = true;
            }
        }
    }
}

pub struct Request {
    pub method: String,
    pub path: String,
    pub host: Option<String>,
    pub last_event_id: Option<String>,
}

/// Parse a request head (everything before the blank line).
pub fn parse_request(head: &str) -> Option<Request> {
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split_whitespace();
    let method = first.next()?.to_string();
    let target = first.next()?;
    let path = target.split('?').next().unwrap_or("/").to_string();
    let mut host = None;
    let mut last_event_id = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match name.trim().to_ascii_lowercase().as_str() {
            "host" => host = Some(value.to_string()),
            "last-event-id" => last_event_id = Some(value.to_string()),
            _ => {}
        }
    }
    Some(Request {
        method,
        path,
        host,
        last_event_id,
    })
}

/// True if `host` (a Host header value, port optional) names the loopback interface.
pub fn is_local_host(host: &str) -> bool {
    let name = if let Some(rest) = host.strip_prefix('[') {
        match rest.split_once(']') {
            Some((inside, _)) => inside,
            None => return false,
        }
    } else {
        host.split(':').next().unwrap_or("")
    };
    matches!(
        name.to_ascii_lowercase().as_str(),
        "localhost" | "127.0.0.1" | "::1"
    )
}

async fn respond(
    sock: &mut TcpStream,
    status: &str,
    ctype: &str,
    body: &str,
) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
        body.len()
    );
    sock.write_all(head.as_bytes()).await?;
    sock.write_all(body.as_bytes()).await?;
    sock.flush().await
}

async fn read_head(sock: &mut TcpStream) -> Option<String> {
    let mut data = Vec::new();
    let mut buf = [0u8; 4096];
    let read = async {
        loop {
            let n = sock.read(&mut buf).await.ok()?;
            if n == 0 {
                return None;
            }
            data.extend_from_slice(&buf[..n]);
            if let Some(pos) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                return Some(String::from_utf8_lossy(&data[..pos]).into_owned());
            }
            if data.len() > MAX_REQUEST {
                return None;
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(10), read)
        .await
        .ok()
        .flatten()
}

async fn handle_http(mut sock: TcpStream, hub: Arc<Hub>) -> std::io::Result<()> {
    let Some(head) = read_head(&mut sock).await else {
        return Ok(());
    };
    let Some(req) = parse_request(&head) else {
        return respond(&mut sock, "400 Bad Request", "text/plain", "bad request\n").await;
    };
    if !req.host.as_deref().is_some_and(is_local_host) {
        return respond(
            &mut sock,
            "403 Forbidden",
            "text/plain",
            "forbidden: non-local Host\n",
        )
        .await;
    }
    if req.method != "GET" {
        return respond(
            &mut sock,
            "405 Method Not Allowed",
            "text/plain",
            "GET only\n",
        )
        .await;
    }
    match req.path.as_str() {
        "/" | "/index.html" => {
            respond(&mut sock, "200 OK", "text/html; charset=utf-8", INDEX_HTML).await
        }
        "/events" => {
            let after = hub.resume_after(req.last_event_id.as_deref());
            stream_events(sock, hub, after).await
        }
        _ => respond(&mut sock, "404 Not Found", "text/plain", "not found\n").await,
    }
}

fn sse_frame(boot: u64, seq: u64, data: &str) -> String {
    // `data` is compact JSON: no raw newlines, so one `data:` line is enough.
    format!("id: {boot}-{seq}\ndata: {data}\n\n")
}

async fn stream_events(mut sock: TcpStream, hub: Arc<Hub>, after: u64) -> std::io::Result<()> {
    sock.write_all(
        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: keep-alive\r\n\r\nretry: 2000\n\n",
    )
    .await?;
    let (mut rx, snapshot) = hub.subscribe_with_snapshot(after);
    let mut last = after;
    for (seq, data) in snapshot {
        sock.write_all(sse_frame(hub.boot, seq, &data).as_bytes())
            .await?;
        last = seq;
    }
    sock.flush().await?;
    let mut ping = tokio::time::interval(KEEPALIVE);
    ping.tick().await;
    loop {
        tokio::select! {
            msg = rx.recv() => match msg {
                Ok((seq, data)) => {
                    if seq > last {
                        sock.write_all(sse_frame(hub.boot, seq, &data).as_bytes()).await?;
                        last = seq;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(_)) => {
                    for (seq, data) in hub.since(last) {
                        sock.write_all(sse_frame(hub.boot, seq, &data).as_bytes()).await?;
                        last = seq;
                    }
                }
                Err(broadcast::error::RecvError::Closed) => return Ok(()),
            },
            _ = ping.tick() => {
                sock.write_all(b": ping\n\n").await?;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_hosts() {
        for h in [
            "localhost",
            "localhost:9999",
            "127.0.0.1:9999",
            "[::1]:9999",
            "LOCALHOST",
        ] {
            assert!(is_local_host(h), "{h}");
        }
        for h in [
            "evil.com",
            "evil.com:9999",
            "127.0.0.1.evil.com",
            "[::2]:9999",
            "",
            "[::1",
        ] {
            assert!(!is_local_host(h), "{h}");
        }
    }

    #[test]
    fn parses_request_head() {
        let r = parse_request(
            "GET /events?x=1 HTTP/1.1\r\nHost: localhost:9999\r\nLast-Event-ID: 42\r\nAccept: */*",
        )
        .unwrap();
        assert_eq!(r.method, "GET");
        assert_eq!(r.path, "/events");
        assert_eq!(r.host.as_deref(), Some("localhost:9999"));
        assert_eq!(r.last_event_id.as_deref(), Some("42"));
        assert!(parse_request("").is_none());
    }

    #[test]
    fn ingest_validates_and_evicts() {
        let hub = Hub::new();
        assert!(!hub.ingest("not json"));
        assert!(!hub.ingest("[1,2]"));
        assert!(!hub.ingest(r#"{"id":"x"}"#));
        for i in 0..MAX_EVENTS + 10 {
            assert!(hub.ingest(&format!(r#"{{"type":"data","id":"{i}"}}"#)));
        }
        assert_eq!(hub.len(), MAX_EVENTS);
        let rest = hub.since((MAX_EVENTS + 5) as u64);
        assert_eq!(rest.len(), 5);
        assert_eq!(rest[0].0, (MAX_EVENTS + 6) as u64);
    }

    #[test]
    fn resume_only_within_same_instance() {
        let hub = Hub::new();
        for _ in 0..3 {
            hub.ingest(r#"{"type":"data"}"#);
        }
        let b = hub.boot;
        assert_eq!(hub.resume_after(Some(&format!("{b}-2"))), 2);
        assert_eq!(hub.resume_after(Some(&format!("{b}-99"))), 0, "future seq");
        assert_eq!(
            hub.resume_after(Some(&format!("{}-2", b + 1))),
            0,
            "other instance"
        );
        assert_eq!(hub.resume_after(Some("2")), 0);
        assert_eq!(hub.resume_after(None), 0);
    }
}
