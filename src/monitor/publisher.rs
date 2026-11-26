//! Fire-and-forget event sender to a running `ai-sshclient monitor`.
//!
//! `publish()` never blocks and never fails: events go into a bounded queue drained by a
//! background task that keeps one TCP connection to the monitor's ingest port. If the monitor
//! is not running (or the queue is full) events are dropped, so SSH work is never slowed down
//! by the monitor.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use chrono::Utc;
use serde_json::{Map, Value, json};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};

use super::DEFAULT_INGEST_PORT;

pub const ENV_MONITOR_VAR: &str = "AI_SSHCLIENT_MONITOR";

const QUEUE: usize = 4096;
const CONNECT_TIMEOUT: Duration = Duration::from_millis(200);
const RETRY_EVERY: Duration = Duration::from_secs(5);

enum Msg {
    /// (ingest address resolved at publish time, JSON line)
    Event(String, String),
    Flush(oneshot::Sender<()>),
}

/// Queue to the writer, which runs on its own thread + runtime so it outlives whatever
/// runtime the caller is on and never competes with SSH tasks.
static SENDER: OnceLock<Option<mpsc::Sender<Msg>>> = OnceLock::new();

fn sender() -> Option<&'static mpsc::Sender<Msg>> {
    SENDER
        .get_or_init(|| {
            let (tx, rx) = mpsc::channel(QUEUE);
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .ok()?;
            std::thread::Builder::new()
                .name("ai-sshclient-monitor".into())
                .spawn(move || rt.block_on(writer(rx)))
                .ok()?;
            Some(tx)
        })
        .as_ref()
}

/// Ingest address from `AI_SSHCLIENT_MONITOR`: unset → `127.0.0.1:9998`, a bare port →
/// `127.0.0.1:PORT`, `host:port` as given, `off`/`0`/`false`/`no`/empty → disabled.
pub fn monitor_addr() -> Option<String> {
    match std::env::var(ENV_MONITOR_VAR) {
        Ok(value) => {
            let value = value.trim();
            let lower = value.to_lowercase();
            if matches!(lower.as_str(), "" | "0" | "off" | "false" | "no") {
                None
            } else if value.chars().all(|c| c.is_ascii_digit()) {
                Some(format!("127.0.0.1:{value}"))
            } else {
                Some(value.to_string())
            }
        }
        Err(_) => Some(format!("127.0.0.1:{DEFAULT_INGEST_PORT}")),
    }
}

pub fn enabled() -> bool {
    monitor_addr().is_some()
}

/// Process-unique id for one command / action, shared by its start, data and end events.
pub fn new_id() -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed) + 1;
    format!("{}-{n}", std::process::id())
}

/// Queue an event of `kind` for command `id`. Adds `type`, `id`, `ts` and `pid`.
pub fn publish(kind: &str, id: &str, fields: Map<String, Value>) {
    let Some(addr) = monitor_addr() else {
        return;
    };
    let mut event = Map::new();
    event.insert("type".into(), json!(kind));
    event.insert("id".into(), json!(id));
    event.insert(
        "ts".into(),
        json!(Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)),
    );
    event.insert("pid".into(), json!(std::process::id()));
    let mut fields = fields;
    event.append(&mut fields);
    let Ok(line) = serde_json::to_string(&Value::Object(event)) else {
        return;
    };
    if let Some(tx) = sender() {
        // Full queue: drop the event rather than slow down SSH work.
        let _ = tx.try_send(Msg::Event(addr, line));
    }
}

/// Wait (up to `timeout`) until every queued event has been written to the monitor.
/// Call before the process exits so short-lived CLI runs don't lose their last events.
pub async fn flush(timeout: Duration) {
    // Nothing was ever published: no writer to wait for.
    let Some(Some(tx)) = SENDER.get() else {
        return;
    };
    let (ack_tx, ack_rx) = oneshot::channel();
    let _ = tokio::time::timeout(timeout, async move {
        if tx.send(Msg::Flush(ack_tx)).await.is_ok() {
            let _ = ack_rx.await;
        }
    })
    .await;
}

async fn writer(mut rx: mpsc::Receiver<Msg>) {
    let mut stream: Option<(String, TcpStream)> = None;
    let mut last_fail: Option<(String, Instant)> = None;

    while let Some(msg) = rx.recv().await {
        match msg {
            Msg::Flush(ack) => {
                if let Some((_, s)) = stream.as_mut() {
                    let _ = s.flush().await;
                }
                let _ = ack.send(());
            }
            Msg::Event(addr, line) => {
                if stream.as_ref().is_some_and(|(a, _)| *a != addr) {
                    stream = None;
                }
                if stream.is_none() {
                    if last_fail
                        .as_ref()
                        .is_some_and(|(a, t)| *a == addr && t.elapsed() < RETRY_EVERY)
                    {
                        continue;
                    }
                    match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(&addr)).await {
                        Ok(Ok(s)) => {
                            let _ = s.set_nodelay(true);
                            stream = Some((addr, s));
                            last_fail = None;
                        }
                        _ => {
                            last_fail = Some((addr, Instant::now()));
                            continue;
                        }
                    }
                }
                let (_, s) = stream.as_mut().expect("connected above");
                let mut buf = line.into_bytes();
                buf.push(b'\n');
                if s.write_all(&buf).await.is_err() {
                    stream = None;
                }
            }
        }
    }
}

/// Decodes a byte stream as UTF-8 incrementally: a multibyte character split across two SSH
/// packets is held back until its remaining bytes arrive. Invalid bytes become U+FFFD.
#[derive(Default)]
pub struct Utf8Stream {
    pending: Vec<u8>,
}

impl Utf8Stream {
    pub fn push(&mut self, data: &[u8]) -> String {
        let mut buf = std::mem::take(&mut self.pending);
        buf.extend_from_slice(data);
        let mut out = String::new();
        let mut start = 0;
        loop {
            match std::str::from_utf8(&buf[start..]) {
                Ok(s) => {
                    out.push_str(s);
                    break;
                }
                Err(e) => {
                    let valid = e.valid_up_to();
                    out.push_str(
                        std::str::from_utf8(&buf[start..start + valid]).expect("valid prefix"),
                    );
                    match e.error_len() {
                        Some(n) => {
                            out.push('\u{FFFD}');
                            start += valid + n;
                        }
                        None => {
                            self.pending = buf[start + valid..].to_vec();
                            break;
                        }
                    }
                }
            }
        }
        out
    }

    /// Whatever is still held back (an incomplete trailing character), lossily decoded.
    pub fn finish(&mut self) -> String {
        String::from_utf8_lossy(&std::mem::take(&mut self.pending)).into_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf8_split_across_chunks() {
        let bytes = "ação ✓".as_bytes();
        let mut d = Utf8Stream::default();
        let mut out = String::new();
        for b in bytes {
            out.push_str(&d.push(std::slice::from_ref(b)));
        }
        out.push_str(&d.finish());
        assert_eq!(out, "ação ✓");
    }

    #[test]
    fn utf8_invalid_bytes_replaced() {
        let mut d = Utf8Stream::default();
        assert_eq!(d.push(b"a\xffb"), "a\u{FFFD}b");
        assert_eq!(d.push(b"\xc3"), "");
        assert_eq!(d.finish(), "\u{FFFD}");
    }

    #[test]
    fn ids_are_unique() {
        assert_ne!(new_id(), new_id());
    }
}
