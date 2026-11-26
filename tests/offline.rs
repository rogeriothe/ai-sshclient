//! Tests that need no network: config loading, policy, output capture, redaction.
//! Port of `tests/test_offline.py`. Tests that touch process-wide env vars hold
//! `env_lock()` so they can run in parallel with the rest.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Mutex, MutexGuard};

use ai_sshclient::client::{
    RunOptions, SSHConnection, SSHManager, capture::Capture, redact, script_command, sudo_command,
    wrap_command,
};
use ai_sshclient::config::load_config;
use ai_sshclient::policy::{check_command, check_upload};

const BASE_YAML: &str = r#"
defaults:
  user: deploy
servers:
  web:
    host: 10.0.0.1
    password: ${MISSING_VAR_FOR_TEST}
    tags: [prod]
  ro:
    host: 10.0.0.2
    password_command: echo s3cret-pass
    policy:
      read_only: true
      allow_sudo: false
  strict:
    host: 10.0.0.3
    policy:
      deny: ['\bdrop\s+table\b']
      allow: ['^(ls|cat|grep)\b']
  inner:
    host: 10.0.0.4
    proxy_jump: web
"#;

/// Like `Result::unwrap_err`, but without requiring the `Ok` type to implement `Debug`
/// (several `Ok` types here deliberately don't, to keep secrets out of debug output).
fn expect_err<T, E>(result: Result<T, E>) -> E {
    match result {
        Err(e) => e,
        Ok(_) => panic!("expected Err"),
    }
}

fn unique_dir() -> PathBuf {
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!("ai-sshclient-test-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

/// Serializes tests that set or read process-wide env vars.
fn env_lock() -> MutexGuard<'static, ()> {
    static ENV_LOCK: Mutex<()> = Mutex::new(());
    ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

/// Writes `yaml` as `servers.yaml` in a fresh temp dir and points `AI_SSHCLIENT_AUDIT` at a
/// fresh `audit.log` next to it. Returns (config_path, audit_path, env guard); keep the guard
/// alive while the test depends on that env.
fn setup(yaml: &str) -> (PathBuf, PathBuf, MutexGuard<'static, ()>) {
    let env = env_lock();
    let dir = unique_dir();
    let config_path = dir.join("servers.yaml");
    std::fs::write(&config_path, yaml).unwrap();
    let audit_path = dir.join("audit.log");
    unsafe {
        std::env::set_var("AI_SSHCLIENT_AUDIT", &audit_path);
    }
    (config_path, audit_path, env)
}

#[test]
fn missing_env_var_only_fails_the_server_that_uses_it() {
    let (config_path, _audit, _env) = setup(BASE_YAML);
    unsafe {
        std::env::remove_var("MISSING_VAR_FOR_TEST");
    }
    let servers = load_config(Some(&config_path)).unwrap();
    let mut names: Vec<&str> = servers.keys().map(|s| s.as_str()).collect();
    names.sort();
    assert_eq!(names, ["inner", "ro", "strict", "web"]);

    let err = expect_err(servers["web"].resolve_secrets());
    assert!(err.0.contains("web"), "{}", err.0);
    assert!(err.0.contains("MISSING_VAR_FOR_TEST"), "{}", err.0);
}

#[test]
fn password_command_and_repr_hides_secrets() {
    let (config_path, _audit, _env) = setup(BASE_YAML);
    let servers = load_config(Some(&config_path)).unwrap();
    let ro = &servers["ro"];

    let secrets = ro.resolve_secrets().unwrap();
    assert_eq!(secrets.password.as_deref(), Some("s3cret-pass"));

    let debug = format!("{ro:?}");
    assert!(!debug.contains("s3cret"), "{debug}");

    let info = ro.public_info();
    assert!(!info.to_string().contains("s3cret"), "{info}");

    assert_eq!(ro.auth_method(), "password");
}

#[test]
fn proxy_jump_validation_and_loop() {
    let _env = env_lock();
    let dir = unique_dir();
    unsafe {
        std::env::set_var("AI_SSHCLIENT_AUDIT", dir.join("audit.log"));
    }

    let bad = dir.join("bad.yaml");
    std::fs::write(
        &bad,
        "servers:\n  a: {host: h, user: u, proxy_jump: nope}\n",
    )
    .unwrap();
    let err = load_config(Some(&bad)).unwrap_err();
    assert!(err.0.contains("proxy_jump 'nope'"), "{}", err.0);

    let loop_yaml = dir.join("loop.yaml");
    std::fs::write(
        &loop_yaml,
        "servers:\n  a: {host: h, user: u, proxy_jump: b}\n  b: {host: h, user: u, proxy_jump: a}\n",
    )
    .unwrap();
    let manager = SSHManager::new(Some(&loop_yaml), false, "test").unwrap();
    let err = expect_err(manager.connect("a"));
    assert!(err.to_string().contains("loop"), "{err}");
}

#[tokio::test]
async fn jump_chain() {
    let (config_path, _audit, env) = setup(BASE_YAML);
    drop(env); // no env needed past setup; don't hold the guard across awaits
    let manager = SSHManager::new(Some(&config_path), false, "test").unwrap();
    let conn = manager.connect("inner").unwrap();
    let guard = conn.lock().await;
    let jump = guard.jump().expect("inner has a proxy_jump");
    assert_eq!(jump.lock().await.server.name, "web");
}

#[test]
fn read_only_blocks_writes() {
    let (config_path, _audit, _env) = setup(BASE_YAML);
    let servers = load_config(Some(&config_path)).unwrap();
    let ro = &servers["ro"];
    for command in [
        "rm -rf /tmp/x",
        "echo hi > /etc/motd",
        "systemctl restart nginx",
        "docker compose down",
        "sed -i s/a/b/ f",
    ] {
        let err = check_command(ro, command, false).unwrap_err();
        assert!(err.0.contains("read_only"), "{command:?}: {}", err.0);
    }
}

#[test]
fn read_only_allows_reads() {
    let (config_path, _audit, _env) = setup(BASE_YAML);
    let servers = load_config(Some(&config_path)).unwrap();
    let ro = &servers["ro"];
    for command in [
        "ls -la",
        "docker ps",
        "grep x f 2>&1 | tail",
        "cat /etc/os-release",
        "df -h",
    ] {
        check_command(ro, command, false).unwrap();
    }
}

#[test]
fn sudo_policy_and_upload() {
    let (config_path, _audit, _env) = setup(BASE_YAML);
    let servers = load_config(Some(&config_path)).unwrap();
    let ro = &servers["ro"];

    let err = check_command(ro, "ls", true).unwrap_err();
    assert!(err.0.contains("sudo"), "{}", err.0);

    let err = check_command(ro, "cd /x && sudo ls", false).unwrap_err();
    assert!(err.0.contains("sudo"), "{}", err.0);

    check_upload(ro).unwrap_err();
}

#[test]
fn allow_and_deny() {
    let (config_path, _audit, _env) = setup(BASE_YAML);
    let servers = load_config(Some(&config_path)).unwrap();
    let strict = &servers["strict"];

    check_command(strict, "ls /", false).unwrap();

    let err = check_command(strict, "uptime", false).unwrap_err();
    assert!(err.0.contains("no allowed"), "{}", err.0);

    let err = check_command(strict, "cat x; drop table users", false).unwrap_err();
    assert!(err.0.contains("denied"), "{}", err.0);
}

#[test]
fn blocked_command_is_audited() {
    let (config_path, audit_path, _env) = setup(BASE_YAML);
    let servers = load_config(Some(&config_path)).unwrap();
    let ro = servers["ro"].clone();

    let mut conn = SSHConnection::new(ro, None, "test".to_string());
    // Sync test driving its own runtime, so the env guard is never held across an await.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let err = rt
        .block_on(conn.run("rm -rf /", &RunOptions::default()))
        .unwrap_err();
    assert!(err.to_string().contains("read_only"), "{err}");

    let log = std::fs::read_to_string(&audit_path).unwrap();
    let last_line = log.lines().last().unwrap();
    let entry: serde_json::Value = serde_json::from_str(last_line).unwrap();
    assert_eq!(entry["blocked"], serde_json::json!(true));
    assert_eq!(entry["server"], serde_json::json!("ro"));
    assert_eq!(entry["command"], serde_json::json!("rm -rf /"));
}

#[test]
fn audit_can_be_disabled() {
    let _env = env_lock();
    unsafe {
        std::env::set_var("AI_SSHCLIENT_AUDIT", "off");
    }
    assert!(ai_sshclient::audit::audit_path().is_none());
    unsafe {
        std::env::remove_var("AI_SSHCLIENT_AUDIT");
    }
}

#[test]
fn log_output_defaults_to_true() {
    let (config_path, _audit, _env) = setup(BASE_YAML);
    let servers = load_config(Some(&config_path)).unwrap();
    assert!(servers["web"].log_output);
}

#[test]
fn log_output_can_be_disabled_per_server() {
    let dir = unique_dir();
    let config_path = dir.join("servers.yaml");
    std::fs::write(
        &config_path,
        r#"
servers:
  quiet:
    host: 10.0.0.9
    user: x
    log_output: false
  loud:
    host: 10.0.0.9
    user: x
"#,
    )
    .unwrap();
    let servers = load_config(Some(&config_path)).unwrap();
    assert!(!servers["quiet"].log_output);
    assert!(servers["loud"].log_output);
}

#[test]
fn output_log_can_be_disabled_via_env() {
    let _env = env_lock();
    unsafe {
        std::env::set_var("AI_SSHCLIENT_OUTPUT_LOG", "off");
    }
    assert!(ai_sshclient::output_log::output_log_dir().is_none());
    unsafe {
        std::env::remove_var("AI_SSHCLIENT_OUTPUT_LOG");
    }
}

#[test]
fn capture_keeps_head_and_tail() {
    let mut cap = Capture::new(10);
    for chunk in [
        b"0123".as_slice(),
        b"456789".as_slice(),
        b"abcdefghij".as_slice(),
    ] {
        cap.add(chunk);
    }
    assert_eq!(cap.total(), 20);
    assert_eq!(cap.dropped(), 10);
    assert_eq!(cap.text(), "01234\n...[10 bytes truncated]...\nfghij");
}

#[test]
fn capture_no_truncation_under_limit_and_unlimited() {
    let mut cap = Capture::new(100);
    cap.add(b"hello ");
    cap.add(b"world");
    assert_eq!(cap.text(), "hello world");
    assert_eq!(cap.dropped(), 0);

    let mut unlimited = Capture::new(0);
    unlimited.add(&[b'x'; 1000]);
    assert_eq!(unlimited.text(), "x".repeat(1000));
}

#[test]
fn redact_and_script_command() {
    assert_eq!(
        redact(
            "pw=hunter22 ok",
            &["hunter22".to_string(), "ab".to_string()]
        ),
        "pw=*** ok"
    );
    assert_eq!(
        script_command(&["a".to_string(), "b c".to_string()]),
        "bash -s -- a 'b c'"
    );
    assert_eq!(script_command(&[]), "bash -s");
}

#[test]
fn wrap_cwd_and_env() {
    let (config_path, _audit, _env) = setup(BASE_YAML);
    let servers = load_config(Some(&config_path)).unwrap();
    let strict = &servers["strict"];
    let mut env = BTreeMap::new();
    env.insert("X".to_string(), "1 2".to_string());
    let wrapped = wrap_command(strict, "ls", Some("/opt/my dir"), &env);
    assert_eq!(wrapped, "export X='1 2'; cd '/opt/my dir' && ls");
}

#[test]
fn sudo_covers_whole_command_line() {
    assert_eq!(
        sudo_command("apt-get update && apt-get upgrade -y"),
        "sudo -S -p '' sh -c 'apt-get update && apt-get upgrade -y'"
    );
    assert_eq!(
        sudo_command("export X='1 2'; cd /tmp && ls"),
        "sudo -S -p '' sh -c 'export X='\\''1 2'\\''; cd /tmp && ls'"
    );
}

#[test]
fn compact_strips_ansi_and_redraws() {
    use ai_sshclient::client::clean::compact;
    assert_eq!(compact("\x1b[1;31merror\x1b[0m ok\n"), "error ok\n");
    assert_eq!(compact("\x1b]0;title\x07done"), "done");
    assert_eq!(compact("10%\r50%\r100%\nnext\n"), "100%\nnext\n");
    assert_eq!(compact("dos\r\nline\r\n"), "dos\nline\n");
}

#[test]
fn compact_folds_repeated_lines() {
    use ai_sshclient::client::clean::compact;
    assert_eq!(compact("a\na\nb\n"), "a\na\nb\n");
    assert_eq!(
        compact("x\nx\nx\nx\ny"),
        "x\n[previous line repeated 3 more times]\ny"
    );
    assert_eq!(compact(""), "");
    assert_eq!(compact("\n\n"), "\n\n");
}

#[test]
fn import_creates_new_yaml_if_not_exists() {
    let dir = unique_dir();
    let ssh_config = dir.join("ssh_config");
    let out_yaml = dir.join("servers.yaml");

    std::fs::write(
        &ssh_config,
        "Host myserver\n  HostName 10.20.30.40\n  User testuser\n  Port 2222\n  IdentityFile ~/.ssh/testkey\n",
    )
    .unwrap();

    let args = ai_sshclient::ssh_config::ImportArgs {
        server: "myserver".to_string(),
        name: None,
        ssh_config: Some(ssh_config),
        out: Some(out_yaml.clone()),
        overwrite: false,
        host: None,
        user: None,
        port: None,
        description: None,
    };

    ai_sshclient::ssh_config::import_server(args).unwrap();

    assert!(out_yaml.exists());
    let loaded = load_config(Some(&out_yaml)).unwrap();
    let s = &loaded["myserver"];
    assert_eq!(s.host, "10.20.30.40");
    assert_eq!(s.user, "testuser");
    assert_eq!(s.port, 2222);
}

#[test]
fn import_appends_to_existing_yaml_preserving_content() {
    let dir = unique_dir();
    let ssh_config = dir.join("ssh_config");
    let out_yaml = dir.join("servers.yaml");

    let initial = "# Initial comment to preserve\n\ndefaults:\n  port: 22\n\nservers:\n  existing:\n    host: 1.1.1.1\n    user: u1\n";
    std::fs::write(&out_yaml, initial).unwrap();

    std::fs::write(
        &ssh_config,
        "Host newserver\n  HostName 2.2.2.2\n  User u2\n",
    )
    .unwrap();

    let args = ai_sshclient::ssh_config::ImportArgs {
        server: "newserver".to_string(),
        name: None,
        ssh_config: Some(ssh_config),
        out: Some(out_yaml.clone()),
        overwrite: false,
        host: None,
        user: None,
        port: None,
        description: None,
    };

    ai_sshclient::ssh_config::import_server(args).unwrap();

    let content = std::fs::read_to_string(&out_yaml).unwrap();
    assert!(content.contains("# Initial comment to preserve"));
    assert!(content.contains("existing:"));
    assert!(content.contains("newserver:"));

    let loaded = load_config(Some(&out_yaml)).unwrap();
    assert_eq!(loaded.len(), 2);
    assert_eq!(loaded["existing"].host, "1.1.1.1");
    assert_eq!(loaded["newserver"].host, "2.2.2.2");
}

#[test]
fn import_duplicate_errors_without_overwrite_and_succeeds_with_overwrite() {
    let dir = unique_dir();
    let ssh_config = dir.join("ssh_config");
    let out_yaml = dir.join("servers.yaml");

    let initial = "servers:\n  myserver:\n    host: 1.1.1.1\n    user: olduser\n";
    std::fs::write(&out_yaml, initial).unwrap();

    std::fs::write(
        &ssh_config,
        "Host myserver\n  HostName 1.1.1.1\n  User newuser\n",
    )
    .unwrap();

    let args = ai_sshclient::ssh_config::ImportArgs {
        server: "myserver".to_string(),
        name: None,
        ssh_config: Some(ssh_config.clone()),
        out: Some(out_yaml.clone()),
        overwrite: false,
        host: None,
        user: None,
        port: None,
        description: None,
    };

    let err = ai_sshclient::ssh_config::import_server(args).unwrap_err();
    assert!(err.to_string().contains("already exists"));

    // Now with overwrite
    let args_overwrite = ai_sshclient::ssh_config::ImportArgs {
        server: "myserver".to_string(),
        name: None,
        ssh_config: Some(ssh_config),
        out: Some(out_yaml.clone()),
        overwrite: true,
        host: None,
        user: None,
        port: None,
        description: None,
    };

    ai_sshclient::ssh_config::import_server(args_overwrite).unwrap();
    let loaded = load_config(Some(&out_yaml)).unwrap();
    assert_eq!(loaded["myserver"].user, "newuser");
}

#[test]
fn import_resolves_proxy_jump_to_existing_server() {
    let dir = unique_dir();
    let ssh_config = dir.join("ssh_config");
    let out_yaml = dir.join("servers.yaml");

    let initial = "servers:\n  my-bastion:\n    host: 192.168.100.1\n    user: admin\n";
    std::fs::write(&out_yaml, initial).unwrap();

    std::fs::write(
        &ssh_config,
        "Host internal-srv\n  HostName 10.0.0.99\n  User app\n  ProxyJump admin@192.168.100.1\n",
    )
    .unwrap();

    let args = ai_sshclient::ssh_config::ImportArgs {
        server: "internal-srv".to_string(),
        name: None,
        ssh_config: Some(ssh_config),
        out: Some(out_yaml.clone()),
        overwrite: false,
        host: None,
        user: None,
        port: None,
        description: None,
    };

    ai_sshclient::ssh_config::import_server(args).unwrap();
    let loaded = load_config(Some(&out_yaml)).unwrap();
    assert_eq!(
        loaded["internal-srv"].proxy_jump.as_deref(),
        Some("my-bastion")
    );
}

#[cfg(unix)]
#[test]
fn import_makes_servers_yaml_private_on_every_write() {
    use std::os::unix::fs::PermissionsExt;

    let dir = unique_dir();
    let ssh_config = dir.join("ssh_config");
    let out_yaml = dir.join("servers.yaml");
    let mode =
        |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;

    std::fs::write(
        &ssh_config,
        "Host a\n  HostName 1.1.1.1\n  User u\nHost b\n  HostName 2.2.2.2\n  User u\n",
    )
    .unwrap();
    let import = |server: &str, overwrite: bool| {
        ai_sshclient::ssh_config::import_server(ai_sshclient::ssh_config::ImportArgs {
            server: server.to_string(),
            name: None,
            ssh_config: Some(ssh_config.clone()),
            out: Some(out_yaml.clone()),
            overwrite,
            host: None,
            user: None,
            port: None,
            description: None,
        })
        .unwrap();
    };

    import("a", false);
    assert_eq!(mode(&out_yaml), 0o600, "new file");

    std::fs::set_permissions(&out_yaml, std::fs::Permissions::from_mode(0o644)).unwrap();
    import("b", false);
    assert_eq!(mode(&out_yaml), 0o600, "append");

    std::fs::set_permissions(&out_yaml, std::fs::Permissions::from_mode(0o644)).unwrap();
    import("b", true);
    assert_eq!(mode(&out_yaml), 0o600, "overwrite");

    let loaded = load_config(Some(&out_yaml)).unwrap();
    assert_eq!(loaded["a"].host, "1.1.1.1");
    assert_eq!(loaded["b"].host, "2.2.2.2");
}

mod monitor {
    use std::sync::Arc;
    use std::time::Duration;

    use ai_sshclient::monitor::publisher;
    use ai_sshclient::monitor::server::{Hub, serve};
    use serde_json::{Map, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    async fn start() -> (u16, u16) {
        let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ingest = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ports = (
            http.local_addr().unwrap().port(),
            ingest.local_addr().unwrap().port(),
        );
        tokio::spawn(serve(http, ingest, Arc::new(Hub::new())));
        ports
    }

    async fn get(port: u16, path: &str, host: &str) -> TcpStream {
        let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        s
    }

    async fn read_until(s: &mut TcpStream, needle: &str) -> String {
        let mut out = Vec::new();
        let mut buf = [0u8; 4096];
        let res = tokio::time::timeout(Duration::from_secs(5), async {
            while !String::from_utf8_lossy(&out).contains(needle) {
                let n = s.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                out.extend_from_slice(&buf[..n]);
            }
        })
        .await;
        let text = String::from_utf8_lossy(&out).into_owned();
        assert!(res.is_ok(), "timed out waiting for {needle:?}; got: {text}");
        text
    }

    #[tokio::test]
    async fn page_and_host_check() {
        let (http, _) = start().await;
        let mut s = get(http, "/", &format!("localhost:{http}")).await;
        let page = read_until(&mut s, "</html>").await;
        assert!(page.starts_with("HTTP/1.1 200 OK"), "{page}");
        assert!(page.contains("EventSource"));

        let mut s = get(http, "/", "evil.example:9999").await;
        assert!(read_until(&mut s, "\r\n").await.starts_with("HTTP/1.1 403"));

        let mut s = get(http, "/nope", "127.0.0.1").await;
        assert!(read_until(&mut s, "\r\n").await.starts_with("HTTP/1.1 404"));
    }

    #[tokio::test]
    async fn published_events_reach_sse() {
        let (http, ingest) = start().await;
        {
            let _env = super::env_lock();
            unsafe {
                std::env::set_var(publisher::ENV_MONITOR_VAR, ingest.to_string());
            }
            let id = publisher::new_id();
            let mut start = Map::new();
            start.insert("server".into(), json!("web"));
            start.insert("command".into(), json!("echo hi"));
            publisher::publish("start", &id, start);
            let mut data = Map::new();
            data.insert("stream".into(), json!("stdout"));
            data.insert("data".into(), json!("hi\n"));
            publisher::publish("data", &id, data);
            let mut end = Map::new();
            end.insert("exit_code".into(), json!(0));
            publisher::publish("end", &id, end);
            unsafe {
                std::env::remove_var(publisher::ENV_MONITOR_VAR);
            }
        }
        publisher::flush(Duration::from_secs(2)).await;

        let mut s = get(http, "/events", &format!("localhost:{http}")).await;
        let body = read_until(&mut s, r#""type":"end""#).await;
        assert!(body.contains("text/event-stream"), "{body}");
        assert!(body.contains(r#""command":"echo hi""#), "{body}");
        assert!(body.contains(r#""data":"hi\n""#), "{body}");
        let boot = body
            .lines()
            .find_map(|l| l.strip_prefix("id: ")?.strip_suffix("-3"))
            .expect("third event id is {boot}-3")
            .to_string();

        // Resume after event 2 only replays event 3.
        let mut s = TcpStream::connect(("127.0.0.1", http)).await.unwrap();
        let req =
            format!("GET /events HTTP/1.1\r\nHost: localhost\r\nLast-Event-ID: {boot}-2\r\n\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        let body = read_until(&mut s, r#""type":"end""#).await;
        assert!(!body.contains("echo hi"), "{body}");
    }

    #[tokio::test]
    async fn publish_without_monitor_is_instant() {
        let free = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = free.local_addr().unwrap().port();
        drop(free);
        let started = std::time::Instant::now();
        {
            let _env = super::env_lock();
            unsafe {
                std::env::set_var(publisher::ENV_MONITOR_VAR, port.to_string());
            }
            for _ in 0..100 {
                publisher::publish("data", "x", Map::new());
            }
            unsafe {
                std::env::remove_var(publisher::ENV_MONITOR_VAR);
            }
        }
        publisher::flush(Duration::from_secs(1)).await;
        assert!(started.elapsed() < Duration::from_millis(900));
    }
}
