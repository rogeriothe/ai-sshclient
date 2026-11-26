//! Live monitor: every command sent over SSH and the output coming back, streamed to a local
//! browser page.
//!
//! `ai-sshclient monitor` ([`server`]) listens for JSON-line events on a loopback TCP port and
//! serves them as Server-Sent Events on `http://localhost:9999`. Every other ai-sshclient
//! process (CLI or MCP) pushes events there through [`publisher`]; when no monitor is running
//! the events are silently dropped.

pub mod publisher;
pub mod server;

pub const DEFAULT_HTTP_PORT: u16 = 9999;
pub const DEFAULT_INGEST_PORT: u16 = 9998;
