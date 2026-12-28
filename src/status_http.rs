//! Read-only HTTP status endpoint, for the monitor of the webui.
//!
//! `GET /v1/status` answers the same JSON as the `status` command of the IPC
//! socket and `GET /v1/health` answers `{"status": "ok"}`. Nothing else: the
//! commands that change the daemon (`reset`, `reload`) stay on the IPC socket.
//!
//! One thread accepts and answers the requests one after the other, with
//! short timeouts, and the snapshot is reused for `CACHE_TTL`: a client that
//! asks often costs one snapshot (atomic counters and one Redis GET) per TTL.

use crate::state::StateStore;
use crate::stats::StatsRegistry;
use anyhow::Context;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const CACHE_TTL: Duration = Duration::from_secs(1);
const READ_TIMEOUT: Duration = Duration::from_millis(1000);
const WRITE_TIMEOUT: Duration = Duration::from_millis(2000);
const MAX_REQUEST_HEAD: usize = 8192;

pub struct StatusHttpHandle {
    stop_flag: Arc<AtomicBool>,
    local_addr: SocketAddr,
    join_handle: Option<JoinHandle<()>>,
}

impl StatusHttpHandle {
    /// The address it listens on (the real port when it was bound to port 0)
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn shutdown(&self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        // Wakes up the accept
        let mut addr = self.local_addr;
        if addr.ip().is_unspecified() {
            addr.set_ip(if addr.is_ipv4() {
                std::net::Ipv4Addr::LOCALHOST.into()
            } else {
                std::net::Ipv6Addr::LOCALHOST.into()
            });
        }
        let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(500));
    }
}

impl Drop for StatusHttpHandle {
    fn drop(&mut self) {
        self.shutdown();
        if let Some(jh) = self.join_handle.take() {
            let _ = jh.join();
        }
    }
}

struct Snapshot {
    stats: Arc<StatsRegistry>,
    state: Arc<StateStore>,
    cached: Mutex<Option<(Instant, String)>>,
}

impl Snapshot {
    fn json(&self) -> String {
        let mut cached = self.cached.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((at, body)) = cached.as_ref() {
            if at.elapsed() < CACHE_TTL {
                return body.clone();
            }
        }
        let body = serde_json::to_string(&self.stats.get_stats(&self.state))
            .unwrap_or_else(|_| "{\"error\": \"serialization failed\"}".to_string());
        *cached = Some((Instant::now(), body.clone()));
        body
    }
}

/// Listens on `addr` (`host:port`) and answers the status requests
pub fn start_status_http(
    addr: &str,
    stats: Arc<StatsRegistry>,
    state: Arc<StateStore>,
) -> anyhow::Result<StatusHttpHandle> {
    let listener = TcpListener::bind(addr)
        .with_context(|| format!("Failed to bind the status HTTP listener at {}", addr))?;
    let local_addr = listener.local_addr()?;
    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop = stop_flag.clone();
    let snapshot = Snapshot { stats, state, cached: Mutex::new(None) };

    let join_handle = thread::Builder::new()
        .name("status-http".to_string())
        .spawn(move || {
            for stream in listener.incoming() {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                if let Ok(stream) = stream {
                    handle_connection(stream, &snapshot);
                }
            }
        })?;

    Ok(StatusHttpHandle { stop_flag, local_addr, join_handle: Some(join_handle) })
}

fn handle_connection(mut stream: TcpStream, snapshot: &Snapshot) {
    let _ = stream.set_read_timeout(Some(READ_TIMEOUT));
    let _ = stream.set_write_timeout(Some(WRITE_TIMEOUT));

    let response = match read_request_line(&mut stream) {
        Some(line) => route(&line, snapshot),
        None => response(400, "Bad Request", "{\"error\": \"bad request\"}", false),
    };
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
    let _ = stream.shutdown(Shutdown::Both);
}

/// The request line ("GET /v1/status HTTP/1.1") once the head has arrived
fn read_request_line(stream: &mut TcpStream) -> Option<String> {
    let mut head = Vec::with_capacity(512);
    let mut buf = [0u8; 1024];
    let deadline = Instant::now() + READ_TIMEOUT;
    while !head.windows(4).any(|w| w == b"\r\n\r\n") && !head.windows(2).any(|w| w == b"\n\n") {
        if head.len() > MAX_REQUEST_HEAD || Instant::now() > deadline {
            return None;
        }
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => head.extend_from_slice(&buf[..n]),
            Err(_) => return None,
        }
    }
    let text = String::from_utf8_lossy(&head);
    let line = text.lines().next()?.trim().to_string();
    if line.is_empty() {
        None
    } else {
        Some(line)
    }
}

fn route(request_line: &str, snapshot: &Snapshot) -> String {
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let path = target.split('?').next().unwrap_or("");
    let head_only = method == "HEAD";

    if method != "GET" && !head_only {
        return response(405, "Method Not Allowed", "{\"error\": \"method not allowed\"}", false);
    }
    let body = match path {
        "/v1/status" => snapshot.json(),
        "/v1/health" => "{\"status\": \"ok\"}".to_string(),
        _ => return response(404, "Not Found", "{\"error\": \"not found\"}", head_only),
    };
    response(200, "OK", &body, head_only)
}

fn response(code: u16, reason: &str, body: &str, head_only: bool) -> String {
    let mut out = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n",
        code,
        reason,
        body.len()
    );
    if code == 405 {
        out.push_str("Allow: GET, HEAD\r\n");
    }
    out.push_str("\r\n");
    if !head_only {
        out.push_str(body);
    }
    out
}
