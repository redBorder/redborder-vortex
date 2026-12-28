use redborder_vortex::state::StateStore;
use redborder_vortex::stats::StatsRegistry;
use redborder_vortex::status_http::start_status_http;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

fn request(addr: std::net::SocketAddr, raw: &str) -> (u16, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(raw.as_bytes()).unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    let code = out.split_whitespace().nth(1).unwrap_or("0").parse().unwrap_or(0);
    let body = out.split("\r\n\r\n").nth(1).unwrap_or("").to_string();
    (code, body)
}

fn server() -> (redborder_vortex::status_http::StatusHttpHandle, Arc<StatsRegistry>) {
    let stats = Arc::new(StatsRegistry::new("status-node"));
    stats.register_pipeline("flow-pipeline", 2, vec!["rb_flow".to_string()], "redborder-vortex-flow-pipeline".to_string());
    let state = Arc::new(StateStore::new_standalone());
    (start_status_http("127.0.0.1:0", stats.clone(), state).unwrap(), stats)
}

#[test]
fn test_status_http_answers_the_status() {
    let (h, _stats) = server();
    let (code, body) = request(h.local_addr(), "GET /v1/status HTTP/1.1\r\nHost: x\r\n\r\n");
    assert_eq!(code, 200);
    let json: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(json["node_name"], "status-node");
    assert_eq!(json["pipelines"][0]["id"], "flow-pipeline");
    assert_eq!(json["pipelines"][0]["consumer_group"], "redborder-vortex-flow-pipeline");

    let (code, body) = request(h.local_addr(), "GET /v1/health HTTP/1.0\r\n\r\n");
    assert_eq!(code, 200);
    assert!(body.contains("ok"));

    let (code, body) = request(h.local_addr(), "HEAD /v1/status HTTP/1.1\r\n\r\n");
    assert_eq!(code, 200);
    assert!(body.is_empty());
}

#[test]
fn test_status_http_is_read_only() {
    let (h, _stats) = server();
    assert_eq!(request(h.local_addr(), "POST /v1/status HTTP/1.1\r\nContent-Length: 0\r\n\r\n").0, 405);
    assert_eq!(request(h.local_addr(), "GET /v1/reset HTTP/1.1\r\n\r\n").0, 404);
    assert_eq!(request(h.local_addr(), "GET /v1/reload HTTP/1.1\r\n\r\n").0, 404);
    assert_eq!(request(h.local_addr(), "\r\n\r\n").0, 400);
}

#[test]
fn test_status_http_reuses_the_snapshot_for_a_second() {
    let (h, stats) = server();
    let first = request(h.local_addr(), "GET /v1/status HTTP/1.1\r\n\r\n").1;
    stats.register_pipeline("other-pipeline", 1, vec!["rb_event".to_string()], "g".to_string());
    let cached = request(h.local_addr(), "GET /v1/status HTTP/1.1\r\n\r\n").1;
    assert_eq!(first, cached);
    std::thread::sleep(Duration::from_millis(1100));
    let fresh = request(h.local_addr(), "GET /v1/status HTTP/1.1\r\n\r\n").1;
    assert!(fresh.contains("other-pipeline"));
}

#[test]
fn test_status_http_does_not_answer_a_silent_client_forever() {
    let (h, _stats) = server();
    let silent = TcpStream::connect(h.local_addr()).unwrap();
    // The listener gives up on it after its read timeout and answers the next one
    let (code, _) = request(h.local_addr(), "GET /v1/health HTTP/1.1\r\n\r\n");
    assert_eq!(code, 200);
    drop(silent);
}
