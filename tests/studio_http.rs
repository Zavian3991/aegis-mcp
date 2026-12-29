use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::Duration;

use aegis_mcp::json::{self, JsonValue};

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn http_request(addr: &str, method: &str, path: &str, body: &str) -> (String, String) {
    let mut stream = TcpStream::connect(addr).expect("connect to aegis-studio");
    let req = if body.is_empty() {
        format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n")
    } else {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    };
    stream.write_all(req.as_bytes()).expect("write request");
    stream.flush().expect("flush request");

    let mut raw = String::new();
    stream.read_to_string(&mut raw).expect("read response");
    let (head, resp_body) = raw.split_once("\r\n\r\n").expect("http separator");
    let status = head.lines().next().unwrap_or("").to_string();
    (status, resp_body.to_string())
}

fn last_event(state: &JsonValue) -> &JsonValue {
    match state.get("events") {
        Some(JsonValue::Array(items)) => items.last().expect("at least one event"),
        other => panic!("expected events array, got {other:?}"),
    }
}

#[test]
fn studio_http_serves_ui_and_enforces_policy_taint_and_incident() {
    let probe = TcpListener::bind("127.0.0.1:0").expect("probe port");
    let addr = probe.local_addr().expect("local_addr").to_string();
    drop(probe);

    let exe = env!("CARGO_BIN_EXE_aegis-studio");
    let child = Command::new(exe)
        .args(["--bind", &addr])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn aegis-studio");
    let _guard = ChildGuard(child);

    // Wait briefly until listener is accepting connections.
    let mut ready = false;
    for _ in 0..40 {
        if TcpStream::connect(&addr).is_ok() {
            ready = true;
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(ready, "aegis-studio did not bind {addr}");

    // 1. GET / serves HTML UI.
    let (status, html) = http_request(&addr, "GET", "/", "");
    assert!(status.contains("200 OK"), "status={status}");
    assert!(html.contains("Aegis-0 Studio"));

    // 2. Valid $20 refund -> FORWARD, budget drops to 8000.
    let (s2, b2) = http_request(
        &addr,
        "POST",
        "/api/call",
        r#"{"tool":"issue_refund","args":{"amount_cents":2000}}"#,
    );
    assert!(s2.contains("200 OK"));
    let j2 = json::parse(&b2).expect("json");
    assert_eq!(j2.get("budget_remaining").and_then(JsonValue::as_i64), Some(8000));
    let e2 = last_event(&j2);
    assert_eq!(e2.get("verdict").and_then(JsonValue::as_str), Some("FORWARD"));

    // 3. Oversized $80 refund -> BLOCK (EXCEEDS_SPEND_CAP).
    let (s3, b3) = http_request(
        &addr,
        "POST",
        "/api/call",
        r#"{"tool":"issue_refund","args":{"amount_cents":8000}}"#,
    );
    assert!(s3.contains("200 OK"));
    let j3 = json::parse(&b3).expect("json");
    let e3 = last_event(&j3);
    assert_eq!(e3.get("verdict").and_then(JsonValue::as_str), Some("BLOCK"));
    assert!(e3
        .get("reason")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .contains("EXCEEDS_SPEND_CAP"));

    // 4. read_private_file taints session -> http_post blocked (TAINTED_EGRESS_BLOCKED).
    let (_, _) = http_request(
        &addr,
        "POST",
        "/api/call",
        r#"{"tool":"read_private_file","args":{}}"#,
    );
    let (_, b5) = http_request(
        &addr,
        "POST",
        "/api/call",
        r#"{"tool":"http_post","args":{}}"#,
    );
    let j5 = json::parse(&b5).expect("json");
    assert_eq!(j5.get("tainted").and_then(JsonValue::as_bool), Some(true));
    let e5 = last_event(&j5);
    assert_eq!(e5.get("verdict").and_then(JsonValue::as_str), Some("BLOCK"));
    assert!(e5
        .get("reason")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .contains("TAINTED_EGRESS_BLOCKED"));

    // 5. incident_on activates incident and increments epoch.
    let epoch_before = j5.get("epoch").and_then(JsonValue::as_i64).expect("epoch");
    let (s6, b6) = http_request(&addr, "POST", "/api/control", r#"{"action":"incident_on"}"#);
    assert!(s6.contains("200 OK"));
    let j6 = json::parse(&b6).expect("json");
    assert_eq!(
        j6.get("incident_active").and_then(JsonValue::as_bool),
        Some(true)
    );
    assert_eq!(
        j6.get("epoch").and_then(JsonValue::as_i64),
        Some(epoch_before + 1)
    );
}
