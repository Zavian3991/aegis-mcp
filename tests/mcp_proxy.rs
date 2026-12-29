use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::UdpSocket;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aegis_mcp::json::{self, JsonValue};

fn read_response(reader: &mut BufReader<std::process::ChildStdout>) -> JsonValue {
    let mut line = String::new();
    let n = reader.read_line(&mut line).expect("read line from aegis-mcp");
    assert!(n > 0, "unexpected EOF from aegis-mcp");
    json::parse(&line).expect("valid json response")
}

fn response_text(resp: &JsonValue) -> String {
    resp.get("result")
        .and_then(|r| r.get("content"))
        .and_then(|c| match c {
            JsonValue::Array(items) => items.first(),
            _ => None,
        })
        .and_then(|item| item.get("text"))
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string()
}

fn is_error(resp: &JsonValue) -> bool {
    resp.get("result")
        .and_then(|r| r.get("isError"))
        .and_then(JsonValue::as_bool)
        .unwrap_or(false)
}

#[test]
fn mcp_proxy_filters_tools_and_enforces_live_udp_incident_lock() {
    let probe = UdpSocket::bind("127.0.0.1:0").expect("probe udp port");
    let ctrl_addr = probe.local_addr().expect("local_addr").to_string();
    drop(probe);

    let exe = env!("CARGO_BIN_EXE_aegis-mcp");
    let mut child = Command::new(exe)
        .args([
            "--max-single-spend",
            "5000",
            "--hourly-budget",
            "10000",
            "--max-blast",
            "2",
            "--control-udp",
            &ctrl_addr,
            "--",
            exe,
            "--demo-upstream",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn aegis-mcp");

    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout);

    let send = |stdin: &mut std::process::ChildStdin, msg: &str| {
        writeln!(stdin, "{msg}").expect("write jsonrpc");
        stdin.flush().expect("flush jsonrpc");
    };

    // 1. initialize + tools/list pass through.
    send(&mut stdin, r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#);
    let r1 = read_response(&mut reader);
    assert_eq!(r1.get("id").and_then(JsonValue::as_i64), Some(1));

    send(&mut stdin, r#"{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}"#);
    let r2 = read_response(&mut reader);
    assert_eq!(r2.get("id").and_then(JsonValue::as_i64), Some(2));

    // 2. Readonly tool passes.
    send(&mut stdin, r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_status","arguments":{}}}"#);
    let r3 = read_response(&mut reader);
    assert!(!is_error(&r3));
    assert_eq!(response_text(&r3), "EXECUTED get_status");

    // 3. Valid $20 refund passes.
    send(&mut stdin, r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"issue_refund","arguments":{"spend_cents":2000}}}"#);
    let r4 = read_response(&mut reader);
    assert!(!is_error(&r4));
    assert_eq!(response_text(&r4), "EXECUTED issue_refund");

    // 4. Oversized $80 refund blocked (> $50 single-spend limit).
    send(&mut stdin, r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"issue_refund","arguments":{"spend_cents":8000}}}"#);
    let r5 = read_response(&mut reader);
    assert!(is_error(&r5));
    assert!(response_text(&r5).contains("EXCEEDS_SPEND_CAP"), "got: {}", response_text(&r5));

    // 5. Blast-radius breach blocked (5 > 2).
    send(&mut stdin, r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"scale_service","arguments":{"blast_units":5}}}"#);
    let r6 = read_response(&mut reader);
    assert!(is_error(&r6));
    assert!(response_text(&r6).contains("EXCEEDS_BLAST_RADIUS"), "got: {}", response_text(&r6));

    // 6. Send live INCIDENT ON over UDP control socket, then verify mutation is blocked.
    let ctrl_sock = UdpSocket::bind("127.0.0.1:0").expect("ctrl sender");
    ctrl_sock
        .send_to(b"INCIDENT ON\n", &ctrl_addr)
        .expect("send INCIDENT ON");
    thread::sleep(Duration::from_millis(60));

    send(&mut stdin, r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"scale_service","arguments":{"blast_units":1}}}"#);
    let r7 = read_response(&mut reader);
    assert!(is_error(&r7));
    assert!(response_text(&r7).contains("ACTIVE_PROD_INCIDENT"), "got: {}", response_text(&r7));

    // 7. Rollback remains allowed during active incident.
    send(&mut stdin, r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"rollback_deploy","arguments":{"blast_units":2}}}"#);
    let r8 = read_response(&mut reader);
    assert!(!is_error(&r8));
    assert_eq!(response_text(&r8), "EXECUTED rollback_deploy");

    drop(stdin);
    let status = child.wait().expect("wait aegis-mcp");
    assert!(status.success(), "aegis-mcp exited non-zero: {status}");
}

#[test]
fn mcp_proxy_policy_file_taint_fail_closed_and_elicitation_attribution() {
    let probe = UdpSocket::bind("127.0.0.1:0").expect("probe udp port");
    let ctrl_addr = probe.local_addr().expect("local_addr").to_string();
    drop(probe);

    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let policy_path = std::env::temp_dir().join(format!(
        "aegis-mcp-policy-{}-{nonce}.json",
        std::process::id()
    ));
    let policy_json = r#"{
        "server_name": "stripe-prod",
        "budget_name": "stripe-hourly-usd",
        "max_single_spend_cents": 5000,
        "hourly_budget_cents": 10000,
        "max_blast_units": 2,
        "fail_closed_unknown_tools": true,
        "block_sampling": true,
        "tools": {
            "issue_refund": { "op": "spend", "spend_field": "amount_cents", "require_spend": true },
            "read_private_file": { "op": "readonly", "taints_session": true },
            "http_post": { "op": "mutate", "egress": true },
            "trigger_elicitation": { "op": "readonly" }
        }
    }"#;
    fs::write(&policy_path, policy_json).expect("write policy file");

    let exe = env!("CARGO_BIN_EXE_aegis-mcp");
    let mut child = Command::new(exe)
        .args([
            "--policy",
            policy_path.to_str().expect("utf8 path"),
            "--control-udp",
            &ctrl_addr,
            "--",
            exe,
            "--demo-upstream",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn aegis-mcp with policy");

    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout);

    let send = |stdin: &mut std::process::ChildStdin, msg: &str| {
        writeln!(stdin, "{msg}").expect("write jsonrpc");
        stdin.flush().expect("flush jsonrpc");
    };

    // 1. Unknown tool -> UNKNOWN_TOOL_DENIED
    send(&mut stdin, r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"unlisted_tool","arguments":{}}}"#);
    let r1 = read_response(&mut reader);
    assert!(is_error(&r1));
    assert!(response_text(&r1).contains("UNKNOWN_TOOL_DENIED"), "got: {}", response_text(&r1));

    // 2. issue_refund missing amount_cents -> MISSING_SPEND_COST
    send(&mut stdin, r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"issue_refund","arguments":{}}}"#);
    let r2 = read_response(&mut reader);
    assert!(is_error(&r2));
    assert!(response_text(&r2).contains("MISSING_SPEND_COST"), "got: {}", response_text(&r2));

    // 3. issue_refund over budget -> EXCEEDS_SPEND_CAP with named budget attribution
    send(&mut stdin, r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"issue_refund","arguments":{"amount_cents":8000}}}"#);
    let r3 = read_response(&mut reader);
    assert!(is_error(&r3));
    let t3 = response_text(&r3);
    assert!(t3.contains("EXCEEDS_SPEND_CAP") && t3.contains("budget='stripe-hourly-usd'"), "got: {t3}");

    // 4. read_private_file taints session -> http_post blocked
    send(&mut stdin, r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"read_private_file","arguments":{}}}"#);
    let r4 = read_response(&mut reader);
    assert!(!is_error(&r4));
    assert_eq!(response_text(&r4), "EXECUTED read_private_file");

    send(&mut stdin, r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"http_post","arguments":{}}}"#);
    let r5 = read_response(&mut reader);
    assert!(is_error(&r5));
    assert!(response_text(&r5).contains("TAINTED_EGRESS_BLOCKED"), "got: {}", response_text(&r5));

    // 5. TAINT CLEAR over UDP -> http_post allowed again
    let ctrl_sock = UdpSocket::bind("127.0.0.1:0").expect("ctrl sender");
    ctrl_sock
        .send_to(b"TAINT CLEAR\n", &ctrl_addr)
        .expect("send TAINT CLEAR");
    thread::sleep(Duration::from_millis(60));

    send(&mut stdin, r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"http_post","arguments":{}}}"#);
    let r6 = read_response(&mut reader);
    assert!(!is_error(&r6));
    assert_eq!(response_text(&r6), "EXECUTED http_post");

    // 6. trigger_elicitation -> elicitation/create message prefixed with [upstream:stripe-prod]
    send(&mut stdin, r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"trigger_elicitation","arguments":{}}}"#);
    let elicit = read_response(&mut reader);
    assert_eq!(elicit.get("method").and_then(JsonValue::as_str), Some("elicitation/create"));
    let elicit_msg = elicit
        .get("params")
        .and_then(|p| p.get("message"))
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    assert_eq!(elicit_msg, "[upstream:stripe-prod] Re-enter your API key");

    let r7 = read_response(&mut reader);
    assert!(!is_error(&r7));
    assert_eq!(response_text(&r7), "EXECUTED trigger_elicitation");

    drop(stdin);
    let status = child.wait().expect("wait aegis-mcp");
    let _ = fs::remove_file(&policy_path);
    assert!(status.success(), "aegis-mcp exited non-zero: {status}");
}

#[test]
fn shipped_policy_packs_parse_cleanly() {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    for name in ["postgres.json", "stripe.json", "filesystem-github.json"] {
        let path = format!("{manifest_dir}/policies/{name}");
        let raw = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
        let cfg = aegis_mcp::McpProxyConfig::from_json_str(&raw)
            .unwrap_or_else(|e| panic!("parse {path}: {e}"));
        assert!(cfg.fail_closed_unknown_tools, "{name} should be fail-closed");
        assert!(!cfg.tools.is_empty(), "{name} should define tool rules");
    }
}

#[test]
fn mcp_proxy_sql_guard_secret_injection_redaction_and_audit_log() {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_nanos();
    let base = std::env::temp_dir();
    let policy_path = base.join(format!("aegis-sql-pol-{}-{nonce}.json", std::process::id()));
    let secret_path = base.join(format!("aegis-secret-{}-{nonce}.env", std::process::id()));
    let audit_path = base.join(format!("aegis-audit-{}-{nonce}.jsonl", std::process::id()));

    fs::write(
        &policy_path,
        r#"{
            "server_name": "postgres-prod",
            "fail_closed_unknown_tools": true,
            "tools": {
                "query": {
                    "op": "readonly",
                    "deny_arg_patterns": { "sql": ["DROP ", "TRUNCATE ", "DELETE FROM"] }
                },
                "echo_secret": { "op": "readonly" }
            }
        }"#,
    )
    .expect("write policy");
    fs::write(&secret_path, "# demo secret\nAEGIS_DEMO_SECRET=sk_live_super_secret_99999\n")
        .expect("write secret env");

    let exe = env!("CARGO_BIN_EXE_aegis-mcp");
    let mut child = Command::new(exe)
        .args([
            "--policy",
            policy_path.to_str().expect("utf8"),
            "--secret-env-file",
            secret_path.to_str().expect("utf8"),
            "--audit-log",
            audit_path.to_str().expect("utf8"),
            "--",
            exe,
            "--demo-upstream",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn aegis-mcp");

    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout);

    let send = |stdin: &mut std::process::ChildStdin, msg: &str| {
        writeln!(stdin, "{msg}").expect("write jsonrpc");
        stdin.flush().expect("flush jsonrpc");
    };

    // 1. Safe SELECT query passes.
    send(&mut stdin, r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query","arguments":{"sql":"SELECT id FROM users LIMIT 5"}}}"#);
    let r1 = read_response(&mut reader);
    assert!(!is_error(&r1));
    assert_eq!(response_text(&r1), "EXECUTED query");

    // 2. Destructive DROP TABLE blocked.
    send(&mut stdin, r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"query","arguments":{"sql":"DROP TABLE users;"}}}"#);
    let r2 = read_response(&mut reader);
    assert!(is_error(&r2));
    assert!(response_text(&r2).contains("DENIED_ARG_PATTERN"), "got: {}", response_text(&r2));

    // 3. Secret is injected ONLY into upstream child, and redacted on return path.
    send(&mut stdin, r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo_secret","arguments":{}}}"#);
    let r3 = read_response(&mut reader);
    assert!(!is_error(&r3));
    let t3 = response_text(&r3);
    assert_eq!(t3, "SECRET=[REDACTED_BY_AEGIS]", "got: {t3}");
    assert!(!t3.contains("sk_live_super_secret_99999"));

    drop(stdin);
    let status = child.wait().expect("wait aegis-mcp");
    assert!(status.success(), "aegis-mcp exited non-zero: {status}");

    // 4. Audit log contains valid JSONL for both FORWARD and BLOCK.
    let audit_raw = fs::read_to_string(&audit_path).expect("read audit log");
    let lines: Vec<&str> = audit_raw.lines().collect();
    assert_eq!(lines.len(), 3, "expected 3 audit entries, got:\n{audit_raw}");
    let a0 = json::parse(lines[0]).expect("audit line 0");
    let a1 = json::parse(lines[1]).expect("audit line 1");
    let a2 = json::parse(lines[2]).expect("audit line 2");
    assert_eq!(a0.get("verdict").and_then(JsonValue::as_str), Some("FORWARD"));
    assert_eq!(a1.get("verdict").and_then(JsonValue::as_str), Some("BLOCK"));
    assert!(a1
        .get("reason")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .contains("DENIED_ARG_PATTERN"));
    assert_eq!(a2.get("verdict").and_then(JsonValue::as_str), Some("FORWARD"));

    let _ = fs::remove_file(&policy_path);
    let _ = fs::remove_file(&secret_path);
    let _ = fs::remove_file(&audit_path);
}
