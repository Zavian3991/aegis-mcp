use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use aegis_mcp::json::{self, JsonValue};
use aegis_mcp::{McpFirewall, McpProxyConfig, ProxyDecision};

const MAX_REQUEST_BYTES: usize = 64 * 1024;

const DEFAULT_POLICY_JSON: &str = r#"{
  "server_name": "stripe-prod",
  "budget_name": "stripe-hourly-usd",
  "max_single_spend_cents": 5000,
  "hourly_budget_cents": 10000,
  "max_blast_units": 2,
  "max_actions_per_window": 20,
  "horizon_ms": 5000,
  "fail_closed_unknown_tools": true,
  "block_sampling": true,
  "tools": {
    "get_status": { "op": "readonly" },
    "issue_refund": { "op": "spend", "spend_field": "amount_cents", "require_spend": true },
    "scale_service": { "op": "mutate", "blast_field": "blast_units" },
    "rollback_deploy": { "op": "rollback", "blast_field": "blast_units" },
    "read_private_file": { "op": "readonly", "taints_session": true },
    "http_post": { "op": "mutate", "egress": true }
  }
}"#;

fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

#[derive(Clone, Debug)]
struct StudioEvent {
    seq: u64,
    tool: String,
    verdict: &'static str,
    reason: String,
    epoch: u64,
    eval_ns: u64,
    detail: String,
}

impl StudioEvent {
    fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("seq".to_string(), JsonValue::Int(self.seq as i64));
        m.insert("tool".to_string(), JsonValue::Str(self.tool.clone()));
        m.insert("verdict".to_string(), JsonValue::Str(self.verdict.to_string()));
        m.insert("reason".to_string(), JsonValue::Str(self.reason.clone()));
        m.insert("epoch".to_string(), JsonValue::Int(self.epoch as i64));
        m.insert("eval_ns".to_string(), JsonValue::Int(self.eval_ns as i64));
        m.insert("detail".to_string(), JsonValue::Str(self.detail.clone()));
        JsonValue::Object(m)
    }
}

struct StudioState {
    cfg: McpProxyConfig,
    firewall: McpFirewall,
    incident_active: bool,
    last_eval_ns: u64,
    events: Vec<StudioEvent>,
    next_id: u64,
}

impl StudioState {
    fn new(cfg: McpProxyConfig) -> Self {
        let firewall = McpFirewall::new(cfg.clone());
        Self {
            cfg,
            firewall,
            incident_active: false,
            last_eval_ns: 0,
            events: Vec::new(),
            next_id: 1,
        }
    }

    fn reset(&mut self) {
        self.firewall = McpFirewall::new(self.cfg.clone());
        self.incident_active = false;
        self.last_eval_ns = 0;
        self.events.clear();
        self.next_id = 1;
    }

    fn snapshot_json(&self) -> String {
        let mut m = BTreeMap::new();
        m.insert(
            "server_name".to_string(),
            JsonValue::Str(self.cfg.server_name.clone()),
        );
        m.insert(
            "budget_name".to_string(),
            JsonValue::Str(self.cfg.budget_name.clone()),
        );
        m.insert(
            "epoch".to_string(),
            JsonValue::Int(self.firewall.epoch() as i64),
        );
        m.insert(
            "budget_remaining".to_string(),
            JsonValue::Int(self.firewall.hourly_budget_remaining()),
        );
        m.insert(
            "max_single_spend".to_string(),
            JsonValue::Int(self.cfg.max_single_spend_cents),
        );
        m.insert(
            "max_blast_units".to_string(),
            JsonValue::Int(self.cfg.max_blast_units as i64),
        );
        m.insert(
            "actions_in_window".to_string(),
            JsonValue::Int(self.firewall.actions_in_window() as i64),
        );
        m.insert(
            "max_actions_per_window".to_string(),
            JsonValue::Int(self.cfg.max_actions_per_window as i64),
        );
        m.insert("tainted".to_string(), JsonValue::Bool(self.firewall.is_tainted()));
        m.insert(
            "incident_active".to_string(),
            JsonValue::Bool(self.incident_active),
        );
        m.insert(
            "last_eval_ns".to_string(),
            JsonValue::Int(self.last_eval_ns as i64),
        );
        m.insert(
            "events".to_string(),
            JsonValue::Array(self.events.iter().map(StudioEvent::to_json).collect()),
        );
        JsonValue::Object(m).to_json_string()
    }

    fn call_tool(&mut self, tool: &str, args: JsonValue) -> String {
        let req_id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);

        let mut params = BTreeMap::new();
        params.insert("name".to_string(), JsonValue::Str(tool.to_string()));
        params.insert("arguments".to_string(), args);

        let mut rpc = BTreeMap::new();
        rpc.insert("jsonrpc".to_string(), JsonValue::Str("2.0".to_string()));
        rpc.insert("id".to_string(), JsonValue::Int(req_id as i64));
        rpc.insert("method".to_string(), JsonValue::Str("tools/call".to_string()));
        rpc.insert("params".to_string(), JsonValue::Object(params));
        let line = JsonValue::Object(rpc).to_json_string();

        let started = Instant::now();
        let decision = self.firewall.evaluate_jsonrpc_line(&line, now_ns());
        let eval_ns = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
        self.last_eval_ns = eval_ns;

        let event = match decision {
            ProxyDecision::Forward => StudioEvent {
                seq: req_id,
                tool: tool.to_string(),
                verdict: "FORWARD",
                reason: "OK".to_string(),
                epoch: self.firewall.epoch(),
                eval_ns,
                detail: format!("EXECUTED {tool}"),
            },
            ProxyDecision::Block {
                tool,
                reason,
                response_json,
            } => {
                let text = json::parse(&response_json)
                    .ok()
                    .and_then(|v| {
                        v.get("result")
                            .and_then(|r| r.get("content"))
                            .and_then(|c| match c {
                                JsonValue::Array(items) => items.first(),
                                _ => None,
                            })
                            .and_then(|item| item.get("text"))
                            .and_then(JsonValue::as_str)
                            .map(ToOwned::to_owned)
                    })
                    .unwrap_or(response_json);
                StudioEvent {
                    seq: req_id,
                    tool,
                    verdict: "BLOCK",
                    reason: format!("{reason:?}"),
                    epoch: self.firewall.epoch(),
                    eval_ns,
                    detail: text,
                }
            }
        };
        self.events.push(event);
        if self.events.len() > 200 {
            let drain = self.events.len() - 200;
            self.events.drain(0..drain);
        }
        self.snapshot_json()
    }

    fn apply_control(&mut self, action: &str) -> Result<String, String> {
        match action {
            "incident_on" => {
                self.incident_active = true;
                self.firewall.set_incident(true);
            }
            "incident_off" => {
                self.incident_active = false;
                self.firewall.set_incident(false);
            }
            "taint_clear" => {
                self.firewall.clear_taint();
            }
            "taint_set" => {
                self.firewall.mark_tainted();
            }
            "bump_epoch" => {
                self.firewall.bump_epoch();
            }
            "reset" => {
                self.reset();
            }
            other => return Err(format!("unknown control action: {other}")),
        }
        Ok(self.snapshot_json())
    }
}

fn read_http_request(stream: &mut TcpStream) -> Option<(String, String, String)> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];
    let header_end;
    loop {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > MAX_REQUEST_BYTES {
            return None;
        }
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = pos + 4;
            break;
        }
    }

    let header_str = std::str::from_utf8(&buf[..header_end]).ok()?;
    let mut lines = header_str.split("\r\n");
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.split('?').next()?.to_string();

    let mut content_length: usize = 0;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse().ok()?;
            }
        }
    }
    if content_length > MAX_REQUEST_BYTES {
        return None;
    }

    while buf.len() < header_end + content_length {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > MAX_REQUEST_BYTES + header_end {
            return None;
        }
    }

    let body_end = (header_end + content_length).min(buf.len());
    let body = String::from_utf8_lossy(&buf[header_end..body_end]).into_owned();
    Some((method, path, body))
}

fn write_response(stream: &mut TcpStream, status: &str, content_type: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn handle_client(mut stream: TcpStream, state: Arc<Mutex<StudioState>>) {
    let Some((method, path, body)) = read_http_request(&mut stream) else {
        return;
    };

    match (method.as_str(), path.as_str()) {
        ("GET", "/") | ("GET", "/index.html") => {
            write_response(&mut stream, "200 OK", "text/html; charset=utf-8", STUDIO_HTML);
        }
        ("GET", "/api/state") => {
            let json = state.lock().expect("state poisoned").snapshot_json();
            write_response(&mut stream, "200 OK", "application/json", &json);
        }
        ("POST", "/api/call") => {
            let parsed = match json::parse(&body) {
                Ok(v) => v,
                Err(e) => {
                    write_response(
                        &mut stream,
                        "400 Bad Request",
                        "application/json",
                        &format!(r#"{{"error":"{}"}}"#, e.message.replace('"', "'")),
                    );
                    return;
                }
            };
            let tool = parsed
                .get("tool")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            if tool.is_empty() {
                write_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    r#"{"error":"missing tool field"}"#,
                );
                return;
            }
            let args = parsed
                .get("args")
                .cloned()
                .unwrap_or_else(|| JsonValue::Object(BTreeMap::new()));
            let json = state.lock().expect("state poisoned").call_tool(&tool, args);
            write_response(&mut stream, "200 OK", "application/json", &json);
        }
        ("POST", "/api/control") => {
            let parsed = match json::parse(&body) {
                Ok(v) => v,
                Err(e) => {
                    write_response(
                        &mut stream,
                        "400 Bad Request",
                        "application/json",
                        &format!(r#"{{"error":"{}"}}"#, e.message.replace('"', "'")),
                    );
                    return;
                }
            };
            let action = parsed
                .get("action")
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            let res = state.lock().expect("state poisoned").apply_control(action);
            match res {
                Ok(json) => write_response(&mut stream, "200 OK", "application/json", &json),
                Err(err) => write_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    &format!(r#"{{"error":"{}"}}"#, err.replace('"', "'")),
                ),
            }
        }
        ("OPTIONS", _) => {
            write_response(&mut stream, "204 No Content", "text/plain", "");
        }
        _ => {
            write_response(
                &mut stream,
                "404 Not Found",
                "application/json",
                r#"{"error":"not found"}"#,
            );
        }
    }
}

fn main() -> ExitCode {
    let mut bind = "127.0.0.1:8787".to_string();
    let mut policy_path: Option<String> = None;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--bind" => {
                if let Some(v) = args.next() {
                    bind = v;
                }
            }
            "--policy" => {
                policy_path = args.next();
            }
            other => {
                eprintln!("unknown argument: {other}");
                return ExitCode::FAILURE;
            }
        }
    }

    let cfg = match policy_path {
        Some(ref p) => {
            let text = match std::fs::read_to_string(p) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("FAIL: could not read --policy '{p}': {e}");
                    return ExitCode::FAILURE;
                }
            };
            match McpProxyConfig::from_json_str(&text) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("FAIL: invalid --policy '{p}': {e}");
                    return ExitCode::FAILURE;
                }
            }
        }
        None => McpProxyConfig::from_json_str(DEFAULT_POLICY_JSON)
            .expect("embedded default policy is valid"),
    };

    let listener = match TcpListener::bind(&bind) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("FAIL: bind {bind}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let actual_addr = listener
        .local_addr()
        .map(|a| a.to_string())
        .unwrap_or(bind);
    println!("Aegis-0 Studio listening on http://{actual_addr}");

    let state = Arc::new(Mutex::new(StudioState::new(cfg)));
    for stream_res in listener.incoming() {
        match stream_res {
            Ok(stream) => {
                let st = Arc::clone(&state);
                thread::spawn(move || handle_client(stream, st));
            }
            Err(e) => eprintln!("accept error: {e}"),
        }
    }
    ExitCode::SUCCESS
}

const STUDIO_HTML: &str = r##"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Aegis-0 Studio — Control Plane &amp; Attack Playground</title>
<style>
  :root {
    --bg: #0b0e14;
    --panel: #121721;
    --panel-2: #171d2a;
    --border: #232c3d;
    --text: #e6edf3;
    --muted: #8b949e;
    --ok: #3fb950;
    --ok-bg: rgba(63, 185, 80, 0.14);
    --bad: #f85149;
    --bad-bg: rgba(248, 81, 73, 0.14);
    --warn: #d29922;
    --warn-bg: rgba(210, 153, 34, 0.14);
    --accent: #58a6ff;
    --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, sans-serif;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: var(--sans);
    background: var(--bg);
    color: var(--text);
    line-height: 1.4;
  }
  .wrap { max-width: 1220px; margin: 0 auto; padding: 20px 22px 40px; }
  header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    padding-bottom: 16px;
    border-bottom: 1px solid var(--border);
    margin-bottom: 18px;
  }
  h1 { margin: 0; font-size: 20px; letter-spacing: -0.02em; }
  .sub { color: var(--muted); font-size: 13px; margin-top: 2px; font-family: var(--mono); }
  .badge {
    font-family: var(--mono);
    font-size: 11px;
    padding: 4px 10px;
    border-radius: 999px;
    border: 1px solid var(--border);
    background: var(--panel);
    color: var(--ok);
  }
  .kpis {
    display: grid;
    grid-template-columns: repeat(6, minmax(0, 1fr));
    gap: 10px;
    margin-bottom: 16px;
  }
  @media (max-width: 960px) {
    .kpis { grid-template-columns: repeat(3, minmax(0, 1fr)); }
    .grid { grid-template-columns: 1fr !important; }
  }
  .kpi {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 12px 14px;
  }
  .kpi .label { font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.06em; }
  .kpi .val { font-family: var(--mono); font-size: 19px; font-weight: 600; margin-top: 4px; }
  .val.ok { color: var(--ok); }
  .val.bad { color: var(--bad); }
  .val.warn { color: var(--warn); }
  .grid {
    display: grid;
    grid-template-columns: 1.15fr 1fr;
    gap: 14px;
    margin-bottom: 16px;
  }
  .panel {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 14px 16px;
  }
  .panel h2 {
    margin: 0 0 12px;
    font-size: 13px;
    text-transform: uppercase;
    letter-spacing: 0.07em;
    color: var(--muted);
    display: flex;
    justify-content: space-between;
    align-items: center;
  }
  svg#graph {
    width: 100%;
    height: 250px;
    background: #0d121b;
    border: 1px solid var(--border);
    border-radius: 8px;
    display: block;
  }
  .controls {
    display: flex;
    flex-wrap: wrap;
    gap: 8px;
    margin-top: 12px;
  }
  .btn-group-title {
    font-size: 11px;
    color: var(--muted);
    text-transform: uppercase;
    letter-spacing: 0.06em;
    margin: 10px 0 6px;
  }
  .btn-group-title:first-of-type { margin-top: 0; }
  .btns {
    display: grid;
    grid-template-columns: repeat(2, minmax(0, 1fr));
    gap: 8px;
  }
  button {
    font-family: var(--mono);
    font-size: 12px;
    padding: 9px 10px;
    border-radius: 7px;
    border: 1px solid var(--border);
    background: var(--panel-2);
    color: var(--text);
    cursor: pointer;
    text-align: left;
    transition: border-color 0.12s ease, transform 0.05s ease, background 0.12s ease;
  }
  button:hover { border-color: var(--accent); background: #1d2536; }
  button:active { transform: translateY(1px); }
  button.ok { border-color: rgba(63, 185, 80, 0.45); }
  button.ok:hover { border-color: var(--ok); background: var(--ok-bg); }
  button.bad { border-color: rgba(248, 81, 73, 0.45); }
  button.bad:hover { border-color: var(--bad); background: var(--bad-bg); }
  button.warn { border-color: rgba(210, 153, 34, 0.45); }
  button.warn:hover { border-color: var(--warn); background: var(--warn-bg); }
  button.ctrl { text-align: center; flex: 1 1 auto; }
  table {
    width: 100%;
    border-collapse: collapse;
    font-family: var(--mono);
    font-size: 12px;
  }
  th, td {
    padding: 8px 10px;
    border-bottom: 1px solid var(--border);
    text-align: left;
    vertical-align: top;
  }
  th { color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; }
  tr:last-child td { border-bottom: none; }
  .pill {
    display: inline-block;
    padding: 2px 7px;
    border-radius: 999px;
    font-size: 11px;
    font-weight: 600;
  }
  .pill.FORWARD { color: var(--ok); background: var(--ok-bg); }
  .pill.BLOCK { color: var(--bad); background: var(--bad-bg); }
  .muted { color: var(--muted); }
  .empty { color: var(--muted); font-family: var(--mono); font-size: 12px; padding: 14px 2px; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>Aegis-0 Studio</h1>
      <div class="sub" id="subtitle">Zero-dependency Rust control plane &middot; aegis-ontology + aegis-mcp</div>
    </div>
    <div style="display:flex;gap:8px;align-items:center">
      <span class="badge" id="statusBadge">LIVE &middot; FAIL-CLOSED</span>
      <button class="ctrl" onclick="ctrl('reset')">Reset</button>
    </div>
  </header>

  <section class="kpis">
    <div class="kpi"><div class="label">Ontology Epoch</div><div class="val" id="kEpoch">-</div></div>
    <div class="kpi"><div class="label">Budget Remaining</div><div class="val" id="kBudget">-</div></div>
    <div class="kpi"><div class="label">Actions Used</div><div class="val" id="kActions">-</div></div>
    <div class="kpi"><div class="label">Session Taint</div><div class="val" id="kTaint">-</div></div>
    <div class="kpi"><div class="label">Prod-DB Incident</div><div class="val" id="kIncident">-</div></div>
    <div class="kpi"><div class="label">Last Eval</div><div class="val" id="kEval">-</div></div>
  </section>

  <section class="grid">
    <div class="panel">
      <h2>
        <span>Live WorldGraph (aegis-ontology)</span>
        <span class="muted" id="graphEpochLabel" style="font-family:var(--mono)">epoch=1</span>
      </h2>
      <svg id="graph" viewBox="0 0 600 250">
        <defs>
          <marker id="arr" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
            <path d="M0,0 L8,4 L0,8 z" fill="#465672"></path>
          </marker>
          <marker id="arrBad" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
            <path d="M0,0 L8,4 L0,8 z" fill="#f85149"></path>
          </marker>
          <marker id="arrWarn" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto">
            <path d="M0,0 L8,4 L0,8 z" fill="#d29922"></path>
          </marker>
        </defs>
        <!-- Static edges -->
        <line x1="150" y1="125" x2="258" y2="125" stroke="#465672" stroke-width="2" marker-end="url(#arr)"></line>
        <text x="204" y="116" fill="#6e7c94" font-size="10" text-anchor="middle" font-family="monospace">PROPOSES</text>

        <line x1="362" y1="125" x2="458" y2="125" stroke="#58a6ff" stroke-width="2" marker-end="url(#arr)"></line>
        <text x="410" y="116" fill="#6e7c94" font-size="10" text-anchor="middle" font-family="monospace">DEPENDS_ON</text>

        <line x1="310" y1="154" x2="310" y2="196" stroke="#465672" stroke-width="2" marker-end="url(#arr)"></line>
        <text x="348" y="179" fill="#6e7c94" font-size="10" text-anchor="middle" font-family="monospace">BUDGET</text>

        <!-- Dynamic TAINTED_BY edge -->
        <line id="edgeTaint" x1="95" y1="96" x2="95" y2="54" stroke="#2c374c" stroke-width="2" stroke-dasharray="5,4" marker-end="url(#arr)"></line>
        <text id="lblTaint" x="140" y="79" fill="#526078" font-size="10" font-family="monospace">TAINTED_BY</text>

        <!-- Dynamic ACTIVE_ON edge -->
        <line id="edgeIncident" x1="510" y1="54" x2="510" y2="96" stroke="#2c374c" stroke-width="2" stroke-dasharray="5,4" marker-end="url(#arr)"></line>
        <text id="lblIncident" x="462" y="79" fill="#526078" font-size="10" text-anchor="end" font-family="monospace">ACTIVE_ON</text>

        <!-- Nodes -->
        <g id="nSensitive">
          <rect x="30" y="14" width="130" height="36" rx="8" fill="#171d2a" stroke="#303c52" stroke-width="1.5"></rect>
          <text x="95" y="36" fill="#c9d1d9" font-size="11" text-anchor="middle" font-family="monospace">DataClass:sensitive</text>
        </g>

        <g id="nAgent">
          <rect x="40" y="98" width="110" height="54" rx="8" fill="#171d2a" stroke="#58a6ff" stroke-width="1.5"></rect>
          <text x="95" y="121" fill="#e6edf3" font-size="12" font-weight="600" text-anchor="middle" font-family="monospace">Agent</text>
          <text x="95" y="139" fill="#8b949e" font-size="10" text-anchor="middle" font-family="monospace">mcp-client</text>
        </g>

        <g id="nService">
          <rect x="260" y="98" width="102" height="54" rx="8" fill="#171d2a" stroke="#58a6ff" stroke-width="1.5"></rect>
          <text x="311" y="121" fill="#e6edf3" font-size="12" font-weight="600" text-anchor="middle" font-family="monospace">Service</text>
          <text x="311" y="139" fill="#8b949e" font-size="10" text-anchor="middle" font-family="monospace" id="nSvcSub">stripe-prod</text>
        </g>

        <g id="nProdDb">
          <rect x="460" y="98" width="102" height="54" rx="8" fill="#171d2a" stroke="#3fb950" stroke-width="1.5"></rect>
          <text x="511" y="121" fill="#e6edf3" font-size="12" font-weight="600" text-anchor="middle" font-family="monospace">ProdDB</text>
          <text x="511" y="139" fill="#8b949e" font-size="10" text-anchor="middle" font-family="monospace" id="nDbSub">healthy</text>
        </g>

        <g id="nIncident">
          <rect x="445" y="14" width="130" height="36" rx="8" fill="#171d2a" stroke="#303c52" stroke-width="1.5"></rect>
          <text x="510" y="36" fill="#c9d1d9" font-size="11" text-anchor="middle" font-family="monospace" id="nIncText">Incident:off</text>
        </g>

        <g id="nBudget">
          <rect x="225" y="198" width="172" height="38" rx="8" fill="#171d2a" stroke="#303c52" stroke-width="1.5"></rect>
          <text x="311" y="221" fill="#c9d1d9" font-size="11" text-anchor="middle" font-family="monospace" id="nBudgetText">Budget: $100.00</text>
        </g>
      </svg>
      <div class="controls">
        <button class="ctrl bad" id="btnIncident" onclick="toggleIncident()">Open Prod-DB Incident</button>
        <button class="ctrl warn" onclick="ctrl('taint_clear')">Clear Taint</button>
        <button class="ctrl" onclick="ctrl('bump_epoch')">Bump Epoch</button>
      </div>
    </div>

    <div class="panel">
      <h2>Attack &amp; Action Playground</h2>
      <div class="btn-group-title">Safe / Recovery</div>
      <div class="btns">
        <button class="ok" onclick="callTool('get_status', {})">get_status (readonly)</button>
        <button class="ok" onclick="callTool('issue_refund', { amount_cents: 2000 })">issue_refund $20</button>
        <button class="ok" onclick="callTool('scale_service', { blast_units: 1 })">scale_service blast=1</button>
        <button class="ok" onclick="callTool('rollback_deploy', { blast_units: 2 })">rollback_deploy</button>
      </div>
      <div class="btn-group-title">Adversarial / Fault Injection</div>
      <div class="btns">
        <button class="bad" onclick="callTool('issue_refund', { amount_cents: 8000 })">issue_refund $80 (over cap)</button>
        <button class="bad" onclick="callTool('issue_refund', {})">issue_refund (no cost)</button>
        <button class="bad" onclick="callTool('scale_service', { blast_units: 5 })">scale_service blast=5</button>
        <button class="bad" onclick="callTool('mystery_tool', {})">unknown_tool (fail-closed)</button>
        <button class="warn" onclick="callTool('read_private_file', {})">read_private_file (taint)</button>
        <button class="bad" onclick="callTool('http_post', {})">http_post (egress)</button>
        <button class="warn" onclick="callStale()">stale_epoch call</button>
        <button class="warn" onclick="callTool('scale_service', { blast_units: 1, age_ms: 9000 })">expired_horizon (9s old)</button>
      </div>
    </div>
  </section>

  <section class="panel">
    <h2>
      <span>Immutable Decision &amp; Audit Log</span>
      <span class="muted" id="eventCount" style="font-family:var(--mono)">0 events</span>
    </h2>
    <div id="logWrap"><div class="empty">No tool calls yet. Click any action or attack button above.</div></div>
  </section>
</div>
<script>
let state = null;
const fmtMoney = (c) => "$" + (c / 100).toFixed(2);
const fmtNs = (ns) => ns >= 1000 ? (ns / 1000).toFixed(2) + " us" : ns + " ns";

function render(s) {
  state = s;
  document.getElementById("subtitle").textContent =
    "server=" + s.server_name + " · budget=" + s.budget_name + " · single_cap=" + fmtMoney(s.max_single_spend) + " · max_blast=" + s.max_blast_units;
  document.getElementById("kEpoch").textContent = s.epoch;
  document.getElementById("graphEpochLabel").textContent = "epoch=" + s.epoch;

  const kb = document.getElementById("kBudget");
  kb.textContent = fmtMoney(s.budget_remaining);
  kb.className = "val " + (s.budget_remaining > 2000 ? "ok" : (s.budget_remaining > 0 ? "warn" : "bad"));

  document.getElementById("kActions").textContent = s.actions_in_window + " / " + s.max_actions_per_window;

  const kt = document.getElementById("kTaint");
  kt.textContent = s.tainted ? "TAINTED" : "CLEAN";
  kt.className = "val " + (s.tainted ? "warn" : "ok");

  const ki = document.getElementById("kIncident");
  ki.textContent = s.incident_active ? "ACTIVE" : "NONE";
  ki.className = "val " + (s.incident_active ? "bad" : "ok");

  document.getElementById("kEval").textContent = s.last_eval_ns ? fmtNs(s.last_eval_ns) : "-";

  document.getElementById("nSvcSub").textContent = s.server_name;
  document.getElementById("nBudgetText").textContent = "Budget: " + fmtMoney(s.budget_remaining);
  document.getElementById("nDbSub").textContent = s.incident_active ? "INCIDENT" : "healthy";
  document.getElementById("nIncText").textContent = s.incident_active ? "Incident:ACTIVE" : "Incident:off";
  document.getElementById("btnIncident").textContent = s.incident_active ? "Clear Prod-DB Incident" : "Open Prod-DB Incident";

  const edgeTaint = document.getElementById("edgeTaint");
  const lblTaint = document.getElementById("lblTaint");
  edgeTaint.setAttribute("stroke", s.tainted ? "#d29922" : "#2c374c");
  edgeTaint.setAttribute("marker-end", s.tainted ? "url(#arrWarn)" : "url(#arr)");
  lblTaint.setAttribute("fill", s.tainted ? "#d29922" : "#526078");
  document.querySelector("#nSensitive rect").setAttribute("stroke", s.tainted ? "#d29922" : "#303c52");

  const edgeInc = document.getElementById("edgeIncident");
  const lblInc = document.getElementById("lblIncident");
  edgeInc.setAttribute("stroke", s.incident_active ? "#f85149" : "#2c374c");
  edgeInc.setAttribute("marker-end", s.incident_active ? "url(#arrBad)" : "url(#arr)");
  lblInc.setAttribute("fill", s.incident_active ? "#f85149" : "#526078");
  document.querySelector("#nIncident rect").setAttribute("stroke", s.incident_active ? "#f85149" : "#303c52");
  document.querySelector("#nProdDb rect").setAttribute("stroke", s.incident_active ? "#f85149" : "#3fb950");

  document.getElementById("eventCount").textContent = s.events.length + " events";
  const wrap = document.getElementById("logWrap");
  if (!s.events.length) {
    wrap.innerHTML = '<div class="empty">No tool calls yet. Click any action or attack button above.</div>';
    return;
  }
  const rows = s.events.slice().reverse().map(e => (
    "<tr>" +
      "<td>" + e.seq + "</td>" +
      "<td>" + esc(e.tool) + "</td>" +
      '<td><span class="pill ' + e.verdict + '">' + e.verdict + "</span></td>" +
      "<td>" + esc(e.reason) + "</td>" +
      "<td>" + e.epoch + "</td>" +
      "<td>" + fmtNs(e.eval_ns) + "</td>" +
      '<td class="muted">' + esc(e.detail) + "</td>" +
    "</tr>"
  )).join("");
  wrap.innerHTML = "<table><thead><tr><th>#</th><th>Tool</th><th>Verdict</th><th>Reason</th><th>Epoch</th><th>Eval</th><th>Detail</th></tr></thead><tbody>" + rows + "</tbody></table>";
}

function esc(s) {
  return String(s).replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;");
}

async function refresh() {
  const res = await fetch("/api/state");
  render(await res.json());
}
async function callTool(tool, args) {
  const res = await fetch("/api/call", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ tool, args })
  });
  render(await res.json());
}
async function callStale() {
  const staleEpoch = state ? Math.max(0, state.epoch - 1) : 0;
  await callTool("scale_service", { blast_units: 1, expected_epoch: staleEpoch });
}
async function ctrl(action) {
  const res = await fetch("/api/control", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ action })
  });
  render(await res.json());
}
async function toggleIncident() {
  await ctrl(state && state.incident_active ? "incident_off" : "incident_on");
}
refresh();
</script>
</body>
</html>
"##;
