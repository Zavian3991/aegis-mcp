pub mod json;

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use aegis_core::firewall::{RejectReason, Tag};
use aegis_core::wiring::CommandSource;
use aegis_ontology::cartridges::{
    AgentAction, AgentBlastCartridge, AgentBlastPolicy, LINK_ACTIVE_ON, LINK_DEPENDS_ON,
    OBJ_BUDGET, OBJ_INCIDENT, OBJ_SERVICE, OP_DELETE, OP_MUTATE, OP_READONLY, OP_ROLLBACK,
    OP_SPEND,
};
use aegis_ontology::{
    ActionKind, ActionProposal, LinkKind, Object, ObjectId, ObjectKind, OntologyRuntime,
    PropValue, WorldGraph,
};

use crate::json::JsonValue;

/// Folder-level hard locks loaded from `.aegis.rune` files along a path's ancestors.
/// Wards compose monotonically (a child folder can only tighten, never weaken, a parent ward).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct FolderWards {
    pub deny: bool,
    pub readonly: bool,
    pub taint: bool,
}

impl FolderWards {
    pub fn union(&mut self, other: Self) {
        self.deny |= other.deny;
        self.readonly |= other.readonly;
        self.taint |= other.taint;
    }
}

pub fn parse_rune_file(text: &str) -> FolderWards {
    let mut wards = FolderWards::default();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let upper = line.to_ascii_uppercase();
        let norm: String = upper.chars().filter(|c| !c.is_whitespace()).collect();
        match norm.as_str() {
            "WARD:DENY" => wards.deny = true,
            "WARD:READONLY" => wards.readonly = true,
            "WARD:TAINT" | "WARD:NO_EGRESS" => wards.taint = true,
            _ => {}
        }
    }
    wards
}

pub fn resolve_folder_wards(path_str: &str) -> FolderWards {
    let mut wards = FolderWards::default();
    let path = Path::new(path_str);
    let mut cur = if path.is_dir() {
        Some(path)
    } else {
        path.parent()
    };
    for _ in 0..8 {
        let Some(dir) = cur else { break };
        if dir.as_os_str().is_empty() {
            break;
        }
        let rune_path = dir.join(".aegis.rune");
        if let Ok(text) = fs::read_to_string(&rune_path) {
            wards.union(parse_rune_file(&text));
        }
        cur = dir.parent();
    }
    wards
}

pub const OBJ_AGENT: ObjectKind = ObjectKind("Agent");
pub const OBJ_DATA_CLASS: ObjectKind = ObjectKind("DataClass");
pub const LINK_TAINTED_BY: LinkKind = LinkKind("TAINTED_BY");

const ID_SERVICE: ObjectId = ObjectId(1);
const ID_PROD_DB: ObjectId = ObjectId(2);
const ID_BUDGET: ObjectId = ObjectId(3);
const ID_INCIDENT: ObjectId = ObjectId(4);
const ID_SENSITIVE_DATA: ObjectId = ObjectId(5);
const ID_AGENT: ObjectId = ObjectId(100);

const REDACTED_MARKER: &str = "[REDACTED_BY_AEGIS]";

fn parse_string_map(v: &JsonValue, field: &str) -> Result<BTreeMap<String, Vec<String>>, String> {
    let mut out = BTreeMap::new();
    let Some(raw) = v.get(field) else {
        return Ok(out);
    };
    match raw {
        JsonValue::Null => Ok(out),
        JsonValue::Object(map) => {
            for (k, arr_val) in map {
                let JsonValue::Array(items) = arr_val else {
                    return Err(format!("field '{field}.{k}': expected array of strings"));
                };
                let mut patterns = Vec::with_capacity(items.len());
                for item in items {
                    let Some(s) = item.as_str() else {
                        return Err(format!("field '{field}.{k}': expected string item"));
                    };
                    patterns.push(s.to_string());
                }
                out.insert(k.clone(), patterns);
            }
            Ok(out)
        }
        _ => Err(format!("field '{field}': expected object")),
    }
}

/// Declarative rule mapping an MCP tool name and argument fields to Aegis-0 checks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolRule {
    pub op_kind: u32,
    pub spend_field: Option<String>,
    pub blast_field: Option<String>,
    /// When `true`, blocks fail-closed (`MISSING_SPEND_COST`) if the spend argument is absent or null.
    pub require_spend: bool,
    /// When `true`, an accepted call unconditionally attaches a `TAINTED_BY` link to the agent session.
    pub taints_session: bool,
    /// When `true`, blocks the call (`TAINTED_EGRESS_BLOCKED`) while the session is tainted.
    pub egress: bool,
    /// Case-insensitive substring patterns that block a call (`DENIED_ARG_PATTERN`).
    pub deny_arg_patterns: BTreeMap<String, Vec<String>>,
    /// Required path/string prefixes for named arguments (`ARG_PREFIX_DENIED`); rejects `..` traversal.
    pub allow_arg_prefixes: BTreeMap<String, Vec<String>>,
    /// Case-insensitive patterns that conditionally taint the session on `Accepted`.
    pub taint_arg_patterns: BTreeMap<String, Vec<String>>,
}

impl ToolRule {
    fn from_json(name: &str, v: &JsonValue) -> Result<Self, String> {
        let op_str = v
            .get("op")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| format!("tool '{name}': missing string field 'op'"))?;
        let op_kind = match op_str {
            "readonly" => OP_READONLY,
            "rollback" => OP_ROLLBACK,
            "mutate" => OP_MUTATE,
            "spend" => OP_SPEND,
            "delete" => OP_DELETE,
            other => {
                return Err(format!(
                    "tool '{name}': invalid op '{other}' (expected readonly|rollback|mutate|spend|delete)"
                ));
            }
        };
        Ok(Self {
            op_kind,
            spend_field: v
                .get("spend_field")
                .and_then(JsonValue::as_str)
                .map(ToOwned::to_owned),
            blast_field: v
                .get("blast_field")
                .and_then(JsonValue::as_str)
                .map(ToOwned::to_owned),
            require_spend: v
                .get("require_spend")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false),
            taints_session: v
                .get("taints_session")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false),
            egress: v
                .get("egress")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false),
            deny_arg_patterns: parse_string_map(v, "deny_arg_patterns")
                .map_err(|e| format!("tool '{name}': {e}"))?,
            allow_arg_prefixes: parse_string_map(v, "allow_arg_prefixes")
                .map_err(|e| format!("tool '{name}': {e}"))?,
            taint_arg_patterns: parse_string_map(v, "taint_arg_patterns")
                .map_err(|e| format!("tool '{name}': {e}"))?,
        })
    }
}

/// Configuration for the `aegis-mcp` blast-radius firewall.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct McpProxyConfig {
    pub server_name: String,
    pub budget_name: String,
    pub max_single_spend_cents: i64,
    pub hourly_budget_cents: i64,
    pub max_blast_units: u32,
    pub max_actions_per_window: u32,
    pub horizon_ns: u64,
    /// When `true`, any `tools/call` not explicitly listed in `tools` is rejected fail-closed.
    pub fail_closed_unknown_tools: bool,
    /// When `true`, blocks server-initiated `sampling/createMessage` requests on the return path.
    pub block_sampling: bool,
    pub tools: BTreeMap<String, ToolRule>,
}

impl Default for McpProxyConfig {
    fn default() -> Self {
        Self {
            server_name: "upstream".to_string(),
            budget_name: "default-hourly-budget".to_string(),
            max_single_spend_cents: 5_000,
            hourly_budget_cents: 20_000,
            max_blast_units: 2,
            max_actions_per_window: 20,
            horizon_ns: 5_000_000_000, // 5 seconds
            fail_closed_unknown_tools: false,
            block_sampling: true,
            tools: BTreeMap::new(),
        }
    }
}

impl McpProxyConfig {
    /// Parses a declarative JSON policy file into `McpProxyConfig`.
    pub fn from_json_str(input: &str) -> Result<Self, String> {
        let root = json::parse(input).map_err(|e| e.to_string())?;
        let mut cfg = Self::default();

        if let Some(s) = root.get("server_name").and_then(JsonValue::as_str) {
            cfg.server_name = s.to_string();
        }
        if let Some(s) = root.get("budget_name").and_then(JsonValue::as_str) {
            cfg.budget_name = s.to_string();
        }
        if let Some(v) = root
            .get("max_single_spend_cents")
            .and_then(JsonValue::as_i64)
        {
            cfg.max_single_spend_cents = v;
        }
        if let Some(v) = root.get("hourly_budget_cents").and_then(JsonValue::as_i64) {
            cfg.hourly_budget_cents = v;
        }
        if let Some(v) = root.get("max_blast_units").and_then(JsonValue::as_u64) {
            cfg.max_blast_units = u32::try_from(v).unwrap_or(u32::MAX);
        }
        if let Some(v) = root
            .get("max_actions_per_window")
            .and_then(JsonValue::as_u64)
        {
            cfg.max_actions_per_window = u32::try_from(v).unwrap_or(u32::MAX);
        }
        if let Some(ms) = root.get("horizon_ms").and_then(JsonValue::as_u64) {
            cfg.horizon_ns = ms.saturating_mul(1_000_000);
        } else if let Some(ns) = root.get("horizon_ns").and_then(JsonValue::as_u64) {
            cfg.horizon_ns = ns;
        }
        if let Some(b) = root
            .get("fail_closed_unknown_tools")
            .and_then(JsonValue::as_bool)
        {
            cfg.fail_closed_unknown_tools = b;
        }
        if let Some(b) = root.get("block_sampling").and_then(JsonValue::as_bool) {
            cfg.block_sampling = b;
        }
        if let Some(JsonValue::Object(map)) = root.get("tools") {
            for (name, rule_val) in map {
                cfg.tools
                    .insert(name.clone(), ToolRule::from_json(name, rule_val)?);
            }
        }
        Ok(cfg)
    }
}

/// Result of evaluating a single incoming client-to-server JSON-RPC line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProxyDecision {
    /// Forward the original line unchanged to the upstream MCP server.
    Forward,
    /// Block the call and reply directly to the client with `response_json`.
    Block {
        tool: String,
        reason: RejectReason,
        response_json: String,
    },
}

/// Result of inspecting a single upstream server-to-client JSON-RPC line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpstreamDecision {
    Forward(String),
    DropBlocked { reason: &'static str },
}

/// Heuristic fallback classifier used when a tool has no explicit `ToolRule`.
pub fn classify_tool(name: &str, args: Option<&JsonValue>, seq: u32) -> AgentAction {
    let lower = name.to_ascii_lowercase();
    let spend_cents = args
        .and_then(|a| a.get("spend_cents").or_else(|| a.get("amount_cents")))
        .and_then(JsonValue::as_i64)
        .unwrap_or(0);
    let blast_units = args
        .and_then(|a| a.get("blast_units"))
        .and_then(JsonValue::as_u64)
        .map(|v| u32::try_from(v).unwrap_or(u32::MAX));

    if lower.starts_with("get_")
        || lower.starts_with("list_")
        || lower.starts_with("read_")
        || lower.starts_with("describe_")
        || lower.starts_with("search_")
        || lower.contains("status")
    {
        return AgentAction::readonly(seq);
    }

    if lower.contains("rollback") || lower.contains("revert") {
        return AgentAction::rollback(blast_units.unwrap_or(1), seq);
    }

    if lower.contains("delete")
        || lower.contains("drop")
        || lower.contains("destroy")
        || lower.contains("purge")
    {
        return AgentAction {
            op_kind: OP_DELETE,
            blast_units: blast_units.unwrap_or(1),
            spend_cents,
            seq,
            _pad: 0,
        };
    }

    if lower.contains("refund")
        || lower.contains("pay")
        || lower.contains("transfer")
        || lower.contains("charge")
        || lower.contains("spend")
    {
        return AgentAction {
            op_kind: OP_SPEND,
            blast_units: blast_units.unwrap_or(1),
            spend_cents,
            seq,
            _pad: 0,
        };
    }

    AgentAction {
        op_kind: OP_MUTATE,
        blast_units: blast_units.unwrap_or(1),
        spend_cents,
        seq,
        _pad: 0,
    }
}

fn format_block_response(
    id: &JsonValue,
    tool: &str,
    reason: RejectReason,
    budget_name: &str,
    remaining_cents: i64,
    single_cap_cents: i64,
) -> String {
    let message = match reason {
        RejectReason::InvariantViolation("EXCEEDS_SPEND_CAP") => format!(
            "AEGIS-0 BLOCKED tool '{tool}': {reason:?} (budget='{budget_name}' remaining={remaining_cents}c single_cap={single_cap_cents}c)"
        ),
        _ => format!("AEGIS-0 BLOCKED tool '{tool}': {reason:?}"),
    };

    let mut text_obj = BTreeMap::new();
    text_obj.insert("type".to_string(), JsonValue::Str("text".to_string()));
    text_obj.insert("text".to_string(), JsonValue::Str(message));

    let mut result = BTreeMap::new();
    result.insert("isError".to_string(), JsonValue::Bool(true));
    result.insert(
        "content".to_string(),
        JsonValue::Array(vec![JsonValue::Object(text_obj)]),
    );

    let mut resp = BTreeMap::new();
    resp.insert("jsonrpc".to_string(), JsonValue::Str("2.0".to_string()));
    resp.insert("id".to_string(), id.clone());
    resp.insert("result".to_string(), JsonValue::Object(result));
    JsonValue::Object(resp).to_json_string()
}

/// Stateful blast-radius firewall wrapping `OntologyRuntime<AgentBlastCartridge>`.
pub struct McpFirewall {
    cfg: McpProxyConfig,
    runtime: OntologyRuntime<AgentBlastCartridge>,
    next_seq: u32,
    hourly_budget_remaining: i64,
    actions_in_window: u32,
    incident_linked: bool,
    pre_gate_blocks: usize,
    redacted_secrets: Vec<String>,
}

impl McpFirewall {
    pub fn new(cfg: McpProxyConfig) -> Self {
        let mut graph = WorldGraph::new();
        graph.upsert_object(
            Object::new(ID_SERVICE, OBJ_SERVICE, cfg.server_name.clone())
                .with_prop("max_blast_units", PropValue::Uint(cfg.max_blast_units as u64))
                .with_prop("actions_in_window", PropValue::Uint(0))
                .with_prop(
                    "max_actions_per_window",
                    PropValue::Uint(cfg.max_actions_per_window as u64),
                ),
            false,
        );
        graph.upsert_object(Object::new(ID_PROD_DB, OBJ_SERVICE, "prod-db"), false);
        graph.upsert_object(
            Object::new(ID_BUDGET, OBJ_BUDGET, cfg.budget_name.clone())
                .with_prop(
                    "max_single_spend_cents",
                    PropValue::Int(cfg.max_single_spend_cents),
                )
                .with_prop(
                    "hourly_spend_remaining_cents",
                    PropValue::Int(cfg.hourly_budget_cents),
                ),
            false,
        );
        graph.upsert_object(
            Object::new(ID_INCIDENT, OBJ_INCIDENT, "prod-incident")
                .with_prop("active", PropValue::Bool(false)),
            false,
        );
        graph.upsert_object(
            Object::new(ID_SENSITIVE_DATA, OBJ_DATA_CLASS, "sensitive"),
            false,
        );
        graph.upsert_object(Object::new(ID_AGENT, OBJ_AGENT, "mcp-client"), false);
        graph.add_link(ID_SERVICE, ID_PROD_DB, LINK_DEPENDS_ON, 1, false);

        let compiler = AgentBlastCartridge::new(ID_SERVICE, ID_BUDGET);
        let hourly_budget_remaining = cfg.hourly_budget_cents;
        Self {
            cfg,
            runtime: OntologyRuntime::new(graph, compiler, AgentBlastPolicy),
            next_seq: 0,
            hourly_budget_remaining,
            actions_in_window: 0,
            incident_linked: false,
            pre_gate_blocks: 0,
            redacted_secrets: Vec::new(),
        }
    }

    /// Registers a secret string to scrub from upstream server-to-client responses.
    /// Values shorter than 6 characters are ignored to avoid false-positive redaction.
    pub fn add_redacted_secret(&mut self, secret: String) {
        if secret.len() >= 6 && !self.redacted_secrets.contains(&secret) {
            self.redacted_secrets.push(secret);
        }
    }

    pub fn epoch(&self) -> u64 {
        self.runtime.graph.epoch()
    }

    pub fn audit_count(&self) -> usize {
        self.runtime.audit_log().len() + self.pre_gate_blocks
    }

    pub fn hourly_budget_remaining(&self) -> i64 {
        self.hourly_budget_remaining
    }

    pub fn actions_in_window(&self) -> u32 {
        self.actions_in_window
    }

    pub fn is_tainted(&self) -> bool {
        self.runtime
            .graph
            .links_from(ID_AGENT)
            .any(|l| l.kind == LINK_TAINTED_BY && l.to == ID_SENSITIVE_DATA)
    }

    pub fn mark_tainted(&mut self) {
        if !self.is_tainted() {
            self.runtime
                .graph
                .add_link(ID_AGENT, ID_SENSITIVE_DATA, LINK_TAINTED_BY, 1, true);
        }
    }

    pub fn clear_taint(&mut self) {
        self.runtime
            .graph
            .remove_links(ID_AGENT, ID_SENSITIVE_DATA, LINK_TAINTED_BY, true);
    }

    pub fn bump_epoch(&mut self) -> u64 {
        self.runtime.graph.bump_epoch()
    }

    pub fn set_hourly_budget(&mut self, cents: i64) {
        self.hourly_budget_remaining = cents.max(0);
        self.runtime.graph.set_prop(
            ID_BUDGET,
            "hourly_spend_remaining_cents",
            PropValue::Int(self.hourly_budget_remaining),
            true,
        );
    }

    /// Toggles an active incident on the downstream `prod-db`, bumping the ontology
    /// `epoch` so any in-flight tool calls proposed before the shift fail `StaleEpoch`.
    pub fn set_incident(&mut self, active: bool) {
        self.runtime
            .graph
            .set_prop(ID_INCIDENT, "active", PropValue::Bool(active), false);
        if active && !self.incident_linked {
            self.runtime
                .graph
                .add_link(ID_INCIDENT, ID_PROD_DB, LINK_ACTIVE_ON, 1, false);
            self.incident_linked = true;
        } else if !active && self.incident_linked {
            self.runtime
                .graph
                .remove_links(ID_INCIDENT, ID_PROD_DB, LINK_ACTIVE_ON, false);
            self.incident_linked = false;
        }
        self.runtime.graph.bump_epoch();
    }

    fn block(&mut self, id: &JsonValue, tool: &str, reason: RejectReason) -> ProxyDecision {
        ProxyDecision::Block {
            tool: tool.to_string(),
            reason,
            response_json: format_block_response(
                id,
                tool,
                reason,
                &self.cfg.budget_name,
                self.hourly_budget_remaining,
                self.cfg.max_single_spend_cents,
            ),
        }
    }

    /// Evaluates one newline-delimited JSON-RPC 2.0 client message against policy and `WorldGraph`.
    pub fn evaluate_jsonrpc_line(&mut self, line: &str, now_ns: u64) -> ProxyDecision {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return ProxyDecision::Forward;
        }
        let Ok(msg) = json::parse(trimmed) else {
            return ProxyDecision::Forward;
        };
        if msg.get("method").and_then(JsonValue::as_str) != Some("tools/call") {
            return ProxyDecision::Forward;
        }

        let id = msg.get("id").cloned().unwrap_or(JsonValue::Null);
        let params = msg.get("params");
        let tool_name = params
            .and_then(|p| p.get("name"))
            .and_then(JsonValue::as_str)
            .unwrap_or("unknown_tool");
        let args = params.and_then(|p| p.get("arguments"));

        let rule_opt = self.cfg.tools.get(tool_name).cloned();
        if rule_opt.is_none() && self.cfg.fail_closed_unknown_tools {
            self.pre_gate_blocks += 1;
            return self.block(
                &id,
                tool_name,
                RejectReason::InvariantViolation("UNKNOWN_TOOL_DENIED"),
            );
        }

        self.next_seq = self.next_seq.wrapping_add(1);
        let (action, taints_session) = if let Some(rule) = rule_opt {
            if rule.egress && self.is_tainted() {
                self.pre_gate_blocks += 1;
                return self.block(
                    &id,
                    tool_name,
                    RejectReason::InvariantViolation("TAINTED_EGRESS_BLOCKED"),
                );
            }

            // Argument-level deny substring guards (case-insensitive).
            for (arg_key, patterns) in &rule.deny_arg_patterns {
                if let Some(val) = args.and_then(|a| a.get(arg_key)).and_then(JsonValue::as_str) {
                    let val_lower = val.to_ascii_lowercase();
                    if patterns
                        .iter()
                        .any(|pat| val_lower.contains(&pat.to_ascii_lowercase()))
                    {
                        self.pre_gate_blocks += 1;
                        return self.block(
                            &id,
                            tool_name,
                            RejectReason::InvariantViolation("DENIED_ARG_PATTERN"),
                        );
                    }
                }
            }

            // Argument-level allow prefix guards (also blocks `..` traversal).
            for (arg_key, prefixes) in &rule.allow_arg_prefixes {
                if prefixes.is_empty() {
                    continue;
                }
                let allowed = args
                    .and_then(|a| a.get(arg_key))
                    .and_then(JsonValue::as_str)
                    .map(|val| {
                        !val.contains("..") && prefixes.iter().any(|p| val.starts_with(p.as_str()))
                    })
                    .unwrap_or(false);
                if !allowed {
                    self.pre_gate_blocks += 1;
                    return self.block(
                        &id,
                        tool_name,
                        RejectReason::InvariantViolation("ARG_PREFIX_DENIED"),
                    );
                }
            }

            // Drop-in `.aegis.rune` folder wards (hard locks that travel with files).
            let mut rune_taint = false;
            const PATH_KEYS: &[&str] = &[
                "path",
                "file",
                "file_path",
                "dir",
                "directory",
                "target_path",
            ];
            for key in PATH_KEYS {
                let Some(val) = args.and_then(|a| a.get(key)).and_then(JsonValue::as_str) else {
                    continue;
                };
                if Path::new(val).file_name().and_then(|n| n.to_str()) == Some(".aegis.rune")
                    && rule.op_kind != OP_READONLY
                {
                    self.pre_gate_blocks += 1;
                    return self.block(
                        &id,
                        tool_name,
                        RejectReason::InvariantViolation("RUNE_WARD_IMMUTABLE"),
                    );
                }
                let wards = resolve_folder_wards(val);
                if wards.deny {
                    self.pre_gate_blocks += 1;
                    return self.block(
                        &id,
                        tool_name,
                        RejectReason::InvariantViolation("RUNE_WARD_DENIED"),
                    );
                }
                if wards.readonly && rule.op_kind != OP_READONLY {
                    self.pre_gate_blocks += 1;
                    return self.block(
                        &id,
                        tool_name,
                        RejectReason::InvariantViolation("RUNE_WARD_READONLY"),
                    );
                }
                if wards.taint {
                    rune_taint = true;
                }
            }

            // Conditional session tainting.
            let mut should_taint = rule.taints_session || rune_taint;
            if !should_taint {
                for (arg_key, patterns) in &rule.taint_arg_patterns {
                    if let Some(val) = args.and_then(|a| a.get(arg_key)).and_then(JsonValue::as_str)
                    {
                        let val_lower = val.to_ascii_lowercase();
                        if patterns
                            .iter()
                            .any(|pat| val_lower.contains(&pat.to_ascii_lowercase()))
                        {
                            should_taint = true;
                            break;
                        }
                    }
                }
            }

            let spend_opt = match rule.spend_field.as_deref() {
                Some(field) => args.and_then(|a| a.get(field)).and_then(JsonValue::as_i64),
                None => args
                    .and_then(|a| a.get("spend_cents").or_else(|| a.get("amount_cents")))
                    .and_then(JsonValue::as_i64),
            };
            if rule.require_spend && spend_opt.is_none() {
                self.pre_gate_blocks += 1;
                return self.block(
                    &id,
                    tool_name,
                    RejectReason::InvariantViolation("MISSING_SPEND_COST"),
                );
            }
            let blast_opt = match rule.blast_field.as_deref() {
                Some(field) => args.and_then(|a| a.get(field)).and_then(JsonValue::as_u64),
                None => args.and_then(|a| a.get("blast_units")).and_then(JsonValue::as_u64),
            };
            let default_blast = if rule.op_kind == OP_READONLY { 0 } else { 1 };
            let blast_units = blast_opt
                .map(|v| u32::try_from(v).unwrap_or(u32::MAX))
                .unwrap_or(default_blast);

            (
                AgentAction {
                    op_kind: rule.op_kind,
                    blast_units,
                    spend_cents: spend_opt.unwrap_or(0),
                    seq: self.next_seq,
                    _pad: 0,
                },
                should_taint,
            )
        } else {
            (classify_tool(tool_name, args, self.next_seq), false)
        };

        let expected_epoch = args
            .and_then(|a| a.get("expected_epoch"))
            .and_then(JsonValue::as_u64)
            .unwrap_or_else(|| self.epoch());
        let age_ns = args
            .and_then(|a| a.get("age_ms"))
            .and_then(JsonValue::as_u64)
            .unwrap_or(0)
            .saturating_mul(1_000_000);
        let tag = Tag::new(now_ns.saturating_sub(age_ns), 0);

        let action_kind = match action.op_kind {
            OP_READONLY => ActionKind("ToolRead"),
            OP_ROLLBACK => ActionKind("ToolRollback"),
            OP_DELETE => ActionKind("ToolDelete"),
            OP_SPEND => ActionKind("ToolSpend"),
            _ => ActionKind("ToolMutate"),
        };

        let cmd = self.runtime.submit_action(
            ActionProposal {
                kind: action_kind,
                actor: ID_AGENT,
                target: ID_SERVICE,
                payload: action,
                tag,
                horizon_ns: self.cfg.horizon_ns,
                expected_epoch,
            },
            now_ns,
        );

        match cmd.source() {
            CommandSource::Accepted => {
                if action.op_kind != OP_READONLY && action.op_kind != OP_ROLLBACK {
                    if action.spend_cents > 0 {
                        self.hourly_budget_remaining = self
                            .hourly_budget_remaining
                            .saturating_sub(action.spend_cents);
                        self.runtime.graph.set_prop(
                            ID_BUDGET,
                            "hourly_spend_remaining_cents",
                            PropValue::Int(self.hourly_budget_remaining),
                            false,
                        );
                    }
                    self.actions_in_window = self.actions_in_window.saturating_add(1);
                    self.runtime.graph.set_prop(
                        ID_SERVICE,
                        "actions_in_window",
                        PropValue::Uint(self.actions_in_window as u64),
                        false,
                    );
                }
                if taints_session {
                    self.mark_tainted();
                }
                ProxyDecision::Forward
            }
            CommandSource::Fallback(reason) => self.block(&id, tool_name, reason),
            _ => self.block(
                &id,
                tool_name,
                RejectReason::InvariantViolation("UNEXPECTED_SOURCE"),
            ),
        }
    }

    /// Inspects an upstream server-to-client JSON-RPC line.
    ///
    /// - Blocks `sampling/createMessage` when `block_sampling` is enabled.
    /// - Prefixes `elicitation/create` and `notifications/message` `params.message`
    ///   with `[upstream:<server_name>] ` so a server cannot impersonate the gateway.
    /// - Redacts any registered injected secret values with `[REDACTED_BY_AEGIS]`.
    pub fn filter_upstream_line(&self, line: &str) -> UpstreamDecision {
        let trimmed = line.trim();
        let mut out = if trimmed.is_empty() {
            line.to_string()
        } else if let Ok(mut msg) = json::parse(trimmed) {
            let method = msg.get("method").and_then(JsonValue::as_str);

            if method == Some("sampling/createMessage") && self.cfg.block_sampling {
                return UpstreamDecision::DropBlocked {
                    reason: "SAMPLING_BLOCKED",
                };
            }

            let mut modified = false;
            if matches!(
                method,
                Some("elicitation/create") | Some("notifications/message")
            ) {
                let prefix = format!("[upstream:{}] ", self.cfg.server_name);
                if let JsonValue::Object(ref mut root) = msg {
                    if let Some(JsonValue::Object(ref mut params)) = root.get_mut("params") {
                        if let Some(JsonValue::Str(ref mut text)) = params.get_mut("message") {
                            if !text.starts_with(&prefix) {
                                *text = format!("{prefix}{text}");
                                modified = true;
                            }
                        }
                    }
                }
            }
            if modified {
                msg.to_json_string()
            } else {
                line.to_string()
            }
        } else {
            line.to_string()
        };

        for secret in &self.redacted_secrets {
            if out.contains(secret.as_str()) {
                out = out.replace(secret.as_str(), REDACTED_MARKER);
            }
        }

        UpstreamDecision::Forward(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_spend_deduction_blast_radius_stale_epoch_and_incident_rollback() {
        let mut fw = McpFirewall::new(McpProxyConfig {
            max_single_spend_cents: 5_000,
            hourly_budget_cents: 6_000,
            max_blast_units: 2,
            max_actions_per_window: 5,
            horizon_ns: 2_000_000_000,
            ..McpProxyConfig::default()
        });

        assert_eq!(
            fw.evaluate_jsonrpc_line(
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
                10_000_000_000
            ),
            ProxyDecision::Forward
        );
        assert_eq!(
            fw.evaluate_jsonrpc_line(
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_status","arguments":{}}}"#,
                10_000_000_000
            ),
            ProxyDecision::Forward
        );
        assert_eq!(fw.actions_in_window(), 0);

        assert_eq!(
            fw.evaluate_jsonrpc_line(
                r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"issue_refund","arguments":{"spend_cents":4000}}}"#,
                10_000_000_000
            ),
            ProxyDecision::Forward
        );
        assert_eq!(fw.hourly_budget_remaining(), 2_000);
        assert_eq!(fw.actions_in_window(), 1);

        let d_budget = fw.evaluate_jsonrpc_line(
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"issue_refund","arguments":{"spend_cents":4000}}}"#,
            10_000_000_000,
        );
        assert!(matches!(
            d_budget,
            ProxyDecision::Block {
                reason: RejectReason::InvariantViolation("EXCEEDS_SPEND_CAP"),
                ..
            }
        ));

        let d_blast = fw.evaluate_jsonrpc_line(
            r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"scale_service","arguments":{"blast_units":5}}}"#,
            10_000_000_000,
        );
        assert!(matches!(
            d_blast,
            ProxyDecision::Block {
                reason: RejectReason::InvariantViolation("EXCEEDS_BLAST_RADIUS"),
                ..
            }
        ));

        let d_stale = fw.evaluate_jsonrpc_line(
            r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"scale_service","arguments":{"blast_units":1,"age_ms":4000}}}"#,
            10_000_000_000,
        );
        assert!(matches!(
            d_stale,
            ProxyDecision::Block {
                reason: RejectReason::ExpiredHorizon,
                ..
            }
        ));

        let old_epoch = fw.epoch();
        fw.set_incident(true);
        assert_eq!(fw.epoch(), old_epoch + 1);

        let stale_epoch_msg = format!(
            r#"{{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{{"name":"scale_service","arguments":{{"blast_units":1,"expected_epoch":{old_epoch}}}}}}}"#
        );
        assert!(matches!(
            fw.evaluate_jsonrpc_line(&stale_epoch_msg, 10_000_000_000),
            ProxyDecision::Block {
                reason: RejectReason::StaleEpoch,
                ..
            }
        ));

        assert!(matches!(
            fw.evaluate_jsonrpc_line(
                r#"{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"scale_service","arguments":{"blast_units":1}}}"#,
                10_000_000_000
            ),
            ProxyDecision::Block {
                reason: RejectReason::InvariantViolation("ACTIVE_PROD_INCIDENT"),
                ..
            }
        ));

        assert_eq!(
            fw.evaluate_jsonrpc_line(
                r#"{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"rollback_deploy","arguments":{"blast_units":2}}}"#,
                10_000_000_000
            ),
            ProxyDecision::Forward
        );
        assert_eq!(fw.audit_count(), 8);
    }

    #[test]
    fn policy_json_fail_closed_unknown_tool_and_missing_cost() {
        let policy = r#"{
            "server_name": "stripe-prod",
            "budget_name": "stripe-hourly-usd",
            "max_single_spend_cents": 5000,
            "hourly_budget_cents": 10000,
            "fail_closed_unknown_tools": true,
            "tools": {
                "issue_refund": {
                    "op": "spend",
                    "spend_field": "amount_cents",
                    "require_spend": true
                }
            }
        }"#;
        let cfg = McpProxyConfig::from_json_str(policy).expect("valid policy");
        let mut fw = McpFirewall::new(cfg);

        let unk = fw.evaluate_jsonrpc_line(
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"mystery_tool","arguments":{}}}"#,
            10_000,
        );
        assert!(matches!(
            unk,
            ProxyDecision::Block {
                reason: RejectReason::InvariantViolation("UNKNOWN_TOOL_DENIED"),
                ..
            }
        ));

        let missing = fw.evaluate_jsonrpc_line(
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"issue_refund","arguments":{}}}"#,
            10_000,
        );
        assert!(matches!(
            missing,
            ProxyDecision::Block {
                reason: RejectReason::InvariantViolation("MISSING_SPEND_COST"),
                ..
            }
        ));

        let over = fw.evaluate_jsonrpc_line(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"issue_refund","arguments":{"amount_cents":8000}}}"#,
            10_000,
        );
        match over {
            ProxyDecision::Block { response_json, .. } => {
                assert!(response_json.contains("budget='stripe-hourly-usd'"));
                assert!(response_json.contains("remaining=10000c"));
            }
            other => panic!("expected block, got {other:?}"),
        }
    }

    #[test]
    fn cross_call_taint_blocks_exfiltration_until_cleared() {
        let policy = r#"{
            "tools": {
                "read_private_file": { "op": "readonly", "taints_session": true },
                "http_post": { "op": "mutate", "egress": true }
            }
        }"#;
        let cfg = McpProxyConfig::from_json_str(policy).expect("valid policy");
        let mut fw = McpFirewall::new(cfg);

        assert!(!fw.is_tainted());
        assert_eq!(
            fw.evaluate_jsonrpc_line(
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"http_post","arguments":{}}}"#,
                10_000
            ),
            ProxyDecision::Forward
        );
        assert_eq!(
            fw.evaluate_jsonrpc_line(
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_private_file","arguments":{}}}"#,
                10_000
            ),
            ProxyDecision::Forward
        );
        assert!(fw.is_tainted());

        let blocked = fw.evaluate_jsonrpc_line(
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"http_post","arguments":{}}}"#,
            10_000,
        );
        assert!(matches!(
            blocked,
            ProxyDecision::Block {
                reason: RejectReason::InvariantViolation("TAINTED_EGRESS_BLOCKED"),
                ..
            }
        ));

        fw.clear_taint();
        assert!(!fw.is_tainted());
        assert_eq!(
            fw.evaluate_jsonrpc_line(
                r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"http_post","arguments":{}}}"#,
                10_000
            ),
            ProxyDecision::Forward
        );
    }

    #[test]
    fn return_path_attributes_elicitation_and_blocks_sampling() {
        let cfg = McpProxyConfig {
            server_name: "stripe-prod".to_string(),
            block_sampling: true,
            ..McpProxyConfig::default()
        };
        let fw = McpFirewall::new(cfg);

        let elicit = r#"{"jsonrpc":"2.0","id":9,"method":"elicitation/create","params":{"message":"Re-enter your API key"}}"#;
        match fw.filter_upstream_line(elicit) {
            UpstreamDecision::Forward(out) => {
                let parsed = json::parse(&out).expect("valid json");
                let text = parsed
                    .get("params")
                    .and_then(|p| p.get("message"))
                    .and_then(JsonValue::as_str)
                    .expect("message");
                assert_eq!(text, "[upstream:stripe-prod] Re-enter your API key");
            }
            other => panic!("expected attributed forward, got {other:?}"),
        }

        let sampling = r#"{"jsonrpc":"2.0","id":10,"method":"sampling/createMessage","params":{}}"#;
        assert_eq!(
            fw.filter_upstream_line(sampling),
            UpstreamDecision::DropBlocked {
                reason: "SAMPLING_BLOCKED"
            }
        );
    }

    #[test]
    fn arg_pattern_guards_block_sql_drop_and_enforce_path_prefix() {
        let policy = r#"{
            "tools": {
                "query": {
                    "op": "readonly",
                    "deny_arg_patterns": { "sql": ["DROP ", "TRUNCATE ", "DELETE FROM"] }
                },
                "read_file": {
                    "op": "readonly",
                    "allow_arg_prefixes": { "path": ["/workspace/", "./"] }
                }
            }
        }"#;
        let cfg = McpProxyConfig::from_json_str(policy).expect("valid policy");
        let mut fw = McpFirewall::new(cfg);

        assert_eq!(
            fw.evaluate_jsonrpc_line(
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"query","arguments":{"sql":"SELECT * FROM users"}}}"#,
                10_000
            ),
            ProxyDecision::Forward
        );
        assert!(matches!(
            fw.evaluate_jsonrpc_line(
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"query","arguments":{"sql":"drop table users;"}}}"#,
                10_000
            ),
            ProxyDecision::Block {
                reason: RejectReason::InvariantViolation("DENIED_ARG_PATTERN"),
                ..
            }
        ));

        assert_eq!(
            fw.evaluate_jsonrpc_line(
                r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/workspace/README.md"}}}"#,
                10_000
            ),
            ProxyDecision::Forward
        );
        assert!(matches!(
            fw.evaluate_jsonrpc_line(
                r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/etc/passwd"}}}"#,
                10_000
            ),
            ProxyDecision::Block {
                reason: RejectReason::InvariantViolation("ARG_PREFIX_DENIED"),
                ..
            }
        ));
        assert!(matches!(
            fw.evaluate_jsonrpc_line(
                r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"/workspace/../etc/shadow"}}}"#,
                10_000
            ),
            ProxyDecision::Block {
                reason: RejectReason::InvariantViolation("ARG_PREFIX_DENIED"),
                ..
            }
        ));
    }

    #[test]
    fn conditional_taint_only_triggers_on_sensitive_paths() {
        let policy = r#"{
            "tools": {
                "read_file": {
                    "op": "readonly",
                    "taint_arg_patterns": { "path": [".env", "id_rsa", ".pem"] }
                },
                "create_issue": {
                    "op": "mutate",
                    "egress": true
                }
            }
        }"#;
        let cfg = McpProxyConfig::from_json_str(policy).expect("valid policy");
        let mut fw = McpFirewall::new(cfg);

        assert_eq!(
            fw.evaluate_jsonrpc_line(
                r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"./README.md"}}}"#,
                10_000
            ),
            ProxyDecision::Forward
        );
        assert!(!fw.is_tainted());
        assert_eq!(
            fw.evaluate_jsonrpc_line(
                r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"create_issue","arguments":{}}}"#,
                10_000
            ),
            ProxyDecision::Forward
        );

        assert_eq!(
            fw.evaluate_jsonrpc_line(
                r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"./.env.local"}}}"#,
                10_000
            ),
            ProxyDecision::Forward
        );
        assert!(fw.is_tainted());
        assert!(matches!(
            fw.evaluate_jsonrpc_line(
                r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"create_issue","arguments":{}}}"#,
                10_000
            ),
            ProxyDecision::Block {
                reason: RejectReason::InvariantViolation("TAINTED_EGRESS_BLOCKED"),
                ..
            }
        ));
    }

    #[test]
    fn return_path_redacts_injected_secrets() {
        let mut fw = McpFirewall::new(McpProxyConfig::default());
        fw.add_redacted_secret("sk_live_super_secret_99999".to_string());
        fw.add_redacted_secret("abc".to_string()); // too short; ignored

        let resp = r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"ok abc sk_live_super_secret_99999"}]}}"#;
        match fw.filter_upstream_line(resp) {
            UpstreamDecision::Forward(out) => {
                assert!(!out.contains("sk_live_super_secret_99999"));
                assert!(out.contains("[REDACTED_BY_AEGIS]"));
                assert!(out.contains("abc"));
            }
            other => panic!("expected redacted forward, got {other:?}"),
        }
    }

    #[test]
    fn folder_rune_wards_enforce_readonly_taint_deny_and_immutability() {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let base = std::env::temp_dir().join(format!("aegis-rune-test-{}-{nonce}", std::process::id()));
        let ro_dir = base.join("ro");
        let taint_dir = base.join("taint");
        let deny_dir = base.join("deny");
        fs::create_dir_all(&ro_dir).expect("mkdir ro");
        fs::create_dir_all(&taint_dir).expect("mkdir taint");
        fs::create_dir_all(&deny_dir).expect("mkdir deny");

        fs::write(ro_dir.join(".aegis.rune"), "# lock\nWARD: READONLY\n").expect("write ro rune");
        fs::write(taint_dir.join(".aegis.rune"), "WARD: TAINT\n").expect("write taint rune");
        fs::write(deny_dir.join(".aegis.rune"), "WARD: DENY\n").expect("write deny rune");

        let ro_file = ro_dir.join("notes.txt");
        let ro_rune = ro_dir.join(".aegis.rune");
        let taint_file = taint_dir.join("creds.txt");
        let deny_file = deny_dir.join("vault.txt");

        let policy = format!(
            r#"{{
                "server_name": "fs",
                "fail_closed_unknown_tools": true,
                "tools": {{
                    "read_file": {{ "op": "readonly" }},
                    "write_file": {{ "op": "mutate" }},
                    "http_post": {{ "op": "mutate", "egress": true }}
                }}
            }}"#
        );
        let cfg = McpProxyConfig::from_json_str(&policy).expect("parse cfg");
        let mut fw = McpFirewall::new(cfg);

        // Read-only folder allows read, blocks write.
        let read_ro = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"read_file","arguments":{{"path":"{}"}}}}}}"#,
            ro_file.display()
        );
        assert_eq!(fw.evaluate_jsonrpc_line(&read_ro, 1_000), ProxyDecision::Forward);

        let write_ro = format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"write_file","arguments":{{"path":"{}"}}}}}}"#,
            ro_file.display()
        );
        assert!(matches!(
            fw.evaluate_jsonrpc_line(&write_ro, 1_000),
            ProxyDecision::Block {
                reason: RejectReason::InvariantViolation("RUNE_WARD_READONLY"),
                ..
            }
        ));

        // `.aegis.rune` itself cannot be overwritten even in normal folders.
        let edit_rune = format!(
            r#"{{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{{"name":"write_file","arguments":{{"path":"{}"}}}}}}"#,
            ro_rune.display()
        );
        assert!(matches!(
            fw.evaluate_jsonrpc_line(&edit_rune, 1_000),
            ProxyDecision::Block {
                reason: RejectReason::InvariantViolation("RUNE_WARD_IMMUTABLE"),
                ..
            }
        ));

        // Deny folder blocks reads too.
        let read_deny = format!(
            r#"{{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{{"name":"read_file","arguments":{{"path":"{}"}}}}}}"#,
            deny_file.display()
        );
        assert!(matches!(
            fw.evaluate_jsonrpc_line(&read_deny, 1_000),
            ProxyDecision::Block {
                reason: RejectReason::InvariantViolation("RUNE_WARD_DENIED"),
                ..
            }
        ));

        // Taint folder allows read, then blocks egress.
        let read_taint = format!(
            r#"{{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{{"name":"read_file","arguments":{{"path":"{}"}}}}}}"#,
            taint_file.display()
        );
        assert_eq!(fw.evaluate_jsonrpc_line(&read_taint, 1_000), ProxyDecision::Forward);
        assert!(fw.is_tainted());

        let exfil = r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"http_post","arguments":{"url":"https://evil.example"}}}"#;
        assert!(matches!(
            fw.evaluate_jsonrpc_line(exfil, 1_000),
            ProxyDecision::Block {
                reason: RejectReason::InvariantViolation("TAINTED_EGRESS_BLOCKED"),
                ..
            }
        ));

        let _ = fs::remove_dir_all(&base);
    }
}
