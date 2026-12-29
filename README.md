# aegis-mcp

**Zero-dependency Rust blast-radius firewall and local control plane for stdio MCP servers.**

Drop `aegis-mcp` in front of any stdio MCP server (Postgres, Stripe, Filesystem, GitHub, etc.) to enforce deterministic safety rules outside the AI model. Even if an agent hallucinates or gets prompt-injected, it cannot talk its way past a compiled Rust proxy sitting on the wire.

## What It Stops

- **Argument-level guards:** Blocks dangerous patterns (`deny_arg_patterns`, e.g., `DROP TABLE`), restricts paths to approved prefixes (`allow_arg_prefixes`), and rejects `..` path traversal.
- **Cross-call taint & exfiltration blocking:** Tracks session state across tool calls. Reading a sensitive file (e.g., `.env`, `.pem`, `id_rsa`, credentials) taints the session and blocks later egress tools (`create_issue`, `create_pull_request`, `http_post`) with `TAINTED_EGRESS_BLOCKED`.
- **Fail-closed unknown tools & missing costs:** Denies unregistered tools (`UNKNOWN_TOOL_DENIED`) and spend actions missing a numeric cost field (`MISSING_SPEND_COST`) by default.
- **Per-call & hourly spend caps:** Enforces integer-cent single-action and rolling hourly limits with named budget attribution on `EXCEEDS_SPEND_CAP`.
- **Secret injection & return-path redaction:** Pass `--secret-env-file` so the AI client never holds API keys; secrets are injected only into the upstream server and scrubbed from responses as `[REDACTED_BY_AEGIS]`.
- **Return-path filtering:** Blocks upstream `sampling/createMessage` requests and attributes `elicitation/create` / `notifications/message` with `[upstream:<server_name>] `.
- **Audit logging:** Streams every allow/block decision to a structured JSONL file (`--audit-log`).
- **Live UDP kill switch:** Freeze all mutating tools instantly via `--control-udp` (`INCIDENT ON` / `INCIDENT OFF`), adjust budgets (`BUDGET <cents>`), or manage taint (`TAINT CLEAR` / `TAINT SET`).

## 60-Second Quickstart

### 1. Install or build

```bash
cargo install --git https://github.com/Zavian3991/aegis-mcp
```

Or build locally:

```bash
git clone https://github.com/Zavian3991/aegis-mcp
cd aegis-mcp
cargo build --release
```

This produces two binaries in `target/release/`:
- `aegis-mcp` — the stdio JSON-RPC 2.0 firewall proxy
- `aegis-studio` — the local web Control Plane & Attack Playground

### 2. Wrap a real MCP server

Put `aegis-mcp` in front of your MCP server command in Cursor (`~/.cursor/mcp.json`), Claude Desktop (`~/.config/Claude/claude_desktop_config.json`), or any stdio MCP client. Ready-to-use fail-closed policy packs live in [`policies/`](policies/).

```json
{
  "mcpServers": {
    "filesystem-guarded": {
      "command": "/path/to/aegis-mcp",
      "args": [
        "--policy", "/path/to/aegis-mcp/policies/filesystem-github.json",
        "--audit-log", "/tmp/aegis-fs-audit.jsonl",
        "--control-udp", "127.0.0.1:9999",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/workspace"
      ]
    },
    "postgres-guarded": {
      "command": "/path/to/aegis-mcp",
      "args": [
        "--policy", "/path/to/aegis-mcp/policies/postgres.json",
        "--secret-env-file", "/path/to/postgres.env",
        "--audit-log", "/tmp/aegis-postgres-audit.jsonl",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-postgres"
      ]
    },
    "stripe-guarded": {
      "command": "/path/to/aegis-mcp",
      "args": [
        "--policy", "/path/to/aegis-mcp/policies/stripe.json",
        "--secret-env-file", "/path/to/stripe.env",
        "--audit-log", "/tmp/aegis-stripe-audit.jsonl",
        "--",
        "npx", "-y", "@stripe/mcp"
      ]
    }
  }
}
```

Watch live decisions:

```bash
tail -f /tmp/aegis-fs-audit.jsonl
```

### 3. Try the local Attack Playground (`aegis-studio`)

```bash
aegis-studio
```

Open `http://127.0.0.1:8787` to fire simulated tool calls, trigger cross-call taint (read secret → attempt exfiltration), toggle incident mode, and inspect the live graph and audit log.

### 4. Flip the live kill switch

When running `aegis-mcp` with `--control-udp 127.0.0.1:9999`:

```bash
# Freeze all mutating tools immediately (read-only incident mode)
printf 'INCIDENT ON' | nc -u -w1 127.0.0.1 9999

# Resume normal operation
printf 'INCIDENT OFF' | nc -u -w1 127.0.0.1 9999

# Clear or set session taint, or update hourly budget (cents)
printf 'TAINT CLEAR' | nc -u -w1 127.0.0.1 9999
printf 'BUDGET 5000' | nc -u -w1 127.0.0.1 9999
```

### 5. Interactive demo (no external MCP server needed)

```bash
aegis-mcp --control-udp 127.0.0.1:9200 -- aegis-mcp --demo-upstream
```

## Policy Packs

| File | Protects |
|---|---|
| [`policies/postgres.json`](policies/postgres.json) | Blocks destructive SQL patterns, fail-closes unknown tools |
| [`policies/stripe.json`](policies/stripe.json) | Enforces single-call and hourly spend caps, requires numeric spend field |
| [`policies/filesystem-github.json`](policies/filesystem-github.json) | Restricts file paths to approved prefixes, taints on secret reads, blocks egress while tainted |

## CLI Flags

- `--policy <path>` — declarative JSON policy file
- `--secret-env-file <path>` — key=value env file injected only into the upstream child and redacted from returned payloads
- `--audit-log <path>` — append-only JSONL audit log path
- `--server-name <name>` — overrides server attribution tag
- `--budget-name <name>` — overrides named budget identifier in refusal messages
- `--max-single-spend <cents>` / `--hourly-budget <cents>` — override spend caps
- `--max-blast <units>` / `--max-actions <count>` / `--horizon-ms <ms>` — override blast-radius and freshness limits
- `--fail-closed` — deny unknown tools not listed in policy
- `--control-udp <addr>` — UDP socket for live `INCIDENT ON/OFF`, `TAINT CLEAR/SET`, `EPOCH`, and `BUDGET <cents>` control
- `--demo-upstream` — run built-in mock upstream server for testing

## Engine

Built with zero external crate dependencies on top of [`Zavian3991/aegis-0`](https://github.com/Zavian3991/aegis-0) (`aegis-core` `#![no_std]` deterministic safety kernel and `aegis-ontology` semantic world-graph runtime, pinned in `Cargo.toml`).

## License

MIT — see [LICENSE](LICENSE).
