# Integration & Deployment Guide

This guide shows how to connect **DW Core** (`0.1.0a2`) to common MCP clients and deploy it securely in local or containerized environments.

> **Back to overview**: [README](../README.md) · **Example files**: [`examples/`](../examples/)

---

## 1. Local Clients (`stdio` Mode)

### Quick Wrap (Zero Config)

Wrap any existing stdio MCP command immediately in 7-day Shadow Mode:

```bash
dwcore wrap --mode shadow --shadow-days 7 -- npx -y @modelcontextprotocol/server-filesystem /tmp
```

### Claude Desktop / Claude Code / Cursor

Generate a valid TOML policy automatically from an existing client config (`dwcore init` converts upstream literals to `env:` / `file:` guidance and defaults unknown tools to `approval`):

```bash
# Claude Desktop / Claude Code
dwcore init --from-claude --mode shadow --shadow-days 7 --out policy.toml

# Cursor
dwcore init --from-cursor --mode shadow --shadow-days 7 --out policy.toml

# Validate policy & inspect discovered tools without writing registry
dwcore policy check policy.toml
dwcore tools policy.toml
```

Then configure your MCP client to invoke `dwcore serve /path/to/policy.toml` instead of calling the upstream server directly:

```json
{
  "mcpServers": {
    "dw-core-gateway": {
      "command": "dwcore",
      "args": ["serve", "/etc/dw-core/policy.toml"]
    }
  }
}
```

---

## 2. Streamable HTTPS Server + DW Approve UI

### Create Client Tokens & Operator Accounts

```bash
# Create an authenticated MCP client token (stored with chmod 0600 SHA-256 hash)
dwcore token create agent-ci --tokens /etc/dw-core/tokens.json --scopes mcp

# Create a human operator account for DW Approve UI (scrypt hashed, chmod 0600)
dwcore approve-ui account alice --roles operator,security,admin --accounts /etc/dw-core/accounts.txt

# Run pre-flight security & file-permission checks
dwcore check /etc/dw-core/policy.toml \
  --tokens /etc/dw-core/tokens.json \
  --accounts /etc/dw-core/accounts.txt \
  --ledger /var/lib/dw-core/ledger.sqlite3
```

### Run Behind a TLS Reverse Proxy

Non-loopback binds (`0.0.0.0`) require either `--certfile`/`--keyfile` or `--behind-https` with explicit `--trusted-proxies` CIDRs (`/0` catch-alls are rejected fail-closed):

```bash
dwcore server /etc/dw-core/policy.toml \
  --tokens /etc/dw-core/tokens.json \
  --ledger /var/lib/dw-core/ledger.sqlite3 \
  --host 0.0.0.0 --port 8765 \
  --behind-https --trusted-proxies 127.0.0.1,10.0.0.0/8

dwcore approve-ui run \
  --ledger /var/lib/dw-core/ledger.sqlite3 \
  --accounts /etc/dw-core/accounts.txt \
  --host 0.0.0.0 --port 8770 \
  --behind-https --trusted-proxies 127.0.0.1,10.0.0.0/8
```

Optional HMAC-signed webhook alerts for pending HITL requests:

```bash
dwcore notify test --webhook-url https://hooks.internal.example/dw-approve \
  --webhook-secret-file /etc/dw-core/webhook.secret \
  --public-url https://approve.internal.example/
```

---

## 3. Containers & `systemd`

- **Docker Compose**: See [`examples/docker-compose.yml`](../examples/docker-compose.yml) (uses `ghcr.io/dw-design-org/dw-core:0.1.0a2` with `read_only: true`, `no-new-privileges:true`, and `cap_drop: [ALL]`).
- **`systemd` service**: See [`examples/dw-approve.service`](../examples/dw-approve.service) for running `dwcore approve-ui run` as a dedicated service user.
- **Example TOML policy**: See [`examples/policy-example.toml`](../examples/policy-example.toml) for `stdio` + `http` servers, `untrusted_output = true`, `enable_pii_redaction = true`, and role-scoped `approval` rules.

---

## 4. Custom Extension Hooks (`dw_core.hooks`)

Per `ADR-02`, optional integrations hook in via Python `entry_points(group="dw_core.hooks")` without adding dependencies to `dw-core`:

- `before_call(hook_ctx)` — return `{"allow": False, "reason": "..."}` to deny; raising an exception fails closed (`status="hook_denied"`).
- `after_call(hook_ctx, after_payload)` — return `{"block": True, "reason": "..."}` to block output; raising an exception fails closed.
- `emit_event(event)` — receives structured audit metadata events.
