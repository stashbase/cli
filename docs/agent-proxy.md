# Agent Proxy

How the Agent Proxy handles credentials, the profile settings that control it, and its logs. For everything else a profile can do, see [Agent Profiles](agent-profiles.md).

## How the Agent Proxy Works

When you run `stashbase agent run --profile coding -- codex`, Stashbase:

1. Loads your profile and the secrets it references.
2. Starts a temporary HTTP proxy on localhost.
3. Passes placeholders to Codex (e.g., `**STASHBASE_GH_TOKEN**`) instead of real credentials.
4. When Codex sends a request with that placeholder in an `Authorization: Bearer` header, the proxy replaces it with the actual token **only if** the destination is in the profile's allow list. A request whose `Host` header names another site than its destination is refused, since a server shared by several sites could hand the credential to the wrong one.
5. Requests to unapproved hosts are denied. Audit logs record every decision.
6. The proxy stops and cleans up when Codex exits.

This design keeps raw secrets out of the agent's process memory and environment variables. The proxy itself necessarily handles the real secret in memory. This makes it less likely the agent accidentally exposes credentials through its environment or logs, which contain only placeholders. If an approved API echoes a credential back, the proxy replaces it with its placeholder in the response (the raw value and its base64 and URL-encoded forms). It can't recognize a value the API changes in other ways, or one sent inside an open WebSocket connection, so only approve hosts you trust with the credential.

## Profile Syntax and Configuration

A profile is a TOML file at `.stashbase/agents/<name>.toml` in a repository, or at `agents/<name>.toml` in the Stashbase config directory for a global profile you can use from any directory. Use `stashbase agent init <name>` (or `--global`) to generate a starter.

### Egress and credential hosts

```toml
# HTTP(S) destinations any request may reach. A secret rule's hosts don't
# need to be listed here; they accept only requests carrying that secret.
egress_hosts = ["api.github.com", "registry.npmjs.org"]

# (Optional) Block specific destinations even if egress_hosts is wide
deny_hosts = ["api.stashbase.dev"]

[secrets]
vault = "my-app-development"

# Each secret maps to a name in your Stashbase vault
[secrets.GH_TOKEN]
[[secrets.GH_TOKEN.rules]]
effect = "allow"
hosts = ["api.github.com"]
methods = ["GET", "POST"]
paths = ["/*"]
```

### Credential injection headers

By default, placeholders are exchanged in `Authorization: Bearer <placeholder>` headers. For other header formats:

```toml
[secrets.ANTHROPIC_API_KEY]
header = "x-api-key"
placeholder = "sk-ant-stashbase-placeholder-000000000000000000000000"
[[secrets.ANTHROPIC_API_KEY.rules]]
effect = "allow"
hosts = ["api.anthropic.com"]
methods = ["POST"]
paths = ["/v1/*"]
```

### Method and path restrictions

For granular control, use `rules`:

```toml
[[secrets.GH_TOKEN.rules]]
effect = "allow"
hosts = ["api.github.com"]
methods = ["GET"]
paths = ["/repos/*/*", "/repos/*/*/issues*"]

[[secrets.GH_TOKEN.rules]]
effect = "deny"
hosts = ["api.github.com"]
methods = ["DELETE"]
paths = ["*"]
```

Rules are unordered; any matching deny wins, and a secret with rules is default-deny when no allow matches.

### Local secret files

Instead of fetching secrets from Stashbase, use a local file:

```toml
file = "/absolute/path/to/.env.agent"

[secrets.GH_TOKEN]
[[secrets.GH_TOKEN.rules]]
effect = "allow"
hosts = ["api.github.com"]
methods = ["GET", "POST"]
paths = ["/*"]
```

### Personal credentials (remote sessions only)

Personal credentials are your own user-specific credentials stored in your Stashbase account (as opposed to team-shared application secrets). They're accessible across workspaces and available only in remote sessions. Use `[personal_credentials.NAME]` with the same rules syntax as `[secrets.NAME]`. Personal credentials require `--remote` and are never stored or exported by the CLI:

```toml
[personal_credentials.LINEAR_API_KEY]
env = "LINEAR_API_KEY"

[[personal_credentials.LINEAR_API_KEY.rules]]
effect = "allow"
hosts = ["mcp.linear.app"]
methods = ["GET", "POST"]
paths = ["/mcp"]
```

Personal credentials support the same fields as application secrets: `env`, `from`, `header`, `value_template`, and `rules`. The agent receives only a placeholder, never the raw personal credential value.

### Egress-only profiles (no secrets)

If the agent needs no credentials, only egress policy:

```toml
egress_hosts = ["chatgpt.com", "mcp.context7.com"]
deny_hosts = ["api.stashbase.dev"]
```

Stashbase will warn when starting this mode.

### Config environment variables

Pass non-sensitive config to the agent with `[config_env]`. The values are plaintext and work with both sandbox backends:

```toml
[config_env]
NODE_ENV = "development"
RUST_LOG = "info"
```

Set or override one for a single run with `--config-env NAME=VALUE`. Values that look sensitive are flagged: `agent run` asks before starting and fails when it can't ask. Credentials belong in `[secrets]`. See [Config Environment Variables](agent-profiles.md#config-environment-variables) for the rules and an [example profile](agent-profiles/examples/config-env.toml).

## Audit Logs and Session Revocation

Every `agent run` writes a private JSONL audit log by default. It records session events and proxy decisions (destination host, method, secret name, status, and duration), never secret values, placeholders, headers, bodies, or command arguments. Logs are stored per session under the Stashbase config directory and are permission-restricted on Unix. Logs older than 30 days are cleaned up automatically; storage is capped at 1,000 session files. Disable persistence for a session with:

```bash
stashbase agent run --audit-log false --profile coding -- codex
```

View recent proxy decisions:

```bash
stashbase agent logs
stashbase agent logs --since 24h --limit 100
stashbase agent logs --profile coding --action injected --host api.github.com
stashbase agent logs --session <session-id>
stashbase agent logs --follow
```

Use `--json` for a JSON array; with `--follow`, events stream as one JSON object per line.

List and revoke active sessions:

```bash
stashbase agent sessions list
stashbase agent sessions list --local
stashbase agent sessions list --remote
stashbase agent sessions revoke <session-id>
stashbase agent sessions revoke --all --local
stashbase agent sessions revoke --all --remote
```

Without a Stashbase account, these work on local sessions only. Local revocation stops the local proxy process. Remote revocation ends the logical session, including rotated tokens. Bulk revocation requires either `--local` or `--remote` and prompts for confirmation; use `--silent` to skip it.
