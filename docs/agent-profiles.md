# Agent Profiles

Agent profiles configure secure, credential-restricted environments for running CLI tools and agents. Instead of exposing actual API keys to child processes, Stashbase provides short-lived placeholders. An HTTP proxy enforces access policies—deciding which hosts, HTTP methods, and URL paths may receive each credential.

> **Early access — local exposure reduction, not hostile-agent isolation.**
> Agent profiles keep granted secrets out of child processes and inject them only through the HTTP proxy. They do not prevent a malicious same-user process from accessing broader Stashbase credentials or bypassing this workflow.

## Profiles: Local vs. Remote

**Local Agent Proxy sessions** run a short-lived proxy on your machine. Secrets are resolved in an ephemeral process, and the child sees only opaque placeholders. Useful for local development and testing.

**Remote Agent Proxy sessions** (`--remote` flag) resolve secrets on Stashbase infrastructure (requires active plan). The CLI creates a scoped session token that exists only in memory and is revoked when the child exits. Personal credentials are fully private—never fetched, printed, or stored by the CLI. Perfect for CI/CD and shared environments.

## Quick Start

Set up a profile interactively:

```text
$ stashbase agent init
? Coding agent › Claude Code
? Credentials the agent may use › Secrets from a Stashbase vault
? Vault › my-app-development
? Secret name › GITHUB_TOKEN
? Host this secret is for (e.g. api.github.com) › api.github.com
? Also allow writes (POST/PUT/PATCH/DELETE)? › no
? Another secret name (empty to finish) ›

Recommended settings
  Credentials: Stashbase vault my-app-development
    GITHUB_TOKEN -> api.github.com (read-only)
  Network:     api.anthropic.com, platform.claude.com, api.github.com
  Files:       ~/.ssh, ~/.aws, .env, ~/.npmrc, apps/api/.env.local hidden; .git read-only
  Sandbox:     native
  Saved to:    ./.stashbase/agents/claude.toml

Other hosts are blocked. Add them later with `stashbase agent allow`.
? Use these settings? › Yes
Created agent profile: ./.stashbase/agents/claude.toml

Start the agent:
  stashbase agent run --profile claude -- claude
```

"Yes, with Docker" saves the same settings for the [Docker backend](sandboxing.md#docker-backend), the stronger sandbox; it's offered for the agents in the default image. [Cloud sandboxes](cloud-sandboxes.md) always use the native sandbox, so the choice isn't shown inside one, and a Docker profile needs `--docker-sandbox=false` with `--cloud`. Choose "Customize" to allow other hosts, change which files are hidden, or pick the profile's name and location. For an agent that isn't in the list, the wizard asks these questions right away, because it doesn't know which hosts the agent needs.

The wizard starts closed: the agent reaches only its model provider and the hosts you name, each secret is sent read-only to one host, and no MCP servers or hooks are enabled. Press Esc to cancel; nothing is written until you confirm, and an existing profile is never replaced without asking. The result is an ordinary TOML profile that passes `stashbase agent validate`, so you can edit it afterwards to add path rules, MCP servers or hooks. Local files and no-credential profiles work without a Stashbase account.

The list of files to hide always has `~/.ssh`, `~/.aws` and `.env`, plus the local secrets file you chose and any credential files `stashbase agent check` finds.

### See What an Agent Can Read and Where It Can Send It

```bash
stashbase agent check                     # without a sandbox
stashbase agent check --profile coding    # what this profile still leaves readable
stashbase agent check --summary           # totals only, safe to share
```

Run it in a project to see which credentials a coding agent started there without a sandbox could read: `.env` files, credential files in your home directory (SSH, AWS, npm, GitHub CLI and similar) and secrets in shell variables. It also says where the agent could send them: without a sandbox, any host your machine can reach. It prints names and counts, never values, needs no account, and sends nothing. Add `--json` for scripts. If you have no profile yet, it offers to create one that blocks the files.

With `--profile` it applies the profile's `deny_read` rules the way its sandbox would, also looks in the profile's `extra_paths`, and lists what is left, together with the hosts the profile lets the agent send data to. Hosts opened only by a secret's rules are listed separately. An allowed host can still receive a leak, for example a gist created through `api.github.com`, so keep the list short. It checks known places only, not the whole disk or your system keychain, and runs on macOS and Linux.

### Starter Template

Or create a commented template to edit by hand:

```bash
stashbase agent init my-profile
```

This creates `.stashbase/agents/my-profile.toml` with placeholder sections (add `--global` for a profile you can use from any directory; see [Repository and Global Profiles](#repository-and-global-profiles)). Edit it to configure your secrets and policies, then run:

```bash
stashbase agent run --profile my-profile -- <your-command>
```

For a remote session:

```bash
stashbase agent run --remote --profile my-profile -- <your-command>
```

### Run in a cloud sandbox

From a Git checkout with its own `.git` directory, use a Stashbase API key with
the **Manage sandboxes** permission and run:

```bash
stashbase agent run --cloud --cloud-size 2gb --profile my-profile --profile-source global -- claude
```

Each run creates a cloud sandbox. The CLI copies the checkout with its current branch,
uncommitted changes, unpushed commits and non-ignored untracked files. A tracked
repository profile travels with the checkout. The CLI copies a selected global or
untracked profile to the cloud sandbox's global profile directory and loads it from there.
Use Stashbase-managed bindings for secrets. Cloud runs reject profiles that set
`file`, including profiles that use it to override Stashbase-managed secrets.
Before creating the cloud sandbox, the CLI uses your laptop's credentials to check
that each bound source secret exists and has a value. The check reads metadata only.

The default size is `2gb` (1 vCPU and 2 GiB of memory). Use `--cloud-size 4gb` for
2 vCPUs and 4 GiB. The default name combines the repository folder and branch, with
a numeric suffix if that name is taken. Use `--cloud-name NAME` to choose a name or
`--cloud-name ""` to leave it unnamed.

Cloud runs use the native agent sandbox. If the profile selects Docker, pass
`--docker-sandbox=false`. If the profile enables a separate worktree, pass
`--worktree=false` to run in the copied checkout. Closing the terminal leaves the agent running in tmux.
Use the printed `stashbase sandboxes connect <ID>` command to return to the session.
Use `git fetch sandbox` to bring back the agent's commits, or use the printed remote
name if `sandbox` was already in use.

### Run on an SSH machine

Use a prepared machine without changing how its agent process is sandboxed:

```bash
stashbase agent run --ssh agent-vm --remote-dir /srv/my-repo \
  --profile my-profile -- codex
```

The remote machine must already have Stashbase configured (`stashbase ssh install`,
`setup`, and `doctor`) and the repository/profile at `--remote-dir`. Pass `--remote`
to create a remote Agent Proxy session; use `--remote-mode full` when all traffic
should use it. `[sandbox] backend = "native"` or `"docker"` still chooses the
sandbox on the remote machine; Docker is recommended.

## Repository and Global Profiles

A profile is one TOML file, in one of two places:

- **Repository profile:** `.stashbase/agents/<name>.toml` in the directory you run from. Commit it so everyone working on the repo gets the same policy.
- **Global profile:** `agents/<name>.toml` in the Stashbase config directory (`~/Library/Application Support/stashbase/agents/` on macOS, `~/.config/stashbase/agents/` on Linux), usable from any directory. Create one with `stashbase agent init <name> --global`.

Both use the same format, so moving a profile between them is a file copy. `--profile-source` picks where to look: `directory`, `global`, or `auto` (the default: the repository profile when present, otherwise the global one). `stashbase agent profiles list` shows each profile's file.

Global profiles used to be `[agent_profiles.<name>]` tables in `config.toml`. Those are no longer read: agent commands stop with an error naming each table until it's moved to its own file.

## Simple Profile Example

```toml
# .stashbase/agents/basic.toml
egress_hosts = ["api.github.com", "registry.npmjs.org"]

[secrets]
vault = "my-app-development"

[secrets.GITHUB_TOKEN]
env = "GH_TOKEN"

[[secrets.GITHUB_TOKEN.rules]]
effect = "allow"
hosts = ["api.github.com"]
methods = ["GET"]
paths = ["/user", "/repos/*"]
```

The child process receives `GH_TOKEN` as a placeholder. When it makes a matching HTTP request (GET to `/user` or `/repos/*` on `api.github.com`), the proxy injects the real token. Any unmatched request is blocked.

### Secrets from Several Vaults

A binding reads the secret with its own name from the root `vault`. Set `from` to read another name, or `vault/NAME` to read from another vault:

```toml
[secrets.GITHUB_TOKEN]
from = "shared/GITHUB_TOKEN"
hosts = ["api.github.com"]

[secrets.LINEAR_API_KEY]
from = "my-app-development/LINEAR_API_KEY"
hosts = ["api.linear.app"]
```

When every binding names its vault like this, you don't need `vault` or `file`. If any binding doesn't, set one of them.

## Filesystem, Network Restrictions, and Sandbox Backends

Restrict what the child can read or write:

```toml
[filesystem]
deny_read = ["~/.ssh", "~/.aws"]
deny_write = ["~/.git"]
```

Paths use explicit prefixes: `~` for home, relative paths for the current directory. A denied directory covers everything under it.

Entries can also be patterns:

```toml
[filesystem]
deny_read = [
  "**/.env*",               # glob: any .env file at any depth below the current directory
  "~/.config/*/token",      # `*` and `?` match within one path segment
  "re:^~/.*\\.pem$",        # regex, prefixed `re:`, matched against the absolute path
]
```

- An entry containing `*` or `?` is a glob. `**` matches any number of directories, and `[a-z]`/`[!.]` character classes work inside globs. Brackets on their own don't make an entry a glob, so a plain path like `~/notes/[old]` keeps its literal meaning.
- An entry prefixed `re:` is a regular expression. It must start with `^/` or `^~/`, and it may only use POSIX constructs: write `[0-9]` instead of `\d`, and group alternatives (`^/(a|b)/...`) instead of using a top-level `|`.
- `path:` forces a literal path, e.g. `path:/data/what?`.
- Like a plain path, a pattern that matches a directory denies everything under it. This holds for regexes ending in `$` too: `re:^/srv/secrets$` also denies `/srv/secrets/key`.
- On macOS, the native backend matches patterns every time a file is accessed, so files the agent creates during the run are covered. Linux and the Docker backend expand patterns once, when the run starts; files created later aren't covered. `stashbase agent validate` warns about this, and `stashbase agent explain` lists each pattern with how it's matched.
- Patterns aren't supported on Windows; validation fails.

By default, enforcement uses the platform-native mechanism (Seatbelt on macOS, `bubblewrap` with its own network namespace on Linux; see [sandboxing](sandboxing.md)). **If Docker is available, prefer `[sandbox] backend = "docker"` instead** — it's meaningfully stronger (allow-list filesystem access, a network-layer firewall on every platform, and it works on Windows too, unlike the native backend).

See **[Sandboxing](sandboxing.md)** for the full picture: both backends, how the Docker backend's network firewall is enforced, custom images, git identity forwarding, login persistence, and Codex/Claude Code OAuth quirks.

## Worktrees

Run the agent in its own git worktree (branch `stashbase/<name>`, inside the repo at `.stashbase/worktrees/<name>`) instead of your checkout, so several agents can work in one repository in parallel:

```toml
[workspace]
worktree = true
```

Or per run: `stashbase agent run --profile coding --worktree -- claude` (`--worktree=false` skips it when the profile turns it on). Works with the native backend and, on macOS/Linux, the Docker backend. Review and merge the agent's work from your checkout with `stashbase agent worktrees list`, `merge <name>` and `clean` — see **[Worktrees](sandboxing.md#worktrees)**.

## Extra Folders

Give the agent other local folders to work on next to the current repo, e.g. a backend checkout beside the CLI:

```toml
[workspace]
extra_paths = ["../backend", { path = "../docs", read_only = true }]
```

Paths are relative to the directory you start the run from (`~/` works too). Entries are read-write unless marked `read_only`. An entry that is the directory you run from is skipped, so a global profile can list a whole set of repos and be used from any of them. Global profiles must use `~/` or absolute paths. See **[Extra folders](sandboxing.md#extra-folders)** for how each backend handles them.

## Config Environment Variables

Set non-sensitive configuration for the agent with `[config_env]`. Values are stored in plaintext in the profile, and both sandbox backends apply them. The Docker backend otherwise starts the container with an empty environment. A value can be a string, a number or a boolean (`PORT = 3000` and `DEBUG = true` work without quotes), and the agent always receives it as a string.

```toml
[config_env]
NODE_ENV = "development"
RUST_LOG = "info"
DATABASE_URL = "postgres://app@localhost:5432/app"
```

- `[config_env]` values take precedence over variables inherited from your shell. They can't replace anything the sandbox sets: proxy and CA variables, `HOME`, `TMPDIR`, `FORCE_COLOR` and anything starting with `STASHBASE_` are rejected. `PATH`, `LD_*` and `DYLD_*` are rejected too, because they control which programs and libraries start the sandbox.
- Each `NAME=value` can be up to 64 KiB, and the whole table up to 256 KiB. That keeps `[config_env]` well within what the operating system accepts when starting the agent. Values can't contain NUL bytes. Keep larger content in a file in the workspace.
- A name that a `[secrets]` or `[personal_credentials]` binding already provides (its `env` name, or a renamed `from` source) is rejected.
- Sensitive values don't belong here. Stashbase checks every value: a sensitive-looking name (`*TOKEN*`, `*PASSWORD*`, `*API_KEY*`, …), a known token format, a URL containing a password, or a long random-looking string triggers a warning in `agent validate`. `agent run` then asks for confirmation before starting, and fails when it can't ask (non-interactive or `--silent`). Flagged values are never printed: `agent profiles show` displays them as `<hidden: looks sensitive>`.
- If a flagged value really isn't secret, acknowledge it so the check skips it:

  ```toml
  [config_env]
  BUILD_HASH = { value = "9f86d081884c7d659a2feaa0c55ad015", not_sensitive = true }
  ```

To set or override a variable for one run without editing the profile, pass `--config-env NAME=VALUE` (repeatable):

```bash
stashbase agent run --profile coding --config-env NODE_ENV=test --config-env PORT=4000 -- claude
```

Flag values go through the same checks as the profile's, including the sensitive-value check: a value that looks sensitive asks for confirmation, or fails the run when it can't ask.

The audit log's `session_started` event lists the names of the variables set for the run (`config_env_names`), never their values.

A complete example profile is in [examples/config-env.toml](agent-profiles/examples/config-env.toml). It includes commented-out lines that show the warning and the validation errors.

## Inherited Shell Variables

The native backend passes your shell's environment to the agent (only `STASHBASE_API_KEY` is removed). A token you exported, like `GITHUB_TOKEN` or `OPENAI_API_KEY`, reaches the agent as a real value and skips the placeholder model. The Docker backend doesn't have this problem: the container gets only the variables the sandbox passes explicitly, so the check below is skipped there.

At startup, a native `agent run` (local or `--remote`) prints one line with how many credential-looking variables the agent would inherit, and `--silent` hides it. `stashbase agent validate --profile <name>` lists them by name. Values are never printed. To keep a variable from the agent, blank it in the profile, bind it under `[secrets]` if the agent needs it, or use the Docker backend:

```toml
[config_env]
GITHUB_TOKEN = ""
```

`[config_env]` overrides inherited variables, and an empty value isn't flagged as sensitive.

The check is best-effort. A name matches if it contains `TOKEN`, `SECRET`, `PASSWORD`, `PASSWD`, `API_KEY`, `APIKEY`, `PRIVATE_KEY` or `CREDENTIAL`. A value matches if it has a known token format (`ghp_`, `sk-`, `AKIA`, ...) or is a URL with a password. Unlike the `[config_env]` check, random-looking values aren't flagged, because a shell environment has too many session ids and hashes. Skipped: values that are paths (`GH_TOKEN_FILE=/run/secrets/gh`), names the sandbox sets, and names a binding or `[config_env]` already provides. A credential with an unusual name, or a capability like `SSH_AUTH_SOCK`, isn't recognized. Use `[filesystem] deny_read` for credential files.

## Network Access and HTTP Rules

By default, the proxy denies all connections. Allow specific destinations:

```toml
egress_hosts = ["api.github.com", "registry.npmjs.org"]
```

`egress_hosts` covers requests that don't carry a credential. A host named in a secret's [credential rules](#http-credential-rules) doesn't need to be listed: the proxy lets through requests that carry that secret and match its rules, and blocks other requests to the host. List a credential host in `egress_hosts` too only when the tool also calls it without the credential.

Use `"*"` for unrestricted internet (but this does not bypass credential rules—each secret still honors its own policy).

Optional: block specific hosts even when egress is broad:

```toml
egress_hosts = ["*"]
deny_hosts = ["api.stashbase.dev"]
```

An allowed hostname can't be used to reach your own machine: if it resolves to a loopback, link-local or cloud metadata address, the proxy refuses the request (`address_denied` in the audit log) unless the profile allows that address too. For a local service behind a custom name, list both: `egress_hosts = ["myapp.test", "127.0.0.1"]`. Profiles with `"*"` already allow every address. An IP address in `deny_hosts` is also blocked when a hostname resolves to it. Private network addresses aren't restricted, and with `--remote` the check covers only the connections made from your machine.

#### Edge case: IP addresses

If a service has no hostname, such as a dev VM on your network, list its exact IPv4 or IPv6 address:

```toml
egress_hosts = ["api.anthropic.com", "192.168.1.50", "fd12:3456::1"]
```

This allows every port on that address. It works in `deny_hosts` and credential rule `hosts` too. Write IPv6 addresses without brackets; they don't work with `--remote` yet, including in an MCP server's URL (where they do need brackets). Ranges (`192.168.1.0/24`) aren't supported. HTTPS works only if the server's certificate covers the IP address, so prefer a hostname when there is one.

Over plain HTTP, a secret bound to an IP address is sent unencrypted from the proxy to the server, so do that only on a network you trust.

### Credentials your tools hold themselves

The proxy recognizes a credential only by its Stashbase placeholder. Any other credential a tool uses is forwarded like a request without one: wherever `egress_hosts` allows the host (everywhere with `"*"`), with no secret rules and no secret named in the audit log. Where such credentials come from:

- **Docker:** only from inside the sandbox — a login saved in the [sandbox home](sandboxing.md#login-persistence) (`gh auth login`, `aws configure`), a custom image, or files in the working directory. Your host's environment and home directory aren't passed in.
- **Native:** also from your machine — exported shell variables (`GH_TOKEN`, `AWS_*`, …), credential files in your home directory (`~/.config/gh`, `~/.aws`) unless listed in `deny_read`, and your keychain (`gh` on macOS). SSH keys don't go through the proxy at all; deny `~/.ssh` to keep them out.

The coding agents' own logins work this way too, which is why Claude Code and Codex need their API and login hosts in `egress_hosts` (see [Codex and subscription login](sandboxing.md#codex-and-subscription-login)).

To keep a tool's access under the profile, bind its credential as a secret (e.g. `GH_TOKEN` for `gh`), and prefer the Docker backend for a clean environment.

## HTTP Credential Rules

Define which hosts, methods, and paths may receive each credential:

```toml
[secrets.GITHUB_TOKEN]
env = "GH_TOKEN"

[[secrets.GITHUB_TOKEN.rules]]
effect = "allow"
hosts = ["api.github.com"]
methods = ["GET"]
paths = ["/repos/*/*", "/repos/*/*/issues*"]

[[secrets.GITHUB_TOKEN.rules]]
effect = "deny"
hosts = ["api.github.com"]
methods = ["DELETE"]
paths = ["*"]
```

- Rules are unordered; a matching `deny` always blocks the credential.
- Paths use `*` as a wildcard; query strings are ignored.
- At least one matching `allow` rule is required for injection.
- Methods are normalized to uppercase (`GET`, `POST`, etc.).

See [credential-policies.md](./agent-profiles/credential-policies.md) for detailed rule syntax.

### Body conditions

See [request-conditions.md](./agent-profiles/request-conditions.md) for the full guide to body and argument conditions, with examples.

The same `POST` can save a draft or send to a customer. An optional `body` on a rule matches JSON request bodies, with the same conditions as [MCP argument conditions](#argument-conditions):

```toml
[[secrets.MAIL_KEY.rules]]
effect = "allow"
hosts = ["api.mail.example"]
methods = ["POST"]
paths = ["/v1/messages"]
body = { send = false, to = ["support@acme.com", "ops@acme.com"] }

[[secrets.PAYMENTS_KEY.rules]]
effect = "allow"
hosts = ["api.example.com"]
methods = ["POST"]
paths = ["/v1/payouts"]
body = { currency = "usd", amount = { min = 1, max = 5000 }, "destination.type" = "bank" }
```

`allow_fields` works the same way as for MCP rules: with it set, the body may contain only fields named in `body` or `allow_fields`, and others are refused with `reason=unlisted_field:body.<field>`. A rule with only `allow_fields` also reads the body.

Policy tests can send a body, so these rules can be checked without a request:

```toml
[[policy_tests]]
secret = "MAIL_KEY"
method = "POST"
host = "api.mail.example"
path = "/v1/messages"
body = '{"send": true, "to": ["support@acme.com"]}'
expect = "deny"
```

The body is read as JSON. A case without `body` is evaluated like a request without one, so it never meets body conditions. See [examples/http-body-conditions.toml](./agent-profiles/examples/http-body-conditions.toml) for a profile you can run against httpbin.org without a real key.

A rule without `body` behaves as before, and the proxy streams the request without reading it. When a credential has a rule with `body` that matches the host, method and path, the proxy reads the body before injecting the credential and forwards exactly the bytes it checked.

The body is readable only when `Content-Type` is `application/json` or `application/*+json`, there is no `Content-Encoding`, it is at most 1 MiB, and it is a JSON object without repeated keys. Any other body, including no body, fails closed: allow rules with `body` don't match and deny rules with `body` do.

A refused request returns 403 naming the rule and field, for example `The supplied credential is not allowed for this request (rule 1: body.send)`, and the audit log records `reason=allow_condition_failed:body.send` (or `deny_condition_matched:…`, `body_unreadable:encoding`), never the values. `stashbase agent validate` warns when an allow rule without `body` makes body conditions moot and that deny rules with `body` are best-effort. `stashbase agent explain` reports a request decided only by body conditions as eligible only if the body meets them. The remote proxy (`--remote`) enforces the same conditions.

## MCP Tool Restrictions

MCP servers, over HTTP or stdio, can be configured with tool-level access control. An HTTP server:

```toml
[secrets.LINEAR_API_KEY]
env = "LINEAR_API_KEY"

[[secrets.LINEAR_API_KEY.rules]]
effect = "allow"
hosts = ["mcp.linear.app"]
methods = ["GET", "POST"]
paths = ["/mcp"]

[mcp_servers.linear]
url = "https://mcp.linear.app/mcp"
binding = "LINEAR_API_KEY"
allow_tools = ["ListIssues", "ListTeams"]
```

The HTTP rule controls credential injection at the endpoint. The MCP rule controls which tools the agent may call. Omit `allow_tools` or leave it empty to deny all tools by default. Use `allow_tools = ["*"]` to allow all tools (a matching `deny_tools` still takes precedence).

### stdio servers

A stdio server is declared with `command` instead of `url`. `stashbase agent run` starts it, not the agent, so the agent can't talk to it without going through the profile's rules:

```toml
[secrets.GITHUB_TOKEN]
env = "GH_TOKEN"

[[secrets.GITHUB_TOKEN.rules]]
effect = "allow"
hosts = ["api.github.com"]
methods = ["GET", "POST"]
paths = ["/repos/acme/*"]

[mcp_servers.github]
command = "npx"
args = ["-y", "@modelcontextprotocol/server-github"]
env = { GITHUB_PERSONAL_ACCESS_TOKEN = { binding = "GITHUB_TOKEN" } }
allow_tools = ["get_issue", "list_issues", "create_issue"]
```

Point your agent at `stashbase agent mcp connect <server>` in place of the server's own command, once:

```bash
claude mcp add github -- stashbase agent mcp connect github
codex mcp add github -- stashbase agent mcp connect github
```

Any agent that starts stdio MCP servers from a command works the same way, and the same registration works with every sandbox backend and with `--remote`. With the Docker sandbox, the agent reads its config from the sandbox's home volume, so register the server inside `stashbase agent docker shell` (see [Login persistence](sandboxing.md#login-persistence)). Outside `stashbase agent run` the command exits with an error.

Each time the agent connects, the run starts a fresh server where the agent can't reach its input and output: a separate process under the agent's own sandbox, or with `[sandbox] backend = "docker"`, a separate container from the agent's image, with the same mounts and the same firewalled network. Install the server's runtime (`npx`, `uvx`) in the image the agent uses. The Docker sandbox needs no Stashbase CLI in the image: the run mounts a small `stashbase` stand-in that only connects to the run (it needs `bash`). Either way the server's network goes only through the Agent Proxy. The proxy checks every message against `allow_tools`, `deny_tools` and `tool_rules`, exactly as for an HTTP server. A refused call never reaches the server; the agent gets a JSON-RPC error with the same message an HTTP server's 403 carries, and `tools/list` leaves out the tools the agent can't call. The server stops when the agent disconnects.

The server's environment is the agent's, plus `env`. On the native backend that includes your shell's variables, just as for the agent (see [Inherited Shell Variables](#inherited-shell-variables)); a variable blanked in `[config_env]` is blanked for the server too. A plain value is set as is; `{ binding = "NAME" }` sets the `[secrets]` binding's placeholder, never its value. The server's own HTTP calls go through the proxy like the agent's, so the binding's HTTP rules decide where the real credential is injected: in the example, GitHub calls outside `acme` carry only the placeholder. Credentials the server would use outside HTTP (a database URL, say) can't be given to it this way. `cwd` sets the server's working directory, relative to the run's.

The server's stderr is written to `mcp-logs/<session>/<server>.log` next to the audit log. Its first start may include a download (`npx -y`), which can exceed an agent's MCP startup timeout; raise it if so (Codex `startup_timeout_sec`, Claude Code `MCP_TIMEOUT`).

With `--remote`, servers run on this machine and their HTTP calls go through the remote Agent Proxy like the agent's own.

`stashbase agent mcp tools`, `configure` and `verify` start the server the way `agent run` would, in the current directory, to list its tools: under the native sandbox, or in a container for a Docker profile, with the profile's egress and no secrets loaded.

Examples: [examples/github-stdio.toml](./agent-profiles/examples/github-stdio.toml) (read-only) and [examples/github-create-private-repo.toml](./agent-profiles/examples/github-create-private-repo.toml) (reads, plus private, empty repositories, enforced on both the tool call and the GitHub request).

### Argument conditions

See [request-conditions.md](./agent-profiles/request-conditions.md) for the full guide, shared with HTTP body conditions.

A tool name often isn't enough: the same tool can draft or send, create or update. `[[mcp_servers.*.tool_rules]]` allows or denies a tool only when its call arguments match:

```toml
[mcp_servers.linear]
url = "https://mcp.linear.app/mcp"
binding = "LINEAR_API_KEY"
allow_tools = ["ListIssues", "ListTeams"]

# Create issues in one team only. ENG is the team's key, as in ENG-123.
[[mcp_servers.linear.tool_rules]]
effect = "allow"
tools = ["CreateIssue"]
arguments = { "team.key" = ["ENG"] }
allow_fields = ["title", "description", "priority"]
```

Each key under `arguments` is a field of the call's `params.arguments`, with dots for nested objects (`"project.id"`). Each value is one condition:

| Condition | Holds when the field |
|---|---|
| `mode = "draft"` (string, number or bool) | equals the value, with the same JSON type (`"5"` is not `5`) |
| `to = ["a@acme.com", "b@acme.com"]` | is one of the values; for an array field, is non-empty and every element is one of them |
| `amount = { min = 1, max = 5000 }` | is a number in the range; both bounds are inclusive and optional |
| `id = { absent = true }` | is missing or `null` |

All conditions in a rule must hold, separate rules are alternatives, and a matching deny always wins. `allow_tools` and `deny_tools` are tool rules without conditions, so a tool listed in `allow_tools` (or covered by `allow_tools = ["*"]`) is allowed with any arguments and its conditioned allow rules have no effect. `stashbase agent validate`, `agent mcp tools` and `agent mcp configure` warn when that happens. A field that is missing, `null` or of another type fails every condition except `absent`.

Arguments that aren't a JSON object fail closed: allow rules with conditions don't match and deny rules with conditions do. The proxy also rejects JSON-RPC batch requests and request bodies that repeat a key, so it never decides on a different reading of the request than the MCP server.

Conditions only check the fields they name, so other fields pass unchecked. To allow nothing else, list the remaining fields in `allow_fields`; any other field fails the rule (`reason=unlisted_field:arguments.bcc`):

```toml
[[mcp_servers.mail.tool_rules]]
effect = "allow"
tools = ["send_message"]
arguments = { to = ["support@acme.com"] }
allow_fields = ["subject", "text"]   # nothing besides to, subject and text
```

A listed field allows everything under it (`"meta"` allows `meta.anything`). A field that only leads to listed paths may contain just those: with `"project.id"` listed, `project.owner` is refused. `allow_fields = []` allows only the fields with conditions. `allow_fields` is for allow rules; deny rules reject it.

Prefer allow rules with conditions. A deny with conditions is best-effort, because an agent can often reach the same result with other arguments, and `stashbase agent validate` warns about it. Conditions check single calls; they don't limit how many calls the agent makes.

A refused call returns 403 (a JSON-RPC error for a stdio server) with the field that decided it, for example `MCP tool arguments are not allowed by the agent profile (arguments.team)`. The audit log records the same as `reason=allow_condition_failed:arguments.team`, never the argument values. `stashbase agent mcp check` shows whether a tool is allowed only under conditions. The remote proxy (`--remote`) enforces the same conditions.

Argument names come from the MCP server, and a misspelled field never matches, so its allow rule denies every call. `stashbase agent mcp tools --profile <name> --server <server> --tool <tool>` lists the tool's arguments (dotted paths, types, required, allowed values) and the profile's rules for it. Without `--tool`, the command warns about rule fields a tool doesn't declare and about tools the server doesn't offer. See [examples/linear-tool-rules.toml](./agent-profiles/examples/linear-tool-rules.toml).

## API Hooks

Hooks that call the Stashbase API (dependency checking, secret scanning) must be granted explicitly:

```toml
allow_hooks = ["dependency_check", "secret_scan"]
```

The child receives only a scoped local broker token, never your API key. Hooks are disabled by default.

`dependency_check` works with the hooks from `stashbase agent hooks deps install`. With the native backend they run your installed CLI, which asks the Agent Proxy to call the API. The Docker image has no Stashbase CLI, so in a Docker run a small stand-in is mounted as `stashbase` inside the container: it forwards the hook's input to the Agent Proxy, which runs `stashbase agent hooks` on the host, confined the same way as the secret scan below, and returns its answer. If the proxy can't be reached, the stand-in blocks the command instead of letting the install through unchecked. In a Docker run the agent can't see the global hook config in your home directory. Either install the hook per repository (without `--global`; the container sees the repo), or install it into the Docker sandbox's own home, which every Docker run shares: `stashbase agent hooks deps install claude --docker` (likewise `check` and `uninstall`).

`secret_scan` lets the git hooks from `stashbase scan install` run inside the sandbox. The hook sends only a token to the Agent Proxy, which runs `stashbase scan staged` (or `unpushed`) on the host, in the run's working directory, with your key. Because the agent can edit the repo's scan config, these scans ignore its `match` and `output-dir` settings; `excluded-files` and `ignored-secrets` still apply. The host-side scan is confined, so a symlink or a `.git` redirect planted by the agent can't point it at your other files. On Linux it sees only system files plus the run's working tree, git directories and the CLI binary. On macOS it can't read file contents anywhere users' data lives (home directories, `/Volumes`, `/tmp`, `/var/folders`, `/opt`) except those same run paths; system files stay readable, and file names and sizes stay visible because path lookup needs them. The profile's `deny_read` entries stay denied on both. This uses Seatbelt on macOS and bubblewrap on Linux; where neither is available (including Windows), a profile with `secret_scan` refuses to start. Restricted scans also stop at 1 MiB per changed file, 32 MiB in total, 10,000 files or 1,000 commits; larger changes have to be committed from outside the sandbox. The hook needs `curl` in the sandbox (the default Docker image has it). Hooks installed before this existed need `stashbase scan install` once more to pick up the sandbox-aware block. Without `secret_scan`, a scan hook inside the sandbox fails with a message pointing here.

## Audit Logs and Session Revocation

`agent run` writes a local JSONL audit log of proxy events—host, method, action, status code, and byte counts. No secret values, placeholders, or request bodies are logged. Startup prints the audit session ID and log path.

View audit events:

```bash
stashbase agent logs list
stashbase agent logs --session <id> --action injected
```

### Allowing a blocked host

When the proxy blocked something, `agent run` ends with one line pointing to the review:

```bash
stashbase agent allow                     # the most recent run (or --session <id>)
stashbase agent allow <event-id>          # one block, e.g. from agent logs
```

It reads the run's blocks from the audit log and lets you pick blocked hosts to add to `egress_hosts` in the profile the run used. It shows the change and asks first (`--yes` skips the prompt). Hosts in `deny_hosts` are left alone. Other blocks (credential rules, MCP tools, filesystem) are listed with what decided them, to edit by hand; `stashbase agent explain` shows which rule applies.

You don't have to stop the agent. While a local run is still going, run `stashbase agent allow` in another terminal and choose whether to allow the hosts for this run only or save them to the profile too. Either way the agent can retry right away. `--this-run` picks the first option without asking. Hosts allowed this way get no credentials, `deny_hosts` still wins, and the audit log records each one as `host_allowed_by_user`. If the run has ended, the change applies from the next run. Remote sessions (`--remote`) can't be changed while they run.

The agent itself gets a 403 whose `hint` says the block is profile policy and to ask you, so it doesn't keep retrying. Its `id` and `details.session_id` name the block and the run.

List and revoke active sessions:

```bash
stashbase agent sessions list
stashbase agent sessions revoke <session-id>
```

Without a Stashbase account, both work on local sessions only.

## Personal Credentials

Personal credentials are account-specific secrets available only in remote sessions. They are never fetched, printed, or stored locally.

```toml
[personal_credentials.MY_TOKEN]
env = "MY_TOKEN"

[[personal_credentials.MY_TOKEN.rules]]
effect = "allow"
hosts = ["api.example.com"]
methods = ["GET", "POST"]
paths = ["/v1/*"]
```

See [personal-credentials.md](./agent-profiles/personal-credentials.md) for more details.

## Integration Examples

Common patterns for GitHub, Codex, Claude Code, and generic HTTP APIs:

See [integrations.md](./agent-profiles/integrations.md) for practical examples. Starter profiles for OpenCode and Antigravity CLI are in [examples/opencode.toml](./agent-profiles/examples/opencode.toml) and [examples/antigravity.toml](./agent-profiles/examples/antigravity.toml).

## Validate and Inspect Profiles

```bash
stashbase agent validate --profile my-profile
stashbase agent profiles show my-profile
stashbase agent explain --profile my-profile \
  --host api.github.com --method GET --path /user
```

## Limitations

The proxy is HTTP/HTTPS only and designed for standard developer tools. It does not support:
- SSH, Git-over-SSH, raw TCP/UDP, databases, local sockets
- Tools that bypass `HTTP_PROXY` environment variables
- Request-body or query-parameter injection (credentials are header-only)
- Process-level isolation (same-user processes can still access broader system credentials)

For stronger filesystem and network isolation than the native backend provides, see [Sandboxing](sandboxing.md).

## Full Reference

This is a lightweight local guide. For comprehensive documentation on advanced features, policy regression tests, compatibility matrices, and operational details, see https://docs.stashbase.dev/agents.
