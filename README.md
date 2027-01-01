<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/stashbase-lockup-white.svg">
    <img src="docs/assets/stashbase-lockup-black.svg" alt="Stashbase" width="220">
  </picture>
</h1>

<p align="center">
  <a href="https://github.com/stashbase/cli/releases/latest"><img src="https://img.shields.io/github/v/release/stashbase/cli?style=flat-square&labelColor=0a0a0a&color=262626&label=release" alt="Latest release"></a>
  <a href="LICENSE.txt"><img src="https://img.shields.io/github/license/stashbase/cli?style=flat-square&labelColor=0a0a0a&color=262626" alt="License: Apache-2.0"></a>
</p>

<p align="center">
  <a href="https://stashbase.dev">Website</a> ·
  <a href="https://docs.stashbase.dev/cli">Docs</a> ·
  <a href="#threat-model-and-security-boundary">Threat model</a> ·
  <a href="SECURITY.md">Security</a> ·
  <a href="https://github.com/stashbase/cli/releases">Releases</a>
</p>

**Give AI agents access without giving them the keys.**

By default, a coding agent can do anything you can: read your `.env` and SSH keys, call any host, use every login on your machine. Stashbase lets agents work on their own, without losing control. The agent holds a placeholder, and the proxy adds the real key only when your rules allow it.

Set the rules once, in a profile, for the APIs, MCP tools and files an agent can use. A sandbox enforces them, and every request is logged. Run the agent on your laptop, a server or in the cloud.

It's open source, and running agents on your own machine with keys from a local file needs no account. With one, you can keep keys in [vaults shared with your team](#secrets-and-teams).

## Install

```bash
# macOS (Apple Silicon) and Linux (x64)
curl -fsSL https://stashbase.dev/cli/install.sh | bash
```

Homebrew, Windows and direct downloads: see [Installation](#installation).

## Quickstart

**1. See what an agent can read today.** Run this in a project:

```bash
stashbase agent check
```

```text
An agent started here without a sandbox can read:
  5 likely secrets in 2 .env files
  1 file looks like production
  3 logins or keys in your home folder

It can send data to any host your machine can reach.

Project files
  .env.production  (2 likely secrets, production)
  .env  (3 likely secrets)

Your home folder
  ~/.ssh  (SSH keys)
  ~/.aws/credentials  (AWS)
  ~/.config/gh/hosts.yml  (GitHub CLI)
```

It prints names and counts, never values, and sends nothing.

**2. Set the rules.** Pick your agent and the credentials it may use, then accept the recommended settings or customize them:

```bash
stashbase agent init
```

The recommended settings hide `~/.ssh`, `~/.aws`, `.env` and the credential files `agent check` found, make `.git` read-only, and allow only the hosts your agent needs to work. The profile is named after the agent.

**3. Run your agent.** For Claude Code:

```bash
stashbase agent run --profile claude -- claude
```

If the agent needs a host you haven't allowed, run `stashbase agent allow` in another terminal. You can allow it for this run or save it to the profile, and the agent can retry right away.

**Or let your agent set it up.** Paste this into Claude Code or Codex:

```text
Follow https://stashbase.dev/setup.md and set up Stashbase in this project.
```

To have it write or change profiles later, add the [Stashbase skills](https://github.com/stashbase/skills) with `npx skills add stashbase/skills`. Use them in a normal session, not inside `agent run`.

Rather start from an example? Copy a profile from [stashbase/agent-profiles](https://github.com/stashbase/agent-profiles): protect `.env`, packages only, GitHub and Stripe read-only, Linear MCP read-only.

## What You Control

A profile is a TOML file in your repository (`.stashbase/agents/<name>.toml`), or a global one you can use from any directory. Check your changes with `stashbase agent validate --profile <name>`.

### Credentials

```toml
file = "/Users/you/.secrets/agent.env"   # keep it outside the project

[filesystem]
deny_read = ["~/.secrets"]

[secrets.GH_TOKEN]
[[secrets.GH_TOKEN.rules]]
effect = "allow"
hosts = ["api.github.com"]
methods = ["GET"]
paths = ["/repos/my-org/*"]
```

The agent gets a placeholder. The [Agent Proxy](docs/agent-proxy.md) swaps in the real token only for requests that match the rules, so this one can read from `my-org` and nothing else. With an account, the values can come from [a shared vault](#secrets-and-teams) instead of a file.

### MCP tools

```toml
[mcp_servers.linear]
url = "https://mcp.linear.app/mcp"
binding = "LINEAR_API_KEY"
allow_tools = ["ListIssues", "ListTeams"]

[secrets.LINEAR_API_KEY]
[[secrets.LINEAR_API_KEY.rules]]
effect = "allow"
hosts = ["mcp.linear.app"]
methods = ["GET", "POST"]
paths = ["/mcp"]
```

The agent doesn't see tools you haven't allowed, and calls to them are refused. This works for [local stdio servers](docs/agent-profiles.md#stdio-servers) too.

### Network

```toml
egress_hosts = ["api.anthropic.com", "platform.claude.com", "registry.npmjs.org"]
```

Everything else is blocked, including connections that try to go around the proxy.

### Files

```toml
[filesystem]
deny_read = ["**/.env*", "~/.ssh", "~/.aws"]
deny_write = [".git"]
```

With Docker, the agent sees only the folder you start it in and any [extra folders](docs/agent-profiles.md#extra-folders) you list.

### Package installs

Block suspicious npm, Bun, pnpm and Yarn packages before Claude Code, Codex or Cursor installs them:

```bash
stashbase agent hooks deps install claude
```

Inside `agent run`, also add `allow_hooks = ["dependency_check"]` to the profile. The check needs an account. See [Dependency hooks](docs/dependency-hooks.md).

**More:** [all profile settings](docs/agent-profiles.md) · [rules on request bodies](docs/agent-profiles/request-conditions.md) · [integration examples](docs/agent-profiles/integrations.md)

## Where Agents Run

The same profile format works in each place.

| Where | How | Account |
|---|---|---|
| **Your machine** | `agent run`, using the sandbox built into macOS or Linux | No |
| **Docker** | `agent run --docker-sandbox true`, the [stronger sandbox](#threat-model-and-security-boundary) | No |
| **Separate git worktrees** | `agent run --worktree`, so several agents can work on one repository | No |
| **Your own server** | [`stashbase ssh`](#your-own-server), over your own SSH setup | No |
| **Cloud sandbox** | [`agent run --cloud`](#cloud-sandboxes), keeps running after you close your laptop | Yes |

### Docker

The [stronger sandbox](#threat-model-and-security-boundary): the agent sees only the folder you start it in. Claude Code and Codex are already in the image, and you can use your own.

```bash
stashbase agent run --docker-sandbox true --profile claude -- claude
```

To make it the default, set `backend = "docker"` under `[sandbox]` in the profile. See [Sandboxing](docs/sandboxing.md#docker-backend).

### Several agents at once

Each agent gets its own git worktree and branch, so they don't touch each other's files or yours:

```bash
stashbase agent run --worktree --profile claude -- claude
stashbase agent worktrees list
stashbase agent worktrees merge amber-river-storm   # after you've reviewed the work
```

See [Worktrees](docs/sandboxing.md#worktrees).

### Your own server

Install Stashbase on a Linux machine you reach over SSH, then connect. Agents keep running there when you disconnect:

```bash
stashbase ssh install mybox   # a host from ~/.ssh/config, or user@host
stashbase ssh setup mybox
stashbase ssh open mybox
```

See [A machine you reach over SSH](docs/ssh.md).

### Cloud sandboxes

Run the agent in its own virtual machine in the cloud. Stashbase copies your checkout there, applies the same profile, and the agent keeps working after you close your laptop. Needs an account.

```bash
stashbase agent run --cloud --profile claude -- claude
stashbase sandboxes list
stashbase sandboxes connect <ID>   # go back to a running agent
git fetch sandbox                  # get its commits
```

The profile can't use a local `file`, so keep its keys in a [vault](#secrets-and-teams). If it uses the Docker sandbox, add `--docker-sandbox=false`.

See [Cloud sandboxes](docs/cloud-sandboxes.md).

### Remote sessions

The agent runs on your machine, but the credentials stay in Stashbase and never reach it. You can watch or stop the session from the dashboard. Needs an account with an active plan.

```bash
stashbase agent run --remote --profile claude -- claude
```

See [Remote sessions](docs/remote-sessions.md).

## While It Runs and After

```bash
stashbase agent allow              # see what was blocked, and allow what you choose
stashbase agent logs --follow      # watch requests as they happen
stashbase agent logs --since 24h   # what agents did today
stashbase agent sessions list      # agents running now
stashbase agent sessions revoke <session-id>   # cut one off
```

Logs stay on your machine and record the host, method, credential name and decision, never secret values or request bodies. See [Audit logs](docs/agent-proxy.md#audit-logs-and-session-revocation).

## Secrets and Teams

Optional, with a [Stashbase account](https://stashbase.dev). Keep your team's secrets in vaults instead of passing `.env` files around, and let people and agents use the same ones.

```bash
stashbase login                                               # connect your account
stashbase vaults create my-app-development                    # one vault per app and stage
stashbase secrets upload .env --vault my-app-development      # upload what you have
stashbase run --vault my-app-development -- npm run dev       # run your app with them
```

To let an agent use them, point the profile at the vault instead of a file. The agent still sees only placeholders:

```toml
[secrets]
vault = "my-app-development"
```

- **Access per vault:** give people and teams a viewer, editor or admin role.
- **History:** see who changed or used each secret, and roll back a change.
- **Personal credentials:** each person's own keys, which teammates can't see, for [remote sessions](docs/remote-sessions.md).
- **Secret scanning:** catch hardcoded secrets before they are committed, with `stashbase scan staged` or a git hook.

See [Secret Management](docs/secrets.md) for all commands.

## Threat Model and Security Boundary

Stashbase limits what an agent can reach when it makes a mistake, follows a prompt injection, or runs a bad command. How much it limits depends on the sandbox:

| | Native (default) | Docker |
|---|---|---|
| **Files** | Everything you can read, except what the profile hides | Only the working folder and folders you list, minus what the profile hides |
| **Network** | Only allowed hosts, enforced by the OS sandbox | Only allowed hosts, enforced by a firewall |
| **Your shell's variables** | Passed on, except `STASHBASE_API_KEY` and bound secrets. A token you exported is visible | Not passed on |
| **Platforms** | macOS, Linux, WSL2 | macOS, Linux; Windows with Docker Desktop is not fully tested yet |
| **Agents** | Any command-line agent | Claude Code and Codex built in, others through [your own image](docs/sandboxing.md#custom-images) |

**Use Docker when you can.** It is the stronger of the two. Set it in the profile:

```toml
[sandbox]
backend = "docker"
```

**What it doesn't protect against**

- **Anything outside the sandbox.** Another process running as your user can read your files, memory and stored keys.
- **Kernel or container escapes.** Neither sandbox is a virtual machine.
- **Misuse of what you allow.** An agent can send anything it can read to a host you allowed, so keep the list short.
- **Logins the agent already has.** Rules apply to credentials bound in the profile. A token the agent finds elsewhere works on any allowed host.
- **Other Docker runs.** They share one home folder, including the agent's login and chat history, across projects.
- **Untrusted repositories.** A repository's own profile decides which secrets are used and where they go. Read it before you run it.

See [Sandboxing](docs/sandboxing.md) for how each part is enforced, and [SECURITY.md](SECURITY.md) to report a problem.

## Installation

Available for macOS on Apple Silicon, Linux x64 and Windows x64. Intel Macs are not supported. You can also download any version from [releases](https://github.com/stashbase/cli/releases).

### macOS

Use the installation script:

```bash
curl -fsSL https://stashbase.dev/cli/install.sh | bash
```

Or [Homebrew](https://brew.sh):

```bash
brew tap stashbase/homebrew-stashbase
brew trust stashbase/stashbase
brew install stashbase
```

### Linux

Use the installation script:

```bash
curl -fsSL https://stashbase.dev/cli/install.sh | bash
```

### Windows

For general commands, use the native Windows CLI via [Scoop](https://scoop.sh):

```bash
scoop bucket add stashbase https://github.com/stashbase/scoop-stashbase
scoop install stashbase
```

**For `agent run`**, use the Linux CLI in WSL2 (Stashbase needs Linux process containment). Enable systemd and disable Windows interop in `/etc/wsl.conf`:

```ini
[boot]
systemd=true

[interop]
enabled=false
appendWindowsPath=false
```

Then run `wsl --shutdown` from Windows, and install/run Stashbase inside WSL2. Keep agent workspaces in the WSL filesystem (not under `/mnt/c`).

For everything else, see the [full documentation](https://docs.stashbase.dev/cli).

## Contributing, License, and Contact

### Contributing

Bug fixes, documentation improvements, and improvements of all kinds are always welcome. See [CONTRIBUTING.md](./CONTRIBUTING.md) for details.

### License

Stashbase CLI is licensed under the [Apache License 2.0](https://www.apache.org/licenses/LICENSE-2.0). See [LICENSE.txt](LICENSE.txt) for details.

### Contact

For questions or feedback, contact us at [support@stashbase.dev](mailto:support@stashbase.dev).

## Telemetry

The CLI sends privacy-preserving usage telemetry for a small set of commands: setup, login, secrets pull, secrets push, run, secrets schema pull, scan install, ssh install, and agent init, run and docker build. It never includes
commands or arguments, paths, secrets, hosts or policy contents, and is never
sent from sandboxes or CI. Opt out with `stashbase config telemetry disable`,
`STASHBASE_TELEMETRY=0` or `DO_NOT_TRACK=1`. See [docs/telemetry.md](docs/telemetry.md).
