# Secret Management

The CLI also supports traditional secret management for developers and CI/CD. Projects, environments, `stashbase run` with a project and secret scans need a [Stashbase account](https://stashbase.dev). To run coding agents, start with the [README](../README.md).

## CLI Profiles

Use profiles when you work with more than one Stashbase workspace. Each profile's API key is stored separately in the OS secure credential store; the config file contains only the profile name and optional workspace label.

```bash
# Create a profile and enter its API key when prompted.
stashbase config profile add acme --workspace acme-production

# Make it your usual profile.
stashbase config profile use acme

# Use a profile for one command or an automation run.
STASHBASE_PROFILE=acme stashbase projects list
```

Selection uses `STASHBASE_PROFILE`, then the configured default profile (or `default`). `--api-key` and `STASHBASE_API_KEY` override the selected profile's stored key, which is useful in CI.

## First-time Setup

After installing Stashbase CLI, run:

```bash
stashbase setup
```

This creates your initial profile (defaults to `default`) and prompts for your Stashbase API key. If you skip the API key, set it later with `stashbase config api-key set`.

For full documentation, visit [Stashbase CLI Documentation](https://docs.stashbase.dev/cli).

## Authentication

Generate an API Key in your Stashbase workspace at **API Keys → Personal API Keys → Create API Key**.

```bash
# Interactively set your API key
stashbase config api-key set

# Or set it via stdin (from environment variable or another secret manager)
printf '%s' 'sb_personal_35tnv...' | stashbase config api-key set --stdin
```

API keys are stored in your OS secure credential store:
- macOS: Keychain
- Linux: Secret Service (`secret-tool`)
- Windows: DPAPI-encrypted local secret file

When no credential store is available, such as on a server you reach over SSH (no Secret Service, or a locked Keychain), the key is stored in `credentials.toml` next to `config.toml`, readable only by you, and the CLI says so once when it saves the key. `stashbase agent run` hides that file from agents using the native sandbox, the same way it keeps `STASHBASE_API_KEY` out of their environment. On a shared or remote machine, prefer a key with narrow access, such as an environment account, over your personal key.

## List and Export Secrets

```bash
# List all projects
stashbase projects list

# List environments in a project
stashbase environments list -p <PROJECT>

# List secrets in a project/environment
stashbase secrets list -p <PROJECT> -e <ENVIRONMENT>

# Export an environment schema (names and metadata, no values)
stashbase secrets schema pull --project <PROJECT> --environment <ENVIRONMENT>
```

The schema export writes `env.schema.yaml` with project/environment metadata and secret names, never values or IDs. Use `--output <PATH>` for a different location.

## Run Commands with Injected Secrets

For one-off commands or CI/CD, use `stashbase run` to load secrets and execute a command:

```bash
# Load from interactive selection
stashbase run -- npm run dev

# Load from a project and environment
stashbase run -p <PROJECT> -e <ENVIRONMENT> -- npm run dev

# Load from a local dotenv, YAML, or JSON file
stashbase run --file .env.production -- npm run dev
stashbase run --file secrets.yaml -- npm run dev
```

For proxy mode on `stashbase run` (not `agent run`), use `--proxy` with optional `--proxy-port`:

```bash
stashbase run --proxy --only GH_TOKEN -- gh workflow run deploy.yml
stashbase run --proxy --proxy-port 8787 --only GH_TOKEN -- gh auth status
```

This is the same proxy mechanism as `agent run`, but designed for individual commands rather than long-lived agents. It is a feasibility experiment, not a production isolation boundary. HTTPS rewriting uses TLS interception, so the proxy creates a temporary local CA and passes its path via `SSL_CERT_FILE`, `CURL_CA_BUNDLE`, and `GIT_SSL_CAINFO`. Tools that ignore these variables, pin certificates, use HTTP/2-only traffic, or bypass proxy environment variables will not work.

## Generate Utility Values

```bash
# Generate random UUIDs and values
stashbase generate uuid v4
stashbase generate random hex --bytes 16 --uppercase
stashbase generate random base64 --length 32 --uppercase

# Generate hashes
stashbase generate hash "my-secret-value"
stashbase generate hash "my-secret-value" --algorithm sha512

# Generate passphrases and SSH key pairs
stashbase generate passphrase --words 6 --separator "-"
stashbase generate ssh-keypair --out ~/.ssh/id_stashbase --comment "you@company.com"
```

## Scan for Hardcoded Secrets

Detect accidental credential commits before they reach version control:

```bash
# Scan staged files
stashbase scan staged

# Scan all changed files (staged and unstaged)
stashbase scan changes

# Scan commits ready to push
stashbase scan unpushed

# Install hook into Husky pre-commit
stashbase scan install pre-commit --file .husky/pre-commit

# Install both pre-commit and pre-push hooks
stashbase scan install --all

# Remove hook from Husky
stashbase scan uninstall pre-commit --file .husky/pre-commit
```

In a `stashbase agent run` session, these hooks need `allow_hooks = ["secret_scan"]` in the agent profile: the scan then runs on the host with your key, confined to the run's files. See [Agent Profiles](agent-profiles.md#api-hooks).

## Diagnose CLI Setup

```bash
# Run local diagnostics
stashbase doctor

# Include API authentication check
stashbase doctor --auth-check

# Show detailed output
stashbase doctor --verbose
```
