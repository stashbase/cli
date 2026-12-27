use std::path::PathBuf;

use clap::{Args, Subcommand, ValueEnum};

use super::deps::AgentHooksCommand;
use super::sandboxes::SandboxSize;

#[derive(Debug, Args)]
pub struct AgentCommand {
    #[command(subcommand)]
    pub subcommand: AgentSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum AgentSubcommand {
    /// Manage agent hooks
    Hooks(AgentHooksCommand),
    /// Create an agent profile interactively, or a safe starter template with a name
    Init(AgentInitCommand),
    /// Show which credentials a coding agent started here could read, and where it could send them
    Check(AgentCheckCommand),
    /// Run an agent through the Stashbase Agent Proxy
    Run(AgentRunCommand),
    /// List active agent sessions
    Sessions {
        #[command(subcommand)]
        command: AgentSessionsSubcommand,
    },
    /// Validate an agent profile without loading secrets or starting a proxy
    Validate(AgentValidateCommand),
    /// Explain how an agent profile would handle an HTTP request without loading secrets
    Explain(AgentExplainCommand),
    /// Run local, declarative policy regression tests without loading secrets or making requests
    Policy(AgentPolicyCommand),
    /// List and inspect available agent profiles without loading secrets
    Profiles(AgentProfilesCommand),
    /// Check a tool's compatibility with the temporary Agent Proxy
    Doctor(AgentDoctorCommand),
    /// Inspect and evaluate configured HTTP MCP servers
    Mcp(AgentMcpCommand),
    /// Inspect the tools exposed by a configured HTTP MCP server
    #[command(hide = true)]
    McpTools(AgentMcpToolsCommand),
    /// Check whether one MCP tool is allowed by the configured policy
    #[command(hide = true)]
    McpCheck(AgentMcpCheckCommand),
    /// View local metadata-only proxy audit logs
    Logs(AgentLogsCommand),
    /// Review what the Agent Proxy blocked in a run and allow chosen requests in the profile it used
    Allow(AgentAllowCommand),
    /// Manage Docker sandbox backend resources
    Docker(AgentDockerCommand),
    /// Review, merge and clean up the git worktrees `agent run --worktree` leaves behind
    Worktrees {
        #[command(subcommand)]
        command: AgentWorktreesSubcommand,
    },
}

#[derive(Debug, Subcommand)]
pub enum AgentWorktreesSubcommand {
    /// List agent branches in this repository with their status and unmerged commits
    List(AgentWorktreesListCommand),
    /// Merge an agent's branch into your current branch, then remove its worktree and branch
    Merge(AgentWorktreesMergeCommand),
    /// Remove agent worktrees and branches whose work is already merged
    Clean(AgentWorktreesCleanCommand),
    /// Remove one agent's worktree and branch, discarding its work
    #[command(alias = "delete")]
    Remove(AgentWorktreesRemoveCommand),
}

#[derive(Debug, Args)]
pub struct AgentWorktreesRemoveCommand {
    /// Worktree name as shown by `list` (e.g. amber-river-storm), with or without the `stashbase/` prefix
    #[arg(required_unless_present = "all", conflicts_with = "all")]
    pub name: Option<String>,

    /// Remove every agent worktree and branch (running, locked and UNSAFE ones are skipped)
    #[arg(long)]
    pub all: bool,

    /// Remove only the worktree and keep the branch (e.g. to `--resume` it later)
    #[arg(long)]
    pub keep_branch: bool,

    /// Remove without prompting, even if unmerged commits or uncommitted changes are lost
    #[arg(long)]
    pub yes: bool,
}

#[derive(Debug, Args)]
pub struct AgentWorktreesListCommand {}

#[derive(Debug, Args)]
pub struct AgentWorktreesMergeCommand {
    /// Worktree name as shown by `list` (e.g. amber-river-storm), with or without the `stashbase/` prefix
    pub name: String,

    /// Combine the agent's commits into a single commit instead of a merge commit
    #[arg(long)]
    pub squash: bool,

    /// Commit message for the merge (or squash) commit, used as given; defaults to git's own "Merge branch 'stashbase/<name>'" (or, with --squash, "Squash branch 'stashbase/<name>'" listing the squashed commits)
    #[arg(short, long)]
    pub message: Option<String>,

    /// Keep the agent's worktree and branch after merging
    #[arg(long)]
    pub keep: bool,
}

#[derive(Debug, Args)]
pub struct AgentCheckCommand {
    /// Show only what this profile leaves readable
    #[arg(long)]
    pub profile: Option<String>,

    /// Where to load the agent profile from
    #[arg(long, value_enum, default_value = "auto")]
    pub profile_source: AgentProfileSource,

    /// Explicit direct profile file; bypasses global and directory lookup
    #[arg(long, conflicts_with_all = ["profile", "profile_source"])]
    pub policy_file: Option<PathBuf>,

    /// Print totals only, without file or variable names
    #[arg(long)]
    pub summary: bool,
}

#[derive(Debug, Args)]
pub struct AgentAllowCommand {
    /// Audit event ID of one denial, as `agent logs` shows it; omit to choose from a session's blocks
    pub event_id: Option<String>,

    /// Session whose blocks to choose from; defaults to the most recent run
    #[arg(long, conflicts_with = "event_id")]
    pub session: Option<String>,

    /// Profile file to change instead of the one the run used
    #[arg(long)]
    pub policy_file: Option<PathBuf>,

    /// Allow the hosts only until the run ends, without changing the profile
    #[arg(long, conflicts_with_all = ["yes", "policy_file"])]
    pub this_run: bool,

    /// Save the change without prompting for confirmation
    #[arg(long)]
    pub yes: bool,
}

#[derive(Debug, Args)]
pub struct AgentWorktreesCleanCommand {
    /// Also remove unmerged work and worktrees with uncommitted changes
    #[arg(long)]
    pub all: bool,

    /// Remove without prompting for confirmation
    #[arg(long)]
    pub yes: bool,
}

#[derive(Debug, Subcommand)]
pub enum AgentSessionsSubcommand {
    /// List active agent sessions
    List(AgentSessionsCommand),
    /// Revoke an active local or remote agent session
    Revoke(AgentRevokeCommand),
}

#[derive(Debug, Args)]
pub struct AgentDockerCommand {
    #[command(subcommand)]
    pub subcommand: AgentDockerSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum AgentDockerSubcommand {
    /// Find and remove Docker sandbox networks/containers left behind by a run that didn't tear down cleanly (e.g. `stashbase` was killed with SIGKILL mid-run)
    Cleanup(AgentDockerCleanupCommand),
    /// List Docker sandbox networks/containers currently present on this machine
    Status(AgentDockerStatusCommand),
    /// Build (or rebuild) the default Docker sandbox image
    Build(AgentDockerBuildCommand),
    /// Check whether the Docker sandbox backend can run on this machine
    Doctor(AgentDockerDoctorCommand),
    /// Open an interactive shell in the sandbox image with the persistent agent home mounted (e.g. to log in or install tools under $HOME)
    Shell(AgentDockerShellCommand),
}

#[derive(Debug, Args)]
pub struct AgentDockerDoctorCommand {}

#[derive(Debug, Args)]
pub struct AgentDockerShellCommand {
    /// Image to start the shell in instead of the built-in default sandbox image
    #[arg(long)]
    pub image: Option<String>,

    /// Run the shell as root instead of the user agent runs use (only differs on Linux; files created in $HOME may become unwritable for agent runs)
    #[arg(long)]
    pub root: bool,
}

#[derive(Debug, Args)]
pub struct AgentDockerCleanupCommand {
    /// Remove every leftover resource without prompting for confirmation
    #[arg(long)]
    pub yes: bool,

    /// Instead of leftover networks, remove the per-repo volumes backing profiles' `sandbox.isolated_paths` (e.g. the container's own node_modules; reinstalled on next use)
    #[arg(long)]
    pub isolated_paths: bool,
}

#[derive(Debug, Args)]
pub struct AgentDockerStatusCommand {}

#[derive(Debug, Args)]
pub struct AgentDockerBuildCommand {
    /// Rebuild even if the image already exists, pulling the latest base image (and, for the default image, the latest Claude Code and Codex)
    #[arg(long)]
    pub force: bool,

    /// Build the given profile's `sandbox.image`/`sandbox.dockerfile` instead of the built-in default image
    #[arg(long)]
    pub profile: Option<String>,

    /// Where to load --profile from
    #[arg(long, value_enum, default_value = "auto")]
    pub profile_source: AgentProfileSource,
}

#[derive(Debug, Args)]
#[command(override_usage = "agent sessions list [--local | --remote]")]
pub struct AgentSessionsCommand {
    /// Show only sessions running on this machine
    #[arg(long, conflicts_with = "remote")]
    pub local: bool,
    /// Show only sessions on the Stashbase Agent Proxy
    #[arg(long, conflicts_with = "local")]
    pub remote: bool,
}

#[derive(Debug, Args)]
#[command(override_usage = "agent sessions revoke [<SESSION_ID> | --all] [--local | --remote]")]
pub struct AgentRevokeCommand {
    /// Session ID from `agent sessions`
    #[arg(required_unless_present = "all", conflicts_with = "all")]
    pub session_id: Option<String>,
    /// Revoke all active sessions in the selected scope
    #[arg(long)]
    pub all: bool,
    /// Revoke a local session only
    #[arg(long, conflicts_with = "remote")]
    pub local: bool,
    /// Revoke a remote session only
    #[arg(long, conflicts_with = "local")]
    pub remote: bool,
}

#[derive(Debug, Args)]
pub struct AgentMcpCommand {
    #[command(subcommand)]
    pub subcommand: AgentMcpSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum AgentMcpSubcommand {
    /// Inspect the tools exposed by a configured MCP server
    Tools(AgentMcpToolsCommand),
    /// Select and save the tools allowed for a configured MCP server
    Configure(AgentMcpConfigureCommand),
    /// Check whether one MCP tool is allowed by the configured policy
    Check(AgentMcpCheckCommand),
    /// Verify configured MCP tool names against the server's tools/list response
    Verify(AgentMcpVerifyCommand),
    /// Reach a profile's stdio MCP server from inside `agent run`; configure
    /// your agent to start this command in place of the server
    Connect(AgentMcpConnectCommand),
}

#[derive(Debug, Args)]
#[command(override_usage = "agent mcp connect <SERVER>")]
pub struct AgentMcpConnectCommand {
    /// Named entry under [mcp_servers] with a `command`
    pub server: String,
}

#[derive(Debug, Args)]
#[command(override_usage = "agent init [PROFILE] [--global] [--force]")]
pub struct AgentInitCommand {
    /// Name for the new profile. Omit it in a terminal to set the profile up
    /// interactively; with a name, a commented starter template is written.
    pub profile: Option<String>,

    /// Create a global profile (agents/<profile>.toml next to config.toml),
    /// usable from any directory, instead of a repository-local one
    #[arg(long)]
    pub global: bool,

    /// Replace an existing profile file
    #[arg(long)]
    pub force: bool,
}

#[derive(Debug, Args)]
pub struct AgentProfilesCommand {
    #[command(subcommand)]
    pub subcommand: AgentProfilesSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum AgentProfilesSubcommand {
    /// List available profiles and their selected source
    List(AgentProfilesListCommand),
    /// Show one profile without loading secret values
    Show(AgentProfilesShowCommand),
}

#[derive(Debug, Args)]
pub struct AgentProfilesListCommand {
    /// Which profile sources to include
    #[arg(long, value_enum, default_value = "auto")]
    pub profile_source: AgentProfileSource,
}

#[derive(Debug, Args)]
pub struct AgentProfilesShowCommand {
    /// Profile name to display
    pub profile: String,

    /// Where to load the profile from
    #[arg(long, value_enum, default_value = "auto")]
    pub profile_source: AgentProfileSource,

    /// Explicit direct profile file; bypasses global and directory lookup
    #[arg(long, conflicts_with = "profile_source")]
    pub policy_file: Option<PathBuf>,

    /// Show resolved defaults and normalized policy values instead of raw TOML
    #[arg(long)]
    pub effective: bool,
}

#[derive(Debug, Args)]
#[command(
    override_usage = "agent run --profile <PROFILE> [--profile-source <auto|global|directory>] [--cloud [--cloud-size <2gb|4gb>] [--cloud-name <NAME>]] -- <COMMAND> [ARGS]..."
)]
pub struct AgentRunCommand {
    /// Trusted agent profile from the Stashbase config file
    #[arg(long)]
    pub profile: String,

    /// Where to load the agent profile from
    #[arg(long, value_enum, default_value = "auto")]
    pub profile_source: AgentProfileSource,

    /// Explicit direct profile file; bypasses global and directory lookup
    #[arg(long, conflicts_with = "profile_source")]
    pub policy_file: Option<PathBuf>,

    /// Temporarily trust the proxy CA in the operating system trust store
    #[arg(long)]
    pub trust_proxy_ca: bool,

    /// Bind the temporary proxy to this localhost port instead of a random port
    #[arg(long)]
    pub proxy_port: Option<u16>,

    /// Resolve Stashbase secrets in a short-lived remote agent proxy session
    #[arg(long)]
    pub remote: bool,

    /// Run in a new cloud sandbox with a copy of the current Git checkout
    #[arg(long, conflicts_with = "ssh")]
    pub cloud: bool,

    /// Cloud sandbox size (default: 2gb). Requires `--cloud`.
    #[arg(long, value_enum, requires = "cloud")]
    pub cloud_size: Option<SandboxSize>,

    /// Cloud sandbox name (default: repo folder and branch). Pass "" for no name.
    #[arg(long, requires = "cloud", value_name = "NAME")]
    pub cloud_name: Option<String>,

    /// Run on this SSH host instead of this computer. Native/Docker remain
    /// the sandbox choice on that machine.
    #[arg(long, requires = "remote_dir")]
    pub ssh: Option<String>,

    /// Repository directory on the SSH machine. Requires `--ssh`.
    #[arg(long, requires = "ssh")]
    pub remote_dir: Option<PathBuf>,

    /// Which traffic uses the remote proxy: `credential` (default) sends only
    /// requests that need a Stashbase credential; `full` sends everything.
    /// Your plan or workspace policy decides which modes are allowed.
    #[arg(long, value_enum, requires = "remote")]
    pub remote_mode: Option<crate::handlers::run::routing::RemoteMode>,

    /// Override the profile's `[sandbox] backend` for this run only: `true`
    /// forces the Docker backend, `false` forces the native backend.
    /// Omit to use whatever the profile declares.
    #[arg(
        long,
        num_args = 0..=1,
        default_missing_value = "true",
        value_parser = clap::builder::BoolishValueParser::new()
    )]
    pub docker_sandbox: Option<bool>,

    /// Override the profile's `[sandbox] image` for this run only: run this
    /// image instead of the profile's configured one (or the built-in
    /// default). Implies the Docker backend even if the profile or
    /// `--docker-sandbox` says otherwise. Mutually exclusive with
    /// `--docker-dockerfile`.
    #[arg(long, conflicts_with = "docker_dockerfile")]
    pub docker_image: Option<String>,

    /// Override the profile's `[sandbox] dockerfile` for this run only:
    /// build and run this Dockerfile instead of the profile's configured
    /// one (or the built-in default). Implies the Docker backend even if
    /// the profile or `--docker-sandbox` says otherwise. Mutually
    /// exclusive with `--docker-image`.
    #[arg(long, conflicts_with = "docker_image")]
    pub docker_dockerfile: Option<String>,

    /// Override the profile's `[sandbox] memory` for this run only:
    /// `docker run --memory` value, e.g. "2g". No cap by default.
    #[arg(long)]
    pub docker_memory: Option<String>,

    /// Override the profile's `[sandbox] cpus` for this run only: `docker
    /// run --cpus` value, e.g. "1.5". No cap by default.
    #[arg(long)]
    pub docker_cpus: Option<String>,

    /// Run the agent in a fresh git worktree on branch `stashbase/<name>`
    /// instead of the current checkout. `--worktree`
    /// turns it on and `--worktree=false` off for this run, overriding the
    /// profile's `[workspace] worktree`; omit to use the profile's setting.
    /// The value needs `=` so a following agent command (`--worktree
    /// claude`) is never mistaken for it.
    #[arg(
        long,
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
        value_parser = clap::builder::BoolishValueParser::new()
    )]
    pub worktree: Option<bool>,

    /// Continue an earlier agent run in its worktree (by name, as shown by
    /// `agent worktrees list`): reuses the worktree if it was kept, or
    /// recreates it from its `stashbase/<name>` branch. Implies `--worktree`.
    #[arg(long, value_name = "NAME")]
    pub resume: Option<String>,

    /// Add to the profile's `[sandbox] isolated_paths` for this run only:
    /// a directory relative to the working directory (e.g. "node_modules")
    /// that gets its own per-repo volume inside the container.
    /// Comma-separated, e.g. `--docker-isolated-paths node_modules,.venv`.
    #[arg(long, value_name = "PATHS", value_delimiter = ',')]
    pub docker_isolated_paths: Vec<String>,

    /// Set a `[config_env]` variable for this run only, overriding the
    /// profile's value. Repeatable: `--config-env NODE_ENV=test --config-env
    /// PORT=4000`. Checked like the profile's own values, including the
    /// sensitive-value check.
    #[arg(long, value_name = "NAME=VALUE", value_parser = parse_config_env_arg)]
    pub config_env: Vec<(String, String)>,

    /// Store metadata-only proxy audit events locally
    #[arg(
        long,
        action = clap::ArgAction::Set,
        default_value_t = true,
        value_parser = clap::builder::BoolishValueParser::new()
    )]
    pub audit_log: bool,

    /// Command to run
    #[clap(num_args = 1..)]
    pub command: Vec<String>,
}

#[derive(Debug, Args)]
#[command(override_usage = "agent doctor [--remote] <TOOL>")]
pub struct AgentDoctorCommand {
    /// Also verify the remote Agent Proxy CA required by --remote sessions
    #[arg(long)]
    pub remote: bool,

    /// Executable to check (for example: curl, gh, node, copilot, or codex)
    pub tool: String,
}

#[derive(Debug, Args)]
#[command(
    override_usage = "agent mcp-tools --profile <PROFILE> --server <SERVER> [--profile-source <auto|global|directory>]"
)]
pub struct AgentMcpToolsCommand {
    /// Agent profile containing the MCP server configuration
    #[arg(long)]
    pub profile: String,

    /// Named entry under [mcp_servers]
    #[arg(long)]
    pub server: String,

    /// Where to load the agent profile from
    #[arg(long, value_enum, default_value = "auto")]
    pub profile_source: AgentProfileSource,

    /// Explicit direct profile file
    #[arg(long, conflicts_with = "profile_source")]
    pub policy_file: Option<PathBuf>,

    /// Resolve MCP bindings through a short-lived remote Agent Proxy session
    #[arg(long)]
    pub remote: bool,

    /// Show one tool's arguments, the profile's rules for it, and rule fields
    /// the tool does not declare
    #[arg(long, value_name = "NAME")]
    pub tool: Option<String>,
}

#[derive(Debug, Args)]
pub struct AgentMcpConfigureCommand {
    /// Agent profile containing the MCP server configuration
    #[arg(long)]
    pub profile: String,

    /// Named entry under [mcp_servers]
    #[arg(long)]
    pub server: String,

    /// Where to load the agent profile from
    #[arg(long, value_enum, default_value = "auto")]
    pub profile_source: AgentProfileSource,

    /// Explicit writable profile file
    #[arg(long, conflicts_with = "profile_source")]
    pub policy_file: Option<PathBuf>,

    /// Resolve MCP bindings through a short-lived remote Agent Proxy session
    #[arg(long)]
    pub remote: bool,
}

#[derive(Debug, Args)]
pub struct AgentMcpCheckCommand {
    #[arg(long)]
    pub profile: String,
    #[arg(long)]
    pub server: String,
    #[arg(long)]
    pub tool: String,
    #[arg(long, value_enum, default_value = "auto")]
    pub profile_source: AgentProfileSource,
    #[arg(long, conflicts_with = "profile_source")]
    pub policy_file: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct AgentMcpVerifyCommand {
    #[arg(long)]
    pub profile: String,
    #[arg(long)]
    pub server: String,
    #[arg(long, value_enum, default_value = "auto")]
    pub profile_source: AgentProfileSource,
    #[arg(long, conflicts_with = "profile_source")]
    pub policy_file: Option<PathBuf>,

    /// Resolve MCP bindings through a short-lived remote Agent Proxy session
    #[arg(long)]
    pub remote: bool,
}

#[derive(Debug, Args)]
#[command(
    override_usage = "agent validate --profile <PROFILE> [--profile-source <auto|global|directory>] [--remote]"
)]
pub struct AgentValidateCommand {
    /// Agent profile to validate
    #[arg(long)]
    pub profile: String,

    /// Where to load the agent profile from
    #[arg(long, value_enum, default_value = "auto")]
    pub profile_source: AgentProfileSource,

    /// Explicit direct profile file; bypasses global and directory lookup
    #[arg(long, conflicts_with = "profile_source")]
    pub policy_file: Option<PathBuf>,

    /// Also verify requirements for a --remote agent session
    #[arg(long)]
    pub remote: bool,
}

#[derive(Debug, Args)]
#[command(
    override_usage = "agent explain --profile <PROFILE> --host <HOST> --method <METHOD> --path <PATH> [--profile-source <auto|global|directory>]"
)]
pub struct AgentExplainCommand {
    /// Agent profile to evaluate
    #[arg(long)]
    pub profile: String,

    /// Where to load the agent profile from
    #[arg(long, value_enum, default_value = "auto")]
    pub profile_source: AgentProfileSource,

    /// Explicit direct profile file; bypasses global and directory lookup
    #[arg(long, conflicts_with = "profile_source")]
    pub policy_file: Option<PathBuf>,

    /// Destination hostname to evaluate
    #[arg(long)]
    pub host: String,

    /// HTTP method to evaluate
    #[arg(long)]
    pub method: String,

    /// URL path to evaluate; query strings are ignored
    #[arg(long)]
    pub path: String,

    /// Show normalized request details and the matching HTTP rule number
    #[arg(long)]
    pub verbose: bool,
}

#[derive(Debug, Args)]
pub struct AgentPolicyCommand {
    #[command(subcommand)]
    pub subcommand: AgentPolicySubcommand,
}

#[derive(Debug, Subcommand)]
pub enum AgentPolicySubcommand {
    /// Verify declarative HTTP policy cases without loading secrets or making requests
    Test(AgentPolicyTestCommand),
}

#[derive(Debug, Args)]
#[command(
    override_usage = "agent policy test --profile <PROFILE> [--test-file <PATH>] [--profile-source <auto|global|directory>]"
)]
pub struct AgentPolicyTestCommand {
    /// Agent profile to test
    #[arg(long)]
    pub profile: String,

    /// Where to load the agent profile from
    #[arg(long, value_enum, default_value = "auto")]
    pub profile_source: AgentProfileSource,

    /// Explicit direct profile file; bypasses global and directory lookup
    #[arg(long, conflicts_with = "profile_source")]
    pub policy_file: Option<PathBuf>,

    /// TOML policy test file (defaults to .stashbase/agent-policy-tests.toml)
    #[arg(long)]
    pub test_file: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct AgentLogsCommand {
    #[command(subcommand)]
    pub subcommand: Option<AgentLogsSubcommand>,

    /// Number of most recent events to show
    #[arg(long, default_value_t = 50)]
    pub limit: usize,

    /// Only show events from this duration (for example: 30m, 24h, or 7d)
    #[arg(long)]
    pub since: Option<String>,

    /// Only show events for this agent profile
    #[arg(long)]
    pub profile: Option<String>,

    /// Only show events with this proxy action (for example: injected)
    #[arg(long)]
    pub action: Option<String>,

    /// Only show events with this denial reason; a code alone (for example:
    /// allow_condition_failed) also matches its field-specific variants
    #[arg(long)]
    pub reason: Option<String>,

    /// Only show events for this destination host
    #[arg(long)]
    pub host: Option<String>,

    /// Only show events for this proxy session ID
    #[arg(long)]
    pub session: Option<String>,

    /// Only show one local audit event by ID
    #[arg(long)]
    pub id: Option<String>,

    /// Keep watching for new events
    #[arg(long)]
    pub follow: bool,
}

#[derive(Debug, Subcommand)]
pub enum AgentLogsSubcommand {
    /// List individual local proxy audit events
    List(AgentLogsListCommand),
    /// Summarize recent proxy outcomes and denied destinations
    Summary(AgentLogsSummaryCommand),
}

#[derive(Debug, Args)]
pub struct AgentLogsListCommand {
    /// Number of most recent events to show
    #[arg(long, default_value_t = 50)]
    pub limit: usize,

    /// Only show events from this duration (for example: 30m, 24h, or 7d)
    #[arg(long)]
    pub since: Option<String>,

    /// Only show events for this agent profile
    #[arg(long)]
    pub profile: Option<String>,

    /// Only show events with this proxy action (for example: injected)
    #[arg(long)]
    pub action: Option<String>,

    /// Only show events with this denial reason; a code alone (for example:
    /// allow_condition_failed) also matches its field-specific variants
    #[arg(long)]
    pub reason: Option<String>,

    /// Only show events for this destination host
    #[arg(long)]
    pub host: Option<String>,

    /// Only show events for this proxy session ID
    #[arg(long)]
    pub session: Option<String>,

    /// Only show one local audit event by ID
    #[arg(long)]
    pub id: Option<String>,

    /// Keep watching for new events
    #[arg(long)]
    pub follow: bool,
}

#[derive(Debug, Args)]
pub struct AgentLogsSummaryCommand {
    /// Number of most recent events to include
    #[arg(long, default_value_t = 1_000)]
    pub limit: usize,

    /// Only include events from this duration (for example: 30m, 24h, or 7d)
    #[arg(long)]
    pub since: Option<String>,

    /// Only include events for this agent profile
    #[arg(long)]
    pub profile: Option<String>,

    /// Only include events with this proxy action
    #[arg(long)]
    pub action: Option<String>,

    /// Only show events with this denial reason; a code alone (for example:
    /// allow_condition_failed) also matches its field-specific variants
    #[arg(long)]
    pub reason: Option<String>,

    /// Only include events for this destination host
    #[arg(long)]
    pub host: Option<String>,

    /// Only include events for this proxy session ID
    #[arg(long)]
    pub session: Option<String>,

    /// Only include one local audit event by ID
    #[arg(long)]
    pub id: Option<String>,

    /// Group matching events by host, proxy action, or credential binding
    #[arg(long = "by", value_enum)]
    pub group_by: Option<AgentAuditGroupBy>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum AgentAuditGroupBy {
    /// Group by destination host
    Host,
    /// Group by proxy action
    Action,
    /// Group by configured credential binding name
    #[value(alias = "secret")]
    Binding,
    /// Group by how a remote session carried the destination (remote or direct)
    Route,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum AgentProfileSource {
    /// Global profiles: agents/<profile>.toml next to the Stashbase config.toml
    Global,
    /// .stashbase/agents/<profile>.toml in the current directory
    Directory,
    /// Directory profile when present, otherwise the global profile
    Auto,
}

/// Parses `--config-env NAME=VALUE`, splitting at the first `=` so the value
/// may itself contain `=`. The name is validated with the profile.
fn parse_config_env_arg(arg: &str) -> Result<(String, String), String> {
    match arg.split_once('=') {
        Some((name, value)) if !name.is_empty() => Ok((name.to_owned(), value.to_owned())),
        _ => Err(format!("expected NAME=VALUE, got '{arg}'")),
    }
}

#[cfg(test)]
mod tests {
    use clap::ValueEnum;

    use super::{AgentAuditGroupBy, AgentCommand, AgentSubcommand};
    use crate::cmd::root::EntityType;

    #[test]
    fn audit_route_group_is_selectable() {
        assert_eq!(
            AgentAuditGroupBy::from_str("route", true),
            Ok(AgentAuditGroupBy::Route)
        );
    }

    #[test]
    fn audit_binding_group_accepts_the_legacy_secret_alias() {
        assert_eq!(
            AgentAuditGroupBy::from_str("binding", true),
            Ok(AgentAuditGroupBy::Binding)
        );
        assert_eq!(
            AgentAuditGroupBy::from_str("secret", true),
            Ok(AgentAuditGroupBy::Binding)
        );
    }

    #[test]
    fn config_env_flag_takes_repeatable_name_value_pairs() {
        use super::{AgentCommand, AgentSubcommand};
        use crate::cmd::root::{Cli, EntityType};
        use clap::Parser;

        let parse = |args: &[&str]| {
            let mut argv = vec!["stashbase", "agent", "run", "--profile", "p"];
            argv.extend_from_slice(args);
            match Cli::try_parse_from(argv).expect("parses").entity_type {
                EntityType::Agent(AgentCommand {
                    subcommand: AgentSubcommand::Run(run),
                }) => run,
                _ => panic!("expected `agent run`"),
            }
        };
        let env = parse(&[
            "--config-env",
            "NODE_ENV=test",
            "--config-env",
            "QUERY=a=b",
            "--config-env",
            "EMPTY=",
            "claude",
        ]);
        assert_eq!(
            env.config_env,
            vec![
                ("NODE_ENV".to_owned(), "test".to_owned()),
                ("QUERY".to_owned(), "a=b".to_owned()),
                ("EMPTY".to_owned(), String::new()),
            ]
        );
        assert_eq!(env.command, vec!["claude".to_owned()]);
        for bad in ["NOVALUE", "=value"] {
            let argv = [
                "stashbase",
                "agent",
                "run",
                "--profile",
                "p",
                "--config-env",
                bad,
                "claude",
            ];
            assert!(Cli::try_parse_from(argv).is_err(), "{bad}");
        }
    }

    #[test]
    fn worktree_flag_is_on_off_or_absent_and_never_swallows_the_command() {
        use super::{AgentCommand, AgentSubcommand};
        use crate::cmd::root::{Cli, EntityType};
        use clap::Parser;

        let parse = |args: &[&str]| {
            let mut argv = vec!["stashbase", "agent", "run", "--profile", "p"];
            argv.extend_from_slice(args);
            match Cli::try_parse_from(argv).expect("parses").entity_type {
                EntityType::Agent(AgentCommand {
                    subcommand: AgentSubcommand::Run(run),
                }) => run,
                _ => panic!("expected `agent run`"),
            }
        };
        assert_eq!(parse(&["claude"]).worktree, None);
        let on = parse(&["--worktree", "claude"]);
        assert_eq!(on.worktree, Some(true));
        assert_eq!(on.command, vec!["claude".to_owned()]);
        assert_eq!(parse(&["--worktree", "--", "claude"]).worktree, Some(true));
        assert_eq!(parse(&["--worktree=true", "claude"]).worktree, Some(true));
        assert_eq!(parse(&["--worktree=false", "claude"]).worktree, Some(false));
        assert!(Cli::try_parse_from([
            "stashbase",
            "agent",
            "worktrees",
            "delete",
            "--all",
            "--yes"
        ])
        .is_ok());
        assert!(
            Cli::try_parse_from(["stashbase", "agent", "worktrees", "remove"]).is_err(),
            "a name or --all is required"
        );
        assert!(
            Cli::try_parse_from(["stashbase", "agent", "worktrees", "remove", "x", "--all"])
                .is_err(),
            "not both"
        );
        for alias in ["remove", "delete"] {
            let parsed = Cli::try_parse_from([
                "stashbase",
                "agent",
                "worktrees",
                alias,
                "amber-river-storm",
                "--keep-branch",
            ]);
            assert!(parsed.is_ok(), "`agent worktrees {alias}` parses");
        }
        let resume = parse(&["--resume", "amber-river-storm", "claude"]);
        assert_eq!(resume.resume.as_deref(), Some("amber-river-storm"));
        assert_eq!(resume.command, vec!["claude".to_owned()]);
    }

    #[test]
    fn remote_mode_needs_remote_and_accepts_only_known_modes() {
        use crate::cmd::root::Cli;
        use clap::Parser;

        let run = |args: &[&str]| {
            let mut full = vec!["stashbase", "agent", "run", "--profile", "p"];
            full.extend_from_slice(args);
            full.extend_from_slice(&["--", "true"]);
            Cli::try_parse_from(full)
        };
        assert!(run(&["--remote", "--remote-mode", "credential"]).is_ok());
        assert!(run(&["--remote", "--remote-mode", "full"]).is_ok());
        assert!(run(&["--remote"]).is_ok());
        assert!(run(&["--remote-mode", "full"]).is_err());
        assert!(run(&["--remote", "--remote-mode", "everything"]).is_err());
    }

    #[test]
    fn ssh_target_requires_a_machine_and_remote_directory() {
        use crate::cmd::root::Cli;
        use clap::Parser;

        let parsed = Cli::try_parse_from([
            "stashbase",
            "agent",
            "run",
            "--profile",
            "coding",
            "--ssh",
            "agent-vm",
            "--remote-dir",
            "/srv/repo",
            "--",
            "codex",
        ])
        .expect("SSH target parses when the machine and repository are supplied");
        let EntityType::Agent(AgentCommand {
            subcommand: AgentSubcommand::Run(run),
        }) = parsed.entity_type
        else {
            panic!("expected agent run")
        };
        assert_eq!(run.ssh.as_deref(), Some("agent-vm"));
        assert_eq!(
            run.remote_dir.as_deref(),
            Some(std::path::Path::new("/srv/repo"))
        );

        assert!(Cli::try_parse_from([
            "stashbase",
            "agent",
            "run",
            "--profile",
            "coding",
            "--ssh",
            "agent-vm",
            "--",
            "codex",
        ])
        .is_err());
    }

    #[test]
    fn sessions_command_supports_all_local_and_remote_filters() {
        use crate::cmd::root::Cli;
        use clap::Parser;

        assert!(Cli::try_parse_from(["stashbase", "agent", "sessions", "list"]).is_ok());
        assert!(Cli::try_parse_from(["stashbase", "agent", "sessions", "list", "--local"]).is_ok());
        assert!(
            Cli::try_parse_from(["stashbase", "agent", "sessions", "list", "--remote"]).is_ok()
        );
        assert!(Cli::try_parse_from([
            "stashbase",
            "agent",
            "sessions",
            "list",
            "--local",
            "--remote"
        ])
        .is_err());
        assert!(
            Cli::try_parse_from(["stashbase", "agent", "sessions", "revoke", "ags_test"]).is_ok()
        );
        assert!(Cli::try_parse_from(["stashbase", "agent", "sessions", "revoke", "--all"]).is_ok());
        assert!(Cli::try_parse_from([
            "stashbase",
            "agent",
            "sessions",
            "revoke",
            "--all",
            "--local"
        ])
        .is_ok());
        assert!(Cli::try_parse_from([
            "stashbase",
            "agent",
            "sessions",
            "revoke",
            "ags_test",
            "--all"
        ])
        .is_err());
        let local =
            Cli::try_parse_from(["stashbase", "agent", "sessions", "list", "--local"]).unwrap();
        let remote =
            Cli::try_parse_from(["stashbase", "agent", "sessions", "list", "--remote"]).unwrap();
        let all = Cli::try_parse_from(["stashbase", "agent", "sessions", "list"]).unwrap();
        let local_revoke = Cli::try_parse_from([
            "stashbase",
            "agent",
            "sessions",
            "revoke",
            "ags_test",
            "--local",
        ])
        .unwrap();
        let revoke_by_id =
            Cli::try_parse_from(["stashbase", "agent", "sessions", "revoke", "ags_test"]).unwrap();
        assert!(!local.entity_type.requires_api_key());
        assert!(remote.entity_type.requires_api_key());
        assert!(!all.entity_type.requires_api_key());
        assert!(!local_revoke.entity_type.requires_api_key());
        assert!(!revoke_by_id.entity_type.requires_api_key());
    }
}
