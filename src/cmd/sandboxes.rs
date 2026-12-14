use clap::{Args, Subcommand};

#[derive(Debug, Args)]
#[command(override_usage = "sandboxes <COMMAND> [OPTIONS]")]
pub struct SandboxCommand {
    #[clap(subcommand)]
    pub subcommand: SandboxSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum SandboxSubcommand {
    /// Create a sandbox: an isolated computer for an agent, ready in a few seconds
    Create(SandboxCreate),
    /// List your sandboxes
    List(SandboxList),
    /// Open a terminal in a sandbox, resuming it if it is paused
    Connect(SandboxConnect),
    /// Pause a sandbox; its memory and files are kept and `connect` resumes it
    Pause(SandboxTarget),
    /// Resume a paused sandbox without connecting to it
    Resume(SandboxTarget),
    /// Restart a sandbox that is stuck: it boots again with its files kept; running programs stop
    Restart(SandboxRestart),
    /// Rename a sandbox; its ID stays the same
    Rename(SandboxRename),
    /// Delete a sandbox and its files for good
    Delete(SandboxDelete),
    /// Set up `ssh stashbase-<name>` for ssh, scp, rsync and editors like VS Code (Remote-SSH)
    SshConfig(SandboxSshConfig),
    /// Used by ssh itself (from `ssh-config`): resume the sandbox and refresh its certificates
    #[command(hide = true)]
    SshPrepare(SandboxTarget),
}

#[derive(Debug, Args)]
#[command(override_usage = "sandboxes ssh-config")]
pub struct SandboxSshConfig {}

#[derive(Debug, Args)]
#[command(
    override_usage = "sandboxes create [--name <NAME>] [--repo <URL>] [--agent <AGENT>] [--size <SIZE>] [--no-connect]"
)]
pub struct SandboxCreate {
    /// A name, unique among your sandboxes: lowercase letters, digits and hyphens (up to 40)
    #[arg(long)]
    pub name: Option<String>,

    /// A public repository to clone into the home folder, e.g. https://github.com/owner/repo
    #[arg(long, value_name = "URL")]
    pub repo: Option<String>,

    /// The agent to open in the sandbox's terminal
    #[arg(long, value_parser = ["claude", "codex", "gemini", "opencode"])]
    pub agent: Option<String>,

    /// 2gb: 1 vCPU with 2 GB of memory. 4gb: 2 vCPUs with 4 GB, for builds and editors; uses
    /// hours 2x faster
    #[arg(long, value_parser = ["2gb", "4gb"], default_value = "2gb")]
    pub size: String,

    /// Only create it: do not wait and connect. Connecting is the default in a terminal; scripts,
    /// --json and --silent never connect.
    #[arg(long)]
    pub no_connect: bool,
}

#[derive(Debug, Args)]
#[command(override_usage = "sandboxes list")]
pub struct SandboxList {}

#[derive(Debug, Args)]
pub struct SandboxTarget {
    /// Sandbox ID (sbx_…) or name
    #[arg(value_name = "SANDBOX")]
    pub sandbox: String,
}

#[derive(Debug, Args)]
#[command(override_usage = "sandboxes connect [SANDBOX] [--no-tmux] [-- <COMMAND>...]")]
pub struct SandboxConnect {
    /// Sandbox ID (sbx_…) or name; may be omitted when you have only one
    #[arg(value_name = "SANDBOX")]
    pub sandbox: Option<String>,

    /// Open a plain login shell instead of the sandbox's shared tmux session (where the agent runs)
    #[arg(long)]
    pub no_tmux: bool,

    /// Command to run in the sandbox instead of an interactive shell
    #[arg(last = true, value_name = "COMMAND")]
    pub command: Vec<String>,
}

#[derive(Debug, Args)]
#[command(override_usage = "sandboxes restart <SANDBOX> [--yes]")]
pub struct SandboxRestart {
    /// Sandbox ID (sbx_…) or name
    #[arg(value_name = "SANDBOX")]
    pub sandbox: String,

    /// Restart without asking for confirmation (required in scripts)
    #[arg(long = "yes", short = 'y')]
    pub yes: bool,
}

#[derive(Debug, Args)]
#[command(override_usage = "sandboxes rename <SANDBOX> <NAME>")]
pub struct SandboxRename {
    /// Sandbox ID (sbx_…) or current name
    #[arg(value_name = "SANDBOX")]
    pub sandbox: String,

    /// The new name: lowercase letters, digits and hyphens, unique among your sandboxes; "" removes it
    #[arg(value_name = "NAME")]
    pub name: String,
}

#[derive(Debug, Args)]
#[command(override_usage = "sandboxes delete <SANDBOX> [--yes]")]
pub struct SandboxDelete {
    /// Sandbox ID (sbx_…) or name
    #[arg(value_name = "SANDBOX")]
    pub sandbox: String,

    /// Delete without asking for confirmation (required in scripts)
    #[arg(long = "yes", short = 'y')]
    pub yes: bool,
}
