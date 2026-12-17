use clap::{Args, Subcommand, ValueEnum};

#[derive(Clone, Copy, Debug, Default, ValueEnum)]
pub enum SandboxSize {
    #[default]
    #[value(name = "2gb")]
    TwoGb,
    #[value(name = "4gb")]
    FourGb,
}

impl SandboxSize {
    pub fn resources(self) -> (u32, u32) {
        match self {
            Self::TwoGb => (1, 2048),
            Self::FourGb => (2, 4096),
        }
    }
}

#[derive(Debug, Args)]
#[command(override_usage = "sandboxes <COMMAND> [OPTIONS]")]
pub struct SandboxCommand {
    #[clap(subcommand)]
    pub subcommand: SandboxSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum SandboxSubcommand {
    /// Create a cloud sandbox: an isolated computer for an agent, ready in a few seconds
    Create(SandboxCreate),
    /// List your cloud sandboxes
    List(SandboxList),
    /// Open a terminal in a cloud sandbox, resuming it if it is paused
    Connect(SandboxConnect),
    /// Pause a cloud sandbox; its memory and files are kept and `connect` resumes it
    Pause(SandboxTarget),
    /// Resume a paused cloud sandbox without connecting to it
    Resume(SandboxTarget),
    /// Restart a cloud sandbox that is stuck: it boots again with its files kept; running programs stop
    Restart(SandboxRestart),
    /// Rename a cloud sandbox; its ID stays the same
    Rename(SandboxRename),
    /// Delete a cloud sandbox and its files for good
    Delete(SandboxDelete),
    /// Set up `ssh stashbase-<name>` for ssh, scp, rsync and editors like VS Code (Remote-SSH)
    SshConfig(SandboxSshConfig),
    /// Used by ssh itself (from `ssh-config`): resume the cloud sandbox and refresh its certificates
    #[command(hide = true)]
    SshPrepare(SandboxSshPrepare),
}

#[derive(Debug, Args)]
pub struct SandboxSshPrepare {
    pub host: String,
    #[arg(long)]
    pub alias: Option<String>,
}

#[derive(Debug, Args)]
#[command(override_usage = "sandboxes ssh-config")]
pub struct SandboxSshConfig {}

#[derive(Debug, Args)]
#[command(
    override_usage = "sandboxes create [--name <NAME>] [--repo <URL>] [--size <SIZE>] [--no-connect]"
)]
pub struct SandboxCreate {
    /// A name, unique among your cloud sandboxes: lowercase letters, digits and hyphens (up to 40)
    #[arg(long)]
    pub name: Option<String>,

    /// A public repository to clone into the home folder, e.g. https://github.com/owner/repo
    #[arg(long, value_name = "URL")]
    pub repo: Option<String>,

    // No --agent: a sandbox would start that agent bare, without a profile. Agents go through
    // `stashbase agent run --cloud`, which runs them under one. The API still accepts an agent.
    /// 2gb: 1 vCPU with 2 GB of memory. 4gb: 2 vCPUs with 4 GB, for builds and editors; uses
    /// hours 2x faster
    #[arg(long, value_enum, default_value = "2gb")]
    pub size: SandboxSize,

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
    /// Cloud sandbox ID (sbx_…) or name
    #[arg(value_name = "SANDBOX")]
    pub sandbox: String,
}

#[derive(Debug, Args)]
#[command(override_usage = "sandboxes connect [SANDBOX] [--no-tmux] [-- <COMMAND>...]")]
pub struct SandboxConnect {
    /// Cloud sandbox ID (sbx_…) or name; may be omitted when you have only one
    #[arg(value_name = "SANDBOX")]
    pub sandbox: Option<String>,

    /// Open a plain login shell instead of the cloud sandbox's shared tmux session (where the agent runs)
    #[arg(long)]
    pub no_tmux: bool,

    /// Command to run in the cloud sandbox instead of an interactive shell
    #[arg(last = true, value_name = "COMMAND")]
    pub command: Vec<String>,
}

#[derive(Debug, Args)]
#[command(override_usage = "sandboxes restart <SANDBOX> [--yes]")]
pub struct SandboxRestart {
    /// Cloud sandbox ID (sbx_…) or name
    #[arg(value_name = "SANDBOX")]
    pub sandbox: String,

    /// Restart without asking for confirmation (required in scripts)
    #[arg(long = "yes", short = 'y')]
    pub yes: bool,
}

#[derive(Debug, Args)]
#[command(override_usage = "sandboxes rename <SANDBOX> <NAME>")]
pub struct SandboxRename {
    /// Cloud sandbox ID (sbx_…) or current name
    #[arg(value_name = "SANDBOX")]
    pub sandbox: String,

    /// The new name: lowercase letters, digits and hyphens, unique among your cloud sandboxes; "" removes it
    #[arg(value_name = "NAME")]
    pub name: String,
}

#[derive(Debug, Args)]
#[command(override_usage = "sandboxes delete <SANDBOX> [--yes]")]
pub struct SandboxDelete {
    /// Cloud sandbox ID (sbx_…) or name
    #[arg(value_name = "SANDBOX")]
    pub sandbox: String,

    /// Delete without asking for confirmation (required in scripts)
    #[arg(long = "yes", short = 'y')]
    pub yes: bool,
}
