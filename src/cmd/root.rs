use clap::{Args, Parser, Subcommand, ValueEnum};

use crate::cmd::scans::{ScanCommands, ScanConfigSubcommand, ScanSubcommand};

use super::{
    agent::{AgentCommand, AgentMcpSubcommand, AgentSessionsSubcommand, AgentSubcommand},
    config::ConfigCommand,
    doctor::DoctorCommand,
    environments::EnvironmentCommands,
    generate::GenerateCommand,
    login::LoginCommand,
    projects::ProjectCommands,
    run::RunCommand,
    secrets::SecretArgs,
    setup::SetupCommand,
    ssh::SshCommand,
    vaults::VaultCommands,
    webhooks::WebhookCommand,
};

#[derive(Debug, Parser)]
#[command(author, version)]
#[command(about = "Stashbase CLI")]
#[command(override_usage = "stashbase <COMMAND> [OPTIONS]")]

pub struct Cli {
    /// Output data as pretty json
    #[arg(long = "json", name = "json", global = true)]
    pub raw: bool,

    /// Manually set API key for the command
    #[arg(long = "api-key", global = true)]
    pub api_key: Option<String>,

    /// Suppress non-essential output
    #[arg(long = "silent", global = true)]
    pub silent: bool,

    /// When to use colored output
    #[arg(long, value_enum, global = true, default_value = "auto")]
    pub color: ColorChoice,

    /// HTTP request timeout in seconds
    #[arg(long = "timeout", global = true, value_parser = clap::value_parser!(u64).range(1..=600))]
    pub timeout: Option<u64>,

    #[clap(subcommand)]
    pub entity_type: EntityType,
}

#[derive(ValueEnum, Clone, Copy, Debug)]
pub enum ColorChoice {
    /// Automatically detect if colors should be used
    Auto,
    /// Always use colors
    Always,
    /// Never use colors
    Never,
}

#[derive(Debug, Subcommand)]
pub enum EntityType {
    /// Run an agent with proxied, profile-scoped credentials
    Agent(AgentCommand),

    /// Create and connect to cloud sandboxes for agents
    #[clap(name = "sandboxes", aliases = &["sandbox", "sbx"])]
    Sandboxes(crate::cmd::sandboxes::SandboxCommand),

    /// Scan for hardcoded secrets
    #[clap(name = "scan")]
    Scan(ScanCommands),

    /// Manage secrets
    #[clap(name = "secrets", aliases = &["sec"])]
    Secret(SecretArgs),

    /// Manage vaults
    #[clap(name = "vaults", aliases = &["vault"])]
    Vault(VaultCommands),

    /// Run a command with secrets from a vault
    Run(RunCommand),

    /// Log in through your browser
    Login(LoginCommand),

    /// Interactively configure Stashbase CLI
    Setup(SetupCommand),

    /// Your CLI configuration
    Config(ConfigCommand),

    /// Diagnose CLI configuration and environment
    #[clap(name = "doctor", aliases = &["diag", "doc", "diagnose"])]
    Doctor(DoctorCommand),

    /// Show details of currently authenticated entity
    #[clap(name = "whoami", aliases = &["me"])]
    Whoami(WhoamiCommand),

    /// Open web dashboard
    #[clap(name = "open", aliases = &["dashboard"])]
    Open,

    /// Machines you reach over SSH
    Ssh(SshCommand),

    // These keep working but are left out of the main help.
    #[clap(name = "projects", aliases = &["proj"], hide = true)]
    /// Manage projects
    Project(ProjectCommands),

    /// Manage environments
    #[clap(name = "environments", aliases = &["env"], hide = true)]
    Environment(EnvironmentCommands),

    /// Manage webhooks
    #[clap(name = "webhooks", aliases = &["web"], hide = true)]
    Webhooks(WebhookCommand),

    /// Generate random string, UUID, hash, passphrase, or SSH key pair
    #[clap(name = "generate", aliases = &["gen"], hide = true)]
    Generate(GenerateCommand),
}

impl EntityType {
    pub fn requires_api_key(&self) -> bool {
        match self {
            EntityType::Generate(_) => false,
            EntityType::Config(_) => false,
            EntityType::Doctor(_) => false,
            // Logging the machine in is optional.
            EntityType::Ssh(_) => false,
            EntityType::Agent(AgentCommand {
                subcommand: AgentSubcommand::Init(_),
            }) => false,
            EntityType::Agent(AgentCommand {
                subcommand: AgentSubcommand::Logs(_),
            }) => false,
            EntityType::Agent(AgentCommand {
                subcommand: AgentSubcommand::Allow(_),
            }) => false,
            // Reads local files only.
            EntityType::Agent(AgentCommand {
                subcommand: AgentSubcommand::Check(_),
            }) => false,
            // Local git only.
            EntityType::Agent(AgentCommand {
                subcommand: AgentSubcommand::Worktrees { .. },
            }) => false,
            EntityType::Agent(AgentCommand {
                subcommand: AgentSubcommand::Doctor(_),
            }) => false,
            EntityType::Agent(AgentCommand {
                subcommand: AgentSubcommand::Validate(_),
            }) => false,
            EntityType::Agent(AgentCommand {
                subcommand: AgentSubcommand::Explain(_),
            }) => false,
            EntityType::Agent(AgentCommand {
                subcommand: AgentSubcommand::Policy(_),
            }) => false,
            // Reads local profile files and the local config only.
            EntityType::Agent(AgentCommand {
                subcommand: AgentSubcommand::Profiles(_),
            }) => false,
            // Local Docker only: images, networks, containers and the
            // persistent home volume. `build --profile` reads a local profile.
            EntityType::Agent(AgentCommand {
                subcommand: AgentSubcommand::Docker(_),
            }) => false,
            // File-only agent profiles require no Stashbase authentication.
            // Remote fallback is validated after the profile and local overrides
            // have been resolved.
            EntityType::Agent(AgentCommand {
                subcommand: AgentSubcommand::Run(_),
            }) => false,
            EntityType::Agent(AgentCommand {
                subcommand:
                    AgentSubcommand::Sessions {
                        command: AgentSessionsSubcommand::List(command),
                    },
            }) => command.remote,
            EntityType::Agent(AgentCommand {
                subcommand:
                    AgentSubcommand::Sessions {
                        command: AgentSessionsSubcommand::Revoke(command),
                    },
            }) => command.remote,
            // The profile decides: a key is needed only when the server's
            // credential is stored in Stashbase, which the handler reports.
            EntityType::Agent(AgentCommand {
                subcommand: AgentSubcommand::Mcp(command),
            }) => match &command.subcommand {
                AgentMcpSubcommand::Check(_) | AgentMcpSubcommand::Connect(_) => false,
                AgentMcpSubcommand::Tools(command) => command.remote,
                AgentMcpSubcommand::Configure(command) => command.remote,
                AgentMcpSubcommand::Verify(command) => command.remote,
            },
            EntityType::Agent(AgentCommand {
                subcommand: AgentSubcommand::McpTools(command),
            }) => command.remote,
            EntityType::Agent(AgentCommand {
                subcommand: AgentSubcommand::McpCheck(_),
            }) => false,
            EntityType::Agent(AgentCommand {
                subcommand: AgentSubcommand::Hooks(command),
            }) => !matches!(
                command.subcommand,
                Some(crate::cmd::deps::AgentHooksSubcommand::Deps(_))
            ),
            EntityType::Scan(scan_cmd) => match &scan_cmd.subcommand {
                ScanSubcommand::Install(_) | ScanSubcommand::Uninstall(_) => false,
                ScanSubcommand::Config(config_cmd) => !matches!(
                    config_cmd.subcommand,
                    ScanConfigSubcommand::Init(_) | ScanConfigSubcommand::Validate(_)
                ),
                _ => true,
            },
            _ => true,
        }
    }
}

#[derive(Debug, Args)]
#[command(override_usage = "whoami [OPTIONS]")]
pub struct WhoamiCommand {
    /// Output format
    #[arg(value_enum, short = 'f', long = "format")]
    pub format: Option<WhoamiOutputFormat>,
}

#[derive(Debug, ValueEnum, Clone, Copy)]
pub enum WhoamiOutputFormat {
    Plain,
    Table,
    Json,
}

#[cfg(test)]
mod tests {
    use super::Cli;
    use clap::Parser;

    #[test]
    fn parses_dependency_hook_command_aliases() {
        for action in ["install", "add", "uninstall", "remove"] {
            assert!(Cli::try_parse_from(
                ["stashbase", "agent", "hooks", "deps", action, "claude",]
            )
            .is_ok());
        }
    }

    #[test]
    fn push_and_pull_live_under_secrets() {
        for args in [
            vec!["stashbase", "secrets", "push"],
            vec!["stashbase", "secrets", "pull"],
        ] {
            assert!(Cli::try_parse_from(&args).is_ok(), "{args:?}");
        }
    }

    #[test]
    fn the_old_top_level_commands_are_gone() {
        for command in ["push", "pull"] {
            assert!(
                Cli::try_parse_from(["stashbase", command]).is_err(),
                "{command}"
            );
        }
    }

    #[test]
    fn agent_profiles_commands_do_not_require_an_api_key() {
        for args in [
            vec!["stashbase", "agent", "profiles", "list"],
            vec!["stashbase", "agent", "profiles", "show", "demo"],
        ] {
            let cli = Cli::try_parse_from(&args).unwrap();
            assert!(!cli.entity_type.requires_api_key(), "{args:?}");
        }
    }

    #[test]
    fn agent_docker_commands_do_not_require_an_api_key() {
        for args in [
            vec!["stashbase", "agent", "docker", "build"],
            vec!["stashbase", "agent", "docker", "build", "--profile", "demo"],
            vec!["stashbase", "agent", "docker", "status"],
            vec!["stashbase", "agent", "docker", "cleanup"],
            vec!["stashbase", "agent", "docker", "doctor"],
            vec!["stashbase", "agent", "docker", "shell"],
        ] {
            let cli = Cli::try_parse_from(&args).unwrap();
            assert!(!cli.entity_type.requires_api_key(), "{args:?}");
        }
    }
}
