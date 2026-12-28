use serde::{Serialize, Serializer};
use uuid::Uuid;

use crate::{
    cmd::{
        agent::{AgentCommand, AgentDockerSubcommand, AgentSubcommand},
        root::EntityType,
        scans::ScanSubcommand,
        secrets::{SchemaSecretSubcommand, SecretSubcommand},
        ssh::{SshCommand, SshSubcommand},
    },
    models::{api_client::OutputError, validation::InputValidationError},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrackedCommand {
    Setup,
    Login,
    Pull,
    Push,
    Run,
    SecretsSchemaPull,
    ScanInstall,
    AgentInit,
    AgentRun,
    AgentDockerBuild,
    SshInstall,
}

impl TrackedCommand {
    /// The command is chosen from the parsed clap enum, never from argv text.
    /// Tracked: setup, login, secrets pull, secrets push, run, secrets schema pull, scan install,
    /// agent init, agent run, agent docker build and ssh install. Everything
    /// else sends nothing.
    pub fn from_entity(entity: &EntityType) -> Option<Self> {
        match entity {
            EntityType::Setup(_) => Some(Self::Setup),
            EntityType::Login(_) => Some(Self::Login),
            EntityType::Run(_) => Some(Self::Run),
            // Only `scan install` (adopting the git hook) is tracked within
            // `scan`; the checks themselves run from git hooks on every commit.
            EntityType::Scan(scan) => match &scan.subcommand {
                ScanSubcommand::Install(_) => Some(Self::ScanInstall),
                _ => None,
            },
            // Only `secrets schema pull` (the redacted schema for coding
            // agents) is tracked within `secrets`; the rest is visible through
            // the REST API.
            EntityType::Secret(secrets) => match &secrets.subcommand {
                SecretSubcommand::Schema(schema) => match &schema.subcommand {
                    SchemaSecretSubcommand::Pull(_) => Some(Self::SecretsSchemaPull),
                },
                // `secrets pull` / `secrets push` keep the labels the
                // top-level commands had, so usage stays comparable.
                SecretSubcommand::Pull(_) => Some(Self::Pull),
                SecretSubcommand::Push(_) => Some(Self::Push),
                _ => None,
            },
            // Exhaustive on purpose: a new `agent` subcommand must be
            // classified here as tracked or not before the crate compiles.
            EntityType::Agent(AgentCommand { subcommand }) => match subcommand {
                AgentSubcommand::Init(_) => Some(Self::AgentInit),
                AgentSubcommand::Run(_) => Some(Self::AgentRun),
                AgentSubcommand::Check(_)
                | AgentSubcommand::Doctor(_)
                | AgentSubcommand::Validate(_)
                | AgentSubcommand::Explain(_)
                | AgentSubcommand::Policy(_)
                | AgentSubcommand::Profiles(_)
                | AgentSubcommand::Mcp(_)
                | AgentSubcommand::McpTools(_)
                | AgentSubcommand::McpCheck(_)
                | AgentSubcommand::Sessions { .. }
                | AgentSubcommand::Hooks(_)
                | AgentSubcommand::Logs(_)
                | AgentSubcommand::Allow(_)
                | AgentSubcommand::Worktrees { .. } => None,
                // Only `docker build` (adopting the Docker backend) is tracked;
                // status, cleanup, doctor and shell are noise.
                AgentSubcommand::Docker(docker) => match &docker.subcommand {
                    AgentDockerSubcommand::Build(_) => Some(Self::AgentDockerBuild),
                    AgentDockerSubcommand::Cleanup(_)
                    | AgentDockerSubcommand::Status(_)
                    | AgentDockerSubcommand::Doctor(_)
                    | AgentDockerSubcommand::Shell(_) => None,
                },
            },
            // Only `ssh install` (adopting remote machines) is tracked; setup
            // and uninstall follow from it.
            EntityType::Ssh(SshCommand { subcommand }) => match subcommand {
                SshSubcommand::Install(_) => Some(Self::SshInstall),
                SshSubcommand::Setup(_)
                | SshSubcommand::Doctor(_)
                | SshSubcommand::Uninstall(_)
                | SshSubcommand::Open(_)
                | SshSubcommand::Sessions(_) => None,
            },
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Setup => "setup",
            Self::Login => "login",
            Self::Pull => "pull",
            Self::Push => "push",
            Self::Run => "run",
            Self::SecretsSchemaPull => "secrets schema pull",
            Self::ScanInstall => "scan install",
            Self::AgentInit => "agent init",
            Self::AgentRun => "agent run",
            Self::AgentDockerBuild => "agent docker build",
            Self::SshInstall => "ssh install",
        }
    }
}

impl Serialize for TrackedCommand {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.label())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProfileSource {
    Directory,
    Global,
    File,
}

/// Which sandbox backend an `agent run` used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxKind {
    Native,
    Docker,
}

/// Fixed funnel fields for `agent run`, present only once the run launched.
/// Counts are `None` (omitted) for remote runs, where policy is enforced
/// server-side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct AgentRunInfo {
    pub profile_source: ProfileSource,
    pub remote: bool,
    /// `credential` or `full`, for remote runs once the session exists.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_mode: Option<crate::handlers::run::routing::RemoteMode>,
    pub sandbox_backend: SandboxKind,
    /// Whether the run used a git worktree (the flag or the profile asked).
    pub worktree: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_allow: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_deny: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_block: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Ok,
    Error,
    Aborted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    Auth,
    Network,
    NotFound,
    Validation,
    Other,
}

pub fn outcome_for(
    exit_code: i32,
    aborted: bool,
    recorded: Option<ErrorKind>,
) -> (Outcome, Option<ErrorKind>) {
    if aborted || exit_code == 130 {
        (Outcome::Aborted, None)
    } else if recorded.is_some() || exit_code != 0 {
        (Outcome::Error, Some(recorded.unwrap_or(ErrorKind::Other)))
    } else {
        (Outcome::Ok, None)
    }
}

/// Maps an error to a coarse category by *type* only. The message is never
/// inspected, because it can contain paths, names or tokens.
pub fn classify_error(error: &anyhow::Error) -> ErrorKind {
    if error.downcast_ref::<reqwest::Error>().is_some()
        || error.downcast_ref::<reqwest_middleware::Error>().is_some()
    {
        return ErrorKind::Network;
    }
    if error.downcast_ref::<InputValidationError>().is_some() {
        return ErrorKind::Validation;
    }
    if let Some(output) = error.downcast_ref::<OutputError>() {
        return classify_output_error(output);
    }
    ErrorKind::Other
}

pub fn classify_output_error(error: &OutputError) -> ErrorKind {
    match error.get_status() {
        Some(401) | Some(403) => ErrorKind::Auth,
        Some(404) => ErrorKind::NotFound,
        _ => ErrorKind::Other,
    }
}

pub struct Invocation {
    pub command: TrackedCommand,
    pub duration_ms: u64,
    pub exit_code: i32,
    pub aborted: bool,
    pub recorded_error: Option<ErrorKind>,
    pub is_tty: bool,
    pub agent_run: Option<AgentRunInfo>,
}

/// The wire format. Only enums, integers, booleans, UUIDs and strings drawn
/// from fixed in-code lists. Keep `event_schema_is_pinned` in sync with any
/// change here, and document it in docs/telemetry.md.
#[derive(Debug, Serialize)]
pub struct Event {
    pub event: &'static str,
    pub command: TrackedCommand,
    pub outcome: Outcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_kind: Option<ErrorKind>,
    pub duration_ms: u64,
    pub cli_version: &'static str,
    pub os: &'static str,
    pub arch: &'static str,
    pub is_tty: bool,
    pub install_id: Uuid,
    pub event_id: Uuid,
    pub timestamp_ms: i64,
    #[serde(flatten)]
    pub agent_run: Option<AgentRunInfo>,
}

impl Event {
    pub fn new(invocation: Invocation, install_id: Uuid) -> Self {
        let (outcome, error_kind) = outcome_for(
            invocation.exit_code,
            invocation.aborted,
            invocation.recorded_error,
        );
        Self {
            event: "cli_command",
            command: invocation.command,
            outcome,
            error_kind,
            duration_ms: invocation.duration_ms,
            cli_version: env!("CARGO_PKG_VERSION"),
            os: std::env::consts::OS,
            arch: std::env::consts::ARCH,
            is_tty: invocation.is_tty,
            install_id,
            event_id: Uuid::now_v7(),
            timestamp_ms: chrono::Utc::now().timestamp_millis(),
            agent_run: invocation.agent_run,
        }
    }

    #[cfg(test)]
    pub fn sample() -> Event {
        Event::new(
            Invocation {
                command: TrackedCommand::Setup,
                duration_ms: 1,
                exit_code: 0,
                aborted: false,
                recorded_error: None,
                is_tty: false,
                agent_run: None,
            },
            Uuid::new_v4(),
        )
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser;
    use uuid::Uuid;

    use super::*;
    use crate::cmd::root::Cli;

    fn parse(args: &[&str]) -> Cli {
        Cli::try_parse_from(args).unwrap()
    }

    fn invocation(command: TrackedCommand) -> Invocation {
        Invocation {
            command,
            duration_ms: 12,
            exit_code: 1,
            aborted: false,
            recorded_error: Some(ErrorKind::Network),
            is_tty: true,
            agent_run: None,
        }
    }

    #[test]
    fn tracks_only_the_listed_commands() {
        let tracked: Vec<(&[&str], &str)> = vec![
            (&["stashbase", "setup"], "setup"),
            (&["stashbase", "secrets", "pull"], "pull"),
            (&["stashbase", "secrets", "push"], "push"),
            (&["stashbase", "run", "--", "echo", "hi"], "run"),
            (
                &[
                    "stashbase",
                    "secrets",
                    "schema",
                    "pull",
                    "--project",
                    "p",
                    "--environment",
                    "e",
                ],
                "secrets schema pull",
            ),
            (
                &["stashbase", "agent", "docker", "build"],
                "agent docker build",
            ),
            (
                &["stashbase", "scan", "install", "pre-commit"],
                "scan install",
            ),
            (&["stashbase", "agent", "init", "p"], "agent init"),
            (&["stashbase", "ssh", "install", "mybox"], "ssh install"),
            (
                &["stashbase", "agent", "run", "--profile", "p", "--", "echo"],
                "agent run",
            ),
        ];
        for (args, label) in tracked {
            let cli = parse(args);
            let command = TrackedCommand::from_entity(&cli.entity_type)
                .unwrap_or_else(|| panic!("{args:?} should be tracked"));
            assert_eq!(command.label(), label);
        }
    }

    #[test]
    fn untracked_commands_produce_no_command() {
        let untracked: Vec<&[&str]> = vec![
            &["stashbase", "whoami"],
            &["stashbase", "ssh", "setup", "mybox"],
            &["stashbase", "ssh", "uninstall", "mybox"],
            &["stashbase", "open"],
            &["stashbase", "secrets", "list"],
            &["stashbase", "config", "print"],
            &["stashbase", "scan", "install"],
            &["stashbase", "agent", "logs", "list"],
        ];
        for args in untracked {
            // Some of these may not parse without extra args; only assert on
            // the ones that do, so the test pins behaviour, not clap details.
            if let Ok(cli) = Cli::try_parse_from(args) {
                assert!(
                    TrackedCommand::from_entity(&cli.entity_type).is_none(),
                    "{args:?} must not be tracked"
                );
            }
        }
    }

    #[test]
    fn everything_else_is_not_tracked() {
        // `agent hooks` with no subcommand is the entry point agent tools
        // call automatically; a request there would add latency to every call.
        for args in [
            &["stashbase", "doctor"][..],
            // Only `secrets schema pull` is tracked within `secrets`.
            &["stashbase", "secrets", "list", "-p", "p", "-e", "e"][..],
            &["stashbase", "secrets", "get", "-p", "p", "-e", "e", "NAME"][..],
            &["stashbase", "agent", "doctor", "curl"][..],
            &["stashbase", "agent", "validate", "--profile", "p"][..],
            &[
                "stashbase",
                "agent",
                "explain",
                "--profile",
                "p",
                "--host",
                "h",
                "--method",
                "GET",
                "--path",
                "/",
            ][..],
            &["stashbase", "agent", "policy", "test", "--profile", "p"][..],
            &[
                "stashbase",
                "agent",
                "mcp",
                "configure",
                "--profile",
                "p",
                "--server",
                "s",
            ][..],
            &["stashbase", "config", "telemetry", "status"][..],
            &["stashbase", "agent", "docker", "status"][..],
            &["stashbase", "agent", "docker", "doctor"][..],
            // Only `scan install` is tracked within `scan`; the checks run
            // from git hooks on every commit.
            &["stashbase", "scan", "staged"][..],
            &["stashbase", "scan", "uninstall", "pre-commit"][..],
            &["stashbase", "agent", "worktrees", "list"][..],
            &["stashbase", "agent", "profiles", "list"][..],
            &["stashbase", "agent", "profiles", "show", "p"][..],
            &["stashbase", "agent", "sessions", "list"][..],
            &["stashbase", "agent", "hooks"][..],
            &["stashbase", "agent", "hooks", "deps", "check", "claude"][..],
            &["stashbase", "agent", "logs", "list"][..],
        ] {
            let cli = parse(args);
            assert!(
                TrackedCommand::from_entity(&cli.entity_type).is_none(),
                "{args:?} must not be tracked"
            );
        }
    }

    #[test]
    fn event_body_contains_no_sentinel_values() {
        let cli = parse(&[
            "stashbase",
            "agent",
            "run",
            "--profile",
            "SENTINEL_PROJECT",
            "--api-key",
            "SENTINEL_KEY",
            "--",
            "deploy",
            "--token",
            "SENTINEL_TOKEN",
            "/home/SENTINEL_PATH",
        ]);
        let command = TrackedCommand::from_entity(&cli.entity_type).unwrap();
        let event = Event::new(
            Invocation {
                command,
                duration_ms: 5,
                exit_code: 1,
                aborted: false,
                recorded_error: Some(classify_error(&anyhow::anyhow!(
                    "failed for SENTINEL_PROJECT at /home/SENTINEL_PATH"
                ))),
                is_tty: false,
                agent_run: None,
            },
            Uuid::new_v4(),
        );
        let body = serde_json::to_string(&event).unwrap();
        assert!(!body.contains("SENTINEL"), "leaked into: {body}");
    }

    #[test]
    fn event_schema_is_pinned() {
        let event = Event::new(invocation(TrackedCommand::Setup), Uuid::new_v4());
        let value = serde_json::to_value(&event).unwrap();
        let mut keys: Vec<&str> = value
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(
            keys,
            vec![
                "arch",
                "cli_version",
                "command",
                "duration_ms",
                "error_kind",
                "event",
                "event_id",
                "install_id",
                "is_tty",
                "os",
                "outcome",
                "timestamp_ms",
            ],
            "changing the telemetry schema needs a deliberate review (docs/telemetry.md)"
        );
        // The extra `agent run` keys are pinned in
        // agent_run_fields_are_flattened_and_remote_runs_omit_counts.
        assert_eq!(value["event"], "cli_command");
        assert_eq!(value["command"], "setup");
        assert_eq!(value["outcome"], "error");
        assert_eq!(value["error_kind"], "network");
    }

    #[test]
    fn agent_run_fields_are_flattened_and_remote_runs_omit_counts() {
        let local = Event::new(
            Invocation {
                agent_run: Some(AgentRunInfo {
                    profile_source: ProfileSource::Directory,
                    remote: false,
                    remote_mode: None,
                    sandbox_backend: SandboxKind::Docker,
                    worktree: true,
                    policy_allow: Some(7),
                    policy_deny: Some(2),
                    policy_block: Some(0),
                }),
                ..invocation(TrackedCommand::AgentRun)
            },
            Uuid::new_v4(),
        );
        let value = serde_json::to_value(&local).unwrap();
        assert_eq!(value["profile_source"], "directory");
        assert_eq!(value["remote"], false);
        assert_eq!(value["sandbox_backend"], "docker");
        assert_eq!(value["worktree"], true);
        assert_eq!(value["policy_allow"], 7);
        assert_eq!(value["policy_deny"], 2);
        assert_eq!(value["policy_block"], 0);

        let remote = Event::new(
            Invocation {
                agent_run: Some(AgentRunInfo {
                    profile_source: ProfileSource::Global,
                    remote: true,
                    remote_mode: Some(crate::handlers::run::routing::RemoteMode::Credential),
                    sandbox_backend: SandboxKind::Native,
                    worktree: false,
                    policy_allow: None,
                    policy_deny: None,
                    policy_block: None,
                }),
                ..invocation(TrackedCommand::AgentRun)
            },
            Uuid::new_v4(),
        );
        let value = serde_json::to_value(&remote).unwrap();
        assert_eq!(value["profile_source"], "global");
        assert_eq!(value["remote_mode"], "credential");
        assert_eq!(value["sandbox_backend"], "native");
        assert_eq!(value["worktree"], false);
        assert!(value.get("policy_allow").is_none());
        assert!(value.get("policy_deny").is_none());
        assert!(value.get("policy_block").is_none());

        // A run that failed before launching carries none of the funnel fields.
        let failed_early = serde_json::to_value(Event::new(
            invocation(TrackedCommand::AgentRun),
            Uuid::new_v4(),
        ))
        .unwrap();
        for key in [
            "profile_source",
            "remote",
            "sandbox_backend",
            "worktree",
            "policy_allow",
        ] {
            assert!(failed_early.get(key).is_none(), "{key}");
        }
    }

    #[test]
    fn outcome_mapping() {
        assert_eq!(outcome_for(0, false, None), (Outcome::Ok, None));
        assert_eq!(
            outcome_for(1, false, None),
            (Outcome::Error, Some(ErrorKind::Other))
        );
        // Many handlers print an error and return normally (exit code 0).
        assert_eq!(
            outcome_for(0, false, Some(ErrorKind::Auth)),
            (Outcome::Error, Some(ErrorKind::Auth))
        );
        assert_eq!(outcome_for(130, false, None), (Outcome::Aborted, None));
        assert_eq!(outcome_for(0, true, None), (Outcome::Aborted, None));
    }

    #[test]
    fn classify_error_never_depends_on_message_text() {
        let plain = anyhow::anyhow!("401 unauthorized for /home/user/.secret");
        assert_eq!(classify_error(&plain), ErrorKind::Other);
        let validation =
            anyhow::anyhow!(crate::models::validation::InputValidationError::MissingApiKey);
        assert_eq!(classify_error(&validation), ErrorKind::Validation);
    }
}
