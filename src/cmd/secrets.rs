use std::{fmt::Display, path::PathBuf};

use clap::{Args, Subcommand, ValueEnum};

use crate::models::{
    scope::Scope, secrets::SecretsSearchOutputFormat, validation::InputValidationError,
    vaults::VAULT_ENVIRONMENT,
};

use super::{
    config::SecretsOutputFormat,
    pull::PullCommand,
    push::PushCommand,
    shared::{
        ensure_no_vault_with_vault_scope, try_get_project_environment, try_get_scope,
        SharedProjectEnvArgs, SharedScopeArgs,
    },
};

#[derive(Debug, Args)]
#[command(override_usage = "secrets <COMMAND> --vault <VAULT> [OPTIONS]")]
pub struct SecretArgs {
    /// Vault name or id
    #[arg(short = 'v', long = "vault", conflicts_with_all = ["project", "environment"])]
    pub vault: Option<String>,

    /// Project name
    #[arg(short = 'p', long = "project", required = false, hide = true)]
    pub project: Option<String>,

    /// Environment name
    #[arg(short = 'e', long = "environment", required = false, hide = true)]
    pub environment: Option<String>,

    /// API scope [default: workspace]
    #[arg(long = "scope", value_enum)]
    pub scope: Option<Scope>,

    #[clap(subcommand)]
    pub subcommand: SecretSubcommand,
}

impl SecretArgs {
    /// The project to send: `--vault` is a project whose one environment stays hidden.
    pub fn project(&self) -> Option<&str> {
        self.vault.as_deref().or(self.project.as_deref())
    }

    pub fn environment(&self) -> Option<&str> {
        match self.vault {
            Some(_) => Some(VAULT_ENVIRONMENT),
            None => self.environment.as_deref(),
        }
    }

    pub fn try_get_project_environment(&self) -> Result<(String, String), InputValidationError> {
        let root_project = self.project();
        let root_environment = self.environment();

        let (project, environment) = self.subcommand.get_project_environment();

        try_get_project_environment(root_project, root_environment, project, environment)
    }

    pub fn get_scope(&self) -> Result<Scope, InputValidationError> {
        let root_scope = self.scope.as_ref();
        let subcommand_scope = self.subcommand.get_scope();

        if root_scope.is_some() && !self.subcommand.supports_scope() {
            return Err(InputValidationError::CmdArgs(
                crate::models::validation::CmdArgInputValidationError::ScopeNotSupportedForCommand,
            ));
        }

        let resolved_scope = try_get_scope(root_scope, subcommand_scope)?;
        ensure_no_vault_with_vault_scope(
            resolved_scope.as_ref(),
            (self.project(), self.environment()),
            self.subcommand.get_project_environment(),
        )?;

        // If no scope provided, default to workspace
        Ok(resolved_scope.unwrap_or(Scope::Workspace))
    }
}

impl SecretSubcommand {
    pub fn get_project_environment(&self) -> (Option<&str>, Option<&str>) {
        match &self {
            SecretSubcommand::List(l) => (l.shared_args.project(), l.shared_args.environment()),
            SecretSubcommand::Get(g) => (g.shared_args.project(), g.shared_args.environment()),
            SecretSubcommand::Upsert(s) => (s.shared_args.project(), s.shared_args.environment()),
            SecretSubcommand::Create(c) => (c.shared_args.project(), c.shared_args.environment()),
            SecretSubcommand::Update(u) => (u.shared_args.project(), u.shared_args.environment()),
            SecretSubcommand::Upload(u) => (u.shared_args.project(), u.shared_args.environment()),
            SecretSubcommand::Delete(d) => (d.shared_args.project(), d.shared_args.environment()),
            SecretSubcommand::Search(search_secrets) => (search_secrets.project(), None),
            SecretSubcommand::Diff(diff_secrets) => (
                diff_secrets.shared_args.project(),
                diff_secrets.shared_args.environment(),
            ),
            SecretSubcommand::Metadata(m) => match &m.subcommand {
                MetadataSecretSubcommand::List(l) => {
                    (l.shared_args.project(), l.shared_args.environment())
                }
                MetadataSecretSubcommand::Get(g) => {
                    (g.shared_args.project(), g.shared_args.environment())
                }
            },
            SecretSubcommand::Schema(s) => match &s.subcommand {
                SchemaSecretSubcommand::Pull(p) => {
                    (p.shared_args.project(), p.shared_args.environment())
                }
            },
            // push/pull resolve project and environment from stashbase.yaml
            SecretSubcommand::Push(_) | SecretSubcommand::Pull(_) => (None, None),
        }
    }

    /// Whether `--scope` can be given before this subcommand.
    fn supports_scope(&self) -> bool {
        match self {
            SecretSubcommand::List(_)
            | SecretSubcommand::Get(_)
            | SecretSubcommand::Upsert(_)
            | SecretSubcommand::Create(_)
            | SecretSubcommand::Update(_)
            | SecretSubcommand::Upload(_)
            | SecretSubcommand::Delete(_)
            | SecretSubcommand::Metadata(_) => true,
            // push/pull take their own --scope, after the subcommand
            SecretSubcommand::Search(_)
            | SecretSubcommand::Diff(_)
            | SecretSubcommand::Schema(_)
            | SecretSubcommand::Push(_)
            | SecretSubcommand::Pull(_) => false,
        }
    }

    pub fn get_scope(&self) -> Option<&Scope> {
        match self {
            SecretSubcommand::List(l) => l.scope_args.scope.as_ref(),
            SecretSubcommand::Get(g) => g.scope_args.scope.as_ref(),
            SecretSubcommand::Upsert(s) => s.scope_args.scope.as_ref(),
            SecretSubcommand::Create(c) => c.scope_args.scope.as_ref(),
            SecretSubcommand::Update(u) => u.scope_args.scope.as_ref(),
            SecretSubcommand::Upload(u) => u.scope_args.scope.as_ref(),
            SecretSubcommand::Delete(d) => d.scope_args.scope.as_ref(),
            // NOTE: diff and search commands don't support scope but its added for custom error handling
            SecretSubcommand::Diff(_) => None,
            SecretSubcommand::Search(_) => None,
            SecretSubcommand::Metadata(m) => match &m.subcommand {
                MetadataSecretSubcommand::List(l) => l.scope_args.scope.as_ref(),
                MetadataSecretSubcommand::Get(g) => g.scope_args.scope.as_ref(),
            },
            SecretSubcommand::Schema(_) => None,
            SecretSubcommand::Push(_) | SecretSubcommand::Pull(_) => None,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum SecretSubcommand {
    /// List secrets
    List(ListSecrets),

    /// Get secrets
    Get(GetSecrets),

    /// Upsert secrets
    #[clap(alias = "set")]
    Upsert(UpsertSecrets),

    /// Create secrets
    #[clap(alias = "c")]
    Create(CreateSecrets),

    /// Update secrets
    Update(UpdateSecrets),

    /// Upload secrets
    Upload(UploadSecrets),

    /// Delete one or multiple secrets
    #[clap(aliases = &[ "del"])]
    Delete(DeleteSecrets),

    /// Search secrets by exact name or value
    Search(SearchSecrets),

    /// Compare local secrets with remote secrets
    Diff(DiffSecrets),

    /// Read operational metadata for secrets
    Metadata(MetadataSecrets),

    /// Manage safe, redacted secrets schema for coding agents
    Schema(SchemaSecrets),

    /// Push secrets from a local file to a vault
    Push(PushCommand),

    /// Pull secrets from a vault to a local file
    Pull(PullCommand),
}

#[derive(Debug, Args)]
pub struct SchemaSecrets {
    #[clap(subcommand)]
    pub subcommand: SchemaSecretSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum SchemaSecretSubcommand {
    /// Export vault and secret metadata as YAML
    Pull(PullSecretSchema),
}

#[derive(Debug, Args)]
#[command(override_usage = "secrets schema pull --vault <VAULT> [--output <OUTPUT>] [OPTIONS]")]
pub struct PullSecretSchema {
    #[clap(flatten)]
    pub shared_args: SharedProjectEnvArgs,

    /// YAML file to write
    #[arg(long = "output", default_value = "env.schema.yaml")]
    pub output: PathBuf,

    /// Overwrite an existing output file
    #[arg(long = "force")]
    pub force: bool,
}

#[derive(Debug, Args)]
pub struct MetadataSecrets {
    #[clap(subcommand)]
    pub subcommand: MetadataSecretSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum MetadataSecretSubcommand {
    /// List metadata for all visible secrets in a vault
    List(ListSecretMetadata),
    /// Get metadata for a single secret by name
    Get(GetSecretMetadata),
}

#[derive(Debug, Args)]
#[command(override_usage = "secrets list [OPTIONS]")]
pub struct ListSecrets {
    #[clap(flatten)]
    pub shared_args: SharedProjectEnvArgs,

    #[clap(flatten)]
    pub scope_args: SharedScopeArgs,

    /// Include secret values in output
    #[arg(
        long = "include-values",
        alias = "show-values",
        alias = "reveal-values"
    )]
    pub include_values: bool,

    /// Output format
    #[arg(value_enum, short = 'f', long = "format")]
    pub format: Option<SecretsOutputFormat>,

    /// Expand references to their values
    #[arg(long = "expand-refs")]
    pub expand_refs: Option<bool>,
}

#[derive(Debug, Args)]
#[command(override_usage = "secrets get <NAMES> [OPTIONS]")]
pub struct GetSecrets {
    #[clap(flatten)]
    pub shared_args: SharedProjectEnvArgs,

    #[clap(flatten)]
    pub scope_args: SharedScopeArgs,

    // #[clap(short='v', long="k", value_parser, num_args = 1.., value_delimiter = ' ')]
    pub names: Vec<String>,

    /// Format output
    #[arg(value_enum, short = 'f', long = "format")]
    pub format: Option<SecretsOutputFormat>,

    /// Expand references to their values
    #[arg(long = "expand-refs")]
    pub expand_refs: Option<bool>,
}

#[derive(Debug, Args)]
#[command(override_usage = "secrets delete <NAMES> [OPTIONS]")]
pub struct DeleteSecrets {
    #[clap(flatten)]
    pub shared_args: SharedProjectEnvArgs,

    #[clap(flatten)]
    pub scope_args: SharedScopeArgs,

    /// Secrets (names) to delete
    #[clap(num_args = 1.., value_delimiter = ' ')]
    pub names: Vec<String>,

    /// Delete all secrets
    #[arg(name = "all", long = "all")]
    pub delete_all: bool,

    /// Proceed without confirmation
    #[arg(long = "force")]
    pub force: bool,
}

#[derive(Debug, Args)]
#[command(override_usage = "secrets upsert <SECRETS> [OPTIONS]")]
pub struct UpsertSecrets {
    #[clap(flatten)]
    pub shared_args: SharedProjectEnvArgs,

    #[clap(flatten)]
    pub scope_args: SharedScopeArgs,

    /// Secrets to upsert: NAME_1=VAL_1 NAME_2=VAL_2
    #[clap(num_args = 1..)]
    pub secrets: Vec<String>,

    /// Comments to upsert: NAME_1=NOTE_1 NAME_2=NOTE_2
    #[clap(long="comments", short='c', num_args = 1..)]
    pub comments: Vec<String>,
}

#[derive(Debug, Args)]
#[command(override_usage = "secrets create <SECRETS> [OPTIONS]")]
pub struct CreateSecrets {
    #[clap(flatten)]
    pub shared_args: SharedProjectEnvArgs,

    #[clap(flatten)]
    pub scope_args: SharedScopeArgs,

    /// Secrets to create: NAME_1=VAL_1 NAME_2=VAL_2
    #[clap(num_args = 1..)]
    pub secrets: Vec<String>,

    /// Comments to set: NAME_1=NOTE_1 NAME_2=NOTE_2
    #[clap(long="comments", short='c', num_args = 1..)]
    pub comments: Vec<String>,
}

#[derive(Debug, Args)]
#[command(override_usage = "secrets upload <FILE_PATH> [OPTIONS]")]
pub struct UploadSecrets {
    #[clap(flatten)]
    pub shared_args: SharedProjectEnvArgs,

    #[clap(flatten)]
    pub scope_args: SharedScopeArgs,

    // NOTE: for now only accepts .env
    /// Path to file (dotenv format)
    pub file_path: String,

    /// Upload format
    #[arg(short = 'f', long = "format")]
    pub format: Option<SecretsFileFormat>,

    /// Ignore secret comments
    #[arg(long = "ignore-comments")]
    pub ignore_comments: Option<bool>,
}

#[derive(Debug, Args)]
#[command(override_usage = "secrets update [OPTIONS]")]
// `-v` was already `--values` here. Moving it would send values from old scripts as a vault name.
#[command(mut_arg("vault", |arg| arg.short(None)))]
pub struct UpdateSecrets {
    #[clap(flatten)]
    pub shared_args: SharedProjectEnvArgs,

    /// Values to update (format: NAME=NEW_VALUE). Use original name even if also renaming
    #[clap(long = "values", short = 'v', num_args = 1..)]
    pub values: Vec<String>,

    /// Names to update (format: OLD_NAME=NEW_NAME). Use original name even if updating value
    #[clap(long = "names", short = 'n', num_args = 1..)]
    pub new_names: Vec<String>,

    /// Comments to update (format: NAME=COMMENT). Use original name even if renaming
    #[clap(long = "comments", short = 'c', num_args = 1..)]
    pub comments: Vec<String>,

    #[clap(flatten)]
    pub scope_args: SharedScopeArgs,
}

#[derive(Debug, ValueEnum, Copy, Clone, PartialEq, Eq, Default)]
pub enum SecretsFileFormat {
    #[default]
    Dotenv,
    Yaml,
    Json,
}

impl Display for SecretsFileFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Dotenv => write!(f, "dotenv"),
            Self::Json => write!(f, "json"),
            Self::Yaml => write!(f, "yaml"),
        }
    }
}

#[derive(Debug, Args)]
#[command(override_usage = "secrets search --vault <VAULT> [OPTIONS]")]
pub struct SearchSecrets {
    /// Vault name or id
    #[arg(short = 'v', long = "vault", conflicts_with = "project")]
    pub vault: Option<String>,

    /// Project name
    #[arg(short = 'p', long = "project", hide = true)]
    pub project: Option<String>,

    /// Secret name to search for
    #[arg(value_enum, long = "name", required = false)]
    pub name: Option<String>,

    /// Secret value to search for
    #[arg(value_enum, long = "value", required = false)]
    pub value: Option<String>,

    /// Include secret values in search results when searching by name
    #[arg(
        long = "include-values",
        alias = "show-values",
        alias = "reveal-values"
    )]
    pub include_values: bool,

    /// Output format
    #[arg(value_enum, short = 'f', long = "format")]
    pub format: Option<SecretsSearchOutputFormat>,

    #[arg(long = "scope", value_enum, hide = true, hide_long_help = true)]
    pub scope: Option<Scope>,
}

impl SearchSecrets {
    pub fn project(&self) -> Option<&str> {
        self.vault.as_deref().or(self.project.as_deref())
    }
}

#[derive(Debug, Args)]
#[command(override_usage = "secrets diff <FILE_PATH> [OPTIONS]")]
pub struct DiffSecrets {
    #[clap(flatten)]
    pub shared_args: SharedProjectEnvArgs,

    /// Path to local secrets file
    pub file_path: String,

    /// Target file format (autodetected by default)
    #[arg(value_enum, long = "format")]
    pub format: Option<SecretsFileFormat>,

    /// Expand references to their values
    #[arg(value_enum, long = "expand-refs")]
    pub expand_refs: Option<bool>,

    /// Include comments in output
    #[arg(long = "include-comments", alias = "show-comments")]
    pub include_comments: bool,

    /// Include secret values in output
    #[arg(
        long = "include-values",
        alias = "show-values",
        alias = "reveal-values"
    )]
    pub include_values: bool,

    #[arg(long = "scope", value_enum, hide = true, hide_long_help = true)]
    pub scope: Option<Scope>,
}

#[derive(Debug, Args)]
#[command(override_usage = "secrets metadata list [OPTIONS]")]
pub struct ListSecretMetadata {
    #[clap(flatten)]
    pub shared_args: SharedProjectEnvArgs,

    #[clap(flatten)]
    pub scope_args: SharedScopeArgs,

    /// Output format
    #[arg(value_enum, short = 'f', long = "format")]
    pub format: Option<SecretsOutputFormat>,

    /// Filter metadata list to one secret name
    #[arg(long = "secret")]
    pub secret: Option<String>,
}

#[derive(Debug, Args)]
#[command(override_usage = "secrets metadata get <NAME> [OPTIONS]")]
pub struct GetSecretMetadata {
    #[clap(flatten)]
    pub shared_args: SharedProjectEnvArgs,

    #[clap(flatten)]
    pub scope_args: SharedScopeArgs,

    /// Secret name
    pub name: String,

    /// Output format
    #[arg(value_enum, short = 'f', long = "format")]
    pub format: Option<SecretsOutputFormat>,
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;
    use crate::models::validation::CmdArgInputValidationError;

    #[derive(Debug, Parser)]
    struct TestCli {
        #[command(flatten)]
        args: SecretArgs,
    }

    fn scope_of(args: &[&str]) -> Result<Scope, InputValidationError> {
        TestCli::try_parse_from(std::iter::once("secrets").chain(args.iter().copied()))
            .unwrap()
            .args
            .get_scope()
    }

    const SCOPED_COMMANDS: &[&[&str]] = &[
        &["list"],
        &["get", "A"],
        &["upsert", "A=1"],
        &["create", "A=1"],
        &["update"],
        &["upload", ".env"],
        &["delete", "A"],
        &["metadata", "list"],
        &["metadata", "get", "A"],
    ];

    #[test]
    fn scope_works_before_and_after_the_subcommand() {
        for command in SCOPED_COMMANDS {
            let before = [&["--scope=vault"], *command].concat();
            let after = [*command, &["--scope=vault"]].concat();

            assert_eq!(scope_of(&before).unwrap(), Scope::Vault, "{before:?}");
            assert_eq!(scope_of(&after).unwrap(), Scope::Vault, "{after:?}");
            assert_eq!(scope_of(command).unwrap(), Scope::Workspace, "{command:?}");
        }
    }

    #[test]
    fn scope_given_twice_is_rejected() {
        assert!(matches!(
            scope_of(&["--scope=vault", "list", "--scope=vault"]),
            Err(InputValidationError::CmdArgs(
                CmdArgInputValidationError::DuplicateScope
            ))
        ));
    }

    #[test]
    fn root_vault_scope_conflicts_with_vault() {
        for args in [
            ["--scope=vault", "--vault=api", "list"],
            ["--scope=vault", "list", "--vault=api"],
        ] {
            assert!(matches!(
                scope_of(&args),
                Err(InputValidationError::CmdArgs(
                    CmdArgInputValidationError::ConflictingScopeAndProjectEnvironment
                ))
            ));
        }
    }

    #[test]
    fn root_scope_is_rejected_for_commands_without_scope() {
        let commands: [&[&str]; 5] = [
            &["search", "--name", "A"],
            &["diff", ".env"],
            &["schema", "pull"],
            &["push"],
            &["pull"],
        ];

        for command in commands {
            let args = [&["--scope=vault"], command].concat();

            assert!(
                matches!(
                    scope_of(&args),
                    Err(InputValidationError::CmdArgs(
                        CmdArgInputValidationError::ScopeNotSupportedForCommand
                    ))
                ),
                "{args:?}"
            );
        }
    }
}
