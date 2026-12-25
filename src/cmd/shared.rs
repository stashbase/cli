use core::fmt;

use clap::{Args, ValueEnum};

use crate::models::{
    scope::Scope,
    validation::{CmdArgInputValidationError, InputValidationError},
    vaults::VAULT_ENVIRONMENT,
};

#[derive(Debug, Args)]
pub struct SharedProjectEnvArgs {
    /// Vault name or id
    #[arg(short = 'v', long = "vault", conflicts_with_all = ["project", "environment"])]
    pub vault: Option<String>,

    /// Project name
    #[arg(short = 'p', long = "project", required = false, hide = true)]
    pub project: Option<String>,

    /// Environment name
    #[arg(short = 'e', long = "environment", required = false, hide = true)]
    pub environment: Option<String>,
}

impl SharedProjectEnvArgs {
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
}

#[derive(Debug, Args)]
pub struct SharedScopeArgs {
    /// API scope [default: workspace]
    #[arg(long = "scope", value_enum)]
    pub scope: Option<Scope>,
}

#[derive(Debug, ValueEnum, Clone)]
pub enum Order {
    Asc,
    Desc,
}

impl fmt::Display for Order {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Order::Asc => write!(f, "asc"),
            Order::Desc => write!(f, "desc"),
        }?;

        Ok(())
    }
}

#[derive(Debug, Args)]
pub struct SharedProjectEnvScopeArgs {
    #[clap(flatten)]
    pub project_env: SharedProjectEnvArgs,

    #[clap(flatten)]
    pub scope_args: SharedScopeArgs,
}

pub fn try_get_project_environment(
    root_project: Option<&str>,
    root_environment: Option<&str>,
    // from subcommand
    project: Option<&str>,
    environment: Option<&str>,
) -> Result<(String, String), InputValidationError> {
    if root_project.is_some() && project.is_some() {
        let error = InputValidationError::CmdArgs(CmdArgInputValidationError::DuplicateProject);
        return Err(error);
    }

    if root_environment.is_some() && environment.is_some() {
        let error = InputValidationError::CmdArgs(CmdArgInputValidationError::DuplicateEnvironment);
        return Err(error);
    }

    if project.is_none()
        && root_project.is_none()
        && environment.is_none()
        && root_environment.is_none()
    {
        let error =
            InputValidationError::CmdArgs(CmdArgInputValidationError::MissingProjectEnvironment);

        return Err(error);
    }

    if project.is_none() && root_project.is_none() {
        let error = InputValidationError::CmdArgs(CmdArgInputValidationError::MissingProject);
        return Err(error);
    }

    if environment.is_none() && root_environment.is_none() {
        let error = InputValidationError::CmdArgs(CmdArgInputValidationError::MissingEnvironment);
        return Err(error);
    }

    let project = match root_project {
        Some(p) => p.to_string(),
        None => project.unwrap().to_string(),
    };

    let environment = match root_environment {
        Some(e) => e.to_string(),
        None => environment.unwrap().to_string(),
    };

    Ok((project, environment))
}

/// A vault API key already belongs to one vault, so a vault named next to `--scope=vault` would be
/// ignored and the command would run on the key's own vault instead.
pub fn ensure_no_vault_with_vault_scope(
    scope: Option<&Scope>,
    root: (Option<&str>, Option<&str>),
    subcommand: (Option<&str>, Option<&str>),
) -> Result<(), InputValidationError> {
    let names_vault =
        root.0.is_some() || root.1.is_some() || subcommand.0.is_some() || subcommand.1.is_some();

    if scope == Some(&Scope::Vault) && names_vault {
        return Err(InputValidationError::CmdArgs(
            CmdArgInputValidationError::ConflictingScopeAndProjectEnvironment,
        ));
    }

    Ok(())
}

pub fn try_get_scope(
    root_scope: Option<&Scope>,
    subcommand_scope: Option<&Scope>,
) -> Result<Option<Scope>, InputValidationError> {
    if root_scope.is_some() && subcommand_scope.is_some() {
        let error = InputValidationError::CmdArgs(CmdArgInputValidationError::DuplicateScope);
        return Err(error);
    }

    Ok(subcommand_scope.cloned().or_else(|| root_scope.cloned()))
}
