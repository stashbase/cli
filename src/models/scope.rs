use clap::ValueEnum;
use std::fmt::Display;

use serde::{Deserialize, Serialize};

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize, ValueEnum)]
/// API scope [default: workspace]
pub enum Scope {
    /// The API key covers the workspace, choose the vault with --vault
    #[default]
    #[clap(alias = "ws")]
    Workspace,
    /// The API key belongs to one vault, so --vault is not needed
    // `environment` is the name from before vaults
    #[clap(aliases = ["environment", "env"])]
    #[serde(alias = "Environment")]
    Vault,
}

impl Display for Scope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Workspace => write!(f, "workspace"),
            Self::Vault => write!(f, "vault"),
        }
    }
}
