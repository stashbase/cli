use std::fmt::Display;

use serde::{Deserialize, Serialize};
use tabled::Tabled;

use crate::utils::{human_datetime::get_human_datetime, output::ColorizeIfColoredOutput};

use super::shared::PaginationMetadata;

/// A vault is a project in the API. Every vault has one environment, which is never shown; the API
/// accepts this name for it whatever it is really called.
pub const VAULT_ENVIRONMENT: &str = "default";

#[derive(Debug, Serialize, Deserialize)]
pub struct Vault {
    pub id: String,
    pub name: String,
    pub description: Option<String>,
    // only for personal auth (api key)
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_level: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Serialize)]
pub struct CreateVaultPayload {
    pub name: String,
    pub description: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct UpdateVaultPayload {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,

    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct VaultList {
    pub data: Vec<Vault>,
    pub pagination: PaginationMetadata,
}

#[derive(Debug, Tabled)]
pub struct VaultTableRow {
    #[tabled(rename = "ID")]
    pub id: String,
    #[tabled(rename = "Name")]
    pub name: String,
    #[tabled(rename = "Access level")]
    pub access_level: String,
    #[tabled(rename = "Description")]
    pub description: String,
    #[tabled(rename = "Created")]
    pub created_at: String,
    #[tabled(rename = "Updated")]
    pub updated_at: String,
}

impl From<Vault> for VaultTableRow {
    fn from(vault: Vault) -> Self {
        let or_dashes = |value: Option<String>| value.unwrap_or_else(|| "---".to_owned());
        Self {
            id: vault.id,
            name: vault.name,
            access_level: or_dashes(vault.access_level),
            description: or_dashes(vault.description),
            created_at: get_human_datetime(&vault.created_at).0,
            updated_at: get_human_datetime(&vault.updated_at).0,
        }
    }
}

impl Display for Vault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "{} {}", "ID:".blue_bold_if_tty(), self.id)?;
        writeln!(f, "{} {}", "Name:".blue_bold_if_tty(), self.name)?;
        if let Some(description) = &self.description {
            writeln!(f, "{} {}", "Description:".blue_bold_if_tty(), description)?;
        }
        if let Some(access_level) = &self.access_level {
            writeln!(f, "{} {}", "Access level:".blue_bold_if_tty(), access_level)?;
        }
        let (created, relative) = get_human_datetime(&self.created_at);
        writeln!(
            f,
            "{} {created} ({relative})",
            "Created at:".blue_bold_if_tty()
        )?;
        if self.created_at != self.updated_at {
            let (updated, relative) = get_human_datetime(&self.updated_at);
            writeln!(
                f,
                "{} {updated} ({relative})",
                "Updated at:".blue_bold_if_tty()
            )?;
        }
        Ok(())
    }
}
