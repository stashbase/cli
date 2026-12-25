use clap::{Args, Subcommand, ValueEnum};

use super::{config::OutputFormat, shared::Order};

#[derive(Debug, Args)]
#[command(override_usage = "vaults <COMMAND> [OPTIONS]")]
pub struct VaultCommands {
    #[clap(subcommand)]
    pub subcommand: VaultSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum VaultSubcommand {
    /// List vaults
    List(ListVaults),

    /// Get vault
    Get(GetVault),

    /// Create a new vault
    #[clap(aliases = &["new"])]
    Create(CreateVault),

    /// Update vault
    Update(UpdateVault),

    /// Delete a vault and its secrets
    #[clap(aliases = &["del"])]
    Delete(DeleteVault),

    /// Open vault in browser
    Open(OpenVault),
}

#[derive(Debug, ValueEnum, Clone)]
pub enum VaultSortBy {
    Name,
    #[value(name = "created_at")]
    CreatedAt,
    #[value(name = "updated_at")]
    UpdatedAt,
}

impl std::fmt::Display for VaultSortBy {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(match self {
            VaultSortBy::Name => "name",
            VaultSortBy::CreatedAt => "created_at",
            VaultSortBy::UpdatedAt => "updated_at",
        })
    }
}

#[derive(Debug, Args)]
#[command(override_usage = "vaults list [OPTIONS]")]
pub struct ListVaults {
    /// Search vaults by name
    #[arg(long = "search")]
    pub search: Option<String>,

    /// Sort vaults by
    #[arg(long = "sort-by")]
    pub sort_by: Option<VaultSortBy>,

    /// Sort order
    #[arg(long = "order")]
    pub order: Option<Order>,

    /// Page (selected page)
    #[arg(long = "page")]
    pub page: Option<usize>,

    /// Number of items per page
    #[arg(long = "page-size")]
    pub page_size: Option<usize>,

    /// Format output
    #[arg(short = 'f', long = "format")]
    pub format: Option<OutputFormat>,
}

#[derive(Debug, Args)]
#[command(override_usage = "vaults get <NAME_OR_ID> [OPTIONS]")]
pub struct GetVault {
    /// Vault name or id
    #[arg(value_name = "NAME_OR_ID")]
    pub identifier: String,

    /// Format output
    #[arg(short = 'f', long = "format")]
    pub format: Option<OutputFormat>,
}

#[derive(Debug, Args)]
#[command(override_usage = "vaults create <NAME> [OPTIONS]")]
pub struct CreateVault {
    /// Vault name
    pub name: String,

    /// Vault description
    #[arg(short = 'd', long = "description")]
    pub description: Option<String>,
}

#[derive(Debug, Args)]
#[command(override_usage = "vaults update <NAME_OR_ID> [OPTIONS]")]
pub struct UpdateVault {
    /// Vault name or id
    #[arg(value_name = "NAME_OR_ID")]
    pub identifier: String,

    /// New name
    #[arg(short = 'n', long = "name")]
    pub new_name: Option<String>,

    /// Vault description
    #[arg(short = 'd', long = "description")]
    pub description: Option<String>,

    /// Proceed without confirmation
    #[arg(long = "force")]
    pub force: bool,
}

#[derive(Debug, Args)]
#[command(override_usage = "vaults delete <NAME_OR_ID> [OPTIONS]")]
pub struct DeleteVault {
    /// Vault name or id
    #[arg(value_name = "NAME_OR_ID")]
    pub identifier: String,

    /// Proceed without confirmation
    #[arg(long = "force")]
    pub force: bool,
}

#[derive(Debug, Args)]
#[command(override_usage = "vaults open <NAME_OR_ID>")]
pub struct OpenVault {
    /// Vault name or id
    #[arg(value_name = "NAME_OR_ID")]
    pub identifier: String,
}
