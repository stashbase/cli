use core::fmt;

use clap::{Args, Subcommand, ValueEnum};

use crate::models::{scope::Scope, validation::InputValidationError, vaults::VAULT_ENVIRONMENT};

use super::{
    config::OutputFormat,
    shared::{
        ensure_no_vault_with_vault_scope, try_get_project_environment, try_get_scope, Order,
        SharedProjectEnvArgs, SharedScopeArgs,
    },
};

#[derive(Debug, Args)]
#[command(override_usage = "webhooks <COMMAND> --vault <VAULT> [OPTIONS]")]
pub struct WebhookCommand {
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
    pub subcommand: WebhookSubcommand,
}

impl WebhookCommand {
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

    pub fn get_scope(&self) -> Result<Option<Scope>, InputValidationError> {
        let root_scope = self.scope.as_ref();
        let subcommand_scope = self.subcommand.get_scope();

        let scope = try_get_scope(root_scope, subcommand_scope)?;
        ensure_no_vault_with_vault_scope(
            scope.as_ref(),
            (self.project(), self.environment()),
            self.subcommand.get_project_environment(),
        )?;

        Ok(scope)
    }
}

#[derive(Debug, Subcommand)]
pub enum WebhookSubcommand {
    /// List all webhooks
    List(ListWebhooks),

    /// Get single webhook
    Get(GetWebhook),

    /// Create new webhook
    #[clap(name = "create", alias = "new")]
    Create(CreateWebhook),

    /// Update webhook
    Update(UpdateWebhook),

    /// Enable webhook
    Enable(SetEnableStatus),

    /// Disable webhook
    Disable(SetEnableStatus),

    /// Send test event
    Test(TestWebhook),

    /// Get signing secret
    GetSecret(GetSigningSecret),

    /// Rotate signing secret
    RotateSecret(RoateteWebhookSecret),

    /// Delete webhook
    #[clap(aliases = &["del"])]
    Delete(DeleteWebhook),

    /// Manage webhook logs
    Logs(WebhookLogsCommand),

    /// Open webhook in browser
    Open(OpenWebhooks),
}

impl WebhookSubcommand {
    pub fn get_webhook_id(&self) -> Option<&str> {
        match self {
            WebhookSubcommand::Get(cmd) => Some(&cmd.webhook_id),
            WebhookSubcommand::Delete(cmd) => Some(&cmd.webhook_id),
            WebhookSubcommand::Logs(cmd) => cmd.get_webhook_id(),
            WebhookSubcommand::Test(cmd) => Some(&cmd.webhook_id),
            WebhookSubcommand::Update(cmd) => Some(&cmd.webhook_id),
            WebhookSubcommand::Enable(cmd) => Some(&cmd.webhook_id),
            WebhookSubcommand::Disable(cmd) => Some(&cmd.webhook_id),
            WebhookSubcommand::Open(cmd) => match &cmd.webhook_id {
                Some(webhook_id) => Some(webhook_id),
                None => None,
            },
            _ => None,
        }
    }

    pub fn get_webhook_url(&self) -> Option<&str> {
        match self {
            WebhookSubcommand::Create(cmd) => Some(&cmd.url),
            WebhookSubcommand::Update(cmd) => cmd.url.as_deref(),
            _ => None,
        }
    }

    pub fn get_webhook_log_id(&self) -> Option<&str> {
        match self {
            WebhookSubcommand::Logs(cmd) => cmd.get_webhook_log_id(),
            _ => None,
        }
    }

    pub fn get_description(&self) -> Option<&str> {
        match self {
            WebhookSubcommand::Create(cmd) => cmd.description.as_deref(),
            WebhookSubcommand::Update(cmd) => cmd.description.as_deref(),
            _ => None,
        }
    }

    fn get_project_environment(&self) -> (Option<&str>, Option<&str>) {
        match self {
            WebhookSubcommand::List(l) => (l.shared_args.project(), l.shared_args.environment()),
            WebhookSubcommand::Get(g) => (g.shared_args.project(), g.shared_args.environment()),
            WebhookSubcommand::Create(c) => (c.shared_args.project(), c.shared_args.environment()),
            WebhookSubcommand::Update(u) => (u.shared_args.project(), u.shared_args.environment()),
            WebhookSubcommand::Enable(e) => (e.shared_args.project(), e.shared_args.environment()),
            WebhookSubcommand::Disable(d) => (d.shared_args.project(), d.shared_args.environment()),
            WebhookSubcommand::Test(t) => (t.shared_args.project(), t.shared_args.environment()),
            WebhookSubcommand::RotateSecret(r) => {
                (r.shared_args.project(), r.shared_args.environment())
            }
            WebhookSubcommand::Delete(d) => (d.shared_args.project(), d.shared_args.environment()),
            WebhookSubcommand::Logs(l) => l.get_project_environment(),
            WebhookSubcommand::Open(o) => (o.shared_args.project(), o.shared_args.environment()),
            WebhookSubcommand::GetSecret(s) => {
                (s.shared_args.project(), s.shared_args.environment())
            }
        }
    }

    pub fn get_scope(&self) -> Option<&Scope> {
        match self {
            WebhookSubcommand::List(l) => l.scope_args.scope.as_ref(),
            WebhookSubcommand::Get(g) => g.scope_args.scope.as_ref(),
            WebhookSubcommand::Create(c) => c.scope_args.scope.as_ref(),
            WebhookSubcommand::Update(u) => u.scope_args.scope.as_ref(),
            WebhookSubcommand::Enable(e) => e.scope_args.scope.as_ref(),
            WebhookSubcommand::Disable(d) => d.scope_args.scope.as_ref(),
            WebhookSubcommand::Test(t) => t.scope_args.scope.as_ref(),
            WebhookSubcommand::RotateSecret(r) => r.scope_args.scope.as_ref(),
            WebhookSubcommand::Delete(d) => d.scope_args.scope.as_ref(),
            WebhookSubcommand::Logs(l) => l.get_scope(),
            WebhookSubcommand::Open(o) => o.scope_args.scope.as_ref(),
            WebhookSubcommand::GetSecret(s) => s.scope_args.scope.as_ref(),
        }
    }
}

#[derive(Debug, Args)]
#[command(override_usage = "webhooks list [OPTIONS]")]
pub struct ListWebhooks {
    #[clap(flatten)]
    pub shared_args: SharedProjectEnvArgs,

    #[clap(flatten)]
    pub scope_args: SharedScopeArgs,

    /// Sort webhooks by
    #[arg(long = "sort-by")]
    pub sort_by: Option<WebhookSortBy>,

    /// Sort order
    #[arg(long = "order")]
    pub order: Option<Order>,

    /// Format output
    #[arg(short = 'f', long = "format")]
    pub format: Option<OutputFormat>,
}

impl Default for WebhookSortBy {
    fn default() -> Self {
        WebhookSortBy::CreatedAt
    }
}

#[derive(Debug, ValueEnum, Clone)]
pub enum WebhookSortBy {
    #[value(name = "created_at")]
    CreatedAt,
    #[value(name = "updated_at")]
    UpdatedAt,
    Url,
    Enabled,
}

impl fmt::Display for WebhookSortBy {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            WebhookSortBy::CreatedAt => write!(f, "created_at"),
            WebhookSortBy::UpdatedAt => write!(f, "updated_at"),
            WebhookSortBy::Url => write!(f, "url"),
            WebhookSortBy::Enabled => write!(f, "enabled"),
        }?;

        Ok(())
    }
}

#[derive(Debug, Args)]
#[command(override_usage = "webhooks get <WEBHOOK_ID> [OPTIONS]")]
pub struct GetWebhook {
    #[clap(flatten)]
    pub shared_args: SharedProjectEnvArgs,

    #[clap(flatten)]
    pub scope_args: SharedScopeArgs,

    /// Id of webhook
    pub webhook_id: String,

    /// Include signing secret in output
    #[arg(long = "include-secret")]
    pub include_secret: bool,

    /// Format output
    #[arg(short = 'f', long = "format")]
    pub format: Option<OutputFormat>,
}

#[derive(Debug, Args)]
#[command(override_usage = "webhooks get-secret <WEBHOOK_ID> [OPTIONS]")]
pub struct GetSigningSecret {
    #[clap(flatten)]
    pub shared_args: SharedProjectEnvArgs,

    #[clap(flatten)]
    pub scope_args: SharedScopeArgs,

    /// Id of webhook
    pub webhook_id: String,
}

#[derive(Debug, Args)]
#[command(override_usage = "webhooks delete <WEBHOOK_ID> [OPTIONS]")]
pub struct DeleteWebhook {
    #[clap(flatten)]
    pub shared_args: SharedProjectEnvArgs,

    #[clap(flatten)]
    pub scope_args: SharedScopeArgs,

    /// Id of webhook
    pub webhook_id: String,

    /// Proceed without confirmation
    #[arg(long = "force")]
    pub force: bool,
}

#[derive(Debug, Args)]
#[command(override_usage = "webhooks test <WEBHOOK_ID> [OPTIONS]")]
pub struct TestWebhook {
    #[clap(flatten)]
    pub shared_args: SharedProjectEnvArgs,

    #[clap(flatten)]
    pub scope_args: SharedScopeArgs,

    /// Id of webhook
    pub webhook_id: String,
}

#[derive(Debug, Args)]
#[command(override_usage = "webhooks create <URL> [OPTIONS]")]
pub struct CreateWebhook {
    #[clap(flatten)]
    pub shared_args: SharedProjectEnvArgs,

    #[clap(flatten)]
    pub scope_args: SharedScopeArgs,

    /// URL endpoint
    pub url: String,

    /// Description
    #[arg(short = 'd', long = "description")]
    pub description: Option<String>,

    /// Enable webhook on create
    #[arg(long = "enable")]
    pub enable: bool,
}

#[derive(Debug, Args)]
#[command(override_usage = "webhooks update <WEBHOOK_ID> [OPTIONS]")]
pub struct UpdateWebhook {
    #[clap(flatten)]
    pub shared_args: SharedProjectEnvArgs,

    #[clap(flatten)]
    pub scope_args: SharedScopeArgs,

    /// Id of webhook
    pub webhook_id: String,

    /// Webhook URL
    #[arg(short = 'u', long = "url")]
    pub url: Option<String>,

    /// Webhook description
    #[arg(short = 'd', long = "description")]
    pub description: Option<String>,
}

#[derive(Debug, Args)]
#[command(override_usage = "webhooks logs <COMMAND> [OPTIONS]")]
pub struct WebhookLogsCommand {
    #[clap(subcommand)]
    pub subcommand: WebhookLogsSubcommand,
}

impl WebhookLogsCommand {
    fn get_webhook_id(&self) -> Option<&str> {
        match &self.subcommand {
            WebhookLogsSubcommand::List(cmd) => Some(&cmd.webhook_id),
            WebhookLogsSubcommand::Get(cmd) => Some(&cmd.webhook_id),
        }
    }

    fn get_project_environment(&self) -> (Option<&str>, Option<&str>) {
        match &self.subcommand {
            WebhookLogsSubcommand::List(cmd) => {
                (cmd.shared_args.project(), cmd.shared_args.environment())
            }
            WebhookLogsSubcommand::Get(cmd) => {
                (cmd.shared_args.project(), cmd.shared_args.environment())
            }
        }
    }

    fn get_scope(&self) -> Option<&Scope> {
        match &self.subcommand {
            WebhookLogsSubcommand::List(cmd) => cmd.scope_args.scope.as_ref(),
            WebhookLogsSubcommand::Get(cmd) => cmd.scope_args.scope.as_ref(),
        }
    }

    fn get_webhook_log_id(&self) -> Option<&str> {
        match &self.subcommand {
            WebhookLogsSubcommand::Get(cmd) => Some(&cmd.log_id),
            WebhookLogsSubcommand::List(_) => None,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum WebhookLogsSubcommand {
    /// List webhook logs
    List(WebhookLogs),

    /// Get single webhook log
    Get(GetWebhookLog),
}

#[derive(Debug, Args)]
#[command(override_usage = "webhooks logs list <WEBHOOK_ID> [OPTIONS]")]
pub struct WebhookLogs {
    #[clap(flatten)]
    pub shared_args: SharedProjectEnvArgs,

    #[clap(flatten)]
    pub scope_args: SharedScopeArgs,

    /// Id of webhook
    pub webhook_id: String,

    /// Format output
    #[arg(short = 'f', long = "format")]
    pub format: Option<OutputFormat>,

    /// Page number
    #[arg(long = "page")]
    pub page: Option<usize>,

    /// Items per page
    #[arg(long = "page-size")]
    pub page_size: Option<usize>,
}

#[derive(Debug, Args)]
#[command(override_usage = "webhooks logs get <WEBHOOK_ID> <LOG_ID> [OPTIONS]")]
pub struct GetWebhookLog {
    #[clap(flatten)]
    pub shared_args: SharedProjectEnvArgs,

    #[clap(flatten)]
    pub scope_args: SharedScopeArgs,

    /// Id of webhook
    pub webhook_id: String,

    /// Id of webhook log
    pub log_id: String,
}

#[derive(Debug, Args)]
#[command(override_usage = "webhooks open <WEBHOOK_ID> [OPTIONS]")]
pub struct OpenWebhooks {
    #[clap(flatten)]
    pub shared_args: SharedProjectEnvArgs,

    #[clap(flatten)]
    pub scope_args: SharedScopeArgs,

    /// Id of webhook
    pub webhook_id: Option<String>,
}

#[derive(Debug, Args)]
#[command(override_usage = "webhooks enable/disable <WEBHOOK_ID> [OPTIONS]")]
pub struct SetEnableStatus {
    #[clap(flatten)]
    pub shared_args: SharedProjectEnvArgs,

    #[clap(flatten)]
    pub scope_args: SharedScopeArgs,

    /// Id of webhook
    pub webhook_id: String,

    /// Proceed without confirmation
    #[arg(long = "force")]
    pub force: bool,
}

#[derive(Debug, Args)]
#[command(override_usage = "webhooks rotate-secret <WEBHOOK_ID> [OPTIONS]")]
pub struct RoateteWebhookSecret {
    #[clap(flatten)]
    pub shared_args: SharedProjectEnvArgs,

    #[clap(flatten)]
    pub scope_args: SharedScopeArgs,

    /// Id of webhook
    pub webhook_id: String,

    /// Proceed without confirmation
    #[arg(long = "force")]
    pub force: bool,
}
