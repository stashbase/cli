//! Interactive `stashbase agent init`: a short prompt flow that writes a
//! standard, validated agent profile without hand-editing TOML.
//!
//! The prompts only collect [`WizardAnswers`]; [`render_profile`] turns them
//! into TOML and checks it with the same validation `agent run` applies, so
//! the profile-building logic is testable without a terminal.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use dialoguer::{theme::ColorfulTheme, Confirm, Input, MultiSelect, Select};
use toml::{Table, Value};

use crate::{
    handlers::agent::{mcp::McpMultiSelectTheme, validate::ensure_profile_is_valid},
    models::agent::AgentProfile,
};

const READ_METHODS: &[&str] = &["GET", "HEAD"];
const WRITE_METHODS: &[&str] = &["POST", "PUT", "PATCH", "DELETE"];
const PROTECTED_READ: &[&str] = &["~/.ssh", "~/.aws", ".env"];
/// Why a Docker profile lists files Docker never shows the agent.
const DOCKER_HOME_FILES_NOTE: &str = "\
# The ~/ entries only matter without Docker (`--docker-sandbox false`):
# Docker doesn't mount your home folder.
";
const DOCS_URL: &str = "https://stashbase.dev/docs/agent-profiles";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CodingAgent {
    ClaudeCode,
    Codex,
    OpenCode,
    Antigravity,
    Other(String),
}

impl CodingAgent {
    pub fn command(&self) -> &str {
        match self {
            Self::ClaudeCode => "claude",
            Self::Codex => "codex",
            Self::OpenCode => "opencode",
            Self::Antigravity => "agy",
            Self::Other(command) => command,
        }
    }

    /// Hosts the agent itself needs to reach its model provider.
    pub fn default_hosts(&self) -> Vec<String> {
        let hosts: &[&str] = match self {
            Self::ClaudeCode => &["api.anthropic.com", "platform.claude.com"],
            Self::Codex => &["chatgpt.com", "api.openai.com", "auth.openai.com"],
            // OpenCode Zen and its model catalog. Other providers the user
            // connects in OpenCode are added as extra hosts.
            Self::OpenCode => &["opencode.ai", "models.dev"],
            // The least `agy` needs to start and answer a prompt, plus the
            // OAuth token endpoint it calls to refresh an expired login.
            Self::Antigravity => &[
                "daily-cloudcode-pa.googleapis.com",
                "www.googleapis.com",
                "oauth2.googleapis.com",
            ],
            Self::Other(_) => &[],
        };
        hosts.iter().map(|host| host.to_string()).collect()
    }

    fn label(&self) -> &str {
        match self {
            Self::ClaudeCode => "Claude Code",
            Self::Codex => "Codex",
            Self::OpenCode => "OpenCode",
            Self::Antigravity => "Antigravity CLI",
            Self::Other(command) => command,
        }
    }

    /// `agy` binds a loopback port for its own server and won't start without it.
    fn needs_network_listeners(&self) -> bool {
        matches!(self, Self::Antigravity)
    }

    /// The default Docker sandbox image only has Claude Code and Codex.
    pub fn in_default_docker_image(&self) -> bool {
        !matches!(self, Self::OpenCode | Self::Antigravity)
    }
}

/// One secret the agent may use, injected by the proxy only for requests to `host`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretGrant {
    pub name: String,
    pub env: String,
    pub host: String,
    pub allow_writes: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialSource {
    None,
    File {
        path: String,
        secrets: Vec<SecretGrant>,
    },
    Vault {
        vault: String,
        secrets: Vec<SecretGrant>,
    },
}

impl CredentialSource {
    fn secrets(&self) -> &[SecretGrant] {
        match self {
            Self::None => &[],
            Self::File { secrets, .. } | Self::Vault { secrets, .. } => secrets,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WizardAnswers {
    pub agent: CodingAgent,
    pub credentials: CredentialSource,
    pub extra_hosts: Vec<String>,
    /// Files the agent can't read. When empty, nothing is write-protected
    /// either.
    pub deny_read: Vec<String>,
    pub docker: bool,
}

impl WizardAnswers {
    /// The defaults of every question after the credentials one.
    fn recommended(
        agent: CodingAgent,
        credentials: CredentialSource,
        deny_read: Vec<String>,
    ) -> Self {
        Self {
            agent,
            credentials,
            extra_hosts: Vec::new(),
            deny_read,
            docker: false,
        }
    }

    /// The blocked home files, which the agent has no reason to change
    /// either, and the repository's git data.
    fn deny_write(&self) -> Vec<String> {
        self.deny_read
            .iter()
            .filter(|entry| entry.starts_with("~/"))
            .cloned()
            .chain([".git".to_owned()])
            .collect()
    }

    /// Every host the agent may reach: its own, each credential's, then extras.
    pub fn egress_hosts(&self) -> Vec<String> {
        let mut hosts = self.agent.default_hosts();
        let credential_hosts = self.credentials.secrets().iter().map(|s| s.host.clone());
        for host in credential_hosts.chain(self.extra_hosts.iter().cloned()) {
            if !hosts.contains(&host) {
                hosts.push(host);
            }
        }
        hosts
    }
}

/// Builds the profile TOML for `answers` and checks it with the profile
/// validation `agent run` uses. Never contains secret values, only names.
pub fn render_profile(answers: &WizardAnswers) -> Result<String> {
    let mut root = Table::new();
    match &answers.credentials {
        CredentialSource::File { path, .. } => {
            root.insert("file".into(), Value::String(path.clone()));
        }
        CredentialSource::None | CredentialSource::Vault { .. } => {}
    }
    root.insert("egress_hosts".into(), strings(answers.egress_hosts()));
    if answers.agent.needs_network_listeners() {
        root.insert("allow_network_listeners".into(), Value::Boolean(true));
    }

    if !answers.deny_read.is_empty() {
        let mut filesystem = Table::new();
        filesystem.insert("deny_read".into(), strings(answers.deny_read.clone()));
        filesystem.insert("deny_write".into(), strings(answers.deny_write()));
        root.insert("filesystem".into(), Value::Table(filesystem));
    }

    if answers.docker {
        let mut sandbox = Table::new();
        sandbox.insert("backend".into(), Value::String("docker".into()));
        root.insert("sandbox".into(), Value::Table(sandbox));
    }

    let secrets_list = answers.credentials.secrets();
    if !secrets_list.is_empty() {
        let mut secrets = Table::new();
        if let CredentialSource::Vault { vault, .. } = &answers.credentials {
            secrets.insert("vault".into(), Value::String(vault.clone()));
        }
        for grant in secrets_list {
            let mut methods: Vec<&str> = READ_METHODS.to_vec();
            if grant.allow_writes {
                methods.extend_from_slice(WRITE_METHODS);
            }
            let mut rule = Table::new();
            rule.insert("effect".into(), Value::String("allow".into()));
            rule.insert("hosts".into(), strings(vec![grant.host.clone()]));
            rule.insert("methods".into(), strs(&methods));
            rule.insert("paths".into(), strs(&["*"]));

            let mut binding = Table::new();
            if grant.env != grant.name {
                binding.insert("env".into(), Value::String(grant.env.clone()));
            }
            binding.insert("rules".into(), Value::Array(vec![Value::Table(rule)]));
            secrets.insert(grant.name.clone(), Value::Table(binding));
        }
        root.insert("secrets".into(), Value::Table(secrets));
    }

    let mut body = toml::to_string(&root).context("Could not serialize the agent profile.")?;
    if answers.docker && answers.deny_read.iter().any(|file| file.starts_with("~/")) {
        body = body.replacen(
            "\n[filesystem]\n",
            &format!("\n[filesystem]\n{DOCKER_HOME_FILES_NOTE}"),
            1,
        );
    }
    let profile: AgentProfile =
        toml::from_str(&body).context("Generated agent profile did not parse.")?;
    ensure_profile_is_valid(&profile)?;

    Ok(format!(
        "# Stashbase Agent Proxy profile, created by `stashbase agent init` for {}.\n\
         # Edit freely; check changes with `stashbase agent validate --profile <name>`.\n\
         # Reference: {DOCS_URL}\n\n{body}{}",
        answers.agent.label(),
        optional_sections(answers)
    ))
}

/// Commented examples of the sections the wizard left out, so the next step
/// is visible when the profile is opened. All stay inert until uncommented.
fn optional_sections(answers: &WizardAnswers) -> String {
    let mut out = String::from("\n# --- Optional: uncomment and edit to extend this profile ---\n");
    if answers.deny_read.is_empty() {
        out.push_str(
            "\n# Protect sensitive files from agent reads and writes.\n\
             # [filesystem]\n\
             # deny_read = [\"~/.ssh\", \"~/.aws\", \".env\"]\n\
             # deny_write = [\"~/.ssh\", \"~/.aws\", \".git\"]\n",
        );
    }
    if answers.credentials.secrets().is_empty() {
        out.push_str(
            "\n# Grant a secret, sent only on matching requests.\n\
             # file = \".env\"   # or, under [secrets]: vault = \"...\"\n\
             # [secrets.SECRET_NAME]\n\
             # [[secrets.SECRET_NAME.rules]]\n\
             # effect = \"allow\"\n\
             # hosts = [\"api.example.com\"]\n\
             # methods = [\"GET\"]\n\
             # paths = [\"/v1/*\"]\n",
        );
    }
    out.push_str(
        "\n# Non-sensitive config for the agent, stored in plaintext.\n\
         # [config_env]\n\
         # NODE_ENV = \"development\"\n\
         \n# An HTTP MCP server with a tool allowlist.\n\
         # [mcp_servers.example]\n\
         # url = \"https://mcp.example.com/mcp\"\n\
         # allow_tools = [\"search\"]\n\
         \n# Installed dependency and secret-scan hooks.\n\
         # allow_hooks = [\"dependency_check\", \"secret_scan\"]\n\
         \n# Run the agent in its own git worktree.\n\
         # [workspace]\n\
         # worktree = true\n",
    );
    out
}

fn strings(values: Vec<String>) -> Value {
    Value::Array(values.into_iter().map(Value::String).collect())
}

fn strs(values: &[&str]) -> Value {
    strings(values.iter().map(|value| value.to_string()).collect())
}

// ---------------------------------------------------------------------------
// Prompts
// ---------------------------------------------------------------------------

/// What the wizard decided to write, for the caller to save and report.
pub struct WizardOutcome {
    pub profile: String,
    pub path: PathBuf,
    pub global: bool,
    pub contents: String,
    pub agent_command: String,
    pub overwrite: bool,
}

pub struct WizardTargets<'a> {
    pub preset_global: bool,
    pub force: bool,
    /// Credential files found on this machine, as `deny_read` entries.
    pub found: Vec<String>,
    pub resolve: &'a dyn Fn(&str, bool) -> Result<PathBuf>,
    pub display: &'a dyn Fn(&Path, bool) -> String,
    pub validate_name: &'a dyn Fn(&str) -> Result<()>,
}

/// Runs the prompt flow. Returns `None` when the user cancels; nothing is
/// written by this function.
pub fn run_wizard(targets: WizardTargets) -> Result<Option<WizardOutcome>> {
    let theme = ColorfulTheme::default();
    println!(
        "Create an agent profile. Press Esc to cancel; nothing is saved until the last step.\n"
    );

    // 1. Coding agent.
    let Some(agent_index) = select(
        &theme,
        "Coding agent",
        &[
            "Claude Code",
            "Codex",
            "OpenCode",
            "Antigravity CLI",
            "Other",
        ],
        0,
    )?
    else {
        return Ok(None);
    };
    let agent = match agent_index {
        0 => CodingAgent::ClaudeCode,
        1 => CodingAgent::Codex,
        2 => CodingAgent::OpenCode,
        3 => CodingAgent::Antigravity,
        _ => CodingAgent::Other(text(&theme, "Command that starts the agent", None, false)?),
    };

    // 2. Credentials.
    let credentials = match select(
        &theme,
        "Credentials the agent may use",
        &[
            "None",
            "Secrets from a local file",
            "Secrets from a Stashbase vault",
        ],
        0,
    )? {
        None => return Ok(None),
        Some(0) => CredentialSource::None,
        Some(1) => {
            let path = loop {
                let path = text(&theme, "Path to the secrets file", Some(".env"), false)?;
                if !Path::new(&path).is_file() {
                    println!("{path} was not found. Create it first, or enter another path.");
                } else if std::fs::File::open(&path).is_err() {
                    println!(
                        "{path} is not readable. Check its permissions, or enter another path."
                    );
                } else {
                    break path;
                }
            };
            CredentialSource::File {
                path,
                secrets: prompt_secrets(&theme)?,
            }
        }
        Some(_) => {
            let vault = text(&theme, "Vault", None, false)?;
            CredentialSource::Vault {
                vault,
                secrets: prompt_secrets(&theme)?,
            }
        }
    };
    let credentials = match credentials {
        CredentialSource::File { secrets, .. } | CredentialSource::Vault { secrets, .. }
            if secrets.is_empty() =>
        {
            println!("No secrets added; the profile will not load any credentials.");
            CredentialSource::None
        }
        other => other,
    };

    // 3. Offer the defaults of the remaining questions in one step.
    let files = files_to_hide(&targets.found, &credentials);
    let mut partial = WizardAnswers::recommended(agent.clone(), credentials, files.clone());
    if offers_recommended(&agent) {
        let default_name = agent.command();
        let path = (targets.resolve)(default_name, targets.preset_global)?;
        println!("\nRecommended settings");
        print_settings(&partial);
        println!(
            "  Saved to:    {}\n",
            (targets.display)(&path, targets.preset_global)
        );
        println!("Other hosts are blocked. Add them later with `stashbase agent allow`.");
        let choices = recommended_choices(offers_docker(&agent));
        let labels: Vec<&str> = choices.iter().map(|(label, _)| *label).collect();
        let Some(choice) = select(&theme, "Use these settings?", &labels, 0)? else {
            return Ok(None);
        };
        match choices[choice].1 {
            RecommendedChoice::Accept { docker } => {
                partial.docker = docker;
                let contents = render_profile(&partial)?;
                let Some((profile, path, overwrite)) = choose_target(
                    &theme,
                    &targets,
                    targets.preset_global,
                    default_name,
                    Some(default_name),
                )?
                else {
                    return Ok(None);
                };
                return Ok(Some(WizardOutcome {
                    profile,
                    path,
                    global: targets.preset_global,
                    contents,
                    agent_command: agent.command().to_string(),
                    overwrite,
                }));
            }
            RecommendedChoice::Customize => {}
        }
    }

    // 4. Network.
    let allowed = partial.egress_hosts();
    println!(
        "The agent can reach only: {}. Everything else is blocked.",
        if allowed.is_empty() {
            "nothing".to_string()
        } else {
            allowed.join(", ")
        }
    );
    let extra = text(
        &theme,
        "Other hosts to allow (comma-separated, empty for none)",
        None,
        true,
    )?;
    partial.extra_hosts = extra
        .split([',', ' '])
        .map(str::trim)
        .filter(|host| !host.is_empty())
        .map(str::to_string)
        .collect();

    // 5. Runtime. A Stashbase cloud sandbox is already its own VM: Docker
    // inside it would isolate nothing more, so the native sandbox is used
    // without asking (it still enforces the file blocks below).
    if crate::handlers::sandboxes::in_cloud_sandbox() {
        println!("Running in a Stashbase cloud sandbox: the VM is the boundary, using the native sandbox.");
        partial.docker = false;
    } else if !partial.agent.in_default_docker_image() {
        println!(
            "{} isn't in the default Docker image, so the native sandbox is used.",
            partial.agent.label()
        );
        partial.docker = false;
    } else {
        let Some(backend) = select(
            &theme,
            "Sandbox",
            &[
                "Native (built-in OS sandbox)",
                "Docker (requires Docker running)",
            ],
            0,
        )?
        else {
            return Ok(None);
        };
        partial.docker = backend == 1;
    }

    // 6. Files. The same paths are written either way, so the profile stays
    // protected if a run switches it to native with `--docker-sandbox=false`.
    if partial.docker {
        println!("Your home folder isn't mounted in Docker; blocking ~/ files covers native runs.");
    }
    println!(
        "Untick a file a tool needs, e.g. ~/.npmrc for private packages. Unless you untick \
         everything, the agent can't write to .git either."
    );
    let Some(selected) = MultiSelect::with_theme(&McpMultiSelectTheme::default())
        .with_prompt("Files to hide from the agent")
        .items(&files)
        .defaults(&vec![true; files.len()])
        .interact_opt()
        .context("Could not read the selection.")?
    else {
        return Ok(None);
    };
    partial.deny_read = selected
        .into_iter()
        .map(|index| files[index].clone())
        .collect();

    // 7. Name and location, without silently replacing an existing profile.
    let global = if targets.preset_global {
        true
    } else {
        match select(
            &theme,
            "Save the profile",
            &[
                "In this repository (.stashbase/agents)",
                "Globally (usable from any directory)",
            ],
            0,
        )? {
            Some(index) => index == 1,
            None => return Ok(None),
        }
    };
    let Some((profile, path, overwrite)) =
        choose_target(&theme, &targets, global, agent.command(), None)?
    else {
        return Ok(None);
    };

    // 8. Review and validate before asking to save.
    let contents = render_profile(&partial)?;
    print_summary(&partial, &(targets.display)(&path, global));
    if confirm(&theme, "Save this profile?", true)? != Some(true) {
        return Ok(None);
    }

    Ok(Some(WizardOutcome {
        profile,
        path,
        global,
        contents,
        agent_command: agent.command().to_string(),
        overwrite,
    }))
}

/// The recommended settings are the defaults of the questions they replace, so
/// they need an agent whose hosts are known and a working native sandbox.
fn offers_recommended(agent: &CodingAgent) -> bool {
    !cfg!(windows) && !matches!(agent, CodingAgent::Other(_))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RecommendedChoice {
    Accept { docker: bool },
    Customize,
}

/// The answers to "Use these settings?". Esc cancels.
fn recommended_choices(docker: bool) -> Vec<(&'static str, RecommendedChoice)> {
    let mut choices = vec![("Yes", RecommendedChoice::Accept { docker: false })];
    if docker {
        choices.push((
            "Yes, with Docker",
            RecommendedChoice::Accept { docker: true },
        ));
    }
    choices.push(("Customize", RecommendedChoice::Customize));
    choices
}

/// A cloud sandbox is already its own VM, so Docker isn't offered inside one.
fn offers_docker(agent: &CodingAgent) -> bool {
    agent.in_default_docker_image() && !crate::handlers::sandboxes::in_cloud_sandbox()
}

/// The files hidden by default: the fixed list, the local file the secrets
/// come from, then what was `found` on this machine.
fn files_to_hide(found: &[String], credentials: &CredentialSource) -> Vec<String> {
    let mut files: Vec<String> = PROTECTED_READ.iter().map(|file| file.to_string()).collect();
    let secrets_file = match credentials {
        CredentialSource::File { path, .. } => {
            Some(path.strip_prefix("./").unwrap_or(path).to_string())
        }
        CredentialSource::None | CredentialSource::Vault { .. } => None,
    };
    for entry in secrets_file.into_iter().chain(found.iter().cloned()) {
        if !files.contains(&entry) {
            files.push(entry);
        }
    }
    files
}

/// Picks the profile's name and path, asking before an existing profile is
/// replaced. `accepted_name` is used without asking when it is free. Returns
/// `None` when the user cancels.
fn choose_target(
    theme: &ColorfulTheme,
    targets: &WizardTargets,
    global: bool,
    default_name: &str,
    accepted_name: Option<&str>,
) -> Result<Option<(String, PathBuf, bool)>> {
    let mut default_name = default_name.to_string();
    let mut accepted_name = accepted_name.map(str::to_string);
    loop {
        let name = match accepted_name.take() {
            Some(name) => name,
            None => text(theme, "Profile name", Some(&default_name), false)?,
        };
        if let Err(error) = (targets.validate_name)(&name) {
            println!("{error}");
            continue;
        }
        let path = (targets.resolve)(&name, global)?;
        if !path.exists() {
            return Ok(Some((name, path, false)));
        }
        if targets.force {
            return Ok(Some((name, path, true)));
        }
        let shown = (targets.display)(&path, global);
        match select(
            theme,
            &format!("{shown} already exists"),
            &["Choose a different name", "Overwrite it", "Cancel"],
            0,
        )? {
            Some(0) => default_name = format!("{name}-2"),
            Some(1) if confirm(theme, &format!("Replace {shown}?"), false)? == Some(true) => {
                return Ok(Some((name, path, true)))
            }
            Some(1) => {}
            _ => return Ok(None),
        }
    }
}

fn prompt_secrets(theme: &ColorfulTheme) -> Result<Vec<SecretGrant>> {
    println!(
        "Each secret is sent only to the host you name, read-only (GET/HEAD) unless you allow writes.\n\
         The agent sees it under the same name; to rename it, add env = \"NEW_NAME\" in the profile."
    );
    let mut secrets: Vec<SecretGrant> = Vec::new();
    loop {
        let prompt = if secrets.is_empty() {
            "Secret name"
        } else {
            "Another secret name (empty to finish)"
        };
        let name = text(theme, prompt, None, !secrets.is_empty())?;
        if name.is_empty() {
            return Ok(secrets);
        }
        if secrets.iter().any(|secret| secret.name == name) {
            println!("{name} is already added.");
            continue;
        }
        let env = name.clone();
        let host = text(
            theme,
            "Host this secret is for (e.g. api.github.com)",
            None,
            false,
        )?;
        let allow_writes =
            confirm(theme, "Also allow writes (POST/PUT/PATCH/DELETE)?", false)?.unwrap_or(false);
        secrets.push(SecretGrant {
            name,
            env,
            host,
            allow_writes,
        });
    }
}

fn print_summary(answers: &WizardAnswers, path: &str) {
    println!("\nProfile: {path}");
    println!("  Agent:       {}", answers.agent.label());
    print_settings(answers);
    println!("  MCP, hooks:  off\n");
}

/// The part of the summary the recommended settings show too.
fn print_settings(answers: &WizardAnswers) {
    match &answers.credentials {
        CredentialSource::None => println!("  Credentials: none"),
        CredentialSource::File { path, .. } => println!("  Credentials: from {path}"),
        CredentialSource::Vault { vault, .. } => {
            println!("  Credentials: Stashbase vault {vault}")
        }
    }
    for secret in answers.credentials.secrets() {
        let access = if secret.allow_writes {
            "read + write"
        } else {
            "read-only"
        };
        println!("    {} -> {} ({access})", secret.name, secret.host);
    }
    let hosts = answers.egress_hosts();
    println!(
        "  Network:     {}",
        if hosts.is_empty() {
            "all blocked".to_string()
        } else {
            hosts.join(", ")
        }
    );
    println!(
        "  Files:       {}",
        if !answers.deny_read.is_empty() {
            format!("{} hidden; .git read-only", answers.deny_read.join(", "))
        } else if answers.docker {
            "home folder not mounted; repo files unprotected".to_owned()
        } else {
            "no extra protection".to_owned()
        }
    );
    println!(
        "  Sandbox:     {}",
        if answers.docker { "Docker" } else { "native" }
    );
}

fn select(
    theme: &ColorfulTheme,
    prompt: &str,
    items: &[&str],
    default: usize,
) -> Result<Option<usize>> {
    Select::with_theme(theme)
        .with_prompt(prompt)
        .items(items)
        .default(default)
        .interact_opt()
        .context("Could not read the selection.")
}

fn confirm(theme: &ColorfulTheme, prompt: &str, default: bool) -> Result<Option<bool>> {
    Confirm::with_theme(theme)
        .with_prompt(prompt)
        .default(default)
        .interact_opt()
        .context("Could not read the answer.")
}

fn text(
    theme: &ColorfulTheme,
    prompt: &str,
    default: Option<&str>,
    allow_empty: bool,
) -> Result<String> {
    let mut input = Input::<String>::with_theme(theme)
        .with_prompt(prompt)
        .allow_empty(allow_empty);
    if let Some(default) = default {
        input = input.default(default.to_string());
    }
    let value = input.interact_text().context("Could not read the input.")?;
    let value = value.trim().to_string();
    if value.is_empty() && !allow_empty {
        bail!("{prompt} is required.");
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answers(credentials: CredentialSource) -> WizardAnswers {
        WizardAnswers {
            agent: CodingAgent::ClaudeCode,
            credentials,
            extra_hosts: vec![],
            deny_read: PROTECTED_READ
                .iter()
                .map(|entry| entry.to_string())
                .collect(),
            docker: false,
        }
    }

    fn grant(allow_writes: bool) -> SecretGrant {
        SecretGrant {
            name: "GITHUB_TOKEN".into(),
            env: "GH_TOKEN".into(),
            host: "api.github.com".into(),
            allow_writes,
        }
    }

    fn parse(toml: &str) -> AgentProfile {
        toml::from_str(toml).unwrap()
    }

    #[test]
    fn no_credentials_profile_is_restrictive_and_valid() {
        let profile = parse(&render_profile(&answers(CredentialSource::None)).unwrap());
        assert_eq!(
            profile.egress_hosts.unwrap(),
            vec!["api.anthropic.com", "platform.claude.com"]
        );
        assert!(profile.file.is_none());
        assert!(profile.secrets.bindings.is_empty());
        assert!(profile.mcp_servers.is_empty());
        assert!(profile.allow_hooks.is_empty());
        assert_eq!(profile.filesystem.deny_read, PROTECTED_READ);
    }

    #[test]
    fn recommended_settings_hide_found_files_and_allow_only_needed_hosts() {
        let files = files_to_hide(
            &["~/.npmrc".into(), "~/.ssh".into()],
            &CredentialSource::None,
        );
        assert_eq!(files, vec!["~/.ssh", "~/.aws", ".env", "~/.npmrc"]);
        let credentials = CredentialSource::Vault {
            vault: "app-dev".into(),
            secrets: vec![grant(false)],
        };
        let recommended =
            WizardAnswers::recommended(CodingAgent::ClaudeCode, credentials, files.clone());
        let profile = parse(&render_profile(&recommended).unwrap());
        assert_eq!(profile.filesystem.deny_read, files);
        assert!(profile.filesystem.deny_write.contains(&".git".to_string()));
        assert_eq!(
            profile.egress_hosts.unwrap(),
            vec!["api.anthropic.com", "platform.claude.com", "api.github.com"]
        );
        assert_eq!(
            profile.sandbox.backend,
            crate::models::agent::SandboxBackend::Native
        );
        assert_eq!(profile.secrets.vault.as_deref(), Some("app-dev"));
    }

    #[test]
    fn docker_profiles_explain_the_home_files() {
        let mut a = answers(CredentialSource::None);
        assert!(!render_profile(&a).unwrap().contains(DOCKER_HOME_FILES_NOTE));
        a.docker = true;
        let toml = render_profile(&a).unwrap();
        assert!(toml.contains(&format!("[filesystem]\n{DOCKER_HOME_FILES_NOTE}deny_read")));
        assert_eq!(parse(&toml).filesystem.deny_read, PROTECTED_READ);
        a.deny_read = vec![".env".into()];
        assert!(!render_profile(&a).unwrap().contains(DOCKER_HOME_FILES_NOTE));
    }

    #[test]
    fn the_local_secrets_file_is_hidden_once() {
        let hidden = |path: &str| {
            files_to_hide(
                &["config/keys.txt".into()],
                &CredentialSource::File {
                    path: path.into(),
                    secrets: vec![grant(false)],
                },
            )
        };
        let expected = ["~/.ssh", "~/.aws", ".env", "config/keys.txt"];
        assert_eq!(hidden("config/keys.txt"), expected);
        assert_eq!(hidden("./config/keys.txt"), expected);
        assert_eq!(hidden("./.env"), expected);
        assert!(hidden("/srv/agent/keys").contains(&"/srv/agent/keys".to_string()));
    }

    #[test]
    fn recommended_choices_offer_docker_only_when_available() {
        let labels = |docker| -> Vec<&str> {
            recommended_choices(docker)
                .into_iter()
                .map(|(label, _)| label)
                .collect()
        };
        assert_eq!(labels(true), vec!["Yes", "Yes, with Docker", "Customize"]);
        assert_eq!(labels(false), vec!["Yes", "Customize"]);
        assert_eq!(
            recommended_choices(true)[1].1,
            RecommendedChoice::Accept { docker: true }
        );
    }

    #[test]
    fn an_agent_with_unknown_hosts_gets_every_question() {
        assert!(!offers_recommended(&CodingAgent::Other("aider".into())));
        assert_eq!(offers_recommended(&CodingAgent::ClaudeCode), !cfg!(windows));
    }

    #[test]
    fn vault_secret_is_read_only_by_default() {
        let toml = render_profile(&answers(CredentialSource::Vault {
            vault: "app-dev".into(),
            secrets: vec![grant(false)],
        }))
        .unwrap();
        let profile = parse(&toml);
        assert_eq!(profile.secrets.vault.as_deref(), Some("app-dev"));
        let binding = &profile.secrets.bindings["GITHUB_TOKEN"];
        assert_eq!(binding.env.as_deref(), Some("GH_TOKEN"));
        assert_eq!(binding.rules[0].methods, vec!["GET", "HEAD"]);
        assert_eq!(binding.rules[0].hosts, vec!["api.github.com"]);
        assert!(profile
            .egress_hosts
            .unwrap()
            .contains(&"api.github.com".to_string()));
    }

    #[test]
    fn file_secret_with_writes_and_docker() {
        // Validation requires the secrets file to exist; don't rely on the checkout.
        let file =
            std::env::temp_dir().join(format!("stashbase-init-wizard-{}.env", std::process::id()));
        std::fs::write(&file, "GITHUB_TOKEN=fake\n").unwrap();
        let file = file.to_string_lossy().into_owned();
        let mut a = answers(CredentialSource::File {
            path: file.clone(),
            secrets: vec![grant(true)],
        });
        a.docker = true;
        a.agent = CodingAgent::Codex;
        a.extra_hosts = vec!["registry.npmjs.org".into(), "chatgpt.com".into()];
        let profile = parse(&render_profile(&a).unwrap());
        assert_eq!(profile.file.as_deref(), Some(file.as_str()));
        let _ = std::fs::remove_file(&file);
        assert!(profile.secrets.bindings["GITHUB_TOKEN"].rules[0]
            .methods
            .contains(&"DELETE".to_string()));
        assert_eq!(
            profile.sandbox.backend,
            crate::models::agent::SandboxBackend::Docker
        );
        assert_eq!(
            profile.egress_hosts.unwrap(),
            vec![
                "chatgpt.com",
                "api.openai.com",
                "auth.openai.com",
                "api.github.com",
                "registry.npmjs.org"
            ]
        );
    }

    #[test]
    fn output_never_contains_more_than_names() {
        let toml = render_profile(&answers(CredentialSource::Vault {
            vault: "app-dev".into(),
            secrets: vec![grant(false)],
        }))
        .unwrap();
        assert!(!toml.contains("value"));
    }

    #[test]
    fn optional_examples_are_commented_and_listed() {
        let toml = render_profile(&answers(CredentialSource::None)).unwrap();
        assert!(toml.contains("# [mcp_servers.example]"));
        assert!(toml.contains("# [secrets.SECRET_NAME]"));
        assert!(toml.contains("# allow_hooks"));
        assert!(!toml.contains("# [filesystem]"));
        let profile = parse(&toml);
        assert!(profile.mcp_servers.is_empty() && profile.config_env.is_empty());
    }

    #[test]
    fn opencode_profile_allows_its_own_hosts() {
        let mut a = answers(CredentialSource::None);
        a.agent = CodingAgent::OpenCode;
        let profile = parse(&render_profile(&a).unwrap());
        assert_eq!(a.agent.command(), "opencode");
        assert_eq!(
            profile.egress_hosts.unwrap(),
            vec!["opencode.ai", "models.dev"]
        );
        assert!(!profile.allow_network_listeners);
    }

    #[test]
    fn antigravity_profile_allows_its_hosts_and_listeners() {
        let mut a = answers(CredentialSource::None);
        a.agent = CodingAgent::Antigravity;
        let profile = parse(&render_profile(&a).unwrap());
        assert_eq!(a.agent.command(), "agy");
        assert_eq!(
            profile.egress_hosts.unwrap(),
            vec![
                "daily-cloudcode-pa.googleapis.com",
                "www.googleapis.com",
                "oauth2.googleapis.com"
            ]
        );
        assert!(profile.allow_network_listeners);
    }

    #[test]
    fn only_agents_in_the_default_image_offer_docker() {
        assert!(CodingAgent::ClaudeCode.in_default_docker_image());
        assert!(CodingAgent::Codex.in_default_docker_image());
        assert!(CodingAgent::Other("aider".into()).in_default_docker_image());
        assert!(!CodingAgent::OpenCode.in_default_docker_image());
        assert!(!CodingAgent::Antigravity.in_default_docker_image());
    }

    #[test]
    fn unprotected_other_agent_has_no_hosts() {
        let mut a = answers(CredentialSource::None);
        a.agent = CodingAgent::Other("aider".into());
        a.deny_read.clear();
        let profile = parse(&render_profile(&a).unwrap());
        assert!(profile.egress_hosts.unwrap().is_empty());
        assert!(profile.filesystem.deny_read.is_empty());
    }
}
