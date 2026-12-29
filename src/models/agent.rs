use std::collections::{BTreeMap, HashMap};

use serde::{Deserialize, Serialize};

use super::vaults::VAULT_ENVIRONMENT;

/// A trusted, user-configured capability profile for a local coding agent.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentProfile {
    pub file: Option<String>,
    pub egress_hosts: Option<Vec<String>>,
    /// On macOS, allows a sandboxed child to bind a test or worker listener and use Unix
    /// sockets in temporary directories. No effect on Linux, where listeners already work
    /// inside the network namespace and Unix sockets stay blocked.
    #[serde(default)]
    pub allow_network_listeners: bool,
    /// Destinations denied after both secret and ordinary egress rules are evaluated.
    pub deny_hosts: Option<Vec<String>>,
    /// Filesystem paths denied to the agent process tree.
    #[serde(default)]
    pub filesystem: AgentFilesystemProfile,
    /// Selects the sandbox enforcement backend. Defaults to the platform's
    /// native mechanism (Seatbelt/systemd-run/bubblewrap).
    #[serde(default)]
    pub sandbox: AgentSandboxProfile,
    /// Where the agent works (`[workspace]`), as opposed to how it is
    /// isolated (`[sandbox]`).
    #[serde(default)]
    pub workspace: AgentWorkspaceProfile,
    /// Named HTTP MCP servers and their tool policies.
    #[serde(default)]
    pub mcp_servers: HashMap<String, AgentMcpServer>,
    #[serde(default)]
    pub secrets: AgentSecretsProfile,
    /// Personal credentials are private to the authenticated account and are
    /// resolved only by Remote Agent sessions. The CLI never reads or persists
    /// their values.
    #[serde(default, alias = "credentials")]
    pub personal_credentials: HashMap<String, AgentBindingProfile>,
    /// Optional local-only regression cases for this profile's HTTP policy.
    #[serde(default)]
    pub policy_tests: Vec<AgentPolicyTestCase>,
    /// Capabilities the agent may use through the local run broker.
    #[serde(default)]
    pub allow_hooks: Vec<String>,
    /// Non-sensitive variables set in the agent's environment. Values are
    /// stored in plaintext in the profile; credentials belong in `[secrets]`.
    #[serde(default)]
    pub config_env: BTreeMap<String, AgentEnvValue>,
}

/// A `[config_env]` value: a plain scalar, or a table that acknowledges a
/// value the secret-likeness check would otherwise flag.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AgentEnvValue {
    Plain(AgentEnvScalar),
    Detailed(AgentEnvValueDetails),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentEnvValueDetails {
    pub value: AgentEnvScalar,
    /// Confirms the value is not a credential, silencing the check.
    #[serde(default)]
    pub not_sensitive: bool,
}

/// TOML scalars accepted as an environment value, so `PORT = 3000` and
/// `DEBUG = true` work without quoting. The child always receives a string.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AgentEnvScalar {
    String(String),
    Integer(i64),
    Float(f64),
    Boolean(bool),
}

impl std::fmt::Display for AgentEnvScalar {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::String(value) => formatter.write_str(value),
            Self::Integer(value) => write!(formatter, "{value}"),
            // `{:?}` keeps the fractional part, so `1.0` stays "1.0".
            Self::Float(value) => write!(formatter, "{value:?}"),
            Self::Boolean(value) => write!(formatter, "{value}"),
        }
    }
}

impl AgentEnvValue {
    /// The string the child receives.
    pub fn value(&self) -> String {
        match self {
            Self::Plain(value) => value.to_string(),
            Self::Detailed(details) => details.value.to_string(),
        }
    }

    pub fn acknowledged(&self) -> bool {
        matches!(self, Self::Detailed(details) if details.not_sensitive)
    }
}

/// Authenticated hooks the run broker serves on the agent's behalf.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EnabledHooks {
    pub dependency_check: bool,
    pub secret_scan: bool,
}

impl EnabledHooks {
    pub fn any(self) -> bool {
        self.dependency_check || self.secret_scan
    }

    /// The startup line's description, e.g. `enabled (dependency_check, secret_scan)`.
    pub fn label(self) -> String {
        let names = [
            (self.dependency_check, "dependency_check"),
            (self.secret_scan, "secret_scan"),
        ]
        .into_iter()
        .filter_map(|(enabled, name)| enabled.then_some(name))
        .collect::<Vec<_>>();
        if names.is_empty() {
            "disabled".to_owned()
        } else {
            format!("enabled ({})", names.join(", "))
        }
    }
}

impl AgentProfile {
    /// The hooks `allow_hooks` asks for, before checking an API key exists.
    pub fn requested_hooks(&self) -> EnabledHooks {
        EnabledHooks {
            dependency_check: self
                .allow_hooks
                .iter()
                .any(|hook| hook == "dependency_check"),
            secret_scan: self.allow_hooks.iter().any(|hook| hook == "secret_scan"),
        }
    }
}

/// An MCP endpoint rule. `hosts` and `paths` identify the endpoint, while
/// `tools` limits the tools exposed through it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentMcpRule {
    pub effect: AgentHttpRuleEffect,
    pub hosts: Vec<String>,
    pub paths: Vec<String>,
    #[serde(default)]
    pub tools: Vec<String>,
    /// Conditions on `params.arguments` of a `tools/call`. Empty means the rule
    /// applies to every call of a matching tool.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub arguments: BTreeMap<String, AgentFieldCondition>,
    /// When set, the call's arguments may contain only fields named in
    /// `arguments` or here; any other field fails the rule. Allow rules only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_fields: Option<Vec<String>>,
}

impl AgentMcpRule {
    /// Whether the rule looks at the call's arguments at all.
    pub fn has_conditions(&self) -> bool {
        !self.arguments.is_empty() || self.allow_fields.is_some()
    }
}

/// A user-facing MCP tool rule. `allow_tools` and `deny_tools` are shorthand
/// for tool rules without argument conditions.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentMcpToolRule {
    pub effect: AgentHttpRuleEffect,
    pub tools: Vec<String>,
    /// Dotted field paths under `params.arguments`, each with one condition.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub arguments: BTreeMap<String, AgentFieldCondition>,
    /// When set, the call's arguments may contain only fields named in
    /// `arguments` or here; any other field fails the rule. Allow rules only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_fields: Option<Vec<String>>,
}

impl AgentMcpToolRule {
    /// Whether the rule looks at the call's arguments at all.
    pub fn has_conditions(&self) -> bool {
        !self.arguments.is_empty() || self.allow_fields.is_some()
    }
}

/// A stdio server's `env` value: a plain scalar, or `{ binding = "NAME" }`
/// for that `[secrets]` binding's placeholder. Real values never reach the
/// server; the proxy swaps the placeholder on its outbound HTTP calls.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AgentMcpEnvValue {
    Plain(AgentEnvScalar),
    Binding(AgentMcpEnvBinding),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentMcpEnvBinding {
    pub binding: String,
}

/// How the agent reaches an MCP server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgentMcpTransport<'a> {
    Http(&'a str),
    Stdio(&'a str),
}

/// The host stdio servers' tool rules are compiled under. The proxy refuses
/// real connections to it, so it only ever names the broker's servers.
pub const STDIO_MCP_HOST: &str = "stdio.mcp.stashbase.internal";

impl AgentMcpServer {
    /// `None` when the server sets both `url` and `command`, or neither;
    /// validation reports which.
    pub fn transport(&self) -> Option<AgentMcpTransport<'_>> {
        match (self.url.as_deref(), self.command.as_deref()) {
            (Some(url), None) => Some(AgentMcpTransport::Http(url)),
            (None, Some(command)) => Some(AgentMcpTransport::Stdio(command)),
            _ => None,
        }
    }

    pub fn is_stdio(&self) -> bool {
        matches!(self.transport(), Some(AgentMcpTransport::Stdio(_)))
    }

    /// Conditioned allow tool rules that an unconditional allow makes moot.
    pub fn shadowed_tool_conditions(&self) -> Vec<(usize, String)> {
        shadowed_tool_conditions(&self.allow_tools, &self.tool_rules)
    }
}

/// Allow rules combine with OR, so when `allow_tools` or an allow tool rule
/// without `arguments` already allows a tool, argument conditions on another
/// allow rule for it never limit anything. Returns (one-based rule number,
/// tool) pairs.
pub fn shadowed_tool_conditions(
    allow_tools: &[String],
    tool_rules: &[AgentMcpToolRule],
) -> Vec<(usize, String)> {
    let unconditional = allow_tools
        .iter()
        .chain(
            tool_rules
                .iter()
                .filter(|rule| rule.effect == AgentHttpRuleEffect::Allow && !rule.has_conditions())
                .flat_map(|rule| &rule.tools),
        )
        .collect::<Vec<_>>();
    let mut shadowed = Vec::new();
    for (index, rule) in tool_rules.iter().enumerate() {
        if rule.effect != AgentHttpRuleEffect::Allow || !rule.has_conditions() {
            continue;
        }
        for tool in &rule.tools {
            if unconditional
                .iter()
                .any(|allowed| *allowed == "*" || *allowed == tool)
            {
                shadowed.push((index + 1, tool.clone()));
            } else if tool == "*" {
                shadowed.extend(
                    unconditional
                        .iter()
                        .map(|allowed| (index + 1, (*allowed).clone())),
                );
            }
        }
    }
    shadowed.dedup();
    shadowed
}

/// A condition on one JSON field. A scalar must equal the field, a list must
/// contain it (or every element of a non-empty array field), a range bounds a
/// number inclusively, and `{ absent = true }` requires the field to be
/// missing or null.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AgentFieldCondition {
    Equals(AgentScalar),
    OneOf(Vec<AgentScalar>),
    Range(AgentNumberRange),
    Absent(AgentAbsent),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AgentScalar {
    Bool(bool),
    Integer(i64),
    Float(f64),
    String(String),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentAbsent {
    pub absent: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentNumberRange {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max: Option<f64>,
}

/// User-facing MCP server policy. The endpoint and binding association are
/// declared once, without mixing MCP authorization into HTTP credential rules.
/// A server is either HTTP (`url`) or stdio (`command`), never both.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentMcpServer {
    /// The single Streamable HTTP endpoint for this MCP server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// The program a stdio server runs. `agent run` starts it, not the agent,
    /// and the agent reaches it through `stashbase agent mcp connect <name>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub args: Vec<String>,
    /// Variables set for a stdio server on top of the agent's environment.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, AgentMcpEnvValue>,
    /// Working directory of a stdio server, relative to the run's workdir.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    #[serde(default)]
    /// Optional name from `[secrets]` or `[personal_credentials]`.
    /// `credential` remains accepted as a legacy input alias.
    #[serde(alias = "credential")]
    pub binding: Option<String>,
    /// Optional MCP-specific credential header override.
    #[serde(default)]
    pub header: Option<String>,
    /// Optional MCP-specific credential value template override.
    #[serde(default)]
    pub value_template: Option<String>,
    #[serde(default)]
    pub allow_tools: Vec<String>,
    #[serde(default)]
    pub deny_tools: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tool_rules: Vec<AgentMcpToolRule>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentFilesystemProfile {
    /// Paths the agent must not read.
    #[serde(default)]
    pub deny_read: Vec<String>,
    /// Paths the agent must not modify.
    #[serde(default)]
    pub deny_write: Vec<String>,
}

/// Selects which mechanism enforces filesystem/network isolation for the
/// agent process tree. `Native` (the default) preserves today's behavior:
/// Seatbelt on macOS, `systemd-run`/bubblewrap on Linux.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SandboxBackend {
    #[default]
    Native,
    Docker,
}

impl SandboxBackend {
    /// Applies a `--docker-sandbox` CLI override on top of this profile's
    /// declared backend: `Some(true)` forces `Docker`, `Some(false)` forces
    /// `Native`, `None` (the flag wasn't passed) leaves the profile's own
    /// setting untouched.
    pub fn with_cli_override(self, docker_sandbox_flag: Option<bool>) -> Self {
        match docker_sandbox_flag {
            Some(true) => Self::Docker,
            Some(false) => Self::Native,
            None => self,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentWorkspaceProfile {
    /// Run the agent inside a fresh git
    /// worktree on its own `stashbase/<name>` branch instead of the
    /// current checkout. See `handlers::run::worktree`.
    #[serde(default)]
    pub worktree: bool,
    /// Other local directories (relative to the working directory, e.g.
    /// "../backend") the agent works on alongside the current repo. The
    /// Docker backend mounts each at its own host path; the native backend
    /// already sees them, so only `read_only` changes anything there. See
    /// `handlers::run::extra_paths`.
    #[serde(default)]
    pub extra_paths: Vec<WorkspaceExtraPath>,
}

/// One `[workspace] extra_paths` entry: a bare path (read-write) or
/// `{ path = "...", read_only = true }`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum WorkspaceExtraPath {
    Path(String),
    Detailed(WorkspaceExtraPathEntry),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceExtraPathEntry {
    pub path: String,
    #[serde(default)]
    pub read_only: bool,
}

impl WorkspaceExtraPath {
    pub fn path(&self) -> &str {
        match self {
            Self::Path(path) => path,
            Self::Detailed(entry) => &entry.path,
        }
    }

    pub fn read_only(&self) -> bool {
        match self {
            Self::Path(_) => false,
            Self::Detailed(entry) => entry.read_only,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentSandboxProfile {
    #[serde(default)]
    pub backend: SandboxBackend,
    /// Docker backend only: run this image instead of the built-in default.
    /// Mutually exclusive with `dockerfile` — see `ensure_profile_is_valid_for_run`.
    #[serde(default)]
    pub image: Option<String>,
    /// Docker backend only: build and run this Dockerfile (path relative to
    /// the current working directory) instead of the built-in default image.
    /// Mutually exclusive with `image`.
    #[serde(default)]
    pub dockerfile: Option<String>,
    /// Docker backend only: cap the agent container's memory, passed
    /// straight through to `docker run --memory` (e.g. "2g", "512m"). No
    /// cap by default — this is opt-in, since an automatic default could
    /// silently break a legitimately memory-hungry task with no warning.
    #[serde(default)]
    pub memory: Option<String>,
    /// Docker backend only: cap the agent container's CPU allocation,
    /// passed straight through to `docker run --cpus` (e.g. "1.5", "2").
    /// No cap by default, for the same reason as `memory`.
    #[serde(default)]
    pub cpus: Option<String>,
    /// Docker backend only: directories (relative to the working directory,
    /// e.g. "node_modules") that get their own per-repo Docker volume
    /// inside the container instead of the host's copy — so a macOS host
    /// and the Linux container never overwrite each other's
    /// platform-specific installs.
    #[serde(default)]
    pub isolated_paths: Vec<String>,
}

/// Project/environment-backed secret bindings. Personal credentials deliberately
/// live outside this table because they are owned by the authenticated account.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(try_from = "AgentSecretsTable", into = "AgentSecretsTable")]
pub struct AgentSecretsProfile {
    /// Set when the profile names a vault. `project` and `environment` are then filled in from it,
    /// so only code that shows the source to a user has to look at this.
    pub vault: Option<String>,
    pub project: Option<String>,
    pub environment: Option<String>,
    pub bindings: HashMap<String, AgentBindingProfile>,
}

/// `[secrets]` as written in a profile file.
#[derive(Serialize, Deserialize)]
struct AgentSecretsTable {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    vault: Option<String>,
    project: Option<String>,
    environment: Option<String>,
    #[serde(flatten)]
    bindings: HashMap<String, AgentBindingProfile>,
}

impl AgentSecretsProfile {
    /// Whether any binding reads from another vault than the profile's own.
    pub fn uses_other_vaults(&self) -> bool {
        self.bindings
            .iter()
            .any(|(name, binding)| binding.source(name).vault.is_some())
    }

    /// The bindings that read `NAME` rather than `vault/NAME`, sorted by name.
    fn bindings_without_vault(&self) -> Vec<(&str, &AgentBindingProfile)> {
        let mut bindings = self
            .bindings
            .iter()
            .filter(|(name, binding)| binding.source(name).vault.is_none())
            .map(|(name, binding)| (name.as_str(), binding))
            .collect::<Vec<_>>();
        bindings.sort_by_key(|(name, _)| *name);
        bindings
    }

    /// The project and environment a remote session is limited to. A session that reads several
    /// vaults has none, and every binding carries its full path instead.
    pub fn session_scope(&self) -> (Option<String>, Option<String>) {
        if self.uses_other_vaults() {
            (None, None)
        } else {
            (self.project.clone(), self.environment.clone())
        }
    }

    /// The full path the API needs for a binding when the session has no single vault.
    pub fn session_path(&self, name: &str, binding: &AgentBindingProfile) -> Option<String> {
        if !self.uses_other_vaults() {
            return None;
        }
        let source = binding.source(name);
        let (project, environment) = match source.vault {
            Some(vault) => (vault, VAULT_ENVIRONMENT),
            None => (self.project.as_deref()?, self.environment.as_deref()?),
        };
        Some(format!("{project}/{environment}/{}", source.name))
    }
}

impl TryFrom<AgentSecretsTable> for AgentSecretsProfile {
    type Error = &'static str;

    fn try_from(table: AgentSecretsTable) -> Result<Self, Self::Error> {
        let (project, environment) = match &table.vault {
            Some(_) if table.project.is_some() || table.environment.is_some() => {
                return Err(
                    "[secrets] sets 'vault' together with 'project' or 'environment'; use only 'vault'",
                );
            }
            Some(vault) => (Some(vault.clone()), Some(VAULT_ENVIRONMENT.to_owned())),
            None => (table.project, table.environment),
        };
        Ok(Self {
            vault: table.vault,
            project,
            environment,
            bindings: table.bindings,
        })
    }
}

impl From<AgentSecretsProfile> for AgentSecretsTable {
    fn from(profile: AgentSecretsProfile) -> Self {
        let named = profile.vault.is_none();
        Self {
            vault: profile.vault,
            project: profile.project.filter(|_| named),
            environment: profile.environment.filter(|_| named),
            bindings: profile.bindings,
        }
    }
}

impl From<HashMap<String, AgentBindingProfile>> for AgentSecretsProfile {
    fn from(bindings: HashMap<String, AgentBindingProfile>) -> Self {
        Self {
            vault: None,
            project: None,
            environment: None,
            bindings,
        }
    }
}

/// A declarative expected HTTP credential decision. These are evaluated only by
/// `stashbase agent policy test`; they are never sent to a proxy or server.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentPolicyTestCase {
    pub name: Option<String>,
    pub secret: String,
    pub method: String,
    pub host: String,
    pub path: String,
    /// JSON request body as sent, for rules with `body` or `allow_fields`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    pub expect: AgentPolicyTestExpectation,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AgentPolicyTestExpectation {
    Allow,
    Deny,
}

impl std::fmt::Display for AgentPolicyTestExpectation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentBindingProfile {
    /// Legacy credential host allowlist, used when `rules` is empty.
    #[serde(default)]
    pub hosts: Vec<String>,
    /// Credential-specific HTTP action rules. A matching deny takes precedence.
    #[serde(default)]
    pub rules: Vec<AgentHttpRule>,
    /// Source secret to request: `NAME`, or `vault/NAME` for a secret in another vault. Defaults
    /// to this profile entry's name.
    pub from: Option<String>,
    /// Environment variables exposed to the child. Defaults to this profile entry's name.
    pub env: Option<AgentBindingEnv>,
    /// Opaque value exposed to clients that validate credential syntax locally.
    /// Defaults to `${STASHBASE_<binding name>}` for remote proxy sessions.
    pub placeholder: Option<String>,
    /// Request header that carries this credential. Defaults to Authorization.
    pub header: Option<String>,
    /// Template for the header value. `{value}` is replaced only inside the proxy.
    /// Defaults to `Bearer {value}` for Authorization and `{value}` for other headers.
    pub value_template: Option<String>,
}

/// A binding's `env`: one variable name, or several that all get the same
/// placeholder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    untagged,
    expecting = "expected a variable name or a list of variable names"
)]
pub enum AgentBindingEnv {
    Name(String),
    Names(Vec<String>),
}

impl From<&str> for AgentBindingEnv {
    fn from(name: &str) -> Self {
        Self::Name(name.to_owned())
    }
}

impl AgentProfile {
    /// Why this profile's secrets can't be loaded, if they can't. A root `vault` or `file` is only
    /// needed by bindings that don't name a vault in `from`. Egress-only profiles are not covered.
    pub fn secret_source_error(&self) -> Option<String> {
        let secrets = &self.secrets;
        if secrets.project.is_some() != secrets.environment.is_some() {
            return Some("Set 'vault' in [secrets].".to_owned());
        }
        if secrets.bindings.is_empty() {
            return self
                .file
                .is_some()
                .then(|| "Personal credentials cannot use 'file'.".to_owned());
        }
        if self.file.is_some() || secrets.project.is_some() {
            return None;
        }
        let missing = secrets.bindings_without_vault();
        let (name, binding) = missing.first()?;
        let names = missing
            .iter()
            .map(|(name, _)| format!("'{name}'"))
            .collect::<Vec<_>>()
            .join(", ");
        Some(format!(
            "No vault is set for {names}. Set 'vault' in [secrets], use a path such as from = \"my-vault/{}\", or set 'file'.",
            binding.source(name).name
        ))
    }

    /// The secret a binding reads, with the profile's own vault left out, so `NAME` and
    /// `own-vault/NAME` compare equal. They stay apart when the profile has a file, because only
    /// `NAME` can come from it.
    pub fn resolved_source<'a>(
        &self,
        name: &'a str,
        binding: &'a AgentBindingProfile,
    ) -> SecretSource<'a> {
        let source = binding.source(name);
        if self.file.is_none() && source.vault == self.secrets.project.as_deref() {
            return SecretSource {
                vault: None,
                ..source
            };
        }
        source
    }
}

impl AgentBindingProfile {
    /// The variables that hold this binding's placeholder. Empty only for
    /// `env = []`, which validation rejects.
    pub fn env_names<'a>(&'a self, binding_name: &'a str) -> Vec<&'a str> {
        match &self.env {
            None => vec![binding_name],
            Some(AgentBindingEnv::Name(name)) => vec![name],
            Some(AgentBindingEnv::Names(names)) => names.iter().map(String::as_str).collect(),
        }
    }

    /// The secret this binding reads: `NAME` from the profile's own vault, or `vault/NAME`.
    pub fn source<'a>(&'a self, binding_name: &'a str) -> SecretSource<'a> {
        SecretSource::parse(self.from.as_deref().unwrap_or(binding_name))
    }
}

/// A `from` reference in `[secrets.*]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SecretSource<'a> {
    /// Set when the secret is in another vault than the profile's own.
    pub vault: Option<&'a str>,
    pub name: &'a str,
}

impl<'a> SecretSource<'a> {
    pub fn parse(reference: &'a str) -> Self {
        match reference.split_once('/') {
            Some((vault, name)) => Self {
                vault: Some(vault),
                name,
            },
            None => Self {
                vault: None,
                name: reference,
            },
        }
    }
}

/// An HTTP action rule applied before a secret is injected.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentHttpRule {
    pub effect: AgentHttpRuleEffect,
    pub hosts: Vec<String>,
    pub methods: Vec<String>,
    pub paths: Vec<String>,
    /// Conditions on dotted fields of a JSON request body. Empty means the
    /// rule matches on host, method and path alone, and the body is not read.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub body: BTreeMap<String, AgentFieldCondition>,
    /// When set, the JSON body may contain only fields named in `body` or
    /// here; any other field fails the rule. Allow rules only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_fields: Option<Vec<String>>,
}

impl AgentHttpRule {
    /// Whether the rule looks at the request body at all.
    pub fn has_conditions(&self) -> bool {
        !self.body.is_empty() || self.allow_fields.is_some()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum AgentHttpRuleEffect {
    Allow,
    Deny,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_root_source_is_needed_only_by_bindings_without_a_vault() {
        let error = |toml: &str| {
            toml::from_str::<AgentProfile>(toml)
                .unwrap()
                .secret_source_error()
        };
        let paths = "[secrets.A]\nfrom = \"one/A\"\n[secrets.B]\nfrom = \"two/B\"\n";
        let mixed = "[secrets.A]\nfrom = \"one/A\"\n[secrets.C]\n[secrets.B]\nfrom = \"KEY\"\n";

        assert_eq!(error(paths), None);
        let message = error(mixed).unwrap();
        assert!(message.contains("'B', 'C'"), "{message}");
        assert!(message.contains("my-vault/KEY"), "{message}");
        assert!(!message.contains("'A'"), "{message}");

        for root in ["file = \".env\"\n", "[secrets]\nvault = \"main\"\n"] {
            assert_eq!(error(&format!("{root}{mixed}")), None);
            assert_eq!(error(&format!("{root}{paths}")), None);
        }
        assert!(error(&format!("[secrets]\nproject = \"p\"\n{paths}")).is_some());
    }

    #[test]
    fn a_session_without_a_root_vault_sends_full_paths() {
        let profile: AgentProfile = toml::from_str("[secrets.A]\nfrom = \"one/KEY\"\n").unwrap();
        assert_eq!(profile.secrets.session_scope(), (None, None));
        assert_eq!(
            profile
                .secrets
                .session_path("A", &profile.secrets.bindings["A"]),
            Some(format!("one/{VAULT_ENVIRONMENT}/KEY"))
        );
    }

    #[test]
    fn mcp_servers_parse_as_http_or_stdio() {
        let http: AgentMcpServer =
            toml::from_str("url = \"https://mcp.example.com/mcp\"\n").unwrap();
        assert_eq!(
            http.transport(),
            Some(AgentMcpTransport::Http("https://mcp.example.com/mcp"))
        );
        let stdio: AgentMcpServer = toml::from_str(
            "command = \"npx\"\nargs = [\"-y\", \"server\"]\nenv = { TOKEN = { binding = \"GH\" }, LEVEL = \"info\", PORT = 3000 }\n",
        )
        .unwrap();
        assert_eq!(stdio.transport(), Some(AgentMcpTransport::Stdio("npx")));
        assert_eq!(stdio.args, ["-y", "server"]);
        assert_eq!(
            stdio.env["TOKEN"],
            AgentMcpEnvValue::Binding(AgentMcpEnvBinding {
                binding: "GH".to_owned()
            })
        );
        assert_eq!(
            stdio.env["PORT"],
            AgentMcpEnvValue::Plain(AgentEnvScalar::Integer(3000))
        );
        let both: AgentMcpServer =
            toml::from_str("url = \"https://x/mcp\"\ncommand = \"npx\"\n").unwrap();
        assert_eq!(both.transport(), None);
        assert!(toml::from_str::<AgentMcpServer>(
            "command = \"npx\"\nenv = { T = { secret = \"X\" } }\n"
        )
        .is_err());
    }

    #[test]
    fn unconditional_allows_shadow_conditioned_tool_rules() {
        let server: AgentMcpServer = toml::from_str(
            r#"
url = "https://mcp.example.com/mcp"
allow_tools = ["list_issues", "save_issue"]

[[tool_rules]]
effect = "allow"
tools = ["save_issue"]
arguments = { team = "ENG" }

[[tool_rules]]
effect = "allow"
tools = ["create_comment"]
arguments = { issue = "ENG-1" }

[[tool_rules]]
effect = "allow"
tools = ["create_comment"]

[[tool_rules]]
effect = "deny"
tools = ["save_issue"]
arguments = { priority = 1 }
"#,
        )
        .unwrap();
        assert_eq!(
            server.shadowed_tool_conditions(),
            vec![
                (1, "save_issue".to_owned()),
                (2, "create_comment".to_owned())
            ]
        );

        let all: AgentMcpServer = toml::from_str(
            "url = \"https://mcp.example.com/mcp\"\nallow_tools = [\"*\"]\n[[tool_rules]]\neffect = \"allow\"\ntools = [\"save_issue\"]\narguments = { team = \"ENG\" }\n",
        )
        .unwrap();
        assert_eq!(
            all.shadowed_tool_conditions(),
            vec![(1, "save_issue".to_owned())]
        );

        let enforced: AgentMcpServer = toml::from_str(
            "url = \"https://mcp.example.com/mcp\"\nallow_tools = [\"list_issues\"]\n[[tool_rules]]\neffect = \"allow\"\ntools = [\"save_issue\"]\narguments = { team = \"ENG\" }\n",
        )
        .unwrap();
        assert!(enforced.shadowed_tool_conditions().is_empty());
    }

    #[test]
    fn workspace_extra_paths_accept_bare_and_detailed_entries() {
        let profile: super::AgentProfile = toml::from_str(
            "[workspace]\nextra_paths = [\"../backend\", { path = \"../docs\", read_only = true }]\n",
        )
        .unwrap();
        let paths = &profile.workspace.extra_paths;
        assert_eq!(paths.len(), 2);
        assert_eq!(
            (paths[0].path(), paths[0].read_only()),
            ("../backend", false)
        );
        assert_eq!((paths[1].path(), paths[1].read_only()), ("../docs", true));

        let error = toml::from_str::<super::AgentProfile>(
            "[workspace]\nextra_paths = [{ path = \"../docs\", readonly = true }]\n",
        )
        .unwrap_err();
        assert!(error.to_string().contains("extra_paths"), "{error}");
    }

    #[test]
    fn worktree_lives_under_workspace_not_sandbox() {
        let profile: super::AgentProfile =
            toml::from_str("[workspace]\nworktree = true\n").unwrap();
        assert!(profile.workspace.worktree);
        let empty: super::AgentProfile = toml::from_str("").unwrap();
        assert!(!empty.workspace.worktree, "off unless the profile opts in");

        let error = toml::from_str::<super::AgentProfile>("[sandbox]\nworktree = true\n")
            .unwrap_err()
            .to_string();
        assert!(error.contains("worktree"), "{error}");
    }

    #[test]
    fn parses_env_rename_alongside_project_and_environment_fields() {
        let toml = r#"
egress_hosts = ["api.github.com", "*"]

[sandbox]
backend = "docker"

[secrets]
project = "project"
environment = "api-development"

[secrets.GH_TOKEN]
env = "GITHUB_PAT_TOKEN"

[[secrets.GH_TOKEN.rules]]
effect = "allow"
hosts = ["api.github.com"]
methods = ["GET", "POST"]
paths = ["*"]
"#;
        let profile: AgentProfile = toml::from_str(toml).unwrap();
        assert_eq!(profile.secrets.project.as_deref(), Some("project"));
        assert_eq!(
            profile.secrets.environment.as_deref(),
            Some("api-development")
        );
        let binding = profile
            .secrets
            .bindings
            .get("GH_TOKEN")
            .expect("GH_TOKEN binding should be parsed");
        assert_eq!(binding.env, Some("GITHUB_PAT_TOKEN".into()));
        assert_eq!(binding.rules.len(), 1);
    }

    #[test]
    fn binding_env_is_a_name_or_a_list_and_serializes_as_written() {
        for (written, json) in [
            ("env = \"GH_TOKEN\"", serde_json::json!("GH_TOKEN")),
            (
                "env = [\"GITHUB_TOKEN\", \"GH_TOKEN\"]",
                serde_json::json!(["GITHUB_TOKEN", "GH_TOKEN"]),
            ),
            ("env = [\"GH_TOKEN\"]", serde_json::json!(["GH_TOKEN"])),
        ] {
            let binding: AgentBindingProfile = toml::from_str(written).unwrap();
            assert_eq!(serde_json::to_value(&binding).unwrap()["env"], json);
            let toml = toml::to_string(&binding).unwrap();
            assert!(toml.lines().any(|line| line == written), "{toml}");
        }

        let error = toml::from_str::<AgentBindingProfile>("env = 3").unwrap_err();
        assert!(
            error
                .to_string()
                .contains("expected a variable name or a list of variable names"),
            "{error}"
        );
    }

    #[test]
    fn cli_override_forces_docker_regardless_of_profile() {
        assert_eq!(
            SandboxBackend::Native.with_cli_override(Some(true)),
            SandboxBackend::Docker
        );
        assert_eq!(
            SandboxBackend::Docker.with_cli_override(Some(true)),
            SandboxBackend::Docker
        );
    }

    #[test]
    fn cli_override_forces_native_regardless_of_profile() {
        assert_eq!(
            SandboxBackend::Docker.with_cli_override(Some(false)),
            SandboxBackend::Native
        );
        assert_eq!(
            SandboxBackend::Native.with_cli_override(Some(false)),
            SandboxBackend::Native
        );
    }

    #[test]
    fn cli_override_absent_keeps_profile_setting() {
        assert_eq!(
            SandboxBackend::Docker.with_cli_override(None),
            SandboxBackend::Docker
        );
        assert_eq!(
            SandboxBackend::Native.with_cli_override(None),
            SandboxBackend::Native
        );
    }

    #[test]
    fn sandbox_defaults_to_native_when_omitted() {
        let toml = r#"
            egress_hosts = ["api.github.com"]
        "#;
        let profile: AgentProfile = toml::from_str(toml).unwrap();
        assert_eq!(profile.sandbox.backend, SandboxBackend::Native);
    }

    #[test]
    fn sandbox_backend_docker_parses() {
        let toml = r#"
            egress_hosts = ["api.github.com"]

            [sandbox]
            backend = "docker"
        "#;
        let profile: AgentProfile = toml::from_str(toml).unwrap();
        assert_eq!(profile.sandbox.backend, SandboxBackend::Docker);
    }

    #[test]
    fn sandbox_rejects_unknown_backend() {
        let toml = r#"
            egress_hosts = ["api.github.com"]

            [sandbox]
            backend = "vm"
        "#;
        let result: Result<AgentProfile, _> = toml::from_str(toml);
        assert!(result.is_err());
    }
}
