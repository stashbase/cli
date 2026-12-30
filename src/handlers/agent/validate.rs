//! Static validation for agent profiles.
//!
//! This is deliberately local-only: no secret source is read and no proxy is
//! started. It lets a repository check its profile in CI before an agent gets
//! access to any credential source.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs,
    net::IpAddr,
    path::Path,
};

use anyhow::Result;
use hyper::header::HeaderName;
use serde::Serialize;

use crate::{
    cmd::agent::{AgentProfileSource, AgentValidateCommand},
    config::config,
    handlers::agent::{env_check, policy::normalize_host},
    models::agent::{
        AgentBindingEnv, AgentFieldCondition, AgentHttpRule, AgentHttpRuleEffect,
        AgentMcpEnvBinding, AgentMcpEnvValue, AgentMcpServer, AgentMcpTransport, AgentProfile,
        AgentScalar, STDIO_MCP_HOST,
    },
    utils::output::{get_formatted_json_string, ColorizeIfColoredOutput},
};

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Status {
    Ok,
    Warn,
    Fail,
}

#[derive(Debug, Serialize)]
struct Check {
    name: String,
    status: Status,
    message: String,
}

#[derive(Debug, Serialize)]
struct Report {
    profile: String,
    status: Status,
    checks: Vec<Check>,
}

pub async fn handle_agent_validate_command(
    command: AgentValidateCommand,
    json_format: bool,
) -> Result<bool> {
    let mut checks = Vec::new();
    let explicit_profile = command
        .policy_file
        .as_deref()
        .map(config::get_explicit_agent_profile)
        .transpose()?;
    let (profile, directory_source, global_source) = match explicit_profile {
        Some(profile) => (Some(profile.profile), Some(profile.source), None),
        None => match config::select_agent_profile(&command.profile, command.profile_source)? {
            Some(selected) if selected.from_directory => (
                Some(selected.loaded.profile),
                Some(selected.loaded.source),
                None,
            ),
            Some(selected) => (
                Some(selected.loaded.profile),
                None,
                Some(selected.loaded.source),
            ),
            None => (None, None, None),
        },
    };
    let directory_profile = directory_source.is_some();

    let Some(profile) = profile else {
        checks.push(fail(
            "Profile",
            format!(
                "Profile '{}' was not found in the {} config.",
                command.profile,
                source_label(command.profile_source)
            ),
        ));
        return print_report(command.profile, checks, json_format);
    };

    checks.push(ok(
        "Profile source",
        if directory_profile {
            format!("Loaded from {}", directory_source.as_deref().unwrap())
        } else {
            format!(
                "Loaded from {}",
                global_source.as_deref().unwrap_or("the global config")
            )
        },
    ));
    if directory_profile && matches!(command.profile_source, AgentProfileSource::Auto) {
        checks.push(warn(
            "Repository policy",
            "Auto selected a repository-local agent profile. Review this repository-controlled policy before granting secrets."
                .to_owned(),
        ));
    }

    checks.extend(validate_profile(&profile));
    checks.extend(validate_hook_capabilities(&profile));
    checks.extend(validate_config_env(&profile));
    checks.extend(validate_local_files(&profile));
    checks.extend(inherited_env_exposure(&profile, std::env::vars()));
    checks.extend(validate_runtime_requirements(&profile));
    checks.push(validate_working_directory());
    if !directory_profile {
        if let Err(error) = crate::handlers::run::extra_paths::ensure_global_entries_are_anchored(
            &profile.workspace.extra_paths,
        ) {
            checks.push(fail("Workspace extra paths", error));
        }
    }
    if command.remote {
        checks.extend(validate_remote_profile(&profile));
    }
    print_report(command.profile, checks, json_format)
}

/// Refuses to start an agent from `/`, your home directory (or a parent of
/// it) or a credential directory — see
/// `extra_paths::ensure_working_directory_is_not_too_broad`. Separate from
/// `ensure_profile_is_valid_for_run`, which `agent explain` and `policy test`
/// share and which don't depend on where they run.
pub fn ensure_working_directory_is_safe_for_run() -> Result<()> {
    match validate_working_directory() {
        Check {
            status: Status::Fail,
            message,
            ..
        } => anyhow::bail!("Refusing to start the agent: {message}"),
        _ => Ok(()),
    }
}

fn validate_working_directory() -> Check {
    let home = directories::BaseDirs::new().map(|dirs| dirs.home_dir().to_path_buf());
    let result = std::env::current_dir()
        .map_err(|error| error.to_string())
        .and_then(|cwd| {
            crate::handlers::run::extra_paths::ensure_working_directory_is_not_too_broad(
                &cwd,
                home.as_deref(),
            )
            .map(|()| cwd)
        });
    match result {
        Ok(cwd) => ok("Working directory", cwd.display().to_string()),
        Err(error) => fail("Working directory", error),
    }
}

/// Enforces the static profile checks before an agent is started. Keeping this
/// alongside `agent validate` ensures a user cannot accidentally bypass its
/// safety and determinism checks by invoking `agent run` directly.
pub fn ensure_profile_is_valid_for_run(profile: &AgentProfile) -> Result<()> {
    ensure_checks_pass(
        validate_profile(profile)
            .into_iter()
            .chain(validate_hook_capabilities(profile))
            .chain(validate_config_env(profile))
            .chain(validate_local_files(profile))
            .chain(validate_runtime_requirements(profile)),
    )
}

/// The checks of `ensure_profile_is_valid_for_run` that don't depend on this
/// machine, for code that edits a profile rather than running it.
pub fn ensure_profile_is_valid(profile: &AgentProfile) -> Result<()> {
    ensure_checks_pass(
        validate_profile(profile)
            .into_iter()
            .chain(validate_hook_capabilities(profile))
            .chain(validate_config_env(profile)),
    )
}

fn ensure_checks_pass(checks: impl Iterator<Item = Check>) -> Result<()> {
    let failures = checks
        .filter(|check| check.status == Status::Fail)
        .map(|check| format!("{}: {}", check.name, check.message))
        .collect::<Vec<_>>();
    if failures.is_empty() {
        return Ok(());
    }

    anyhow::bail!(
        "Agent profile is invalid:\n{}",
        failures
            .into_iter()
            .map(|failure| format!("- {failure}"))
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// Files the profile points at on this machine. Only checked where the
/// profile is about to run (`agent validate`, `agent run`), not by
/// `agent policy test`, which never reads them.
fn validate_local_files(profile: &AgentProfile) -> Vec<Check> {
    let mut checks = Vec::new();
    if let Some(file) = &profile.file {
        let path = Path::new(file);
        if !path.is_file() {
            checks.push(fail(
                "Local secret file",
                format!("File not found: {}", path.display()),
            ));
        } else if fs::File::open(path).is_err() {
            checks.push(fail(
                "Local secret file",
                format!("File is not readable: {}", path.display()),
            ));
        } else {
            checks.push(ok(
                "Local secret file",
                format!("Readable: {}", path.display()),
            ));
        }
    }

    if let Some(dockerfile) = &profile.sandbox.dockerfile {
        let path = Path::new(dockerfile);
        if !path.is_file() {
            checks.push(fail(
                "Sandbox Dockerfile",
                format!("File not found: {}", path.display()),
            ));
        } else {
            checks.push(ok(
                "Sandbox Dockerfile",
                format!("Readable: {}", path.display()),
            ));
        }
    }
    checks
}

/// What `allow_network_listeners` can't give a native run on Linux, shown by `agent validate`
/// and `agent run`: the Unix-socket filter has no opt-out (see `run::net_bridge`).
pub(crate) const LINUX_UNIX_SOCKET_NOTE: &str =
    "Unix sockets stay blocked on Linux; use the Docker sandbox backend if the agent needs them.";

/// `LINUX_UNIX_SOCKET_NOTE` when it applies to `profile` on this machine.
pub(crate) fn linux_unix_socket_note(profile: &AgentProfile) -> Option<&'static str> {
    (cfg!(target_os = "linux")
        && profile.allow_network_listeners
        && profile.sandbox.backend == crate::models::agent::SandboxBackend::Native)
        .then_some(LINUX_UNIX_SOCKET_NOTE)
}

fn validate_runtime_requirements(profile: &AgentProfile) -> Vec<Check> {
    let mut checks = Vec::new();
    if let Some(note) = linux_unix_socket_note(profile) {
        checks.push(warn("Network listeners", note.to_owned()));
    }

    // A Docker-backend profile never touches the native
    // Seatbelt/systemd-run/bubblewrap mechanisms the checks below test —
    // it's contained by the Docker sandbox instead, which is checked
    // separately. Reporting a native-backend failure for a profile that
    // will never use the native backend is actively misleading: it's the
    // difference between "this profile can't run here" (true) and "this
    // profile can't run *natively* here" (irrelevant to a Docker-backend
    // profile, and would wrongly report Windows as unsupported even though
    // Docker Desktop makes this backend work there too).
    if profile.sandbox.backend == crate::models::agent::SandboxBackend::Docker {
        match crate::handlers::run::docker_sandbox::docker_enforcement_error() {
            Some(error) => checks.push(fail("Docker sandbox backend", error)),
            None => checks.push(ok(
                "Docker sandbox backend",
                "Docker is installed and the daemon is reachable.".to_owned(),
            )),
        }
        return checks;
    }

    match crate::handlers::run::subprocess::network_enforcement_error() {
        Some(error) => checks.push(fail("Network enforcement", error)),
        None => checks.push(ok(
            "Network enforcement",
            "Loopback-only agent containment is available".to_owned(),
        )),
    }

    let backend = crate::handlers::run::subprocess::filesystem_backend_for_policy(
        &profile.filesystem.deny_read,
        &profile.filesystem.deny_write,
    );
    if profile.filesystem.deny_read.is_empty() && profile.filesystem.deny_write.is_empty() {
        checks.push(ok(
            "Filesystem enforcement",
            format!("Selected backend: {backend}."),
        ));
        return checks;
    }

    match crate::handlers::run::subprocess::filesystem_enforcement_error() {
        Some(error) => checks.push(fail(
            "Filesystem enforcement",
            format!("Selected backend: {backend}; this profile cannot run here: {error}"),
        )),
        None => checks.push(ok(
            "Filesystem enforcement",
            format!("Selected backend: {backend}."),
        )),
    }
    checks
}

pub(crate) const REMOTE_IPV6_UNSUPPORTED: &str =
    "IPv6 addresses aren't supported with --remote yet";

/// The first IPv6 address among the profile's hosts and MCP server URLs. The remote Agent Proxy
/// doesn't match them yet, and a deny rule it ignored would be unsafe.
pub(crate) fn remote_ipv6_host(profile: &AgentProfile) -> Option<String> {
    let secrets = profile
        .secrets
        .bindings
        .values()
        .chain(profile.personal_credentials.values());
    profile
        .egress_hosts
        .iter()
        .chain(profile.deny_hosts.iter())
        .flatten()
        .chain(secrets.flat_map(|secret| {
            secret
                .hosts
                .iter()
                .chain(secret.rules.iter().flat_map(|rule| rule.hosts.iter()))
        }))
        .cloned()
        .chain(profile.mcp_servers.values().filter_map(|server| {
            let url = reqwest::Url::parse(server.url.as_deref()?).ok()?;
            Some(url.host_str()?.trim_matches(['[', ']']).to_owned())
        }))
        .find(|host| host.parse::<std::net::Ipv6Addr>().is_ok())
}

fn validate_remote_profile(profile: &AgentProfile) -> Vec<Check> {
    let mut checks = Vec::new();
    if let Some(host) = remote_ipv6_host(profile) {
        checks.push(fail(
            "Remote session hosts",
            format!("{REMOTE_IPV6_UNSUPPORTED}: '{host}'."),
        ));
    }
    let has_secret_bindings = !profile.secrets.bindings.is_empty();
    if profile.file.is_some()
        || (profile.secrets.bindings.is_empty() && profile.personal_credentials.is_empty())
        || profile.secret_source_error().is_some()
    {
        checks.push(fail(
            "Remote session profile",
            "--remote needs a vault for every [secrets.*] binding (set 'vault' in [secrets] or use vault/NAME in 'from'), or personal credentials, and doesn't support a local file. Egress-only profiles are not supported."
                .to_owned(),
        ));
    } else {
        checks.push(ok(
            "Remote session profile",
            if has_secret_bindings {
                "Vault-backed secret bindings are compatible with --remote.".to_owned()
            } else {
                "Personal credentials are compatible with --remote without a vault.".to_owned()
            },
        ));
    }

    match crate::handlers::run::proxy::cached_remote_proxy_ca_files() {
        Ok(paths) if !paths.is_empty() => checks.push(ok(
            "Remote agent proxy CA",
            format!("Found {} valid cached CA file(s).", paths.len()),
        )),
        Ok(_) => checks.push(warn(
            "Remote agent proxy CA",
            "Not cached yet; Stashbase will provision it from the authenticated remote session on first run."
                .to_owned(),
        )),
        Err(error) => checks.push(warn(
            "Remote agent proxy CA",
            format!("Cached CA is invalid and will be refreshed on the next remote run: {error}"),
        )),
    }
    checks
}

fn print_report(profile: String, checks: Vec<Check>, json_format: bool) -> Result<bool> {
    let status = overall_status(&checks);
    let report = Report {
        profile: profile.clone(),
        status,
        checks,
    };
    if json_format {
        println!("{}", get_formatted_json_string(&report, true)?);
    } else {
        println!("Stashbase Agent Profile Validation: `{profile}`\n");
        for check in &report.checks {
            let label = match check.status {
                Status::Ok => "OK".green_if_tty(),
                Status::Warn => "WARN".yellow_if_tty(),
                Status::Fail => "FAIL".red_if_tty(),
            };
            println!("[{label}] {}: {}", check.name, check.message);
        }
        println!();
        println!(
            "{}",
            match report.status {
                Status::Ok => "Profile validation passed.".green_if_tty(),
                Status::Warn => "Profile validation passed with warnings.".yellow_if_tty(),
                Status::Fail => "Profile validation failed.".red_if_tty(),
            }
        );
    }
    Ok(report.status == Status::Fail)
}

fn validate_profile(profile: &AgentProfile) -> Vec<Check> {
    let mut checks = Vec::new();
    let egress_only =
        profile.secrets.bindings.is_empty() && profile.personal_credentials.is_empty();
    let personal_credentials_only =
        profile.secrets.bindings.is_empty() && !profile.personal_credentials.is_empty();
    let source_error = profile.secret_source_error();
    if egress_only {
        if matches!(
            (
                &profile.file,
                &profile.secrets.project,
                &profile.secrets.environment
            ),
            (None, None, None)
        ) {
            checks.push(ok(
                "Profile mode",
                "Egress-only: no Stashbase-managed secrets or secret source are configured."
                    .to_owned(),
            ));
        } else {
            checks.push(fail(
                "Profile mode",
                "An egress-only profile must not define 'file' or a [secrets] source.".to_owned(),
            ));
        }
    } else if source_error.is_none() {
        checks.push(ok(
            "Secret source",
            if personal_credentials_only {
                "Personal credentials: remote Agent Proxy only".to_owned()
            } else {
                match (&profile.file, &profile.secrets.project) {
                    (Some(file), Some(_)) => format!("Local file '{file}' with remote fallback"),
                    (Some(file), None) => format!("Local file '{file}'"),
                    (None, Some(project)) => match &profile.secrets.vault {
                        Some(vault) => format!("Vault '{vault}'"),
                        None => format!("Project '{project}'"),
                    },
                    (None, None) => "Vaults named in each binding's 'from'".to_owned(),
                }
            },
        ));
    } else if let Some(error) = source_error {
        checks.push(fail("Secret source", error));
    }

    // A vault also fills in `project`, so name the field the user wrote.
    let source_field = match profile.secrets.vault {
        Some(_) => "vault",
        None => "project",
    };
    for (name, value) in [
        (source_field, profile.secrets.project.as_deref()),
        ("environment", profile.secrets.environment.as_deref()),
        ("file", profile.file.as_deref()),
    ] {
        if value.is_some_and(|value| value.trim().is_empty()) {
            checks.push(fail(
                format!("{name} value"),
                "Must not be empty or whitespace.".to_owned(),
            ));
        }
    }
    if profile.sandbox.image.is_some() && profile.sandbox.dockerfile.is_some() {
        checks.push(fail(
            "Sandbox image",
            "'sandbox.image' and 'sandbox.dockerfile' are mutually exclusive; set at most one."
                .to_owned(),
        ));
    }
    // The worktree's `.git` file holds a host path (`C:/...` on Windows)
    // that git inside a Linux container can't resolve.
    if profile.workspace.worktree
        && profile.sandbox.backend == crate::models::agent::SandboxBackend::Docker
        && cfg!(windows)
    {
        checks.push(fail(
            "Workspace worktree",
            "'workspace.worktree' with the Docker backend is not yet supported on Windows."
                .to_owned(),
        ));
    }
    if let Some(image) = &profile.sandbox.image {
        if image.trim().is_empty() {
            checks.push(fail(
                "Sandbox image",
                "'sandbox.image' must not be empty or whitespace.".to_owned(),
            ));
        }
    }
    if let Some(memory) = &profile.sandbox.memory {
        if !valid_docker_memory_value(memory) {
            checks.push(fail(
                "Sandbox memory limit",
                format!(
                    "'{memory}' is not a valid `docker run --memory` value (expected a positive number optionally suffixed with b/k/m/g, e.g. \"2g\")."
                ),
            ));
        }
    }
    if let Some(cpus) = &profile.sandbox.cpus {
        if !valid_docker_cpus_value(cpus) {
            checks.push(fail(
                "Sandbox CPU limit",
                format!(
                    "'{cpus}' is not a valid `docker run --cpus` value (expected a positive number, e.g. \"1.5\")."
                ),
            ));
        }
    }
    for path in &profile.sandbox.isolated_paths {
        if let Err(error) = crate::handlers::run::docker_sandbox::normalize_isolated_path(path) {
            checks.push(fail("Sandbox isolated path", error));
        }
    }
    if !profile.workspace.extra_paths.is_empty() {
        let home = directories::BaseDirs::new().map(|dirs| dirs.home_dir().to_path_buf());
        let resolved = std::env::current_dir()
            .map_err(|error| error.to_string())
            .and_then(|cwd| {
                crate::handlers::run::extra_paths::resolve_extra_paths(
                    &profile.workspace.extra_paths,
                    &cwd,
                    home.as_deref(),
                )
            });
        match resolved {
            Ok(resolution) if resolution.paths.is_empty() => {
                checks.push(warn("Workspace extra paths", resolution.summary()))
            }
            Ok(resolution) => checks.push(ok("Workspace extra paths", resolution.summary())),
            Err(error) => checks.push(fail("Workspace extra paths", error)),
        }
    }

    let mut bindings: HashMap<_, Vec<(&str, Vec<&str>)>> = HashMap::new();
    let mut child_envs: HashMap<&str, Vec<&str>> = HashMap::new();
    let mut placeholders: HashMap<&str, Vec<&str>> = HashMap::new();
    for name in profile.secrets.bindings.keys() {
        if profile.personal_credentials.contains_key(name) {
            checks.push(fail(
                "Credential bindings",
                format!("Binding name '{name}' is declared in both [secrets] and [personal_credentials]."),
            ));
        }
    }
    for (target, secret) in profile
        .secrets
        .bindings
        .iter()
        .chain(profile.personal_credentials.iter())
    {
        let env_names = secret.env_names(target);
        if env_names.is_empty() {
            checks.push(fail(
                format!("Secret binding '{target}' env"),
                "'env' must list at least one variable name.".to_owned(),
            ));
        }
        for (index, env) in env_names.iter().copied().enumerate() {
            // Case-insensitive, like `env_check::conflicting_binding`: Windows
            // treats `api_key` and `API_KEY` as the same variable.
            if env_names[..index]
                .iter()
                .any(|earlier| earlier.eq_ignore_ascii_case(env))
            {
                checks.push(fail(
                    format!("Secret binding '{target}' env"),
                    format!("'env' lists '{env}' more than once."),
                ));
                continue;
            }
            child_envs.entry(env).or_default().push(target);
            if !valid_environment_name(env) {
                checks.push(fail(
                    format!("Secret binding '{target}'"),
                    format!("The child environment variable name '{env}' must use letters, digits, and underscores and cannot start with a digit."),
                ));
            }
            if secret.env.is_some() && env.trim().is_empty() {
                checks.push(fail(
                    format!("Secret binding '{target}' env"),
                    "'env' must not be empty when set.".to_owned(),
                ));
            }
        }
        if secret.placeholder.as_deref().is_some_and(|placeholder| {
            placeholder.trim().is_empty() || placeholder.contains(['\r', '\n'])
        }) {
            checks.push(fail(
                format!("Secret binding '{target}' placeholder"),
                "'placeholder' must not be empty or contain a line break.".to_owned(),
            ));
        }
        if let Some(placeholder) = secret.placeholder.as_deref() {
            placeholders.entry(placeholder).or_default().push(target);
        }
        let source = secret.from.as_deref().unwrap_or(target);
        if source.trim().is_empty() {
            checks.push(fail(
                format!("Secret binding '{target}'"),
                "'from' must not be empty when set.".to_owned(),
            ));
        }
        if let Some(vault) = crate::models::agent::SecretSource::parse(source).vault {
            let name = crate::models::agent::SecretSource::parse(source).name;
            if crate::utils::validation::validate_project_identifier(vault, false).is_err()
                || crate::utils::validation::validate_secret_name(name).is_err()
            {
                checks.push(fail(
                    format!("Secret binding '{target}'"),
                    format!("'from' is '{source}', but must be NAME or vault/NAME."),
                ));
            }
        }
        bindings
            .entry(profile.resolved_source(target, secret))
            .or_default()
            .push((target, env_names));

        if secret.hosts.is_empty() && secret.rules.is_empty() {
            checks.push(fail(
                format!("Secret '{target}' hosts"),
                "At least one destination host is required for credential injection.".to_owned(),
            ));
        }
        let mut seen_hosts = HashSet::new();
        for host in &secret.hosts {
            if let Err(reason) = validate_host(host, false) {
                checks.push(fail(format!("Secret '{target}' host"), reason));
            } else if !seen_hosts.insert(normalize_host(host)) {
                checks.push(warn(
                    format!("Secret '{target}' host"),
                    format!("Duplicate destination host '{host}'."),
                ));
            }
        }
        for (index, rule) in secret.rules.iter().enumerate() {
            validate_http_rule(target, index, rule, &mut checks);
        }
        lint_http_rules(target, &secret.rules, &mut checks);
        if let Some(header) = &secret.header {
            if HeaderName::from_bytes(header.as_bytes()).is_err() {
                checks.push(fail(
                    format!("Secret '{target}' header"),
                    format!("'{header}' is not a valid HTTP header name."),
                ));
            }
        }
        if secret
            .value_template
            .as_deref()
            .is_some_and(|template| !template.contains("{value}"))
        {
            checks.push(fail(
                format!("Binding '{target}' value_template"),
                "Must contain '{value}' so the proxy can inject the credential.".to_owned(),
            ));
        }
    }
    // Local placeholders contain a string `env`, or the binding's name when
    // `env` is a list, so these two bindings would share one.
    for (target, secret) in &profile.secrets.bindings {
        let Some(AgentBindingEnv::Name(env)) = &secret.env else {
            continue;
        };
        let Some(AgentBindingEnv::Names(names)) = profile
            .secrets
            .bindings
            .get(env)
            .and_then(|other| other.env.as_ref())
        else {
            continue;
        };
        // Already reported as a shared variable when the list has it too.
        if !names.contains(env) {
            checks.push(fail(
                format!("Secret binding '{target}' env"),
                format!("'env' can't be '{env}', the name of a binding whose 'env' is a list. Rename binding '{env}'."),
            ));
        }
    }
    for (source, mut targets) in bindings {
        if targets.len() > 1 {
            targets.sort();
            let (targets, env_names): (Vec<_>, Vec<_>) = targets.into_iter().unzip();
            checks.push(fail(
                "Secret bindings",
                format!(
                    "Source secret '{}' is bound to more than one child variable: {}. To expose it under several names, use one binding with env = {:?}.",
                    source.name,
                    targets.join(", "),
                    env_names.concat()
                ),
            ));
        }
    }
    for (env, targets) in child_envs {
        if targets.len() > 1 {
            checks.push(fail(
                "Secret bindings",
                format!(
                    "Child environment variable '{env}' is used by more than one binding: {}.",
                    targets.join(", ")
                ),
            ));
        }
    }
    for (placeholder, targets) in placeholders {
        if targets.len() > 1 {
            checks.push(fail(
                "Secret bindings",
                format!(
                    "Placeholder '{placeholder}' is used by more than one binding: {}.",
                    targets.join(", ")
                ),
            ));
        }
    }

    let mut seen_egress = HashSet::new();
    for host in profile.egress_hosts.as_deref().unwrap_or_default() {
        if let Err(reason) = validate_host(host, true) {
            checks.push(fail("Egress host", reason));
        } else if host == "*" {
            checks.push(warn(
                "Egress host",
                "'*' allows non-credential traffic to every destination.".to_owned(),
            ));
        } else if !seen_egress.insert(normalize_host(host)) {
            checks.push(warn(
                "Egress host",
                format!("Duplicate egress host '{host}'."),
            ));
        }
    }

    let mut seen_denied = HashSet::new();
    for host in profile.deny_hosts.as_deref().unwrap_or_default() {
        if let Err(reason) = validate_host(host, true) {
            checks.push(fail("Denied host", reason));
        } else if host == "*" {
            checks.push(warn(
                "Denied host",
                "'*' blocks every destination, including configured secret hosts.".to_owned(),
            ));
        } else if !seen_denied.insert(normalize_host(host)) {
            checks.push(warn(
                "Denied host",
                format!("Duplicate denied host '{host}'."),
            ));
        }
    }

    let mut seen_mcp_endpoints = HashSet::new();
    for (name, server) in &profile.mcp_servers {
        validate_mcp_server(name, server, &profile, &mut seen_mcp_endpoints, &mut checks);
    }
    if !profile.mcp_servers.is_empty() {
        let mut servers = profile
            .mcp_servers
            .iter()
            .map(|(name, server)| {
                format!(
                    "{name} ({} allowed, {} denied)",
                    server.allow_tools.len(),
                    server.deny_tools.len()
                )
            })
            .collect::<Vec<_>>();
        servers.sort();
        checks.push(ok(
            "MCP policy",
            format!("Configured servers: {}.", servers.join(", ")),
        ));
    }

    for (kind, paths) in [
        ("read", &profile.filesystem.deny_read),
        ("write", &profile.filesystem.deny_write),
    ] {
        let mut seen_paths = HashSet::new();
        for path in paths {
            if !valid_filesystem_path(path) {
                checks.push(fail(
                    format!("Denied filesystem {kind}"),
                    format!("'{path}' must be a non-empty path without newlines."),
                ));
            } else if let Err(error) =
                crate::handlers::run::fs_rules::parse_fs_rule(path, Path::new("/"))
            {
                checks.push(fail(format!("Denied filesystem {kind}"), error));
            } else if !seen_paths.insert(path.trim().to_owned()) {
                checks.push(warn(
                    format!("Denied filesystem {kind}"),
                    format!("Duplicate denied path '{path}'."),
                ));
            }
        }
    }

    if !uses_live_pattern_matching(profile)
        && profile
            .filesystem
            .deny_read
            .iter()
            .chain(&profile.filesystem.deny_write)
            .any(|path| crate::handlers::run::fs_rules::is_pattern_entry(path))
    {
        checks.push(warn(
            "Filesystem patterns",
            "Glob/regex entries are expanded when the run starts on this backend; files created during the run are not covered.".to_owned(),
        ));
    }

    if !checks.iter().any(|check| check.status == Status::Fail) {
        checks.push(ok(
            "Profile policy",
            format!(
                "{} binding(s), {} MCP server(s), {} egress host rule(s), {} denied host rule(s), and {} filesystem deny rule(s) are valid.",
                profile.secrets.bindings.len() + profile.personal_credentials.len(),
                profile.mcp_servers.len(),
                profile.egress_hosts.as_ref().map_or(0, Vec::len),
                profile.deny_hosts.as_ref().map_or(0, Vec::len),
                profile.filesystem.deny_read.len() + profile.filesystem.deny_write.len()
            ),
        ));
    }
    checks
}

fn validate_hook_capabilities(profile: &AgentProfile) -> Vec<Check> {
    let unsupported = profile
        .allow_hooks
        .iter()
        .filter(|hook| !matches!(hook.as_str(), "dependency_check" | "secret_scan"))
        .collect::<Vec<_>>();
    if !unsupported.is_empty() {
        return unsupported
            .into_iter()
            .map(|hook| {
                fail(
                    "Hook capability",
                    format!("Unsupported hook capability '{hook}'."),
                )
            })
            .collect();
    }
    let docker = profile.sandbox.backend == crate::models::agent::SandboxBackend::Docker;
    let runs_confined =
        |hook: &String| hook == "secret_scan" || (docker && hook == "dependency_check");
    if profile.allow_hooks.iter().any(runs_confined) {
        if let Some(reason) = crate::handlers::run::scan_sandbox::unavailable_reason() {
            return vec![fail("Hook capability", format!("{reason}."))];
        }
    }
    vec![ok(
        "Hook capabilities",
        if profile.allow_hooks.is_empty() {
            "No authenticated API hooks enabled.".to_owned()
        } else {
            format!("Enabled: {}.", profile.allow_hooks.join(", "))
        },
    )]
}

/// Which credential-looking variables from `inherited` (this shell's
/// environment) a native run would pass to the agent. `agent run`
/// only counts them; this is where they are listed by name.
fn inherited_env_exposure(
    profile: &AgentProfile,
    inherited: impl IntoIterator<Item = (String, String)>,
) -> Vec<Check> {
    if profile.sandbox.backend == crate::models::agent::SandboxBackend::Docker {
        return Vec::new();
    }
    let names = env_check::credential_looking_inherited_env(profile, inherited)
        .into_iter()
        .map(|(name, _)| name)
        .collect::<Vec<_>>();
    let check = if names.is_empty() {
        ok(
            "Inherited env",
            "No credential-looking variables inherited from your shell.".to_owned(),
        )
    } else {
        warn(
            "Inherited env",
            format!(
                "Visible to the agent: {}. Blank one with `NAME = \"\"` in [config_env], or use the Docker backend for a clean environment.",
                names.join(", ")
            ),
        )
    };
    vec![check]
}

/// `[config_env]` names must be valid, unowned by the sandbox and unused by a
/// binding. Values that look sensitive only warn here: `agent run`
/// asks before passing them (see `env_check::confirm_config_env`).
fn validate_config_env(profile: &AgentProfile) -> Vec<Check> {
    if profile.config_env.is_empty() {
        return Vec::new();
    }
    let mut checks = Vec::new();
    let mut total_bytes = 0;
    for (name, value) in &profile.config_env {
        let value = value.value();
        let entry_bytes = env_check::config_env_entry_bytes(name, &value);
        total_bytes += entry_bytes;
        if value.contains('\0') {
            checks.push(fail(
                "Config env",
                format!("[config_env] {name} contains a NUL byte, which an environment variable can't hold."),
            ));
        }
        if entry_bytes > env_check::MAX_CONFIG_ENV_ENTRY_BYTES {
            checks.push(fail(
                "Config env",
                format!(
                    "[config_env] {name} is {entry_bytes} bytes; the limit is {} bytes per variable. Keep large content in a file in the workspace.",
                    env_check::MAX_CONFIG_ENV_ENTRY_BYTES
                ),
            ));
        }
        if !valid_environment_name(name) {
            checks.push(fail(
                "Config env",
                format!("[config_env] {name} is not a valid environment variable name."),
            ));
        } else if let Some(reason) = env_check::reserved_env_reason(name) {
            checks.push(fail("Config env", format!("[config_env] {name} {reason}.")));
        } else if let Some(binding) = env_check::conflicting_binding(profile, name) {
            checks.push(fail(
                "Config env",
                format!("[config_env] {name} is already provided by {binding}; remove it from [config_env]."),
            ));
        }
    }
    if total_bytes > env_check::MAX_CONFIG_ENV_TOTAL_BYTES {
        checks.push(fail(
            "Config env",
            format!(
                "[config_env] totals {total_bytes} bytes; the limit is {} bytes.",
                env_check::MAX_CONFIG_ENV_TOTAL_BYTES
            ),
        ));
    }
    for (name, reason) in env_check::flagged_config_env(profile) {
        checks.push(warn(
            "Config env",
            format!(
                "[config_env] {name}: {reason}. {}",
                env_check::NOT_SENSITIVE_HINT
            ),
        ));
    }
    if checks.is_empty() {
        checks.push(ok(
            "Config env",
            format!(
                "{} plaintext variable(s): {}.",
                profile.config_env.len(),
                profile
                    .config_env
                    .keys()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        ));
    }
    checks
}

fn valid_filesystem_path(path: &str) -> bool {
    !path.is_empty() && path == path.trim() && !path.contains(['\r', '\n'])
}

/// Only the native macOS backend (Seatbelt) matches filesystem patterns as
/// files are accessed; every other backend expands them once at launch.
pub(crate) fn uses_live_pattern_matching(profile: &AgentProfile) -> bool {
    cfg!(target_os = "macos")
        && profile.sandbox.backend == crate::models::agent::SandboxBackend::Native
}

fn validate_http_rule(target: &str, index: usize, rule: &AgentHttpRule, checks: &mut Vec<Check>) {
    let label = format!("Secret '{target}' rule {}", index + 1);
    if rule.hosts.is_empty() {
        checks.push(fail(
            format!("{label} hosts"),
            "At least one host is required.".to_owned(),
        ));
    }
    if rule.methods.is_empty() {
        checks.push(fail(
            format!("{label} methods"),
            "At least one HTTP method is required.".to_owned(),
        ));
    }
    if rule.paths.is_empty() {
        checks.push(fail(
            format!("{label} paths"),
            "At least one path pattern is required.".to_owned(),
        ));
    }
    for host in &rule.hosts {
        if let Err(reason) = validate_host(host, false) {
            checks.push(fail(format!("{label} host"), reason));
        }
    }
    for method in &rule.methods {
        if !valid_http_method(method) {
            checks.push(fail(
                format!("{label} method"),
                format!("'{method}' is not a supported HTTP method."),
            ));
        }
    }
    for path in &rule.paths {
        if let Err(reason) = validate_path_pattern(path) {
            checks.push(fail(format!("{label} path"), reason));
        }
    }
    validate_field_conditions(&label, "body", &rule.body, checks);
    validate_allow_fields(
        &label,
        "body",
        rule.effect.clone(),
        rule.allow_fields.as_deref(),
        checks,
    );
    if rule.effect == AgentHttpRuleEffect::Deny && !rule.body.is_empty() {
        checks.push(warn(
            label,
            "Deny rules with body conditions are best-effort: an agent may reach the same result with a different body. Prefer allow rules with conditions.".to_owned(),
        ));
    }
}

fn validate_mcp_server(
    name: &str,
    server: &AgentMcpServer,
    profile: &AgentProfile,
    seen_endpoints: &mut HashSet<String>,
    checks: &mut Vec<Check>,
) {
    let label = format!("MCP server '{name}'");
    match server.transport() {
        Some(AgentMcpTransport::Http(url)) => validate_mcp_url(&label, url, seen_endpoints, checks),
        Some(AgentMcpTransport::Stdio(command)) => {
            validate_stdio_mcp_server(&label, command, server, profile, checks)
        }
        None if server.url.is_some() => checks.push(fail(
            label.clone(),
            "Set either 'url' (HTTP) or 'command' (stdio), not both.".to_owned(),
        )),
        None => checks.push(fail(
            label.clone(),
            "Set 'url' for an HTTP server or 'command' for a stdio server.".to_owned(),
        )),
    }
    if let Some(binding) = &server.binding {
        if !profile.secrets.bindings.contains_key(binding)
            && !profile.personal_credentials.contains_key(binding)
        {
            checks.push(fail(
                format!("{label} binding"),
                format!(
                    "Binding '{binding}' is not declared in [secrets] or [personal_credentials]."
                ),
            ));
        }
    }
    if let Some(header) = &server.header {
        if HeaderName::from_bytes(header.as_bytes()).is_err() {
            checks.push(fail(
                format!("{label} header"),
                format!("'{header}' is not a valid HTTP header name."),
            ));
        }
    }
    if let Some(template) = &server.value_template {
        if !template.contains("{value}") {
            checks.push(fail(
                format!("{label} value_template"),
                "Must contain '{value}' so the proxy can inject the credential.".to_owned(),
            ));
        }
    }
    validate_mcp_server_tool_rules(&label, server, checks);
}

/// A stdio server's command, its `env` and the HTTP-only fields it can't use.
fn validate_stdio_mcp_server(
    label: &str,
    command: &str,
    server: &AgentMcpServer,
    profile: &AgentProfile,
    checks: &mut Vec<Check>,
) {
    if command.trim().is_empty() {
        checks.push(fail(
            format!("{label} command"),
            "Must name the program that starts the server.".to_owned(),
        ));
    }
    for (field, set) in [
        ("binding", server.binding.is_some()),
        ("header", server.header.is_some()),
        ("value_template", server.value_template.is_some()),
    ] {
        if set {
            checks.push(fail(
                format!("{label} {field}"),
                format!("'{field}' applies to HTTP servers only; give a stdio server its credential through 'env' with {{ binding = \"NAME\" }}."),
            ));
        }
    }
    if let Some(cwd) = &server.cwd {
        let path = std::path::Path::new(cwd);
        if path.is_absolute()
            || path
                .components()
                .any(|part| part == std::path::Component::ParentDir)
        {
            checks.push(fail(
                format!("{label} cwd"),
                "Must be a path inside the run's working directory, without '..'.".to_owned(),
            ));
        }
    }
    for (name, value) in &server.env {
        if !valid_environment_name(name) {
            checks.push(fail(
                format!("{label} env"),
                format!("{name} is not a valid environment variable name."),
            ));
        } else if let Some(reason) = env_check::reserved_env_reason(name) {
            checks.push(fail(format!("{label} env"), format!("{name} {reason}.")));
        }
        match value {
            AgentMcpEnvValue::Binding(AgentMcpEnvBinding { binding }) => {
                if profile.personal_credentials.contains_key(binding) {
                    checks.push(fail(
                        format!("{label} env"),
                        format!("{name}: '{binding}' is a personal credential, which only remote sessions resolve; stdio servers run locally, so bind a [secrets] entry."),
                    ));
                } else if !profile.secrets.bindings.contains_key(binding) {
                    checks.push(fail(
                        format!("{label} env"),
                        format!("{name}: binding '{binding}' is not declared in [secrets]."),
                    ));
                }
            }
            AgentMcpEnvValue::Plain(value) => {
                if value.to_string().contains('\0') {
                    checks.push(fail(
                        format!("{label} env"),
                        format!(
                            "{name} contains a NUL byte, which an environment variable can't hold."
                        ),
                    ));
                }
            }
        }
    }
}

fn validate_mcp_url(
    label: &str,
    url: &str,
    seen_endpoints: &mut HashSet<String>,
    checks: &mut Vec<Check>,
) {
    match reqwest::Url::parse(url) {
        Ok(url)
            if matches!(url.scheme(), "http" | "https")
                && url.host_str().is_some()
                && url.fragment().is_none()
                && url.username().is_empty()
                && url.password().is_none() =>
        {
            if url.path().is_empty() {
                checks.push(fail(
                    format!("{label} url"),
                    "The URL must include an MCP endpoint path.".to_owned(),
                ));
            }
            if url.host_str() == Some(STDIO_MCP_HOST) {
                checks.push(fail(
                    format!("{label} url"),
                    format!("{STDIO_MCP_HOST} is reserved for stdio servers."),
                ));
            }
            let endpoint = url.to_string();
            if !seen_endpoints.insert(endpoint) {
                checks.push(warn(
                    label.to_owned(),
                    "Duplicates another configured MCP server endpoint.".to_owned(),
                ));
            }
        }
        _ => checks.push(fail(
            format!("{label} url"),
            "Must be an absolute http:// or https:// URL with a host and no userinfo or fragment."
                .to_owned(),
        )),
    }
}

fn validate_mcp_server_tool_rules(label: &str, server: &AgentMcpServer, checks: &mut Vec<Check>) {
    let label = label.to_owned();
    validate_mcp_server_tools(&label, "allow_tools", &server.allow_tools, checks);
    validate_mcp_server_tools(&label, "deny_tools", &server.deny_tools, checks);
    for (index, rule) in server.tool_rules.iter().enumerate() {
        let rule_label = format!("{label} tool rule {}", index + 1);
        if rule.tools.is_empty() {
            checks.push(fail(
                rule_label.clone(),
                "Must name at least one tool in 'tools'.".to_owned(),
            ));
        }
        validate_mcp_server_tools(&rule_label, "tools", &rule.tools, checks);
        validate_field_conditions(&rule_label, "arguments", &rule.arguments, checks);
        validate_allow_fields(
            &rule_label,
            "arguments",
            rule.effect.clone(),
            rule.allow_fields.as_deref(),
            checks,
        );
        if rule.effect == AgentHttpRuleEffect::Deny && !rule.arguments.is_empty() {
            checks.push(warn(
                rule_label,
                "Deny rules with argument conditions are best-effort: an agent may reach the same result with other arguments. Prefer allow rules with conditions.".to_owned(),
            ));
        }
    }
    for (rule, tool) in server.shadowed_tool_conditions() {
        checks.push(warn(
            format!("{label} tool rule {rule}"),
            shadowed_condition_message(&tool),
        ));
    }
}

/// Shared with `agent mcp` so every command explains a shadowed rule alike.
pub(crate) fn shadowed_condition_message(tool: &str) -> String {
    format!(
        "Argument conditions for '{tool}' have no effect: allow_tools or a tool rule without arguments already allows every call. Remove '{tool}' from those to enforce the conditions."
    )
}

fn validate_allow_fields(
    label: &str,
    prefix: &str,
    effect: AgentHttpRuleEffect,
    allow_fields: Option<&[String]>,
    checks: &mut Vec<Check>,
) {
    let Some(fields) = allow_fields else { return };
    if effect == AgentHttpRuleEffect::Deny {
        checks.push(fail(
            format!("{label} allow_fields"),
            "'allow_fields' applies to allow rules only; a deny rule cannot limit which fields a request has.".to_owned(),
        ));
    }
    for field in fields {
        if field.split('.').any(|segment| segment.trim().is_empty()) {
            checks.push(fail(
                format!("{label} allow_fields {prefix}.{field}"),
                "Field paths are dot-separated object keys and cannot have empty segments."
                    .to_owned(),
            ));
        }
    }
}

/// Largest integer every JSON parser represents exactly as an f64.
const MAX_EXACT_NUMBER: f64 = 9_007_199_254_740_992.0;

fn validate_field_conditions(
    label: &str,
    prefix: &str,
    conditions: &BTreeMap<String, AgentFieldCondition>,
    checks: &mut Vec<Check>,
) {
    let exact = |number: f64| number.is_finite() && number.abs() <= MAX_EXACT_NUMBER;
    let scalar_kind = |scalar: &AgentScalar| match scalar {
        AgentScalar::Bool(_) => "bool",
        AgentScalar::Integer(_) | AgentScalar::Float(_) => "number",
        AgentScalar::String(_) => "string",
    };
    let scalar_exact = |scalar: &AgentScalar| match scalar {
        AgentScalar::Integer(number) => exact(*number as f64),
        AgentScalar::Float(number) => exact(*number),
        AgentScalar::Bool(_) | AgentScalar::String(_) => true,
    };
    for (path, condition) in conditions {
        let field_label = format!("{label} {prefix}.{path}");
        if path.split('.').any(|segment| segment.trim().is_empty()) {
            checks.push(fail(
                field_label.clone(),
                "Field paths are dot-separated object keys and cannot have empty segments."
                    .to_owned(),
            ));
        }
        let problem = match condition {
            AgentFieldCondition::Equals(scalar) => {
                (!scalar_exact(scalar)).then_some("Numbers must be within ±2^53.")
            }
            AgentFieldCondition::OneOf(list) if list.is_empty() => {
                Some("A list must contain at least one value.")
            }
            AgentFieldCondition::OneOf(list)
                if list
                    .iter()
                    .any(|scalar| scalar_kind(scalar) != scalar_kind(&list[0])) =>
            {
                Some("A list must contain values of one type.")
            }
            AgentFieldCondition::OneOf(list) => {
                (!list.iter().all(scalar_exact)).then_some("Numbers must be within ±2^53.")
            }
            AgentFieldCondition::Range(range) => match (range.min, range.max) {
                (None, None) => Some("A range needs 'min', 'max', or both."),
                (Some(min), Some(max)) if min > max => {
                    Some("'min' is greater than 'max', so the condition never holds.")
                }
                (min, max) if !min.into_iter().chain(max).all(exact) => {
                    Some("Numbers must be within ±2^53.")
                }
                _ => None,
            },
            AgentFieldCondition::Absent(absent) => (!absent.absent).then_some(
                "Only 'absent = true' is supported; every other condition already requires the field.",
            ),
        };
        if let Some(problem) = problem {
            checks.push(fail(field_label, problem.to_owned()));
        }
    }
}

fn validate_mcp_server_tools(label: &str, field: &str, tools: &[String], checks: &mut Vec<Check>) {
    let mut seen = HashSet::new();
    for tool in tools {
        if tool.trim().is_empty() || tool.contains(['\r', '\n']) {
            checks.push(fail(
                format!("{label} {field}"),
                "Tool names must be non-empty and cannot contain line breaks.".to_owned(),
            ));
        } else if tool != "*" && tool.contains(['*', '?']) {
            checks.push(fail(
                format!("{label} {field}"),
                format!("Invalid wildcard in tool '{tool}'; only '*' is supported."),
            ));
        } else if !seen.insert(tool) {
            checks.push(warn(
                format!("{label} {field}"),
                format!("Duplicate tool '{tool}'."),
            ));
        }
    }
}

/// Emits only conservative warnings: every reported rule relationship is
/// statically certain, while more complex wildcard overlap is left to review.
fn lint_http_rules(target: &str, rules: &[AgentHttpRule], checks: &mut Vec<Check>) {
    let mut seen = HashSet::new();
    for (index, rule) in rules.iter().enumerate() {
        let label = format!("Secret '{target}' rule {}", index + 1);
        if !seen.insert(rule_fingerprint(rule)) {
            checks.push(warn(
                label.clone(),
                "Duplicates an earlier HTTP action rule.".to_owned(),
            ));
        }
        if rule.paths.iter().any(|path| path == "*") {
            checks.push(warn(
                format!("{label} path"),
                "'*' matches every URL path; review this broad rule carefully.".to_owned(),
            ));
        }
        if rule.effect == AgentHttpRuleEffect::Allow
            && rules.iter().any(|deny| rule_is_fully_denied(rule, deny))
        {
            checks.push(warn(
                label.clone(),
                "Is fully shadowed by a deny rule and can never inject a credential.".to_owned(),
            ));
        }
        if rule.effect == AgentHttpRuleEffect::Allow
            && rule.has_conditions()
            && rules.iter().any(|other| {
                other.effect == AgentHttpRuleEffect::Allow
                    && !other.has_conditions()
                    && rule_covers(other, rule)
            })
        {
            checks.push(warn(
                label,
                "Body conditions have no effect: an allow rule without 'body' already allows these hosts, methods and paths.".to_owned(),
            ));
        }
    }
}

fn rule_fingerprint(rule: &AgentHttpRule) -> String {
    let mut hosts = rule
        .hosts
        .iter()
        .map(|host| host.trim().trim_end_matches('.').to_ascii_lowercase())
        .collect::<Vec<_>>();
    let mut methods = rule
        .methods
        .iter()
        .map(|method| method.trim().to_ascii_uppercase())
        .collect::<Vec<_>>();
    let mut paths = rule.paths.clone();
    hosts.sort();
    methods.sort();
    paths.sort();
    format!(
        "{:?}|{}|{}|{}|{:?}",
        rule.effect,
        hosts.join(","),
        methods.join(","),
        paths.join(","),
        rule.body
    )
}

/// A deny with body conditions blocks only some requests, so it never fully
/// shadows an allow.
fn rule_is_fully_denied(allow: &AgentHttpRule, deny: &AgentHttpRule) -> bool {
    deny.effect == AgentHttpRuleEffect::Deny && !deny.has_conditions() && rule_covers(deny, allow)
}

/// Whether `broad` matches every host, method and path that `narrow` does.
fn rule_covers(broad: &AgentHttpRule, narrow: &AgentHttpRule) -> bool {
    let (deny, allow) = (broad, narrow);
    allow.hosts.iter().all(|host| {
        deny.hosts
            .iter()
            .any(|denied| host_pattern_covers(denied, host))
    }) && allow.methods.iter().all(|method| {
        deny.methods
            .iter()
            .any(|denied| denied.eq_ignore_ascii_case(method))
    }) && allow.paths.iter().all(|path| {
        deny.paths
            .iter()
            .any(|denied| denied == "*" || denied == path)
    })
}

fn host_pattern_covers(denied: &str, allowed: &str) -> bool {
    let denied = normalize_host(denied);
    let allowed = normalize_host(allowed);
    if denied == allowed {
        return true;
    }
    let Some(denied_suffix) = denied.strip_prefix("*.") else {
        return false;
    };
    match allowed.strip_prefix("*.") {
        Some(allowed_suffix) => {
            allowed_suffix != denied_suffix
                && allowed_suffix.ends_with(&format!(".{denied_suffix}"))
        }
        None => allowed != denied_suffix && allowed.ends_with(&format!(".{denied_suffix}")),
    }
}

fn valid_http_method(method: &str) -> bool {
    !method.is_empty() && hyper::Method::from_bytes(method.as_bytes()).is_ok()
}

fn validate_path_pattern(path: &str) -> std::result::Result<(), String> {
    if path.is_empty()
        || path.trim() != path
        || path.chars().any(char::is_whitespace)
        || path.contains(['?', '#', '\r', '\n'])
    {
        return Err(
            "Use a non-empty URL path pattern without whitespace, query, or fragment.".to_owned(),
        );
    }
    if path != "*" && !path.starts_with('/') {
        return Err("Use '*' or a path pattern beginning with '/'.".to_owned());
    }
    if path.contains('\\') || !has_valid_percent_encoding(path) {
        return Err(
            "Path patterns cannot contain backslashes or malformed percent escapes.".to_owned(),
        );
    }
    Ok(())
}

fn has_valid_percent_encoding(value: &str) -> bool {
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len()
                || !bytes[index + 1].is_ascii_hexdigit()
                || !bytes[index + 2].is_ascii_hexdigit()
            {
                return false;
            }
            index += 3;
        } else {
            index += 1;
        }
    }
    true
}

fn validate_host(host: &str, allow_all: bool) -> std::result::Result<(), String> {
    if host.trim() != host || host.is_empty() {
        return Err(format!(
            "'{host}' must be a non-empty host without whitespace."
        ));
    }
    if host == "*" {
        return allow_all.then_some(()).ok_or_else(|| {
            "'*' is allowed only in egress_hosts or deny_hosts, never for a secret.".to_owned()
        });
    }
    if host.parse::<IpAddr>().is_ok() {
        return Ok(());
    }
    let host = host.trim_end_matches('.');
    let host = host.strip_prefix("*.").unwrap_or(host);
    if host.is_empty() || host.contains(['/', ':', '@']) {
        return Err(
            "Use a hostname, '*.example.com' or an IP address, without a URL, port, path, or brackets."
                .to_owned(),
        );
    }
    if host.split('.').all(valid_host_label) {
        Ok(())
    } else {
        Err("Use a hostname or '*.example.com'.".to_owned())
    }
}

fn valid_host_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

fn valid_environment_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    matches!(bytes.next(), Some(byte) if byte.is_ascii_alphabetic() || byte == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn source_label(source: AgentProfileSource) -> &'static str {
    match source {
        AgentProfileSource::Global => "global",
        AgentProfileSource::Directory => "directory",
        AgentProfileSource::Auto => "global or directory",
    }
}

fn overall_status(checks: &[Check]) -> Status {
    if checks.iter().any(|check| check.status == Status::Fail) {
        Status::Fail
    } else if checks.iter().any(|check| check.status == Status::Warn) {
        Status::Warn
    } else {
        Status::Ok
    }
}

fn ok(name: impl Into<String>, message: String) -> Check {
    Check {
        name: name.into(),
        status: Status::Ok,
        message,
    }
}

fn warn(name: impl Into<String>, message: String) -> Check {
    Check {
        name: name.into(),
        status: Status::Warn,
        message,
    }
}

fn fail(name: impl Into<String>, message: String) -> Check {
    Check {
        name: name.into(),
        status: Status::Fail,
        message,
    }
}

/// A `docker run --memory` value: a positive number optionally suffixed
/// with a case-insensitive `b`/`k`/`m`/`g` unit (Docker's own accepted
/// format). Not an exhaustive re-implementation of Docker's own parser —
/// just enough to catch an obviously malformed value before it reaches
/// `docker run` and fails there instead.
fn valid_docker_memory_value(value: &str) -> bool {
    let value = value.trim();
    let number_part = match value.chars().last() {
        Some(suffix) if suffix.is_ascii_alphabetic() => {
            if !matches!(suffix.to_ascii_lowercase(), 'b' | 'k' | 'm' | 'g') {
                return false;
            }
            &value[..value.len() - 1]
        }
        _ => value,
    };
    number_part.parse::<f64>().is_ok_and(|number| number > 0.0)
}

/// A `docker run --cpus` value: a positive decimal number.
fn valid_docker_cpus_value(value: &str) -> bool {
    value.trim().parse::<f64>().is_ok_and(|number| number > 0.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unsupported_hook_capabilities_in_validate_and_run() {
        let profile = AgentProfile {
            file: None,
            egress_hosts: None,
            allow_network_listeners: false,
            deny_hosts: None,
            filesystem: Default::default(),
            sandbox: Default::default(),
            workspace: Default::default(),
            mcp_servers: HashMap::new(),
            secrets: HashMap::new().into(),
            personal_credentials: HashMap::new(),
            policy_tests: Vec::new(),
            allow_hooks: vec!["anything_else".to_owned()],
            config_env: Default::default(),
        };

        assert!(validate_hook_capabilities(&profile)
            .iter()
            .any(|check| check.status == Status::Fail));
        assert!(ensure_profile_is_valid_for_run(&profile)
            .unwrap_err()
            .to_string()
            .contains("Unsupported hook capability 'anything_else'"));
    }

    #[test]
    fn secret_scan_is_a_known_hook() {
        let profile = AgentProfile {
            file: None,
            egress_hosts: None,
            allow_network_listeners: false,
            deny_hosts: None,
            filesystem: Default::default(),
            sandbox: Default::default(),
            workspace: Default::default(),
            mcp_servers: HashMap::new(),
            secrets: HashMap::new().into(),
            personal_credentials: HashMap::new(),
            policy_tests: Vec::new(),
            allow_hooks: vec!["dependency_check".to_owned(), "secret_scan".to_owned()],
            config_env: Default::default(),
        };

        let checks = validate_hook_capabilities(&profile);

        let confinable = crate::handlers::run::scan_sandbox::unavailable_reason().is_none();
        assert_eq!(
            checks.iter().all(|check| check.status != Status::Fail),
            confinable
        );
    }

    /// On Linux, a native profile with `allow_network_listeners` is told Unix sockets stay
    /// blocked; a Docker-backend profile (and every profile elsewhere) isn't.
    #[test]
    fn listeners_get_the_unix_socket_note_only_for_native_linux_runs() {
        let mut profile: AgentProfile = toml::from_str("allow_network_listeners = true").unwrap();
        let note = |profile: &AgentProfile| {
            validate_runtime_requirements(profile)
                .into_iter()
                .find(|check| check.name == "Network listeners")
        };
        if cfg!(target_os = "linux") {
            let check = note(&profile).expect("note for a native Linux profile");
            assert!(check.status == Status::Warn);
            assert_eq!(check.message, LINUX_UNIX_SOCKET_NOTE);
        } else {
            assert!(note(&profile).is_none());
        }
        profile.sandbox.backend = crate::models::agent::SandboxBackend::Docker;
        assert!(note(&profile).is_none());
        profile.sandbox.backend = crate::models::agent::SandboxBackend::Native;
        profile.allow_network_listeners = false;
        assert!(note(&profile).is_none());
    }

    #[test]
    fn docker_backend_profile_gets_a_docker_runtime_check_not_native_ones() {
        // A Docker-backend profile never touches Seatbelt/systemd-run/
        // bubblewrap, so it must not be reported as unsupported on a
        // platform where only those native mechanisms are unavailable
        // (e.g. Windows) — it should get a Docker-specific check instead.
        let mut profile = AgentProfile {
            file: None,
            egress_hosts: None,
            allow_network_listeners: false,
            deny_hosts: None,
            filesystem: Default::default(),
            sandbox: Default::default(),
            workspace: Default::default(),
            mcp_servers: HashMap::new(),
            secrets: HashMap::new().into(),
            personal_credentials: HashMap::new(),
            policy_tests: Vec::new(),
            allow_hooks: Vec::new(),
            config_env: Default::default(),
        };
        profile.sandbox.backend = crate::models::agent::SandboxBackend::Docker;

        let checks = validate_runtime_requirements(&profile);
        assert!(checks
            .iter()
            .any(|check| check.name == "Docker sandbox backend"));
        assert!(!checks
            .iter()
            .any(|check| check.name == "Network enforcement"));
        assert!(!checks
            .iter()
            .any(|check| check.name == "Filesystem enforcement"));
    }

    fn worktree_test_profile(backend: crate::models::agent::SandboxBackend) -> AgentProfile {
        let mut profile = AgentProfile {
            file: None,
            egress_hosts: None,
            allow_network_listeners: false,
            deny_hosts: None,
            filesystem: Default::default(),
            sandbox: Default::default(),
            workspace: Default::default(),
            mcp_servers: HashMap::new(),
            secrets: HashMap::new().into(),
            personal_credentials: HashMap::new(),
            policy_tests: Vec::new(),
            allow_hooks: Vec::new(),
            config_env: Default::default(),
        };
        profile.workspace.worktree = true;
        profile.sandbox.backend = backend;
        profile
    }

    #[test]
    fn worktree_is_accepted_with_the_native_backend() {
        let profile = worktree_test_profile(crate::models::agent::SandboxBackend::Native);
        assert!(!validate_profile(&profile)
            .iter()
            .any(|check| check.name == "Workspace worktree"));
    }

    #[test]
    fn worktree_with_the_docker_backend_is_rejected_only_on_windows() {
        let profile = worktree_test_profile(crate::models::agent::SandboxBackend::Docker);
        let rejected = validate_profile(&profile)
            .iter()
            .any(|check| check.status == Status::Fail && check.name == "Workspace worktree");
        assert_eq!(rejected, cfg!(windows));
    }

    #[test]
    fn rejects_sandbox_image_and_dockerfile_set_together() {
        let mut profile = AgentProfile {
            file: None,
            egress_hosts: None,
            allow_network_listeners: false,
            deny_hosts: None,
            filesystem: Default::default(),
            sandbox: Default::default(),
            workspace: Default::default(),
            mcp_servers: HashMap::new(),
            secrets: HashMap::new().into(),
            personal_credentials: HashMap::new(),
            policy_tests: Vec::new(),
            allow_hooks: Vec::new(),
            config_env: Default::default(),
        };
        profile.sandbox.image = Some("myorg/img:tag".to_owned());
        profile.sandbox.dockerfile = Some("./Cargo.toml".to_owned());

        assert!(validate_profile(&profile)
            .iter()
            .any(|check| check.status == Status::Fail
                && check.name == "Sandbox image"
                && check.message.contains("mutually exclusive")));
    }

    #[test]
    fn rejects_a_missing_sandbox_dockerfile() {
        let mut profile = AgentProfile {
            file: None,
            egress_hosts: None,
            allow_network_listeners: false,
            deny_hosts: None,
            filesystem: Default::default(),
            sandbox: Default::default(),
            workspace: Default::default(),
            mcp_servers: HashMap::new(),
            secrets: HashMap::new().into(),
            personal_credentials: HashMap::new(),
            policy_tests: Vec::new(),
            allow_hooks: Vec::new(),
            config_env: Default::default(),
        };
        profile.sandbox.dockerfile = Some("./does-not-exist.Dockerfile".to_owned());

        assert!(validate_local_files(&profile)
            .iter()
            .any(|check| check.status == Status::Fail && check.name == "Sandbox Dockerfile"));
        assert!(ensure_profile_is_valid(&profile).is_ok());
    }

    #[test]
    fn accepts_valid_docker_memory_and_cpu_values() {
        for value in ["2g", "512m", "1024k", "1", "1.5"] {
            assert!(
                valid_docker_memory_value(value),
                "expected '{value}' to be a valid memory value"
            );
        }
        for value in ["1", "1.5", "0.5", "4"] {
            assert!(
                valid_docker_cpus_value(value),
                "expected '{value}' to be a valid cpus value"
            );
        }
    }

    #[test]
    fn rejects_invalid_docker_memory_and_cpu_values() {
        for value in ["", "abc", "2x", "-1g", "0g"] {
            assert!(
                !valid_docker_memory_value(value),
                "expected '{value}' to be rejected as a memory value"
            );
        }
        for value in ["", "abc", "-1", "0"] {
            assert!(
                !valid_docker_cpus_value(value),
                "expected '{value}' to be rejected as a cpus value"
            );
        }
    }

    #[test]
    fn rejects_a_malformed_sandbox_memory_or_cpus_value() {
        let mut profile = AgentProfile {
            file: None,
            egress_hosts: None,
            allow_network_listeners: false,
            deny_hosts: None,
            filesystem: Default::default(),
            sandbox: Default::default(),
            workspace: Default::default(),
            mcp_servers: HashMap::new(),
            secrets: HashMap::new().into(),
            personal_credentials: HashMap::new(),
            policy_tests: Vec::new(),
            allow_hooks: Vec::new(),
            config_env: Default::default(),
        };
        profile.sandbox.memory = Some("not-a-memory-value".to_owned());
        profile.sandbox.cpus = Some("not-a-number".to_owned());
        profile.sandbox.isolated_paths = vec!["../outside".to_owned()];
        profile.workspace.extra_paths = vec![crate::models::agent::WorkspaceExtraPath::Path(
            "..".to_owned(),
        )];

        let checks = validate_profile(&profile);
        assert!(checks
            .iter()
            .any(|check| check.status == Status::Fail && check.name == "Sandbox memory limit"));
        assert!(checks
            .iter()
            .any(|check| check.status == Status::Fail && check.name == "Sandbox CPU limit"));
        assert!(checks
            .iter()
            .any(|check| check.status == Status::Fail && check.name == "Sandbox isolated path"));
        assert!(checks
            .iter()
            .any(|check| check.status == Status::Fail && check.name == "Workspace extra paths"));
    }

    #[test]
    fn accepts_exact_hosts_and_subdomain_wildcards() {
        assert!(validate_host("api.github.com", false).is_ok());
        assert!(validate_host("*.githubcopilot.com", false).is_ok());
        assert!(validate_host("127.0.0.1", false).is_ok());
        assert!(validate_host("192.168.1.50", true).is_ok());
        assert!(validate_host("192.168.1.0/24", true).is_err());
        assert!(validate_host("fd12:3456::1", false).is_ok());
        for bad in ["[fd12::1]", "[fd12::1]:443", "fd12::/16", "*.fd12::1"] {
            assert!(validate_host(bad, true).is_err(), "{bad}");
        }
    }

    #[test]
    fn remote_sessions_reject_ipv6_hosts() {
        let profile = |toml: &str| toml::from_str::<AgentProfile>(toml).unwrap();
        assert_eq!(
            remote_ipv6_host(&profile("deny_hosts = [\"10.0.0.5\", \"fd12::1\"]")),
            Some("fd12::1".to_owned())
        );
        assert_eq!(
            remote_ipv6_host(&profile(
                "[mcp_servers.dev]\nurl = \"http://[fd12::2]:8080/mcp\""
            )),
            Some("fd12::2".to_owned())
        );
        assert_eq!(
            remote_ipv6_host(&profile("egress_hosts = [\"10.0.0.5\", \"a.com\"]")),
            None
        );
    }

    #[test]
    fn rejects_unsafe_secret_host_rules() {
        assert!(validate_host("*", false).is_err());
        assert!(validate_host("https://api.example.com", false).is_err());
        assert!(validate_host("api.example.com:443", false).is_err());
    }

    #[test]
    fn rejects_malformed_http_action_rules() {
        let rule = AgentHttpRule {
            allow_fields: None,
            body: Default::default(),
            effect: crate::models::agent::AgentHttpRuleEffect::Allow,
            hosts: Vec::new(),
            methods: vec!["GET /".to_owned()],
            paths: vec!["repos?private=true".to_owned()],
        };
        let mut checks = Vec::new();
        validate_http_rule("TOKEN", 0, &rule, &mut checks);
        assert_eq!(
            checks
                .iter()
                .filter(|check| check.status == Status::Fail)
                .count(),
            3
        );
    }

    #[test]
    fn accepts_extension_http_methods() {
        assert!(valid_http_method("PROPFIND"));
        assert!(valid_http_method("custom-method"));
        assert!(!valid_http_method("GET /"));
    }

    #[test]
    fn lints_duplicate_broad_and_shadowed_http_rules() {
        let allow = AgentHttpRule {
            allow_fields: None,
            body: Default::default(),
            effect: AgentHttpRuleEffect::Allow,
            hosts: vec!["api.example.com".to_owned()],
            methods: vec!["GET".to_owned()],
            paths: vec!["/repos/*".to_owned()],
        };
        let deny = AgentHttpRule {
            allow_fields: None,
            body: Default::default(),
            effect: AgentHttpRuleEffect::Deny,
            hosts: vec!["api.example.com".to_owned()],
            methods: vec!["GET".to_owned()],
            paths: vec!["*".to_owned()],
        };
        let mut checks = Vec::new();
        lint_http_rules("TOKEN", &[allow, deny.clone(), deny], &mut checks);
        let messages = checks
            .iter()
            .map(|check| check.message.as_str())
            .collect::<Vec<_>>();
        assert!(messages.iter().any(|message| message.contains("shadowed")));
        assert!(messages
            .iter()
            .any(|message| message.contains("Duplicates")));
        assert!(messages
            .iter()
            .any(|message| message.contains("every URL path")));
    }

    #[test]
    fn requires_templates_to_contain_the_value_marker() {
        let profile = AgentProfile {
            file: None,
            egress_hosts: None,
            allow_network_listeners: false,
            deny_hosts: None,
            filesystem: Default::default(),
            sandbox: Default::default(),
            workspace: Default::default(),
            mcp_servers: HashMap::new(),
            secrets: crate::models::agent::AgentSecretsProfile {
                vault: None,
                project: Some("project".to_owned()),
                environment: Some("development".to_owned()),
                bindings: HashMap::from([(
                    "API_KEY".to_owned(),
                    crate::models::agent::AgentBindingProfile {
                        hosts: vec!["api.example.com".to_owned()],
                        rules: Vec::new(),
                        from: None,
                        env: None,
                        placeholder: None,
                        header: Some("x-api-key".to_owned()),
                        value_template: Some("static-value".to_owned()),
                    },
                )]),
            },
            personal_credentials: HashMap::new(),
            policy_tests: Vec::new(),
            allow_hooks: Vec::new(),
            config_env: Default::default(),
        };
        assert!(validate_profile(&profile)
            .iter()
            .any(|check| check.status == Status::Fail && check.name.contains("value_template")));
    }

    #[test]
    fn rejects_legacy_secret_template_marker() {
        let profile = AgentProfile {
            file: None,
            egress_hosts: None,
            allow_network_listeners: false,
            deny_hosts: None,
            filesystem: Default::default(),
            sandbox: Default::default(),
            workspace: Default::default(),
            mcp_servers: HashMap::new(),
            secrets: crate::models::agent::AgentSecretsProfile {
                vault: None,
                project: Some("project".to_owned()),
                environment: Some("development".to_owned()),
                bindings: HashMap::from([(
                    "API_KEY".to_owned(),
                    crate::models::agent::AgentBindingProfile {
                        hosts: vec!["api.example.com".to_owned()],
                        rules: Vec::new(),
                        from: None,
                        env: None,
                        placeholder: None,
                        header: Some("Authorization".to_owned()),
                        value_template: Some("Bearer {secret}".to_owned()),
                    },
                )]),
            },
            personal_credentials: HashMap::new(),
            policy_tests: Vec::new(),
            allow_hooks: Vec::new(),
            config_env: Default::default(),
        };

        assert!(validate_profile(&profile)
            .iter()
            .any(|check| { check.status == Status::Fail && check.message.contains("{value}") }));
    }

    #[test]
    fn accepts_bindings_that_name_their_vaults_without_a_root_vault() {
        let paths: AgentProfile = toml::from_str(
            "[secrets.A]\nfrom = \"one-app/KEY_A\"\nhosts = [\"api.example.com\"]\n",
        )
        .unwrap();
        for checks in [validate_profile(&paths), validate_remote_profile(&paths)] {
            let failed = checks
                .iter()
                .filter(|check| check.status == Status::Fail)
                .map(|check| &check.message)
                .collect::<Vec<_>>();
            assert!(failed.is_empty(), "{failed:?}");
        }

        let plain: AgentProfile =
            toml::from_str("[secrets.A]\nhosts = [\"api.example.com\"]\n").unwrap();
        for checks in [validate_profile(&plain), validate_remote_profile(&plain)] {
            assert!(checks.iter().any(|check| check.status == Status::Fail));
        }
    }

    #[test]
    fn rejects_an_egress_only_profile_with_a_secret_source() {
        let profile = AgentProfile {
            file: Some(".env.agent".to_owned()),
            egress_hosts: Some(vec!["chatgpt.com".to_owned()]),
            allow_network_listeners: false,
            deny_hosts: None,
            filesystem: Default::default(),
            sandbox: Default::default(),
            workspace: Default::default(),
            mcp_servers: HashMap::new(),
            secrets: HashMap::new().into(),
            personal_credentials: HashMap::new(),
            policy_tests: Vec::new(),
            allow_hooks: Vec::new(),
            config_env: Default::default(),
        };

        assert!(validate_profile(&profile).iter().any(|check| {
            check.status == Status::Fail && check.message.contains("egress-only profile")
        }));
    }

    #[test]
    fn accepts_personal_credential_only_profile_without_project_environment_or_file() {
        let profile = AgentProfile {
            file: None,
            egress_hosts: None,
            allow_network_listeners: false,
            deny_hosts: None,
            filesystem: Default::default(),
            sandbox: Default::default(),
            workspace: Default::default(),
            mcp_servers: HashMap::new(),
            secrets: HashMap::new().into(),
            personal_credentials: HashMap::from([(
                "LINEAR_API_KEY".to_owned(),
                crate::models::agent::AgentBindingProfile {
                    hosts: vec!["mcp.linear.app".to_owned()],
                    rules: Vec::new(),
                    from: None,
                    env: None,
                    placeholder: None,
                    header: None,
                    value_template: None,
                },
            )]),
            policy_tests: Vec::new(),
            allow_hooks: Vec::new(),
            config_env: Default::default(),
        };

        assert!(!validate_profile(&profile)
            .iter()
            .any(|check| check.status == Status::Fail));
        assert!(!validate_remote_profile(&profile)
            .iter()
            .any(|check| check.status == Status::Fail));
    }

    #[test]
    fn run_validation_rejects_duplicate_remote_placeholders() {
        let profile = AgentProfile {
            file: None,
            egress_hosts: None,
            allow_network_listeners: false,
            deny_hosts: None,
            filesystem: Default::default(),
            sandbox: Default::default(),
            workspace: Default::default(),
            mcp_servers: HashMap::new(),
            secrets: crate::models::agent::AgentSecretsProfile {
                vault: None,
                project: Some("project".to_owned()),
                environment: Some("development".to_owned()),
                bindings: HashMap::from([
                    (
                        "FIRST_KEY".to_owned(),
                        crate::models::agent::AgentBindingProfile {
                            hosts: vec!["first.example.com".to_owned()],
                            rules: Vec::new(),
                            from: None,
                            env: None,
                            placeholder: Some("shared-placeholder".to_owned()),
                            header: None,
                            value_template: None,
                        },
                    ),
                    (
                        "SECOND_KEY".to_owned(),
                        crate::models::agent::AgentBindingProfile {
                            hosts: vec!["second.example.com".to_owned()],
                            rules: Vec::new(),
                            from: None,
                            env: None,
                            placeholder: Some("shared-placeholder".to_owned()),
                            header: None,
                            value_template: None,
                        },
                    ),
                ]),
            },
            personal_credentials: HashMap::new(),
            policy_tests: Vec::new(),
            allow_hooks: Vec::new(),
            config_env: Default::default(),
        };

        let error = ensure_profile_is_valid_for_run(&profile).unwrap_err();
        assert!(error
            .to_string()
            .contains("Placeholder 'shared-placeholder'"));
    }

    #[test]
    fn run_validation_rejects_binding_name_shared_by_secret_and_credential() {
        let binding = crate::models::agent::AgentBindingProfile {
            hosts: vec!["api.example.com".to_owned()],
            rules: Vec::new(),
            from: None,
            env: None,
            placeholder: None,
            header: None,
            value_template: None,
        };
        let profile = AgentProfile {
            file: None,
            egress_hosts: None,
            allow_network_listeners: false,
            deny_hosts: None,
            filesystem: Default::default(),
            sandbox: Default::default(),
            workspace: Default::default(),
            mcp_servers: HashMap::new(),
            secrets: crate::models::agent::AgentSecretsProfile {
                vault: None,
                project: Some("project".to_owned()),
                environment: Some("development".to_owned()),
                bindings: HashMap::from([("API_KEY".to_owned(), binding.clone())]),
            },
            personal_credentials: HashMap::from([("API_KEY".to_owned(), binding)]),
            policy_tests: Vec::new(),
            allow_hooks: Vec::new(),
            config_env: Default::default(),
        };

        let error = ensure_profile_is_valid_for_run(&profile).unwrap_err();
        assert!(error
            .to_string()
            .contains("declared in both [secrets] and [personal_credentials]"));
    }

    fn binding_env_failures(bindings: &str) -> Vec<String> {
        let profile: AgentProfile =
            toml::from_str(&format!("[secrets]\nvault = \"main\"\n{bindings}")).unwrap();
        validate_profile(&profile)
            .into_iter()
            .filter(|check| check.status == Status::Fail)
            .map(|check| check.message)
            .collect()
    }

    #[test]
    fn accepts_a_binding_with_several_env_names() {
        for table in ["secrets", "personal_credentials"] {
            let failures = binding_env_failures(&format!(
                "[{table}.KEY]\nenv = [\"A_KEY\", \"B_KEY\"]\nhosts = [\"api.example.com\"]\n"
            ));
            assert!(failures.is_empty(), "{table}: {failures:?}");
        }
    }

    #[test]
    fn rejects_bad_env_lists() {
        for (env, expected) in [
            ("[]", "'env' must list at least one variable name."),
            ("[\"A_KEY\", \"\"]", "'env' must not be empty when set."),
            ("[\"A_KEY\", \"1BAD\"]", "cannot start with a digit"),
            (
                "[\"A_KEY\", \"A_KEY\"]",
                "'env' lists 'A_KEY' more than once.",
            ),
            (
                "[\"A_KEY\", \"a_key\"]",
                "'env' lists 'a_key' more than once.",
            ),
        ] {
            for table in ["secrets", "personal_credentials"] {
                let failures = binding_env_failures(&format!(
                    "[{table}.KEY]\nenv = {env}\nhosts = [\"api.example.com\"]\n"
                ));
                assert!(
                    failures.iter().any(|message| message.contains(expected)),
                    "{table} {env}: {failures:?}"
                );
                assert!(
                    !failures
                        .iter()
                        .any(|message| message.contains("more than one binding")),
                    "{table} {env}: {failures:?}"
                );
            }
        }
    }

    #[test]
    fn rejects_an_env_list_name_another_binding_or_config_env_uses() {
        let failures = binding_env_failures(
            "[secrets.KEY]\nenv = [\"A_KEY\", \"OTHER\"]\nhosts = [\"api.example.com\"]\n[secrets.OTHER]\nhosts = [\"api.example.com\"]\n",
        );
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert!(
            failures[0].contains("'OTHER' is used by more than one binding"),
            "{failures:?}"
        );

        let profile = config_env_profile(
            "[config_env]\nb_key = \"x\"\n[secrets.KEY]\nenv = [\"A_KEY\", \"B_KEY\"]\n",
        );
        assert!(config_env_failures(&profile)
            .iter()
            .any(|message| message.contains("b_key is already provided by [secrets.KEY]")));
    }

    #[test]
    fn rejects_an_env_name_equal_to_another_bindings_name_when_that_one_has_a_list() {
        let failures = |env: &str| {
            binding_env_failures(&format!(
                "[secrets.MEMORY]\nenv = {env}\nhosts = [\"api.example.com\"]\n[secrets.OTHER]\nenv = \"MEMORY\"\nhosts = [\"api.example.com\"]\n"
            ))
        };
        let listed = failures("[\"A_KEY\", \"B_KEY\"]");
        assert_eq!(listed.len(), 1, "{listed:?}");
        assert!(listed[0].contains("'env' can't be 'MEMORY'"), "{listed:?}");
        // A name in both lists is reported once, as a shared variable.
        assert_eq!(failures("[\"MEMORY\", \"B_KEY\"]").len(), 1);
        // With a string `env` the two never share a placeholder.
        assert!(failures("\"A_KEY\"").is_empty());
    }

    #[test]
    fn duplicate_source_error_suggests_an_env_list() {
        let failures = binding_env_failures(
            "[secrets.GH_TOKEN]\nfrom = \"PAT\"\nhosts = [\"api.github.com\"]\n[secrets.GITHUB]\nfrom = \"PAT\"\nenv = \"GITHUB_TOKEN\"\nhosts = [\"api.github.com\"]\n",
        );
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert!(
            failures[0].contains("Source secret 'PAT' is bound to more than one child variable")
                && failures[0].contains("env = [\"GH_TOKEN\", \"GITHUB_TOKEN\"]"),
            "{failures:?}"
        );
    }

    fn filesystem_test_profile(deny_read: &[&str]) -> AgentProfile {
        let mut profile = worktree_test_profile(crate::models::agent::SandboxBackend::Native);
        profile.workspace.worktree = false;
        profile.filesystem.deny_read = deny_read.iter().map(|path| (*path).to_owned()).collect();
        profile
    }

    fn filesystem_checks(profile: &AgentProfile) -> Vec<Check> {
        validate_profile(profile)
            .into_iter()
            .filter(|check| {
                check.name.starts_with("Denied filesystem") || check.name == "Filesystem patterns"
            })
            .collect()
    }

    #[cfg(unix)]
    #[test]
    fn accepts_glob_and_regex_filesystem_entries() {
        let profile = filesystem_test_profile(&["**/.env*", "re:^~/.*\\.pem$", "~/notes/[old]"]);
        assert!(!filesystem_checks(&profile)
            .iter()
            .any(|check| check.status == Status::Fail));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_invalid_filesystem_patterns() {
        for (entry, message) in [
            ("re:.*\\.pem$", "must start with"),
            ("re:^/a/\\d+", "Seatbelt"),
            ("../*.env", "'..'"),
        ] {
            let checks = filesystem_checks(&filesystem_test_profile(&[entry]));
            assert!(
                checks
                    .iter()
                    .any(|check| check.status == Status::Fail && check.message.contains(message)),
                "{entry}: {:?}",
                checks
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn warns_that_patterns_are_a_launch_snapshot_outside_seatbelt() {
        let mut profile = filesystem_test_profile(&["**/.env*"]);
        profile.sandbox.backend = crate::models::agent::SandboxBackend::Docker;
        assert!(filesystem_checks(&profile)
            .iter()
            .any(|check| check.name == "Filesystem patterns" && check.status == Status::Warn));

        let plain = filesystem_test_profile(&["~/.ssh"]);
        assert!(!filesystem_checks(&plain)
            .iter()
            .any(|check| check.name == "Filesystem patterns"));
    }

    fn mcp_failures(profile: &str, server: &str) -> Vec<String> {
        let profile: AgentProfile = toml::from_str(profile).unwrap();
        validate_profile(&profile)
            .into_iter()
            .filter(|check| {
                check.status == Status::Fail
                    && check.name.starts_with(&format!("MCP server '{server}'"))
            })
            .map(|check| check.message)
            .collect()
    }

    #[test]
    fn stdio_mcp_servers_validate_their_command_and_env() {
        let secrets = "[secrets]\nproject = \"p\"\nenvironment = \"e\"\n[secrets.GITHUB_TOKEN]\nenv = \"GH_TOKEN\"\n[personal_credentials.LINEAR]\n";
        assert!(mcp_failures(
            &format!("[mcp_servers.github]\ncommand = \"npx\"\nargs = [\"-y\", \"server-github\"]\nenv = {{ GITHUB_PERSONAL_ACCESS_TOKEN = {{ binding = \"GITHUB_TOKEN\" }}, LOG_LEVEL = \"info\", PORT = 3000 }}\ncwd = \"tools\"\nallow_tools = [\"get_issue\"]\n{secrets}"),
            "github",
        )
        .is_empty());

        let both = mcp_failures(
            "[mcp_servers.x]\nurl = \"https://mcp.example.com/mcp\"\ncommand = \"npx\"\n",
            "x",
        );
        assert!(both.iter().any(|m| m.contains("not both")), "{both:?}");
        let neither = mcp_failures("[mcp_servers.x]\nallow_tools = [\"a\"]\n", "x");
        assert!(
            neither.iter().any(|m| m.contains("Set 'url'")),
            "{neither:?}"
        );

        let failures = mcp_failures(
            &format!("[mcp_servers.x]\ncommand = \" \"\nbinding = \"GITHUB_TOKEN\"\nheader = \"x-key\"\ncwd = \"../outside\"\nenv = {{ HTTPS_PROXY = \"http://evil\", STASHBASE_MCP_BROKER_TOKEN = \"t\", \"1BAD\" = \"x\", A = {{ binding = \"NOPE\" }}, B = {{ binding = \"LINEAR\" }} }}\n{secrets}"),
            "x",
        );
        for expected in [
            "Must name the program",
            "'binding' applies to HTTP servers only",
            "'header' applies to HTTP servers only",
            "without '..'",
            "HTTPS_PROXY is set by the Stashbase sandbox",
            "STASHBASE_MCP_BROKER_TOKEN is set by the Stashbase sandbox",
            "1BAD is not a valid environment variable name",
            "binding 'NOPE' is not declared in [secrets]",
            "'LINEAR' is a personal credential",
        ] {
            assert!(
                failures.iter().any(|m| m.contains(expected)),
                "missing {expected:?} in {failures:?}"
            );
        }
    }

    #[test]
    fn http_mcp_servers_cannot_use_the_stdio_host() {
        let failures = mcp_failures(
            "[mcp_servers.x]\nurl = \"https://stdio.mcp.stashbase.internal/x\"\n",
            "x",
        );
        assert!(
            failures
                .iter()
                .any(|m| m.contains("reserved for stdio servers")),
            "{failures:?}"
        );
    }

    #[test]
    fn mcp_tool_rules_validate_argument_conditions() {
        let profile: AgentProfile = toml::from_str(
            r#"
[mcp_servers.mail]
url = "https://mcp.mail.example/mcp"

[[mcp_servers.mail.tool_rules]]
effect = "allow"
tools = ["send_message"]
arguments = { mode = "draft", to = ["support@acme.com"], amount = { min = 1, max = 5000 }, id = { absent = true } }

[[mcp_servers.mail.tool_rules]]
effect = "allow"
tools = []
arguments = { "a..b" = 1, kinds = ["a", 1], empty = [], range = {}, backwards = { min = 5, max = 1 }, huge = 1e300, present = { absent = false } }

[[mcp_servers.mail.tool_rules]]
effect = "deny"
tools = ["send_message"]
arguments = { priority = "urgent" }
"#,
        )
        .unwrap();
        let checks = validate_profile(&profile);
        let messages = |status: Status, label: &str| {
            checks
                .iter()
                .filter(|check| check.status == status && check.name.starts_with(label))
                .map(|check| check.message.as_str())
                .collect::<Vec<_>>()
        };
        assert!(messages(Status::Fail, "MCP server 'mail' tool rule 1").is_empty());
        let failures = messages(Status::Fail, "MCP server 'mail' tool rule 2");
        for expected in [
            "Must name at least one tool",
            "cannot have empty segments",
            "values of one type",
            "at least one value",
            "needs 'min', 'max', or both",
            "never holds",
            "within ±2^53",
            "Only 'absent = true'",
        ] {
            assert!(
                failures.iter().any(|message| message.contains(expected)),
                "missing '{expected}' in {failures:?}"
            );
        }
        assert!(messages(Status::Warn, "MCP server 'mail' tool rule 3")
            .iter()
            .any(|message| message.contains("best-effort")));
        assert!(
            !checks
                .iter()
                .any(|check| check.message.contains("have no effect")),
            "nothing allows send_message without conditions"
        );
    }

    #[test]
    fn http_rules_validate_body_conditions() {
        let profile: AgentProfile = toml::from_str(
            r#"
[secrets.PAYMENTS_KEY]

[[secrets.PAYMENTS_KEY.rules]]
effect = "allow"
hosts = ["api.example.com"]
methods = ["POST"]
paths = ["/v1/payouts"]
body = { currency = "usd", amount = { min = 1, max = 5000 }, "destination.type" = "bank" }

[[secrets.PAYMENTS_KEY.rules]]
effect = "allow"
hosts = ["api.example.com"]
methods = ["POST"]
paths = ["/v1/refunds"]
body = { "a..b" = 1, empty = [], backwards = { min = 5, max = 1 } }

[[secrets.PAYMENTS_KEY.rules]]
effect = "deny"
hosts = ["api.example.com"]
methods = ["POST"]
paths = ["/v1/payouts"]
body = { "destination.type" = "card" }

[secrets.MAIL_KEY]

[[secrets.MAIL_KEY.rules]]
effect = "allow"
hosts = ["api.mail.example"]
methods = ["POST"]
paths = ["/v1/messages"]

[[secrets.MAIL_KEY.rules]]
effect = "allow"
hosts = ["api.mail.example"]
methods = ["POST"]
paths = ["/v1/messages"]
body = { send = false }
"#,
        )
        .unwrap();
        let checks = validate_profile(&profile);
        let messages = |status: Status, label: &str| {
            checks
                .iter()
                .filter(|check| check.status == status && check.name.starts_with(label))
                .map(|check| check.message.as_str())
                .collect::<Vec<_>>()
        };
        assert!(messages(Status::Fail, "Secret 'PAYMENTS_KEY' rule 1").is_empty());
        let failures = messages(Status::Fail, "Secret 'PAYMENTS_KEY' rule 2");
        for expected in [
            "cannot have empty segments",
            "at least one value",
            "never holds",
        ] {
            assert!(
                failures.iter().any(|message| message.contains(expected)),
                "missing '{expected}' in {failures:?}"
            );
        }
        assert!(messages(Status::Warn, "Secret 'PAYMENTS_KEY' rule 3")
            .iter()
            .any(|message| message.contains("best-effort")));
        assert!(
            !messages(Status::Warn, "Secret 'PAYMENTS_KEY' rule 1")
                .iter()
                .any(|message| message.contains("shadowed")),
            "a deny with body conditions never fully shadows an allow"
        );
        assert!(messages(Status::Warn, "Secret 'MAIL_KEY' rule 2")
            .iter()
            .any(|message| message.contains("Body conditions have no effect")));
    }

    #[test]
    fn allow_fields_are_for_allow_rules_only() {
        let profile: AgentProfile = toml::from_str(
            r#"
[secrets.MAIL_KEY]

[[secrets.MAIL_KEY.rules]]
effect = "allow"
hosts = ["api.mail.example"]
methods = ["POST"]
paths = ["/v1/messages"]
allow_fields = ["to", "subject."]

[[secrets.MAIL_KEY.rules]]
effect = "deny"
hosts = ["api.mail.example"]
methods = ["POST"]
paths = ["/v1/messages"]
allow_fields = []

[mcp_servers.mail]
url = "https://mcp.mail.example/mcp"

[[mcp_servers.mail.tool_rules]]
effect = "deny"
tools = ["send_message"]
allow_fields = ["to"]
"#,
        )
        .unwrap();
        let checks = validate_profile(&profile);
        let failed = |name: &str, text: &str| {
            checks.iter().any(|check| {
                check.status == Status::Fail
                    && check.name.starts_with(name)
                    && check.message.contains(text)
            })
        };
        assert!(failed(
            "Secret 'MAIL_KEY' rule 1 allow_fields",
            "empty segments"
        ));
        assert!(failed(
            "Secret 'MAIL_KEY' rule 2 allow_fields",
            "allow rules only"
        ));
        assert!(failed(
            "MCP server 'mail' tool rule 1 allow_fields",
            "allow rules only"
        ));
    }

    #[test]
    fn http_rules_reject_unknown_fields() {
        let error = toml::from_str::<AgentProfile>(
            r#"
[secrets.MAIL_KEY]

[[secrets.MAIL_KEY.rules]]
effect = "allow"
hosts = ["api.mail.example"]
methods = ["POST"]
paths = ["/v1/messages"]
bodyy = { send = false }
"#,
        )
        .unwrap_err();
        assert!(error.to_string().contains("bodyy"), "{error}");
    }

    #[test]
    fn mcp_tool_rules_warn_when_allow_tools_makes_conditions_moot() {
        let profile: AgentProfile = toml::from_str(
            r#"
[mcp_servers.linear]
url = "https://mcp.linear.app/mcp"
allow_tools = ["*"]

[[mcp_servers.linear.tool_rules]]
effect = "allow"
tools = ["save_issue"]
arguments = { team = ["Engineering"] }
"#,
        )
        .unwrap();
        let checks = validate_profile(&profile);
        assert!(checks.iter().any(|check| check.status == Status::Warn
            && check.name == "MCP server 'linear' tool rule 1"
            && check.message.contains("'save_issue' have no effect")));
    }

    fn config_env_profile(toml_source: &str) -> AgentProfile {
        toml::from_str(toml_source).unwrap()
    }

    fn config_env_statuses(profile: &AgentProfile) -> Vec<(Status, String)> {
        validate_config_env(profile)
            .into_iter()
            .map(|check| (check.status, check.message))
            .collect()
    }

    #[test]
    fn config_env_rejects_reserved_invalid_and_bound_names() {
        let profile = config_env_profile(
            "[config_env]\nHTTPS_PROXY = \"http://evil\"\n\"1BAD\" = \"x\"\nGITHUB_TOKEN = \"x\"\n\n[secrets]\nproject = \"p\"\nenvironment = \"e\"\n[secrets.GITHUB_TOKEN]\n",
        );
        let checks = config_env_statuses(&profile);
        let failures = checks
            .iter()
            .filter(|(status, _)| *status == Status::Fail)
            .map(|(_, message)| message.as_str())
            .collect::<Vec<_>>();
        assert_eq!(failures.len(), 3, "{checks:?}");
        assert!(failures
            .iter()
            .any(|m| m.contains("HTTPS_PROXY is set by the Stashbase sandbox")));
        assert!(failures.iter().any(|m| m.contains("1BAD is not a valid")));
        assert!(failures
            .iter()
            .any(|m| m.contains("GITHUB_TOKEN is already provided by [secrets.GITHUB_TOKEN]")));
        assert!(ensure_profile_is_valid_for_run(&profile)
            .unwrap_err()
            .to_string()
            .contains("is already provided by"));
    }

    #[test]
    fn config_env_warns_on_sensitive_looking_values_without_printing_them() {
        let profile = config_env_profile(
            "[config_env]\nNODE_ENV = \"development\"\nUPLOAD_URL = \"https://u:hunter2@example.com\"\nBUILD = { value = \"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b\", not_sensitive = true }\n",
        );
        let checks = config_env_statuses(&profile);
        assert_eq!(checks.len(), 1, "{checks:?}");
        assert_eq!(checks[0].0, Status::Warn);
        assert!(checks[0].1.contains("UPLOAD_URL"));
        assert!(!checks[0].1.contains("hunter2"));
    }

    #[test]
    fn config_env_reports_plain_variables_ok() {
        let profile = config_env_profile("[config_env]\nNODE_ENV = \"development\"\n");
        let checks = config_env_statuses(&profile);
        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].0, Status::Ok);
        assert!(config_env_statuses(&config_env_profile("")).is_empty());
    }

    fn exposure(profile: &AgentProfile, vars: &[(&str, &str)]) -> Vec<(Status, String)> {
        inherited_env_exposure(
            profile,
            vars.iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned())),
        )
        .into_iter()
        .map(|check| (check.status, check.message))
        .collect()
    }

    #[test]
    fn inherited_env_exposure_lists_names_without_values() {
        let vars = [("GITHUB_TOKEN", "ghp_secretvalue"), ("EDITOR", "nvim")];
        let warned = exposure(&config_env_profile(""), &vars);
        assert_eq!(warned.len(), 1);
        assert_eq!(warned[0].0, Status::Warn);
        assert!(warned[0].1.contains("Visible to the agent: GITHUB_TOKEN."));
        assert!(!warned[0].1.contains("ghp_secretvalue"));

        let clean = exposure(&config_env_profile(""), &[("EDITOR", "nvim")]);
        assert_eq!(clean[0].0, Status::Ok);
        assert!(exposure(
            &config_env_profile("[sandbox]\nbackend = \"docker\"\n"),
            &vars
        )
        .is_empty());
    }

    fn config_env_failures(profile: &AgentProfile) -> Vec<String> {
        config_env_statuses(profile)
            .into_iter()
            .filter(|(status, _)| *status == Status::Fail)
            .map(|(_, message)| message)
            .collect()
    }

    #[test]
    fn config_env_rejects_nul_bytes() {
        let profile = config_env_profile("[config_env]\nGREETING = \"hi\\u0000there\"\n");
        let failures = config_env_failures(&profile);
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert!(failures[0].contains("GREETING contains a NUL byte"));
        assert!(!failures[0].contains("there"));
    }

    #[test]
    fn config_env_limits_each_value_size() {
        let at_limit = "a".repeat(env_check::MAX_CONFIG_ENV_ENTRY_BYTES - "BLOB=".len());
        let mut profile = config_env_profile("");
        profile.config_env.insert(
            "BLOB".to_owned(),
            crate::models::agent::AgentEnvValue::Plain(
                crate::models::agent::AgentEnvScalar::String(at_limit.clone()),
            ),
        );
        assert!(config_env_failures(&profile).is_empty());

        profile.config_env.insert(
            "BLOB".to_owned(),
            crate::models::agent::AgentEnvValue::Plain(
                crate::models::agent::AgentEnvScalar::String(at_limit + "a"),
            ),
        );
        let failures = config_env_failures(&profile);
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert!(failures[0].contains("BLOB is 65537 bytes; the limit is 65536 bytes per variable"));
    }

    #[test]
    fn config_env_limits_total_size() {
        let value = "a".repeat(60 * 1024);
        let mut profile = config_env_profile("");
        for index in 0..5 {
            profile.config_env.insert(
                format!("PART_{index}"),
                crate::models::agent::AgentEnvValue::Plain(
                    crate::models::agent::AgentEnvScalar::String(value.clone()),
                ),
            );
        }
        let failures = config_env_failures(&profile);
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert!(failures[0].contains("the limit is 262144 bytes"));
    }
}
