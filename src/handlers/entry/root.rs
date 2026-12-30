use std::{
    collections::{BTreeMap, HashMap, HashSet},
    path::Path,
    sync::atomic::Ordering,
    sync::{Arc, RwLock},
    time::Duration,
};

use anyhow::Context;
use chrono::{DateTime, Utc};
use serde::Serialize;
use short_uuid::ShortUuid;
use tabled::Tabled;
use tokio::{sync::watch, task::JoinHandle};

use crate::{
    cmd::{
        agent::{
            AgentAuditGroupBy, AgentLogsCommand, AgentLogsListCommand, AgentLogsSubcommand,
            AgentLogsSummaryCommand, AgentProfileSource, AgentSubcommand,
        },
        config::{ConfigCommand, ConfigSubcommand, OutputFormat, SecretsOutputFormat},
        root::{Cli, EntityType, WhoamiCommand, WhoamiOutputFormat},
        secrets::{SecretArgs, SecretSubcommand},
    },
    config::{config, secure_store},
    exit::{needs_printing, Exit, IntoExit},
    handlers::{
        agent::{
            doctor::handle_agent_doctor_command,
            explain::handle_agent_explain_command,
            init::handle_agent_init_command,
            mcp::{handle_agent_mcp_configure_command, handle_agent_mcp_tools_command},
            policy::SecretHttpPolicy,
            policy_test::handle_agent_policy_test_command,
            profiles::handle_agent_profiles_command,
            validate::handle_agent_validate_command,
        },
        doctor::handle_doctor_command,
        entry::{
            auth::{handle_whoami_command, GetCurrentAuthDetailsRequestArgs},
            config::handle_config_commands,
            deps::handle_agent_hooks_commands,
            environments::handle_environment_commands,
            generate::handle_generate_command,
            projects::handle_project_commands,
            scans::handle_scan_commands,
            secrets::handle_secrets_commands,
            webhooks::handle_webhook_commands,
        },
        login::handle_login_command,
        open::handle_open_dashboard,
        pull::entry::{handle_pull, HandlePullArgs},
        push::entry::{handle_push, HandlePushArgs},
        run::{
            entry::{handle_load_env_run, handle_remote_agent_run, HandleRunArgs},
            proxy::{
                read_local_proxy_audit_logs, ProfileAuditProvenance, ProxyAuditLog,
                ProxyAuditLogEvent, ProxyAuditLogFilter, ProxyPolicy, SecretInjection,
            },
        },
        setup::setup,
        telemetry::handle_telemetry_command,
    },
    models::{
        config::Config,
        validation::{CmdArgInputValidationError, InputValidationError},
    },
    telemetry::event::{classify_error, ErrorKind},
    utils::{
        env::get_stashbase_api_key,
        output::{get_formatted_json_string, ColorizeIfColoredOutput},
        tables::build::build_table,
    },
    REQUEST_ABORTED,
};

#[cfg(unix)]
fn install_remote_agent_shutdown_handler() {
    use tokio::signal::unix::{signal, SignalKind};

    let Ok(mut terminate) = signal(SignalKind::terminate()) else {
        return;
    };
    let Ok(mut hangup) = signal(SignalKind::hangup()) else {
        return;
    };
    let Ok(mut interrupt) = signal(SignalKind::interrupt()) else {
        return;
    };
    tokio::spawn(async move {
        let exit_code = tokio::select! {
            _ = terminate.recv() => 143,
            _ = hangup.recv() => 129,
            _ = interrupt.recv() => 130,
        };
        crate::api::remote_proxy::end_registered_agent_run().await;
        Exit::code(exit_code).terminate();
    });
}

#[cfg(not(unix))]
fn install_remote_agent_shutdown_handler() {
    // Windows has no Unix-style SIGTERM/SIGHUP handling here, but Ctrl+C is the
    // normal interactive termination path. End the remote session before exit.
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            crate::api::remote_proxy::end_registered_agent_run().await;
            Exit::code(130).terminate();
        }
    });
}

/// Classifies only the executable basename for remote-session metadata. Never
/// forward the command path, prompt, or arguments to the control plane.
fn infer_remote_agent_type(command: &[String]) -> &'static str {
    let executable = command.first().map(String::as_str).unwrap_or_default();
    let basename = Path::new(executable)
        .file_stem()
        .and_then(|name| name.to_str())
        .unwrap_or(executable)
        .to_ascii_lowercase();
    match basename.as_str() {
        "codex" => "codex",
        "claude" | "claude-code" => "claude-code",
        "copilot" | "github-copilot" => "copilot",
        "cursor" | "cursor-agent" => "cursor",
        "opencode" => "opencode",
        _ => "custom",
    }
}

/// Generates per-invocation Codex MCP header overrides. The header references
/// the child environment variable, which Codex expands to the opaque Agent
/// Proxy placeholder; no raw secret or personal credential is exposed.
fn remote_codex_command_with_mcp_binding_headers(
    command: &[String],
    bindings: &[crate::api::remote_proxy::RemoteBinding],
    child_env: &HashMap<String, Vec<String>>,
    sandbox: Option<(crate::models::agent::SandboxBackend, &str)>,
) -> anyhow::Result<Vec<String>> {
    if infer_remote_agent_type(command) != "codex" {
        return Ok(command.to_vec());
    }
    // The docker backend gives the sandboxed agent its own persistent home
    // volume, entirely separate from the host's home directory (see
    // `docker_sandbox::PERSISTENT_HOME_VOLUME`). Codex's *effective*
    // config.toml there can differ arbitrarily from the host's own
    // ~/.codex/config.toml, so reading the host file and generating
    // `--config` overrides from it would target server names that may not
    // exist (or exist differently) inside the sandbox, producing malformed
    // `mcp_servers.*` entries once the override is applied. Read the config
    // out of the volume itself instead.
    let contents = match sandbox {
        Some((crate::models::agent::SandboxBackend::Docker, image)) => {
            match crate::handlers::run::docker_sandbox::read_persistent_home_file(
                image,
                ".codex/config.toml",
            ) {
                Some(contents) => contents,
                None => return Ok(command.to_vec()),
            }
        }
        _ => {
            let Some(config_path) = codex_config_path() else {
                return Ok(command.to_vec());
            };
            let Ok(contents) = std::fs::read_to_string(config_path) else {
                return Ok(command.to_vec());
            };
            contents
        }
    };
    let config: toml::Value = toml::from_str(&contents)
        .context("could not parse Codex config while preparing Remote Agent MCP headers")?;
    let overrides = codex_mcp_binding_header_overrides(&config, bindings, child_env);
    if overrides.is_empty() {
        return Ok(command.to_vec());
    }
    let mut generated = Vec::with_capacity(command.len() + overrides.len() * 2);
    generated.push(command[0].clone());
    for override_value in overrides {
        generated.push("--config".to_owned());
        generated.push(override_value);
    }
    generated.extend_from_slice(&command[1..]);
    Ok(generated)
}

fn codex_config_path() -> Option<std::path::PathBuf> {
    std::env::var_os("CODEX_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| directories::BaseDirs::new().map(|dirs| dirs.home_dir().join(".codex")))
        .map(|directory| directory.join("config.toml"))
}

fn codex_mcp_binding_header_overrides(
    config: &toml::Value,
    bindings: &[crate::api::remote_proxy::RemoteBinding],
    child_env: &HashMap<String, Vec<String>>,
) -> Vec<String> {
    let Some(servers) = config.get("mcp_servers").and_then(toml::Value::as_table) else {
        return Vec::new();
    };
    servers
        .iter()
        .filter_map(|(server_name, server)| {
            let env_name = server
                .get("bearer_token_env_var")
                .and_then(toml::Value::as_str)?;
            let binding = bindings.iter().find(|binding| {
                child_env
                    .get(&binding.name)
                    .is_some_and(|names| names.iter().any(|name| name == env_name))
            })?;
            if !is_toml_bare_key(server_name) || !is_toml_bare_key(&binding.header) {
                return None;
            }
            let placeholder = format!("${{{env_name}}}");
            let value = binding.value_template.replace("{value}", &placeholder);
            Some(format!(
                "mcp_servers.{server_name}.http_headers.{}={}",
                binding.header,
                toml::Value::String(value)
            ))
        })
        .collect()
}

fn is_toml_bare_key(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
}

/// The paths an agent run never lets the agent write, so it can't change
/// what its next run is allowed to do, rewrite the record of earlier runs or
/// undo its own revocation: the global `config.toml`, `credentials.toml`,
/// `agents/` profiles, `audit/` logs and `agent-sessions/`, the repository's
/// `.stashbase/agents/` profiles, and the profile file this run loaded
/// (which may be anywhere with `--policy-file`). Missing paths are fine:
/// the sandboxes skip them.
fn agent_config_protected_paths(
    config_dir: Option<&Path>,
    cwd: &Path,
    profile_path: Option<&Path>,
) -> Vec<String> {
    let mut paths = Vec::new();
    if let Some(dir) = config_dir {
        paths.push(dir.join("config.toml"));
        // The plaintext credentials fallback exists only on Unix.
        #[cfg(unix)]
        paths.push(dir.join(crate::config::credentials_file::CREDENTIALS_FILE_NAME));
        paths.push(dir.join(crate::config::config::GLOBAL_AGENT_PROFILES_DIR));
        // Local audit logs and stdio MCP server logs. Stashbase writes them
        // from outside the sandbox, so the agent can't forge or erase them.
        paths.push(dir.join("audit"));
        // Running sessions' state: an agent that can write it could undo its
        // own revocation.
        paths.push(dir.join(crate::handlers::agent::sessions::SESSIONS_DIR));
    }
    paths.push(cwd.join(".stashbase").join("agents"));
    if let Some(profile) = profile_path {
        paths.push(cwd.join(profile));
    }
    let mut entries = Vec::new();
    for path in paths {
        // The macOS sandbox matches real paths, so a config directory reached
        // through a symlink (a linked home, XDG_CONFIG_HOME) is denied by its
        // resolved path too.
        for path in [Some(path.clone()), real_path(&path)].into_iter().flatten() {
            let entry = crate::handlers::run::fs_rules::literal_entry(&path.to_string_lossy());
            if !entries.contains(&entry) {
                entries.push(entry);
            }
        }
    }
    entries
}

/// Creates the folders of `agent_config_protected_paths` that are missing.
/// bubblewrap and Docker can only protect a path that exists, so without this an agent
/// could create the folder and a profile in it for its next run. The empty
/// folders stay: removing one could lift the protection of another run that
/// is still going. Where creating one fails, the agent can't create it either.
fn create_agent_config_folders(config_dir: Option<&Path>, cwd: &Path) {
    // A failure isn't fatal: bubblewrap_command warns about a missing path.
    let _ = std::fs::create_dir_all(cwd.join(".stashbase").join("agents"));
    let Some(dir) = config_dir else {
        return;
    };
    let mut private = std::fs::DirBuilder::new();
    private.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut private, 0o700);
    for name in [
        crate::config::config::GLOBAL_AGENT_PROFILES_DIR,
        "audit",
        crate::handlers::agent::sessions::SESSIONS_DIR,
    ] {
        let _ = private.create(dir.join(name));
    }
}

/// `path` with symlinks resolved. A path that doesn't exist yet resolves
/// through its parent, so a file created later is still covered.
fn real_path(path: &Path) -> Option<std::path::PathBuf> {
    path.canonicalize().ok().or_else(|| {
        let parent = path.parent()?.canonicalize().ok()?;
        Some(parent.join(path.file_name()?))
    })
}

/// The name a run knows a secret by, which its default placeholder contains.
/// Local runs use a string `env`; remote runs and `env` lists use the
/// binding's name.
fn secret_child_name(
    name: &str,
    binding: &crate::models::agent::AgentBindingProfile,
    is_remote: bool,
) -> String {
    match &binding.env {
        Some(crate::models::agent::AgentBindingEnv::Name(env)) if !is_remote => env.clone(),
        _ => name.to_owned(),
    }
}

/// The child variables that get each binding's placeholder, keyed by
/// `secret_child_name`.
fn child_env_names(
    profile: &crate::models::agent::AgentProfile,
    is_remote: bool,
) -> HashMap<String, Vec<String>> {
    profile
        .secrets
        .bindings
        .iter()
        .chain(&profile.personal_credentials)
        .map(|(name, binding)| {
            let names = binding.env_names(name).into_iter().map(str::to_owned);
            (secret_child_name(name, binding, is_remote), names.collect())
        })
        .collect()
}

/// Compiles every configured source into the single binding representation used
/// by the session request, MCP setup, and audit metadata.
pub(crate) fn remote_bindings(
    profile: &crate::models::agent::AgentProfile,
) -> Vec<crate::api::remote_proxy::RemoteBinding> {
    use crate::api::remote_proxy::RemoteBindingSource;
    let build_binding = |name: &String,
                         binding: &crate::models::agent::AgentBindingProfile,
                         source: RemoteBindingSource| {
        let header = binding
            .header
            .clone()
            .unwrap_or_else(|| "authorization".to_owned());
        let value_template = binding.value_template.clone().unwrap_or_else(|| {
            if header.eq_ignore_ascii_case("authorization") {
                "Bearer {value}".to_owned()
            } else {
                "{value}".to_owned()
            }
        });
        crate::api::remote_proxy::RemoteBinding {
            name: name.clone(),
            source,
            source_name: match source {
                RemoteBindingSource::Secret => binding.source(name).name.to_owned(),
                RemoteBindingSource::PersonalCredential => {
                    binding.from.clone().unwrap_or_else(|| name.clone())
                }
            },
            source_path: match source {
                RemoteBindingSource::Secret => profile.secrets.session_path(name, binding),
                RemoteBindingSource::PersonalCredential => None,
            },
            hosts: binding.hosts.clone(),
            rules: binding
                .rules
                .iter()
                .cloned()
                .map(|mut rule| {
                    rule.methods = rule
                        .methods
                        .into_iter()
                        .map(|method| method.trim().to_ascii_uppercase())
                        .collect();
                    rule
                })
                .collect(),
            header,
            placeholder: binding
                .placeholder
                .clone()
                .unwrap_or_else(|| format!("${{STASHBASE_{name}}}")),
            value_template,
        }
    };

    profile
        .secrets
        .bindings
        .iter()
        .map(|(name, binding)| {
            build_binding(
                name,
                binding,
                crate::api::remote_proxy::RemoteBindingSource::Secret,
            )
        })
        .chain(profile.personal_credentials.iter().map(|(name, binding)| {
            build_binding(
                name,
                binding,
                crate::api::remote_proxy::RemoteBindingSource::PersonalCredential,
            )
        }))
        .collect()
}

pub(crate) fn compiled_mcp_rules(
    profile: &crate::models::agent::AgentProfile,
) -> Vec<crate::models::agent::AgentMcpRule> {
    let mut rules = Vec::new();
    for server in profile.mcp_servers.values() {
        let Some((host, path)) = mcp_server_endpoint(server) else {
            continue;
        };
        rules.extend(crate::handlers::agent::mcp::server_mcp_rules(
            server, &host, &path,
        ));
    }
    rules
}

/// The profile's stdio servers as the local run starts them. A `{ binding }`
/// value names the binding's variable in the agent's environment, which holds
/// its placeholder.
fn stdio_mcp_servers(
    profile: &crate::models::agent::AgentProfile,
) -> std::collections::BTreeMap<String, crate::handlers::run::mcp_stdio::StdioMcpServerConfig> {
    use crate::handlers::run::mcp_stdio::{StdioEnvValue, StdioMcpServerConfig};
    use crate::models::agent::AgentMcpEnvValue;
    profile
        .mcp_servers
        .iter()
        .filter_map(|(name, server)| {
            let command = server.command.clone().filter(|_| server.is_stdio())?;
            let env = server
                .env
                .iter()
                .map(|(key, value)| {
                    let value = match value {
                        AgentMcpEnvValue::Plain(value) => StdioEnvValue::Plain(value.to_string()),
                        AgentMcpEnvValue::Binding(binding) => StdioEnvValue::FromChildEnv(
                            profile
                                .secrets
                                .bindings
                                .get(&binding.binding)
                                .and_then(|secret| {
                                    secret.env_names(&binding.binding).first().copied()
                                })
                                .unwrap_or(&binding.binding)
                                .to_owned(),
                        ),
                    };
                    (key.clone(), value)
                })
                .collect();
            Some((
                name.clone(),
                StdioMcpServerConfig {
                    command,
                    args: server.args.clone(),
                    env,
                    cwd: server.cwd.clone(),
                },
            ))
        })
        .collect()
}

/// Tool rules of stdio servers, under the reserved host the local proxy's MCP
/// broker checks them against. Remote sessions never receive these: stdio
/// servers run on this machine only.
pub(crate) fn compiled_stdio_mcp_rules(
    profile: &crate::models::agent::AgentProfile,
) -> Vec<crate::models::agent::AgentMcpRule> {
    let mut rules = Vec::new();
    for (name, server) in &profile.mcp_servers {
        if server.is_stdio() {
            rules.extend(crate::handlers::agent::mcp::server_mcp_rules(
                server,
                crate::models::agent::STDIO_MCP_HOST,
                &crate::handlers::run::mcp_stdio::rule_path(name),
            ));
        }
    }
    rules
}

fn mcp_server_endpoint(server: &crate::models::agent::AgentMcpServer) -> Option<(String, String)> {
    let url = reqwest::Url::parse(server.url.as_deref()?).ok()?;
    Some((url.host_str()?.to_owned(), url.path().to_owned()))
}

/// Builds metadata-only audit labels for the binding names a proxy records.
/// Binding values and resolved credential values are intentionally absent.
fn audit_binding_sources(
    bindings: &[crate::api::remote_proxy::RemoteBinding],
) -> HashMap<String, String> {
    bindings
        .iter()
        .flat_map(|binding| {
            let source = match binding.source {
                crate::api::remote_proxy::RemoteBindingSource::Secret => "secret",
                crate::api::remote_proxy::RemoteBindingSource::PersonalCredential => {
                    "personal_credential"
                }
            }
            .to_owned();
            let placeholder_name = binding
                .placeholder
                .strip_prefix("${")
                .and_then(|value| value.strip_suffix('}'))
                .or_else(|| {
                    binding
                        .placeholder
                        .strip_prefix("{{")
                        .and_then(|value| value.strip_suffix("}}"))
                })
                .unwrap_or(&binding.placeholder)
                .to_owned();
            [
                (binding.name.clone(), source.clone()),
                (placeholder_name, source),
            ]
        })
        .collect()
}

/// The line an `agent run --remote` prints once the control plane has opened
/// its session. The binding values stay remote, so it counts bindings, not secrets.
fn remote_session_started_message(binding_count: usize) -> String {
    let noun = if binding_count == 1 {
        "binding"
    } else {
        "bindings"
    };
    format!("Remote agent session started ({binding_count} {noun})")
}

/// Returns the canonical source variables that must be removed from the child
/// environment before binding placeholders are installed.
fn remote_source_env_names(bindings: &[crate::api::remote_proxy::RemoteBinding]) -> Vec<String> {
    bindings
        .iter()
        .map(|binding| binding.source_name.clone())
        .collect()
}

#[tokio::main()]
pub async fn handle_cli(args: Cli) -> Exit {
    if let EntityType::Generate(cmd) = args.entity_type {
        return print_error(handle_generate_command(cmd, args.raw));
    }

    // `config telemetry ...` is handled before the config file is read, so
    // opting out never depends on config.toml being readable.
    if let EntityType::Config(ConfigCommand {
        subcommand: ConfigSubcommand::Telemetry(cmd),
    }) = args.entity_type
    {
        return print_error(handle_telemetry_command(cmd.subcommand, args.raw));
    }

    // Runs inside the agent's sandbox with no config or API key, and its
    // stdout is the MCP channel: nothing else may run or print first.
    if let EntityType::Agent(crate::cmd::agent::AgentCommand {
        subcommand:
            AgentSubcommand::Mcp(crate::cmd::agent::AgentMcpCommand {
                subcommand: crate::cmd::agent::AgentMcpSubcommand::Connect(cmd),
            }),
    }) = args.entity_type
    {
        return print_error(
            crate::handlers::agent::connect::handle_agent_mcp_connect_command(cmd).await,
        );
    }

    if let EntityType::Doctor(cmd) = args.entity_type {
        return match handle_doctor_command(cmd, args.raw, args.api_key).await {
            Ok(has_failures) => check_exit(has_failures),
            Err(e) => {
                eprintln!("{:?}", e);
                Exit::failed_with(classify_error(&e), 1)
            }
        };
    }

    let bare_agent_hook = is_bare_agent_hook(&args.entity_type);
    let config = config::get_config();
    if let Ok(config) = config {
        if let EntityType::Config(cmd) = args.entity_type {
            return print_error(handle_config_commands(cmd, &config, args.raw));
        } else if let EntityType::Setup(_) = args.entity_type {
            return print_error(setup(config));
        } else if let EntityType::Login(cmd) = args.entity_type {
            return print_error(handle_login_command(cmd, &config).await);
        }

        let profile_name = match config::resolve_profile_name(&config) {
            Ok(profile) => profile,
            Err(error) => {
                eprintln!("{}", error);
                return exit_for(Exit::failed(ErrorKind::Validation), bare_agent_hook);
            }
        };
        // A keyring that can't be read is reported when a key is stored and by
        // `doctor`, not on every command: on a server it never works, and the
        // key then comes from the credentials file or the environment.
        let mut secure_store_api_key = secure_store::get_api_key_for_profile(&profile_name)
            .ok()
            .flatten();
        let mut legacy_config_api_key = (profile_name == config::DEFAULT_PROFILE)
            .then(|| config.api_key.clone())
            .flatten();

        if secure_store_api_key.is_none() {
            if let Some(legacy_key) = legacy_config_api_key.clone() {
                if secure_store::set_api_key_for_profile(&profile_name, &legacy_key).is_ok() {
                    let _ = config::clear_legacy_api_key();
                    legacy_config_api_key = None;
                    // This command still runs with the key it just migrated.
                    secure_store_api_key = Some(legacy_key);
                }
            }
        }

        let (api_key, credential_source) = if let Some(api_key) = args.api_key {
            (Some(api_key), CredentialSource::CommandLine)
        } else if let Some(api_key) = get_stashbase_api_key() {
            (Some(api_key), CredentialSource::Environment)
        } else if let Some(api_key) = secure_store_api_key {
            (Some(api_key), CredentialSource::Profile)
        } else if let Some(api_key) = legacy_config_api_key {
            (Some(api_key), CredentialSource::LegacyConfig)
        } else {
            (None, CredentialSource::None)
        };

        let raw_output = args.raw;
        let silent = args.silent;

        let requires_api_key = args.entity_type.requires_api_key()
            && !uses_local_dependency_hook_broker(&args.entity_type);

        if requires_api_key && api_key.is_none() {
            let error = InputValidationError::MissingApiKey;
            match args.raw {
                false => {
                    if !silent {
                        eprintln!()
                    }

                    eprintln!("{}", error);
                }
                true => {
                    let json_str = error.format_error_output(args.raw).unwrap();
                    if !silent {
                        eprintln!()
                    }

                    eprintln!("{}", json_str);
                }
            }
            // The CLI itself calls this an authentication error.
            return Exit::failed_with(ErrorKind::Auth, 1);
        }

        // Local commands such as `agent logs` do not need Stashbase authentication.
        // Those that use a key only when there is one get `optional_api_key`.
        let agent_api_key = api_key.clone();
        let optional_api_key = agent_api_key.as_deref();
        let api_key = api_key.unwrap_or_default();

        let result: anyhow::Result<Exit> = match args.entity_type {
            EntityType::Whoami(WhoamiCommand { format }) => {
                let format = match format {
                    Some(format) => match format {
                        WhoamiOutputFormat::Json => OutputFormat::Json,
                        WhoamiOutputFormat::Table => OutputFormat::Table,
                        WhoamiOutputFormat::Plain => OutputFormat::Plain,
                    },
                    None => match (raw_output, config.ouput_format.and_then(|o| o.general)) {
                        (true, _) => OutputFormat::Json,
                        (false, Some(OutputFormat::Json)) => OutputFormat::Json,
                        (false, Some(OutputFormat::Table)) => OutputFormat::Table,
                        (false, Some(OutputFormat::Plain)) => OutputFormat::Plain,
                        _ => OutputFormat::Plain,
                    },
                };

                let args = GetCurrentAuthDetailsRequestArgs {
                    api_key,
                    profile_display: credential_source.profile_display(&profile_name),
                    format,
                    silent,
                };

                handle_whoami_command(args).await.into_exit()
            }
            EntityType::Project(cmd) => {
                let default_output_format = match config.ouput_format {
                    Some(o) => o.general,
                    None => None,
                };
                handle_project_commands(cmd, api_key, raw_output, silent, default_output_format)
                    .await
                    .into_exit()
            }
            EntityType::Vault(cmd) => crate::handlers::vaults::handle_vault_commands(
                cmd,
                api_key,
                raw_output,
                silent,
                config.ouput_format.and_then(|o| o.general),
            )
            .await
            .into_exit(),
            EntityType::Environment(cmd) => {
                let default_output_format = match config.ouput_format {
                    Some(o) => o.general,
                    None => None,
                };
                handle_environment_commands(cmd, api_key, raw_output, silent, default_output_format)
                    .await
                    .into_exit()
            }
            EntityType::Config(_) => {
                unreachable!()
            }
            EntityType::Setup(_) | EntityType::Login(_) => {
                unreachable!()
            }
            EntityType::Secret(cmd) => {
                // if no secrets output format is set use the general output format
                let default_secrets_output_format = match config.ouput_format {
                    Some(o) => match o.secrets {
                        Some(s) => Some(s),
                        None => match o.general {
                            Some(g) => match g {
                                OutputFormat::Plain => Some(SecretsOutputFormat::Plain),
                                OutputFormat::Table => Some(SecretsOutputFormat::Table),
                                OutputFormat::Json => Some(SecretsOutputFormat::Json),
                            },
                            None => None,
                        },
                    },
                    None => None,
                };
                match cmd.subcommand {
                    SecretSubcommand::Push(_) | SecretSubcommand::Pull(_)
                        if cmd.vault.is_some()
                            || cmd.project.is_some()
                            || cmd.environment.is_some()
                            || cmd.scope.is_some() =>
                    {
                        if !silent {
                            eprintln!();
                        }
                        eprintln!(
                            "{}",
                            InputValidationError::CmdArgs(
                                CmdArgInputValidationError::ScopeNotSupportedForCommand
                            )
                            .format_error_output(raw_output)
                            .unwrap_or_else(|_| "Error formatting validation error".to_string())
                        );
                        return Exit::failed(ErrorKind::Validation);
                    }
                SecretSubcommand::Pull(pull_cmd) => {
                    // Validate scope conflicts
                    if let Err(e) = pull_cmd.validate_scope_conflicts() {
                        if !silent {
                            eprintln!();
                        }

                        eprintln!(
                            "{}",
                            e.format_error_output(raw_output)
                                .unwrap_or_else(|_| "Error formatting validation error".to_string())
                        );
                        return Exit::failed(ErrorKind::Validation);
                    }

                    let args = HandlePullArgs {
                        api_key,
                        scope: pull_cmd.scope,
                        file: pull_cmd.config_file,
                        set: pull_cmd.set,
                        set_comments: pull_cmd.set_comment,
                        target_file: pull_cmd.file,
                        format: pull_cmd.format,
                        only: pull_cmd.only,
                        exclude: pull_cmd.exclude,
                        expand_refs: pull_cmd.expand_refs,
                        ignore_comments: pull_cmd.ignore_comments,
                        print_secrets: pull_cmd.print_secrets,
                        no_print_secrets: pull_cmd.no_print_secrets,
                        overwrite_file: pull_cmd.overwrite,
                        json_format: raw_output,
                        silent,
                    };

                    handle_pull(args).await.into_exit()
                }
                SecretSubcommand::Push(push_cmd) => {
                    // Validate scope conflicts
                    if let Err(e) = push_cmd.validate_scope_conflicts() {
                        if !silent {
                            eprintln!();
                        }

                        eprintln!(
                            "{}",
                            e.format_error_output(raw_output)
                                .unwrap_or_else(|_| "Error formatting validation error".to_string())
                        );
                        return Exit::failed(ErrorKind::Validation);
                    }

                    let args = HandlePushArgs {
                        api_key,
                        scope: push_cmd.scope,
                        config_file_path: push_cmd.config_file,
                        target_file: push_cmd.file,
                        format: push_cmd.format,
                        only: push_cmd.only,
                        exclude: push_cmd.exclude,
                        set: push_cmd.set,
                        set_comments: push_cmd.set_comment,
                        expand_refs: push_cmd.expand_refs,
                        ignore_comments: push_cmd.ignore_comments,
                        json_format: raw_output,
                        silent,
                    };

                    handle_push(args).await.into_exit()
                }
                    subcommand => {
                        let cmd = SecretArgs { subcommand, ..cmd };
                        handle_secrets_commands(
                            cmd,
                            api_key,
                            raw_output,
                            config.expand_refs,
                            silent,
                            default_secrets_output_format,
                        )
                        .await
                        .into_exit()
                    }
                }
            }
            EntityType::Webhooks(cmd) => {
                let default_output_format = match config.ouput_format {
                    Some(o) => o.general,
                    None => None,
                };
                handle_webhook_commands(cmd, api_key, silent, raw_output, default_output_format)
                    .await
                    .into_exit()
            }
            EntityType::Sandboxes(sandbox_cmd) => {
                crate::handlers::sandboxes::handle_sandbox_command(sandbox_cmd, api_key, raw_output, silent)
                    .await
                    .into_exit()
            }
            EntityType::Agent(agent_cmd) => match agent_cmd.subcommand {
                AgentSubcommand::Hooks(command) => {
                    handle_agent_hooks_commands(command, api_key).await.into_exit()
                }
                AgentSubcommand::Check(agent_check) => {
                    crate::handlers::agent::check::handle_agent_check_command(
                        agent_check,
                        silent,
                        raw_output,
                    )
                    .into_exit()
                }
                AgentSubcommand::Init(agent_init) => {
                    handle_agent_init_command(agent_init, silent, raw_output).into_exit()
                }
                AgentSubcommand::Sessions {
                    command: crate::cmd::agent::AgentSessionsSubcommand::List(command),
                } => {
                    crate::handlers::agent::sessions::handle_sessions(
                        command,
                        optional_api_key,
                        raw_output,
                        silent,
                    )
                    .await
                    .into_exit()
                }
                AgentSubcommand::Sessions {
                    command: crate::cmd::agent::AgentSessionsSubcommand::Revoke(command),
                } => {
                    crate::handlers::agent::sessions::handle_revoke(
                        command,
                        optional_api_key,
                        raw_output,
                        silent,
                    )
                    .await
                    .into_exit()
                }
                AgentSubcommand::Worktrees { command } => (match command {
                    crate::cmd::agent::AgentWorktreesSubcommand::List(_) => {
                        crate::handlers::agent::worktrees::handle_worktrees_list(raw_output)
                    }
                    crate::cmd::agent::AgentWorktreesSubcommand::Merge(command) => {
                        crate::handlers::agent::worktrees::handle_worktrees_merge(
                            command, raw_output, silent,
                        )
                    }
                    crate::cmd::agent::AgentWorktreesSubcommand::Clean(command) => {
                        crate::handlers::agent::worktrees::handle_worktrees_clean(
                            command, raw_output, silent,
                        )
                    }
                    crate::cmd::agent::AgentWorktreesSubcommand::Remove(command) => {
                        crate::handlers::agent::worktrees::handle_worktrees_remove(
                            command, raw_output, silent,
                        )
                    }
                })
                .into_exit(),
                AgentSubcommand::Docker(agent_docker) => match agent_docker.subcommand {
                    crate::cmd::agent::AgentDockerSubcommand::Cleanup(command) => {
                        crate::handlers::agent::docker::handle_docker_cleanup_command(
                            command, raw_output, silent,
                        )
                        .await
                        .into_exit()
                    }
                    crate::cmd::agent::AgentDockerSubcommand::Status(command) => {
                        crate::handlers::agent::docker::handle_docker_status_command(
                            command, raw_output,
                        )
                        .await
                        .into_exit()
                    }
                    crate::cmd::agent::AgentDockerSubcommand::Build(command) => {
                        crate::handlers::agent::docker::handle_docker_build_command(
                            command, raw_output, silent,
                        )
                        .await
                        .into_exit()
                    }
                    crate::cmd::agent::AgentDockerSubcommand::Doctor(command) => {
                        match crate::handlers::agent::docker::handle_docker_doctor_command(
                            command, raw_output,
                        )
                        .await
                        {
                            Ok(failed) => Ok(check_exit(failed)),
                            Err(error) => Err(error),
                        }
                    }
                    crate::cmd::agent::AgentDockerSubcommand::Shell(command) => {
                        crate::handlers::agent::docker::handle_docker_shell_command(command)
                            .await
                    }
                },
                AgentSubcommand::Logs(mut agent_logs) => (match agent_logs.subcommand.take() {
                    Some(AgentLogsSubcommand::List(list)) => {
                        handle_agent_logs(list.into(), raw_output).await
                    }
                    Some(AgentLogsSubcommand::Summary(summary)) => {
                        handle_agent_logs_summary(summary, silent, raw_output)
                    }
                    None => handle_agent_logs(agent_logs, raw_output).await,
                })
                .into_exit(),
                AgentSubcommand::Doctor(agent_doctor) => {
                    match handle_agent_doctor_command(agent_doctor, raw_output).await {
                        Ok(failed) => Ok(check_exit(failed)),
                        Err(error) => Err(error),
                    }
                }
                AgentSubcommand::Mcp(agent_mcp) => match agent_mcp.subcommand {
                    crate::cmd::agent::AgentMcpSubcommand::Tools(command) => {
                        handle_agent_mcp_tools_command(command, optional_api_key, raw_output, silent).await.into_exit()
                    }
                    crate::cmd::agent::AgentMcpSubcommand::Configure(command) => {
                        handle_agent_mcp_configure_command(command, optional_api_key, silent).await.into_exit()
                    }
                    crate::cmd::agent::AgentMcpSubcommand::Check(command) => {
                        match crate::handlers::agent::mcp::handle_agent_mcp_check_command(
                            command,
                            raw_output,
                        ) {
                            Ok(failed) => Ok(check_exit(failed)),
                            Err(error) => Err(error),
                        }
                    }
                    crate::cmd::agent::AgentMcpSubcommand::Connect(command) => {
                        crate::handlers::agent::connect::handle_agent_mcp_connect_command(command)
                            .await
                            .into_exit()
                    }
                    crate::cmd::agent::AgentMcpSubcommand::Verify(command) => {
                        match crate::handlers::agent::mcp::handle_agent_mcp_verify_command(
                            command,
                            raw_output,
                            optional_api_key,
                            silent,
                        )
                        .await
                        {
                            Ok(failed) => Ok(check_exit(failed)),
                            Err(error) => Err(error),
                        }
                    }
                },
                AgentSubcommand::McpTools(agent_mcp) => {
                    handle_agent_mcp_tools_command(agent_mcp, optional_api_key, raw_output, silent).await.into_exit()
                }
                AgentSubcommand::McpCheck(agent_mcp) => {
                    match crate::handlers::agent::mcp::handle_agent_mcp_check_command(
                        agent_mcp,
                        raw_output,
                    ) {
                        Ok(failed) => Ok(check_exit(failed)),
                        Err(error) => Err(error),
                    }
                }
                AgentSubcommand::Validate(agent_validate) => {
                    match handle_agent_validate_command(agent_validate, raw_output).await {
                        Ok(failed) => Ok(check_exit(failed)),
                        Err(error) => Err(error),
                    }
                }
                AgentSubcommand::Allow(agent_allow) => {
                    crate::handlers::agent::allow::handle_agent_allow_command(
                        agent_allow,
                        silent,
                        raw_output,
                    )
                    .into_exit()
                }
                AgentSubcommand::Explain(agent_explain) => {
                    handle_agent_explain_command(agent_explain, silent, raw_output).into_exit()
                }
                AgentSubcommand::Policy(agent_policy) => match agent_policy.subcommand {
                    crate::cmd::agent::AgentPolicySubcommand::Test(agent_policy_test) => {
                        match handle_agent_policy_test_command(
                            agent_policy_test,
                            silent,
                            raw_output,
                        ) {
                            Ok(failed) => Ok(check_exit(failed)),
                            Err(error) => Err(error),
                        }
                    }
                },
                AgentSubcommand::Profiles(agent_profiles) => {
                    handle_agent_profiles_command(agent_profiles, silent, raw_output).into_exit()
                }
                AgentSubcommand::Run(agent_run) => async {
                    if agent_run.cloud {
                        return crate::handlers::sandboxes::handle_cloud_agent_run(
                            &agent_run, &api_key, silent,
                        )
                        .await;
                    }
                    if agent_run.ssh.is_some() {
                        return crate::handlers::ssh::handle_ssh_agent_run(&agent_run, silent);
                    }
                    let explicit_profile = agent_run
                        .policy_file
                        .as_deref()
                        .map(config::get_explicit_agent_profile)
                        .transpose()?;
                    // `profile_source` labels the audit record: the profile file,
                    // whichever location it came from.
                    let (profile, directory_source, profile_path, profile_source) =
                        match explicit_profile {
                            Some(profile) => (
                                Some(profile.profile),
                                Some(profile.source.clone()),
                                Some(profile.path),
                                Some(profile.source),
                            ),
                            None => match config::select_agent_profile(
                                &agent_run.profile,
                                agent_run.profile_source,
                            )? {
                                Some(selected) => (
                                    Some(selected.loaded.profile),
                                    selected.from_directory.then(|| selected.loaded.source.clone()),
                                    Some(selected.loaded.path),
                                    Some(selected.loaded.source),
                                ),
                                None => (None, None, None, None),
                            },
                        };
                    let loaded_from_directory = directory_source.is_some();

                    let Some(mut profile) = profile else {
                        let source = match agent_run.profile_source {
                            AgentProfileSource::Global => "global",
                            AgentProfileSource::Directory => "directory",
                            AgentProfileSource::Auto => "global or directory",
                        };
                        eprintln!(
                            "Agent profile '{}' was not found in the {source} config.",
                            agent_run.profile,
                        );
                        return Ok(Exit::failed(ErrorKind::Validation));
                    };

                    if !silent {
                        if let Some(hint) = crate::handlers::ssh::detached_agent_hint(
                            |name| std::env::var(name).ok(),
                            std::io::IsTerminal::is_terminal(&std::io::stdin()),
                        ) {
                            eprintln!("{} {hint}", "Note:".yellow_if_tty_stderr());
                        }
                    }
                    profile.sandbox.backend =
                        profile.sandbox.backend.with_cli_override(agent_run.docker_sandbox);
                    if let Some(image) = &agent_run.docker_image {
                        profile.sandbox.image = Some(image.clone());
                        profile.sandbox.dockerfile = None;
                        profile.sandbox.backend = crate::models::agent::SandboxBackend::Docker;
                    } else if let Some(dockerfile) = &agent_run.docker_dockerfile {
                        profile.sandbox.dockerfile = Some(dockerfile.clone());
                        profile.sandbox.image = None;
                        profile.sandbox.backend = crate::models::agent::SandboxBackend::Docker;
                    }
                    if let Some(memory) = &agent_run.docker_memory {
                        profile.sandbox.memory = Some(memory.clone());
                    }
                    if let Some(cpus) = &agent_run.docker_cpus {
                        profile.sandbox.cpus = Some(cpus.clone());
                    }
                    if let Some(worktree) = agent_run.worktree {
                        profile.workspace.worktree = worktree;
                    }
                    if agent_run.resume.is_some() {
                        if agent_run.worktree == Some(false) {
                            anyhow::bail!("--resume continues a worktree run; it can't be combined with --worktree=false");
                        }
                        profile.workspace.worktree = true;
                    }
                    for path in &agent_run.docker_isolated_paths {
                        if !profile.sandbox.isolated_paths.contains(path) {
                            profile.sandbox.isolated_paths.push(path.clone());
                        }
                    }
                    // Flag values get the same checks as the profile's, sensitive-value
                    // check included: they still reach the agent in plaintext.
                    for (name, value) in &agent_run.config_env {
                        profile.config_env.insert(
                            name.clone(),
                            crate::models::agent::AgentEnvValue::Plain(
                                crate::models::agent::AgentEnvScalar::String(value.clone()),
                            ),
                        );
                    }
                    crate::handlers::agent::validate::ensure_profile_is_valid_for_run(&profile)?;
                    // Checked again where runs start (`handlers::run::entry`); here it
                    // fails before any secrets are loaded.
                    crate::handlers::agent::validate::ensure_working_directory_is_safe_for_run()?;
                    if !loaded_from_directory {
                        crate::handlers::run::extra_paths::ensure_global_entries_are_anchored(
                            &profile.workspace.extra_paths,
                        )
                        .map_err(|error| anyhow::anyhow!("Agent profile is invalid:\n- Workspace extra paths: {error}"))?;
                    }
                    crate::handlers::agent::env_check::confirm_config_env(&profile, silent)?;
                    crate::handlers::agent::env_check::warn_inherited_env(&profile, &agent_run.profile, silent);
                    // Egress policy is meaningful only when the child cannot opt out of
                    // its proxy environment. Contain every session to the loopback
                    // proxy, including remote sessions, so `env -u HTTPS_PROXY …` is
                    // not a direct-network fallback.
                    let network_sandbox = true;

                    if loaded_from_directory
                        && matches!(agent_run.profile_source, AgentProfileSource::Auto)
                        && agent_run.policy_file.is_none()
                        && !silent
                    {
                        eprintln!(
                            "Warning: Loaded agent profile '{}' from {}. Review this repository policy before granting secrets.",
                            agent_run.profile,
                            directory_source.as_deref().unwrap(),
                        );
                    }

                    if loaded_from_directory && !silent {
                        if let Some(warning) = directory_profile_git_warning(
                            profile_path
                                .as_deref()
                                .context("Agent profile source path is unavailable")?,
                            directory_source.as_deref().unwrap(),
                        ) {
                            eprintln!("Warning: {warning}");
                        }
                    }

                    let requested_hooks = profile.requested_hooks();
                    let hooks = enabled_hooks(&profile, &api_key);
                    if !silent {
                        eprintln!("Network sandbox: enabled");
                        if profile.sandbox.backend
                            == crate::models::agent::SandboxBackend::Docker
                        {
                            eprintln!("Sandbox backend: Docker (container-isolated)");
                        }
                        print_agent_egress_warnings(&profile);
                        eprintln!("API hook broker: {}", hooks.label());
                        if requested_hooks.any() && !hooks.any() {
                            eprintln!(
                                "Warning: allow_hooks is configured but no API key is available; API hooks are disabled."
                            );
                        }
                    }

                    let egress_only = profile.secrets.bindings.is_empty()
                        && profile.personal_credentials.is_empty();
                    if egress_only && !matches!((&profile.file, &profile.secrets.project, &profile.secrets.environment), (None, None, None)) {
                        eprintln!(
                            "Egress-only agent profile '{}' must not define 'file' or a [secrets] source.",
                            agent_run.profile
                        );
                        return Ok(Exit::failed(ErrorKind::Validation));
                    }
                    if let Some(error) = profile.secret_source_error().filter(|_| !egress_only) {
                        eprintln!(
                            "Agent profile '{}' has an invalid secret source. {error}",
                            agent_run.profile
                        );
                        return Ok(Exit::failed(ErrorKind::Validation));
                    }
                    if egress_only && !silent {
                        eprintln!(
                            "Warning: Egress-only profile. No Stashbase-managed secrets are granted to this agent."
                        );
                    }
                    if let Some(note) =
                        crate::handlers::agent::validate::linux_unix_socket_note(&profile)
                    {
                        if !silent {
                            eprintln!("Note: allow_network_listeners: {note}");
                        }
                    }

                    let is_remote = agent_run.remote;
                    if !is_remote && !profile.personal_credentials.is_empty() {
                        let error = InputValidationError::Run(
                            crate::models::validation::RunInputValidationError::PersonalCredentialsRequireRemote,
                        );
                        eprintln!(
                            "\n{}",
                            error
                                .format_error_output(raw_output)
                                .unwrap_or_else(|_| "Error formatting validation error".to_owned())
                        );
                        return Ok(Exit::failed_with(ErrorKind::Other, 1));
                    }
                    let secret_bindings = profile
                        .secrets
                        .bindings
                        .iter()
                        .map(|(name, secret)| {
                            let child_name = secret_child_name(name, secret, is_remote);
                            (secret.from.clone().unwrap_or_else(|| name.clone()), child_name)
                        })
                        .collect::<HashMap<_, _>>();
                    let sources = profile
                        .secrets
                        .bindings
                        .iter()
                        .map(|(name, secret)| profile.resolved_source(name, secret))
                        .collect::<HashSet<_>>();
                    if sources.len() != profile.secrets.bindings.len() {
                        eprintln!(
                            "Agent profile '{}' maps more than one binding to the same source secret.",
                            agent_run.profile
                        );
                        return Ok(Exit::failed(ErrorKind::Validation));
                    }

                    let mut policy = ProxyPolicy {
                        secret_policies: profile
                            .secrets
                            .bindings
                            .iter()
                            .chain(profile.personal_credentials.iter())
                            .map(|(name, secret)| {
                                let policy = if secret.rules.is_empty() {
                                    SecretHttpPolicy::LegacyHosts(
                                        secret.hosts.iter().cloned().collect::<HashSet<_>>(),
                                    )
                                } else {
                                    SecretHttpPolicy::Rules(
                                        secret.rules.clone(),
                                    )
                                };
                                let child_name = secret_child_name(name, secret, is_remote);
                                (child_name, policy)
                            })
                            .collect::<HashMap<_, _>>(),
                        secret_injections: profile
                            .secrets
                            .bindings
                            .iter()
                            .chain(profile.personal_credentials.iter())
                            .filter_map(|(name, secret)| {
                                if secret.header.is_none() && secret.value_template.is_none() {
                                    return None;
                                }
                                let header = secret
                                    .header
                                    .clone()
                                    .unwrap_or_else(|| "authorization".to_owned());
                                let default_template = if header.eq_ignore_ascii_case("authorization") {
                                    "Bearer {value}"
                                } else {
                                    "{value}"
                                };
                                Some((
                                    secret_child_name(name, secret, is_remote),
                                    SecretInjection {
                                        value_template: secret
                                            .value_template
                                            .clone()
                                            .unwrap_or_else(|| default_template.to_owned()),
                                        header,
                                    },
                                ))
                            })
                            .collect(),
                        allowed_egress_hosts: profile
                            .egress_hosts
                            .clone()
                            .unwrap_or_default()
                            .into_iter()
                            .collect(),
                        denied_hosts: profile
                            .deny_hosts
                            .clone()
                            .unwrap_or_default()
                            .into_iter()
                            .collect(),
                        denied_read_paths: profile.filesystem.deny_read.clone(),
                        denied_write_paths: profile.filesystem.deny_write.clone(),
                        allow_network_listeners: profile.allow_network_listeners,
                        egress_hosts_configured: profile.egress_hosts.is_some(),
                        strict_deny: true,
                        mcp_rules: compiled_mcp_rules(&profile)
                            .into_iter()
                            .chain(compiled_stdio_mcp_rules(&profile))
                            .collect(),
                        backend: profile.sandbox.backend,
                        sandbox_image: profile.sandbox.image.clone(),
                        sandbox_dockerfile: profile.sandbox.dockerfile.clone(),
                        sandbox_memory: profile.sandbox.memory.clone(),
                        sandbox_cpus: profile.sandbox.cpus.clone(),
                        worktree: profile.workspace.worktree,
                        worktree_resume: agent_run.resume.clone(),
                        sandbox_isolated_paths: profile.sandbox.isolated_paths.clone(),
                        workspace_extra_paths: profile.workspace.extra_paths.clone(),
                        config_env: profile
                            .config_env
                            .iter()
                            .map(|(name, value)| (name.clone(), value.value()))
                            .collect(),
                        child_env_names: child_env_names(&profile, is_remote),
                        stdio_mcp_servers: stdio_mcp_servers(&profile),
                    };
                    let policy_fingerprint = policy.fingerprint();
                    // Added after the fingerprint: these are this machine's
                    // paths, the same for every profile, and not part of the
                    // profile's policy. Always on, like `credentials.toml`
                    // being unreadable: the agent must not be able to edit
                    // the profile or config its next run will load.
                    let config_dir = crate::config::config::get_config_path()
                        .ok()
                        .and_then(|path| path.parent().map(Path::to_path_buf));
                    match policy.backend {
                        // The container never sees the config directory.
                        crate::models::agent::SandboxBackend::Docker => {
                            create_agent_config_folders(None, &std::env::current_dir()?);
                        }
                        crate::models::agent::SandboxBackend::Native
                            if cfg!(target_os = "linux") =>
                        {
                            create_agent_config_folders(
                                config_dir.as_deref(),
                                &std::env::current_dir()?,
                            );
                        }
                        crate::models::agent::SandboxBackend::Native => {}
                    }
                    policy.denied_write_paths.extend(agent_config_protected_paths(
                        config_dir.as_deref(),
                        &std::env::current_dir()?,
                        profile_path.as_deref(),
                    ));
                    let profile_source = profile_source
                        .clone()
                        .context("Agent profile source is unavailable")?;
                    let profile_provenance = ProfileAuditProvenance::from_file(
                        profile_source,
                        profile_path.as_deref().context("Agent profile source path is unavailable")?,
                    )?;
                    let telemetry_profile_source = if agent_run.policy_file.is_some() {
                        crate::telemetry::event::ProfileSource::File
                    } else if loaded_from_directory {
                        crate::telemetry::event::ProfileSource::Directory
                    } else {
                        crate::telemetry::event::ProfileSource::Global
                    };
                    crate::telemetry::prepare_agent_run(
                        telemetry_profile_source,
                        agent_run.remote,
                        match profile.sandbox.backend {
                            crate::models::agent::SandboxBackend::Docker => {
                                crate::telemetry::event::SandboxKind::Docker
                            }
                            crate::models::agent::SandboxBackend::Native => {
                                crate::telemetry::event::SandboxKind::Native
                            }
                        },
                        profile.workspace.worktree,
                        agent_run.audit_log,
                    );
                    let local_session_id = format!("ags_{}", ShortUuid::generate());
                    let audit_log = (!agent_run.remote)
                        .then(|| {
                            agent_run.audit_log.then(|| {
                                ProxyAuditLog::local_with_session_id(
                                    &agent_run.profile,
                                    local_session_id.clone(),
                                    policy_fingerprint.clone(),
                                )
                                .map(|audit_log| audit_log.with_profile_provenance(profile_provenance.clone())
.with_config_env_names(profile.config_env.keys().cloned().collect()))
                            })
                        })
                        .flatten()
                        .transpose()?;
                    if let Some(audit_log) = &audit_log {
                        if !silent {
                            eprintln!("Audit session: {}", audit_log.session_id());
                            eprintln!("Policy fingerprint: {}", audit_log.policy_fingerprint());
                            eprintln!("Audit log: {}", audit_log.path().display());
                        }
                    }
                    if agent_run.remote {
                        if profile.file.is_some()
                            || (profile.secrets.bindings.is_empty()
                                && profile.personal_credentials.is_empty())
                        {
                            anyhow::bail!("--remote requires Stashbase-managed secret or personal credential bindings and does not support local-file or egress-only profiles.");
                        }
                        if let Some(host) =
                            crate::handlers::agent::validate::remote_ipv6_host(&profile)
                        {
                            anyhow::bail!(
                                "{}: '{host}'.",
                                crate::handlers::agent::validate::REMOTE_IPV6_UNSUPPORTED
                            );
                        }
                        let (project, environment) = if profile.secrets.bindings.is_empty() {
                            (None, None)
                        } else {
                            profile.secrets.session_scope()
                        };
                        // Keep ordinary egress separate from per-secret destinations. The
                        // control plane applies `egress_hosts` to uncredentialed requests and
                        // each binding's `hosts` only when it injects that secret.
                        let egress_hosts = profile
                            .egress_hosts
                            .clone()
                            .unwrap_or_default()
                            .into_iter()
                            .collect::<Vec<_>>();
                        let deny_hosts = profile.deny_hosts.clone().unwrap_or_default();
                        let bindings = remote_bindings(&profile);
                        let mcp_rules = compiled_mcp_rules(&profile)
                            .into_iter()
                            .map(crate::api::remote_proxy::RemoteMcpRule::from)
                            .collect();
                        let session_request = crate::api::remote_proxy::RemoteProxySessionRequest {
                            api_key: api_key.clone(),
                            project_identifier: project,
                            environment_identifier: environment,
                            egress_hosts,
                            deny_hosts,
                            bindings: bindings.clone(),
                            mcp_rules,
                            agent_type: Some(infer_remote_agent_type(&agent_run.command).to_owned()),
                            session_purpose: None,
                            previous_session_token: None,
                            routing_mode: Some(
                                agent_run
                                    .remote_mode
                                    .unwrap_or(crate::handlers::run::routing::RemoteMode::Credential),
                            ),
                        };
                        let mut session_spinner = (!silent).then(|| {
                            crate::utils::spinner::new_spinner(
                                "Starting remote agent session...",
                                crate::utils::spinner::Streams::Stderr,
                            )
                        });
                        let session_result =
                            crate::api::remote_proxy::create_session(&session_request, raw_output)
                                .await;
                        if let Some(mut spinner) = session_spinner.take() {
                            spinner.clear();
                        }
                        let session = session_result
                            // The Agent Proxy setup follows startup warnings. Keep its
                            // formatted API error visually distinct without changing
                            // output spacing for every other CLI command.
                            .map_err(|error| anyhow::anyhow!("\n{error}"))?;
                        if !silent {
                            eprintln!(
                                "{} {}",
                                "✓".green_if_tty_stderr(),
                                remote_session_started_message(bindings.len())
                            );
                        }
                        let token = session.session_token.clone();
                        let routing = match crate::handlers::run::routing::resolve_session_routing(
                            &session,
                            &bindings,
                            &[],
                        ) {
                            Ok(routing) => routing,
                            Err(error) => {
                                crate::api::remote_proxy::revoke_session(api_key.clone(), &token).await;
                                return Err(error);
                            }
                        };
                        if !silent {
                            eprintln!("{}", routing_summary(&routing, session_request.routing_mode, session.routing_mode.is_some()));
                        }
                        crate::telemetry::set_agent_run_remote_mode(routing.mode);
                        let routing = Arc::new(RwLock::new(routing));
                        let remote_audit_log = match agent_run
                            .audit_log
                            .then(|| {
                                let binding_sources = audit_binding_sources(&bindings);
                                ProxyAuditLog::local_with_session_id(
                                    &agent_run.profile,
                                    session.session_id.clone(),
                                    policy_fingerprint.clone(),
                                )
                                .map(|audit_log| {
                                    audit_log
                                        .with_profile_provenance(profile_provenance.clone())
.with_config_env_names(profile.config_env.keys().cloned().collect())
                                        .with_binding_sources(binding_sources)
                                        .with_routing(routing.clone())
                                })
                            })
                            .transpose()
                        {
                            Ok(audit_log) => audit_log,
                            Err(error) => {
                                crate::api::remote_proxy::revoke_session(api_key.clone(), &token).await;
                                return Err(error);
                            }
                        };
                        if let Some(audit_log) = &remote_audit_log {
                            if !silent {
                                eprintln!("Audit session: {}", audit_log.session_id());
                                eprintln!("Policy fingerprint: {}", audit_log.policy_fingerprint());
                                eprintln!("Audit log: {}", audit_log.path().display());
                            }
                        }
                        let child_env = child_env_names(&profile, true);
                        let source_env_names = remote_source_env_names(&bindings);
                        let sandbox_image_tag = (profile.sandbox.backend
                            == crate::models::agent::SandboxBackend::Docker)
                            .then(|| {
                                crate::handlers::run::docker_sandbox::AgentImageSource::from_profile(
                                    profile.sandbox.image.as_deref(),
                                    profile.sandbox.dockerfile.as_deref(),
                                )
                                .image_tag()
                            });
                        let command = match remote_codex_command_with_mcp_binding_headers(
                            &agent_run.command,
                            &bindings,
                            &child_env,
                            sandbox_image_tag
                                .as_deref()
                                .map(|image| (profile.sandbox.backend, image)),
                        ) {
                            Ok(command) => command,
                            Err(error) => {
                                crate::api::remote_proxy::revoke_session(api_key.clone(), &token)
                                    .await;
                                return Err(error);
                            }
                        };
                        let placeholders = bindings
                            .into_iter()
                            .map(|binding| (binding.name, binding.placeholder))
                            .collect();
                        let protocol = match session.protocol.as_str() {
                            "http/1.1-custom" => crate::handlers::run::proxy::RemoteProxyProtocol::Custom,
                            "http/1.1-forward-proxy-tls-intercept" => crate::handlers::run::proxy::RemoteProxyProtocol::ForwardProxyTlsIntercept,
                            value => {
                                crate::api::remote_proxy::revoke_session(api_key.clone(), &token).await;
                                anyhow::bail!("Agent Proxy returned an unsupported protocol: {value}");
                            }
                        };
                        let remote_ca_file = match provision_remote_session_ca(&session) {
                            Ok(path) => path,
                            Err(error) => {
                                crate::api::remote_proxy::revoke_session(api_key.clone(), &token).await;
                                return Err(error);
                            }
                        };
                        let remote_transport_identity =
                            remote_session_transport_identity(&session)?;
                        let proxy_url = session.proxy_url.clone();
                        let initial_state = match remote_session_state(&session) {
                            Ok(state) => state,
                            Err(error) => {
                                crate::api::remote_proxy::revoke_session(api_key.clone(), &token)
                                    .await;
                                return Err(error);
                            }
                        };
                        let remote_session = Arc::new(RwLock::new(initial_state));
                        crate::api::remote_proxy::register_agent_run_cleanup(
                            api_key.clone(),
                            token.clone(),
                        );
                        // Install signal interception only for a run that has a remote
                        // session to end. Installing it at CLI startup would replace the
                        // normal SIGINT/SIGTERM behavior for every Stashbase command.
                        install_remote_agent_shutdown_handler();
                        let (rotation_stop, rotation_task) = spawn_remote_session_rotation(
                            session_request,
                            session,
                            remote_session.clone(),
                            remote_transport_identity,
                            routing.clone(),
                        );
                        let result = handle_remote_agent_run(
                            api_key.clone(),
                            hooks,
                            command,
                            policy,
                            crate::handlers::run::proxy::RemoteProxyConfig { proxy_url, session: remote_session.clone(), placeholders, child_env, protocol, ca_file: remote_ca_file, routing },
                            agent_run.proxy_port,
                            network_sandbox,
                            agent_run.trust_proxy_ca,
                            remote_audit_log,
                            source_env_names,
                            silent,
                        ).await;
                        let _ = rotation_stop.send(true);
                        let _ = rotation_task.await;
                        let current_token = remote_session
                            .read()
                            .map(|session| session.token.clone())
                            .unwrap_or(token);
                        crate::api::remote_proxy::end_agent_run(api_key, &current_token).await;
                        crate::api::remote_proxy::clear_agent_run_cleanup();
                        return result.into_exit();
                    }
                    let print_local_session_id = audit_log.is_none();
                    let local_session = if agent_run.remote {
                        None
                    } else {
                        Some(crate::handlers::agent::sessions::LocalAgentSessionGuard::start(
                            local_session_id.clone(),
                        )?)
                    };
                    let args = HandleRunArgs {
                        api_key,
                        project: profile.secrets.project,
                        environment: profile.secrets.environment,
                        command: agent_run.command,
                        proxy: true,
                        proxy_port: agent_run.proxy_port,
                        proxy_policy: Some(policy),
                        trust_proxy_ca: agent_run.trust_proxy_ca,
                        sandbox: network_sandbox,
                        audit_log,
                        secret_bindings: secret_bindings.clone(),
                        allow_file_override: true,
                        only: secret_bindings
                            .keys()
                            .filter(|source| crate::models::agent::SecretSource::parse(source).vault.is_none())
                            .cloned()
                            .collect(),
                        exclude: Vec::new(),
                        set: Vec::new(),
                        set_comments: Vec::new(),
                        print_secrets: None,
                        no_print_secrets: true,
                        hooks,
                        local_session,
                        config_file: None,
                        file: profile.file,
                        expand_refs: None,
                        json_format: raw_output,
                        silent,
                        scope: None,
                    };
                    if !silent && !agent_run.remote && print_local_session_id {
                        eprintln!("Agent session: {local_session_id}");
                    }
                    handle_load_env_run(args).await.into_exit()
                }
                .await,
            },
            EntityType::Run(run_cmd) => {
                // Validate scope conflicts
                if let Err(err) = run_cmd.validate_scope_conflicts() {
                    match err.format_error_output(raw_output) {
                        Ok(formatted_err) => {
                            if !silent {
                                eprintln!();
                            }

                            eprintln!("{}", formatted_err);
                            return Exit::failed(ErrorKind::Validation);
                        }
                        Err(format_err) => {
                            eprintln!("Error formatting validation error: {:?}", format_err);
                            return Exit::failed(ErrorKind::Other);
                        }
                    }
                }

                let args = HandleRunArgs {
                    api_key,
                    environment: match run_cmd.vault {
                        Some(_) => Some(crate::models::vaults::VAULT_ENVIRONMENT.to_owned()),
                        None => run_cmd.environment,
                    },
                    project: run_cmd.vault.or(run_cmd.project),
                    command: run_cmd.command,
                    proxy: run_cmd.proxy,
                    proxy_port: run_cmd.proxy_port,
                    proxy_policy: None,
                    trust_proxy_ca: false,
                    sandbox: false,
                    audit_log: None,
                    secret_bindings: HashMap::new(),
                    allow_file_override: false,
                    exclude: run_cmd.exclude,
                    only: run_cmd.only,
                    set: run_cmd.set,
                    set_comments: run_cmd.set_comment,
                    config_file: run_cmd.config_file,
                    file: run_cmd.file,
                    expand_refs: run_cmd.expand_refs,
                    print_secrets: run_cmd.print_secrets,
                    no_print_secrets: run_cmd.no_print_secrets,
                    json_format: raw_output,
                    silent,
                    scope: run_cmd.scope,
                    hooks: crate::models::agent::EnabledHooks::default(),
                    local_session: None,
                };

                handle_load_env_run(args).await.into_exit()
            }
            EntityType::Scan(cmd) => handle_scan_commands(cmd, api_key, raw_output, silent)
                .await
                .into_exit(),
            EntityType::Open => handle_open_dashboard(api_key, silent).await.into_exit(),
            EntityType::Ssh(cmd) => {
                crate::handlers::ssh::handle_ssh_command(cmd, raw_output, silent).into_exit()
            }
            EntityType::Generate(_) => unreachable!(),
            EntityType::Doctor(_) => unreachable!(),
        };

        let exit = match result {
            Ok(exit) => exit,
            Err(err) => {
                if REQUEST_ABORTED.load(Ordering::SeqCst) {
                    // A handler that already printed its own error (e.g. `--json`) keeps it alone.
                    if needs_printing(&err) {
                        eprintln!("{}", "Request aborted".red_if_tty_stderr());
                    }
                    return Exit::code(130);
                }
                if needs_printing(&err) {
                    eprintln!("{:?}", err);
                }
                Exit::from(err)
            }
        };
        exit_for(exit, bare_agent_hook)
    } else {
        if let EntityType::Config(cmd) = args.entity_type {
            if let ConfigSubcommand::Reset(_) = cmd.subcommand {
                return print_error(handle_config_commands(cmd, &Config::new(), args.raw));
            }
        }

        let err = config.unwrap_err();
        if REQUEST_ABORTED.load(Ordering::SeqCst) {
            eprintln!("{}", "Request aborted".red_if_tty_stderr());
            return Exit::code(130);
        }
        // An unreadable or malformed config file.
        eprintln!("{:?}", err);
        exit_for(Exit::failed(ErrorKind::Validation), bare_agent_hook)
    }
}

/// Prints an error the way every handler does, unless the handler already
/// printed it, and fails the command.
fn print_error(result: anyhow::Result<()>) -> Exit {
    match result {
        Ok(()) => Exit::ok(),
        Err(error) => {
            if needs_printing(&error) {
                eprintln!("{:?}", error);
            }
            Exit::from(error)
        }
    }
}

/// For checks (`doctor`, `validate`, ...) whose `Ok(true)` means a check
/// failed: they exit 1 without an error value to classify.
fn check_exit(failed: bool) -> Exit {
    if failed {
        Exit::failed_with(ErrorKind::Other, 1)
    } else {
        Exit::ok()
    }
}

/// The bare `agent hooks` invocation: Claude Code, Codex and Cursor run it
/// before tool calls and read its exit code, so its failures keep exiting 0.
fn is_bare_agent_hook(entity_type: &EntityType) -> bool {
    matches!(
        entity_type,
        EntityType::Agent(crate::cmd::agent::AgentCommand {
            subcommand: AgentSubcommand::Hooks(command),
        }) if command.subcommand.is_none()
    )
}

fn exit_for(exit: Exit, bare_agent_hook: bool) -> Exit {
    if bare_agent_hook {
        exit.zero_on_failure()
    } else {
        exit
    }
}

fn uses_local_dependency_hook_broker(entity_type: &EntityType) -> bool {
    uses_local_dependency_hook_broker_mode(
        entity_type,
        std::env::var(crate::api::dependencies::HOOK_MODE_ENV)
            .ok()
            .as_deref(),
    )
}

fn enabled_hooks(
    profile: &crate::models::agent::AgentProfile,
    api_key: &str,
) -> crate::models::agent::EnabledHooks {
    if api_key.is_empty() {
        crate::models::agent::EnabledHooks::default()
    } else {
        profile.requested_hooks()
    }
}

fn uses_local_dependency_hook_broker_mode(entity_type: &EntityType, mode: Option<&str>) -> bool {
    matches!(
        entity_type,
        EntityType::Agent(crate::cmd::agent::AgentCommand {
            subcommand: AgentSubcommand::Hooks(crate::cmd::deps::AgentHooksCommand {
                subcommand: None,
            }),
        })
    ) && matches!(mode, Some("broker" | "disabled"))
}

#[derive(Clone, Copy)]
enum CredentialSource {
    CommandLine,
    Environment,
    Profile,
    LegacyConfig,
    None,
}

impl CredentialSource {
    fn profile_display(self, profile_name: &str) -> String {
        match self {
            Self::CommandLine => format!("{profile_name} (API key overridden by --api-key)"),
            Self::Environment => {
                format!("{profile_name} (API key overridden by STASHBASE_API_KEY)")
            }
            Self::LegacyConfig => format!("{profile_name} (using the key in config.toml)"),
            Self::Profile | Self::None => profile_name.to_owned(),
        }
    }
}

async fn handle_agent_logs(command: AgentLogsCommand, json: bool) -> anyhow::Result<()> {
    if command.limit == 0 || command.limit > 1_000 {
        anyhow::bail!("--limit must be between 1 and 1000.");
    }
    let since = command
        .since
        .as_deref()
        .map(parse_audit_duration)
        .transpose()?;
    let filter = ProxyAuditLogFilter {
        profile: command.profile,
        action: command.action,
        reason: command.reason,
        host: command.host,
        session: command.session,
        id: command.id,
    };
    if !command.follow {
        let events = read_local_proxy_audit_logs(command.limit, since, &filter)?;
        if json {
            println!("{}", get_formatted_json_string(&events, true)?);
        } else {
            for event in &events {
                print_audit_event(event, false)?;
            }
        }
        return Ok(());
    }

    let mut displayed = HashSet::new();

    loop {
        if REQUEST_ABORTED.load(Ordering::SeqCst) {
            return Ok(());
        }
        for event in read_local_proxy_audit_logs(command.limit, since, &filter)? {
            if !displayed.insert(event.clone()) {
                continue;
            }
            print_audit_event(&event, json)?;
        }

        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

impl From<AgentLogsListCommand> for AgentLogsCommand {
    fn from(command: AgentLogsListCommand) -> Self {
        Self {
            subcommand: None,
            limit: command.limit,
            since: command.since,
            profile: command.profile,
            action: command.action,
            reason: command.reason,
            host: command.host,
            session: command.session,
            id: command.id,
            follow: command.follow,
        }
    }
}

fn handle_agent_logs_summary(
    command: AgentLogsSummaryCommand,
    silent: bool,
    json: bool,
) -> anyhow::Result<()> {
    if command.limit == 0 || command.limit > 1_000 {
        anyhow::bail!("--limit must be between 1 and 1000.");
    }
    let since = command
        .since
        .as_deref()
        .map(parse_audit_duration)
        .transpose()?;
    let filter = ProxyAuditLogFilter {
        profile: command.profile,
        action: command.action,
        reason: command.reason,
        host: command.host,
        session: command.session,
        id: command.id,
    };
    let report = summarize_audit_events(
        read_local_proxy_audit_logs(command.limit, since, &filter)?,
        command.limit,
        command.since.clone(),
        command.group_by,
    );
    if !silent {
        println!();
    }
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    println!("Agent proxy audit summary");
    println!(
        "Events: {} (newest matching events; limit {})",
        report.events, command.limit
    );
    println!("Requests: {}", report.requests);
    println!("Injected: {}", report.injected);
    println!("Forwarded without credential: {}", report.forwarded);
    println!("Denied: {}", report.denied);
    println!("Uploaded: {}", format_bytes(report.request_bytes));
    println!("Downloaded: {}", format_bytes(report.response_bytes));
    if !report.groups.is_empty() {
        println!();
        println!("Grouped by {}:", report.group_by.unwrap_or_default());
        print_audit_group_summary_table(&report.groups);
    }
    if !report.denied_by.is_empty() {
        println!();
        println!("Denied by:");
        print_denied_summary_table(&report.denied_by);
    }
    Ok(())
}

fn print_audit_group_summary_table(entries: &[AuditGroupSummary]) {
    print!("{}", format_audit_group_summary_table(entries));
}

fn format_audit_group_summary_table(entries: &[AuditGroupSummary]) -> String {
    let rows = entries
        .iter()
        .map(|entry| AuditGroupSummaryRow {
            group: entry.value.clone(),
            events: entry.events,
            requests: entry.requests,
            denied: entry.denied,
            uploaded: format_bytes(entry.request_bytes),
            downloaded: format_bytes(entry.response_bytes),
        })
        .collect::<Vec<_>>();
    build_table(&rows).to_string() + "\n"
}

fn print_denied_summary_table(entries: &[AuditDeniedSummary]) {
    print!("{}", format_denied_summary_table(entries));
}

fn format_denied_summary_table(entries: &[AuditDeniedSummary]) -> String {
    let rows = entries
        .iter()
        .map(|entry| AuditDeniedSummaryRow {
            action: entry.action.clone(),
            host: entry.host.clone(),
            count: entry.count,
        })
        .collect::<Vec<_>>();
    build_table(&rows).to_string() + "\n"
}

fn summarize_audit_events(
    events: Vec<ProxyAuditLogEvent>,
    limit: usize,
    since: Option<String>,
    group_by: Option<AgentAuditGroupBy>,
) -> AuditSummary {
    let events_count = events.len();
    let requests = events.iter().filter(|event| event.method.is_some()).count();
    let injected = events
        .iter()
        .filter(|event| event.action == "injected")
        .count();
    let forwarded = events
        .iter()
        .filter(|event| event.action == "forwarded")
        .count();
    let request_bytes = events.iter().filter_map(|event| event.request_bytes).sum();
    let response_bytes = events.iter().filter_map(|event| event.response_bytes).sum();
    let denied_events = events
        .iter()
        .filter(|event| event.response_status == Some(403))
        .collect::<Vec<_>>();
    let mut denied_by = BTreeMap::<(String, String), usize>::new();
    for event in &denied_events {
        *denied_by
            .entry((
                event.action.clone(),
                event
                    .destination_host
                    .as_ref()
                    .cloned()
                    .unwrap_or_else(|| "-".to_owned()),
            ))
            .or_default() += 1;
    }
    let mut denied_by = denied_by
        .into_iter()
        .map(|((action, host), count)| AuditDeniedSummary {
            action,
            host,
            count,
        })
        .collect::<Vec<_>>();
    denied_by.sort_by(|left, right| {
        right
            .count
            .cmp(&left.count)
            .then_with(|| left.action.cmp(&right.action))
            .then_with(|| left.host.cmp(&right.host))
    });
    let groups = group_by.map(|group_by| summarize_audit_groups(&events, group_by));
    AuditSummary {
        limit,
        since,
        events: events_count,
        requests,
        injected,
        forwarded,
        denied: denied_events.len(),
        request_bytes,
        response_bytes,
        denied_by,
        group_by: group_by.map(audit_group_by_name),
        groups: groups.unwrap_or_default(),
    }
}

#[derive(Serialize)]
struct AuditSummary {
    limit: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    since: Option<String>,
    events: usize,
    requests: usize,
    injected: usize,
    forwarded: usize,
    denied: usize,
    request_bytes: u64,
    response_bytes: u64,
    denied_by: Vec<AuditDeniedSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    group_by: Option<&'static str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    groups: Vec<AuditGroupSummary>,
}

#[derive(Serialize)]
struct AuditDeniedSummary {
    action: String,
    host: String,
    count: usize,
}

#[derive(Tabled)]
struct AuditDeniedSummaryRow {
    #[tabled(rename = "ACTION")]
    action: String,
    #[tabled(rename = "HOST")]
    host: String,
    #[tabled(rename = "COUNT")]
    count: usize,
}

#[derive(Serialize)]
struct AuditGroupSummary {
    value: String,
    events: usize,
    requests: usize,
    denied: usize,
    request_bytes: u64,
    response_bytes: u64,
}

#[derive(Tabled)]
struct AuditGroupSummaryRow {
    #[tabled(rename = "GROUP")]
    group: String,
    #[tabled(rename = "EVENTS")]
    events: usize,
    #[tabled(rename = "REQUESTS")]
    requests: usize,
    #[tabled(rename = "DENIED")]
    denied: usize,
    #[tabled(rename = "UPLOADED")]
    uploaded: String,
    #[tabled(rename = "DOWNLOADED")]
    downloaded: String,
}

fn audit_group_by_name(group_by: AgentAuditGroupBy) -> &'static str {
    match group_by {
        AgentAuditGroupBy::Host => "host",
        AgentAuditGroupBy::Action => "action",
        AgentAuditGroupBy::Binding => "binding",
        AgentAuditGroupBy::Route => "route",
    }
}

fn summarize_audit_groups(
    events: &[ProxyAuditLogEvent],
    group_by: AgentAuditGroupBy,
) -> Vec<AuditGroupSummary> {
    let mut groups = BTreeMap::<String, AuditGroupSummary>::new();
    for event in events {
        let value = match group_by {
            AgentAuditGroupBy::Host => event.destination_host.as_deref(),
            AgentAuditGroupBy::Action => Some(event.action.as_str()),
            AgentAuditGroupBy::Binding => event.binding_name.as_deref(),
            AgentAuditGroupBy::Route => event.route.as_deref(),
        }
        .unwrap_or("-")
        .to_owned();
        let group = groups.entry(value.clone()).or_insert(AuditGroupSummary {
            value,
            events: 0,
            requests: 0,
            denied: 0,
            request_bytes: 0,
            response_bytes: 0,
        });
        group.events += 1;
        group.requests += usize::from(event.method.is_some());
        group.denied += usize::from(event.response_status == Some(403));
        group.request_bytes += event.request_bytes.unwrap_or_default();
        group.response_bytes += event.response_bytes.unwrap_or_default();
    }
    let mut groups = groups.into_values().collect::<Vec<_>>();
    groups.sort_by(|left, right| {
        right
            .response_bytes
            .cmp(&left.response_bytes)
            .then_with(|| right.events.cmp(&left.events))
            .then_with(|| left.value.cmp(&right.value))
    });
    groups
}

/// Returns a startup warning when repository-controlled policy has not been
/// committed. A missing repository is normal for local profiles and is silent.
fn directory_profile_git_warning(profile_path: &Path, source: &str) -> Option<String> {
    let repository = git2::Repository::discover(profile_path.parent()?).ok()?;
    let workdir = repository.workdir()?.canonicalize().ok()?;
    let profile_path = profile_path.canonicalize().ok()?;
    let relative_path = profile_path.strip_prefix(workdir).ok()?;
    let is_untracked = repository
        .index()
        .map(|index| index.get_path(relative_path, 0).is_none())
        // A newly initialized repository may not have an index file yet.
        .unwrap_or(true);
    if is_untracked {
        return None;
    }
    let status = repository.status_file(relative_path).ok()?;
    if status.is_empty() {
        return None;
    }
    Some(format!(
        "Agent profile {source} has uncommitted Git changes. Review or commit this policy before granting credentials."
    ))
}

/// Makes the active risk visible at launch time. The proxy remains host-based:
/// allowing the Stashbase API host lets a child use any API route its normal
/// local credential is authorized for.
fn print_agent_egress_warnings(profile: &crate::models::agent::AgentProfile) {
    let Some(api_host) = crate::api::client::get_api_host() else {
        return;
    };
    let api_denied = profile.deny_hosts.as_ref().is_some_and(|hosts| {
        hosts
            .iter()
            .any(|denied| denied == "*" || configured_host_matches(denied, &api_host))
    });
    let unrestricted_egress = profile
        .egress_hosts
        .as_ref()
        .is_some_and(|hosts| hosts.iter().any(|host| host.trim() == "*"));
    if unrestricted_egress && !api_denied {
        eprintln!(
            "Warning: Profile allows unrestricted HTTP(S) egress. The child may reach the Stashbase API and use locally stored normal authentication."
        );
        return;
    }
    let egress_allows_api = profile.egress_hosts.as_ref().is_some_and(|hosts| {
        hosts
            .iter()
            .any(|allowed| configured_host_matches(allowed, &api_host))
    });
    let secret_allows_api = profile
        .secrets
        .bindings
        .values()
        .chain(profile.personal_credentials.values())
        .any(|secret| {
            secret
                .hosts
                .iter()
                .any(|allowed| configured_host_matches(allowed, &api_host))
        });
    if !api_denied && (egress_allows_api || secret_allows_api) {
        eprintln!(
            "Warning: Profile allows the Stashbase API host ({api_host}). The child may run normal Stashbase CLI commands using locally stored authentication."
        );
    }
}

fn configured_host_matches(allowed: &str, host: &str) -> bool {
    let allowed = allowed.trim().trim_end_matches('.').to_ascii_lowercase();
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    match allowed.strip_prefix("*.") {
        Some(suffix) => host != suffix && host.ends_with(&format!(".{suffix}")),
        None => allowed == host,
    }
}

fn parse_audit_duration(value: &str) -> anyhow::Result<Duration> {
    let split_at = value.find(|character: char| !character.is_ascii_digit());
    let Some(split_at) = split_at else {
        anyhow::bail!("Invalid --since value '{value}'. Use a value such as 30m, 24h, or 7d.");
    };
    let (amount, unit) = value.split_at(split_at);
    let amount = amount.parse::<u64>().map_err(|_| {
        anyhow::anyhow!("Invalid --since value '{value}'. Use a value such as 30m, 24h, or 7d.")
    })?;
    let seconds_per_unit = match unit {
        "m" => 60,
        "h" => 60 * 60,
        "d" => 24 * 60 * 60,
        _ => anyhow::bail!("Invalid --since value '{value}'. Use a value such as 30m, 24h, or 7d."),
    };
    let seconds = amount.checked_mul(seconds_per_unit).ok_or_else(|| {
        anyhow::anyhow!("Invalid --since value '{value}': duration is too large.")
    })?;
    Ok(Duration::from_secs(seconds))
}

fn print_audit_event(event: &ProxyAuditLogEvent, json: bool) -> anyhow::Result<()> {
    if json {
        println!("{}", get_formatted_json_string(event, true)?);
        return Ok(());
    }

    let host = event.destination_host.as_deref().unwrap_or("-");
    let binding = event.binding_name.as_deref().unwrap_or("-");
    let mcp_tool = event.mcp_tool.as_deref().unwrap_or("-");
    let status = event
        .response_status
        .map(|status| status.to_string())
        .unwrap_or_else(|| "-".to_owned());
    let duration = event
        .duration_ms
        .map(|duration| format!("{duration}ms"))
        .unwrap_or_else(|| "-".to_owned());
    let request_bytes = event
        .request_bytes
        .map(format_bytes)
        .unwrap_or_else(|| "-".to_owned());
    let response_bytes = event
        .response_bytes
        .map(format_bytes)
        .unwrap_or_else(|| "-".to_owned());
    // `reason` is appended only when set, so existing lines keep their shape.
    let reason = event
        .reason
        .as_deref()
        .map(|reason| format!(" reason={reason}"))
        .unwrap_or_default();
    println!(
        "{}  session_id={} event_id={} profile={} profile_source={} routing_mode={} action={} host={} route={} path={} mcp_tool={} binding={} binding_source={} status={} duration={} request_bytes={} response_bytes={}{}",
        event.timestamp, event.session_id, event.event_id, event.profile,
        event.profile_source.as_deref().unwrap_or("-"),
        event.routing_mode.as_deref().unwrap_or("-"), event.action, host,
        event.route.as_deref().unwrap_or("-"),
        event.path.as_deref().unwrap_or("-"), mcp_tool, binding,
        event.binding_source.as_deref().unwrap_or("-"), status, duration,
        request_bytes, response_bytes, reason
    );
    Ok(())
}

fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else if value >= 100.0 {
        format!("{value:.0} {}", UNITS[unit])
    } else if value >= 10.0 {
        format!("{value:.1} {}", UNITS[unit])
    } else {
        format!("{value:.2} {}", UNITS[unit])
    }
}

const REMOTE_SESSION_ROTATE_EARLY: Duration = Duration::from_secs(120);
const REMOTE_SESSION_ROTATION_RETRY: Duration = Duration::from_secs(15);

pub(crate) fn remote_session_state(
    session: &crate::api::remote_proxy::RemoteProxySession,
) -> anyhow::Result<crate::handlers::run::proxy::RemoteProxySessionState> {
    let expires_at = DateTime::parse_from_rfc3339(&session.expires_at)
        .map_err(|error| {
            anyhow::anyhow!("Agent Proxy returned an invalid session expiry: {error}")
        })?
        .with_timezone(&Utc);
    Ok(crate::handlers::run::proxy::RemoteProxySessionState {
        token: session.session_token.clone(),
        expires_at,
        last_rotation_error: None,
    })
}

/// Forward-proxy sessions need the public interception CA before the child is
/// spawned. Custom-header sessions do not use a TLS-intercepting proxy.
pub(crate) fn provision_remote_session_ca(
    session: &crate::api::remote_proxy::RemoteProxySession,
) -> anyhow::Result<Option<std::path::PathBuf>> {
    if session.protocol == "http/1.1-forward-proxy-tls-intercept" {
        let certificate = session
            .proxy_ca
            .as_ref()
            .context("Agent Proxy session did not include its TLS interception CA")?;
        return crate::handlers::run::proxy::provision_remote_proxy_ca(certificate).map(Some);
    }
    Ok(None)
}

/// Child processes commonly load their TLS trust roots once at startup. A
/// replacement session must therefore keep the same transport and interception
/// CA as the initial session; accepting a different CA would leave the child
/// and local relay trusting the stale file.
fn remote_session_transport_identity(
    session: &crate::api::remote_proxy::RemoteProxySession,
) -> anyhow::Result<(String, Option<(String, String)>)> {
    let ca = if session.protocol == "http/1.1-forward-proxy-tls-intercept" {
        let certificate = session
            .proxy_ca
            .as_ref()
            .context("Agent Proxy session did not include its TLS interception CA")?;
        Some((certificate.key_id.clone(), certificate.sha256.clone()))
    } else {
        None
    };
    Ok((session.protocol.clone(), ca))
}

fn ensure_replacement_session_is_compatible(
    initial_transport: &(String, Option<(String, String)>),
    replacement: &crate::api::remote_proxy::RemoteProxySession,
) -> anyhow::Result<()> {
    let replacement_transport = remote_session_transport_identity(replacement)?;
    if initial_transport.0 != replacement_transport.0 {
        anyhow::bail!(
            "Agent Proxy changed protocols while rotating a session; restart the agent run"
        );
    }
    if initial_transport.1 != replacement_transport.1 {
        anyhow::bail!(
            "Agent Proxy changed its TLS interception CA while rotating a session; restart the agent run"
        );
    }
    Ok(())
}

fn routing_summary(
    routing: &crate::handlers::run::routing::RemoteRouting,
    requested: Option<crate::handlers::run::routing::RemoteMode>,
    backend_sent_mode: bool,
) -> String {
    use crate::handlers::run::routing::RemoteMode;
    match routing.mode {
        RemoteMode::Credential => {
            let count = routing.routes.len();
            let (noun, verb) = if count == 1 {
                ("host", "uses")
            } else {
                ("hosts", "use")
            };
            format!(
                "Routing: credential ({count} {noun} {verb} the Remote Agent Proxy; other traffic goes direct)"
            )
        }
        RemoteMode::Full if requested == Some(RemoteMode::Credential) && !backend_sent_mode => {
            "Routing: full (this Remote Agent Proxy does not support credential routing yet)"
                .to_owned()
        }
        RemoteMode::Full => "Routing: full (all traffic uses the Remote Agent Proxy)".to_owned(),
    }
}

fn remote_session_rotation_delay(expires_at: DateTime<Utc>) -> Duration {
    let remaining = (expires_at - Utc::now()).to_std().unwrap_or_default();
    remote_session_rotation_delay_for(remaining)
}

fn remote_session_rotation_delay_for(remaining: Duration) -> Duration {
    // A normal ten-minute session rotates two minutes early. For deliberately
    // short test sessions, keep a proportional grace period instead of issuing
    // a replacement every second.
    let lead_time = REMOTE_SESSION_ROTATE_EARLY
        .min(remaining / 5)
        .max(Duration::from_secs(1));
    remaining
        .saturating_sub(lead_time)
        .max(Duration::from_secs(1))
}

/// Rotates the control-plane session before it expires. It deliberately never
/// retries child requests: only future connections see the replacement token.
fn spawn_remote_session_rotation(
    request: crate::api::remote_proxy::RemoteProxySessionRequest,
    initial_session: crate::api::remote_proxy::RemoteProxySession,
    state: Arc<RwLock<crate::handlers::run::proxy::RemoteProxySessionState>>,
    initial_transport: (String, Option<(String, String)>),
    routing: Arc<RwLock<crate::handlers::run::routing::RemoteRouting>>,
) -> (watch::Sender<bool>, JoinHandle<()>) {
    let (stop, mut stop_rx) = watch::channel(false);
    let task = tokio::spawn(async move {
        let mut session = initial_session;
        let mut retry_pending = false;
        loop {
            let expires_at = match remote_session_state(&session) {
                Ok(state) => state.expires_at,
                Err(error) => {
                    if let Ok(mut current) = state.write() {
                        current.last_rotation_error = Some(error.to_string());
                    }
                    return;
                }
            };
            if !retry_pending {
                tokio::select! {
                    _ = tokio::time::sleep(remote_session_rotation_delay(expires_at)) => {}
                    result = stop_rx.changed() => {
                        if result.is_ok() && *stop_rx.borrow() { return; }
                        return;
                    }
                }
            }
            retry_pending = false;

            let previous_session_token = match state.read() {
                Ok(current) => current.token.clone(),
                Err(_) => return,
            };
            let replacement_request = request.replacement(previous_session_token);
            match crate::api::remote_proxy::create_session(&replacement_request, false).await {
                Ok(next_session) => {
                    let next_state = match ensure_replacement_session_is_compatible(
                        &initial_transport,
                        &next_session,
                    )
                    .and_then(|_| provision_remote_session_ca(&next_session))
                    .and_then(|_| {
                        // Child TLS trust and the relay's routing are fixed at
                        // startup, so a replacement may refresh the host list
                        // but not switch modes.
                        let next_routing = crate::handlers::run::routing::resolve_session_routing(
                            &next_session,
                            &request.bindings,
                            &[],
                        )?;
                        let current_mode = routing.read().map(|routing| routing.mode).ok();
                        if current_mode.is_some_and(|mode| mode != next_routing.mode) {
                            anyhow::bail!(
                                "Agent Proxy changed its routing mode while rotating a session; restart the agent run"
                            );
                        }
                        Ok(next_routing)
                    })
                    .and_then(|next_routing| {
                        remote_session_state(&next_session).map(|state| (state, next_routing))
                    })
                    {
                        Ok(next) => next,
                        Err(error) => {
                            crate::api::remote_proxy::revoke_session(
                                request.api_key.clone(),
                                &next_session.session_token,
                            )
                            .await;
                            if let Ok(mut current) = state.write() {
                                current.last_rotation_error = Some(error.to_string());
                            }
                            // Keep the current session active until its stated expiry.
                            // A malformed replacement response is recoverable; retrying
                            // later avoids permanently disabling rotation for this run.
                            let retry = REMOTE_SESSION_ROTATION_RETRY
                                .min((expires_at - Utc::now()).to_std().unwrap_or_default());
                            if retry.is_zero() {
                                return;
                            }
                            tokio::select! {
                                _ = tokio::time::sleep(retry) => {}
                                _ = stop_rx.changed() => return,
                            }
                            retry_pending = true;
                            continue;
                        }
                    };
                    let (next_state, next_routing) = next_state;
                    if let Ok(mut current) = routing.write() {
                        *current = next_routing;
                    }
                    let old_token = {
                        let mut current = match state.write() {
                            Ok(current) => current,
                            Err(_) => return,
                        };
                        let old_token = current.token.clone();
                        *current = next_state;
                        // Update the signal-handler cleanup token while holding
                        // the write lock. This closes the TOCTOU window where a
                        // signal arriving between the state write and a separate
                        // cleanup update would send DELETE with the replaced
                        // (old) token instead of the newly issued one.
                        crate::api::remote_proxy::update_agent_run_cleanup_token(
                            next_session.session_token.clone(),
                        );
                        old_token
                    };

                    // The control plane retains the replaced token for its
                    // server-side grace window, then rejects new handshakes.
                    crate::api::remote_proxy::retire_session(request.api_key.clone(), &old_token)
                        .await;
                    session = next_session;
                }
                Err(error) => {
                    if let Ok(mut current) = state.write() {
                        current.last_rotation_error = Some(error.to_string());
                    }
                    // Keep the active session usable until its stated expiry. A
                    // later retry may succeed without disrupting open streams.
                    let retry = REMOTE_SESSION_ROTATION_RETRY
                        .min((expires_at - Utc::now()).to_std().unwrap_or_default());
                    if retry.is_zero() {
                        return;
                    }
                    tokio::select! {
                        _ = tokio::time::sleep(retry) => {}
                        _ = stop_rx.changed() => return,
                    }
                    retry_pending = true;
                }
            }
        }
    });
    (stop, task)
}

#[cfg(test)]
mod tests {
    use super::{
        audit_binding_sources, child_env_names, codex_mcp_binding_header_overrides,
        configured_host_matches, directory_profile_git_warning, enabled_hooks,
        ensure_replacement_session_is_compatible, exit_for, infer_remote_agent_type,
        is_bare_agent_hook, remote_bindings, remote_codex_command_with_mcp_binding_headers,
        remote_session_rotation_delay_for, remote_session_started_message,
        remote_session_transport_identity, remote_source_env_names, secret_child_name,
        summarize_audit_events, uses_local_dependency_hook_broker_mode,
    };
    use crate::api::remote_proxy::{RemoteBinding, RemoteBindingSource};
    use crate::cmd::root::Cli;
    use crate::exit::Exit;
    use crate::handlers::run::proxy::ProxyAuditLogEvent;
    use crate::models::agent::{AgentBindingProfile, AgentProfile, AgentSecretsProfile};
    use crate::telemetry::event::ErrorKind;
    use clap::Parser;
    use std::{
        collections::HashMap,
        fs,
        path::Path,
        time::{Duration, SystemTime, UNIX_EPOCH},
    };

    fn temporary_git_repository() -> std::path::PathBuf {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory = std::env::temp_dir().join(format!(
            "stashbase-agent-profile-git-test-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&directory).unwrap();
        git2::Repository::init(&directory).unwrap();
        directory
    }

    #[test]
    fn compiled_mcp_rules_include_tool_rules_with_arguments() {
        let profile: crate::models::agent::AgentProfile = toml::from_str(
            r#"
[mcp_servers.mail]
url = "https://mcp.mail.example/mcp"
allow_tools = ["search"]

[[mcp_servers.mail.tool_rules]]
effect = "allow"
tools = ["send_message"]
arguments = { mode = "draft" }
"#,
        )
        .unwrap();
        let rules = super::compiled_mcp_rules(&profile);
        assert_eq!(rules.len(), 2);
        assert!(rules[0].arguments.is_empty());
        assert_eq!(rules[1].tools, vec!["send_message"]);
        assert_eq!(rules[1].hosts, vec!["mcp.mail.example"]);
        assert_eq!(rules[1].paths, vec!["/mcp"]);
        assert!(rules[1].arguments.contains_key("mode"));
    }

    #[test]
    fn local_secret_binding_uses_the_configured_child_environment_name() {
        let secret = AgentBindingProfile {
            hosts: Vec::new(),
            rules: Vec::new(),
            from: None,
            env: Some("GH_TOKEN".into()),
            placeholder: None,
            header: None,
            value_template: None,
        };

        assert_eq!(
            secret_child_name("GITHUB_TOKEN", &secret, false),
            "GH_TOKEN"
        );
        assert_eq!(
            secret_child_name("GITHUB_TOKEN", &secret, true),
            "GITHUB_TOKEN"
        );
    }

    #[test]
    fn child_env_names_list_every_env_name_under_the_bindings_key() {
        let profile: AgentProfile = toml::from_str(
            r#"
[secrets.MEMORY]
env = ["CC_API_KEY", "CODEX_API_KEY"]
[secrets.PLAIN]
[personal_credentials.LINEAR]
env = ["LINEAR_API_KEY", "LINEAR_TOKEN"]
"#,
        )
        .unwrap();
        let names = |list: &[&str]| list.iter().map(|name| (*name).to_owned()).collect();
        let linear: Vec<String> = names(&["LINEAR_API_KEY", "LINEAR_TOKEN"]);
        let memory: Vec<String> = names(&["CC_API_KEY", "CODEX_API_KEY"]);

        assert_eq!(
            child_env_names(&profile, true),
            HashMap::from([
                ("MEMORY".to_owned(), memory.clone()),
                ("PLAIN".to_owned(), names(&["PLAIN"])),
                ("LINEAR".to_owned(), linear.clone()),
            ])
        );
        // A local run knows a secret by its `env` string, or by the binding's
        // name when `env` is a list.
        assert_eq!(
            child_env_names(&profile, false),
            HashMap::from([
                ("MEMORY".to_owned(), memory),
                ("PLAIN".to_owned(), names(&["PLAIN"])),
                ("LINEAR".to_owned(), linear),
            ])
        );
    }

    #[test]
    fn an_env_list_is_one_remote_binding_and_stays_out_of_the_request() {
        let compile = |env: &str| {
            let profile: AgentProfile = toml::from_str(&format!(
                "[secrets.MEMORY]\n{env}\nhosts = [\"api.example.com\"]\n"
            ))
            .unwrap();
            serde_json::to_value(remote_bindings(&profile)).unwrap()
        };
        let listed = compile("env = [\"CC_API_KEY\", \"CODEX_API_KEY\"]");
        assert_eq!(listed.as_array().unwrap().len(), 1);
        assert_eq!(listed, compile(""));
    }

    #[test]
    fn stdio_mcp_server_reads_a_binding_with_an_env_list() {
        let profile: AgentProfile = toml::from_str(
            r#"
[secrets.MEMORY]
env = ["CC_API_KEY", "CODEX_API_KEY"]
[mcp_servers.memory]
command = "memory"
env = { KEY = { binding = "MEMORY" } }
"#,
        )
        .unwrap();
        let child_env = HashMap::from([("CC_API_KEY".to_owned(), "placeholder".to_owned())]);
        let env = super::stdio_mcp_servers(&profile)["memory"]
            .resolve_env(&child_env)
            .unwrap();
        assert_eq!(env["KEY"], "placeholder");
    }

    #[test]
    fn codex_mcp_header_override_matches_any_name_in_an_env_list() {
        let config: toml::Value =
            toml::from_str("[mcp_servers.memory]\nbearer_token_env_var = \"CODEX_API_KEY\"\n")
                .unwrap();
        let profile: AgentProfile =
            toml::from_str("[secrets.MEMORY]\nenv = [\"CC_API_KEY\", \"CODEX_API_KEY\"]\n")
                .unwrap();
        assert_eq!(
            codex_mcp_binding_header_overrides(
                &config,
                &remote_bindings(&profile),
                &child_env_names(&profile, true)
            ),
            ["mcp_servers.memory.http_headers.authorization=\"Bearer ${CODEX_API_KEY}\""]
        );
    }

    #[test]
    fn brokered_hook_invocation_does_not_require_a_child_api_key() {
        let hook = Cli::try_parse_from(["stashbase", "agent", "hooks"])
            .unwrap()
            .entity_type;
        assert!(uses_local_dependency_hook_broker_mode(
            &hook,
            Some("broker")
        ));
        assert!(uses_local_dependency_hook_broker_mode(
            &hook,
            Some("disabled")
        ));
        assert!(!uses_local_dependency_hook_broker_mode(&hook, None));

        let install =
            Cli::try_parse_from(["stashbase", "agent", "hooks", "deps", "install", "codex"])
                .unwrap()
                .entity_type;
        assert!(!uses_local_dependency_hook_broker_mode(
            &install,
            Some("broker")
        ));
    }

    #[test]
    fn only_the_bare_hook_invocation_keeps_exit_0_on_failure() {
        let parse = |args: &[&str]| Cli::try_parse_from(args).unwrap().entity_type;

        assert!(is_bare_agent_hook(&parse(&["stashbase", "agent", "hooks"])));
        for args in [
            &["stashbase", "agent", "hooks", "deps", "install", "codex"][..],
            &["stashbase", "agent", "run", "--profile", "p", "--", "true"],
            &["stashbase", "secrets", "pull"],
        ] {
            assert!(!is_bare_agent_hook(&parse(args)), "{args:?}");
        }

        let failed = Exit::failed(ErrorKind::Validation);
        assert_eq!(exit_for(failed, true).code, 0);
        assert_eq!(exit_for(failed, false).code, 1);
    }

    #[test]
    fn dependency_hooks_require_an_api_key() {
        let profile: AgentProfile = serde_json::from_value(serde_json::json!({
            "file": null,
            "egress_hosts": null,
            "deny_hosts": null,
            "allow_hooks": ["dependency_check"]
        }))
        .unwrap();
        assert!(!enabled_hooks(&profile, "").dependency_check);
        assert!(enabled_hooks(&profile, "key").dependency_check);
    }

    #[test]
    fn enabled_hooks_reads_both_hook_kinds_and_needs_an_api_key() {
        let profile_with = |hooks: &[&str]| -> AgentProfile {
            serde_json::from_value(serde_json::json!({
                "file": null,
                "egress_hosts": null,
                "deny_hosts": null,
                "allow_hooks": hooks
            }))
            .unwrap()
        };

        let hooks = enabled_hooks(&profile_with(&["secret_scan"]), "key");
        assert!(hooks.secret_scan && !hooks.dependency_check);
        assert_eq!(hooks.label(), "enabled (secret_scan)");
        assert_eq!(
            enabled_hooks(&profile_with(&["dependency_check", "secret_scan"]), "key").label(),
            "enabled (dependency_check, secret_scan)"
        );
        assert_eq!(
            enabled_hooks(&profile_with(&["secret_scan"]), "").label(),
            "disabled"
        );
    }

    #[test]
    fn linear_mcp_authorization_header_matches_for_secret_and_personal_credential() {
        let config: toml::Value = toml::from_str(
            r#"
                [mcp_servers.linear]
                url = "https://mcp.linear.app/mcp"
                bearer_token_env_var = "LINEAR_API_KEY"
            "#,
        )
        .unwrap();
        let binding = |source| RemoteBinding {
            name: "LINEAR_API_KEY".to_owned(),
            source,
            source_name: "LINEAR_API_KEY".to_owned(),
            source_path: None,
            hosts: vec!["mcp.linear.app".to_owned()],
            rules: Vec::new(),
            header: "Authorization".to_owned(),
            placeholder: "${STASHBASE_LINEAR_API_KEY}".to_owned(),
            value_template: "Bearer {value}".to_owned(),
        };
        let child_env = HashMap::from([(
            "LINEAR_API_KEY".to_owned(),
            vec!["LINEAR_API_KEY".to_owned()],
        )]);
        let secret = binding(RemoteBindingSource::Secret);
        let personal = binding(RemoteBindingSource::PersonalCredential);

        let secret_headers =
            codex_mcp_binding_header_overrides(&config, std::slice::from_ref(&secret), &child_env);
        let personal_headers = codex_mcp_binding_header_overrides(
            &config,
            std::slice::from_ref(&personal),
            &child_env,
        );
        assert_eq!(secret_headers, personal_headers);
        assert_eq!(
            personal_headers,
            [
                "mcp_servers.linear.http_headers.Authorization=\"Bearer ${LINEAR_API_KEY}\""
                    .to_owned()
            ]
        );

        let mut secret_payload = serde_json::to_value(&secret).unwrap();
        let mut personal_payload = serde_json::to_value(&personal).unwrap();
        assert_eq!(secret_payload["source"], "secret");
        assert_eq!(personal_payload["source"], "personal_credential");
        secret_payload.as_object_mut().unwrap().remove("source");
        personal_payload.as_object_mut().unwrap().remove("source");
        assert_eq!(secret_payload, personal_payload);
    }

    #[test]
    fn codex_mcp_header_overrides_read_docker_sandbox_home_not_host_home() {
        // Points CODEX_HOME at a config with a `github` MCP server, to prove
        // the Docker-backend branch never reads it: a bogus, unreachable
        // image means `read_persistent_home_file` returns `None`, and the
        // function must fall back to the unmodified command rather than
        // silently reading the host's CODEX_HOME as it would pre-fix.
        let previous = std::env::var_os("CODEX_HOME");
        let temp_dir = std::env::temp_dir().join(format!(
            "stashbase-codex-home-test-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&temp_dir).unwrap();
        std::fs::write(
            temp_dir.join("config.toml"),
            r#"
                [mcp_servers.github]
                bearer_token_env_var = "GITHUB_PAT_TOKEN"
            "#,
        )
        .unwrap();
        std::env::set_var("CODEX_HOME", &temp_dir);

        let bindings = [RemoteBinding {
            name: "GH_TOKEN".to_owned(),
            source: RemoteBindingSource::Secret,
            source_name: "GH_TOKEN".to_owned(),
            source_path: None,
            hosts: vec!["api.github.com".to_owned()],
            rules: Vec::new(),
            header: "Authorization".to_owned(),
            placeholder: "${STASHBASE_GH_TOKEN}".to_owned(),
            value_template: "Bearer {value}".to_owned(),
        }];
        let child_env =
            HashMap::from([("GH_TOKEN".to_owned(), vec!["GITHUB_PAT_TOKEN".to_owned()])]);
        let command = vec!["codex".to_owned()];

        let native_result =
            remote_codex_command_with_mcp_binding_headers(&command, &bindings, &child_env, None)
                .unwrap();
        assert!(
            native_result
                .iter()
                .any(|arg| arg.contains("mcp_servers.github.http_headers")),
            "native/no-sandbox path should read the host CODEX_HOME"
        );

        let docker_result = remote_codex_command_with_mcp_binding_headers(
            &command,
            &bindings,
            &child_env,
            Some((
                crate::models::agent::SandboxBackend::Docker,
                "stashbase/definitely-not-a-real-image:test",
            )),
        )
        .unwrap();
        assert_eq!(
            docker_result, command,
            "docker-backend path must not fall back to reading the host's CODEX_HOME"
        );

        std::fs::remove_dir_all(&temp_dir).ok();
        match previous {
            Some(value) => std::env::set_var("CODEX_HOME", value),
            None => std::env::remove_var("CODEX_HOME"),
        }
    }

    #[test]
    fn remote_session_started_message_counts_bindings() {
        assert_eq!(
            remote_session_started_message(1),
            "Remote agent session started (1 binding)"
        );
        assert_eq!(
            remote_session_started_message(3),
            "Remote agent session started (3 bindings)"
        );
    }

    #[test]
    fn remote_bindings_compile_mixed_sources_with_value_templates() {
        let binding = |from: Option<&str>| AgentBindingProfile {
            hosts: vec!["api.example.com".to_owned()],
            rules: Vec::new(),
            from: from.map(str::to_owned),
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
            secrets: AgentSecretsProfile {
                vault: None,
                project: Some("project".to_owned()),
                environment: Some("environment".to_owned()),
                bindings: HashMap::from([("GITHUB_TOKEN".to_owned(), binding(None))]),
            },
            personal_credentials: HashMap::from([(
                "LINEAR_API_KEY".to_owned(),
                binding(Some("linear-token")),
            )]),
            policy_tests: Vec::new(),
            allow_hooks: Vec::new(),
            config_env: Default::default(),
        };

        let bindings = remote_bindings(&profile);
        assert!(bindings.iter().any(|binding| {
            binding.name == "GITHUB_TOKEN"
                && binding.source == RemoteBindingSource::Secret
                && binding.source_name == "GITHUB_TOKEN"
                && binding.value_template == "Bearer {value}"
        }));
        assert!(bindings.iter().any(|binding| {
            binding.name == "LINEAR_API_KEY"
                && binding.source == RemoteBindingSource::PersonalCredential
                && binding.source_name == "linear-token"
                && binding.value_template == "Bearer {value}"
        }));
    }

    #[test]
    fn audit_binding_sources_classifies_mixed_bindings_and_custom_placeholders() {
        let binding = |name: &str, source, placeholder: &str| RemoteBinding {
            name: name.to_owned(),
            source,
            source_name: name.to_owned(),
            source_path: None,
            hosts: Vec::new(),
            rules: Vec::new(),
            header: "Authorization".to_owned(),
            placeholder: placeholder.to_owned(),
            value_template: "Bearer {value}".to_owned(),
        };
        let sources = audit_binding_sources(&[
            binding(
                "GITHUB_TOKEN",
                RemoteBindingSource::Secret,
                "${GITHUB_TOKEN}",
            ),
            binding(
                "LINEAR_API_KEY",
                RemoteBindingSource::PersonalCredential,
                "{{LINEAR_PROXY_TOKEN}}",
            ),
        ]);

        assert_eq!(sources["GITHUB_TOKEN"], "secret");
        assert_eq!(sources["LINEAR_API_KEY"], "personal_credential");
        assert_eq!(sources["LINEAR_PROXY_TOKEN"], "personal_credential");
        assert!(!sources.values().any(|value| value.contains("secret-value")));
    }

    #[test]
    fn remote_child_cleanup_uses_canonical_binding_source_names() {
        let bindings = vec![
            RemoteBinding {
                name: "GH_TOKEN".to_owned(),
                source: RemoteBindingSource::Secret,
                source_name: "GITHUB_TOKEN".to_owned(),
                source_path: None,
                hosts: Vec::new(),
                rules: Vec::new(),
                header: "Authorization".to_owned(),
                placeholder: "${GH_TOKEN}".to_owned(),
                value_template: "Bearer {value}".to_owned(),
            },
            RemoteBinding {
                name: "LINEAR_API_KEY".to_owned(),
                source: RemoteBindingSource::PersonalCredential,
                source_name: "linear-token".to_owned(),
                source_path: None,
                hosts: Vec::new(),
                rules: Vec::new(),
                header: "Authorization".to_owned(),
                placeholder: "${LINEAR_API_KEY}".to_owned(),
                value_template: "Bearer {value}".to_owned(),
            },
        ];

        assert_eq!(
            remote_source_env_names(&bindings),
            ["GITHUB_TOKEN", "linear-token"]
        );
    }

    #[test]
    fn warns_only_for_modified_tracked_directory_profiles() {
        let directory = temporary_git_repository();
        let profile = directory.join(".stashbase/agents/codex.toml");
        fs::create_dir_all(profile.parent().unwrap()).unwrap();
        fs::write(&profile, "egress_hosts = [\"api.github.com\"]\n").unwrap();

        assert!(
            directory_profile_git_warning(&profile, "./.stashbase/agents/codex.toml").is_none()
        );

        let repository = git2::Repository::open(&directory).unwrap();
        let mut index = repository.index().unwrap();
        index
            .add_path(Path::new(".stashbase/agents/codex.toml"))
            .unwrap();
        index.write().unwrap();
        let tree_id = index.write_tree().unwrap();
        let tree = repository.find_tree(tree_id).unwrap();
        let signature = git2::Signature::now("Stashbase test", "test@example.com").unwrap();
        repository
            .commit(
                Some("HEAD"),
                &signature,
                &signature,
                "add profile",
                &tree,
                &[],
            )
            .unwrap();
        fs::write(
            &profile,
            "egress_hosts = [\"api.github.com\", \"chatgpt.com\"]\n",
        )
        .unwrap();

        assert!(
            directory_profile_git_warning(&profile, "./.stashbase/agents/codex.toml")
                .unwrap()
                .contains("uncommitted")
        );
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn configured_host_matching_supports_exact_and_subdomain_wildcards() {
        assert!(configured_host_matches(
            "api.stashbase.dev",
            "api.stashbase.dev"
        ));
        assert!(configured_host_matches(
            "*.stashbase.dev",
            "api.stashbase.dev"
        ));
        assert!(!configured_host_matches("*.stashbase.dev", "stashbase.dev"));
        assert!(!configured_host_matches(
            "api.stashbase.dev",
            "other.example"
        ));
    }

    #[test]
    fn audit_summary_groups_denials_without_secret_metadata() {
        let event = |action: &str, host: &str, status| ProxyAuditLogEvent {
            timestamp: "2026-01-01T00:00:00Z".to_owned(),
            event_id: "evt_test".to_owned(),
            session_id: "session".to_owned(),
            profile: "codex".to_owned(),
            policy_fingerprint: "fingerprint".to_owned(),
            profile_source: None,
            profile_file_modified_at: None,
            profile_file_sha256: None,
            config_env_names: None,
            routing_mode: None,
            route: None,
            action: action.to_owned(),
            destination_host: Some(host.to_owned()),
            path: None,
            operation: None,
            mcp_tool: None,
            method: Some("GET".to_owned()),
            binding_name: Some("GITHUB_TOKEN".to_owned()),
            binding_source: None,
            response_status: status,
            duration_ms: Some(1),
            request_bytes: Some(10),
            response_bytes: Some(20),
            reason: None,
        };
        let report = summarize_audit_events(
            vec![
                event("injected", "api.github.com", Some(200)),
                event("credential_rule_denied", "api.github.com", Some(403)),
                event("credential_rule_denied", "api.github.com", Some(403)),
                event("host_denied", "api.stripe.com", Some(403)),
            ],
            50,
            Some("7d".to_owned()),
            None,
        );

        assert_eq!(report.limit, 50);
        assert_eq!(report.since.as_deref(), Some("7d"));
        assert_eq!(report.events, 4);
        assert_eq!(report.requests, 4);
        assert_eq!(report.injected, 1);
        assert_eq!(report.denied, 3);
        assert_eq!(report.request_bytes, 40);
        assert_eq!(report.response_bytes, 80);
        assert_eq!(report.denied_by[0].action, "credential_rule_denied");
        assert_eq!(report.denied_by[0].host, "api.github.com");
        assert_eq!(report.denied_by[0].count, 2);
    }

    #[test]
    fn audit_summary_groups_transfer_totals_by_requested_dimension() {
        let events = vec![
            ProxyAuditLogEvent {
                timestamp: "2026-01-01T00:00:00Z".to_owned(),
                event_id: "evt_one".to_owned(),
                session_id: "session".to_owned(),
                profile: "codex".to_owned(),
                policy_fingerprint: "fingerprint".to_owned(),
                profile_source: None,
                profile_file_modified_at: None,
                profile_file_sha256: None,
                config_env_names: None,
                routing_mode: None,
                route: Some("remote".to_owned()),
                action: "injected".to_owned(),
                destination_host: Some("api.github.com".to_owned()),
                path: None,
                operation: None,
                mcp_tool: None,
                method: Some("POST".to_owned()),
                binding_name: Some("GITHUB_TOKEN".to_owned()),
                binding_source: None,
                response_status: Some(200),
                duration_ms: Some(1),
                request_bytes: Some(10),
                response_bytes: Some(100),
                reason: None,
            },
            ProxyAuditLogEvent {
                timestamp: "2026-01-01T00:00:00Z".to_owned(),
                event_id: "evt_two".to_owned(),
                session_id: "session".to_owned(),
                profile: "codex".to_owned(),
                policy_fingerprint: "fingerprint".to_owned(),
                profile_source: None,
                profile_file_modified_at: None,
                profile_file_sha256: None,
                config_env_names: None,
                routing_mode: None,
                route: Some("direct".to_owned()),
                action: "forwarded".to_owned(),
                destination_host: Some("registry.npmjs.org".to_owned()),
                path: None,
                operation: None,
                mcp_tool: None,
                method: Some("GET".to_owned()),
                binding_name: None,
                binding_source: None,
                response_status: Some(200),
                duration_ms: Some(1),
                request_bytes: Some(2),
                response_bytes: Some(200),
                reason: None,
            },
        ];

        let by_host =
            super::summarize_audit_groups(&events, crate::cmd::agent::AgentAuditGroupBy::Host);
        assert_eq!(by_host[0].value, "registry.npmjs.org");
        assert_eq!(by_host[0].response_bytes, 200);

        let by_action =
            super::summarize_audit_groups(&events, crate::cmd::agent::AgentAuditGroupBy::Action);
        assert_eq!(by_action[1].value, "injected");
        assert_eq!(by_action[1].request_bytes, 10);

        let by_binding =
            super::summarize_audit_groups(&events, crate::cmd::agent::AgentAuditGroupBy::Binding);
        assert_eq!(by_binding[0].value, "-");
        assert_eq!(by_binding[1].value, "GITHUB_TOKEN");

        let by_route =
            super::summarize_audit_groups(&events, crate::cmd::agent::AgentAuditGroupBy::Route);
        let route = |value: &str| by_route.iter().find(|group| group.value == value).unwrap();
        assert_eq!(route("remote").request_bytes, 10);
        assert_eq!(route("direct").response_bytes, 200);
    }

    #[test]
    fn denied_summary_table_uses_the_shared_table_renderer() {
        let entries = vec![
            super::AuditDeniedSummary {
                action: "host_denied".to_owned(),
                host: "api.stripe.com".to_owned(),
                count: 5,
            },
            super::AuditDeniedSummary {
                action: "credential_rule_denied".to_owned(),
                host: "api.github.com".to_owned(),
                count: 12,
            },
        ];
        let output = super::format_denied_summary_table(&entries);
        assert!(output.contains("ACTION"));
        assert!(output.contains("credential_rule_denied"));
        assert!(output.contains("api.stripe.com"));
    }

    #[test]
    fn formats_byte_counts_for_human_audit_output() {
        assert_eq!(super::format_bytes(0), "0 B");
        assert_eq!(super::format_bytes(1_023), "1023 B");
        assert_eq!(super::format_bytes(1_024), "1.00 KiB");
        assert_eq!(super::format_bytes(12 * 1_024), "12.0 KiB");
        assert_eq!(super::format_bytes(128 * 1_024), "128 KiB");
        assert_eq!(super::format_bytes(1_572_864), "1.50 MiB");
        assert_eq!(super::format_bytes(3 * 1_024 * 1_024 * 1_024), "3.00 GiB");
    }

    #[test]
    fn short_remote_sessions_rotate_proportionally_instead_of_every_second() {
        assert_eq!(
            remote_session_rotation_delay_for(Duration::from_secs(10)),
            Duration::from_secs(8)
        );
        assert_eq!(
            remote_session_rotation_delay_for(Duration::from_secs(600)),
            Duration::from_secs(480)
        );
    }

    #[test]
    fn remote_agent_type_uses_only_the_executable_basename() {
        let classify = |value: &str| infer_remote_agent_type(&[value.to_owned()]);

        assert_eq!(classify("/usr/local/bin/codex"), "codex");
        assert_eq!(classify("codex.exe"), "codex");
        assert_eq!(classify("claude-code"), "claude-code");
        assert_eq!(classify("github-copilot"), "copilot");
        assert_eq!(classify("cursor-agent"), "cursor");
        assert_eq!(classify("opencode"), "opencode");
        assert_eq!(classify("my-wrapper"), "custom");
        assert_eq!(infer_remote_agent_type(&[]), "custom");
    }

    #[test]
    fn routing_summary_names_the_remote_agent_proxy_and_counts_hosts() {
        use crate::handlers::run::routing::{RemoteMode, RemoteRouting};
        let credential = |hosts: &[&str]| {
            let hosts = hosts
                .iter()
                .map(|host| (*host).to_owned())
                .collect::<Vec<_>>();
            RemoteRouting::resolve(Some(RemoteMode::Credential), Some(&hosts), [], true).unwrap()
        };

        assert_eq!(
            super::routing_summary(&credential(&["a.com"]), Some(RemoteMode::Credential), true),
            "Routing: credential (1 host uses the Remote Agent Proxy; other traffic goes direct)"
        );
        assert_eq!(
            super::routing_summary(
                &credential(&["a.com", "b.com"]),
                Some(RemoteMode::Credential),
                true
            ),
            "Routing: credential (2 hosts use the Remote Agent Proxy; other traffic goes direct)"
        );
        assert_eq!(
            super::routing_summary(&RemoteRouting::full(), Some(RemoteMode::Full), true),
            "Routing: full (all traffic uses the Remote Agent Proxy)"
        );
        // The service chose `full` itself (for example a binding that covers every
        // host), so it does support credential routing.
        assert_eq!(
            super::routing_summary(&RemoteRouting::full(), Some(RemoteMode::Credential), true),
            "Routing: full (all traffic uses the Remote Agent Proxy)"
        );
        assert_eq!(
            super::routing_summary(&RemoteRouting::full(), Some(RemoteMode::Credential), false),
            "Routing: full (this Remote Agent Proxy does not support credential routing yet)"
        );
    }

    #[test]
    fn replacement_session_rejects_a_changed_interception_ca() {
        let initial = crate::api::remote_proxy::RemoteProxySession {
            session_id: "session-1".to_owned(),
            session_token: "token-1".to_owned(),
            expires_at: "2026-01-01T00:00:00Z".to_owned(),
            proxy_url: "https://proxy.example".to_owned(),
            protocol: "http/1.1-forward-proxy-tls-intercept".to_owned(),
            proxy_ca: Some(crate::api::remote_proxy::RemoteProxyCa {
                key_id: "ca-1".to_owned(),
                sha256: "first".to_owned(),
                pem: "unused".to_owned(),
            }),
            routing_mode: None,
            route_hosts: None,
        };
        let replacement = crate::api::remote_proxy::RemoteProxySession {
            session_id: "session-2".to_owned(),
            session_token: "token-2".to_owned(),
            expires_at: "2026-01-01T00:10:00Z".to_owned(),
            proxy_url: "https://proxy.example".to_owned(),
            protocol: "http/1.1-forward-proxy-tls-intercept".to_owned(),
            proxy_ca: Some(crate::api::remote_proxy::RemoteProxyCa {
                key_id: "ca-2".to_owned(),
                sha256: "second".to_owned(),
                pem: "unused".to_owned(),
            }),
            routing_mode: None,
            route_hosts: None,
        };

        let identity = remote_session_transport_identity(&initial).unwrap();
        let error = ensure_replacement_session_is_compatible(&identity, &replacement).unwrap_err();
        assert!(error.to_string().contains("TLS interception CA"));
    }

    #[test]
    fn whoami_profile_display_explains_api_key_overrides() {
        assert_eq!(
            super::CredentialSource::Environment.profile_display("acme"),
            "acme (API key overridden by STASHBASE_API_KEY)"
        );
        assert_eq!(
            super::CredentialSource::Profile.profile_display("acme"),
            "acme"
        );
    }

    #[test]
    fn agent_runs_protect_config_and_profiles_from_writes() {
        let config = Path::new("/home/u/.config/stashbase");
        let repo = Path::new("/repo");
        let entries = super::agent_config_protected_paths(
            Some(config),
            repo,
            Some(Path::new("policies/agent.toml")),
        );
        let mut expected = vec![config.join("config.toml")];
        #[cfg(unix)]
        expected.push(config.join("credentials.toml"));
        expected.extend([
            config.join("agents"),
            config.join("audit"),
            config.join("agent-sessions"),
            repo.join(".stashbase").join("agents"),
            repo.join("policies/agent.toml"),
        ]);
        let expected = expected
            .iter()
            .map(|path| path.to_string_lossy().into_owned())
            .collect::<Vec<_>>();
        assert_eq!(entries, expected);
    }

    #[test]
    fn missing_agent_config_folders_are_created_and_existing_files_kept() {
        let root =
            std::env::temp_dir().join(format!("stashbase-config-dirs-{}", uuid::Uuid::new_v4()));
        let (config, repo) = (root.join("config"), root.join("repo"));
        std::fs::create_dir_all(config.join("agents")).unwrap();
        std::fs::create_dir_all(&repo).unwrap();
        std::fs::write(config.join("agents/coding.toml"), "kept").unwrap();

        super::create_agent_config_folders(Some(&config), &repo);

        assert!(repo.join(".stashbase/agents").is_dir());
        assert!(config.join("audit").is_dir());
        assert_eq!(
            std::fs::read_to_string(config.join("agents/coding.toml")).unwrap(),
            "kept"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_profile_inside_the_protected_directory_is_listed_once() {
        let repo = Path::new("/repo");
        let agents = repo.join(".stashbase").join("agents");
        let entries = super::agent_config_protected_paths(None, repo, Some(&agents));
        assert_eq!(entries, [agents.to_string_lossy().into_owned()]);
    }

    #[test]
    fn protected_paths_with_glob_characters_stay_literal() {
        let entries = super::agent_config_protected_paths(None, Path::new("/work/a*b"), None);
        assert_eq!(entries.len(), 1);
        assert!(!crate::handlers::run::fs_rules::is_pattern_entry(
            &entries[0]
        ));
        assert!(entries[0].contains("a*b"));
    }

    #[cfg(unix)]
    #[test]
    fn protected_config_behind_a_symlink_is_denied_by_its_real_path() {
        let base = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("stashbase-link-{}", uuid::Uuid::new_v4()));
        let real = base.join("real");
        std::fs::create_dir_all(real.join("agents")).unwrap();
        std::os::unix::fs::symlink(&real, base.join("link")).unwrap();

        let entries =
            super::agent_config_protected_paths(Some(&base.join("link")), Path::new("/repo"), None);

        let real_entry = |name: &str| real.join(name).to_string_lossy().into_owned();
        // Existing (`agents`) and not yet created (`config.toml`) paths both resolve.
        assert!(entries.contains(&real_entry("agents")), "{entries:?}");
        assert!(entries.contains(&real_entry("config.toml")), "{entries:?}");
        let linked = base
            .join("link")
            .join("agents")
            .to_string_lossy()
            .into_owned();
        assert!(entries.contains(&linked), "{entries:?}");
        std::fs::remove_dir_all(base).unwrap();
    }
}
