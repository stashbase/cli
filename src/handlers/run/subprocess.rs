use std::collections::HashMap;
use std::env;
use std::io::IsTerminal;
#[cfg(unix)]
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::path::{Path, PathBuf};
use std::process::ExitStatus;

use anyhow::{Context, Result};
use duct::{cmd, Expression};
use thiserror::Error;

use super::fs_rules::parse_fs_rule;

// use log::debug;
#[cfg(not(unix))]
use std::io::{BufRead, BufReader};

const RESTRICTED_CHILD_ENV_REMOVALS: &[&str] = &["STASHBASE_API_KEY"];
// These settings can make a child select another proxy or skip the proxy for
// selected hosts. The proxy re-adds its own HTTP(S)_PROXY values afterwards.
const PROXY_CHILD_ENV_REMOVALS: &[&str] = &[
    "NO_PROXY",
    "no_proxy",
    "ALL_PROXY",
    "all_proxy",
    "NPM_CONFIG_NOPROXY",
    "npm_config_noproxy",
    "NPM_CONFIG_PROXY",
    "npm_config_proxy",
    "NPM_CONFIG_HTTPS_PROXY",
    "npm_config_https_proxy",
];

// for now stdout to stderr - working great
#[derive(Debug, Error)]
#[error("command exited with status {status}")]
pub struct CommandFailed {
    pub status: ExitStatus,
}

impl CommandFailed {
    pub fn exit_code(&self) -> i32 {
        self.status.code().unwrap_or(1)
    }
}

pub async fn run_command(
    command: &str,
    args: Vec<String>,
    env_vars: HashMap<String, String>,
    env_removals: Vec<String>,
    sandbox: bool,
    proxy_mode: bool,
    restrict_stashbase_credentials: bool,
) -> Result<ExitStatus> {
    run_command_with_filesystem_policy(
        command,
        args,
        env_vars,
        env_removals,
        sandbox,
        false,
        proxy_mode,
        restrict_stashbase_credentials,
        &[],
        &[],
        None,
        crate::models::agent::SandboxBackend::Native,
    )
    .await
}

pub async fn run_command_with_filesystem_policy(
    command: &str,
    args: Vec<String>,
    env_vars: HashMap<String, String>,
    env_removals: Vec<String>,
    sandbox: bool,
    allow_network_listeners: bool,
    proxy_mode: bool,
    restrict_stashbase_credentials: bool,
    denied_read_paths: &[String],
    denied_write_paths: &[String],
    audit_log: Option<super::proxy::ProxyAuditLog>,
    backend: crate::models::agent::SandboxBackend,
) -> Result<ExitStatus> {
    run_command_with_filesystem_policy_and_network(
        command,
        args,
        env_vars,
        env_removals,
        sandbox,
        allow_network_listeners,
        proxy_mode,
        restrict_stashbase_credentials,
        denied_read_paths,
        denied_write_paths,
        audit_log,
        backend,
        None,
        super::docker_sandbox::DEFAULT_SANDBOX_IMAGE,
        None,
        None,
        &[],
        &[],
        None,
        None,
    )
    .await
}

/// Like `run_command_with_filesystem_policy`, but for the Docker backend
/// takes an already-created per-run network instead of creating its own —
/// the caller creates it once and binds the credential proxy to the same
/// network's gateway, so the proxy and the container agree on which
/// network they share. `docker_network` must be `Some` when `backend` is
/// `SandboxBackend::Docker`; it is ignored for the native backend.
#[allow(clippy::too_many_arguments)]
pub async fn run_command_with_filesystem_policy_and_network(
    command: &str,
    args: Vec<String>,
    env_vars: HashMap<String, String>,
    env_removals: Vec<String>,
    sandbox: bool,
    allow_network_listeners: bool,
    proxy_mode: bool,
    restrict_stashbase_credentials: bool,
    denied_read_paths: &[String],
    denied_write_paths: &[String],
    audit_log: Option<super::proxy::ProxyAuditLog>,
    backend: crate::models::agent::SandboxBackend,
    docker_network: Option<&super::docker_sandbox::DockerRunNetwork>,
    agent_image: &str,
    sandbox_memory: Option<&str>,
    sandbox_cpus: Option<&str>,
    sandbox_isolated_paths: &[String],
    extra_paths: &[super::extra_paths::ResolvedExtraPath],
    workdir: Option<&Path>,
    git_mounts: Option<&super::docker_sandbox::GitMounts>,
) -> Result<ExitStatus> {
    // `workdir` is `Some` for a `--worktree` run: the agent works in the
    // worktree, not in the directory stashbase was started from.
    let current_dir = match workdir {
        Some(dir) => dir.to_path_buf(),
        None => env::current_dir()?,
    };

    if backend == crate::models::agent::SandboxBackend::Docker {
        if let Some(error) = super::docker_sandbox::docker_enforcement_error() {
            anyhow::bail!("Docker sandbox backend unavailable: {error}");
        }
        let network =
            docker_network.context("Docker sandbox backend selected without a per-run network")?;
        let args = codex_args_forcing_full_access(command, args);
        let args = claude_args_with_outer_sandbox(command, args, &current_dir);
        let cwd = current_dir.to_string_lossy();
        for path in sandbox_isolated_paths {
            let created =
                super::docker_sandbox::ensure_isolated_path_volume(&cwd, path, agent_image)
                    .map_err(|error| {
                        anyhow::anyhow!("failed to prepare isolated path '{path}': {error}")
                    })?;
            if created {
                eprintln!(
                    "Isolated path '{path}' is new and empty for this repo — run your install (e.g. `npm ci`) inside the sandbox first."
                );
            }
        }
        let mut git_dirs: Vec<PathBuf> = git_mounts
            .map(|mounts| mounts.common_dir.clone())
            .into_iter()
            .collect();
        for extra in extra_paths.iter().filter(|extra| !extra.read_only) {
            let git = extra.path.join(".git");
            if git.is_dir() {
                git_dirs.push(git);
            } else if let Ok(Some(mounts)) =
                super::docker_sandbox::linked_worktree_git_mounts(&extra.path)
            {
                git_dirs.push(mounts.common_dir);
            }
        }
        let (git_dir_watch, warnings) = super::extra_paths::GitDirWatch::start(git_dirs);
        for warning in warnings {
            eprintln!("{warning}");
        }
        let (program, launcher_args) = super::docker_sandbox::docker_run_command(
            command,
            network,
            &current_dir,
            git_mounts,
            denied_read_paths,
            denied_write_paths,
            &env_vars,
            std::io::stdin().is_terminal(),
            agent_image,
            sandbox_memory,
            sandbox_cpus,
            sandbox_isolated_paths,
            extra_paths,
        )
        .map_err(|error| anyhow::anyhow!("failed to build Docker sandbox invocation: {error}"))?;
        // Added only after `docker_run_command` has built its `-e` args, so
        // the hint lands on the host-side `docker` process (the pane's
        // foreground process, which Herdr inspects) and never reaches the
        // container.
        let mut env_vars = env_vars;
        if let Some(agent) = herdr_agent_hint(command, &env_vars, |key| env::var(key).ok()) {
            env_vars.insert("HERDR_AGENT".to_owned(), agent);
        }
        let result = run_built_command(
            program,
            launcher_args,
            args,
            env_vars,
            env_removals,
            restrict_stashbase_credentials,
            proxy_mode,
            denied_read_paths,
            denied_write_paths,
            audit_log,
            current_dir,
        )
        .await;
        for warning in git_dir_watch.remove_new_commondirs() {
            eprintln!("{warning}");
        }
        return result;
    }

    #[cfg(target_os = "macos")]
    let (args, codex_boundary) = {
        let has_outer_sandbox =
            has_outer_macos_sandbox(sandbox, denied_read_paths, denied_write_paths);
        let (args, codex_boundary) =
            codex_args_with_outer_sandbox(command, args, has_outer_sandbox);
        let args = codex_args_without_daemon(
            command,
            args,
            has_outer_sandbox && codex_supports_no_daemon(command),
        );
        let args = if has_outer_sandbox {
            claude_args_with_outer_sandbox(command, args, &current_dir)
        } else {
            args
        };
        (args, codex_boundary)
    };
    #[cfg(not(target_os = "macos"))]
    let codex_boundary = CodexSandboxBoundary::FullAccess;
    let (program, launcher_args) = sandbox_command_with_filesystem_policy(
        command,
        sandbox,
        allow_network_listeners,
        &env_vars,
        denied_read_paths,
        denied_write_paths,
        codex_boundary,
        &current_dir,
        &extra_paths
            .iter()
            .filter(|extra| !extra.read_only)
            .map(|extra| extra.path.clone())
            .collect::<Vec<_>>(),
    )?;
    run_built_command(
        program,
        launcher_args,
        args,
        env_vars,
        env_removals,
        restrict_stashbase_credentials,
        proxy_mode,
        denied_read_paths,
        denied_write_paths,
        audit_log,
        current_dir,
    )
    .await
}

/// How to start a process the run launches beside the agent, such as a stdio
/// MCP server, under the same native sandbox and environment rules as the
/// agent: the launcher program and arguments, and the inherited variables to
/// remove. `env_vars` must be the process's full environment additions, as
/// the macOS profile reads the proxy port from them.
#[allow(clippy::too_many_arguments)]
pub(crate) fn native_sandboxed_launch(
    command: &str,
    args: &[String],
    sandbox: bool,
    allow_network_listeners: bool,
    env_vars: &HashMap<String, String>,
    env_removals: &[String],
    restrict_stashbase_credentials: bool,
    denied_read_paths: &[String],
    denied_write_paths: &[String],
    current_dir: &Path,
    extra_write_roots: &[PathBuf],
) -> Result<(String, Vec<String>, Vec<String>)> {
    let (program, mut launcher_args) = sandbox_command_with_filesystem_policy(
        command,
        sandbox,
        allow_network_listeners,
        env_vars,
        denied_read_paths,
        denied_write_paths,
        CodexSandboxBoundary::FullAccess,
        current_dir,
        extra_write_roots,
    )?;
    launcher_args.extend(args.iter().cloned());
    let mut removals = env_removals.to_vec();
    if restrict_stashbase_credentials {
        removals.extend(
            RESTRICTED_CHILD_ENV_REMOVALS
                .iter()
                .map(|name| (*name).to_owned()),
        );
    }
    // Always proxy mode: the process reaches the network only through the
    // run's proxy, whose variables are in `env_vars`.
    removals.extend(
        PROXY_CHILD_ENV_REMOVALS
            .iter()
            .map(|name| (*name).to_owned()),
    );
    removals.retain(|name| !env_vars.contains_key(name));
    Ok((program, launcher_args, removals))
}

/// Starts `expression`, calls `on_launched` once the child process exists,
/// then waits for it. Equivalent to `expression.run()`, except that it tells
/// the caller when the spawn has actually succeeded, so a failure to start
/// the child is never reported as a launched run.
fn run_marking_launch(
    expression: &Expression,
    on_launched: impl FnOnce(),
) -> std::io::Result<std::process::Output> {
    let handle = expression.start()?;
    on_launched();
    handle.into_output()
}

#[allow(clippy::too_many_arguments)]
async fn run_built_command(
    program: String,
    launcher_args: Vec<String>,
    args: Vec<String>,
    env_vars: HashMap<String, String>,
    env_removals: Vec<String>,
    restrict_stashbase_credentials: bool,
    proxy_mode: bool,
    denied_read_paths: &[String],
    denied_write_paths: &[String],
    audit_log: Option<super::proxy::ProxyAuditLog>,
    current_dir: PathBuf,
) -> Result<ExitStatus> {
    // NOTE: for the Docker backend, `program` is `docker` — every
    // `cmd.env_remove`/`cmd.env` call below acts on the `docker` CLI
    // process's own environment, not the container's. The container only
    // ever sees what `docker_run_command` explicitly passed via `-e`, so
    // these removals are inert (harmlessly so, since nothing is inherited
    // into the container to begin with) for that path. Do not rely on this
    // block to enforce a Docker-path env restriction — enforce it in
    // `docker_run_command` instead.
    let cmd: Expression = cmd(program, launcher_args)
        .before_spawn(move |cmd| {
            // Agent profiles may rename a project secret for the child process.
            // Never let an identically named parent environment variable bypass
            // that binding and expose the source name alongside the placeholder.
            for name in &env_removals {
                cmd.env_remove(name);
            }
            if restrict_stashbase_credentials {
                // Do not inherit the developer's Stashbase API key into a
                // restricted agent child. Explicit profile placeholders are
                // added below and remain supported.
                for name in RESTRICTED_CHILD_ENV_REMOVALS {
                    cmd.env_remove(name);
                }
            }
            if proxy_mode {
                // Clear parent and tool-specific proxy overrides before applying
                // the proxy's explicit proxy environment below. `NO_PROXY` is
                // then set to an empty value by Proxy::child_env().
                for name in PROXY_CHILD_ENV_REMOVALS {
                    cmd.env_remove(name);
                }
                // Claude Code gives ANTHROPIC_AUTH_TOKEN higher precedence than
                // ANTHROPIC_API_KEY, so a profile-managed key must replace both.
                if env_vars.contains_key("ANTHROPIC_API_KEY") {
                    cmd.env_remove("ANTHROPIC_AUTH_TOKEN");
                    cmd.env_remove("CLAUDE_CODE_OAUTH_TOKEN");
                }
            }
            for arg in args.iter() {
                cmd.arg(arg);
            }
            for (env, value) in env_vars.iter() {
                cmd.env(env, value);
            }
            Ok(())
        })
        .env("FORCE_COLOR", force_color_level())
        .dir(current_dir);
    // .full_env(env_vars);
    // .env("--color", "always");

    // Interactive agents such as Cursor render their terminal UI on stderr.
    // Keep both streams attached to the terminal when one is available.
    #[cfg(unix)]
    let status = {
        let terminal_output = unsafe { libc::dup(std::io::stderr().as_raw_fd()) };
        if terminal_output < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if should_inherit_terminal_streams(
            std::io::stdin().is_terminal(),
            std::io::stderr().is_terminal(),
        ) {
            let mut pipe_fds = [0; 2];
            if unsafe { libc::pipe(pipe_fds.as_mut_ptr()) } < 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            // Drain stderr concurrently so an interactive child cannot block
            // on a full pipe. The bytes are still forwarded to the terminal
            // and parsed after exit for filesystem policy reporting.
            let mut stderr_reader = unsafe { std::fs::File::from_raw_fd(pipe_fds[0]) };
            let stderr_writer = unsafe { std::fs::File::from_raw_fd(pipe_fds[1]) };
            let stderr_forwarder = std::thread::spawn(move || {
                let mut captured = Vec::new();
                let mut terminal = std::io::stderr();
                let mut buffer = [0; 8192];
                loop {
                    let count = stderr_reader.read(&mut buffer)?;
                    if count == 0 {
                        break;
                    }
                    terminal.write_all(&buffer[..count])?;
                    captured.extend_from_slice(&buffer[..count]);
                }
                terminal.flush()?;
                Ok::<_, std::io::Error>(captured)
            });
            let child = cmd
                .stdout_file(terminal_output)
                .stderr_file(stderr_writer)
                .unchecked();
            // The child exists now: an `agent run` counts as launched for
            // telemetry only from this point.
            let output = run_marking_launch(&child, crate::telemetry::mark_agent_run_launched)?;
            drop(child);
            let stderr = stderr_forwarder
                .join()
                .map_err(|_| anyhow::anyhow!("stderr forwarding thread panicked"))??;
            record_child_stderr(
                &stderr,
                denied_read_paths,
                denied_write_paths,
                audit_log.as_ref(),
            )?;
            output.status
        } else {
            let child = cmd
                .stdout_file(terminal_output)
                .stderr_capture()
                .unchecked();
            let output = run_marking_launch(&child, crate::telemetry::mark_agent_run_launched)?;
            emit_child_stderr(
                &output.stderr,
                denied_read_paths,
                denied_write_paths,
                audit_log.as_ref(),
            )?;
            output.status
        }
    };

    #[cfg(not(unix))]
    let status = {
        let mut reader = cmd.stdout_to_stderr().unchecked().reader()?;
        // The child exists now: an `agent run` counts as launched for telemetry.
        crate::telemetry::mark_agent_run_launched();
        {
            let mut lines = BufReader::new(&mut reader).lines();
            while let Some(line) = lines.next() {
                println!("{}", line?);
            }
        }
        reader
            .try_wait()?
            .expect("reader reached EOF after child exit")
            .status
            .clone()
    };
    Ok(status)
}

#[cfg(target_os = "macos")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CodexSandboxBoundary {
    FullAccess,
    WorkspaceWrite,
    ReadOnly,
}

#[cfg(not(target_os = "macos"))]
#[derive(Clone, Copy)]
enum CodexSandboxBoundary {
    FullAccess,
}

/// Codex's own Seatbelt profile cannot run inside the outer Stashbase profile.
/// Network containment creates that outer profile even without filesystem rules.
#[cfg(target_os = "macos")]
fn has_outer_macos_sandbox(
    network_sandbox: bool,
    denied_read_paths: &[String],
    denied_write_paths: &[String],
) -> bool {
    network_sandbox || !denied_read_paths.is_empty() || !denied_write_paths.is_empty()
}

#[cfg(target_os = "macos")]
fn codex_args_with_outer_sandbox(
    command: &str,
    mut args: Vec<String>,
    has_outer_sandbox: bool,
) -> (Vec<String>, CodexSandboxBoundary) {
    let is_codex = PathBuf::from(command)
        .file_stem()
        .is_some_and(|name| name.eq_ignore_ascii_case("codex"));
    if !has_outer_sandbox || !is_codex {
        return (args, CodexSandboxBoundary::FullAccess);
    }
    if args
        .iter()
        .any(|arg| arg == "--dangerously-bypass-approvals-and-sandbox")
    {
        return (args, CodexSandboxBoundary::FullAccess);
    }
    let mut boundary = CodexSandboxBoundary::WorkspaceWrite;
    let mut found_sandbox = false;
    let mut index = 0;
    while index < args.len() {
        if args[index] == "--sandbox" {
            if let Some(mode) = args.get_mut(index + 1) {
                boundary = codex_boundary_for_mode(mode);
                *mode = "danger-full-access".to_owned();
            } else {
                args.push("danger-full-access".to_owned());
            }
            found_sandbox = true;
            index += 2;
        } else if args[index].starts_with("--sandbox=") {
            boundary = codex_boundary_for_mode(args[index].trim_start_matches("--sandbox="));
            args[index] = "--sandbox=danger-full-access".to_owned();
            found_sandbox = true;
            index += 1;
        } else {
            index += 1;
        }
    }
    if found_sandbox {
        return (args, boundary);
    }
    {
        // Seatbelt profiles cannot be nested. The outer Stashbase profile remains
        // the enforcement boundary for every command Codex starts. Keep Codex's
        // approval policy active while disabling only its inner sandbox.
        args.splice(
            0..0,
            ["--sandbox".to_owned(), "danger-full-access".to_owned()],
        );
    }
    (args, boundary)
}

/// Claude Code's own Bash sandbox (Seatbelt on macOS, bubblewrap on Linux)
/// cannot start inside the outer Stashbase sandbox, so every shell command
/// fails. Turn it off: the outer sandbox stays the enforcement boundary and
/// Claude's permission rules still apply. If the user's settings auto-approve
/// sandboxed Bash, keep that by allowing Bash, since every command still runs
/// inside the outer sandbox; deny and ask rules keep precedence over allow.
fn claude_args_with_outer_sandbox(
    command: &str,
    mut args: Vec<String>,
    current_dir: &Path,
) -> Vec<String> {
    let is_claude = PathBuf::from(command)
        .file_stem()
        .is_some_and(|name| name.eq_ignore_ascii_case("claude"));
    if !is_claude {
        return args;
    }
    let mut files = Vec::new();
    if let Some(dirs) = directories::BaseDirs::new() {
        files.push(dirs.home_dir().join(".claude/settings.json"));
    }
    files.push(current_dir.join(".claude/settings.json"));
    files.push(current_dir.join(".claude/settings.local.json"));
    let settings: Vec<serde_json::Value> = files
        .iter()
        .filter_map(|path| std::fs::read_to_string(path).ok())
        .filter_map(|text| serde_json::from_str(&text).ok())
        .collect();
    args.splice(
        0..0,
        [
            "--settings".to_owned(),
            claude_outer_sandbox_settings(&settings),
        ],
    );
    args
}

/// The `--settings` JSON for `claude_args_with_outer_sandbox`, given Claude's
/// settings files from lowest to highest precedence.
fn claude_outer_sandbox_settings(settings: &[serde_json::Value]) -> String {
    let effective = |key: &str, default: bool| {
        settings
            .iter()
            .rev()
            .find_map(|value| value.get("sandbox")?.get(key)?.as_bool())
            .unwrap_or(default)
    };
    let mut overrides = serde_json::json!({ "sandbox": { "enabled": false } });
    // Claude Code auto-approves sandboxed Bash unless the user turns it off.
    if effective("enabled", false) && effective("autoAllowBashIfSandboxed", true) {
        overrides["permissions"] = serde_json::json!({ "allow": ["Bash"] });
    }
    overrides.to_string()
}

/// Codex 0.158+ hands interactive sessions to a shared app-server daemon over a
/// Unix socket in `~/.codex`. That daemon runs outside the outer Seatbelt profile,
/// so commands it executes would escape the network and filesystem policy, and the
/// profile's `(deny network-outbound)` blocks the socket anyway. `--no-daemon` keeps
/// Codex in-process, inside the Stashbase boundary.
#[cfg(target_os = "macos")]
fn codex_args_without_daemon(
    command: &str,
    mut args: Vec<String>,
    supports_no_daemon: bool,
) -> Vec<String> {
    let is_codex = PathBuf::from(command)
        .file_stem()
        .is_some_and(|name| name.eq_ignore_ascii_case("codex"));
    if !is_codex || !supports_no_daemon || args.iter().any(|arg| arg == "--no-daemon") {
        return args;
    }
    args.insert(0, "--no-daemon".to_owned());
    args
}

/// Older Codex releases reject the unknown `--no-daemon` flag.
#[cfg(target_os = "macos")]
fn codex_supports_no_daemon(command: &str) -> bool {
    let is_codex = PathBuf::from(command)
        .file_stem()
        .is_some_and(|name| name.eq_ignore_ascii_case("codex"));
    is_codex
        && std::process::Command::new(command)
            .arg("--help")
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
            .is_ok_and(|output| String::from_utf8_lossy(&output.stdout).contains("--no-daemon"))
}

#[cfg(target_os = "macos")]
fn codex_boundary_for_mode(mode: &str) -> CodexSandboxBoundary {
    match mode {
        "read-only" => CodexSandboxBoundary::ReadOnly,
        "danger-full-access" => CodexSandboxBoundary::FullAccess,
        _ => CodexSandboxBoundary::WorkspaceWrite,
    }
}

/// The `HERDR_AGENT` value for a Docker-sandboxed agent run inside a Herdr
/// pane, or `None` when there is nothing to add.
///
/// Herdr identifies an agent by the pane's foreground process. For the
/// Docker backend that is the host's `docker` CLI — the agent itself runs
/// inside the Docker VM, invisible to the host process tree — so Herdr
/// can't tell an agent is there and shows no idle/working/blocked state.
/// Herdr's documented fix for wrappers is `HERDR_AGENT=<agent>` set on the
/// host-side wrapper process, which selects that agent's screen-detection
/// rules for the pane. An explicit `HERDR_AGENT` always wins: one in
/// `env_vars` (a profile env var or binding) is already applied to the
/// `docker` process, and one the user exported is inherited by it.
fn herdr_agent_hint(
    command: &str,
    env_vars: &HashMap<String, String>,
    host_env: impl Fn(&str) -> Option<String>,
) -> Option<String> {
    if host_env("HERDR_ENV").as_deref() != Some("1")
        || env_vars.contains_key("HERDR_AGENT")
        || host_env("HERDR_AGENT").is_some()
    {
        return None;
    }
    let agent = PathBuf::from(command)
        .file_stem()?
        .to_string_lossy()
        .to_ascii_lowercase();
    (!agent.is_empty()).then_some(agent)
}

/// Rewrites Codex's own `--sandbox <mode>` argument to `danger-full-access`
/// (or injects it if absent), the same way `codex_args_with_outer_sandbox`
/// does for the native macOS backend when an outer Seatbelt profile is
/// already active. Unlike that macOS-only helper, this one runs
/// unconditionally for the Docker backend on every host platform: the
/// Docker container is *always* an outer sandbox once selected, and
/// Codex's own inner sandbox (bubblewrap on Linux, Seatbelt on macOS) is
/// both redundant — the container is already the enforcement boundary —
/// and, for bubblewrap specifically, non-functional inside a container
/// that has already dropped all capabilities (`bwrap` needs to create a
/// new user/mount namespace, which `--cap-drop ALL` blocks outright).
/// Codex's approval policy is left untouched; only its own filesystem
/// sandboxing is disabled.
fn codex_args_forcing_full_access(command: &str, mut args: Vec<String>) -> Vec<String> {
    let is_codex = PathBuf::from(command)
        .file_stem()
        .is_some_and(|name| name.eq_ignore_ascii_case("codex"));
    if !is_codex {
        return args;
    }
    if args
        .iter()
        .any(|arg| arg == "--dangerously-bypass-approvals-and-sandbox")
    {
        return args;
    }
    let mut found_sandbox = false;
    let mut index = 0;
    while index < args.len() {
        if args[index] == "--sandbox" {
            if let Some(mode) = args.get_mut(index + 1) {
                *mode = "danger-full-access".to_owned();
            } else {
                args.push("danger-full-access".to_owned());
            }
            found_sandbox = true;
            index += 2;
        } else if args[index].starts_with("--sandbox=") {
            args[index] = "--sandbox=danger-full-access".to_owned();
            found_sandbox = true;
            index += 1;
        } else {
            index += 1;
        }
    }
    if !found_sandbox {
        args.splice(
            0..0,
            ["--sandbox".to_owned(), "danger-full-access".to_owned()],
        );
    }
    args
}

/// `FORCE_COLOR` is read as a color *level* by `supports-color` (used by Codex's
/// TUI): `true` means basic 16 colors and short-circuits truecolor detection,
/// which strips theme colors. Report the level the host terminal supports.
pub(super) fn force_color_level() -> String {
    if let Ok(existing) = env::var("FORCE_COLOR") {
        if !existing.is_empty() {
            return existing;
        }
    }
    let colorterm = env::var("COLORTERM").unwrap_or_default();
    let term = env::var("TERM").unwrap_or_default();
    if colorterm.eq_ignore_ascii_case("truecolor") || colorterm.eq_ignore_ascii_case("24bit") {
        "3".to_owned()
    } else if term.contains("256") {
        "2".to_owned()
    } else {
        "1".to_owned()
    }
}

fn should_inherit_terminal_streams(stdin_is_terminal: bool, stderr_is_terminal: bool) -> bool {
    stdin_is_terminal && stderr_is_terminal
}

#[cfg(test)]
fn sandbox_command(
    command: &str,
    sandbox: bool,
    allow_network_listeners: bool,
    env_vars: &HashMap<String, String>,
) -> Result<(String, Vec<String>)> {
    sandbox_command_with_filesystem_policy(
        command,
        sandbox,
        allow_network_listeners,
        env_vars,
        &[],
        &[],
        CodexSandboxBoundary::FullAccess,
        &env::current_dir().unwrap_or_else(|_| PathBuf::from(".")),
        &[],
    )
}

#[allow(clippy::too_many_arguments)]
fn sandbox_command_with_filesystem_policy(
    command: &str,
    sandbox: bool,
    allow_network_listeners: bool,
    env_vars: &HashMap<String, String>,
    denied_read_paths: &[String],
    denied_write_paths: &[String],
    codex_boundary: CodexSandboxBoundary,
    current_dir: &Path,
    extra_write_roots: &[PathBuf],
) -> Result<(String, Vec<String>)> {
    #[cfg(target_os = "linux")]
    let _ = (env_vars, extra_write_roots);

    if !sandbox {
        #[cfg(all(target_os = "linux"))]
        if denied_read_paths.is_empty() && denied_write_paths.is_empty() {
            return Ok((command.to_owned(), Vec::new()));
        }
        #[cfg(all(target_os = "linux"))]
        if !denied_read_paths.is_empty() || !denied_write_paths.is_empty() {
            #[cfg(target_os = "linux")]
            {
                if systemd_filesystem_enforcement_error().is_some() {
                    if let Some(error) = bubblewrap_enforcement_error() {
                        anyhow::bail!(error);
                    }
                    return bubblewrap_command(
                        command,
                        denied_read_paths,
                        denied_write_paths,
                        current_dir,
                        None,
                    )
                    .map_err(|error| anyhow::anyhow!(error));
                }
            }
            #[cfg(not(any(target_os = "macos", target_os = "linux")))]
            anyhow::bail!("filesystem restrictions require macOS Seatbelt or Linux filesystem sandbox support");
        }
        #[cfg(all(not(target_os = "macos"), not(target_os = "linux")))]
        if !denied_read_paths.is_empty() || !denied_write_paths.is_empty() {
            anyhow::bail!(
                "filesystem restrictions require macOS Seatbelt or Linux systemd user support"
            );
        }
        #[cfg(all(not(target_os = "macos"), not(target_os = "linux")))]
        return Ok((command.to_owned(), Vec::new()));
        #[cfg(target_os = "macos")]
        if denied_read_paths.is_empty() && denied_write_paths.is_empty() {
            return Ok((command.to_owned(), Vec::new()));
        }
    }

    #[cfg(target_os = "macos")]
    {
        let network_rules = if sandbox {
            let proxy_port = env_vars
                .get("HTTPS_PROXY")
                .and_then(|url| url.rsplit_once(':').map(|(_, port)| port))
                .filter(|port| port.parse::<u16>().is_ok())
                .ok_or_else(|| anyhow::anyhow!("--sandbox requires a localhost HTTPS_PROXY"))?;
            let inbound_rule = allow_network_listeners
                .then_some(
                    "\n            (allow network-bind (local ip \"*:*\"))\n            (allow network-inbound (local ip \"localhost:*\"))\n            (allow network-outbound (remote ip \"localhost:*\"))\n            (allow system-socket (socket-domain AF_UNIX))\n            (allow network-bind (local unix-socket (subpath \"/private/tmp\")))\n            (allow network-bind (local unix-socket (subpath \"/private/var/folders\")))\n            (allow network-bind (local unix-socket (subpath \"/private/var/tmp\")))\n            (allow network-outbound (remote unix-socket (subpath \"/private/tmp\")))\n            (allow network-outbound (remote unix-socket (subpath \"/private/var/folders\")))\n            (allow network-outbound (remote unix-socket (subpath \"/private/var/tmp\")))",
                )
                .unwrap_or_default();
            format!(
                "(deny network-inbound)\n            (deny network-outbound){inbound_rule}\n            (allow network-outbound (remote ip \"localhost:{proxy_port}\"))\n            {LAUNCH_RULES}"
            )
        } else {
            String::new()
        };

        // `allow_network_listeners` is an explicit profile opt-in because Seatbelt's
        // `localhost` inbound matcher also permits the host's LAN addresses. It restores
        // localhost TCP and temporary Unix-socket IPC for nested test runners.
        // The agent can otherwise only make network connections to this command's loopback proxy.
        // `allow default` keeps language runtimes usable; direct outbound and inbound
        // sockets are then denied, with the proxy's exact port restored as the exception.
        let profile = format!(
            r#"
            (version 1)
            (allow default)
            {network_rules}
            {}
            {}
        "#,
            codex_workspace_rules(codex_boundary, current_dir, extra_write_roots),
            denied_file_rules(denied_read_paths, denied_write_paths, current_dir)?
        );
        return Ok((
            "/usr/bin/sandbox-exec".to_owned(),
            vec!["-p".to_owned(), profile, command.to_owned()],
        ));
    }

    #[cfg(target_os = "linux")]
    {
        if sandbox {
            // bubblewrap holds the network boundary (a namespace with only loopback, the proxy
            // bridged in) and the filesystem rules in the same command.
            if let Some(error) = bubblewrap_network_error() {
                anyhow::bail!(error);
            }
            let proxy = linux_proxy_address(env_vars)?;
            let socket = super::net_bridge::start_host_side(proxy)
                .map_err(|error| anyhow::anyhow!("cannot start the network sandbox: {error}"))?;
            return bubblewrap_command(
                command,
                denied_read_paths,
                denied_write_paths,
                current_dir,
                Some((&socket, proxy)),
            )
            .map_err(|error| anyhow::anyhow!(error));
        }
        if !sandbox
            && (!denied_read_paths.is_empty() || !denied_write_paths.is_empty())
            && systemd_filesystem_enforcement_error().is_some()
        {
            if let Some(error) = bubblewrap_enforcement_error() {
                anyhow::bail!(error);
            }
            return bubblewrap_command(
                command,
                denied_read_paths,
                denied_write_paths,
                current_dir,
                None,
            )
            .map_err(|error| anyhow::anyhow!(error));
        }
        if !sandbox && denied_read_paths.is_empty() && denied_write_paths.is_empty() {
            return Ok((command.to_owned(), Vec::new()));
        }
        return systemd_command(command, denied_read_paths, denied_write_paths, current_dir)
            .map_err(|error| anyhow::anyhow!(error));
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        anyhow::bail!("--sandbox is currently supported on macOS and systemd-based Linux")
    }
}

/// Ways to have macOS run something for the agent. It would run outside the
/// sandbox, with neither the network nor the filesystem rules: opening an app,
/// file or URL (`open`), controlling another app (Apple Events, `osascript`)
/// and submitting a launchd job.
#[cfg(target_os = "macos")]
const LAUNCH_RULES: &str = "(deny lsopen appleevent-send job-creation)";

#[cfg(target_os = "macos")]
fn codex_workspace_rules(
    boundary: CodexSandboxBoundary,
    current_dir: &Path,
    extra_write_roots: &[PathBuf],
) -> String {
    if boundary == CodexSandboxBoundary::FullAccess {
        return String::new();
    }
    let current_dir = current_dir.to_path_buf();
    let codex_home = env::var_os("CODEX_HOME")
        .map(PathBuf::from)
        .or_else(|| env::var_os("HOME").map(|home| PathBuf::from(home).join(".codex")));
    let mut rules = vec!["(deny file-write* (subpath \"/\"))".to_owned()];
    let mut writable_paths = vec![
        current_dir.clone(),
        PathBuf::from("/dev"),
        PathBuf::from("/private/tmp"),
        PathBuf::from("/private/var/folders"),
        PathBuf::from("/private/var/tmp"),
    ];
    if let Some(codex_home) = codex_home {
        writable_paths.push(codex_home);
    }
    // Writable `[workspace] extra_paths` are part of the workspace too.
    let workspace_paths = std::iter::once(&current_dir)
        .chain(extra_write_roots)
        .cloned()
        .collect::<Vec<_>>();
    writable_paths.extend(extra_write_roots.iter().cloned());
    for path in writable_paths {
        if boundary == CodexSandboxBoundary::ReadOnly && workspace_paths.contains(&path) {
            continue;
        }
        rules.push(format!(
            "(allow file-write* (subpath \"{}\"))",
            escape_sbpl_path(&path.to_string_lossy())
        ));
    }
    format!("\n            {}", rules.join("\n            "))
}

/// Seatbelt matches a file by its current path, so renaming a denied file or
/// a folder above it would take it out from under the rule. The rules denying
/// that use `file-write-unlink` (a rename's source, or a delete). The folders
/// above are matched as `literal`, so other files in them can still be
/// renamed and deleted.
#[cfg(target_os = "macos")]
pub(crate) fn denied_file_rules(
    deny_read: &[String],
    deny_write: &[String],
    current_dir: &Path,
) -> Result<String> {
    let mut rules = Vec::new();
    for (operation, entries) in [("file-read*", deny_read), ("file-write*", deny_write)] {
        for rule in
            super::fs_rules::parse_fs_rules(entries, current_dir).map_err(anyhow::Error::msg)?
        {
            // Seatbelt matches patterns itself, so files created during the
            // run are covered too; other backends only get a launch snapshot.
            let filter = match rule {
                super::fs_rules::FsRule::Path(path) => {
                    let matcher = if PathBuf::from(&path).is_file() {
                        "literal"
                    } else {
                        "subpath"
                    };
                    // Seatbelt matches resolved paths, so a rule written
                    // through a symlink (`/tmp` on macOS, a linked dotfile
                    // folder) would match nothing. Deny the real path too.
                    let mut paths = vec![path.clone()];
                    if let Some(real) = real_path(Path::new(&path)) {
                        let real = real.to_string_lossy().into_owned();
                        if real != path {
                            paths.push(real);
                        }
                    }
                    for path in paths {
                        let filter = format!("({matcher} \"{}\")", escape_sbpl_path(&path));
                        rules.push(format!("(deny {operation} {filter})"));
                        // `file-write*` already includes the unlink.
                        if operation == "file-read*" {
                            rules.push(format!("(deny file-write-unlink {filter})"));
                        }
                        if let Some(parent) = Path::new(&path).parent() {
                            rules.extend(keep_folders_in_place(parent));
                        }
                    }
                    continue;
                }
                // Only the folders above the pattern's fixed prefix can be
                // listed; matches further down aren't known up front.
                super::fs_rules::FsRule::Pattern { regex, root, .. } => {
                    rules.extend(keep_folders_in_place(&root));
                    format!("(regex \"{}\")", escape_sbpl_path(&regex))
                }
            };
            if operation == "file-read*" {
                rules.push(format!("(deny file-write-unlink {filter})"));
            }
            rules.push(format!("(deny {operation} {filter})"));
        }
    }
    rules.sort();
    rules.dedup();
    if rules.is_empty() {
        Ok(String::new())
    } else {
        Ok(format!("\n            {}", rules.join("\n            ")))
    }
}

/// Rules against renaming or deleting `folder` and every folder above it.
#[cfg(target_os = "macos")]
fn keep_folders_in_place(folder: &Path) -> Vec<String> {
    folder
        .ancestors()
        .filter(|folder| folder.parent().is_some())
        .map(|folder| {
            format!(
                "(deny file-write-unlink (literal \"{}\"))",
                escape_sbpl_path(&folder.to_string_lossy())
            )
        })
        .collect()
}

/// `path` with symlinks resolved. A path that doesn't exist yet resolves
/// through its nearest existing ancestor, so a file created later is covered.
#[cfg(target_os = "macos")]
fn real_path(path: &Path) -> Option<PathBuf> {
    if let Ok(real) = path.canonicalize() {
        return Some(real);
    }
    let parent = real_path(path.parent()?)?;
    Some(parent.join(path.file_name()?))
}

#[cfg(unix)]
fn emit_child_stderr(
    stderr: &[u8],
    denied_read_paths: &[String],
    denied_write_paths: &[String],
    audit_log: Option<&super::proxy::ProxyAuditLog>,
) -> Result<()> {
    for line in String::from_utf8_lossy(stderr).lines() {
        if let Some((path, operation)) =
            filesystem_denial_from_line(line, denied_read_paths, denied_write_paths)
        {
            emit_filesystem_denial(&path, operation, audit_log);
        } else {
            eprintln!("{line}");
        }
    }
    Ok(())
}

#[cfg(unix)]
fn record_child_stderr(
    stderr: &[u8],
    denied_read_paths: &[String],
    denied_write_paths: &[String],
    audit_log: Option<&super::proxy::ProxyAuditLog>,
) -> Result<()> {
    for line in String::from_utf8_lossy(stderr).lines() {
        if let Some((path, operation)) =
            filesystem_denial_from_line(line, denied_read_paths, denied_write_paths)
        {
            emit_filesystem_denial(&path, operation, audit_log);
        }
    }
    Ok(())
}

#[cfg(unix)]
fn emit_filesystem_denial(
    path: &str,
    operation: &str,
    audit_log: Option<&super::proxy::ProxyAuditLog>,
) {
    let id = audit_log.map(|audit_log| audit_log.record_filesystem_denied(path, operation));
    println!(
        "{}",
        serde_json::json!({
            "error": {
                "code": "filesystem_denied",
                "message": "Filesystem access denied by agent policy",
                "path": path,
                "operation": operation,
                "id": id,
            }
        })
    );
}

fn filesystem_denial_from_line(
    line: &str,
    denied_read_paths: &[String],
    denied_write_paths: &[String],
) -> Option<(String, &'static str)> {
    if !line.contains("Operation not permitted") && !line.contains("Permission denied") {
        return None;
    }

    let current_dir = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let matches_path = |configured: &str| {
        let Ok(rule) = parse_fs_rule(configured, &current_dir) else {
            return false;
        };
        line.split_whitespace().any(|token| {
            let token = token
                .trim_matches(|character| matches!(character, '\'' | '"' | '(' | '[' | '{'))
                .trim_end_matches([':', ',', ')', ']', '}']);
            if token.is_empty() {
                return false;
            }
            let candidate = PathBuf::from(token);
            let candidate = if candidate.is_absolute() {
                candidate
            } else {
                current_dir.join(candidate)
            };
            rule.matches(&candidate)
        })
    };

    let read_match = denied_read_paths.iter().find(|path| matches_path(path));
    let write_match = denied_write_paths.iter().find(|path| matches_path(path));
    match (read_match, write_match) {
        (Some(path), Some(_)) => Some((path.trim().to_owned(), "read/write")),
        (Some(path), None) => Some((path.trim().to_owned(), "read")),
        (None, Some(path)) => Some((path.trim().to_owned(), "write")),
        (None, None) => None,
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn escape_sbpl_path(path: &str) -> String {
    path.replace('\\', "\\\\").replace('"', "\\\"")
}

#[cfg(target_os = "linux")]
fn command_in_path(command: &str) -> bool {
    std::env::var_os("PATH").is_some_and(|path| {
        std::env::split_paths(&path).any(|directory| directory.join(command).is_file())
    })
}

#[cfg(target_os = "linux")]
fn is_wsl_release(release: &str) -> bool {
    let release = release.to_ascii_lowercase();
    release.contains("microsoft") || release.contains("wsl")
}

#[cfg(target_os = "linux")]
fn wsl_interop_error() -> Option<String> {
    let release = match std::fs::read_to_string("/proc/sys/kernel/osrelease") {
        Ok(release) => release,
        Err(error) => {
            return Some(format!(
                "cannot determine whether this is WSL; refusing to run agents: {error}"
            ));
        }
    };
    if !is_wsl_release(&release) {
        return None;
    }

    match std::fs::read_to_string("/proc/sys/fs/binfmt_misc/WSLInterop") {
        Ok(entry) if entry.lines().any(|line| line.trim() == "enabled") => Some(
            "WSL Windows interop is enabled; disable it in /etc/wsl.conf before running agents"
                .to_owned(),
        ),
        Ok(_) => None,
        Err(error) => Some(format!(
            "cannot verify WSL Windows interop status; refusing to run agents: {error}"
        )),
    }
}

/// Returns an error when the mandatory network boundary cannot be applied.
pub(crate) fn network_enforcement_error() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        if let Some(error) = wsl_interop_error() {
            return Some(error);
        }
        if let Some(error) = bubblewrap_network_error() {
            return Some(error);
        }
        return None;
    }
    #[cfg(target_os = "macos")]
    {
        None
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Some("network containment is supported only on macOS and Linux".to_owned())
    }
}

/// Returns the backend that will enforce a non-empty profile denylist.
pub(crate) fn filesystem_backend() -> String {
    #[cfg(target_os = "linux")]
    {
        if systemd_filesystem_enforcement_error().is_none() {
            return "systemd-run --user (denylist-compatible)".to_owned();
        }
        if bubblewrap_enforcement_error().is_none() {
            return "bubblewrap (denylist-compatible)".to_owned();
        }
        "unavailable (systemd-run and bubblewrap are unavailable)".to_owned()
    }
    #[cfg(target_os = "macos")]
    {
        "macOS Seatbelt (sandbox-exec)".to_owned()
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        "unavailable".to_owned()
    }
}

pub(crate) fn filesystem_backend_for_policy(
    denied_read_paths: &[String],
    denied_write_paths: &[String],
) -> String {
    if denied_read_paths.is_empty() && denied_write_paths.is_empty() {
        "none (no filesystem deny rules)".to_owned()
    } else {
        filesystem_backend()
    }
}

/// The proxy's address from the run's `HTTPS_PROXY` (`http://127.0.0.1:<port>`).
#[cfg(target_os = "linux")]
fn linux_proxy_address(env_vars: &HashMap<String, String>) -> Result<std::net::SocketAddr> {
    env_vars
        .get("HTTPS_PROXY")
        .and_then(|url| url.strip_prefix("http://"))
        .map(|address| address.trim_end_matches('/'))
        .and_then(|address| address.parse::<std::net::SocketAddr>().ok())
        .filter(|address| address.ip().is_loopback())
        .ok_or_else(|| anyhow::anyhow!("--sandbox requires a loopback HTTPS_PROXY"))
}

/// Checks that bubblewrap can give a command a network namespace of its own. Run in one, a
/// command has only loopback, so this is the boundary itself, not just a sign of support.
#[cfg(target_os = "linux")]
fn bubblewrap_network_error() -> Option<String> {
    const HINT: &str =
        "install bubblewrap (package `bubblewrap`) or use the Docker sandbox backend";
    let executable = if command_in_path("bwrap") {
        "bwrap"
    } else if command_in_path("bubblewrap") {
        "bubblewrap"
    } else {
        return Some(format!("network containment needs bubblewrap: {HINT}"));
    };
    let probe = std::process::Command::new(executable)
        .args([
            "--die-with-parent",
            "--unshare-net",
            "--ro-bind",
            "/",
            "/",
            "--proc",
            "/proc",
            "--dev-bind",
            "/dev",
            "/dev",
            "--",
            "/bin/true",
        ])
        .output();
    match probe {
        Ok(output) if output.status.success() => None,
        Ok(output) => {
            let detail = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            Some(format!(
                "network containment cannot run here: bubblewrap could not create a network namespace{}; {HINT}",
                if detail.is_empty() { String::new() } else { format!(" ({detail})") }
            ))
        }
        Err(error) => Some(format!(
            "network containment cannot run here: bubblewrap could not be probed ({error}); {HINT}"
        )),
    }
}

#[cfg(target_os = "linux")]
fn bubblewrap_enforcement_error() -> Option<String> {
    if !command_in_path("bwrap") && !command_in_path("bubblewrap") {
        return Some(
            "filesystem restrictions cannot run here: neither `systemd-run --user` nor bubblewrap is available"
                .to_owned(),
        );
    }
    let executable = if command_in_path("bwrap") {
        "bwrap"
    } else {
        "bubblewrap"
    };
    let probe = std::process::Command::new(executable)
        .args([
            "--die-with-parent",
            "--ro-bind",
            "/",
            "/",
            "--proc",
            "/proc",
            "--dev-bind",
            "/dev",
            "/dev",
            "--",
            "/bin/true",
        ])
        .output();
    match probe {
        Ok(output) if output.status.success() => None,
        Ok(output) => {
            let detail = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            Some(format!(
                "filesystem restrictions cannot run here: bubblewrap could not create a usable mount namespace{}",
                if detail.is_empty() { String::new() } else { format!(": {detail}") }
            ))
        }
        Err(error) => Some(format!(
            "filesystem restrictions cannot run here: bubblewrap could not be probed: {error}"
        )),
    }
}

#[cfg(target_os = "linux")]
fn bubblewrap_command(
    command: &str,
    denied_read_paths: &[String],
    denied_write_paths: &[String],
    current_dir: &Path,
    network: Option<(&Path, std::net::SocketAddr)>,
) -> Result<(String, Vec<String>), String> {
    let executable = if command_in_path("bwrap") {
        "bwrap"
    } else {
        "bubblewrap"
    };
    let mut args = vec![
        "--die-with-parent".to_owned(),
        "--bind".to_owned(),
        "/".to_owned(),
        "/".to_owned(),
        "--proc".to_owned(),
        "/proc".to_owned(),
        "--dev-bind".to_owned(),
        "/dev".to_owned(),
        "/dev".to_owned(),
        "--chdir".to_owned(),
        current_dir.to_string_lossy().into_owned(),
    ];
    let mut protected = Vec::new();
    let read_paths = super::fs_rules::expand_policy_entries(denied_read_paths, current_dir, None)?;
    protected.extend(read_paths.iter().cloned());
    for path in &read_paths {
        if PathBuf::from(path).is_dir() {
            args.extend(["--tmpfs".to_owned(), path.clone()]);
        } else {
            // Not `/dev/null`: `--ro-bind` preserves the *source's* file
            // type at the target, and `/dev/null` is a character device,
            // not a regular file — see `empty_shadow_file_path`'s doc
            // comment for why that matters in practice.
            let shadow_file = super::docker_sandbox::empty_shadow_file_path()?;
            args.extend(["--ro-bind".to_owned(), shadow_file, path.clone()]);
        }
    }
    for path in super::fs_rules::expand_policy_entries(denied_write_paths, current_dir, None)? {
        if read_paths.iter().any(|read| {
            let read = PathBuf::from(read);
            let path = PathBuf::from(&path);
            path == read || path.starts_with(read)
        }) {
            continue;
        }
        // `--ro-bind path path` needs an existing source; a missing one would
        // abort the whole run. Nothing exists there to protect yet, so skip it.
        if !Path::new(&path).exists() {
            if Path::new(&path)
                .file_name()
                .is_none_or(|name| name != ".git")
            {
                eprintln!(
                    "warning: deny_write path {path} does not exist; not protecting it in this run"
                );
            }
            continue;
        }
        protected.push(path.clone());
        args.extend(["--ro-bind".to_owned(), path.clone(), path]);
    }
    // Right after `--bind / /`, under every other mount.
    let root_bind = args
        .windows(3)
        .position(|window| window == ["--bind", "/", "/"])
        .expect("the root is always bound");
    args.splice(
        root_bind + 3..root_bind + 3,
        super::folder_pins::pin_folder_args(protected.iter().map(String::as_str)),
    );
    if let Some((socket, proxy)) = network {
        // Only loopback inside; the bridge carries the proxy's address across (see net_bridge).
        // A PID namespace of its own too: sharing the host's, the agent could reach processes
        // outside the network namespace (ptrace, /proc/<pid>/mem where ptrace_scope allows).
        args.push("--unshare-net".to_owned());
        args.push("--unshare-pid".to_owned());
        args.push("--".to_owned());
        args.extend(
            super::net_bridge::bridge_command(socket, proxy, command)
                .map_err(|error| format!("cannot start the network sandbox: {error}"))?,
        );
    } else {
        args.extend(["--".to_owned(), command.to_owned()]);
    }
    Ok((executable.to_owned(), args))
}

#[cfg(target_os = "linux")]
fn systemd_command(
    command: &str,
    denied_read_paths: &[String],
    denied_write_paths: &[String],
    current_dir: &Path,
) -> Result<(String, Vec<String>), String> {
    // Filesystem rules only. Never the network boundary: a user scope accepts `IPAddressDeny=`
    // but doesn't enforce it (the cgroup BPF filter needs root), see net_bridge.
    let mut args = vec![
        "--user".to_owned(),
        "--scope".to_owned(),
        "--quiet".to_owned(),
    ];
    for path in super::fs_rules::expand_policy_entries(denied_read_paths, current_dir, None)? {
        // `-` makes systemd ignore a missing path instead of failing the run.
        args.push(format!("--property=InaccessiblePaths=-{path}"));
    }
    for path in super::fs_rules::expand_policy_entries(denied_write_paths, current_dir, None)? {
        // `-` makes systemd ignore a missing path instead of failing the run.
        args.push(format!("--property=ReadOnlyPaths=-{path}"));
    }
    args.extend(["--".to_owned(), command.to_owned()]);
    Ok(("systemd-run".to_owned(), args))
}

#[cfg(target_os = "linux")]
fn systemd_filesystem_enforcement_error() -> Option<String> {
    // The probe has to use a filesystem property too. A scope unit may accept none of them
    // (`Unknown assignment: InaccessiblePaths=`), so without one this reports "available" on a
    // machine where the real run then fails, and bubblewrap is never tried.
    systemd_scope_probe_error("--property=InaccessiblePaths=-/nonexistent-stashbase-probe")
}

#[cfg(target_os = "linux")]
fn systemd_scope_probe_error(property: &str) -> Option<String> {
    if !command_in_path("systemd-run") {
        return Some("systemd-run is not available".to_owned());
    }
    let probe = std::process::Command::new("systemd-run")
        .args(["--user", "--scope", "--quiet", property, "--", "/bin/true"])
        .output();
    match probe {
        Ok(output) if output.status.success() => None,
        Ok(output) => Some(String::from_utf8_lossy(&output.stderr).trim().to_owned()),
        Err(error) => Some(error.to_string()),
    }
}

/// Adds the credentials file (the API key fallback when no keyring works) to a
/// native run's read denials, the way `STASHBASE_API_KEY` is kept out of the
/// agent's environment. Returns a warning when this machine can't enforce it;
/// the run then goes ahead rather than failing over a rule nobody configured.
pub(crate) fn hide_credentials_file(
    denied_read_paths: &mut Vec<String>,
    credentials_file: Option<&Path>,
    enforcement_error: impl FnOnce() -> Option<String>,
) -> Option<String> {
    let path = credentials_file?;
    if let Some(error) = enforcement_error() {
        return Some(format!(
            "the agent can read the API key in {} ({error}). Install bubblewrap or use the Docker sandbox backend to hide it.",
            path.display()
        ));
    }
    denied_read_paths.push(path.to_string_lossy().into_owned());
    None
}

/// Checks the backend used to enforce filesystem restrictions, including the
/// user service manager connection required by `systemd-run --user`.
pub(crate) fn filesystem_enforcement_error() -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        if systemd_filesystem_enforcement_error().is_none()
            || bubblewrap_enforcement_error().is_none()
        {
            None
        } else {
            Some(format!(
                "filesystem restrictions cannot run here: {}",
                filesystem_backend()
            ))
        }
    }
    #[cfg(target_os = "macos")]
    {
        None
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        Some("filesystem restrictions cannot run here: no supported enforcement backend (expected macOS Seatbelt or Linux `systemd-run --user`)".to_owned())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::{
        claude_args_with_outer_sandbox, claude_outer_sandbox_settings,
        codex_args_forcing_full_access, filesystem_backend_for_policy, filesystem_denial_from_line,
        herdr_agent_hint, hide_credentials_file, run_command, run_marking_launch, sandbox_command,
        should_inherit_terminal_streams,
    };
    #[cfg(target_os = "macos")]
    use super::{
        codex_args_with_outer_sandbox, codex_args_without_daemon, codex_workspace_rules,
        escape_sbpl_path, has_outer_macos_sandbox, sandbox_command_with_filesystem_policy,
        CodexSandboxBoundary,
    };
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};

    fn environment_lock() -> &'static Mutex<()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| Mutex::new(()))
    }

    #[test]
    fn herdr_agent_hint_names_the_agent_inside_a_herdr_pane() {
        let host_env = |key: &str| (key == "HERDR_ENV").then(|| "1".to_owned());
        assert_eq!(
            herdr_agent_hint("/usr/local/bin/Claude", &HashMap::new(), host_env),
            Some("claude".to_owned())
        );
    }

    #[test]
    fn herdr_agent_hint_is_none_outside_herdr() {
        assert_eq!(herdr_agent_hint("claude", &HashMap::new(), |_| None), None);
    }

    #[test]
    fn herdr_agent_hint_keeps_a_user_exported_value() {
        let host_env = |key: &str| match key {
            "HERDR_ENV" => Some("1".to_owned()),
            "HERDR_AGENT" => Some("codex".to_owned()),
            _ => None,
        };
        assert_eq!(herdr_agent_hint("claude", &HashMap::new(), host_env), None);
    }

    #[test]
    fn herdr_agent_hint_keeps_an_explicit_profile_value() {
        let host_env = |key: &str| (key == "HERDR_ENV").then(|| "1".to_owned());
        let env_vars = HashMap::from([("HERDR_AGENT".to_owned(), "codex".to_owned())]);
        assert_eq!(herdr_agent_hint("claude", &env_vars, host_env), None);
    }

    #[test]
    fn claude_inner_sandbox_is_turned_off_and_other_commands_are_untouched() {
        let dir = std::env::temp_dir().join(format!("stashbase-claude-{}", uuid::Uuid::new_v4()));
        let args = vec!["-p".to_owned(), "hi".to_owned()];
        let result = claude_args_with_outer_sandbox("/usr/local/bin/claude", args.clone(), &dir);
        assert_eq!(result[0], "--settings");
        assert_eq!(&result[2..], args.as_slice());
        let settings: serde_json::Value = serde_json::from_str(&result[1]).unwrap();
        assert_eq!(settings["sandbox"]["enabled"], false);
        assert_eq!(
            claude_args_with_outer_sandbox("codex", args.clone(), &dir),
            args
        );
    }

    #[test]
    fn claude_keeps_sandboxed_bash_auto_approval() {
        let parse = |s: &str| -> serde_json::Value { serde_json::from_str(s).unwrap() };
        let on = parse(r#"{"sandbox":{"enabled":true}}"#);
        let off = parse(r#"{"sandbox":{"enabled":false}}"#);
        let no_auto = parse(r#"{"sandbox":{"autoAllowBashIfSandboxed":false}}"#);
        let allow = |files: &[serde_json::Value]| {
            parse(&claude_outer_sandbox_settings(files))["permissions"]["allow"].clone()
        };
        assert_eq!(
            allow(std::slice::from_ref(&on)),
            serde_json::json!(["Bash"])
        );
        assert_eq!(allow(&[]), serde_json::Value::Null);
        assert_eq!(allow(&[on.clone(), off]), serde_json::Value::Null);
        assert_eq!(allow(&[on, no_auto]), serde_json::Value::Null);
    }

    #[test]
    fn codex_args_forcing_full_access_leaves_non_codex_commands_untouched() {
        let args = vec!["--sandbox".to_owned(), "workspace-write".to_owned()];
        let result = codex_args_forcing_full_access("claude", args.clone());
        assert_eq!(result, args);
    }

    #[test]
    fn codex_args_forcing_full_access_rewrites_existing_sandbox_flag() {
        let args = vec![
            "exec".to_owned(),
            "--sandbox".to_owned(),
            "workspace-write".to_owned(),
        ];
        let result = codex_args_forcing_full_access("codex", args);
        assert_eq!(
            result,
            vec![
                "exec".to_owned(),
                "--sandbox".to_owned(),
                "danger-full-access".to_owned(),
            ]
        );
    }

    #[test]
    fn codex_args_forcing_full_access_rewrites_equals_form() {
        let args = vec!["exec".to_owned(), "--sandbox=read-only".to_owned()];
        let result = codex_args_forcing_full_access("codex", args);
        assert_eq!(
            result,
            vec!["exec".to_owned(), "--sandbox=danger-full-access".to_owned()]
        );
    }

    #[test]
    fn codex_args_forcing_full_access_injects_flag_when_absent() {
        let args = vec!["exec".to_owned(), "echo hi".to_owned()];
        let result = codex_args_forcing_full_access("codex", args);
        assert_eq!(
            result,
            vec![
                "--sandbox".to_owned(),
                "danger-full-access".to_owned(),
                "exec".to_owned(),
                "echo hi".to_owned(),
            ]
        );
    }

    #[test]
    fn codex_args_forcing_full_access_respects_explicit_bypass_flag() {
        let args = vec![
            "exec".to_owned(),
            "--dangerously-bypass-approvals-and-sandbox".to_owned(),
        ];
        let result = codex_args_forcing_full_access("codex", args.clone());
        assert_eq!(result, args);
    }

    #[test]
    fn codex_args_forcing_full_access_matches_codex_regardless_of_path() {
        let args = vec!["--sandbox".to_owned(), "workspace-write".to_owned()];
        let result = codex_args_forcing_full_access("/usr/local/bin/codex", args);
        assert_eq!(
            result,
            vec!["--sandbox".to_owned(), "danger-full-access".to_owned()]
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn detects_wsl_kernel_releases() {
        assert!(super::is_wsl_release("5.15.167.4-microsoft-standard-WSL2"));
        assert!(super::is_wsl_release("5.15.0-Microsoft-standard-WSL2"));
        assert!(!super::is_wsl_release("6.8.0-generic"));
    }

    #[test]
    fn parses_structured_filesystem_denial() {
        let _guard = environment_lock().lock().unwrap();
        let denial = filesystem_denial_from_line(
            "cat: .env: Operation not permitted",
            &[".env".to_owned()],
            &[],
        );
        assert_eq!(denial, Some((".env".to_owned(), "read")));
    }

    #[test]
    fn attributes_denials_to_matching_glob_entries() {
        let _guard = environment_lock().lock().unwrap();
        let denial = filesystem_denial_from_line(
            "cat: config/.env.local: Operation not permitted",
            &["**/.env*".to_owned()],
            &["/unrelated/*".to_owned()],
        );
        assert_eq!(denial, Some(("**/.env*".to_owned(), "read")));
        assert_eq!(
            filesystem_denial_from_line(
                "cat: config/settings: Operation not permitted",
                &["**/.env*".to_owned()],
                &[],
            ),
            None
        );
    }

    #[test]
    fn backend_selection_does_not_claim_a_filesystem_backend_without_rules() {
        assert_eq!(
            filesystem_backend_for_policy(&[], &[]),
            "none (no filesystem deny rules)"
        );
    }

    #[test]
    fn inherits_both_terminal_streams_only_for_interactive_children() {
        assert!(should_inherit_terminal_streams(true, true));
        assert!(!should_inherit_terminal_streams(true, false));
        assert!(!should_inherit_terminal_streams(false, true));
    }

    #[test]
    fn ignores_unrelated_permission_errors_with_matching_basename() {
        let _guard = environment_lock().lock().unwrap();
        let denial = filesystem_denial_from_line(
            "tool: /tmp/other/.env: Permission denied",
            &["/tmp/project/.env".to_owned()],
            &[],
        );
        assert_eq!(denial, None);
    }

    #[test]
    fn matches_normalized_relative_paths_and_denied_directory_descendants() {
        let _guard = environment_lock().lock().unwrap();
        let relative = filesystem_denial_from_line(
            "cat: ./.env: Operation not permitted",
            &[".env".to_owned()],
            &[],
        );
        assert_eq!(relative, Some((".env".to_owned(), "read")));

        let descendant = filesystem_denial_from_line(
            "cat: /tmp/private-agent/keys/id_ed25519: Permission denied",
            &[],
            &["/tmp/private-agent".to_owned()],
        );
        assert_eq!(descendant, Some(("/tmp/private-agent".to_owned(), "write")));
    }

    #[test]
    fn classifies_exact_write_denial() {
        let _guard = environment_lock().lock().unwrap();
        let denial = filesystem_denial_from_line(
            "echo: protected.txt: Permission denied",
            &[],
            &["protected.txt".to_owned()],
        );
        assert_eq!(denial, Some(("protected.txt".to_owned(), "write")));
    }

    #[test]
    fn does_not_match_sibling_directory_with_shared_prefix() {
        let _guard = environment_lock().lock().unwrap();
        let denial = filesystem_denial_from_line(
            "cat: /tmp/private-agent-other/key: Operation not permitted",
            &["/tmp/private-agent".to_owned()],
            &[],
        );
        assert_eq!(denial, None);
    }

    #[test]
    fn ignores_permission_error_without_configured_path() {
        let _guard = environment_lock().lock().unwrap();
        let denial = filesystem_denial_from_line(
            "cat: public.txt: Permission denied",
            &[".env".to_owned()],
            &[".git".to_owned()],
        );
        assert_eq!(denial, None);
    }

    #[test]
    fn launch_is_reported_only_after_the_child_really_started() {
        use std::cell::Cell;
        let launched = Cell::new(0);

        // The program cannot be started: nothing may be marked as launched.
        let missing =
            duct::cmd("/definitely/not/a/stashbase/binary", Vec::<String>::new()).unchecked();
        assert!(run_marking_launch(&missing, || launched.set(launched.get() + 1)).is_err());
        assert_eq!(launched.get(), 0);

        // A child that starts counts as launched even if it then exits
        // non-zero, and its exit status still comes through.
        let failing = duct::cmd("sh", ["-c", "exit 3"]).unchecked();
        let output = run_marking_launch(&failing, || launched.set(launched.get() + 1)).unwrap();
        assert_eq!(output.status.code(), Some(3));
        assert_eq!(launched.get(), 1);
    }

    #[tokio::test]
    async fn returns_the_child_exit_status() {
        let status = run_command(
            "sh",
            vec!["-c".to_owned(), "exit 7".to_owned()],
            HashMap::new(),
            Vec::new(),
            false,
            false,
            false,
        )
        .await
        .unwrap();

        assert_eq!(status.code(), Some(7));
    }

    #[tokio::test]
    async fn restricted_child_does_not_inherit_stashbase_api_key() {
        let _guard = environment_lock().lock().unwrap();
        let previous = std::env::var_os("STASHBASE_API_KEY");
        std::env::set_var("STASHBASE_API_KEY", "parent-api-key");

        let status = run_command(
            "sh",
            vec!["-c".to_owned(), "test -z \"$STASHBASE_API_KEY\"".to_owned()],
            HashMap::new(),
            Vec::new(),
            false,
            false,
            true,
        )
        .await
        .unwrap();

        match previous {
            Some(value) => std::env::set_var("STASHBASE_API_KEY", value),
            None => std::env::remove_var("STASHBASE_API_KEY"),
        }
        assert!(status.success());
    }

    #[tokio::test]
    async fn proxy_child_removes_the_source_name_when_a_secret_is_renamed() {
        let _guard = environment_lock().lock().unwrap();
        let previous = std::env::var_os("GITHUB_TOKEN");
        std::env::set_var("GITHUB_TOKEN", "parent-token");

        let status = run_command(
            "sh",
            vec![
                "-c".to_owned(),
                "test -z \"$GITHUB_TOKEN\" && test \"$GH_TOKEN\" = \"proxy-placeholder\""
                    .to_owned(),
            ],
            HashMap::from([("GH_TOKEN".to_owned(), "proxy-placeholder".to_owned())]),
            vec!["GITHUB_TOKEN".to_owned()],
            false,
            true,
            true,
        )
        .await
        .unwrap();

        match previous {
            Some(value) => std::env::set_var("GITHUB_TOKEN", value),
            None => std::env::remove_var("GITHUB_TOKEN"),
        }
        assert!(status.success());
    }

    #[tokio::test]
    async fn proxy_child_clears_proxy_bypass_overrides() {
        let _guard = environment_lock().lock().unwrap();
        let saved = [
            ("NO_PROXY", std::env::var_os("NO_PROXY")),
            ("ALL_PROXY", std::env::var_os("ALL_PROXY")),
            ("npm_config_proxy", std::env::var_os("npm_config_proxy")),
        ];
        std::env::set_var("NO_PROXY", "api.example.com");
        std::env::set_var("ALL_PROXY", "http://other-proxy.invalid");
        std::env::set_var("npm_config_proxy", "http://other-proxy.invalid");

        let status = run_command(
            "sh",
            vec![
                "-c".to_owned(),
                "test -z \"$NO_PROXY\" && test -z \"$ALL_PROXY\" && test -z \"$npm_config_proxy\""
                    .to_owned(),
            ],
            HashMap::from([
                ("HTTP_PROXY".to_owned(), "http://127.0.0.1:9999".to_owned()),
                ("HTTPS_PROXY".to_owned(), "http://127.0.0.1:9999".to_owned()),
                ("NO_PROXY".to_owned(), String::new()),
                ("no_proxy".to_owned(), String::new()),
            ]),
            Vec::new(),
            false,
            true,
            false,
        )
        .await
        .unwrap();

        for (name, value) in saved {
            match value {
                Some(value) => std::env::set_var(name, value),
                None => std::env::remove_var(name),
            }
        }
        assert!(status.success());
    }

    #[tokio::test]
    async fn profile_managed_anthropic_key_overrides_local_auth_variables() {
        let _guard = environment_lock().lock().unwrap();
        let saved = [
            ("ANTHROPIC_API_KEY", std::env::var_os("ANTHROPIC_API_KEY")),
            (
                "ANTHROPIC_AUTH_TOKEN",
                std::env::var_os("ANTHROPIC_AUTH_TOKEN"),
            ),
            (
                "CLAUDE_CODE_OAUTH_TOKEN",
                std::env::var_os("CLAUDE_CODE_OAUTH_TOKEN"),
            ),
        ];
        std::env::set_var("ANTHROPIC_API_KEY", "local-api-key");
        std::env::set_var("ANTHROPIC_AUTH_TOKEN", "local-auth-token");
        std::env::set_var("CLAUDE_CODE_OAUTH_TOKEN", "local-oauth-token");

        let status = run_command(
            "sh",
            vec![
                "-c".to_owned(),
                "test \"$ANTHROPIC_API_KEY\" = \"proxy-placeholder\" && test -z \"$ANTHROPIC_AUTH_TOKEN\" && test -z \"$CLAUDE_CODE_OAUTH_TOKEN\"".to_owned(),
            ],
            HashMap::from([(
                "ANTHROPIC_API_KEY".to_owned(),
                "proxy-placeholder".to_owned(),
            )]),
            Vec::new(),
            false,
            true,
            false,
        )
        .await
        .unwrap();

        for (name, value) in saved {
            match value {
                Some(value) => std::env::set_var(name, value),
                None => std::env::remove_var(name),
            }
        }
        assert!(status.success());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_sandbox_allows_only_the_configured_proxy_port() {
        use std::{net::TcpListener, process::Command, thread};

        let allowed_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let allowed_port = allowed_listener.local_addr().unwrap().port();
        let accepted = thread::spawn(move || allowed_listener.accept().is_ok());
        let env_vars = HashMap::from([(
            "HTTPS_PROXY".to_owned(),
            format!("http://127.0.0.1:{allowed_port}"),
        )]);
        let (program, launcher_args) =
            sandbox_command("/usr/bin/nc", true, false, &env_vars).unwrap();
        let allowed_port = allowed_port.to_string();

        let allowed = Command::new(&program)
            .args(&launcher_args)
            .args(["-z", "127.0.0.1", &allowed_port])
            .status()
            .unwrap();
        assert!(allowed.success());
        assert!(accepted.join().unwrap());

        let denied_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let denied_port = denied_listener.local_addr().unwrap().port().to_string();
        let denied = Command::new(program)
            .args(launcher_args)
            .args(["-z", "127.0.0.1", &denied_port])
            .status()
            .unwrap();
        assert!(!denied.success());
    }

    /// An app opened from the sandbox would run without it, enforced for real
    /// by Seatbelt with a tiny app that only writes a file.
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_sandbox_cannot_open_apps() {
        use std::{fs, os::unix::fs::PermissionsExt, process::Command, time::Duration};

        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("stashbase-open-{}", uuid::Uuid::new_v4()));
        let app = |name: &str| {
            let contents = root.join(format!("{name}.app/Contents"));
            fs::create_dir_all(contents.join("MacOS")).unwrap();
            let program = contents.join("MacOS/run");
            let marker = root.join(format!("{name}.ran"));
            fs::write(
                &program,
                format!("#!/bin/sh\necho ran > '{}'\n", marker.display()),
            )
            .unwrap();
            fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).unwrap();
            fs::write(
                contents.join("Info.plist"),
                format!(
                    "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict>\
                     <key>CFBundleExecutable</key><string>run</string>\
                     <key>CFBundleIdentifier</key><string>dev.stashbase.test.{name}</string>\
                     <key>CFBundlePackageType</key><string>APPL</string>\
                     <key>LSUIElement</key><true/></dict></plist>"
                ),
            )
            .unwrap();
            (root.join(format!("{name}.app")), marker)
        };
        let appears = |marker: &std::path::Path| {
            (0..50).any(|_| {
                std::thread::sleep(Duration::from_millis(100));
                marker.exists()
            })
        };
        let (plain, plain_ran) = app("plain");
        let (boxed, boxed_ran) = app("boxed");

        let env_vars = HashMap::from([(
            "HTTPS_PROXY".to_owned(),
            "http://127.0.0.1:12345".to_owned(),
        )]);
        let (program, args) = sandbox_command("/usr/bin/open", true, false, &env_vars).unwrap();
        let sandboxed = Command::new(program)
            .args(args)
            .arg("-g")
            .arg(&boxed)
            .output()
            .unwrap();
        // `open` itself must be what failed, not the sandbox around it.
        let stderr = String::from_utf8_lossy(&sandboxed.stderr);
        assert!(!stderr.contains("sandbox-exec:"), "{stderr}");
        assert!(!sandboxed.status.success(), "{stderr}");

        // Without a login session nothing can be opened, sandboxed or not.
        let _ = Command::new("/usr/bin/open").arg("-g").arg(&plain).output();
        if appears(&plain_ran) {
            assert!(!boxed_ran.exists(), "the app ran outside the sandbox");
        } else {
            eprintln!("note: `open` doesn't work here without the sandbox either");
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_sandbox_allows_inbound_only_when_profile_opted_in() {
        let env_vars = HashMap::from([(
            "HTTPS_PROXY".to_owned(),
            "http://127.0.0.1:12345".to_owned(),
        )]);
        let (_, denied) = sandbox_command("/usr/bin/true", true, false, &env_vars).unwrap();
        let (_, allowed) = sandbox_command("/usr/bin/true", true, true, &env_vars).unwrap();

        for args in [&denied, &allowed] {
            assert!(args[1].contains("(deny lsopen appleevent-send job-creation)"));
        }
        assert!(!denied[1].contains("(allow network-bind"));
        assert!(allowed[1].contains("(allow network-inbound (local ip \"localhost:*\"))"));
        assert!(allowed[1].contains("(allow network-outbound (remote ip \"localhost:*\"))"));
        assert!(!allowed[1].contains("(allow network-outbound (remote ip \"*:*\"))"));
        assert!(allowed[1]
            .contains("(allow network-bind (local unix-socket (subpath \"/private/tmp\")))"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_filesystem_policy_generates_file_read_rule() {
        let (program, args) = sandbox_command_with_filesystem_policy(
            "/bin/sh",
            false,
            false,
            &HashMap::new(),
            &["/tmp/private-agent-file".to_owned()],
            &[],
            CodexSandboxBoundary::FullAccess,
            &std::env::current_dir().unwrap(),
            &[],
        )
        .unwrap();

        assert_eq!(program, "/usr/bin/sandbox-exec");
        assert!(args[1].contains("(deny file-read* (subpath \"/tmp/private-agent-file\"))"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_filesystem_policy_matches_patterns_with_seatbelt_regex() {
        let (_, args) = sandbox_command_with_filesystem_policy(
            "/bin/sh",
            false,
            false,
            &HashMap::new(),
            &["**/.env*".to_owned()],
            &["re:^/srv/[a-z]+/locked$".to_owned()],
            CodexSandboxBoundary::FullAccess,
            std::path::Path::new("/work/repo"),
            &[],
        )
        .unwrap();

        assert!(args[1]
            .contains("(deny file-read* (regex \"^/work/repo(/.*)?/\\\\.env[^/]*(/.*)?$\"))"));
        assert!(args[1].contains("(deny file-write* (regex \"^(/srv/[a-z]+/locked)(/.*)?$\"))"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_filesystem_policy_rejects_invalid_patterns() {
        let error = sandbox_command_with_filesystem_policy(
            "/bin/sh",
            false,
            false,
            &HashMap::new(),
            &["re:relative".to_owned()],
            &[],
            CodexSandboxBoundary::FullAccess,
            std::path::Path::new("/work/repo"),
            &[],
        )
        .unwrap_err();
        assert!(error.to_string().contains("must start with"));
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn macos_codex_runs_without_daemon_inside_outer_sandbox() {
        let args = vec!["--sandbox".to_owned(), "danger-full-access".to_owned()];
        assert_eq!(
            codex_args_without_daemon("/opt/homebrew/bin/codex", args.clone(), true),
            ["--no-daemon", "--sandbox", "danger-full-access"]
        );
        assert_eq!(
            codex_args_without_daemon("codex", args.clone(), false),
            args
        );
        assert_eq!(
            codex_args_without_daemon("claude", args.clone(), true),
            args
        );
        let explicit = vec!["resume".to_owned(), "--no-daemon".to_owned()];
        assert_eq!(
            codex_args_without_daemon("codex", explicit.clone(), true),
            explicit
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_codex_uses_outer_sandbox_without_nesting() {
        assert!(has_outer_macos_sandbox(true, &[], &[]));
        assert!(has_outer_macos_sandbox(false, &[".env".to_owned()], &[]));
        assert!(!has_outer_macos_sandbox(false, &[], &[]));

        let (args, boundary) =
            codex_args_with_outer_sandbox("/opt/homebrew/bin/codex", vec!["exec".to_owned()], true);
        assert_eq!(
            args,
            vec![
                "--sandbox".to_owned(),
                "danger-full-access".to_owned(),
                "exec".to_owned(),
            ]
        );
        assert_eq!(boundary, CodexSandboxBoundary::WorkspaceWrite);
        let (args, boundary) =
            codex_args_with_outer_sandbox("codex", vec!["exec".to_owned()], false);
        assert_eq!(args, vec!["exec".to_owned()]);
        assert_eq!(boundary, CodexSandboxBoundary::FullAccess);
        let (args, boundary) = codex_args_with_outer_sandbox(
            "codex",
            vec![
                "--sandbox".to_owned(),
                "workspace-write".to_owned(),
                "exec".to_owned(),
            ],
            true,
        );
        assert_eq!(
            args,
            vec![
                "--sandbox".to_owned(),
                "danger-full-access".to_owned(),
                "exec".to_owned(),
            ]
        );
        assert_eq!(boundary, CodexSandboxBoundary::WorkspaceWrite);
        let (args, boundary) = codex_args_with_outer_sandbox(
            "codex",
            vec!["--sandbox=read-only".to_owned(), "exec".to_owned()],
            true,
        );
        assert_eq!(
            args,
            vec!["--sandbox=danger-full-access".to_owned(), "exec".to_owned()]
        );
        assert_eq!(boundary, CodexSandboxBoundary::ReadOnly);
        let (args, boundary) = codex_args_with_outer_sandbox(
            "codex",
            vec![
                "--sandbox".to_owned(),
                "read-only".to_owned(),
                "--sandbox=workspace-write".to_owned(),
            ],
            true,
        );
        assert_eq!(
            args,
            vec![
                "--sandbox".to_owned(),
                "danger-full-access".to_owned(),
                "--sandbox=danger-full-access".to_owned(),
            ]
        );
        assert_eq!(boundary, CodexSandboxBoundary::WorkspaceWrite);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_outer_profile_preserves_codex_write_boundaries() {
        // A fixed workspace, not the process cwd: other tests change the
        // cwd concurrently.
        let cwd = std::path::PathBuf::from("/some/workspace");
        let cwd_rule = format!(
            "(allow file-write* (subpath \"{}\"))",
            escape_sbpl_path(&cwd.to_string_lossy())
        );
        let codex_home = std::env::var_os("CODEX_HOME")
            .map(std::path::PathBuf::from)
            .or_else(|| {
                std::env::var_os("HOME").map(|home| std::path::PathBuf::from(home).join(".codex"))
            })
            .unwrap();
        let codex_home_rule = format!(
            "(allow file-write* (subpath \"{}\"))",
            escape_sbpl_path(&codex_home.to_string_lossy())
        );
        let workspace = codex_workspace_rules(CodexSandboxBoundary::WorkspaceWrite, &cwd, &[]);
        assert!(workspace.contains("(deny file-write* (subpath \"/\"))"));
        assert!(workspace.contains(&cwd_rule));
        assert!(workspace.contains(&codex_home_rule));

        let read_only = codex_workspace_rules(CodexSandboxBoundary::ReadOnly, &cwd, &[]);
        assert!(read_only.contains("(deny file-write* (subpath \"/\"))"));
        assert!(!read_only.contains(&cwd_rule));

        let backend = std::path::PathBuf::from("/tmp/stashbase-extra-backend");
        let backend_rule = format!(
            "(allow file-write* (subpath \"{}\"))",
            escape_sbpl_path(&backend.to_string_lossy())
        );
        let with_extra = codex_workspace_rules(
            CodexSandboxBoundary::WorkspaceWrite,
            &cwd,
            std::slice::from_ref(&backend),
        );
        assert!(with_extra.contains(&backend_rule));
        let read_only = codex_workspace_rules(
            CodexSandboxBoundary::ReadOnly,
            &cwd,
            std::slice::from_ref(&backend),
        );
        assert!(!read_only.contains(&backend_rule));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_filesystem_policy_allows_atomic_edits_of_other_files() {
        use std::{fs, process::Command};

        let _guard = environment_lock().lock().unwrap();
        let root =
            std::env::temp_dir().join(format!("stashbase-seatbelt-{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&root).unwrap();
        fs::write(root.join("allowed.txt"), "before").unwrap();
        fs::write(root.join("blocked.txt"), "before").unwrap();
        let previous = std::env::current_dir().unwrap();
        std::env::set_current_dir(&root).unwrap();

        let (program, args) = sandbox_command_with_filesystem_policy(
            "/bin/sh",
            false,
            false,
            &HashMap::new(),
            &[],
            &["blocked.txt".to_owned()],
            CodexSandboxBoundary::FullAccess,
            &std::env::current_dir().unwrap(),
            &[],
        )
        .unwrap();
        let status = Command::new(program)
            .args(args)
            .args(["-c", "printf allowed > allowed.tmp && mv allowed.tmp allowed.txt; printf blocked > blocked.tmp && mv blocked.tmp blocked.txt"])
            // `mv` asks "override ...?" on stdin when the target isn't
            // writable and stdin is a terminal, which hangs `cargo test`
            // run from an interactive shell.
            .stdin(std::process::Stdio::null())
            .status()
            .unwrap();

        std::env::set_current_dir(previous).unwrap();
        assert!(!status.success());
        assert_eq!(
            fs::read_to_string(root.join("allowed.txt")).unwrap(),
            "allowed"
        );
        assert_eq!(
            fs::read_to_string(root.join("blocked.txt")).unwrap(),
            "before"
        );
        fs::remove_dir_all(root).unwrap();
    }

    /// Renaming a denied file or a folder above it must not lift the rule,
    /// enforced for real by Seatbelt.
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_filesystem_policy_survives_renames() {
        use std::{fs, process::Command};

        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("stashbase-rename-{}", uuid::Uuid::new_v4()));
        for dir in ["a/secret", "b/locked", "c", "other"] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        fs::write(root.join("a/secret/key"), "TOPSECRET").unwrap();
        fs::write(root.join("a/free.txt"), "free").unwrap();
        fs::write(root.join("b/locked/file"), "before").unwrap();
        fs::write(root.join("c/x.pem"), "TOPSECRET").unwrap();

        let (program, args) = sandbox_command_with_filesystem_policy(
            "/bin/sh",
            false,
            false,
            &HashMap::new(),
            &["a/secret".to_owned(), "c/*.pem".to_owned()],
            &["b/locked".to_owned()],
            CodexSandboxBoundary::FullAccess,
            &root,
            &[],
        )
        .unwrap();
        let run = |script: &str| {
            Command::new(&program)
                .args(&args)
                .args(["-c", script])
                .current_dir(&root)
                .stdin(std::process::Stdio::null())
                .output()
                .unwrap()
        };

        // Ordinary work still goes through, also next to a denied folder.
        let allowed = run("mv a/free.txt a/moved.txt && rm a/moved.txt && mv other renamed");
        assert!(
            allowed.status.success(),
            "{}",
            String::from_utf8_lossy(&allowed.stderr)
        );
        for script in [
            "mv a moved; cat moved/secret/key",
            "mv a/secret moved; cat moved/key",
            "mv a/secret/key moved; cat moved",
            "mv c moved; cat moved/x.pem",
            "mv c/x.pem moved; cat moved",
        ] {
            let output = run(script);
            assert!(!output.status.success(), "{script}");
            assert!(output.stdout.is_empty(), "{script}");
        }
        run("mv b moved && echo changed > moved/locked/file; mv moved b");
        assert_eq!(
            fs::read_to_string(root.join("b/locked/file")).unwrap(),
            "before"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_denied_paths_and_the_folders_above_them_cannot_be_renamed() {
        let rules = super::denied_file_rules(
            &["/srv/app/secret".to_owned(), "/srv/keys/*.pem".to_owned()],
            &["/srv/data/locked".to_owned()],
            std::path::Path::new("/work"),
        )
        .unwrap();
        for rule in [
            "(deny file-write-unlink (subpath \"/srv/app/secret\"))",
            "(deny file-write-unlink (literal \"/srv/app\"))",
            "(deny file-write-unlink (literal \"/srv/keys\"))",
            "(deny file-write-unlink (literal \"/srv/data\"))",
            "(deny file-write-unlink (literal \"/srv\"))",
        ] {
            assert!(rules.contains(rule), "missing {rule} in {rules}");
        }
        assert!(!rules.contains("(literal \"/\")"), "{rules}");
    }

    /// The native `--worktree` protections, enforced for real by Seatbelt:
    /// the agent can commit in its worktree but not touch the user's
    /// checkout or the git files host git executes.
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_worktree_policy_allows_commits_but_protects_the_checkout() {
        use crate::handlers::run::worktree::{create_run_worktree, test_support};
        use std::process::Command;

        let (repo, _root) = test_support::fixture();
        std::fs::create_dir_all(repo.join(".stashbase/agents")).unwrap();
        std::fs::write(repo.join(".stashbase/agents/coding.toml"), "").unwrap();
        // Default location: nested inside the checkout it protects.
        let wt = create_run_worktree(&repo, "ags_seatbelt", None).unwrap();
        let denied_write = wt.native_protected_paths().unwrap();
        let (program, args) = sandbox_command_with_filesystem_policy(
            "/bin/sh",
            false,
            false,
            &HashMap::new(),
            &[],
            &denied_write,
            CodexSandboxBoundary::FullAccess,
            &wt.workdir,
            &[],
        )
        .unwrap();
        let run = |script: &str| {
            Command::new(&program)
                .args(&args)
                .args(["-c", script])
                .current_dir(&wt.workdir)
                .env("GIT_AUTHOR_NAME", "t")
                .env("GIT_AUTHOR_EMAIL", "t@t")
                .env("GIT_COMMITTER_NAME", "t")
                .env("GIT_COMMITTER_EMAIL", "t@t")
                .stdin(std::process::Stdio::null())
                .output()
                .unwrap()
        };

        let commit = run("echo agent > agent.txt && git add agent.txt && git commit -qm agent");
        assert!(
            commit.status.success(),
            "commit in the worktree must work: {}",
            String::from_utf8_lossy(&commit.stderr)
        );
        assert_eq!(
            test_support::git(
                &repo,
                &["log", "-1", "--format=%s", "stashbase/ags_seatbelt"]
            ),
            "agent"
        );

        let checkout_file = repo.join("sub/f");
        let common = &wt.common_dir;
        for (target, script) in [
            (
                checkout_file.clone(),
                format!("echo evil > '{}'", checkout_file.display()),
            ),
            (
                repo.join(".stashbase/agents/coding.toml"),
                format!(
                    "echo evil > '{}'",
                    repo.join(".stashbase/agents/coding.toml").display()
                ),
            ),
            (
                common.join("config"),
                format!("echo evil >> '{}'", common.join("config").display()),
            ),
            (
                wt.admin_dir.join("config.worktree"),
                format!(
                    "echo evil > '{}'",
                    wt.admin_dir.join("config.worktree").display()
                ),
            ),
            (
                common.join("HEAD"),
                format!("echo evil > '{}'", common.join("HEAD").display()),
            ),
            (
                common.join("hooks/post-checkout"),
                format!(
                    "echo evil > '{}'",
                    common.join("hooks/post-checkout").display()
                ),
            ),
        ] {
            let before = std::fs::read_to_string(&target).ok();
            assert!(
                !run(&script).status.success(),
                "write to {} must be denied",
                target.display()
            );
            assert_eq!(
                std::fs::read_to_string(&target).ok(),
                before,
                "{}",
                target.display()
            );
        }

        // Swapping a protected path out from under the rules (rename, or
        // replace with a symlink to agent-controlled content) must fail too.
        let hooks = common.join("hooks");
        let config = common.join("config");
        for script in [
            format!("mv '{0}' '{0}.bak'", hooks.display()),
            format!("rm -rf '{0}' && ln -s /tmp '{0}'", hooks.display()),
            format!("mv '{0}' '{0}.bak'", config.display()),
            format!("rm -f '{0}' && ln -s /tmp/evil '{0}'", config.display()),
        ] {
            assert!(!run(&script).status.success(), "`{script}` must be denied");
        }
        assert!(std::fs::symlink_metadata(&hooks).unwrap().is_dir());
        assert!(std::fs::symlink_metadata(&config).unwrap().is_file());
    }

    /// A sandboxed run gets a network namespace of its own and starts the agent behind the
    /// proxy bridge, never directly.
    #[cfg(target_os = "linux")]
    #[test]
    fn linux_sandbox_isolates_the_network_and_bridges_the_proxy() {
        let socket = std::path::Path::new("/run/user/1000/stashbase-net-test/proxy.sock");
        let proxy: std::net::SocketAddr = "127.0.0.1:4321".parse().unwrap();
        let (program, args) = super::bubblewrap_command(
            "claude",
            &[],
            &[],
            std::path::Path::new("/"),
            Some((socket, proxy)),
        )
        .unwrap();
        assert!(program == "bwrap" || program == "bubblewrap");
        let separator = args.iter().position(|arg| arg == "--").unwrap();
        assert!(args[..separator].contains(&"--unshare-net".to_owned()));
        assert!(args[..separator].contains(&"--unshare-pid".to_owned()));
        let launched = &args[separator + 1..];
        assert_eq!(
            &launched[1..],
            [
                super::super::net_bridge::BRIDGE_ARG,
                socket.to_str().unwrap(),
                "127.0.0.1:4321",
                "--",
                "claude",
            ]
        );
    }

    /// `allow_network_listeners` doesn't lift the Unix-socket filter on Linux: the agent is
    /// started behind the bridge with no opt-out, the same as without the flag.
    #[cfg(target_os = "linux")]
    #[test]
    fn linux_sandbox_with_listeners_keeps_the_unix_socket_filter() {
        if super::bubblewrap_network_error().is_some() {
            eprintln!("skipping: bubblewrap can't create a network namespace here");
            return;
        }
        let env_vars =
            HashMap::from([("HTTPS_PROXY".to_owned(), "http://127.0.0.1:4321".to_owned())]);
        let (_, args) = super::sandbox_command_with_filesystem_policy(
            "sh",
            true,
            true,
            &env_vars,
            &[],
            &[],
            super::CodexSandboxBoundary::FullAccess,
            std::path::Path::new("/"),
            &[],
        )
        .unwrap();
        let separator = args.iter().position(|arg| arg == "--").unwrap();
        let launched = &args[separator + 1..];
        assert_eq!(launched.len(), 6, "{launched:?}");
        assert_eq!(launched[1], super::super::net_bridge::BRIDGE_ARG);
        assert_eq!(launched[3], "127.0.0.1:4321");
        assert_eq!(&launched[4..], ["--", "sh"]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_filesystem_only_runs_keep_the_network() {
        let (_, args) =
            super::bubblewrap_command("sh", &[], &[], std::path::Path::new("/"), None).unwrap();
        assert!(!args.contains(&"--unshare-net".to_owned()));
        assert_eq!(&args[args.len() - 2..], ["--", "sh"]);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bubblewrap_maps_read_and_write_denies_to_mounts() {
        let root =
            std::env::temp_dir().join(format!("stashbase-bwrap-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join("private-dir")).unwrap();
        std::fs::create_dir_all(root.join("readonly-dir")).unwrap();
        std::fs::write(root.join("private-file"), b"private").unwrap();
        std::fs::write(root.join("readonly-file"), b"readonly").unwrap();
        let private_dir = root.join("private-dir").to_string_lossy().into_owned();
        let private_file = root.join("private-file").to_string_lossy().into_owned();
        let readonly_dir = root.join("readonly-dir").to_string_lossy().into_owned();
        let readonly_file = root.join("readonly-file").to_string_lossy().into_owned();
        let (program, args) = super::bubblewrap_command(
            "sh",
            &[private_dir.clone(), private_file.clone()],
            &[readonly_dir, readonly_file.clone()],
            &root,
            None,
        )
        .unwrap();
        assert!(program == "bwrap" || program == "bubblewrap");
        assert!(args.windows(2).any(|window| {
            window
                .iter()
                .map(String::as_str)
                .eq(["--tmpfs", private_dir.as_str()])
        }));
        // Not `/dev/null`: `--ro-bind` preserves the *source's* file type
        // at the target, and `/dev/null` is a character device, not a
        // regular file — see `empty_shadow_file_path`'s doc comment.
        let expected_source =
            crate::handlers::run::docker_sandbox::empty_shadow_file_path().unwrap();
        assert!(args.windows(3).any(|window| {
            window.iter().map(String::as_str).eq([
                "--ro-bind",
                expected_source.as_str(),
                private_file.as_str(),
            ])
        }));
        assert!(std::path::Path::new(&expected_source).is_file());
        {
            use std::os::unix::fs::FileTypeExt;
            let file_type = std::fs::metadata(&expected_source).unwrap().file_type();
            assert!(!file_type.is_char_device());
            assert!(!file_type.is_block_device());
        }
        assert!(args.windows(3).any(|window| {
            window.iter().map(String::as_str).eq([
                "--ro-bind",
                readonly_file.as_str(),
                readonly_file.as_str(),
            ])
        }));
        let _ = std::fs::remove_dir_all(root);
    }

    /// Renaming a folder above a denied path must not lift the rule or make
    /// room for a replacement, enforced for real by bubblewrap.
    #[cfg(target_os = "linux")]
    #[test]
    fn bubblewrap_keeps_folders_above_denied_paths_in_place() {
        if super::bubblewrap_enforcement_error().is_some() {
            eprintln!("skipping: bubblewrap can't start here");
            return;
        }
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("stashbase-bwrap-rename-{}", uuid::Uuid::new_v4()));
        for dir in ["a/secret", "repo/.stashbase/agents", "other"] {
            std::fs::create_dir_all(root.join(dir)).unwrap();
        }
        std::fs::write(root.join("a/secret/key"), "TOPSECRET").unwrap();
        let profile = root.join("repo/.stashbase/agents/coding.toml");
        std::fs::write(&profile, "original").unwrap();
        std::fs::write(root.join("other/file"), "x").unwrap();

        let (program, args) = super::bubblewrap_command(
            "sh",
            &["a/secret".to_owned()],
            &["repo/.stashbase/agents".to_owned()],
            &root,
            None,
        )
        .unwrap();
        let run = |script: &str| {
            std::process::Command::new(&program)
                .args(&args)
                .args(["-c", script])
                .stdin(std::process::Stdio::null())
                .output()
                .unwrap()
        };

        let allowed = run(
            "mv other/file a/file && ln a/file repo/.stashbase/file && mv a/file other/ \
             && mv other renamed && rm -r renamed",
        );
        assert!(
            allowed.status.success(),
            "{}",
            String::from_utf8_lossy(&allowed.stderr)
        );
        for script in [
            "mv a moved",
            "mv a/secret moved",
            "mv repo moved",
            "mv repo/.stashbase moved",
            "rm -rf repo/.stashbase",
            "cat a/secret/key",
        ] {
            assert!(!run(script).status.success(), "{script}");
        }
        assert!(root.join("a/secret/key").is_file());
        assert_eq!(std::fs::read_to_string(&profile).unwrap(), "original");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn bubblewrap_skips_missing_deny_write_paths() {
        let root =
            std::env::temp_dir().join(format!("stashbase-missing-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("present.txt"), b"").unwrap();
        let present = root.join("present.txt").to_string_lossy().into_owned();
        let missing = root.join("missing.txt").to_string_lossy().into_owned();

        let (_, args) = super::bubblewrap_command(
            "sh",
            &[],
            &[present.clone(), missing.clone(), ".git".to_owned()],
            &root,
            None,
        )
        .unwrap();
        assert!(args.windows(3).any(|window| {
            window
                .iter()
                .map(String::as_str)
                .eq(["--ro-bind", present.as_str(), present.as_str()])
        }));
        assert!(!args
            .iter()
            .any(|arg| arg == &missing || arg.ends_with("/.git")));
        let _ = std::fs::remove_dir_all(root);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_backends_expand_glob_entries_at_launch() {
        let root =
            std::env::temp_dir().join(format!("stashbase-glob-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join(".env"), b"A=1").unwrap();
        std::fs::write(root.join("sub/.env.local"), b"B=2").unwrap();
        std::fs::write(root.join("sub/readme"), b"").unwrap();
        let env = root.join(".env").to_string_lossy().into_owned();
        let env_local = root.join("sub/.env.local").to_string_lossy().into_owned();

        let (_, systemd) =
            super::systemd_command("sh", &["**/.env*".to_owned()], &[], &root).unwrap();
        assert!(systemd.contains(&format!("--property=InaccessiblePaths=-{env}")));
        assert!(systemd.contains(&format!("--property=InaccessiblePaths=-{env_local}")));
        assert!(!systemd.iter().any(|arg| arg.contains("readme")));

        let (_, bwrap) =
            super::bubblewrap_command("sh", &[], &["**/.env*".to_owned()], &root, None).unwrap();
        for path in [&env, &env_local] {
            assert!(bwrap.windows(3).any(|window| {
                window
                    .iter()
                    .map(String::as_str)
                    .eq(["--ro-bind", path.as_str(), path.as_str()])
            }));
        }
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn credentials_file_is_denied_when_it_exists() {
        let mut denied = vec!["~/.ssh".to_owned()];
        let warning = hide_credentials_file(
            &mut denied,
            Some(std::path::Path::new(
                "/home/dev/.config/stashbase/credentials.toml",
            )),
            || None,
        );
        assert_eq!(warning, None);
        assert_eq!(
            denied,
            ["~/.ssh", "/home/dev/.config/stashbase/credentials.toml"]
        );
    }

    #[test]
    fn no_credentials_file_adds_no_rule() {
        let mut denied = Vec::new();
        let warning = hide_credentials_file(&mut denied, None, || {
            panic!("enforcement is only probed when there is a file to hide")
        });
        assert_eq!(warning, None);
        assert!(denied.is_empty());
    }

    #[test]
    fn credentials_file_warns_when_it_cannot_be_hidden() {
        let mut denied = Vec::new();
        let warning = hide_credentials_file(
            &mut denied,
            Some(std::path::Path::new(
                "/home/dev/.config/stashbase/credentials.toml",
            )),
            || Some("no bubblewrap".to_owned()),
        )
        .unwrap();
        assert!(denied.is_empty());
        assert!(warning.contains("/home/dev/.config/stashbase/credentials.toml"));
        assert!(warning.contains("no bubblewrap"));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn deny_rules_through_a_symlink_also_deny_the_real_path() {
        let base = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("stashbase-deny-link-{}", uuid::Uuid::new_v4()));
        let real = base.join("real");
        std::fs::create_dir_all(&real).unwrap();
        std::fs::write(real.join("token"), "secret").unwrap();
        let link = base.join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let rules = super::denied_file_rules(
            &[link.to_string_lossy().into_owned()],
            &[link.join("later.txt").to_string_lossy().into_owned()],
            &base,
        )
        .unwrap();

        let rule = |operation: &str, matcher: &str, path: &std::path::Path| {
            format!(
                "(deny {operation} ({matcher} \"{}\"))",
                escape_sbpl_path(&path.to_string_lossy())
            )
        };
        assert!(
            rules.contains(&rule("file-read*", "subpath", &link)),
            "{rules}"
        );
        assert!(
            rules.contains(&rule("file-read*", "subpath", &real)),
            "{rules}"
        );
        // A file that doesn't exist yet resolves through its parent.
        assert!(
            rules.contains(&rule("file-write*", "subpath", &real.join("later.txt"))),
            "{rules}"
        );
        std::fs::remove_dir_all(base).unwrap();
    }
}
