//! `stashbase sandboxes create|list|connect|pause|resume|delete`: sandboxes reached through the
//! user's own `ssh`, via their host's forwarding-only user, with short-lived certificates.

mod cloud_run;
pub(crate) use cloud_run::handle_cloud_agent_run;

use std::{fs, io::IsTerminal, path::Path, process::Command, time::Duration};

use anyhow::{bail, ensure, Context, Result};
use directories::ProjectDirs;
use tabled::Tabled;
use tokio::time::sleep;

use crate::{
    api::sandboxes::{self, Refused, Sandbox},
    cmd::sandboxes::{SandboxCommand, SandboxConnect, SandboxSubcommand},
    exit::{needs_printing, ReportedFailure},
    handlers::run::entry::shell_quote,
    telemetry::event::ErrorKind,
    utils::{
        interaction::{confirm_opt, confirm_text},
        output::{get_formatted_json_string, ColorizeIfColoredOutput},
        spinner::{new_spinner, request_spinner, Streams},
        tables::build::build_table,
    },
};

pub async fn handle_sandbox_command(
    cmd: SandboxCommand,
    api_key: String,
    json: bool,
    silent: bool,
) -> Result<()> {
    run(cmd, &api_key, json, silent).await.map_err(|error| {
        if !needs_printing(&error) {
            return error;
        }
        // Server refusals print as the CLI's structured API errors; local failures as a line.
        if let Some(refused) = error
            .chain()
            .find_map(|cause| cause.downcast_ref::<Refused>())
        {
            if let Ok(document) = refused.output().format_error_output(json) {
                return anyhow::anyhow!("\n{document}");
            }
        }
        anyhow::anyhow!("\n{}", error.to_string().red_if_tty_stderr())
    })
}

/// A sandbox as `sandboxes list` shows it.
#[derive(Tabled)]
struct SandboxRow {
    #[tabled(rename = "ID")]
    id: String,
    #[tabled(rename = "Name")]
    name: String,
    #[tabled(rename = "State")]
    state: String,
    #[tabled(rename = "Started with")]
    started_with: String,
    #[tabled(rename = "Size")]
    size: String,
    #[tabled(rename = "Created")]
    created: String,
}

/// Set by Stashbase for every process in a cloud sandbox. Not `STASHBASE_SANDBOX`, which the CLI
/// sets only for the agent sessions it isolates.
pub fn in_cloud_sandbox() -> bool {
    std::env::var("STASHBASE_CLOUD_SANDBOX").is_ok_and(|value| value == "1")
}

fn state_label(state: &str) -> String {
    match state {
        "running" => state.green_if_tty(),
        "paused" | "pausing" | "resuming" | "creating" | "deleting" => state.yellow_if_tty(),
        "error" => state.red_if_tty(),
        _ => state.to_owned(),
    }
}

/// A command to run, highlighted like elsewhere in the CLI.
fn command(text: String) -> String {
    format!("`{text}`").blue_if_tty()
}

fn reference(sandbox: &Sandbox) -> &str {
    sandbox.name.as_deref().unwrap_or(&sandbox.id)
}

fn label(sandbox: &Sandbox) -> String {
    match &sandbox.name {
        Some(name) => format!("{} ({})", name.blue_bold_if_tty(), sandbox.id),
        None => sandbox.id.as_str().blue_bold_if_tty(),
    }
}

/// Runs a request behind the usual spinner in an interactive terminal.
async fn spin<T>(quiet: bool, request: impl std::future::Future<Output = Result<T>>) -> Result<T> {
    let spinner = (!quiet && std::io::stderr().is_terminal()).then(request_spinner);
    let result = request.await;
    drop(spinner);
    result
}

async fn run(cmd: SandboxCommand, api_key: &str, json: bool, silent: bool) -> Result<()> {
    let quiet = json || silent;
    // A sandbox as JSON, or a sentence for people.
    let done = |sandbox: &Sandbox, text: String| -> Result<()> {
        if json {
            println!("{}", get_formatted_json_string(sandbox, true)?);
        } else if !silent {
            println!("{text}");
        }
        Ok(())
    };
    match cmd.subcommand {
        SandboxSubcommand::Create(args) => {
            let repo = args.repo.as_deref().map(repo_url);
            let created = spin(
                quiet,
                sandboxes::create(
                    api_key,
                    args.name.as_deref(),
                    repo.as_deref(),
                    args.agent.as_deref(),
                    args.size.resources(),
                ),
            )
            .await?;
            let interactive = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
            if !args.no_connect && !quiet && interactive {
                if !quiet {
                    println!("Cloud sandbox {} created.", label(&created));
                }
                let ready = wait_with_spinner(api_key, &created, "Starting", quiet).await?;
                let options = SandboxConnect {
                    sandbox: None,
                    no_tmux: false,
                    command: vec![],
                };
                connect(api_key, &ready, &options, quiet).await?;
            } else {
                done(
                    &created,
                    format!(
                        "Cloud sandbox {} is starting; it is ready in a few seconds.\nConnect with {}.",
                        label(&created),
                        command(format!(
                            "stashbase sandboxes connect {}",
                            reference(&created)
                        ))
                    ),
                )?;
            }
        }
        SandboxSubcommand::List(_) => {
            let list = spin(quiet, sandboxes::list(api_key)).await?;
            if json {
                println!("{}", get_formatted_json_string(&list, true)?);
            } else if list.is_empty() {
                println!(
                    "No cloud sandboxes yet. Create one with {}.",
                    command("stashbase sandboxes create".into())
                );
            } else {
                let rows: Vec<SandboxRow> = list
                    .iter()
                    .map(|s| SandboxRow {
                        id: s.id.clone(),
                        name: s.name.clone().unwrap_or_else(|| "---".into()),
                        state: state_label(&s.state),
                        started_with: match (&s.repo, &s.agent) {
                            (Some(repo), Some(agent)) => format!("{repo} · {agent}"),
                            (Some(repo), None) => repo.clone(),
                            (None, Some(agent)) => agent.clone(),
                            (None, None) => "---".into(),
                        },
                        size: format!("{} vCPU · {} GB", s.vcpus, s.memory_mib / 1024),
                        created: format!(
                            "{} UTC",
                            s.created_at
                                .replace('T', " ")
                                .chars()
                                .take(16)
                                .collect::<String>()
                        ),
                    })
                    .collect();
                println!("{}", build_table(&rows));
            }
        }
        SandboxSubcommand::Connect(args) => {
            let sandbox = match &args.sandbox {
                Some(target) => find(api_key, target, quiet).await?,
                None => only_one(api_key, quiet).await?,
            };
            connect(api_key, &sandbox, &args, quiet).await?;
        }
        SandboxSubcommand::Pause(target) => {
            let sandbox = find(api_key, &target.sandbox, quiet).await?;
            let changed = spin(quiet, sandboxes::change(api_key, &sandbox.id, "pause")).await?;
            done(
                &changed,
                format!(
                    "Cloud sandbox {} is pausing; its memory and files are kept. {} resumes it.",
                    label(&sandbox),
                    command(format!(
                        "stashbase sandboxes connect {}",
                        reference(&sandbox)
                    ))
                ),
            )?;
        }
        SandboxSubcommand::Resume(target) => {
            let sandbox = find(api_key, &target.sandbox, quiet).await?;
            let changed = spin(quiet, sandboxes::change(api_key, &sandbox.id, "resume")).await?;
            done(
                &changed,
                format!("Cloud sandbox {} is resuming.", label(&sandbox)),
            )?;
        }
        SandboxSubcommand::Restart(args) => {
            let sandbox = find(api_key, &args.sandbox, quiet).await?;
            if !args.yes {
                if !std::io::stdin().is_terminal() {
                    bail!("Pass --yes to restart without asking.");
                }
                eprintln!(
                    "Restarting cloud sandbox {} stops everything running in it, including the agent and its terminal sessions. Files are kept.",
                    label(&sandbox)
                );
                if confirm_opt("Restart it?") != Some(true) {
                    bail!("Not restarted.");
                }
            }
            let changed = spin(quiet, sandboxes::change(api_key, &sandbox.id, "restart")).await?;
            done(
                &changed,
                format!(
                    "Cloud sandbox {} is restarting; it is ready in a few seconds. Connect with {}.",
                    label(&sandbox),
                    command(format!(
                        "stashbase sandboxes connect {}",
                        reference(&sandbox)
                    ))
                ),
            )?;
        }
        SandboxSubcommand::Rename(args) => {
            let name = args.name.trim().to_lowercase();
            let sandbox = find(api_key, &args.sandbox, quiet).await?;
            let renamed = spin(quiet, sandboxes::rename(api_key, &sandbox.id, &name)).await?;
            done(
                &renamed,
                if name.is_empty() {
                    format!("Cloud sandbox {} has no name now.", sandbox.id)
                } else {
                    // ssh-config lists sandboxes by name, so editors need the new one.
                    format!(
                        "Cloud sandbox {} is now {}. If you use {}, run it again so editors show the new name.",
                        sandbox.id,
                        name,
                        command("stashbase sandboxes ssh-config".into())
                    )
                },
            )?;
        }
        SandboxSubcommand::SshConfig(_) => {
            let file = ssh_config(api_key, quiet).await?;
            if !silent {
                println!(
                    "Added {} to your SSH config (~/.ssh/config).\nConnect with {}, or use the same name in scp, rsync or VS Code Remote-SSH. A paused cloud sandbox resumes when you connect. Run this again after creating or renaming a cloud sandbox to refresh its SSH name.",
                    file.display(),
                    command("ssh stashbase-<name or ID>".into())
                );
            }
        }
        SandboxSubcommand::SshPrepare(target) => {
            ssh_prepare(api_key, &target.host, target.alias.as_deref()).await?
        }
        SandboxSubcommand::Delete(args) => {
            let sandbox = find(api_key, &args.sandbox, quiet).await?;
            if !args.yes {
                if !std::io::stdin().is_terminal() {
                    bail!("Pass --yes to delete without asking.");
                }
                eprintln!(
                    "Deleting cloud sandbox {} removes all its files for good.",
                    label(&sandbox)
                );
                // Asks until the ID is typed; Ctrl+C cancels.
                confirm_text(&sandbox.id);
            }
            let deleted = spin(quiet, sandboxes::delete(api_key, &sandbox.id)).await?;
            done(
                &deleted,
                format!(
                    "Cloud sandbox {} is being deleted with its files.",
                    label(&sandbox)
                ),
            )?;
        }
    }
    Ok(())
}

/// `github.com/owner/repo` is taken as `https://github.com/owner/repo`.
fn repo_url(repo: &str) -> String {
    let repo = repo.trim();
    if repo.starts_with("https://") {
        repo.to_owned()
    } else {
        format!("https://{}", repo.trim_start_matches("http://"))
    }
}

/// A sandbox by ID or name.
async fn find(api_key: &str, target: &str, quiet: bool) -> Result<Sandbox> {
    spin(quiet, sandboxes::list(api_key))
        .await?
        .into_iter()
        .find(|s| s.id == target || s.name.as_deref() == Some(target))
        // The same error the API gives for an unknown ID, so it prints the same way.
        .ok_or_else(|| {
            Refused {
                status: 404,
                code: "sandbox_not_found".to_owned(),
            }
            .into()
        })
}

async fn only_one(api_key: &str, quiet: bool) -> Result<Sandbox> {
    let mut list = spin(quiet, sandboxes::list(api_key)).await?;
    match list.len() {
        0 => bail!(
            "No cloud sandboxes yet. Create one with {}.",
            command("stashbase sandboxes create".into())
        ),
        1 => Ok(list.remove(0)),
        _ => {
            eprintln!(
                "\nYou have several cloud sandboxes: name one, e.g. {} (see {}).",
                command("stashbase sandboxes connect <ID or name>".into()),
                command("stashbase sandboxes list".into())
            );
            Err(ReportedFailure::new(ErrorKind::Other))
        }
    }
}

async fn wait_with_spinner(
    api_key: &str,
    sandbox: &Sandbox,
    verb: &str,
    quiet: bool,
) -> Result<Sandbox> {
    let spinner = (!quiet && std::io::stderr().is_terminal()).then(|| {
        new_spinner(
            format!("{verb} cloud sandbox {}...", reference(sandbox)),
            Streams::Stderr,
        )
    });
    let ready = wait_until_running(api_key, &sandbox.id).await;
    drop(spinner);
    ready
}

/// Resumes a paused sandbox, then waits until it runs (about a second; a new one a few).
async fn wait_until_running(api_key: &str, id: &str) -> Result<Sandbox> {
    for attempt in 0..120 {
        let sandbox = sandboxes::get(api_key, id).await?;
        match sandbox.state.as_str() {
            "running" => return Ok(sandbox),
            "paused" if attempt % 10 == 0 => {
                if let Err(error) = sandboxes::change(api_key, id, "resume").await {
                    // Already resuming is fine; anything else is not.
                    if !matches!(error.downcast_ref::<Refused>(), Some(r) if r.code == "sandbox_not_paused")
                    {
                        return Err(error);
                    }
                }
            }
            "creating" | "resuming" | "paused" | "pausing" => {}
            "error" => bail!(
                "The cloud sandbox failed to start{}. Delete it and create a new one.",
                sandbox.error.map(|e| format!(" ({e})")).unwrap_or_default()
            ),
            other => bail!("The cloud sandbox is {other}."),
        }
        sleep(Duration::from_millis(500)).await;
    }
    bail!("The cloud sandbox did not start within a minute; try again.")
}

/// This computer's key for sandboxes, made with the user's own `ssh-keygen` on first use.
fn load_or_create_key(dir: &Path) -> Result<String> {
    let key = dir.join("id_ed25519");
    if !key.is_file() {
        fs::create_dir_all(dir)?;
        let status = Command::new("ssh-keygen")
            .args([
                "-q",
                "-t",
                "ed25519",
                "-N",
                "",
                "-C",
                "stashbase-sandbox",
                "-f",
            ])
            .arg(&key)
            .stdin(std::process::Stdio::null())
            .status()
            .context("`ssh-keygen` was not found on this computer.")?;
        if !status.success() {
            bail!("ssh-keygen failed.");
        }
    }
    let output = Command::new("ssh-keygen")
        .args(["-y", "-f"])
        .arg(&key)
        .output()
        .context("`ssh-keygen` was not found on this computer.")?;
    let public = String::from_utf8_lossy(&output.stdout);
    let mut parts = public.split_whitespace();
    match (output.status.success(), parts.next(), parts.next()) {
        (true, Some(kind), Some(data)) => Ok(format!("{kind} {data}")),
        _ => bail!("Could not read this computer's key for cloud sandboxes."),
    }
}

fn quoted(path: &Path) -> Result<String> {
    let text = path.display().to_string();
    if text.contains('"') || text.contains('\n') {
        bail!("The path {text} cannot be passed to ssh");
    }
    Ok(format!("\"{text}\""))
}

/// `[host]:port` for known_hosts when the port is not 22.
fn known_host(host: &str, port: &str) -> String {
    if port == "22" {
        host.to_owned()
    } else {
        format!("[{host}]:{port}")
    }
}

async fn connect(
    api_key: &str,
    sandbox: &Sandbox,
    args: &SandboxConnect,
    quiet: bool,
) -> Result<()> {
    let sandbox = if sandbox.state == "running" {
        sandbox.clone()
    } else {
        wait_with_spinner(api_key, sandbox, "Resuming", quiet).await?
    };
    let dirs = ProjectDirs::from("", "", "stashbase").context("Could not find data directory.")?;
    let dir = dirs.data_local_dir().join("sandboxes");
    let public_key = load_or_create_key(&dir)?;
    // Right after a resume the sandbox may need a moment before it takes connections.
    let mut issued = None;
    for _ in 0..20 {
        match sandboxes::certificate(api_key, &sandbox.id, &public_key).await {
            Ok(cert) => {
                issued = Some(cert);
                break;
            }
            Err(error) if matches!(error.downcast_ref::<Refused>(), Some(r) if r.code == "conflict.terminal_unavailable") => {
                sleep(Duration::from_millis(500)).await
            }
            Err(error) => return Err(error),
        }
    }
    let issued = issued.context("Could not connect to the cloud sandbox in time; try again.")?;

    // Certificates and known hosts for this connection only; removed when it ends.
    let session = dir.join(format!("session-{}", uuid::Uuid::new_v4()));
    fs::create_dir_all(&session)?;
    let cleanup = scopeguard(&session);
    let key = dir.join("id_ed25519");
    let jump_cert = session.join("jump-cert.pub");
    let guest_cert = session.join("guest-cert.pub");
    let known_hosts = session.join("known_hosts");
    let (jump_host, jump_port) = issued
        .jump
        .address
        .rsplit_once(':')
        .context("The server sent an invalid host address.")?;
    fs::write(&jump_cert, format!("{}\n", issued.jump.certificate.trim()))?;
    fs::write(
        &guest_cert,
        format!("{}\n", issued.guest.certificate.trim()),
    )?;
    fs::write(
        &known_hosts,
        format!(
            "{} {}\n{} {}\n",
            known_host(jump_host, jump_port),
            issued.jump.host_key.trim(),
            issued.guest.ip,
            issued.guest.host_key.trim()
        ),
    )?;
    let common = |cert: &Path| -> Result<Vec<String>> {
        Ok(vec![
            "-i".into(),
            key.display().to_string(),
            "-o".into(),
            format!("CertificateFile={}", quoted(cert)?),
            "-o".into(),
            "IdentitiesOnly=yes".into(),
            "-o".into(),
            format!("UserKnownHostsFile={}", quoted(&known_hosts)?),
            "-o".into(),
            "StrictHostKeyChecking=yes".into(),
            "-o".into(),
            "GlobalKnownHostsFile=/dev/null".into(),
        ])
    };
    // The host's forwarding-only user carries the connection to the cloud sandbox's SSH port.
    let proxy = std::iter::once("ssh".to_owned())
        .chain(common(&jump_cert)?.into_iter().map(|a| {
            if a.contains(' ') {
                format!("'{a}'")
            } else {
                a
            }
        }))
        .chain([
            "-p".into(),
            jump_port.to_owned(),
            "-W".into(),
            "%h:%p".into(),
            format!("{}@{}", issued.jump.user, jump_host),
        ])
        .collect::<Vec<_>>()
        .join(" ");
    let destination = format!("{}@{}", issued.guest.user, issued.guest.ip);
    // A sandbox counts as running once it boots; its SSH answers a moment later (a new one about
    // two seconds). Try a quiet connection until it answers, for up to about 20 seconds.
    {
        let spinner = (!quiet && std::io::stderr().is_terminal())
            .then(|| new_spinner("Connecting...", Streams::Stderr));
        let mut answered = false;
        for _ in 0..40 {
            let probe = Command::new("ssh")
                .args(common(&guest_cert)?)
                .args(["-o", &format!("ProxyCommand={proxy}")])
                .args(["-o", "BatchMode=yes", "-o", "ConnectTimeout=5"])
                .arg(&destination)
                .arg("true")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
            if matches!(probe, Ok(status) if status.success()) {
                answered = true;
                break;
            }
            sleep(Duration::from_millis(500)).await;
        }
        drop(spinner);
        if !answered {
            bail!("Could not connect to the cloud sandbox in time; try again.");
        }
    }
    let mut ssh = Command::new("ssh");
    ssh.args(common(&guest_cert)?)
        .args(["-o", &format!("ProxyCommand={proxy}")])
        .args(["-o", "ServerAliveInterval=15"]);
    if !args.command.is_empty() {
        if std::io::stdin().is_terminal() && std::io::stdout().is_terminal() {
            ssh.arg("-t");
        }
        ssh.arg(&destination);
        ssh.arg(match args.command.as_slice() {
            [line] => line.clone(),
            many => many
                .iter()
                .map(|a| shell_quote(a))
                .collect::<Vec<_>>()
                .join(" "),
        });
    } else {
        // The shared tmux session `main` is where the agent runs, like in the dashboard terminal.
        let shell = if args.no_tmux {
            "exec \"$SHELL\" -l"
        } else {
            "exec tmux new-session -A -s main"
        };
        ssh.arg("-t")
            .arg(&destination)
            .arg(format!(
                "sh -c 'infocmp \"$TERM\" >/dev/null 2>&1 || TERM=xterm-256color; export TERM; {shell}'"
            ));
    }
    let status = ssh
        .status()
        .context("`ssh` was not found on this computer.")?;
    drop(cleanup);
    if status.code() == Some(255) {
        eprintln!(
            "\nThe connection to the cloud sandbox was lost (it may have paused while idle). Run {} to resume it and reconnect.",
            command(format!("stashbase sandboxes connect {}", reference(&sandbox)))
        );
    }
    if !status.success() {
        crate::exit::Exit::code(status.code().unwrap_or(1)).terminate();
    }
    Ok(())
}

/// Removes the session folder when dropped.
struct SessionDir(std::path::PathBuf);
impl Drop for SessionDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn scopeguard(path: &Path) -> SessionDir {
    SessionDir(path.to_path_buf())
}

/// The sandboxes folder in this computer's data directory (keys, sessions, SSH config).
fn sandboxes_dir() -> Result<std::path::PathBuf> {
    let dirs = ProjectDirs::from("", "", "stashbase").context("Could not find data directory.")?;
    Ok(dirs.data_local_dir().join("sandboxes"))
}

/// Writes an SSH config for `stashbase-*` hosts and includes it from ~/.ssh/config (once). ssh runs
/// `sandboxes ssh-prepare` first, which resumes the sandbox and writes fresh certificates where
/// this config expects them; the host's forwarding-only user carries the connection, as in
/// `connect`.
async fn ssh_config(api_key: &str, quiet: bool) -> Result<std::path::PathBuf> {
    let dir = sandboxes_dir()?;
    load_or_create_key(&dir)?;
    let exe = std::env::current_exe().context("Could not find the stashbase executable.")?;
    let exe = exe.display().to_string();
    if exe.contains('\'') || exe.contains('"') {
        bail!("The stashbase executable's path cannot be used in an SSH config: {exe}");
    }
    let key = dir.join("id_ed25519");
    let hosts = dir.join("ssh-by-id");
    let file = dir.join("ssh_config");
    let sandboxes = spin(quiet, sandboxes::list(api_key)).await?;
    let aliases: String = sandboxes
        .iter()
        .filter(|s| is_ssh_sandbox_id(&s.id))
        .filter(|s| !matches!(s.state.as_str(), "deleting" | "deleted" | "error"))
        .filter_map(|s| {
            let name = s.name.as_deref()?;
            (is_ssh_sandbox_target(name) && !is_ssh_sandbox_id(name))
                .then(|| format!("Host stashbase-{name}\n  HostName stashbase-{}\n", s.id))
        })
        .collect();
    let config = format!(
        r#"# Written by `stashbase sandboxes ssh-config`; run it again to refresh names for editors.
{aliases}
Host stashbase-*
  ControlPath none

Match originalhost stashbase-* host stashbase-sbx_* exec "'{exe}' sandboxes ssh-prepare %h --alias %n"
  User agent
  IdentityFile {key}
  CertificateFile "{hosts}/%h/guest-cert.pub"
  IdentitiesOnly yes
  UserKnownHostsFile "{hosts}/%h/known_hosts"
  GlobalKnownHostsFile /dev/null
  StrictHostKeyChecking yes
  ProxyCommand sh "{hosts}/%h/proxy"
  ServerAliveInterval 15

# A stale alias or failed preparation must stop before SSH opens a connection.
Host stashbase-*
  ProxyCommand false

Host *
"#,
        key = quoted(&key)?,
        hosts = quoted(&hosts)?.trim_matches('"'),
    );
    fs::create_dir_all(&hosts)?;
    // SSH may be reading the old mappings while another process refreshes them.
    let temporary = file.with_extension(format!("{}.tmp", uuid::Uuid::new_v4()));
    fs::write(&temporary, config)?;
    if let Err(error) = fs::rename(&temporary, &file) {
        let _ = fs::remove_file(&temporary);
        return Err(error).context("Could not replace the sandbox SSH config.");
    }

    let home = directories::BaseDirs::new()
        .context("Could not find your home directory.")?
        .home_dir()
        .to_path_buf();
    let ssh_dir = home.join(".ssh");
    fs::create_dir_all(&ssh_dir)?;
    let user_config = ssh_dir.join("config");
    let existing = match fs::read_to_string(&user_config) {
        Ok(existing) => existing,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(error) => return Err(error).context("Could not read the SSH config."),
    };
    let include = format!("Include {}", quoted(&file)?);
    if !existing.lines().any(|line| line.trim() == include) {
        // At the top: an Include after a Host block would only apply inside that block.
        fs::write(
            &user_config,
            format!("# Stashbase sandboxes\n{include}\n\n{existing}"),
        )?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&user_config, fs::Permissions::from_mode(0o600))?;
        }
    }
    Ok(file)
}

fn is_ssh_sandbox_target(target: &str) -> bool {
    !target.is_empty()
        && target
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn is_ssh_sandbox_id(target: &str) -> bool {
    target
        .strip_prefix("sbx_")
        .is_some_and(is_ssh_sandbox_target)
}

/// Check the name against the immutable ID selected by the SSH config, then prepare that ID.
async fn ssh_prepare(api_key: &str, host: &str, alias: Option<&str>) -> Result<()> {
    let target = host
        .strip_prefix("stashbase-")
        .filter(|target| is_ssh_sandbox_id(target))
        .context("Run `stashbase sandboxes ssh-config` to refresh cloud sandbox SSH names.")?;
    let alias = alias.unwrap_or(host);
    let name = alias
        .strip_prefix("stashbase-")
        .filter(|name| is_ssh_sandbox_target(name))
        .context("Invalid cloud sandbox SSH name.")?;
    let sandbox = find(api_key, name, true).await?;
    ensure!(
        sandbox.id == target,
        "Cloud sandbox SSH name {alias} has changed. Run `stashbase sandboxes ssh-config` to refresh it."
    );

    let dir = sandboxes_dir()?;
    let public_key = load_or_create_key(&dir)?;
    let out = dir.join("ssh-by-id").join(host);
    let guest_cert = out.join("guest-cert.pub");
    let cached_id = out.join("sandbox-id");
    if sandbox.state == "running"
        && fs::read_to_string(&cached_id).is_ok_and(|id| id == sandbox.id)
        && fs::metadata(&cached_id)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age < Duration::from_secs(20))
    {
        return Ok(());
    }
    let sandbox = if sandbox.state == "running" {
        sandbox
    } else {
        eprintln!("Resuming cloud sandbox {}...", reference(&sandbox));
        wait_until_running(api_key, &sandbox.id).await?
    };
    let mut issued = None;
    for _ in 0..20 {
        match sandboxes::certificate(api_key, &sandbox.id, &public_key).await {
            Ok(cert) => {
                issued = Some(cert);
                break;
            }
            Err(error) if matches!(error.downcast_ref::<Refused>(), Some(r) if r.code == "conflict.terminal_unavailable") => {
                sleep(Duration::from_millis(500)).await
            }
            Err(error) => return Err(error),
        }
    }
    let issued = issued.context("Could not connect to the cloud sandbox in time; try again.")?;
    let (jump_host, jump_port) = issued
        .jump
        .address
        .rsplit_once(':')
        .context("The server sent an invalid host address.")?;
    fs::create_dir_all(&out)?;
    match fs::remove_file(&cached_id) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let key = dir.join("id_ed25519");
    let jump_cert = out.join("jump-cert.pub");
    let known_hosts = out.join("known_hosts");
    fs::write(&jump_cert, format!("{}\n", issued.jump.certificate.trim()))?;
    fs::write(
        &known_hosts,
        format!(
            "{} {}\n{} {}\n",
            known_host(jump_host, jump_port),
            issued.jump.host_key.trim(),
            host,
            issued.guest.host_key.trim()
        ),
    )?;
    fs::write(
        out.join("proxy"),
        format!(
            // Single quotes keep the double quotes for ssh, which needs them around paths with spaces.
            "exec ssh -F /dev/null -i {key} -o 'CertificateFile={jump_cert}' -o IdentitiesOnly=yes -o 'UserKnownHostsFile={known_hosts}' -o StrictHostKeyChecking=yes -o GlobalKnownHostsFile=/dev/null -p {jump_port} -W {ip}:22 {user}@{jump_host}\n",
            key = quoted(&key)?,
            jump_cert = quoted(&jump_cert)?,
            known_hosts = quoted(&known_hosts)?,
            ip = issued.guest.ip,
            user = issued.jump.user,
        ),
    )?;
    fs::write(
        &guest_cert,
        format!("{}\n", issued.guest.certificate.trim()),
    )?;
    // A sandbox that just started takes a moment before its SSH answers.
    for _ in 0..40 {
        let probe = Command::new("ssh")
            .args(["-F", "/dev/null", "-i"])
            .arg(&key)
            .args(["-o", &format!("CertificateFile={}", quoted(&guest_cert)?)])
            .args([
                "-o",
                "IdentitiesOnly=yes",
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=5",
            ])
            .args([
                "-o",
                &format!("UserKnownHostsFile={}", quoted(&known_hosts)?),
            ])
            .args([
                "-o",
                "StrictHostKeyChecking=yes",
                "-o",
                "GlobalKnownHostsFile=/dev/null",
            ])
            .args([
                "-o",
                &format!("ProxyCommand=sh {}", quoted(&out.join("proxy"))?),
            ])
            .arg(format!("{}@{}", issued.guest.user, host))
            .arg("true")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        if matches!(probe, Ok(status) if status.success()) {
            fs::write(&cached_id, &sandbox.id)?;
            return Ok(());
        }
        sleep(Duration::from_millis(500)).await;
    }
    bail!("Could not connect to the cloud sandbox in time; try again.")
}
