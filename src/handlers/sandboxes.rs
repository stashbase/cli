//! `stashbase sandboxes create|list|connect|pause|resume|delete`: sandboxes reached through the
//! user's own `ssh`, via their host's forwarding-only user, with short-lived certificates.

use std::{fs, io::IsTerminal, path::Path, process::Command, time::Duration};

use anyhow::{bail, Context, Result};
use directories::ProjectDirs;
use tabled::Tabled;
use tokio::time::sleep;

use crate::{
    api::sandboxes::{self, Refused, Sandbox},
    cmd::sandboxes::{SandboxCommand, SandboxConnect, SandboxSubcommand},
    handlers::run::entry::shell_quote,
    utils::{
        interaction::confirm_text,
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
    run(cmd, &api_key, json, silent)
        .await
        .map_err(|error| anyhow::anyhow!("\n{}", error.to_string().red_if_tty_stderr()))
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

/// Runs a request behind the usual spinner (none in JSON or silent mode).
async fn spin<T>(quiet: bool, request: impl std::future::Future<Output = Result<T>>) -> Result<T> {
    let spinner = (!quiet).then(request_spinner);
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
                ),
            )
            .await?;
            let interactive = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
            if !args.no_connect && !quiet && interactive {
                if !quiet {
                    println!("Sandbox {} created.", label(&created));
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
                        "Sandbox {} is starting; it is ready in a few seconds.\nConnect with {}.",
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
                    "No sandboxes yet. Create one with {}.",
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
                    "Sandbox {} is pausing; its memory and files are kept. {} resumes it.",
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
                format!("Sandbox {} is resuming.", label(&sandbox)),
            )?;
        }
        SandboxSubcommand::Delete(args) => {
            let sandbox = find(api_key, &args.sandbox, quiet).await?;
            if !args.yes {
                if !std::io::stdin().is_terminal() {
                    bail!("Pass --yes to delete without asking.");
                }
                eprintln!(
                    "Deleting sandbox {} removes all its files for good.",
                    label(&sandbox)
                );
                // Asks until the ID is typed; Ctrl+C cancels.
                confirm_text(&sandbox.id);
            }
            let deleted = spin(quiet, sandboxes::delete(api_key, &sandbox.id)).await?;
            done(
                &deleted,
                format!(
                    "Sandbox {} is being deleted with its files.",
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
        .with_context(|| format!("No sandbox {target} among yours in this workspace."))
}

async fn only_one(api_key: &str, quiet: bool) -> Result<Sandbox> {
    let mut list = spin(quiet, sandboxes::list(api_key)).await?;
    match list.len() {
        0 => bail!(
            "No sandboxes yet. Create one with {}.",
            command("stashbase sandboxes create".into())
        ),
        1 => Ok(list.remove(0)),
        _ => bail!(
            "You have several sandboxes: name one, e.g. {} (see {}).",
            command("stashbase sandboxes connect <ID or name>".into()),
            command("stashbase sandboxes list".into())
        ),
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
            format!("{verb} sandbox {}...", reference(sandbox)),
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
                "The sandbox failed to start{}. Delete it and create a new one.",
                sandbox.error.map(|e| format!(" ({e})")).unwrap_or_default()
            ),
            other => bail!("The sandbox is {other}."),
        }
        sleep(Duration::from_millis(500)).await;
    }
    bail!("The sandbox did not start within a minute; try again.")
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
        _ => bail!("Could not read this computer's key for sandboxes."),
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
    let issued = issued.context("The sandbox did not accept connections in time; try again.")?;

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
    // The host's forwarding-only user carries the connection to the sandbox's SSH port.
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
        let spinner = (!quiet && std::io::stderr().is_terminal()).then(|| {
            new_spinner(
                "Waiting for the sandbox to accept connections...",
                Streams::Stderr,
            )
        });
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
            bail!("The sandbox did not accept connections in time; try connecting again.");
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
            "\nThe connection to the sandbox was lost (it may have paused while idle). Run {} to resume it and reconnect.",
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
