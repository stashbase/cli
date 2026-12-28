use std::{
    io::{stderr, IsTerminal},
    process::Command,
    sync::atomic::Ordering,
    time::{Duration, Instant},
};

use anyhow::{anyhow, bail, Context, Result};

use crate::{
    api::cli_login::{self, LoginStatus},
    cmd::login::LoginCommand,
    config::{config, secure_store},
    handlers::sandboxes::in_cloud_sandbox,
    models::config::Config,
    utils::{
        env::{get_env_var, get_stashbase_api_key},
        output::ColorizeIfColoredOutput,
        spinner::{new_spinner, request_spinner, Streams},
    },
    REQUEST_ABORTED,
};

const POLL_INTERVAL: Duration = Duration::from_secs(3);
/// The API's limit for an API key name, which the device name prefills.
const MAX_DEVICE_NAME_LENGTH: usize = 48;

/// Gets a personal API key through the browser and saves it in a profile.
pub async fn handle_login_command(cmd: LoginCommand, current: &Config) -> Result<()> {
    // `STASHBASE_API_KEY` would win over the new key, which agents there could read.
    if in_cloud_sandbox() {
        bail!(
            "This sandbox is already connected with its own read-only key, so you don't need to log in."
        );
    }

    let profile = match cmd.profile {
        Some(profile) => {
            config::validate_profile_name(&profile)?;
            profile
        }
        None => config::resolve_profile_name(current)?,
    };

    // Redrawn frames would fill up a log file.
    let show_spinner = stderr().is_terminal();
    let spinner = show_spinner.then(request_spinner);
    let login = cli_login::start(&device_name()).await;
    // Clears the line before anything else is printed.
    drop(spinner);
    let login = login.map_err(|error| anyhow!("{}", error.get_message()))?;

    eprintln!("Your code: {}", login.user_code);
    eprintln!("Open this page to log in:\n  {}\n", login.url);
    // Over SSH the browser would open on the other machine, if at all.
    if get_env_var("SSH_CONNECTION").is_none() {
        let _ = webbrowser::open(&login.url);
    }
    let waiting = "Waiting for you to authorize in the browser...";
    let spinner = if show_spinner {
        Some(new_spinner(waiting, Streams::Stderr))
    } else {
        eprintln!("{waiting}");
        None
    };
    let result = wait_for_key(&login.device_code, Duration::from_secs(login.expires_in)).await;
    drop(spinner);
    let (api_key, workspace) = result?;

    let storage = secure_store::set_api_key_for_profile(&profile, &api_key)
        .context("Logged in, but the API key could not be saved")?;
    secure_store::report_storage(&storage);

    if profile == config::DEFAULT_PROFILE {
        config::clear_legacy_api_key()?;
    } else {
        config::add_profile(&profile, None)?;
    }
    config::set_default_profile(&profile)?;

    eprintln!("Logged in to {workspace}.");
    if get_stashbase_api_key().is_some() {
        eprintln!(
            "{} STASHBASE_API_KEY is set and is used instead of the saved key.",
            "Warning:".yellow_if_tty_stderr()
        );
    }
    Ok(())
}

async fn wait_for_key(device_code: &str, expires_in: Duration) -> Result<(String, String)> {
    let started = Instant::now();
    while started.elapsed() < expires_in {
        sleep_unless_aborted(POLL_INTERVAL).await?;
        match cli_login::status(device_code).await {
            Ok(LoginStatus::Pending) => {}
            Ok(LoginStatus::Expired) => break,
            Ok(LoginStatus::Approved {
                api_key,
                workspace_name,
            }) => return Ok((api_key, workspace_name)),
            Err(_) if REQUEST_ABORTED.load(Ordering::SeqCst) => bail!("Login canceled."),
            // A dropped connection or a busy API: the code is still valid.
            Err(_) => {}
        }
    }
    Err(anyhow!(
        "The code expired. Run `stashbase login` to try again."
    ))
}

async fn sleep_unless_aborted(duration: Duration) -> Result<()> {
    let end = Instant::now() + duration;
    while Instant::now() < end {
        if REQUEST_ABORTED.load(Ordering::SeqCst) {
            bail!("Login canceled.");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    Ok(())
}

/// This machine's name without its domain, such as `radims-macbook`.
fn device_name() -> String {
    let hostname = Command::new("hostname")
        .output()
        .ok()
        .filter(|output| output.status.success())
        .map(|output| String::from_utf8_lossy(&output.stdout).into_owned())
        .unwrap_or_default();
    let name: String = hostname
        .trim()
        .split('.')
        .next()
        .unwrap_or_default()
        .chars()
        .filter(|character| !character.is_control())
        .take(MAX_DEVICE_NAME_LENGTH)
        .collect();
    // macOS turns "Radim's Mac mini" into "Radim--Mac-mini".
    let name = name
        .split('-')
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("-");
    // API key names have at least two characters.
    if name.chars().count() < 2 {
        "Stashbase CLI".to_owned()
    } else {
        name
    }
}
