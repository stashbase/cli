use std::{
    collections::{BTreeSet, HashMap},
    ffi::OsStr,
    fs::{self, File},
    io::{IsTerminal, Write},
    path::{Path, PathBuf},
    process::Command,
};

use anyhow::{bail, ensure, Context, Result};

use super::{command, sandboxes, spin, ssh_config, wait_with_spinner, Refused, Sandbox};
use crate::{
    api::secrets,
    cmd::agent::{AgentProfileSource, AgentRunCommand},
    config::config::select_agent_profile,
    exit::Exit,
    handlers::{
        run::entry::shell_quote,
        ssh::{
            profile_source_name, ssh_agent_command_with_options, ssh_agent_options,
            LOCATE_CONFIG_DIR,
        },
    },
    models::{
        agent::{AgentSecretsProfile, SandboxBackend},
        api_client::GetRequestApiResponse,
        secrets::SecretMetadataListResponse,
    },
    utils::{
        spinner::{new_spinner, Streams},
        validation::validate_project_environment_identifier,
    },
};

pub(crate) async fn handle_cloud_agent_run(
    cmd: &AgentRunCommand,
    api_key: &str,
    silent: bool,
) -> Result<Exit> {
    use crate::models::validation::{CloudRunInputValidationError, InputValidationError};
    // Same shape as the CLI's other validation errors: an empty line unless silent, then the
    // message and hint, and the validation exit code.
    let refuse = |e| {
        if !silent {
            eprintln!();
        }
        eprintln!("{}", InputValidationError::CloudRun(e));
        Ok(Exit::failed(crate::telemetry::event::ErrorKind::Validation))
    };
    if cmd.docker_sandbox == Some(true)
        || cmd.docker_image.is_some()
        || cmd.docker_dockerfile.is_some()
    {
        return refuse(CloudRunInputValidationError::DockerSandbox);
    }
    if cmd.policy_file.is_some() {
        return refuse(CloudRunInputValidationError::PolicyFile);
    }

    let cwd = std::env::current_dir()?.canonicalize()?;
    let root = PathBuf::from(
        git_line(&cwd, &["rev-parse", "--show-toplevel"])
            .context("Run stashbase agent run --cloud inside a Git repository.")?,
    )
    .canonicalize()?;
    ensure!(
        fs::symlink_metadata(root.join(".git")).is_ok_and(|info| info.is_dir()),
        "Running in a cloud sandbox requires a checkout with its own .git directory."
    );
    let folder = root
        .file_name()
        .and_then(OsStr::to_str)
        .context("The repository folder needs a UTF-8 name.")?;
    let remote_repo = format!("/home/agent/work/{folder}");
    let remote_cwd = format!(
        "{remote_repo}/{}",
        cwd.strip_prefix(&root)?
            .to_str()
            .context("The working directory needs a UTF-8 path.")?
            .replace(std::path::MAIN_SEPARATOR, "/")
    );

    let selected = select_agent_profile(&cmd.profile, cmd.profile_source)?.with_context(|| {
        format!(
            "Agent profile '{}' was not found in the selected profile source.",
            cmd.profile
        )
    })?;
    let profile = &selected.loaded.profile;
    ensure!(
        profile.file.is_none(),
        "Agent profile '{}' configures a local secrets file. Remove its file setting and use Stashbase-managed secret bindings to run in a cloud sandbox.",
        cmd.profile
    );
    if profile
        .sandbox
        .backend
        .with_cli_override(cmd.docker_sandbox)
        != SandboxBackend::Native
    {
        return refuse(CloudRunInputValidationError::DockerSandbox);
    }
    ensure!(
        cmd.resume.is_none() && !cmd.worktree.unwrap_or(profile.workspace.worktree),
        "Cloud sandboxes use the current Git checkout. Drop --resume and use --worktree=false if worktrees are enabled."
    );
    ensure!(
        !api_key.is_empty(),
        "A Stashbase API key is required to create a cloud sandbox. Run stashbase setup."
    );

    let has_submodules = git_output(&root, &["ls-files", "--stage", "-z"])?
        .split(|&byte| byte == 0)
        .any(|entry| entry.starts_with(b"160000 "));
    if has_submodules {
        return refuse(CloudRunInputValidationError::Submodules);
    }
    let mut files = repo_files(&root)?;
    // Files the profile denies reading never leave the laptop: the agent couldn't read them in the
    // sandbox anyway, and anyone with a shell there could. Same matcher as local runs.
    let base = std::env::current_dir().context("Could not read the current folder.")?;
    let denied =
        crate::handlers::run::fs_rules::parse_fs_rules(&profile.filesystem.deny_read, &base)
            .map_err(|error| anyhow::anyhow!("Invalid deny_read entry: {error}"))?;
    let skipped: Vec<PathBuf> = files
        .iter()
        .filter(|path| !path.starts_with(".git"))
        .filter(|path| denied.iter().any(|rule| rule.matches(&root.join(path))))
        .cloned()
        .collect();
    for path in &skipped {
        files.remove(path);
    }
    if !skipped.is_empty() && !silent {
        let names: Vec<String> = skipped.iter().map(|p| p.display().to_string()).collect();
        eprintln!("Not copied (denied by the profile): {}", names.join(", "));
    }
    let git_config = cloud_git_config(&root)?;
    let codex_trust = toml::to_string(&serde_json::json!({
        "projects": { (&remote_repo): { "trust_level": "trusted" } }
    }))?;
    let profile_path = &selected.loaded.path;
    let ships_with_repo = if selected.from_directory {
        let relative = profile_path.strip_prefix(&root)?;
        let tracked = git_output(
            &root,
            &[
                "--literal-pathspecs",
                "ls-files",
                "--cached",
                "-z",
                "--",
                relative
                    .to_str()
                    .context("The agent profile needs a UTF-8 path.")?,
            ],
        )?;
        !tracked.is_empty()
            && files.contains(relative)
            && profile_path
                .canonicalize()?
                .strip_prefix(&root)
                .is_ok_and(|target| files.contains(target))
    } else {
        false
    };
    let global_profile = if ships_with_repo {
        None
    } else {
        Some(File::open(profile_path).context("Could not open the selected agent profile.")?)
    };
    let remote_profile_source = if ships_with_repo {
        cmd.profile_source
    } else {
        AgentProfileSource::Global
    };

    let default_name;
    let name = match cmd.cloud_name.as_deref() {
        Some(name) => name,
        None => {
            let branch = git_line(&root, &["branch", "--show-current"])?;
            default_name = default_cloud_name(
                folder,
                if branch.is_empty() {
                    "detached"
                } else {
                    &branch
                },
            );
            &default_name
        }
    };
    // Only this repository is copied: folders the profile adds from the laptop are skipped there.
    let extra: Vec<&str> = profile
        .workspace
        .extra_paths
        .iter()
        .map(|entry| entry.path())
        .collect();
    if !extra.is_empty() && !silent {
        eprintln!(
            "Extra paths {} are not copied to the cloud sandbox; the agent won't see them there.",
            extra.join(", ")
        );
    }
    check_secret_bindings(&profile.secrets, api_key, silent).await?;
    let created = create_cloud_sandbox(cmd, api_key, name, silent).await?;
    let reconnect = command(format!("stashbase sandboxes connect {}", created.id));
    if !silent {
        eprintln!(
            "Cloud sandbox {} created. Reconnect with {reconnect}.",
            created.id
        );
    }

    async {
        wait_with_spinner(api_key, &created, "Starting", silent).await?;
        let config = ssh_config(api_key, silent).await?;
        let host = format!("stashbase-{}", created.id);
        let ssh = |tty: &str, script: &str| {
            duct::cmd(
                "ssh",
                [
                    OsStr::new("-F"), config.as_os_str(),
                    OsStr::new("-o"), OsStr::new("BatchMode=yes"),
                    OsStr::new("-o"), OsStr::new("ConnectTimeout=15"),
                    OsStr::new(tty), OsStr::new(&host), OsStr::new(script),
                ],
            )
            .env("STASHBASE_API_KEY", api_key)
        };

        upload_repo(|script| ssh("-T", script), &remote_repo, &root, files, silent)?;
        ssh("-T", &format!("cat > {}/.git/config", shell_quote(&remote_repo)))
            .stdin_bytes(git_config)
            .run()
            .context("Could not copy the Git configuration over SSH.")?;
        if let Some(profile) = global_profile {
            let filename = selected.loaded.path.file_name().and_then(OsStr::to_str)
                .context("The global agent profile needs a UTF-8 filename.")?;
            let script = format!(
                r#"{LOCATE_CONFIG_DIR}umask 077; mkdir -p -- "$dir/agents" && cat > "$dir/agents"/{}"#,
                shell_quote(filename)
            );
            ssh("-T", &script)
                .stdin_file(profile)
                .run()
                .context("Could not copy the global agent profile over SSH.")?;
        }

        let remote = add_git_remote(&root, &host, &remote_repo, &created.id)?;
        if !silent {
            eprintln!("Fetch the agent's commits with {}.", command(format!("git fetch {remote}")));
        }

        let agent = ssh_agent_command_with_options(
            &remote_cwd,
            &cmd.profile,
            profile_source_name(remote_profile_source),
            &cmd.command,
            &ssh_agent_options(cmd),
        );
        // A new cloud sandbox has no tmux session yet: the agent becomes its first window (0),
        // as in the dashboard. Only an existing session gets it as an extra window.
        // Every tmux call needs a terminal the cloud sandbox knows (Ghostty's, for one, is not
        // installed there), so fall back before the first one, not only before attaching.
        let interactive = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
        let startup = if interactive {
            ""
        } else {
            r#"state=$(mktemp -d /tmp/stashbase-cloud-start.XXXXXXXX) || exit
trap 'rm -rf -- "$state"' EXIT
agent="$agent $state""#
        };
        let agent_window = if interactive {
            format!("sh -c {}; exec \"$SHELL\" -l", shell_quote(&agent))
        } else {
            // Pass the status directory as an argument to the pane's wrapper.
            format!(
                "sh -c {} startup",
                shell_quote(&format!(
                    r#": > "$1/started" || exit
sh -c {}
result=$?
(printf '%s\n' "$result" > "$1/result") 2>/dev/null
exec "$SHELL" -l"#,
                    shell_quote(&agent),
                ))
            )
        };
        let finish = if interactive {
            "exec tmux attach-session -t '=main'"
        } else {
            DETACHED_STARTUP_CHECK
        };
        let script = format!(
            r#"infocmp "$TERM" >/dev/null 2>&1 || export TERM=xterm-256color
cwd={}
repo={}
codex_trust={}
agent={}
mkdir -p -- "$cwd" || exit
{TRUST_REPO}
{startup}
if tmux has-session -t '=main' 2>/dev/null; then
    pane=$(tmux new-window -P -F '#{{pane_id}}' -t main: -n agent -c "$cwd" "$agent") || exit
else
    pane=$(tmux new-session -d -P -F '#{{pane_id}}' -s main -n agent -c "$cwd" "$agent") || exit
fi
{finish}"#,
            shell_quote(&remote_cwd),
            shell_quote(&remote_repo),
            shell_quote(&codex_trust),
            shell_quote(&agent_window),
        );
        let tty = if interactive { "-t" } else { "-T" };
        let status = ssh(tty, &script)
            .unchecked()
            .run()
            .context("Could not start SSH to launch the agent.")?
            .status;
        ensure!(status.success(), "The SSH session ended with {status}.");
        Ok(Exit::ok())
    }
    .await
    .with_context(|| {
        format!(
            "Cloud sandbox {} keeps running. Reconnect with {reconnect}, or delete it with {}.",
            created.id,
            command(format!("stashbase sandboxes delete {}", created.id))
        )
    })
}

// Wait for the pane wrapper to run, then surface failures during a short startup window.
const DETACHED_STARTUP_CHECK: &str = r#"for attempt in 1 2 3 4 5; do
    [ ! -f "$state/started" ] || break
    sleep 1
done
if [ ! -f "$state/started" ]; then
    echo "The cloud agent did not start in tmux." >&2
    exit 1
fi
sleep 2
if [ -s "$state/result" ] && read -r result < "$state/result" && [ "$result" -ne 0 ]; then
    echo "The cloud agent exited during startup (status $result)." >&2
    tmux capture-pane -pt "$pane" >&2
    exit "$result"
fi
exit 0"#;

/// Mark the copied repository ($repo) as trusted for Claude Code, Codex and Gemini, as the
/// dashboard's sandboxes do: the user chose to run an agent in their own repository, so the
/// agents' trust prompts would only ask again. Best effort; a failure leaves the prompt.
const TRUST_REPO: &str = r#"f=$HOME/.claude.json; [ -s "$f" ] || echo '{}' > "$f"
jq --arg d "$repo" '.projects[$d].hasTrustDialogAccepted = true' "$f" > "$f.tmp" && mv "$f.tmp" "$f"
mkdir -p "$HOME/.codex" "$HOME/.gemini"
printf '\n%s\n' "$codex_trust" >> "$HOME/.codex/config.toml"
f=$HOME/.gemini/trustedFolders.json; [ -s "$f" ] || echo '{}' > "$f"
jq --arg d "$repo" '.[$d] = "TRUST_FOLDER"' "$f" > "$f.tmp" && mv "$f.tmp" "$f"
true"#;

/// Reconstruct the guest configuration from checkout settings and remotes only.
fn cloud_git_config(root: &Path) -> Result<Vec<u8>> {
    let entries = git_output(
        root,
        &["config", "--local", "--no-includes", "--null", "--list"],
    )?;
    let mut config = String::new();
    for entry in entries
        .split(|&byte| byte == 0)
        .filter(|entry| !entry.is_empty())
    {
        let entry = std::str::from_utf8(entry).context("Git configuration must be UTF-8.")?;
        let (key, value) = entry.split_once('\n').unwrap_or((entry, "true"));
        let Some((section, variable)) = key.rsplit_once('.') else {
            continue;
        };
        let (section, subsection) = section
            .split_once('.')
            .map_or((section, None), |(section, subsection)| {
                (section, Some(subsection))
            });
        let allowed = matches!(
            (section, subsection, variable),
            (
                "core",
                None,
                "repositoryformatversion"
                    | "filemode"
                    | "bare"
                    | "ignorecase"
                    | "symlinks"
                    | "precomposeunicode"
                    | "logallrefupdates",
            ) | ("extensions", None, "objectformat" | "refstorage")
                | ("branch", Some(_), "remote" | "merge" | "pushremote")
                | (
                    "remote",
                    Some(_),
                    "url" | "pushurl" | "fetch" | "push" | "tagopt"
                )
        );
        if !allowed {
            continue;
        }

        let mut clean_url = None;
        if section == "remote" && matches!(variable, "url" | "pushurl") {
            if let Some((scheme, _)) = value.split_once("://") {
                let scheme = scheme.to_ascii_lowercase();
                if !matches!(scheme.as_str(), "http" | "https" | "ssh" | "git") {
                    continue;
                }
                let Ok(mut url) = reqwest::Url::parse(value) else {
                    continue;
                };
                // Strip URL authentication material while keeping the SSH login name.
                if url.set_password(None).is_err()
                    || (matches!(scheme.as_str(), "http" | "https")
                        && url.set_username("").is_err())
                {
                    continue;
                }
                url.set_query(None);
                url.set_fragment(None);
                clean_url = Some(url);
            } else if value.contains("::") {
                // Git remote helpers can carry arbitrary commands or authentication material.
                continue;
            }
        }
        let value = clean_url.as_ref().map_or(value, reqwest::Url::as_str);
        let escape = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"");
        match subsection {
            Some(name) => config.push_str(&format!("[{section} \"{}\"]\n", escape(name))),
            None => config.push_str(&format!("[{section}]\n")),
        }
        let value = escape(value)
            .replace('\n', "\\n")
            .replace('\t', "\\t")
            .replace('\u{8}', "\\b");
        config.push_str(&format!("\t{variable} = \"{value}\"\n"));
    }
    // The author identity, wherever it is set (usually ~/.gitconfig), so the agent's commits are
    // the user's. Nothing else comes from the global config: it can hold credentials and helpers.
    let mut identity = String::new();
    for variable in ["name", "email"] {
        let Ok(output) = Command::new("git")
            .current_dir(root)
            .args(["config", "--get", &format!("user.{variable}")])
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_COMMON_DIR")
            .output()
        else {
            continue;
        };
        let value = String::from_utf8_lossy(&output.stdout);
        let value = value.trim();
        if !output.status.success() || value.is_empty() || value.contains(['\n', '\r']) {
            continue;
        }
        let value = value.replace('\\', "\\\\").replace('"', "\\\"");
        identity.push_str(&format!("\t{variable} = \"{value}\"\n"));
    }
    if !identity.is_empty() {
        config.push_str("[user]\n");
        config.push_str(&identity);
    }
    Ok(config.into_bytes())
}

async fn check_secret_bindings(
    profile: &AgentSecretsProfile,
    api_key: &str,
    silent: bool,
) -> Result<()> {
    if profile.bindings.is_empty() {
        return Ok(());
    }
    let (Some(project), Some(environment)) = (&profile.project, &profile.environment) else {
        bail!("Set both project and environment in [secrets] to use secret bindings in a cloud sandbox.");
    };
    validate_project_environment_identifier(project, environment, true)
        .map_err(|error| anyhow::anyhow!("{error}"))?;

    let metadata: SecretMetadataListResponse = spin(silent, async {
        match secrets::list_secret_metadata(
            api_key.to_owned(),
            Some(project.clone()),
            Some(environment.clone()),
        )
        .await
        {
            Ok(GetRequestApiResponse::Ok(response)) => serde_json::from_str(&response.text)
                .context("Could not read the secrets metadata response."),
            Ok(GetRequestApiResponse::Err(error)) | Err(error) => {
                bail!("{}", error.format_error_output(false)?)
            }
        }
    })
    .await
    .with_context(|| format!("Could not verify secret bindings for {project}/{environment}."))?;

    let availability: HashMap<_, _> = metadata
        .secrets
        .iter()
        .map(|secret| (secret.name.as_str(), secret.has_value))
        .collect();
    let mut unavailable = BTreeSet::new();
    for (name, binding) in &profile.bindings {
        let source = binding.from.as_deref().unwrap_or(name);
        match availability.get(source) {
            Some(true) => {}
            Some(false) => {
                unavailable.insert(format!("{source} (unset)"));
            }
            None => {
                unavailable.insert(format!("{source} (missing)"));
            }
        }
    }
    ensure!(
        unavailable.is_empty(),
        "Required secrets are unavailable in {project}/{environment}.\n{}",
        unavailable.into_iter().collect::<Vec<_>>().join(", ")
    );
    Ok(())
}

fn default_cloud_name(folder: &str, branch: &str) -> String {
    let mut name = format!("{folder}-{branch}")
        .to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join("-");
    name.truncate(40);
    if name.is_empty() {
        return "repo-branch".to_owned();
    }
    name.trim_end_matches('-').to_owned()
}

async fn create_cloud_sandbox(
    cmd: &AgentRunCommand,
    api_key: &str,
    name: &str,
    silent: bool,
) -> Result<Sandbox> {
    ensure!(
        name.len() <= 40
            && name.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
            && !name.starts_with('-') && !name.ends_with('-'),
        "Use a cloud sandbox name of up to 40 lowercase letters, digits and hyphens, beginning and ending with a letter or digit."
    );
    let resources = cmd.cloud_size.unwrap_or_default().resources();
    let mut candidate = name.to_owned();
    let mut number = 2;
    loop {
        let result = spin(
            silent,
            sandboxes::create(api_key, Some(&candidate), None, None, resources),
        )
        .await;
        match result {
            Err(error)
                if !name.is_empty()
                    && matches!(error.downcast_ref::<Refused>(), Some(r) if r.code == "sandbox_name_taken") =>
            {
                let suffix = format!("-{number}");
                let prefix = &name[..name.len().min(40 - suffix.len())];
                candidate = format!("{}{suffix}", prefix.trim_end_matches('-'));
                number += 1;
            }
            result => return result,
        }
    }
}

fn git_output(root: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let output = Command::new("git")
        .current_dir(root)
        .args(args)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_COMMON_DIR")
        .output()
        .context("Could not start Git.")?;
    ensure!(
        output.status.success(),
        "git {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr).trim_end()
    );
    Ok(output.stdout)
}

fn git_line(root: &Path, args: &[&str]) -> Result<String> {
    let line = String::from_utf8(git_output(root, args)?)?;
    Ok(line.strip_suffix('\n').unwrap_or(&line).to_owned())
}

fn repo_files(root: &Path) -> Result<BTreeSet<PathBuf>> {
    let mut files = BTreeSet::new();
    let listed = git_output(root, &["ls-files", "-co", "--exclude-standard", "-z"])?;
    for bytes in listed
        .split(|byte| *byte == 0)
        .filter(|path| !path.is_empty())
    {
        #[cfg(unix)]
        let path = {
            use std::os::unix::ffi::OsStrExt;
            Path::new(OsStr::from_bytes(bytes))
        };
        #[cfg(not(unix))]
        let path = Path::new(std::str::from_utf8(bytes)?);

        // A tracked path can be missing or replaced with a directory or a symlink.
        // Never follow a symlink in a parent component into files outside Git's list.
        let parents_are_directories = path
            .ancestors()
            .skip(1)
            .all(|parent| fs::symlink_metadata(root.join(parent)).is_ok_and(|info| info.is_dir()));
        if parents_are_directories
            && fs::symlink_metadata(root.join(path))
                .is_ok_and(|info| info.is_file() || info.is_symlink())
        {
            files.insert(path.to_owned());
        }
    }
    // Enumerate Git metadata so tar can use --no-recursion. Skip transient entries
    // like the fsmonitor daemon's Unix socket.
    for entry in ignore::WalkBuilder::new(root.join(".git"))
        .standard_filters(false)
        .build()
    {
        let entry = entry.context("Could not read the .git directory.")?;
        let relative = entry.path().strip_prefix(root)?;
        if relative == Path::new(".git/config")
            || relative == Path::new(".git/config.worktree")
            || relative.starts_with(".git/modules")
        {
            continue;
        }
        if entry
            .file_type()
            .is_some_and(|kind| kind.is_dir() || kind.is_file() || kind.is_symlink())
        {
            files.insert(relative.to_owned());
        }
    }
    Ok(files)
}

fn upload_repo(
    ssh: impl FnOnce(&str) -> duct::Expression,
    remote_repo: &str,
    root: &Path,
    files: BTreeSet<PathBuf>,
    silent: bool,
) -> Result<()> {
    let spinner = (!silent && std::io::stderr().is_terminal()).then(|| {
        new_spinner(
            "Copying the Git checkout to the cloud sandbox...",
            Streams::Stderr,
        )
    });
    let mut list = Vec::new();
    for file in files {
        list.extend_from_slice(file.as_os_str().as_encoded_bytes());
        list.push(0);
    }
    let script = format!(
        "mkdir -p -- \"$HOME/work\" && mkdir -- {repo} && tar -xzf - -C {repo}",
        repo = shell_quote(remote_repo),
    );
    // Use the system tar on macOS, where --no-fflags is a bsdtar-specific option.
    let tar = if cfg!(target_os = "macos") {
        "/usr/bin/tar"
    } else {
        "tar"
    };
    let result = duct::cmd(
        tar,
        [
            "-czf",
            "-",
            "--no-recursion",
            "--no-xattrs",
            #[cfg(target_os = "macos")]
            "--no-fflags",
            "--null",
            "-T",
            "-",
        ],
    )
    .env("COPYFILE_DISABLE", "1")
    .dir(root)
    .stdin_bytes(list)
    .pipe(ssh(&script))
    .stdout_to_stderr()
    .stderr_capture()
    .unchecked()
    .run();
    drop(spinner);

    let output = result.context("Could not copy the Git checkout over SSH.")?;
    std::io::stderr().write_all(&output.stderr)?;
    ensure!(
        output.status.success(),
        "Could not copy the Git checkout over SSH ({}).",
        output.status
    );
    Ok(())
}

fn add_git_remote(root: &Path, host: &str, repo: &str, id: &str) -> Result<String> {
    let remotes = git_line(root, &["remote"])?;
    let url = format!("{host}:{repo}");
    let mut name = "sandbox".to_owned();
    if remotes.lines().any(|remote| remote == name) {
        let short_id: String = id
            .strip_prefix("sbx_")
            .unwrap_or(id)
            .chars()
            .take(8)
            .collect();
        name = format!("sandbox-{short_id}");
    }
    git_output(root, &["remote", "add", &name, &url])
        .with_context(|| format!("Could not add the Git remote '{name}' for the cloud sandbox."))?;
    Ok(name)
}
