//! `agent check`: what a coding agent started in this directory, without a
//! sandbox, could read. Looks only in known places, on this machine; prints
//! names and counts, never values. `agent init` uses the same findings to
//! suggest what a profile should block.

use std::{
    fs::File,
    io::{IsTerminal, Read},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use serde::Serialize;

use crate::{
    cmd::agent::{AgentCheckCommand, AgentInitCommand},
    config::config,
    handlers::{
        agent::{
            env_check::{credential_looking_inherited_env, secret_likeness},
            profiles::{profile_not_found_error, source_label},
            validate::ensure_profile_is_valid,
        },
        run::{
            extra_paths::resolve_extra_paths,
            fs_rules::{expand_policy_entries, literal_entry, parse_fs_rules},
        },
    },
    models::agent::{AgentProfile, SandboxBackend},
    utils::{output::get_formatted_json_string, secrets::parse_dotenv_secrets_from_str},
};

/// Credential files are small; anything bigger is cut off here.
const MAX_READ_BYTES: u64 = 1024 * 1024;
const MAX_PROJECT_DEPTH: usize = 6;
/// Folders of generated or third-party files, skipped in the project search.
const SKIPPED_DIRS: &[&str] = &[
    ".git",
    ".stashbase",
    ".venv",
    "build",
    "dist",
    "node_modules",
    "target",
    "vendor",
    "venv",
];
/// `.env.<suffix>` files that are committed on purpose, without real values.
const TEMPLATE_SUFFIXES: &[&str] = &["example", "sample", "template", "dist", "defaults"];

/// A file or folder in the home directory that holds credentials.
struct HomeLocation {
    name: &'static str,
    /// The file to look at, relative to the home directory.
    file: &'static str,
    /// Text that shows the file really holds a credential, e.g. not an
    /// `.npmrc` with only a registry URL. Empty: the file existing is enough.
    markers: &'static [&'static str],
    /// The `deny_read` entry that blocks it.
    deny: &'static str,
}

const HOME_LOCATIONS: &[HomeLocation] = &[
    location(
        "AWS",
        ".aws/credentials",
        &["aws_secret_access_key"],
        "~/.aws",
    ),
    location(
        "Google Cloud",
        ".config/gcloud/application_default_credentials.json",
        &[],
        "~/.config/gcloud",
    ),
    location(
        "Google Cloud",
        ".config/gcloud/credentials.db",
        &[],
        "~/.config/gcloud",
    ),
    location("Azure", ".azure/msal_token_cache.json", &[], "~/.azure"),
    location("Kubernetes", ".kube/config", &[], "~/.kube"),
    location(
        "GitHub CLI",
        ".config/gh/hosts.yml",
        &["oauth_token:"],
        "~/.config/gh",
    ),
    location("Git", ".git-credentials", &["://"], "~/.git-credentials"),
    location(
        "npm",
        ".npmrc",
        &["_authToken=", "_auth=", "_password="],
        "~/.npmrc",
    ),
    location("PyPI", ".pypirc", &["password"], "~/.pypirc"),
    location(
        "Cargo",
        ".cargo/credentials.toml",
        &["token"],
        "~/.cargo/credentials.toml",
    ),
    location(
        "Docker",
        ".docker/config.json",
        &["\"auth\":", "\"identitytoken\":"],
        "~/.docker/config.json",
    ),
    location(
        "Terraform",
        ".terraform.d/credentials.tfrc.json",
        &["\"token\""],
        "~/.terraform.d",
    ),
    location("netrc", ".netrc", &["password"], "~/.netrc"),
];

const fn location(
    name: &'static str,
    file: &'static str,
    markers: &'static [&'static str],
    deny: &'static str,
) -> HomeLocation {
    HomeLocation {
        name,
        file,
        markers,
        deny,
    }
}

#[derive(Debug, Serialize)]
pub struct ProjectFile {
    pub path: String,
    /// `None` when the file could not be parsed.
    pub likely_secrets: Option<usize>,
    /// Its name says production.
    pub production: bool,
    #[serde(skip)]
    absolute: PathBuf,
}

#[derive(Debug, Serialize)]
pub struct HomeFinding {
    pub name: String,
    pub path: String,
    #[serde(skip)]
    deny: String,
    /// Every file that holds a credential there.
    #[serde(skip)]
    files: Vec<PathBuf>,
}

#[derive(Debug, Serialize)]
pub struct Exposure {
    pub project_files: Vec<ProjectFile>,
    pub home: Vec<HomeFinding>,
    /// Names only.
    pub shell_variables: Vec<String>,
}

impl Exposure {
    fn is_empty(&self) -> bool {
        self.project_files.is_empty() && self.home.is_empty() && self.shell_variables.is_empty()
    }

    fn file_count(&self) -> usize {
        self.project_files.len() + self.home.len()
    }

    /// The `deny_read` entries that block every file found. Project files are
    /// listed one by one: on Linux and in Docker a pattern is searched for
    /// when the run starts, and that search gives up in very large projects.
    pub fn deny_read(&self) -> Vec<String> {
        let home = self.home.iter().map(|finding| finding.deny.clone());
        let project = self
            .project_files
            .iter()
            .map(|file| literal_entry(&file.path));
        home.chain(project).collect()
    }
}

/// The start of a file as text, or `None` when it can't be read.
fn read_text(path: &Path) -> Option<String> {
    let file = File::open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(MAX_READ_BYTES).read_to_end(&mut bytes).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

fn is_dotenv_file(name: &str) -> bool {
    name == ".env"
        || name.strip_prefix(".env.").is_some_and(|suffix| {
            !suffix
                .split('.')
                .any(|part| TEMPLATE_SUFFIXES.contains(&part))
        })
}

fn is_production_file(name: &str) -> bool {
    name.split(['.', '-', '_'])
        .any(|part| matches!(part, "prod" | "production" | "live"))
}

/// `shown_as` is the prefix for printed paths: empty for the working
/// directory, the folder itself for a profile's `extra_paths`.
fn project_files(root: &Path, shown_as: &str, home: Option<&Path>) -> Vec<ProjectFile> {
    // Started from the home directory or above it, "the project" would be
    // everything the user has; look only at the files right there.
    let depth = if home.is_some_and(|home| home.starts_with(root)) {
        1
    } else {
        MAX_PROJECT_DEPTH
    };
    let mut files = ignore::WalkBuilder::new(root)
        .standard_filters(false)
        .follow_links(false)
        .max_depth(Some(depth))
        .filter_entry(|entry| {
            entry.depth() == 0
                || !entry.file_type().is_some_and(|kind| kind.is_dir())
                || !SKIPPED_DIRS.contains(&entry.file_name().to_string_lossy().as_ref())
        })
        .build()
        .flatten()
        .filter(|entry| entry.depth() > 0 && is_dotenv_file(&entry.file_name().to_string_lossy()))
        .filter_map(|entry| {
            let content = read_text(entry.path())?;
            let likely_secrets = parse_dotenv_secrets_from_str(&content).ok().map(|secrets| {
                secrets
                    .iter()
                    // `${NAME}` points at a secret kept elsewhere.
                    .filter(|secret| !secret.value.trim().starts_with('$'))
                    .filter(|secret| secret_likeness(&secret.name, &secret.value).is_some())
                    .count()
            });
            (likely_secrets != Some(0)).then(|| ProjectFile {
                path: format!(
                    "{shown_as}{}",
                    entry
                        .path()
                        .strip_prefix(root)
                        .unwrap_or(entry.path())
                        .display()
                ),
                likely_secrets,
                production: is_production_file(&entry.file_name().to_string_lossy()),
                absolute: entry.path().to_path_buf(),
            })
        })
        .collect::<Vec<_>>();
    files.sort_by(|left, right| {
        (!left.production, &left.path).cmp(&(!right.production, &right.path))
    });
    files
}

fn private_ssh_keys(directory: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return Vec::new();
    };
    entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            read_text(path).is_some_and(|text| {
                text.lines()
                    .next()
                    .is_some_and(|line| line.contains("PRIVATE KEY"))
            })
        })
        .collect()
}

fn home_findings(home: &Path) -> Vec<HomeFinding> {
    let mut findings = Vec::<HomeFinding>::new();
    let keys = private_ssh_keys(&home.join(".ssh"));
    if !keys.is_empty() {
        findings.push(HomeFinding {
            name: "SSH keys".to_owned(),
            path: "~/.ssh".to_owned(),
            deny: "~/.ssh".to_owned(),
            files: keys,
        });
    }
    for location in HOME_LOCATIONS {
        let file = home.join(location.file);
        let holds_credential = read_text(&file).is_some_and(|text| {
            location.markers.is_empty()
                || location.markers.iter().any(|marker| text.contains(marker))
        });
        if !holds_credential {
            continue;
        }
        if let Some(found) = findings
            .iter_mut()
            .find(|found| found.name == location.name)
        {
            found.files.push(file);
        } else {
            findings.push(HomeFinding {
                name: location.name.to_owned(),
                path: format!("~/{}", location.file),
                deny: location.deny.to_owned(),
                files: vec![file],
            });
        }
    }
    // Stashbase's own key, when it isn't in the system keychain.
    #[cfg(unix)]
    if let Some(project) = directories::ProjectDirs::from("", "", "stashbase") {
        let file = project
            .config_dir()
            .join(crate::config::credentials_file::CREDENTIALS_FILE_NAME);
        if let (Some(_), Ok(relative)) = (read_text(&file), file.strip_prefix(home)) {
            let path = format!("~/{}", relative.display());
            findings.push(HomeFinding {
                name: "Stashbase".to_owned(),
                deny: path.clone(),
                path,
                files: vec![file],
            });
        }
    }
    findings
}

/// Credential-looking variables an agent started from this shell would get;
/// with a profile, without those the profile replaces.
fn shell_variables(profile: Option<&AgentProfile>) -> Vec<String> {
    let variables = || {
        std::env::vars_os()
            .filter_map(|(name, value)| Some((name.into_string().ok()?, value.into_string().ok()?)))
    };
    let flagged = match profile {
        Some(profile) => credential_looking_inherited_env(profile, variables()),
        None => toml::from_str::<AgentProfile>("")
            .map(|profile| credential_looking_inherited_env(&profile, variables()))
            .unwrap_or_default(),
    };
    let mut names = flagged
        .into_iter()
        .map(|(name, _)| name)
        .collect::<Vec<_>>();
    // Left out above because `agent run` removes it; a plain agent sees it.
    if profile.is_none()
        && variables().any(|(name, value)| name == "STASHBASE_API_KEY" && !value.trim().is_empty())
    {
        names.push("STASHBASE_API_KEY".to_owned());
        names.sort();
    }
    names
}

fn home_dir() -> Option<PathBuf> {
    directories::BaseDirs::new().map(|dirs| dirs.home_dir().to_path_buf())
}

pub fn find_exposure(cwd: &Path) -> Exposure {
    let home = home_dir();
    Exposure {
        project_files: project_files(cwd, "", home.as_deref()),
        home: home.as_deref().map(home_findings).unwrap_or_default(),
        shell_variables: shell_variables(None),
    }
}

type ReadBlocker = Box<dyn Fn(&Path) -> bool>;

/// Decides whether a profile's `deny_read` blocks a file under `root`, the
/// way its sandbox does. The macOS sandbox matches patterns on every access;
/// the others only block what a search finds when the run starts.
fn read_blocker(profile: &AgentProfile, cwd: &Path, root: Option<&Path>) -> Result<ReadBlocker> {
    let entries = &profile.filesystem.deny_read;
    let real = |path: &Path| path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    if profile.sandbox.backend == SandboxBackend::Native && cfg!(target_os = "macos") {
        let rules = parse_fs_rules(entries, cwd).map_err(anyhow::Error::msg)?;
        return Ok(Box::new(move |path| {
            // A pattern that matches a folder blocks everything in it.
            [path.to_path_buf(), real(path)].iter().any(|path| {
                path.ancestors()
                    .any(|path| rules.iter().any(|rule| rule.matches(path)))
            })
        }));
    }
    let denied = expand_policy_entries(entries, cwd, root).map_err(anyhow::Error::msg)?;
    Ok(Box::new(move |path| {
        let path = real(path);
        denied
            .iter()
            .any(|denied| path.starts_with(real(Path::new(denied))))
    }))
}

/// What the profile was checked against, printed before what it leaves open.
#[derive(Debug, Serialize)]
struct ProfileCheck {
    profile: String,
    source: String,
    sandbox: &'static str,
    files_found: usize,
    files_blocked: usize,
}

/// Everything found in the folders an agent run with `profile` works in, and
/// only the part the profile leaves readable.
fn check_profile(
    name: String,
    source: String,
    profile: &AgentProfile,
    cwd: &Path,
) -> Result<(ProfileCheck, Exposure)> {
    let home = home_dir();
    let docker = profile.sandbox.backend == SandboxBackend::Docker;
    let extra = resolve_extra_paths(&profile.workspace.extra_paths, cwd, home.as_deref())
        .map_err(anyhow::Error::msg)?;
    let mut roots = vec![(cwd.to_path_buf(), String::new())];
    for folder in extra.paths {
        let shown = match home
            .as_deref()
            .and_then(|home| folder.path.strip_prefix(home).ok())
        {
            Some(relative) => format!("~/{}/", relative.display()),
            None => format!("{}/", folder.path.display()),
        };
        roots.push((folder.path, shown));
    }

    let mut files_found = 0;
    let mut readable = Vec::new();
    for (root, shown) in &roots {
        let files = project_files(root, shown, home.as_deref());
        files_found += files.len();
        if files.is_empty() {
            continue;
        }
        let blocked = read_blocker(profile, cwd, docker.then_some(root.as_path()))?;
        readable.extend(files.into_iter().filter(|file| !blocked(&file.absolute)));
    }
    let mut home_files = home.as_deref().map(home_findings).unwrap_or_default();
    files_found += home_files.len();
    if docker {
        // Not mounted, and `extra_paths` refuses credential folders.
        home_files.clear();
    } else {
        let blocked = read_blocker(profile, cwd, None)?;
        // Every run hides Stashbase's own key.
        home_files.retain(|finding| {
            finding.name != "Stashbase" && !finding.files.iter().all(|file| blocked(file))
        });
    }
    let exposure = Exposure {
        project_files: readable,
        home: home_files,
        shell_variables: if docker {
            Vec::new()
        } else {
            shell_variables(Some(profile))
        },
    };
    Ok((
        ProfileCheck {
            profile: name,
            source,
            sandbox: if docker { "docker" } else { "native" },
            files_found,
            files_blocked: files_found - exposure.file_count(),
        },
        exposure,
    ))
}

fn plural(count: usize, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

/// Totals without names, so they can be shared.
fn print_totals(exposure: &Exposure) {
    let files = &exposure.project_files;
    if !files.is_empty() {
        let secrets = files.iter().filter_map(|file| file.likely_secrets).sum();
        println!(
            "  {} in {}",
            plural(secrets, "likely secret", "likely secrets"),
            plural(files.len(), ".env file", ".env files")
        );
        let production = files.iter().filter(|file| file.production).count();
        if production > 0 {
            println!(
                "  {} like production",
                plural(production, "file looks", "files look")
            );
        }
    }
    if !exposure.home.is_empty() {
        println!(
            "  {} in your home folder",
            plural(exposure.home.len(), "login or key", "logins or keys")
        );
    }
    if !exposure.shell_variables.is_empty() {
        println!(
            "  {} in your shell",
            plural(
                exposure.shell_variables.len(),
                "likely secret",
                "likely secrets"
            )
        );
    }
}

fn print_details(exposure: &Exposure) {
    if !exposure.project_files.is_empty() {
        println!("\nProject files");
        for file in &exposure.project_files {
            let count = match file.likely_secrets {
                Some(count) => plural(count, "likely secret", "likely secrets"),
                None => "could not be parsed".to_owned(),
            };
            let production = if file.production { ", production" } else { "" };
            println!("  {}  ({count}{production})", file.path);
        }
    }
    if !exposure.home.is_empty() {
        println!("\nYour home folder");
        for finding in &exposure.home {
            println!("  {}  ({})", finding.path, finding.name);
        }
    }
    if !exposure.shell_variables.is_empty() {
        println!("\nYour shell");
        println!("  {}", exposure.shell_variables.join(", "));
    }
}

fn print_scope(exposure: &Exposure) {
    println!();
    if exposure.project_files.len() > 1 {
        println!("A secret that is in several files is counted in each.");
    }
    println!(
        "Checked common places only, not the whole disk or your system keychain. Nothing left \
         this machine."
    );
}

#[derive(Serialize)]
struct ProfileReport<'a> {
    #[serde(flatten)]
    check: &'a ProfileCheck,
    still_readable: &'a Exposure,
}

fn handle_profile_check(command: AgentCheckCommand, cwd: &Path, json: bool) -> Result<()> {
    let (name, loaded) = match (&command.policy_file, &command.profile) {
        (Some(path), _) => (
            path.file_stem()
                .unwrap_or(path.as_os_str())
                .to_string_lossy()
                .into_owned(),
            config::get_explicit_agent_profile(path)?,
        ),
        (None, name) => {
            let name = name.clone().context("--profile is required")?;
            let selected = config::select_agent_profile(&name, command.profile_source)?
                .ok_or_else(|| {
                    profile_not_found_error(&name, source_label(command.profile_source), json)
                })?;
            (name, selected.loaded)
        }
    };
    ensure_profile_is_valid(&loaded.profile)?;
    let (check, readable) = check_profile(name, loaded.source, &loaded.profile, cwd)?;
    if json {
        let report = ProfileReport {
            check: &check,
            still_readable: &readable,
        };
        println!("{}", get_formatted_json_string(&report, true)?);
        return Ok(());
    }
    if command.summary {
        println!(
            "This profile blocks {} of {} credential files.",
            check.files_blocked, check.files_found
        );
    } else {
        println!(
            "Profile {} ({}, {} sandbox) blocks {} of {} credential files.",
            check.profile, check.source, check.sandbox, check.files_blocked, check.files_found
        );
    }
    if readable.is_empty() {
        println!("The agent can read none of the credentials found.");
    } else {
        println!("\nThe agent can still read:");
        print_totals(&readable);
        if !command.summary {
            print_details(&readable);
        }
    }
    print_scope(&readable);
    Ok(())
}

/// Profiles usable here, repository ones first. Errors are left to the
/// commands that load a profile.
fn profile_names() -> Vec<String> {
    let mut names = Vec::new();
    for (name, _) in config::get_directory_agent_profiles()
        .unwrap_or_default()
        .into_iter()
        .chain(config::get_global_agent_profiles().unwrap_or_default())
    {
        if !names.contains(&name) {
            names.push(name);
        }
    }
    names
}

pub fn handle_agent_check_command(
    command: AgentCheckCommand,
    silent: bool,
    json: bool,
) -> Result<()> {
    if cfg!(windows) {
        anyhow::bail!("`agent check` supports macOS and Linux only for now.");
    }
    let cwd = std::env::current_dir()?;
    if command.profile.is_some() || command.policy_file.is_some() {
        return handle_profile_check(command, &cwd, json);
    }
    let exposure = find_exposure(&cwd);
    if json {
        println!("{}", get_formatted_json_string(&exposure, true)?);
        return Ok(());
    }
    if exposure.is_empty() {
        println!("Found no credentials an agent could read.");
        print_scope(&exposure);
        return Ok(());
    }
    println!("An agent started here without a sandbox can read:");
    print_totals(&exposure);
    if !command.summary {
        print_details(&exposure);
    }
    print_scope(&exposure);
    if command.summary {
        return Ok(());
    }
    println!();

    let profiles = profile_names();
    if !profiles.is_empty() {
        println!("See what a profile still leaves readable:");
        for name in profiles {
            println!("  stashbase agent check --profile {name}");
        }
        return Ok(());
    }
    if crate::handlers::run::docker_sandbox::docker_binary_available() {
        println!(
            "A profile can block these files. In its Docker sandbox, your home folder and shell \
             variables stay out too."
        );
    } else if exposure.shell_variables.is_empty() {
        println!("A profile can block these files.");
    } else {
        println!(
            "A profile can block these files. Shell variables stay out only in its Docker sandbox."
        );
    }
    let interactive = !silent && std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    if !interactive || exposure.file_count() == 0 {
        println!("Create one: stashbase agent init");
        return Ok(());
    }
    if crate::utils::interaction::confirm_opt("Create a profile now?") != Some(true) {
        println!("Create one later: stashbase agent init");
        return Ok(());
    }
    println!();
    super::init::handle_agent_init_command(
        AgentInitCommand {
            profile: None,
            global: false,
            force: false,
        },
        silent,
        json,
    )
}
