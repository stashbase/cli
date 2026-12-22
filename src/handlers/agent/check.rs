//! `agent check`: what a coding agent started in this directory, without a
//! sandbox, could read. Looks only in known places, on this machine; prints
//! names and counts, never values. `agent init` uses the same findings to
//! suggest what a profile should block.

use std::{
    fs::File,
    io::{IsTerminal, Read},
    path::Path,
};

use anyhow::Result;
use serde::Serialize;

use crate::{
    cmd::agent::AgentInitCommand,
    handlers::agent::env_check::{credential_looking_inherited_env, secret_likeness},
    models::agent::AgentProfile,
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
}

#[derive(Debug, Serialize)]
pub struct HomeFinding {
    pub name: String,
    pub path: String,
    #[serde(skip)]
    deny: String,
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

    /// The `deny_read` entries that block every file found. Project files are
    /// blocked by name at any depth, so the entries also work in a global
    /// profile and for a copy of the file in another package.
    pub fn deny_read(&self) -> Vec<String> {
        let mut entries = Vec::new();
        let project = self.project_files.iter().map(|file| {
            let name = file.path.rsplit('/').next().unwrap_or(&file.path);
            format!("**/{name}")
        });
        for entry in self
            .home
            .iter()
            .map(|finding| finding.deny.clone())
            .chain(project)
        {
            if !entries.contains(&entry) {
                entries.push(entry);
            }
        }
        entries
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

fn project_files(cwd: &Path, home: Option<&Path>) -> Vec<ProjectFile> {
    // Started from the home directory or above it, "the project" would be
    // everything the user has; look only at the files right there.
    let depth = if home.is_some_and(|home| home.starts_with(cwd)) {
        1
    } else {
        MAX_PROJECT_DEPTH
    };
    let mut files = ignore::WalkBuilder::new(cwd)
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
                path: entry
                    .path()
                    .strip_prefix(cwd)
                    .unwrap_or(entry.path())
                    .to_string_lossy()
                    .into_owned(),
                likely_secrets,
            })
        })
        .collect::<Vec<_>>();
    files.sort_by(|left, right| left.path.cmp(&right.path));
    files
}

fn has_private_ssh_key(directory: &Path) -> bool {
    std::fs::read_dir(directory).is_ok_and(|entries| {
        entries.flatten().any(|entry| {
            read_text(&entry.path()).is_some_and(|text| {
                text.lines()
                    .next()
                    .is_some_and(|line| line.contains("PRIVATE KEY"))
            })
        })
    })
}

fn home_findings(home: &Path) -> Vec<HomeFinding> {
    let mut findings = Vec::<HomeFinding>::new();
    if has_private_ssh_key(&home.join(".ssh")) {
        findings.push(HomeFinding {
            name: "SSH keys".to_owned(),
            path: "~/.ssh".to_owned(),
            deny: "~/.ssh".to_owned(),
        });
    }
    for location in HOME_LOCATIONS {
        let holds_credential = read_text(&home.join(location.file)).is_some_and(|text| {
            location.markers.is_empty()
                || location.markers.iter().any(|marker| text.contains(marker))
        });
        if holds_credential && !findings.iter().any(|found| found.name == location.name) {
            findings.push(HomeFinding {
                name: location.name.to_owned(),
                path: format!("~/{}", location.file),
                deny: location.deny.to_owned(),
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
            });
        }
    }
    findings
}

fn shell_variables() -> Vec<String> {
    let variables = || {
        std::env::vars_os()
            .filter_map(|(name, value)| Some((name.into_string().ok()?, value.into_string().ok()?)))
    };
    let mut names = toml::from_str::<AgentProfile>("")
        .map(|profile| credential_looking_inherited_env(&profile, variables()))
        .unwrap_or_default()
        .into_iter()
        .map(|(name, _)| name)
        .collect::<Vec<_>>();
    // Left out above because `agent run` removes it; a plain agent sees it.
    if variables().any(|(name, value)| name == "STASHBASE_API_KEY" && !value.trim().is_empty()) {
        names.push("STASHBASE_API_KEY".to_owned());
        names.sort();
    }
    names
}

pub fn find_exposure(cwd: &Path) -> Exposure {
    let home = directories::BaseDirs::new().map(|dirs| dirs.home_dir().to_path_buf());
    Exposure {
        project_files: project_files(cwd, home.as_deref()),
        home: home.as_deref().map(home_findings).unwrap_or_default(),
        shell_variables: shell_variables(),
    }
}

fn plural(count: usize, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

fn print_exposure(exposure: &Exposure) {
    println!("An agent you start here without a sandbox can read:\n");
    if !exposure.project_files.is_empty() {
        println!("  This project");
        for file in &exposure.project_files {
            let count = match file.likely_secrets {
                Some(count) => plural(count, "likely secret", "likely secrets"),
                None => "could not be parsed".to_owned(),
            };
            println!("    {}  ({count})", file.path);
        }
    }
    if !exposure.home.is_empty() {
        println!("  Your home folder");
        for finding in &exposure.home {
            println!("    {}  ({})", finding.path, finding.name);
        }
    }
    if !exposure.shell_variables.is_empty() {
        println!("  Your shell");
        println!("    {}", exposure.shell_variables.join(", "));
    }
    println!();
}

pub fn handle_agent_check_command(silent: bool, json: bool) -> Result<()> {
    if cfg!(windows) {
        anyhow::bail!("`agent check` supports macOS and Linux only for now.");
    }
    let exposure = find_exposure(&std::env::current_dir()?);
    if json {
        println!("{}", get_formatted_json_string(&exposure, true)?);
        return Ok(());
    }
    const SCOPE: &str = "Checked common places only, not the whole disk or your system keychain. \
                         Nothing left this machine.";
    if exposure.is_empty() {
        println!("Found no credentials an agent could read.\n{SCOPE}");
        return Ok(());
    }
    print_exposure(&exposure);
    println!("{SCOPE}\n");

    let files = exposure.deny_read();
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
    if !interactive || files.is_empty() {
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
