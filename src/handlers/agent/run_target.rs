//! `agent run <agent>` without `--profile`: which profile it uses, hints for
//! stashbase options placed after the agent's name, and the one-time
//! confirmation of a repository's profile.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};

/// File in the Stashbase config directory that remembers which repository
/// profiles the user confirmed, by path and content hash. Agent runs deny
/// writes to it, so an agent can't confirm a profile for its next run.
pub const TRUSTED_PROFILES_FILE: &str = "trusted-profiles.json";

/// The profile `agent run` uses without `--profile`: the `--policy-file`
/// name without its extension, or the agent's command name (`claude`,
/// `/opt/bin/claude` and `claude.exe` all use `claude`).
pub fn implicit_profile_name(command: &str, policy_file: Option<&Path>) -> Result<String> {
    let name = match policy_file {
        Some(path) => path
            .file_stem()
            .map(|stem| stem.to_string_lossy().into_owned())
            .unwrap_or_default(),
        None => super::init_wizard::command_name(command),
    };
    let valid = !name.is_empty()
        && !name.starts_with('.')
        && name
            .chars()
            .all(|char| char.is_ascii_alphanumeric() || matches!(char, '-' | '_' | '.'));
    if !valid {
        bail!(
            "Can't name a profile after '{name}'. Pass one with --profile <PROFILE> -- {command}"
        );
    }
    Ok(name)
}

/// `agent run` options that are common enough to be put after the agent's
/// name by mistake. `--resume` is left out: Claude Code has its own.
const RUN_OPTIONS: &[&str] = &[
    "--profile",
    "--profile-source",
    "--policy-file",
    "--worktree",
    "--remote",
    "--remote-mode",
    "--ssh",
    "--remote-dir",
    "--docker-sandbox",
    "--docker-image",
    "--docker-dockerfile",
    "--config-env",
    "--audit-log",
    "--proxy-port",
    "--trust-proxy-ca",
];

/// The stashbase options among the agent's arguments, which went to the
/// agent rather than the run.
pub fn misplaced_run_options(agent_args: &[String]) -> Vec<&'static str> {
    let mut found = Vec::new();
    for arg in agent_args {
        if arg == "--" {
            break;
        }
        let name = arg.split('=').next().unwrap_or(arg);
        if let Some(option) = RUN_OPTIONS.iter().find(|option| **option == name) {
            if !found.contains(option) {
                found.push(*option);
            }
        }
    }
    found
}

pub fn misplaced_options_hint(agent: &str, options: &[&str]) -> Option<String> {
    if options.is_empty() {
        return None;
    }
    Some(format!(
        "Note: {} went to {agent}, not to stashbase. To apply {} to the run, put {} before '{agent}'.",
        options.join(", "),
        if options.len() == 1 { "it" } else { "them" },
        if options.len() == 1 { "it" } else { "them" },
    ))
}

fn content_hash(contents: &[u8]) -> String {
    hex::encode(Sha256::digest(contents))
}

fn read_trusted(store: &Path) -> BTreeMap<String, String> {
    std::fs::read(store)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default()
}

/// Whether the user already confirmed this exact repository profile.
pub fn is_trusted(store: &Path, profile: &Path, contents: &[u8]) -> bool {
    read_trusted(store)
        .get(&profile.to_string_lossy().into_owned())
        .is_some_and(|hash| *hash == content_hash(contents))
}

pub fn remember_trusted(store: &Path, profile: &Path, contents: &[u8]) -> Result<()> {
    let mut trusted = read_trusted(store);
    trusted.insert(
        profile.to_string_lossy().into_owned(),
        content_hash(contents),
    );
    if let Some(directory) = store.parent() {
        std::fs::create_dir_all(directory)
            .with_context(|| format!("Could not create '{}'.", directory.display()))?;
    }
    std::fs::write(store, serde_json::to_vec_pretty(&trusted)?)
        .with_context(|| format!("Could not write '{}'.", store.display()))
}

pub fn trusted_profiles_store() -> Result<PathBuf> {
    Ok(crate::config::config::get_config_path()?.with_file_name(TRUSTED_PROFILES_FILE))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_profile_is_named_after_the_agent_or_the_policy_file() {
        assert_eq!(implicit_profile_name("claude", None).unwrap(), "claude");
        assert_eq!(
            implicit_profile_name("/opt/bin/codex", None).unwrap(),
            "codex"
        );
        assert_eq!(
            implicit_profile_name("C:\\tools\\claude.exe", None).unwrap(),
            "claude"
        );
        assert_eq!(
            implicit_profile_name("claude", Some(Path::new("policies/review.toml"))).unwrap(),
            "review"
        );
        assert!(implicit_profile_name("my agent", None).is_err());
        assert!(implicit_profile_name(".hidden", None).is_err());
    }

    #[test]
    fn finds_stashbase_options_given_to_the_agent() {
        let args = [
            "--worktree",
            "-p",
            "--docker-sandbox=true",
            "--resume",
            "--",
            "--remote",
        ]
        .map(str::to_owned);
        assert_eq!(
            misplaced_run_options(&args),
            ["--worktree", "--docker-sandbox"]
        );
        assert!(misplaced_run_options(&["--model".to_owned(), "opus".to_owned()]).is_empty());
        assert_eq!(
            misplaced_options_hint("claude", &["--worktree"]).unwrap(),
            "Note: --worktree went to claude, not to stashbase. To apply it to the run, put it before 'claude'."
        );
        assert_eq!(misplaced_options_hint("claude", &[]), None);
    }

    #[test]
    fn a_confirmed_profile_stays_trusted_until_it_changes() {
        let dir = std::env::temp_dir().join(format!("stashbase-trust-{}", uuid::Uuid::new_v4()));
        let store = dir.join(TRUSTED_PROFILES_FILE);
        let profile = Path::new("/repo/.stashbase/agents/claude.toml");
        assert!(!is_trusted(&store, profile, b"a"));
        remember_trusted(&store, profile, b"a").unwrap();
        assert!(is_trusted(&store, profile, b"a"));
        assert!(!is_trusted(&store, profile, b"changed"));
        assert!(!is_trusted(&store, Path::new("/other/claude.toml"), b"a"));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
