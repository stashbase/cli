//! Complete native `agent run`s on Linux with the real binary: profile, proxy, bubblewrap,
//! seccomp filter and the agent command. They check that what one run does can't widen what
//! the next one may do.
//!
//! Skipped where bubblewrap can't start a sandbox, except in CI, where that is a failure.
#![cfg(target_os = "linux")]

use std::{
    path::PathBuf,
    process::{Command, Output, Stdio},
};

const BIN: &str = env!("CARGO_BIN_EXE_stashbase");

struct Repo {
    root: PathBuf,
    dir: PathBuf,
}

impl Repo {
    /// A working directory with a denied `private/keys/token`, or `None` to skip the test.
    fn new() -> Option<Self> {
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("stashbase-agent-run-{}", uuid::Uuid::new_v4()));
        let repo = Self {
            dir: root.join("work/repo"),
            root,
        };
        std::fs::create_dir_all(repo.dir.join("private/keys")).unwrap();
        std::fs::create_dir_all(repo.root.join("home")).unwrap();
        std::fs::write(repo.dir.join("private/keys/token"), "TOPSECRET").unwrap();
        std::fs::write(
            repo.root.join("profile.toml"),
            "egress_hosts = [\"example.com\"]\n\n[filesystem]\ndeny_read = [\"private/keys\"]\n",
        )
        .unwrap();

        let probe = repo.run("echo started");
        let output = printed(&probe);
        if probe.status.success() && output.contains("started") {
            return Some(repo);
        }
        assert!(
            std::env::var_os("CI").is_none(),
            "the sandbox must start in CI: {output}"
        );
        eprintln!("skipping: the sandbox can't start here: {output}");
        None
    }

    /// Runs `script` as the agent. The environment is cleared so the developer's own
    /// settings and credentials stay out of it.
    fn run(&self, script: &str) -> Output {
        let mut command = Command::new(BIN);
        command
            .env_clear()
            .env("HOME", self.root.join("home"))
            .env("STASHBASE_TELEMETRY", "0")
            .current_dir(&self.dir)
            .args(["agent", "run", "--profile", "test", "--policy-file"])
            .arg(self.root.join("profile.toml"))
            .args(["--", "sh", "-c", script])
            .stdin(Stdio::null());
        for name in ["PATH", "XDG_RUNTIME_DIR", "TMPDIR"] {
            if let Some(value) = std::env::var_os(name) {
                command.env(name, value);
            }
        }
        command.output().unwrap()
    }

    fn assert_refused(&self, script: &str) {
        let output = self.run(script);
        assert!(!output.status.success(), "`{script}` must fail");
        assert!(
            !printed(&output).contains("TOPSECRET"),
            "`{script}` read the denied file"
        );
    }
}

/// Everything a run printed: without a terminal, `agent run` can pass the agent's output on
/// through its own stderr.
fn printed(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned() + &String::from_utf8_lossy(&output.stderr)
}

impl Drop for Repo {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

#[test]
fn a_denied_file_stays_hidden_from_the_next_run() {
    let Some(repo) = Repo::new() else { return };

    repo.assert_refused("cat private/keys/token");
    repo.assert_refused("mv private moved");
    repo.assert_refused("cd .. && mv repo moved");
    // What the next run would read had the rename gone through.
    repo.assert_refused("cat moved/keys/token");
    assert!(repo.dir.join("private/keys/token").is_file());
}

#[test]
fn the_agent_cannot_replace_the_repositorys_profiles() {
    let Some(repo) = Repo::new() else { return };
    let profile = repo.dir.join(".stashbase/agents/coding.toml");
    std::fs::write(&profile, "original").unwrap();

    repo.assert_refused("echo planted > .stashbase/agents/coding.toml");
    repo.assert_refused(
        "mv .stashbase old && mkdir -p .stashbase/agents \
         && echo planted > .stashbase/agents/coding.toml",
    );
    repo.assert_refused("rm -rf .stashbase");
    assert_eq!(std::fs::read_to_string(&profile).unwrap(), "original");
}

#[test]
fn the_agent_cannot_add_a_profile_where_there_was_none() {
    let Some(repo) = Repo::new() else { return };
    // `Repo::new` already ran an agent; start without the folder again.
    std::fs::remove_dir_all(repo.dir.join(".stashbase")).unwrap();

    repo.assert_refused("mkdir -p .stashbase/agents && echo planted > .stashbase/agents/new.toml");
    assert!(!repo.dir.join(".stashbase/agents/new.toml").exists());
}

#[test]
fn ordinary_file_operations_still_work() {
    let Some(repo) = Repo::new() else { return };

    let output = repo.run(
        "mkdir src && echo a > src/a && mv src/a src/b && ln src/b private/c \
         && mv private/c . && mv src lib && rm -r lib && echo b > /tmp/$$ && mv /tmp/$$ from-tmp",
    );
    assert!(output.status.success(), "{}", printed(&output));
    assert!(repo.dir.join("c").is_file());
    assert!(repo.dir.join("from-tmp").is_file());
}

/// Codex runs each command in a bubblewrap sandbox of its own, so the run's sandbox has to let
/// one start inside it, with its write limits intact.
#[test]
fn an_agent_can_start_its_own_sandbox() {
    let Some(repo) = Repo::new() else { return };
    // Some systems (an AppArmor profile for bwrap, say) refuse this without Stashbase too.
    let nested = Command::new("bwrap")
        .args(["--unshare-user", "--bind", "/", "/", "--"])
        .args(["bwrap", "--unshare-user", "--ro-bind", "/", "/", "true"])
        .output();
    if !nested.is_ok_and(|output| output.status.success()) {
        eprintln!("skipping: bubblewrap can't run inside bubblewrap here");
        return;
    }

    let output = repo.run(
        "bwrap --unshare-user --unshare-pid --ro-bind / / --bind \"$PWD\" \"$PWD\" --dev /dev \
         sh -c 'echo a > inside; echo b > ../outside; echo finished'",
    );
    assert!(
        printed(&output).contains("finished"),
        "{}",
        printed(&output)
    );
    assert!(repo.dir.join("inside").is_file());
    assert!(!repo.dir.join("../outside").exists());
}
