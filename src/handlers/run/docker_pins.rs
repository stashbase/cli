//! Keeps the folders above a protected path in place in the Docker sandbox.
//!
//! Docker protects a path by mounting over it, which leaves the folders above
//! it free to be renamed on the host. The next run's rules then no longer
//! name the protected file, or the agent has built a replacement at the old
//! path. The kernel refuses to rename or remove a folder that something is
//! mounted on, so each of them gets a mount of its own (a pin).
//!
//! Pins mounted in place would be filesystem boundaries: renames and hard
//! links across them fail. Instead every writable folder is mounted a second
//! time, read-only and out of the way, and the pins go there. It is the same
//! folder to the kernel, so the pins hold in both places, while the agent
//! works in the one without boundaries. Whatever is hidden from the agent is
//! hidden in the second mount too.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

/// Where the second mounts go in the container, numbered.
const PINS_FOLDER: &str = "/run/stashbase-pins";

/// The part of a `docker run` mount that matters here, with real host paths.
#[derive(Default)]
struct Mounts {
    /// Host folders the agent can write to.
    writable: BTreeSet<PathBuf>,
    /// Folders above a path that something is mounted on.
    folders_above: BTreeSet<PathBuf>,
    /// Hidden paths, with what hides them: a file, or `None` for a tmpfs.
    hidden: BTreeMap<PathBuf, Option<String>>,
}

impl Mounts {
    /// Reads them back from the arguments, so that no mount added later can
    /// be forgotten here.
    fn from_args(args: &[String]) -> Self {
        let mut mounts = Self::default();
        for pair in args.windows(2) {
            // `hider` is what the agent sees in place of the path, if anything.
            let (hider, target) = match pair[0].as_str() {
                "--tmpfs" => (Some(None), pair[1].as_str()),
                "-v" => match pair[1].split(':').collect::<Vec<_>>()[..] {
                    [source, target] if source == target => {
                        mounts.writable.extend(Path::new(target).canonicalize());
                        (None, target)
                    }
                    [source, target, "ro"] if source == target => (None, target),
                    [source, target, "ro"] => (Some(Some(source.to_owned())), target),
                    // A named volume keeps no rule in force.
                    _ => continue,
                },
                _ => continue,
            };
            let target = Path::new(target);
            // Mounts land on real paths. A missing one has nothing to pin.
            let Ok(real) = target.canonicalize() else {
                continue;
            };
            // Both sides of a symlink: moving either changes what it names.
            let parent = target.parent().and_then(|path| path.canonicalize().ok());
            for folder in real.parent().into_iter().chain(parent.as_deref()) {
                mounts
                    .folders_above
                    .extend(folder.ancestors().map(Path::to_path_buf));
            }
            if let Some(hider) = hider {
                mounts.hidden.insert(real, hider);
            }
        }
        mounts
    }

    /// Whether `path` is, or is inside, something hidden from the agent.
    fn hides(&self, path: &Path) -> bool {
        path.ancestors()
            .any(|ancestor| self.hidden.contains_key(ancestor))
    }
}

/// `docker run` arguments that pin the folders above every path mounted by
/// `args`, which must already hold all mounts of host folders.
pub(super) fn pin_mount_args(args: &[String]) -> Vec<String> {
    // Docker can't mount Windows paths at the same path in the container.
    if cfg!(windows) {
        return Vec::new();
    }
    let mounts = Mounts::from_args(args);
    let mut pins = Vec::new();
    let mut views = 0;
    for root in &mounts.writable {
        if mounts.hides(root) {
            continue;
        }
        let folders = mounts
            .folders_above
            .iter()
            .filter(|folder| *folder != root && folder.starts_with(root) && !mounts.hides(folder))
            .collect::<Vec<_>>();
        if folders.is_empty() {
            continue;
        }
        let view = Path::new(PINS_FOLDER).join(views.to_string());
        views += 1;
        let at = |path: &Path| {
            let inside = path.strip_prefix(root).unwrap_or(path);
            view.join(inside).to_string_lossy().into_owned()
        };
        // Parents first; Docker sorts by depth as well.
        pins.extend([
            "-v".to_owned(),
            format!("{}:{}:ro", root.display(), view.display()),
        ]);
        for folder in folders {
            pins.extend([
                "-v".to_owned(),
                format!("{}:{}:ro", folder.display(), at(folder)),
            ]);
        }
        for (path, hider) in &mounts.hidden {
            let nested = path.parent().is_some_and(|parent| mounts.hides(parent));
            if nested || !path.starts_with(root) {
                continue;
            }
            pins.extend(match hider {
                Some(file) => ["-v".to_owned(), format!("{file}:{}:ro", at(path))],
                None => ["--tmpfs".to_owned(), at(path)],
            });
        }
    }
    pins
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    struct Root(PathBuf);

    impl Root {
        fn new(folders: &[&str]) -> Self {
            let root = std::env::temp_dir()
                .canonicalize()
                .unwrap()
                .join(format!("stashbase-docker-pins-{}", uuid::Uuid::new_v4()));
            for folder in folders {
                std::fs::create_dir_all(root.join(folder)).unwrap();
            }
            Self(root)
        }

        /// `{}` in an argument stands for the root folder.
        fn pins(&self, args: &[&str]) -> Vec<String> {
            let root = self.0.to_string_lossy();
            let args = args
                .iter()
                .map(|arg| arg.replace("{}", &root))
                .collect::<Vec<_>>();
            pin_mount_args(&args)
                .chunks(2)
                .map(|pair| pair.join(" ").replace(&*root, "{}"))
                .collect()
        }
    }

    impl Drop for Root {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn folders_above_are_pinned_in_a_second_mount_that_hides_the_same_paths() {
        let root = Root::new(&["a/b/secret"]);
        std::fs::write(root.0.join("a/.env"), "").unwrap();
        assert_eq!(
            root.pins(&[
                "-v",
                "{}:{}",
                "--tmpfs",
                "{}/a/b/secret",
                "-v",
                "/blocked:{}/a/.env:ro",
            ]),
            [
                "-v {}:/run/stashbase-pins/0:ro",
                "-v {}/a:/run/stashbase-pins/0/a:ro",
                "-v {}/a/b:/run/stashbase-pins/0/a/b:ro",
                "-v /blocked:/run/stashbase-pins/0/a/.env:ro",
                "--tmpfs /run/stashbase-pins/0/a/b/secret",
            ]
        );
    }

    #[test]
    fn a_pin_never_uncovers_a_hidden_folder() {
        let root = Root::new(&["a/hidden/deeper/x", "c/d"]);
        let pins = root.pins(&[
            "-v",
            "{}:{}",
            "--tmpfs",
            "{}/a/hidden",
            "--tmpfs",
            "{}/a/hidden/deeper/x",
            "-v",
            "{}/c/d:{}/c/d:ro",
        ]);
        assert_eq!(
            pins,
            [
                "-v {}:/run/stashbase-pins/0:ro",
                "-v {}/a:/run/stashbase-pins/0/a:ro",
                "-v {}/c:/run/stashbase-pins/0/c:ro",
                "--tmpfs /run/stashbase-pins/0/a/hidden",
            ]
        );
    }

    #[test]
    fn a_hidden_symlink_is_hidden_at_its_target() {
        let root = Root::new(&["real/secret", "x/y"]);
        std::os::unix::fs::symlink(root.0.join("real/secret"), root.0.join("x/y/link")).unwrap();
        let pins = root.pins(&["-v", "{}:{}", "--tmpfs", "{}/x/y/link"]);
        assert!(pins.contains(&"--tmpfs /run/stashbase-pins/0/real/secret".to_owned()));
        for folder in ["real", "x", "x/y"] {
            let pin = format!("-v {{}}/{folder}:/run/stashbase-pins/0/{folder}:ro");
            assert!(pins.contains(&pin), "{pins:?}");
        }
    }

    #[test]
    fn nothing_is_mounted_twice_without_a_folder_to_pin() {
        let root = Root::new(&["secret", "a/node_modules"]);
        // Directly in the writable folder, in a read-only one, or a volume.
        for args in [
            vec!["-v", "{}:{}", "--tmpfs", "{}/secret"],
            vec!["-v", "{}:{}:ro", "--tmpfs", "{}/a/node_modules"],
            vec!["-v", "{}:{}", "-v", "volume:{}/a/node_modules"],
            vec!["-v", "{}:{}", "--tmpfs", "{}/missing/secret"],
        ] {
            assert!(root.pins(&args).is_empty(), "{args:?}");
        }
    }
}
