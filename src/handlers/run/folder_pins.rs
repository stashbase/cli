//! Keeps the folders above a denied path in place in the bubblewrap sandbox.
//!
//! bubblewrap protects a path by mounting over it, which leaves the folders
//! above it free to be renamed. The protected file then sits at a path the
//! next run's rules don't name, and the agent can build a replacement at the
//! old one. The kernel refuses to rename or remove a folder that something is
//! mounted on, so each of them is mounted on itself (a pin).

use std::{
    collections::BTreeSet,
    path::{Component, Path, PathBuf},
};

/// Replaced by bubblewrap's own mounts, or kernel state.
const KERNEL_FOLDERS: [&str; 3] = ["/proc", "/dev", "/sys"];

/// bubblewrap arguments that pin every folder above `protected`. They must
/// come right after `--bind / /`, before the mounts that protect the paths.
///
/// A pin alone would be a filesystem boundary: renames and hard links across
/// it fail. So the top-level folder (`/home`) is mounted once more over its
/// pins. Lookups go through that mount and never meet a pin, while the kernel
/// still finds one when a folder is renamed. Only moves between top-level
/// folders cross a boundary. Covering `/` instead would drop the pins:
/// bubblewrap discards what lies under it when it switches to the new root.
pub(crate) fn pin_folder_args<'a>(protected: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut pins = BTreeSet::new();
    let mut covers = BTreeSet::new();
    for path in protected {
        // Mounts land on real paths. A missing folder has nothing to pin.
        let Some(folder) = Path::new(path)
            .parent()
            .and_then(|parent| parent.canonicalize().ok())
        else {
            continue;
        };
        let Some(top) = top_level_folder(&folder) else {
            continue;
        };
        if KERNEL_FOLDERS.iter().any(|kernel| top == Path::new(kernel)) {
            continue;
        }
        pins.extend(
            folder
                .ancestors()
                .take_while(|ancestor| *ancestor != top)
                .map(Path::to_path_buf),
        );
        covers.insert(top);
    }
    // A set of paths iterates parents first, as nested mounts need. A cover
    // without pins under it would only add a boundary.
    covers.retain(|top| pins.iter().any(|pin| pin.starts_with(top)));
    pins.iter()
        .chain(&covers)
        .flat_map(|folder| {
            let folder = folder.to_string_lossy().into_owned();
            ["--bind".to_owned(), folder.clone(), folder]
        })
        .collect()
}

fn top_level_folder(path: &Path) -> Option<PathBuf> {
    path.components()
        .find(|component| matches!(component, Component::Normal(_)))
        .map(|name| Path::new("/").join(name))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folders(args: &[String]) -> Vec<&str> {
        args.chunks(3)
            .map(|bind| {
                assert_eq!(bind[0], "--bind");
                assert_eq!(bind[1], bind[2]);
                bind[1].as_str()
            })
            .collect()
    }

    #[test]
    fn pins_every_folder_above_a_path_and_covers_the_top_level_one() {
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("stashbase-pins-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join("a/b")).unwrap();
        let secret = root.join("a/b/secret").to_string_lossy().into_owned();
        let sibling = root.join("a/key").to_string_lossy().into_owned();

        let args = pin_folder_args([secret.as_str(), sibling.as_str()]);
        let folders = folders(&args);
        let position = |path: &Path| {
            let path = path.to_string_lossy();
            folders.iter().position(|folder| *folder == path)
        };
        let top = top_level_folder(&root).unwrap();
        let (a, b) = (position(&root.join("a")), position(&root.join("a/b")));
        assert!(position(&root) < a && a < b, "{folders:?}");
        // The cover comes last and is the only mount of the top-level folder.
        assert_eq!(position(&top), Some(folders.len() - 1), "{folders:?}");
        assert!(!folders.contains(&"/"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn paths_without_a_folder_to_pin_add_nothing() {
        assert!(pin_folder_args([
            "/secret",
            "/usr/secret",
            "/dev/fd/secret",
            "/stashbase-missing/folder/secret",
        ])
        .is_empty());
    }
}
