//! Workspace paths and built-binary lookup for the end-to-end suite.

use std::path::{Path, PathBuf};

/// Environment variable that overrides the artifact directory lookup.
pub const TARGET_DIR_ENV: &str = "SIGIL_TEST_TARGET_DIR";

/// Absolute path to the workspace root.
pub fn workspace_root() -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    root.canonicalize().unwrap_or(root)
}

/// Directory holding built binaries for the current test profile.
///
/// Derived from the running test executable, so `CARGO_TARGET_DIR`,
/// `--profile`, and `--target` are all accounted for. Cargo places test
/// executables either in `<profile>/deps/` (classic layout) or in
/// `<profile>/build/<pkg>/<hash>/out/` (the `build-dir` layout); binaries
/// always land directly in `<profile>/`.
pub fn target_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os(TARGET_DIR_ENV) {
        return PathBuf::from(dir);
    }
    let exe = std::env::current_exe().expect("current test executable path");
    profile_dir_for_executable(&exe)
}

fn profile_dir_for_executable(exe: &Path) -> PathBuf {
    let mut ancestor = exe;
    while let Some(parent) = ancestor.parent() {
        if parent
            .file_name()
            .is_some_and(|name| name == "deps" || name == "build")
        {
            return parent.parent().unwrap_or(parent).to_path_buf();
        }
        ancestor = parent;
    }
    exe.parent()
        .expect("test executable directory")
        .to_path_buf()
}

/// Path to an already-built workspace binary such as `sigil`.
///
/// Building here is deliberately unsupported: the test runner holds Cargo's
/// target-directory lock, so a nested `cargo build` would block until the
/// test timeout and look like a product hang. `.config/nextest.toml` builds
/// the binaries once in a setup script.
pub fn binary(name: &str) -> PathBuf {
    for key in [
        format!("NEXTEST_BIN_EXE_{name}"),
        format!("CARGO_BIN_EXE_{name}"),
    ] {
        if let Some(path) = std::env::var_os(&key).map(PathBuf::from) {
            if path.is_file() {
                return path;
            }
        }
    }
    let candidate = target_dir().join(name);
    if candidate.is_file() {
        return candidate;
    }
    panic!(
        "workspace binary `{name}` is missing from {}.\n\
         The end-to-end suite spawns production binaries and never builds them \
         (a nested cargo build would deadlock on the target-directory lock).\n\
         Run `cargo build -p {name} --bin {name}` first, or run the suite through \
         `cargo nextest run`, whose setup script builds it.",
        target_dir().display()
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn workspace_root_contains_the_workspace_manifest() {
        assert!(workspace_root().join("Cargo.toml").is_file());
    }

    #[test]
    fn profile_dir_is_the_parent_of_deps() {
        let exe = Path::new("/build/custom/debug/deps/e2e-0123456789abcdef");
        assert_eq!(
            profile_dir_for_executable(exe),
            PathBuf::from("/build/custom/debug")
        );
    }

    #[test]
    fn profile_dir_handles_build_dir_layout() {
        let exe = Path::new("/w/target/debug/build/sigil-tests/0123abcd/out/e2e-0123abcd");
        assert_eq!(
            profile_dir_for_executable(exe),
            PathBuf::from("/w/target/debug")
        );
    }

    #[test]
    fn profile_dir_keeps_triple_and_named_profile() {
        let exe = Path::new("/w/target/x86_64-unknown-linux-gnu/release-fast/deps/e2e-0123");
        assert_eq!(
            profile_dir_for_executable(exe),
            PathBuf::from("/w/target/x86_64-unknown-linux-gnu/release-fast")
        );
    }
}
