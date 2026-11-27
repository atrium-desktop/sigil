//! Scratch directories for tests.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use tempfile::TempDir;

/// A private (`0700`) temporary directory, removed when dropped.
///
/// Sigil refuses to operate on vault directories with permissive modes, so
/// every scratch directory is clamped to `0700` up front.
pub struct TestDir {
    dir: TempDir,
}

impl TestDir {
    /// Create a new directory whose name starts with `sigil-<label>-`.
    pub fn new(label: &str) -> Self {
        let dir = tempfile::Builder::new()
            .prefix(&format!("sigil-{label}-"))
            .tempdir()
            .expect("create temporary test directory");
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .expect("clamp test directory to 0700");
        Self { dir }
    }

    /// The directory path.
    pub fn path(&self) -> &Path {
        self.dir.path()
    }

    /// A path inside the directory.
    pub fn join(&self, path: impl AsRef<Path>) -> PathBuf {
        self.dir.path().join(path)
    }

    /// Create a private (`0700`) child directory and return its path.
    pub fn subdir(&self, path: impl AsRef<Path>) -> PathBuf {
        let path = self.join(path);
        std::fs::create_dir_all(&path).expect("create test subdirectory");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
            .expect("clamp test subdirectory to 0700");
        path
    }

    /// Keep the directory on disk after the test (for post-mortem inspection)
    /// and return its path.
    pub fn persist(self) -> PathBuf {
        self.dir.keep()
    }
}

impl std::fmt::Debug for TestDir {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("TestDir").field(&self.path()).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn directory_is_private_and_removed_on_drop() {
        let dir = TestDir::new("temp-unit");
        let path = dir.path().to_path_buf();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700);
        let sub = dir.subdir("nested/vault");
        assert!(sub.is_dir());
        drop(dir);
        assert!(!path.exists());
    }
}
