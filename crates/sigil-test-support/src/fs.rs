//! Filesystem fixtures.

use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// Write an executable (`0755`) file at `path`, creating parents.
pub fn write_executable(path: impl AsRef<Path>, contents: impl AsRef<[u8]>) -> io::Result<PathBuf> {
    let path = path.as_ref();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, contents)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))?;
    Ok(path.to_path_buf())
}

/// Write a `/bin/sh` script named `name` inside `dir` and return its path.
///
/// The body is prefixed with `#!/bin/sh\n` when it has no shebang.
pub fn write_script(dir: impl AsRef<Path>, name: &str, body: &str) -> PathBuf {
    let contents = if body.starts_with("#!") {
        body.to_owned()
    } else {
        format!("#!/bin/sh\n{body}")
    };
    write_executable(dir.as_ref().join(name), contents).expect("write test script")
}
