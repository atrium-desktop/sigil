use std::path::{Path, PathBuf};

pub const DEFAULT_SOCKET_SUBPATH: &str = "sigil/native.sock";

/// Returns the default native socket path for the current user session:
/// 1. `$SIGIL_SOCKET_PATH` (if set and non-empty),
/// 2. `$XDG_RUNTIME_DIR/sigil/native.sock` (if set and non-empty),
/// 3. `/run/user/<euid>/sigil/native.sock` (per-user private runtime dir).
///
/// Never falls back to world-writable `/tmp` (ADR-0009 `[INV-IPC-01]`).
pub fn default_socket_path() -> PathBuf {
    if let Ok(path) = std::env::var("SIGIL_SOCKET_PATH") {
        if !path.is_empty() {
            return PathBuf::from(path);
        }
    }
    if let Ok(runtime_dir) = std::env::var("XDG_RUNTIME_DIR") {
        if !runtime_dir.is_empty() {
            return PathBuf::from(runtime_dir).join(DEFAULT_SOCKET_SUBPATH);
        }
    }
    #[cfg(unix)]
    {
        let uid = unsafe { libc::geteuid() };
        socket_path_for_uid(uid)
    }
    #[cfg(not(unix))]
    {
        PathBuf::from("/run/user/0").join(DEFAULT_SOCKET_SUBPATH)
    }
}

/// Returns the native socket path for a specific UID (typically used by PAM modules).
pub fn socket_path_for_uid(uid: u32) -> PathBuf {
    PathBuf::from(format!("/run/user/{uid}/{DEFAULT_SOCKET_SUBPATH}"))
}

/// Resolves custom path if provided, otherwise falls back to `default_socket_path()`.
pub fn resolve_socket_path(custom: Option<&Path>) -> PathBuf {
    match custom {
        Some(p) => p.to_path_buf(),
        None => default_socket_path(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_socket_path_for_uid() {
        assert_eq!(
            socket_path_for_uid(1000),
            PathBuf::from("/run/user/1000/sigil/native.sock")
        );
    }

    #[test]
    fn test_default_socket_path_never_uses_tmp() {
        let p = default_socket_path();
        assert!(
            !p.starts_with("/tmp")
                || std::env::var("SIGIL_SOCKET_PATH").is_ok()
                || std::env::var("XDG_RUNTIME_DIR").is_ok_and(|d| d.starts_with("/tmp")),
            "default socket path must not fall back to /tmp, got {}",
            p.display()
        );
    }
}
