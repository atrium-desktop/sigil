pub use sigil_crypto as crypto;
pub use sigil_crypto::{
    decode_kdf, decrypt_xchacha20poly1305, derive_app_secret, derive_item_key, derive_key_argon2id,
    encode_kdf, encrypt_xchacha20poly1305, generate_salt, CryptoError, CryptoResult, KdfConfig,
    KdfParams, LockedKeyBox, MasterKey, DEFAULT_SALT_LEN, KDF_FILE_VERSION, KDF_NAME,
    MASTER_KEY_LEN, NONCE_LEN,
};

pub mod domain;
pub mod service;
pub mod store;

pub use domain::*;
pub use service::*;
pub use store::*;

/// Discover a live Wayland compositor socket in `$XDG_RUNTIME_DIR` when a
/// systemd user service was socket-activated before `graphical-session.target`
/// exported `WAYLAND_DISPLAY`.
///
/// Stale sockets left behind by a crashed compositor are skipped by checking
/// the companion `wayland-N.lock` file with a non-blocking `flock(LOCK_EX)`:
/// if we can acquire the lock, no live compositor holds it (and we release it
/// immediately on drop); if `EWOULDBLOCK` is returned, a live compositor owns
/// that socket.
pub fn discover_live_wayland_socket() -> Option<std::ffi::OsString> {
    let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR")?;
    if runtime_dir.is_empty() {
        return None;
    }
    let runtime_path = std::path::PathBuf::from(&runtime_dir);
    let mut candidates: Vec<std::ffi::OsString> = std::fs::read_dir(&runtime_path)
        .ok()?
        .filter_map(|entry| {
            let entry = entry.ok()?;
            let name = entry.file_name();
            let name_str = name.to_str()?;
            if !name_str.starts_with("wayland-") || name_str.ends_with(".lock") {
                return None;
            }
            let meta = std::fs::metadata(entry.path()).ok()?;
            use std::os::unix::fs::FileTypeExt;
            if !meta.file_type().is_socket() {
                return None;
            }
            let lock_path = runtime_path.join(format!("{name_str}.lock"));
            if let Ok(lock_file) = std::fs::OpenOptions::new().read(true).open(&lock_path) {
                use std::os::unix::io::AsRawFd;
                let rc =
                    unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
                if rc == 0 {
                    // Acquired the lock -> no live compositor owns this socket.
                    let _ = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_UN) };
                    return None;
                }
            }
            Some(name)
        })
        .collect();
    candidates.sort();
    candidates.into_iter().next()
}
