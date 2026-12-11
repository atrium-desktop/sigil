//! Vault IPC backend abstraction and non-blocking worker execution.
//!
//! Keeps `sigil-prompter` pure-sync (zero Tokio dependency) while ensuring
//! Argon2id key derivation never stalls the Optics render/event thread.

use optics_app::window;
use sigil_client::{ClientError, SigilSyncClient};
use sigil_types::LockState;
use std::path::PathBuf;
use std::sync::atomic::{compiler_fence, Ordering};
use std::sync::{mpsc, Arc};

/// A heap-allocated secret string that overwrites its bytes on drop.
pub struct SecretPayload(String);

impl std::fmt::Debug for SecretPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretPayload(<REDACTED>)")
    }
}

impl SecretPayload {
    pub fn new(s: &str) -> Self {
        Self(s.to_owned())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Drop for SecretPayload {
    fn drop(&mut self) {
        // SAFETY: overwriting UTF-8 bytes with zeros leaves valid UTF-8 (NULs)
        // before `String::clear` resets the length to 0.
        unsafe {
            let bytes = self.0.as_bytes_mut();
            for b in bytes.iter_mut() {
                std::ptr::write_volatile(b, 0);
            }
        }
        compiler_fence(Ordering::SeqCst);
        self.0.clear();
    }
}

/// Structured error categories surfaced to the prompter UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendError {
    IncorrectCredentials,
    Desynced,
    DaemonUnavailable,
    AccessDenied(String),
    DaemonError(String),
}

/// Request dispatched from the UI to the background worker.
pub enum VaultAction {
    UnlockPassword(SecretPayload),
    UnlockRecoveryKey(SecretPayload),
    RecoverAndSync {
        recovery_secret: SecretPayload,
        new_system_password: SecretPayload,
    },
}

/// Outcome returned by the background worker to the UI thread.
pub type VaultOutcome = Result<(), BackendError>;

/// Synchronous vault client boundary, mocked in headless UI tests.
pub trait VaultBackend: Send + Sync + 'static {
    fn lock_status(&self) -> Result<LockState, BackendError>;
    fn unlock_password(&self, password: &str) -> Result<(), BackendError>;
    fn unlock_recovery_key(&self, recovery_key: &str) -> Result<(), BackendError>;
    fn recover_and_sync(
        &self,
        recovery_secret: &str,
        new_system_password: &str,
    ) -> Result<(), BackendError>;
}

/// Production backend backed by [`SigilSyncClient`].
pub struct RealVaultBackend {
    client: SigilSyncClient,
}

impl RealVaultBackend {
    pub fn connect_default() -> Self {
        Self {
            client: SigilSyncClient::connect_default(),
        }
    }

    pub fn with_socket(path: PathBuf) -> Self {
        Self {
            client: SigilSyncClient::new(path),
        }
    }
}

fn map_client_error(err: ClientError) -> BackendError {
    match err {
        ClientError::ConnectionFailed(_, _) | ClientError::NoRuntimeDir => {
            BackendError::DaemonUnavailable
        }
        ClientError::Desynced => BackendError::Desynced,
        ClientError::AccessDenied(msg) => BackendError::AccessDenied(msg),
        ClientError::DaemonError(msg) => {
            let lower = msg.to_ascii_lowercase();
            if lower.contains("invalid")
                || lower.contains("incorrect")
                || lower.contains("decrypt")
                || lower.contains("authentication")
                || lower.contains("wrong")
                || lower.contains("mac")
                || lower.contains("aead")
            {
                BackendError::IncorrectCredentials
            } else {
                BackendError::DaemonError(msg)
            }
        }
        ClientError::Locked => BackendError::DaemonError("Vault remains locked.".into()),
        ClientError::Cancelled => BackendError::DaemonError("Unlock request was cancelled.".into()),
        ClientError::Protocol(msg) => {
            BackendError::DaemonError(format!("IPC protocol error: {msg}"))
        }
        ClientError::Io(err) => match err.kind() {
            std::io::ErrorKind::ConnectionRefused
            | std::io::ErrorKind::NotFound
            | std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::ConnectionReset => BackendError::DaemonUnavailable,
            _ => BackendError::DaemonError(format!("IPC I/O error: {err}")),
        },
    }
}

impl VaultBackend for RealVaultBackend {
    fn lock_status(&self) -> Result<LockState, BackendError> {
        self.client.get_lock_status().map_err(map_client_error)
    }

    fn unlock_password(&self, password: &str) -> Result<(), BackendError> {
        self.client
            .unlock_with_password(password)
            .map_err(map_client_error)
    }

    fn unlock_recovery_key(&self, recovery_key: &str) -> Result<(), BackendError> {
        self.client
            .unlock_with_recovery_key(recovery_key)
            .map_err(map_client_error)
    }

    fn recover_and_sync(
        &self,
        recovery_secret: &str,
        new_system_password: &str,
    ) -> Result<(), BackendError> {
        self.client
            .recover_and_sync(recovery_secret, new_system_password)
            .map_err(map_client_error)
    }
}

/// Dispatch a vault action onto a short-lived worker thread so the UI remains
/// responsive during Argon2id key derivation. When the work finishes, wake the
/// Optics main loop so the result is rendered immediately even if idle.
pub fn spawn_action(
    backend: Arc<dyn VaultBackend>,
    action: VaultAction,
) -> mpsc::Receiver<VaultOutcome> {
    let (tx, rx) = mpsc::channel();
    let spawn_tx = tx.clone();
    if let Err(err) = std::thread::Builder::new()
        .name("sigil-prompter-ipc".into())
        .spawn(move || {
            let outcome = match &action {
                VaultAction::UnlockPassword(pwd) => backend.unlock_password(pwd.as_str()),
                VaultAction::UnlockRecoveryKey(key) => backend.unlock_recovery_key(key.as_str()),
                VaultAction::RecoverAndSync {
                    recovery_secret,
                    new_system_password,
                } => {
                    backend.recover_and_sync(recovery_secret.as_str(), new_system_password.as_str())
                }
            };
            drop(action);
            let _ = spawn_tx.send(outcome);
            // Wake the event loop so the UI picks up the outcome immediately.
            let _ = window::post_to_main_thread(|| {
                window::request_animation_frame();
            });
        })
    {
        let _ = tx.send(Err(BackendError::DaemonError(format!(
            "Failed to start unlock worker: {err}"
        ))));
    }
    rx
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipc_errors_do_not_masquerade_as_incorrect_credentials() {
        assert_eq!(
            map_client_error(ClientError::Protocol(
                std::io::Error::other("bad frame").into()
            )),
            BackendError::DaemonError("IPC protocol error: IO error: bad frame".into())
        );
        assert_eq!(
            map_client_error(ClientError::Io(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "broken pipe",
            ))),
            BackendError::DaemonUnavailable
        );
        assert_eq!(
            map_client_error(ClientError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "timed out",
            ))),
            BackendError::DaemonError("IPC I/O error: timed out".into())
        );
        assert_eq!(
            map_client_error(ClientError::DaemonError(
                "AEAD authentication failed".into()
            )),
            BackendError::IncorrectCredentials
        );
    }
}
