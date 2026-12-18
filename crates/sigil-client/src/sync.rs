use crate::error::{ClientError, Result};
use sigil_ipc::{
    default_socket_path, read_response_sync, socket_path_for_uid, write_request_sync, IpcRequest,
    IpcResponse, LockState, SecretBytes, SecretString,
};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Default socket read/write timeout for non-interactive control requests
/// (Ping, Lock, UnlockWithPassword, GetLockStatus, etc.). Guarantees PAM,
/// CLI, and prompter callers never hang indefinitely on a wedged daemon.
pub const DEFAULT_IO_TIMEOUT: Duration = Duration::from_secs(10);

/// Default socket read timeout for `get_application_secret`, which may block
/// waiting for the user to complete an interactive unlock prompt.
pub const DEFAULT_SECRET_TIMEOUT: Duration = Duration::from_secs(180);

#[derive(Clone, Debug)]
pub struct SigilSyncClient {
    socket_path: PathBuf,
    io_timeout: Duration,
    secret_timeout: Duration,
}

impl SigilSyncClient {
    /// Creates a synchronous client targeting the specified socket path.
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
            io_timeout: DEFAULT_IO_TIMEOUT,
            secret_timeout: DEFAULT_SECRET_TIMEOUT,
        }
    }

    /// Creates a client connecting to the default `$XDG_RUNTIME_DIR/sigil/native.sock`.
    pub fn connect_default() -> Self {
        Self::new(default_socket_path())
    }

    /// Creates a client connecting to `/run/user/<uid>/sigil/native.sock`.
    pub fn connect_for_uid(uid: u32) -> Self {
        Self::new(socket_path_for_uid(uid))
    }

    /// Overrides both control and secret I/O timeouts.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.io_timeout = timeout;
        self.secret_timeout = timeout;
        self
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    fn open_stream(&self, read_timeout: Duration) -> Result<UnixStream> {
        let stream = UnixStream::connect(&self.socket_path)
            .map_err(|e| ClientError::ConnectionFailed(self.socket_path.clone(), e))?;
        let _ = stream.set_read_timeout(Some(read_timeout));
        let _ = stream.set_write_timeout(Some(self.io_timeout));
        Ok(stream)
    }

    fn roundtrip(&self, req: &IpcRequest, read_timeout: Duration) -> Result<IpcResponse> {
        let mut stream = self.open_stream(read_timeout)?;
        write_request_sync(&mut stream, req)?;
        read_response_sync(&mut stream).map_err(ClientError::from)
    }

    /// Pings the sigil daemon.
    pub fn ping(&self) -> Result<()> {
        crate::expect_success(self.roundtrip(&IpcRequest::Ping, self.io_timeout)?)
    }

    /// Queries the current lock status of the credential service.
    pub fn get_lock_status(&self) -> Result<LockState> {
        crate::expect_lock_status(self.roundtrip(&IpcRequest::GetLockStatus, self.io_timeout)?)
    }

    /// Checks if the credential service is locked.
    pub fn is_locked(&self) -> Result<bool> {
        let status = self.get_lock_status()?;
        Ok(status != LockState::Unlocked)
    }

    /// Retrieves / derives an application secret for a specific namespace, subject, and purpose.
    pub fn get_application_secret(
        &self,
        namespace: &str,
        subject: &str,
        purpose: &str,
    ) -> Result<SecretBytes> {
        let req = IpcRequest::GetApplicationSecret {
            namespace: namespace.to_string(),
            subject: subject.to_string(),
            purpose: purpose.to_string(),
        };
        crate::expect_secret(self.roundtrip(&req, self.secret_timeout)?)
    }

    /// Locks the credential service.
    pub fn lock(&self) -> Result<()> {
        crate::expect_success(self.roundtrip(&IpcRequest::Lock, self.io_timeout)?)
    }

    /// Unlocks the credential service with a password over secure native IPC.
    pub fn unlock_with_password(&self, password: &str) -> Result<()> {
        let req = IpcRequest::UnlockWithPassword {
            password: SecretString::new(password),
        };
        crate::expect_success(self.roundtrip(&req, self.io_timeout)?)
    }

    /// Rotates the primary password slot (Slot 0) during password change.
    pub fn rotate_password(&self, old_password: &str, new_password: &str) -> Result<()> {
        let req = IpcRequest::RotateSlotPassword {
            old_password: SecretString::new(old_password),
            new_password: SecretString::new(new_password),
        };
        crate::expect_success(self.roundtrip(&req, self.io_timeout)?)
    }

    /// Recovers and re-synchronizes the vault using a recovery secret and the current session password.
    pub fn recover_and_sync(&self, recovery_secret: &str, new_system_password: &str) -> Result<()> {
        let req = IpcRequest::RecoverAndSyncWithCurrentPassword {
            recovery_secret: SecretString::new(recovery_secret),
            new_system_password: SecretString::new(new_system_password),
        };
        crate::expect_success(self.roundtrip(&req, self.io_timeout)?)
    }

    /// Enrolls an emergency recovery key into Slot 1 while the vault is unlocked.
    pub fn enroll_recovery_key(&self, recovery_key: &str) -> Result<()> {
        let req = IpcRequest::EnrollRecoveryKey {
            recovery_key: SecretString::new(recovery_key),
        };
        crate::expect_success(self.roundtrip(&req, self.io_timeout)?)
    }

    /// Unlocks the vault using the emergency recovery key from Slot 1.
    pub fn unlock_with_recovery_key(&self, recovery_key: &str) -> Result<()> {
        let req = IpcRequest::UnlockWithRecoveryKey {
            recovery_key: SecretString::new(recovery_key),
        };
        crate::expect_success(self.roundtrip(&req, self.io_timeout)?)
    }
}
