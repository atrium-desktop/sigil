use crate::error::{ClientError, Result};
use crate::sync::{DEFAULT_IO_TIMEOUT, DEFAULT_SECRET_TIMEOUT};
use sigil_ipc::{
    default_socket_path, read_response, write_request, IpcRequest, IpcResponse, LockState,
    SecretBytes, SecretString,
};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::net::UnixStream;

pub use sigil_ipc::DEFAULT_SOCKET_SUBPATH;

#[derive(Clone, Debug)]
pub struct SigilClient {
    socket_path: PathBuf,
    io_timeout: Duration,
    secret_timeout: Duration,
}

impl SigilClient {
    /// Creates a client targeting the specified socket path.
    pub fn new(socket_path: impl Into<PathBuf>) -> Self {
        Self {
            socket_path: socket_path.into(),
            io_timeout: DEFAULT_IO_TIMEOUT,
            secret_timeout: DEFAULT_SECRET_TIMEOUT,
        }
    }

    /// Creates a client connecting to the default `$XDG_RUNTIME_DIR/sigil/native.sock`.
    pub fn connect_default() -> Result<Self> {
        Ok(Self::new(default_socket_path()))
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

    async fn roundtrip(&self, req: &IpcRequest, read_timeout: Duration) -> Result<IpcResponse> {
        let mut stream =
            tokio::time::timeout(self.io_timeout, UnixStream::connect(&self.socket_path))
                .await
                .map_err(|_| {
                    ClientError::ConnectionFailed(
                        self.socket_path.clone(),
                        std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "timed out connecting to sigil native socket",
                        ),
                    )
                })?
                .map_err(|e| ClientError::ConnectionFailed(self.socket_path.clone(), e))?;

        tokio::time::timeout(self.io_timeout, write_request(&mut stream, req))
            .await
            .map_err(|_| {
                ClientError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "timed out writing request to sigil daemon",
                ))
            })??;

        tokio::time::timeout(read_timeout, read_response(&mut stream))
            .await
            .map_err(|_| {
                ClientError::Io(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "timed out waiting for sigil daemon response",
                ))
            })?
            .map_err(ClientError::from)
    }

    /// Pings the sigil daemon.
    pub async fn ping(&self) -> Result<()> {
        match self.roundtrip(&IpcRequest::Ping, self.io_timeout).await? {
            IpcResponse::Success => Ok(()),
            IpcResponse::Error(e) => Err(ClientError::DaemonError(e)),
            IpcResponse::AccessDenied(e) => Err(ClientError::AccessDenied(e)),
            other => Err(ClientError::DaemonError(format!(
                "Unexpected response: {:?}",
                other
            ))),
        }
    }

    /// Queries the current lock status of the credential service.
    pub async fn get_lock_status(&self) -> Result<LockState> {
        match self
            .roundtrip(&IpcRequest::GetLockStatus, self.io_timeout)
            .await?
        {
            IpcResponse::LockStatus(status) => Ok(status),
            IpcResponse::Error(e) => Err(ClientError::DaemonError(e)),
            IpcResponse::AccessDenied(e) => Err(ClientError::AccessDenied(e)),
            other => Err(ClientError::DaemonError(format!(
                "Unexpected response: {:?}",
                other
            ))),
        }
    }

    /// Checks if the credential service is locked.
    pub async fn is_locked(&self) -> Result<bool> {
        let status = self.get_lock_status().await?;
        Ok(status != LockState::Unlocked)
    }

    /// Retrieves / derives an application secret for a specific namespace, subject, and purpose.
    pub async fn get_application_secret(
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

        match self.roundtrip(&req, self.secret_timeout).await? {
            IpcResponse::Secret(secret) => Ok(secret),
            IpcResponse::Locked => Err(ClientError::Locked),
            IpcResponse::Desynced => Err(ClientError::Desynced),
            IpcResponse::Cancelled => Err(ClientError::Cancelled),
            IpcResponse::AccessDenied(e) => Err(ClientError::AccessDenied(e)),
            IpcResponse::Error(e) => Err(ClientError::DaemonError(e)),
            other => Err(ClientError::DaemonError(format!(
                "Unexpected response: {:?}",
                other
            ))),
        }
    }

    /// Locks the credential service.
    pub async fn lock(&self) -> Result<()> {
        match self.roundtrip(&IpcRequest::Lock, self.io_timeout).await? {
            IpcResponse::Success => Ok(()),
            IpcResponse::Error(e) => Err(ClientError::DaemonError(e)),
            IpcResponse::AccessDenied(e) => Err(ClientError::AccessDenied(e)),
            other => Err(ClientError::DaemonError(format!(
                "Unexpected response: {:?}",
                other
            ))),
        }
    }

    /// Unlocks the credential service with a password over secure native IPC.
    pub async fn unlock_with_password(&self, password: &str) -> Result<()> {
        let req = IpcRequest::UnlockWithPassword {
            password: SecretString::new(password),
        };
        match self.roundtrip(&req, self.io_timeout).await? {
            IpcResponse::Success => Ok(()),
            IpcResponse::Desynced => Err(ClientError::Desynced),
            IpcResponse::Error(e) => Err(ClientError::DaemonError(e)),
            IpcResponse::AccessDenied(e) => Err(ClientError::AccessDenied(e)),
            other => Err(ClientError::DaemonError(format!(
                "Unexpected response: {:?}",
                other
            ))),
        }
    }

    /// Rotates the primary password slot (Slot 0) during password change.
    pub async fn rotate_password(&self, old_password: &str, new_password: &str) -> Result<()> {
        let req = IpcRequest::RotateSlotPassword {
            old_password: SecretString::new(old_password),
            new_password: SecretString::new(new_password),
        };
        match self.roundtrip(&req, self.io_timeout).await? {
            IpcResponse::Success => Ok(()),
            IpcResponse::Error(e) => Err(ClientError::DaemonError(e)),
            IpcResponse::AccessDenied(e) => Err(ClientError::AccessDenied(e)),
            other => Err(ClientError::DaemonError(format!(
                "Unexpected response: {:?}",
                other
            ))),
        }
    }

    /// Recovers and re-synchronizes the vault using a recovery secret and the current session password.
    pub async fn recover_and_sync(
        &self,
        recovery_secret: &str,
        new_system_password: &str,
    ) -> Result<()> {
        let req = IpcRequest::RecoverAndSyncWithCurrentPassword {
            recovery_secret: SecretString::new(recovery_secret),
            new_system_password: SecretString::new(new_system_password),
        };
        match self.roundtrip(&req, self.io_timeout).await? {
            IpcResponse::Success => Ok(()),
            IpcResponse::Error(e) => Err(ClientError::DaemonError(e)),
            IpcResponse::AccessDenied(e) => Err(ClientError::AccessDenied(e)),
            other => Err(ClientError::DaemonError(format!(
                "Unexpected response: {:?}",
                other
            ))),
        }
    }

    /// Enrolls an emergency recovery key into Slot 1 while the vault is unlocked.
    pub async fn enroll_recovery_key(&self, recovery_key: &str) -> Result<()> {
        let req = IpcRequest::EnrollRecoveryKey {
            recovery_key: SecretString::new(recovery_key),
        };
        match self.roundtrip(&req, self.io_timeout).await? {
            IpcResponse::Success => Ok(()),
            IpcResponse::Locked => Err(ClientError::Locked),
            IpcResponse::Error(e) => Err(ClientError::DaemonError(e)),
            IpcResponse::AccessDenied(e) => Err(ClientError::AccessDenied(e)),
            other => Err(ClientError::DaemonError(format!(
                "Unexpected response: {:?}",
                other
            ))),
        }
    }

    /// Unlocks the vault using the emergency recovery key from Slot 1.
    pub async fn unlock_with_recovery_key(&self, recovery_key: &str) -> Result<()> {
        let req = IpcRequest::UnlockWithRecoveryKey {
            recovery_key: SecretString::new(recovery_key),
        };
        match self.roundtrip(&req, self.io_timeout).await? {
            IpcResponse::Success => Ok(()),
            IpcResponse::Error(e) => Err(ClientError::DaemonError(e)),
            IpcResponse::AccessDenied(e) => Err(ClientError::AccessDenied(e)),
            other => Err(ClientError::DaemonError(format!(
                "Unexpected response: {:?}",
                other
            ))),
        }
    }
}
