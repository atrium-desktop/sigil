#[cfg(feature = "async")]
pub mod client;
pub mod error;
pub mod sync;

#[cfg(feature = "async")]
pub use client::SigilClient;
pub use error::{ClientError, Result};
pub use sigil_ipc::DEFAULT_SOCKET_SUBPATH;
pub use sync::SigilSyncClient;

pub(crate) fn expect_success(resp: sigil_ipc::IpcResponse) -> Result<()> {
    match resp {
        sigil_ipc::IpcResponse::Success => Ok(()),
        sigil_ipc::IpcResponse::Locked => Err(ClientError::Locked),
        sigil_ipc::IpcResponse::Desynced => Err(ClientError::Desynced),
        sigil_ipc::IpcResponse::Cancelled => Err(ClientError::Cancelled),
        sigil_ipc::IpcResponse::AccessDenied(e) => Err(ClientError::AccessDenied(e)),
        sigil_ipc::IpcResponse::Error(e) => Err(ClientError::DaemonError(e)),
        other => Err(ClientError::DaemonError(format!(
            "Unexpected response: {:?}",
            other
        ))),
    }
}

pub(crate) fn expect_lock_status(resp: sigil_ipc::IpcResponse) -> Result<sigil_ipc::LockState> {
    match resp {
        sigil_ipc::IpcResponse::LockStatus(status) => Ok(status),
        sigil_ipc::IpcResponse::Error(e) => Err(ClientError::DaemonError(e)),
        sigil_ipc::IpcResponse::AccessDenied(e) => Err(ClientError::AccessDenied(e)),
        other => Err(ClientError::DaemonError(format!(
            "Unexpected response: {:?}",
            other
        ))),
    }
}

pub(crate) fn expect_secret(resp: sigil_ipc::IpcResponse) -> Result<sigil_ipc::SecretBytes> {
    match resp {
        sigil_ipc::IpcResponse::Secret(secret) => Ok(secret),
        sigil_ipc::IpcResponse::Locked => Err(ClientError::Locked),
        sigil_ipc::IpcResponse::Desynced => Err(ClientError::Desynced),
        sigil_ipc::IpcResponse::Cancelled => Err(ClientError::Cancelled),
        sigil_ipc::IpcResponse::AccessDenied(e) => Err(ClientError::AccessDenied(e)),
        sigil_ipc::IpcResponse::Error(e) => Err(ClientError::DaemonError(e)),
        other => Err(ClientError::DaemonError(format!(
            "Unexpected response: {:?}",
            other
        ))),
    }
}
