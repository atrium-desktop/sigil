pub mod endpoint;
pub mod error;
pub mod frame;
pub mod peer;
pub mod protocol;

pub use endpoint::{
    default_socket_path, resolve_socket_path, socket_path_for_uid, DEFAULT_SOCKET_SUBPATH,
};
pub use error::{IpcError, IpcResult};
pub use frame::*;
pub use peer::{check_peer_credentials, peer_executable_path, PeerCredentials};
pub use protocol::{IpcRequest, IpcResponse, LockState, SecretBytes, SecretString};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sync_frame_roundtrip() {
        let req = IpcRequest::Ping;
        let mut buf = Vec::new();
        write_request_sync(&mut buf, &req).unwrap();

        let mut cursor = std::io::Cursor::new(buf);
        let decoded = read_request_sync(&mut cursor).unwrap();
        assert!(matches!(decoded, IpcRequest::Ping));
    }

    #[tokio::test]
    #[cfg(feature = "async")]
    async fn test_async_frame_roundtrip() {
        let resp = IpcResponse::Success;
        let mut buf = Vec::new();
        write_response(&mut buf, &resp).await.unwrap();

        let mut cursor = std::io::Cursor::new(buf);
        let decoded = read_response(&mut cursor).await.unwrap();
        assert!(matches!(decoded, IpcResponse::Success));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn test_peer_credentials_self() {
        let (s1, _s2) = std::os::unix::net::UnixStream::pair().unwrap();
        let creds = check_peer_credentials(&s1).unwrap();
        assert_eq!(creds.pid, std::process::id() as i32);
        assert!(peer_executable_path(creds.pid).is_some());
    }
}
