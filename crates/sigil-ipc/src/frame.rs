use crate::error::{IpcError, IpcResult};
use crate::protocol::{IpcRequest, IpcResponse, LockState, SecretBytes, SecretString};
#[cfg(feature = "async")]
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use zeroize::Zeroizing;

pub const MAGIC: [u8; 4] = *b"SIGL";
pub const PROTOCOL_VERSION: u8 = 2;
pub const HEADER_LEN: usize = 8;
pub const MAX_PAYLOAD_SIZE: usize = 4096;
pub const MAX_FRAME_SIZE: usize = MAX_PAYLOAD_SIZE + HEADER_LEN;

// Request Opcodes
pub const OP_GET_APPLICATION_SECRET: u8 = 0x01;
pub const OP_GET_LOCK_STATUS: u8 = 0x02;
pub const OP_LOCK: u8 = 0x03;
pub const OP_UNLOCK_WITH_PASSWORD: u8 = 0x04;
pub const OP_ROTATE_SLOT_PASSWORD: u8 = 0x05;
pub const OP_RECOVER_AND_SYNC: u8 = 0x06;
pub const OP_PING: u8 = 0x07;
pub const OP_ENROLL_RECOVERY_KEY: u8 = 0x08;
pub const OP_UNLOCK_WITH_RECOVERY_KEY: u8 = 0x09;

// Response Status Codes
pub const STATUS_SUCCESS: u8 = 0x00;
pub const STATUS_SECRET: u8 = 0x01;
pub const STATUS_LOCK_STATUS: u8 = 0x02;
pub const STATUS_LOCKED: u8 = 0x03;
pub const STATUS_DESYNCED: u8 = 0x04;
pub const STATUS_CANCELLED: u8 = 0x05;
pub const STATUS_ACCESS_DENIED: u8 = 0x06;
pub const STATUS_ERROR: u8 = 0x07;

/// Encodes an `IpcRequest` directly into a fixed stack buffer without heap
/// allocation, returning the exact encoded frame length (`<= MAX_FRAME_SIZE`).
pub fn encode_request_into(req: &IpcRequest, out: &mut [u8; MAX_FRAME_SIZE]) -> IpcResult<usize> {
    out[0..4].copy_from_slice(&MAGIC);
    out[4] = PROTOCOL_VERSION;

    let payload = &mut out[HEADER_LEN..];
    let mut written = 0usize;

    let opcode = match req {
        IpcRequest::GetApplicationSecret {
            namespace,
            subject,
            purpose,
        } => {
            encode_string_into(payload, &mut written, namespace)?;
            encode_string_into(payload, &mut written, subject)?;
            encode_string_into(payload, &mut written, purpose)?;
            OP_GET_APPLICATION_SECRET
        }
        IpcRequest::GetLockStatus => OP_GET_LOCK_STATUS,
        IpcRequest::Lock => OP_LOCK,
        IpcRequest::UnlockWithPassword { password } => {
            encode_string_into(payload, &mut written, password.as_str())?;
            OP_UNLOCK_WITH_PASSWORD
        }
        IpcRequest::RotateSlotPassword {
            old_password,
            new_password,
        } => {
            encode_string_into(payload, &mut written, old_password.as_str())?;
            encode_string_into(payload, &mut written, new_password.as_str())?;
            OP_ROTATE_SLOT_PASSWORD
        }
        IpcRequest::RecoverAndSyncWithCurrentPassword {
            recovery_secret,
            new_system_password,
        } => {
            encode_string_into(payload, &mut written, recovery_secret.as_str())?;
            encode_string_into(payload, &mut written, new_system_password.as_str())?;
            OP_RECOVER_AND_SYNC
        }
        IpcRequest::EnrollRecoveryKey { recovery_key } => {
            encode_string_into(payload, &mut written, recovery_key.as_str())?;
            OP_ENROLL_RECOVERY_KEY
        }
        IpcRequest::UnlockWithRecoveryKey { recovery_key } => {
            encode_string_into(payload, &mut written, recovery_key.as_str())?;
            OP_UNLOCK_WITH_RECOVERY_KEY
        }
        IpcRequest::Ping => OP_PING,
    };

    out[5] = opcode;
    out[6..8].copy_from_slice(&(written as u16).to_be_bytes());
    Ok(HEADER_LEN + written)
}

/// Encodes an `IpcRequest` into wire format bytes: `[magic (4)][version (1)][opcode (1)][len (2)][payload]`.
pub fn encode_request(req: &IpcRequest, out: &mut Vec<u8>) -> IpcResult<()> {
    let mut stack = Zeroizing::new([0u8; MAX_FRAME_SIZE]);
    let len = encode_request_into(req, &mut stack)?;
    out.clear();
    out.extend_from_slice(&stack[..len]);
    Ok(())
}

/// Decodes an `IpcRequest` from opcode and payload bytes.
/// Fails closed if trailing unconsumed bytes remain (ADR-0009 `[INV-IPC-01]`).
pub fn decode_request(opcode: u8, payload: &[u8]) -> IpcResult<IpcRequest> {
    match opcode {
        OP_GET_APPLICATION_SECRET => {
            let mut offset = 0;
            let namespace = decode_string(payload, &mut offset)?;
            let subject = decode_string(payload, &mut offset)?;
            let purpose = decode_string(payload, &mut offset)?;
            ensure_fully_consumed(payload, offset)?;
            Ok(IpcRequest::GetApplicationSecret {
                namespace,
                subject,
                purpose,
            })
        }
        OP_GET_LOCK_STATUS => {
            ensure_empty(payload)?;
            Ok(IpcRequest::GetLockStatus)
        }
        OP_LOCK => {
            ensure_empty(payload)?;
            Ok(IpcRequest::Lock)
        }
        OP_UNLOCK_WITH_PASSWORD => {
            let mut offset = 0;
            let password = SecretString::new(decode_string(payload, &mut offset)?);
            ensure_fully_consumed(payload, offset)?;
            Ok(IpcRequest::UnlockWithPassword { password })
        }
        OP_ROTATE_SLOT_PASSWORD => {
            let mut offset = 0;
            let old_password = SecretString::new(decode_string(payload, &mut offset)?);
            let new_password = SecretString::new(decode_string(payload, &mut offset)?);
            ensure_fully_consumed(payload, offset)?;
            Ok(IpcRequest::RotateSlotPassword {
                old_password,
                new_password,
            })
        }
        OP_RECOVER_AND_SYNC => {
            let mut offset = 0;
            let recovery_secret = SecretString::new(decode_string(payload, &mut offset)?);
            let new_system_password = SecretString::new(decode_string(payload, &mut offset)?);
            ensure_fully_consumed(payload, offset)?;
            Ok(IpcRequest::RecoverAndSyncWithCurrentPassword {
                recovery_secret,
                new_system_password,
            })
        }
        OP_ENROLL_RECOVERY_KEY => {
            let mut offset = 0;
            let recovery_key = SecretString::new(decode_string(payload, &mut offset)?);
            ensure_fully_consumed(payload, offset)?;
            Ok(IpcRequest::EnrollRecoveryKey { recovery_key })
        }
        OP_UNLOCK_WITH_RECOVERY_KEY => {
            let mut offset = 0;
            let recovery_key = SecretString::new(decode_string(payload, &mut offset)?);
            ensure_fully_consumed(payload, offset)?;
            Ok(IpcRequest::UnlockWithRecoveryKey { recovery_key })
        }
        OP_PING => {
            ensure_empty(payload)?;
            Ok(IpcRequest::Ping)
        }
        unknown => Err(IpcError::InvalidOpcode(unknown)),
    }
}

/// Encodes an `IpcResponse` directly into a fixed stack buffer without heap
/// allocation, returning the exact encoded frame length (`<= MAX_FRAME_SIZE`).
pub fn encode_response_into(
    resp: &IpcResponse,
    out: &mut [u8; MAX_FRAME_SIZE],
) -> IpcResult<usize> {
    out[0..4].copy_from_slice(&MAGIC);
    out[4] = PROTOCOL_VERSION;

    let payload = &mut out[HEADER_LEN..];
    let mut written = 0usize;

    let status = match resp {
        IpcResponse::Secret(secret_bytes) => {
            let bytes = secret_bytes.as_slice();
            if bytes.len() > MAX_PAYLOAD_SIZE {
                return Err(IpcError::FrameTooLarge(bytes.len(), MAX_PAYLOAD_SIZE));
            }
            payload[..bytes.len()].copy_from_slice(bytes);
            written = bytes.len();
            STATUS_SECRET
        }
        IpcResponse::LockStatus(state) => {
            let code = match state {
                LockState::Uninitialized => 0u8,
                LockState::Locked => 1u8,
                LockState::Unlocked => 2u8,
                LockState::Desynced => 3u8,
            };
            payload[0] = code;
            written = 1;
            STATUS_LOCK_STATUS
        }
        IpcResponse::Success => STATUS_SUCCESS,
        IpcResponse::Locked => STATUS_LOCKED,
        IpcResponse::Desynced => STATUS_DESYNCED,
        IpcResponse::Cancelled => STATUS_CANCELLED,
        IpcResponse::AccessDenied(msg) => {
            encode_string_into(payload, &mut written, msg)?;
            STATUS_ACCESS_DENIED
        }
        IpcResponse::Error(msg) => {
            encode_string_into(payload, &mut written, msg)?;
            STATUS_ERROR
        }
    };

    out[5] = status;
    out[6..8].copy_from_slice(&(written as u16).to_be_bytes());
    Ok(HEADER_LEN + written)
}

/// Encodes an `IpcResponse` into wire format bytes: `[magic (4)][version (1)][status (1)][len (2)][payload]`.
pub fn encode_response(resp: &IpcResponse, out: &mut Vec<u8>) -> IpcResult<()> {
    let mut stack = Zeroizing::new([0u8; MAX_FRAME_SIZE]);
    let len = encode_response_into(resp, &mut stack)?;
    out.clear();
    out.extend_from_slice(&stack[..len]);
    Ok(())
}

/// Decodes an `IpcResponse` from status code and payload bytes.
/// Fails closed if trailing unconsumed bytes remain (ADR-0009 `[INV-IPC-01]`).
pub fn decode_response(status: u8, payload: &[u8]) -> IpcResult<IpcResponse> {
    match status {
        STATUS_SUCCESS => {
            ensure_empty(payload)?;
            Ok(IpcResponse::Success)
        }
        STATUS_SECRET => {
            if payload.is_empty() {
                return Err(IpcError::MalformedPayload("Empty secret payload".into()));
            }
            Ok(IpcResponse::Secret(SecretBytes::new(payload.to_vec())))
        }
        STATUS_LOCK_STATUS => {
            if payload.len() != 1 {
                return Err(IpcError::MalformedPayload(format!(
                    "Expected 1-byte lock state payload, got {} byte(s)",
                    payload.len()
                )));
            }
            let state = match payload[0] {
                0 => LockState::Uninitialized,
                1 => LockState::Locked,
                2 => LockState::Unlocked,
                3 => LockState::Desynced,
                other => {
                    return Err(IpcError::MalformedPayload(format!(
                        "Unknown lock state: {other}"
                    )))
                }
            };
            Ok(IpcResponse::LockStatus(state))
        }
        STATUS_LOCKED => {
            ensure_empty(payload)?;
            Ok(IpcResponse::Locked)
        }
        STATUS_DESYNCED => {
            ensure_empty(payload)?;
            Ok(IpcResponse::Desynced)
        }
        STATUS_CANCELLED => {
            ensure_empty(payload)?;
            Ok(IpcResponse::Cancelled)
        }
        STATUS_ACCESS_DENIED => {
            let mut offset = 0;
            let msg = decode_string(payload, &mut offset)?;
            ensure_fully_consumed(payload, offset)?;
            Ok(IpcResponse::AccessDenied(msg))
        }
        STATUS_ERROR => {
            let mut offset = 0;
            let msg = decode_string(payload, &mut offset)?;
            ensure_fully_consumed(payload, offset)?;
            Ok(IpcResponse::Error(msg))
        }
        unknown => Err(IpcError::InvalidStatus(unknown)),
    }
}

// ---------------- Helper string & bounds framing ----------------

fn ensure_empty(payload: &[u8]) -> IpcResult<()> {
    if !payload.is_empty() {
        return Err(IpcError::MalformedPayload(format!(
            "Expected empty payload, got {} trailing byte(s)",
            payload.len()
        )));
    }
    Ok(())
}

fn ensure_fully_consumed(payload: &[u8], offset: usize) -> IpcResult<()> {
    if offset != payload.len() {
        return Err(IpcError::MalformedPayload(format!(
            "Trailing garbage in frame payload: {} unconsumed byte(s)",
            payload.len() - offset
        )));
    }
    Ok(())
}

fn encode_string_into(payload: &mut [u8], offset: &mut usize, s: &str) -> IpcResult<()> {
    let bytes = s.as_bytes();
    if bytes.len() > u16::MAX as usize {
        return Err(IpcError::Serialization(
            "String length exceeds u16 limit".into(),
        ));
    }
    let needed = *offset + 2 + bytes.len();
    if needed > MAX_PAYLOAD_SIZE {
        return Err(IpcError::FrameTooLarge(needed, MAX_PAYLOAD_SIZE));
    }
    payload[*offset..*offset + 2].copy_from_slice(&(bytes.len() as u16).to_be_bytes());
    *offset += 2;
    payload[*offset..*offset + bytes.len()].copy_from_slice(bytes);
    *offset += bytes.len();
    Ok(())
}

fn decode_string(payload: &[u8], offset: &mut usize) -> IpcResult<String> {
    if *offset + 2 > payload.len() {
        return Err(IpcError::MalformedPayload(
            "Truncated string length prefix".into(),
        ));
    }
    let len = u16::from_be_bytes([payload[*offset], payload[*offset + 1]]) as usize;
    *offset += 2;
    if *offset + len > payload.len() {
        return Err(IpcError::MalformedPayload("Truncated string bytes".into()));
    }
    let s = std::str::from_utf8(&payload[*offset..*offset + len])
        .map_err(|e| IpcError::MalformedPayload(format!("Invalid UTF-8 string: {e}")))?
        .to_string();
    *offset += len;
    Ok(s)
}

fn parse_header(header: &[u8; HEADER_LEN]) -> IpcResult<(u8, usize)> {
    if header[0..4] != MAGIC {
        let mut magic = [0u8; 4];
        magic.copy_from_slice(&header[0..4]);
        return Err(IpcError::InvalidMagic(magic));
    }
    if header[4] != PROTOCOL_VERSION {
        return Err(IpcError::UnsupportedVersion(header[4]));
    }
    let code = header[5];
    let payload_len = u16::from_be_bytes([header[6], header[7]]) as usize;
    if payload_len > MAX_PAYLOAD_SIZE {
        return Err(IpcError::FrameTooLarge(payload_len, MAX_PAYLOAD_SIZE));
    }
    Ok((code, payload_len))
}

// ---------------- Async Network Operations (Zero-Heap Stack Buffers) ----------------

#[cfg(feature = "async")]
pub async fn write_request<W: AsyncWrite + Unpin>(
    writer: &mut W,
    req: &IpcRequest,
) -> IpcResult<()> {
    let mut buf = Zeroizing::new([0u8; MAX_FRAME_SIZE]);
    let len = encode_request_into(req, &mut buf)?;
    writer.write_all(&buf[..len]).await?;
    writer.flush().await?;
    Ok(())
}

#[cfg(feature = "async")]
pub async fn read_request<R: AsyncRead + Unpin>(reader: &mut R) -> IpcResult<IpcRequest> {
    let mut header = [0u8; HEADER_LEN];
    reader.read_exact(&mut header).await?;
    let (opcode, payload_len) = parse_header(&header)?;

    let mut payload = Zeroizing::new([0u8; MAX_PAYLOAD_SIZE]);
    reader.read_exact(&mut payload[..payload_len]).await?;
    decode_request(opcode, &payload[..payload_len])
}

#[cfg(feature = "async")]
pub async fn write_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    resp: &IpcResponse,
) -> IpcResult<()> {
    let mut buf = Zeroizing::new([0u8; MAX_FRAME_SIZE]);
    let len = encode_response_into(resp, &mut buf)?;
    writer.write_all(&buf[..len]).await?;
    writer.flush().await?;
    Ok(())
}

#[cfg(feature = "async")]
pub async fn read_response<R: AsyncRead + Unpin>(reader: &mut R) -> IpcResult<IpcResponse> {
    let mut header = [0u8; HEADER_LEN];
    reader.read_exact(&mut header).await?;
    let (status, payload_len) = parse_header(&header)?;

    let mut payload = Zeroizing::new([0u8; MAX_PAYLOAD_SIZE]);
    reader.read_exact(&mut payload[..payload_len]).await?;
    decode_response(status, &payload[..payload_len])
}

// ---------------- Synchronous Network Operations (Zero-Heap Stack Buffers) ----------------

pub fn write_request_sync<W: std::io::Write>(writer: &mut W, req: &IpcRequest) -> IpcResult<()> {
    let mut buf = Zeroizing::new([0u8; MAX_FRAME_SIZE]);
    let len = encode_request_into(req, &mut buf)?;
    writer.write_all(&buf[..len])?;
    writer.flush()?;
    Ok(())
}

pub fn read_response_sync<R: std::io::Read>(reader: &mut R) -> IpcResult<IpcResponse> {
    let mut header = [0u8; HEADER_LEN];
    reader.read_exact(&mut header)?;
    let (status, payload_len) = parse_header(&header)?;

    let mut payload = Zeroizing::new([0u8; MAX_PAYLOAD_SIZE]);
    reader.read_exact(&mut payload[..payload_len])?;
    decode_response(status, &payload[..payload_len])
}

pub fn write_response_sync<W: std::io::Write>(writer: &mut W, resp: &IpcResponse) -> IpcResult<()> {
    let mut buf = Zeroizing::new([0u8; MAX_FRAME_SIZE]);
    let len = encode_response_into(resp, &mut buf)?;
    writer.write_all(&buf[..len])?;
    writer.flush()?;
    Ok(())
}

pub fn read_request_sync<R: std::io::Read>(reader: &mut R) -> IpcResult<IpcRequest> {
    let mut header = [0u8; HEADER_LEN];
    reader.read_exact(&mut header)?;
    let (opcode, payload_len) = parse_header(&header)?;

    let mut payload = Zeroizing::new([0u8; MAX_PAYLOAD_SIZE]);
    reader.read_exact(&mut payload[..payload_len])?;
    decode_request(opcode, &payload[..payload_len])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wire_v2_request_roundtrip() {
        let req = IpcRequest::GetApplicationSecret {
            namespace: "atrium.portal.Secret/v1".to_string(),
            subject: "org.mozilla.Firefox".to_string(),
            purpose: "master-secret".to_string(),
        };

        let mut out = Vec::new();
        encode_request(&req, &mut out).unwrap();
        assert_eq!(&out[0..4], b"SIGL");
        assert_eq!(out[4], 2);
        assert_eq!(out[5], OP_GET_APPLICATION_SECRET);

        let decoded = decode_request(out[5], &out[8..]).unwrap();
        match decoded {
            IpcRequest::GetApplicationSecret {
                namespace,
                subject,
                purpose,
            } => {
                assert_eq!(namespace, "atrium.portal.Secret/v1");
                assert_eq!(subject, "org.mozilla.Firefox");
                assert_eq!(purpose, "master-secret");
            }
            _ => panic!("Wrong variant decoded"),
        }
    }

    #[test]
    fn test_wire_v2_response_roundtrip() {
        let secret = SecretBytes::new(vec![42u8; 32]);
        let resp = IpcResponse::Secret(secret);

        let mut out = Vec::new();
        encode_response(&resp, &mut out).unwrap();
        assert_eq!(&out[0..4], b"SIGL");
        assert_eq!(out[4], 2);
        assert_eq!(out[5], STATUS_SECRET);
        assert_eq!(u16::from_be_bytes([out[6], out[7]]), 32);

        let decoded = decode_response(out[5], &out[8..]).unwrap();
        match decoded {
            IpcResponse::Secret(bytes) => {
                assert_eq!(bytes.as_slice(), &[42u8; 32]);
            }
            _ => panic!("Wrong variant decoded"),
        }
    }

    #[test]
    fn test_password_request_debug_is_redacted() {
        let req = IpcRequest::UnlockWithPassword {
            password: SecretString::new("super-secret-password"),
        };
        let dbg = format!("{req:?}");
        assert!(!dbg.contains("super-secret-password"));
        assert!(dbg.contains("redacted"));
    }
}
