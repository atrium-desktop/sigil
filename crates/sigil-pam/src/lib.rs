use pamsm::{pam_module, Pam, PamError, PamFlag, PamLibExt, PamServiceModule};
use sigil_ipc::{
    read_response_sync, socket_path_for_uid, write_request_sync, IpcRequest, IpcResponse,
    LockState, SecretString,
};
use std::ffi::{CStr, CString};
use std::os::unix::net::UnixStream;
use std::time::Duration;
use zeroize::Zeroize;

struct SigilPam;

/// Minimum non-system UID per distribution standard.
const UID_MIN: u32 = 1000;
const NOBODY_UID: u32 = 65534;

/// Retrieves the target UID from the PAM context, filtering out system accounts.
/// Uses thread-safe getpwnam_r to guarantee safety in multi-threaded PAM environments.
fn get_target_uid(pamh: &Pam) -> Option<u32> {
    let user = match pamh.get_cached_user() {
        Ok(Some(u)) => u.to_string_lossy().into_owned(),
        _ => return None,
    };

    let c_user = CString::new(user).ok()?;

    let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
    let mut result: *mut libc::passwd = std::ptr::null_mut();

    let initial_bufsize = unsafe { libc::sysconf(libc::_SC_GETPW_R_SIZE_MAX) };
    let mut bufsize = if initial_bufsize > 0 {
        initial_bufsize as usize
    } else {
        4096
    };

    let mut buf = vec![0 as libc::c_char; bufsize];
    loop {
        let ret = unsafe {
            libc::getpwnam_r(
                c_user.as_ptr(),
                &mut pwd,
                buf.as_mut_ptr(),
                buf.len(),
                &mut result,
            )
        };

        if ret == libc::ERANGE && bufsize < 65536 {
            bufsize *= 2;
            buf.resize(bufsize, 0);
            continue;
        }

        if ret != 0 || result.is_null() {
            return None;
        }

        break;
    }

    let uid = pwd.pw_uid;

    if is_system_uid(uid) {
        return None;
    }

    Some(uid)
}

fn is_system_uid(uid: u32) -> bool {
    uid < UID_MIN || uid == NOBODY_UID
}

/// Emits an audit message to the system authentication syslog facility.
fn log_pam(msg: &str) {
    if let Ok(c_msg) = CString::new(format!("pam_sigil: {}", msg)) {
        unsafe {
            libc::syslog(
                libc::LOG_AUTH | libc::LOG_INFO,
                c"%s".as_ptr(),
                c_msg.as_ptr(),
            );
        }
    }
}

/// Connects to the user's sigil native socket. If `wait` is true, polls with responsive
/// backoff to accommodate user session socket creation during cold boot or first login.
fn connect_to_socket(uid: u32, wait: bool) -> Option<UnixStream> {
    let socket_path = socket_path_for_uid(uid);

    // Fast path: Screen locker or already active session.
    // Zero delay, single non-blocking check.
    if !wait {
        if socket_path.exists() {
            if let Ok(stream) = UnixStream::connect(&socket_path) {
                let _ = stream.set_read_timeout(Some(Duration::from_millis(3000)));
                let _ = stream.set_write_timeout(Some(Duration::from_millis(3000)));
                return Some(stream);
            }
        }
        return None;
    }

    // Polling path: Cold boot / first login during open_session.
    // Starts with immediate probe, then fast backoff (2ms, 5ms, 10ms, 25ms, max 50ms).
    // Total timeout ceiling is strictly capped at 1000ms to preserve login responsiveness.
    let timeout = Duration::from_millis(1000);
    let start = std::time::Instant::now();
    let mut sleep_ms = 2;

    loop {
        if socket_path.exists() {
            if let Ok(stream) = UnixStream::connect(&socket_path) {
                let _ = stream.set_read_timeout(Some(Duration::from_millis(3000)));
                let _ = stream.set_write_timeout(Some(Duration::from_millis(3000)));
                return Some(stream);
            }
        }
        if start.elapsed() >= timeout {
            return None;
        }
        std::thread::sleep(Duration::from_millis(sleep_ms));
        sleep_ms = std::cmp::min(sleep_ms * 2, 50);
    }
}

/// Cleanup callback for stashed authentication token data in PAM handle context.
/// Cryptographically zeroizes the memory buffer with a volatile barrier when replaced or freed by PAM.
#[allow(clippy::ptr_arg)]
fn cleanup_stashed_authtok(data: &Vec<u8>, _pam: Pam, _flags: i32, _status: PamError) {
    if !data.is_empty() {
        unsafe {
            let ptr = data.as_ptr() as *mut u8;
            for i in 0..data.len() {
                std::ptr::write_volatile(ptr.add(i), 0);
            }
            std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        }
    }
}

/// Stashes the authenticated password in the PAM handle data context so that
/// downstream hooks (such as `open_session` or `setcred`) can retrieve it even
/// if intermediate modules or display managers clear `PAM_AUTHTOK`.
fn stash_password_if_present(pamh: &Pam) {
    if let Ok(Some(tok)) = pamh.get_cached_authtok() {
        let bytes = tok.to_bytes_with_nul().to_vec();
        let _ = pamh.send_bytes("sigil_authtok", bytes, Some(cleanup_stashed_authtok));
    }
}

/// Explicitly wipes and frees the stashed password from PAM handle context immediately after use.
fn wipe_stashed_password(pamh: &Pam) {
    let _ = pamh.send_bytes("sigil_authtok", Vec::new(), None);
}

/// Retrieves the plaintext authentication token either directly from PAM cached authtok
/// or from our cross-hook PAM handle stash.
fn get_target_password(pamh: &Pam) -> Option<String> {
    if let Ok(Some(tok)) = pamh.get_cached_authtok() {
        let s = tok.to_string_lossy().into_owned();
        if !s.is_empty() {
            return Some(s);
        }
    }
    if let Ok(mut bytes) = pamh.retrieve_bytes("sigil_authtok") {
        if let Ok(cstr) = CStr::from_bytes_until_nul(&bytes) {
            let s = cstr.to_string_lossy().into_owned();
            bytes.zeroize();
            if !s.is_empty() {
                return Some(s);
            }
        } else {
            bytes.zeroize();
        }
    }
    None
}

/// Checks lock status on an open native IPC stream and sends
/// `UnlockWithPassword` only when the vault is not already unlocked.
///
/// Returns `Some(resp)` if an unlock request was actually sent and answered,
/// or `None` if the vault was already unlocked or an I/O error aborted the
/// handshake cleanly (avoiding writing into a broken/desynchronized stream).
fn unlock_on_stream(stream: &mut UnixStream, mut authtok: String) -> Option<IpcResponse> {
    if write_request_sync(stream, &IpcRequest::GetLockStatus).is_err() {
        authtok.zeroize();
        return None;
    }
    match read_response_sync(stream) {
        Ok(IpcResponse::LockStatus(LockState::Unlocked)) => {
            authtok.zeroize();
            return None;
        }
        Ok(IpcResponse::LockStatus(_)) => {}
        _ => {
            authtok.zeroize();
            return None;
        }
    }

    let req = IpcRequest::UnlockWithPassword {
        password: SecretString::new(authtok),
    };
    if write_request_sync(stream, &req).is_err() {
        return None;
    }
    read_response_sync(stream).ok()
}

/// Attempts to unlock the sigil vault by sending the password directly to the
/// daemon's native Unix domain socket in volatile memory.
fn unlock_via_socket(pamh: &Pam, wait: bool) -> PamError {
    let uid = match get_target_uid(pamh) {
        Some(u) => u,
        None => return PamError::SUCCESS,
    };

    let mut authtok = match get_target_password(pamh) {
        Some(tok) => tok,
        None => return PamError::SUCCESS,
    };

    let mut stream = match connect_to_socket(uid, wait) {
        Some(s) => s,
        None => {
            if wait {
                log_pam(&format!(
                    "timed out waiting for native socket for uid {}",
                    uid
                ));
            }
            authtok.zeroize();
            return PamError::SUCCESS;
        }
    };

    if let Some(resp) = unlock_on_stream(&mut stream, authtok) {
        match resp {
            IpcResponse::Success => {
                log_pam(&format!("vault transparently unlocked for uid {}", uid));
            }
            IpcResponse::Desynced => {
                log_pam(&format!("vault credentials desynchronized for uid {}", uid));
            }
            other => {
                log_pam(&format!(
                    "vault unlock response: {:?} for uid {}",
                    other, uid
                ));
            }
        }
    }

    PamError::SUCCESS
}

/// Cascades password changes to the sigil vault over the native socket during chauthtok.
fn rekey_via_socket(pamh: &Pam) -> PamError {
    let uid = match get_target_uid(pamh) {
        Some(u) => u,
        None => return PamError::SUCCESS,
    };

    let mut old_authtok = match pamh.get_cached_oldauthtok() {
        Ok(Some(tok)) => tok.to_string_lossy().into_owned(),
        _ => String::new(),
    };

    let mut new_authtok = match pamh.get_cached_authtok() {
        Ok(Some(tok)) => tok.to_string_lossy().into_owned(),
        _ => String::new(),
    };

    if new_authtok.is_empty() || old_authtok.is_empty() {
        // Skip when new password is missing or old password was not provided
        // (e.g. root changed password via `sudo passwd`).
        old_authtok.zeroize();
        new_authtok.zeroize();
        return PamError::SUCCESS;
    }

    let mut stream = match connect_to_socket(uid, true) {
        Some(s) => s,
        None => {
            log_pam(&format!(
                "chauthtok: timed out waiting for socket for uid {}",
                uid
            ));
            old_authtok.zeroize();
            new_authtok.zeroize();
            return PamError::SUCCESS;
        }
    };

    let req = IpcRequest::RotateSlotPassword {
        old_password: SecretString::new(old_authtok),
        new_password: SecretString::new(new_authtok),
    };

    if write_request_sync(&mut stream, &req).is_ok() {
        if let Ok(resp) = read_response_sync(&mut stream) {
            log_pam(&format!(
                "chauthtok: slot rotation result: {:?} for uid {}",
                resp, uid
            ));
        }
    }

    PamError::SUCCESS
}

impl PamServiceModule for SigilPam {
    fn authenticate(pamh: Pam, _flags: PamFlag, _args: Vec<String>) -> PamError {
        stash_password_if_present(&pamh);
        // Fast path: if the user session/daemon is already active (e.g. screen locker), unlock immediately
        unlock_via_socket(&pamh, false);
        PamError::SUCCESS
    }

    fn setcred(pamh: Pam, flags: PamFlag, _args: Vec<String>) -> PamError {
        match flags {
            PamFlag::DELETE_CRED => {}
            _ => {
                // Screen lockers (e.g. tessera-lock) commit credentials via pam_setcred
                unlock_via_socket(&pamh, false);
            }
        }
        PamError::SUCCESS
    }

    fn open_session(pamh: Pam, _flags: PamFlag, _args: Vec<String>) -> PamError {
        // Cold-boot login: pam_systemd has just set up /run/user/<uid>, wait for socket activation
        unlock_via_socket(&pamh, true);
        // Best practice: Immediately destroy stashed authtok in PAM handle to minimize plaintext exposure
        wipe_stashed_password(&pamh);
        PamError::SUCCESS
    }

    fn close_session(pamh: Pam, _flags: PamFlag, _args: Vec<String>) -> PamError {
        wipe_stashed_password(&pamh);
        PamError::SUCCESS
    }

    fn chauthtok(pamh: Pam, _flags: PamFlag, _args: Vec<String>) -> PamError {
        rekey_via_socket(&pamh);
        PamError::SUCCESS
    }
}

pam_module!(SigilPam);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_system_uid() {
        assert!(is_system_uid(0));
        assert!(is_system_uid(1));
        assert!(is_system_uid(999));
        assert!(is_system_uid(65534)); // nobody

        assert!(!is_system_uid(1000));
        assert!(!is_system_uid(1001));
        assert!(!is_system_uid(2000));
    }

    #[test]
    fn unlock_on_stream_skips_password_when_already_unlocked() {
        use sigil_ipc::{read_request_sync, write_response_sync};

        let (mut client, mut server) = UnixStream::pair().unwrap();
        let handle = std::thread::spawn(move || {
            let req = read_request_sync(&mut server).unwrap();
            assert!(matches!(req, IpcRequest::GetLockStatus));
            write_response_sync(&mut server, &IpcResponse::LockStatus(LockState::Unlocked))
                .unwrap();
            // Client must close without sending UnlockWithPassword.
            assert!(read_request_sync(&mut server).is_err());
        });

        let resp = unlock_on_stream(&mut client, "secret-pass".to_string());
        drop(client);
        assert!(resp.is_none());
        handle.join().unwrap();
    }

    #[test]
    fn unlock_on_stream_sends_password_when_locked() {
        use sigil_ipc::{read_request_sync, write_response_sync};

        let (mut client, mut server) = UnixStream::pair().unwrap();
        let handle = std::thread::spawn(move || {
            let req1 = read_request_sync(&mut server).unwrap();
            assert!(matches!(req1, IpcRequest::GetLockStatus));
            write_response_sync(&mut server, &IpcResponse::LockStatus(LockState::Locked)).unwrap();

            let req2 = read_request_sync(&mut server).unwrap();
            match req2 {
                IpcRequest::UnlockWithPassword { password } => {
                    assert_eq!(password.as_str(), "secret-pass");
                }
                other => panic!("expected UnlockWithPassword, got {other:?}"),
            }
            write_response_sync(&mut server, &IpcResponse::Success).unwrap();
        });

        let resp = unlock_on_stream(&mut client, "secret-pass".to_string());
        drop(client);
        assert!(matches!(resp, Some(IpcResponse::Success)));
        handle.join().unwrap();
    }
}
