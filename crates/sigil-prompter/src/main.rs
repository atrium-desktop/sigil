use clap::Parser;
use optics_app::{window, Application, Config, DevtoolsMode};
use sigil_prompter::backend::{BackendError, RealVaultBackend, VaultBackend};
use sigil_prompter::icons::PrompterIcons;
use sigil_prompter::state::{BannerTone, PromptMode, PrompterState};
use sigil_prompter::ui;
use sigil_types::LockState;
use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;

fn apply_process_hardening() {
    #[cfg(target_os = "linux")]
    unsafe {
        // Disallow ptrace attachment and /proc/$pid/mem reads from unprivileged peers.
        let _ = libc::prctl(libc::PR_SET_DUMPABLE, 0);
        // Disable core dumps so typed passphrases can never be written to disk on crash.
        let rlim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        let _ = libc::setrlimit(libc::RLIMIT_CORE, &rlim);
        // Opportunistically pin memory pages to prevent swapping sensitive input buffers.
        let _ = libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE);
    }
}

/// Interactive graphical credential prompter for Sigil vault.
#[derive(Parser, Debug)]
#[command(
    name = "sigil-prompter",
    author,
    version,
    about = "Interactive graphical credential prompter for Sigil vault"
)]
struct Cli {
    /// Override the Sigil native IPC socket path.
    #[arg(long, value_name = "PATH")]
    socket: Option<PathBuf>,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    apply_process_hardening();

    let backend: Arc<dyn VaultBackend> = match cli.socket {
        Some(path) => Arc::new(RealVaultBackend::with_socket(path)),
        None => Arc::new(RealVaultBackend::connect_default()),
    };

    // Inspect current vault state before opening a window:
    // - If already unlocked, exit cleanly without flashing a dialog.
    // - If desynchronized, open directly into the self-healing recovery flow.
    // - If the daemon is unreachable, surface a clear banner immediately.
    let (initial_mode, daemon_unavailable) = match backend.lock_status() {
        Ok(LockState::Unlocked) => return Ok(()),
        Ok(LockState::Desynced) => (PromptMode::RecoverDesync, false),
        Err(BackendError::DaemonUnavailable) => (PromptMode::UnlockPassword, true),
        Ok(_) | Err(_) => (PromptMode::UnlockPassword, false),
    };

    let bounds = initial_mode.window_bounds();
    let (init_w, init_h) = bounds.initial;

    let mut initial_state = PrompterState::new(backend, initial_mode);
    if daemon_unavailable {
        initial_state.set_banner(
            BannerTone::Error,
            "Cannot connect to the Sigil daemon. Ensure sigil.service is running.",
        );
    }
    let state = Rc::new(RefCell::new(initial_state));
    let start_state = Rc::clone(&state);
    let stop_state = Rc::clone(&state);

    let config = Config::new("Unlock Sigil Vault")?
        .app_id("org.sigil.Prompter")?
        .size(init_w, init_h)
        .devtools(DevtoolsMode::Env);

    Application::builder(config)
        .on_start(move |host| {
            window::window_set_min_size(bounds.min.0, bounds.min.1);
            window::window_set_max_size(bounds.max.0, bounds.max.1);
            let mut ui_ctx = host.ui();
            start_state.borrow_mut().icons = PrompterIcons::register(&mut ui_ctx);
            true
        })
        .on_stop(move |host| {
            let mut ui_ctx = host.ui();
            stop_state.borrow_mut().icons.unregister(&mut ui_ctx);
        })
        .run(move |frame, input| {
            ui::build(&mut state.borrow_mut(), frame, input);
        })?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use optics_app::ui::{key, TextBuf};
    use optics_app::{Input, Ui};
    use sigil_prompter::backend::{BackendError, VaultBackend};
    use sigil_prompter::state::{BannerTone, FIELD_NEW_PASSWORD, FIELD_PRIMARY_SECRET};
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    struct MockBackend {
        unlock_password_result: Mutex<Result<(), BackendError>>,
        unlock_recovery_result: Mutex<Result<(), BackendError>>,
        recover_result: Mutex<Result<(), BackendError>>,
        calls: Mutex<Vec<String>>,
        captured_secrets: Mutex<Vec<String>>,
    }

    impl MockBackend {
        fn new() -> Self {
            Self {
                unlock_password_result: Mutex::new(Ok(())),
                unlock_recovery_result: Mutex::new(Ok(())),
                recover_result: Mutex::new(Ok(())),
                calls: Mutex::new(Vec::new()),
                captured_secrets: Mutex::new(Vec::new()),
            }
        }

        fn with_password_result(res: Result<(), BackendError>) -> Arc<Self> {
            let mock = Self::new();
            *mock.unlock_password_result.lock().unwrap() = res;
            Arc::new(mock)
        }

        fn with_recovery_key_result(res: Result<(), BackendError>) -> Arc<Self> {
            let mock = Self::new();
            *mock.unlock_recovery_result.lock().unwrap() = res;
            Arc::new(mock)
        }

        fn with_recover_result(res: Result<(), BackendError>) -> Arc<Self> {
            let mock = Self::new();
            *mock.recover_result.lock().unwrap() = res;
            Arc::new(mock)
        }

        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }

        fn captured_secrets(&self) -> Vec<String> {
            self.captured_secrets.lock().unwrap().clone()
        }
    }

    impl VaultBackend for MockBackend {
        fn lock_status(&self) -> Result<LockState, BackendError> {
            Ok(LockState::Locked)
        }

        fn unlock_password(&self, password: &str) -> Result<(), BackendError> {
            self.calls.lock().unwrap().push("unlock_password".into());
            self.captured_secrets
                .lock()
                .unwrap()
                .push(password.to_owned());
            self.unlock_password_result.lock().unwrap().clone()
        }

        fn unlock_recovery_key(&self, recovery_key: &str) -> Result<(), BackendError> {
            self.calls
                .lock()
                .unwrap()
                .push("unlock_recovery_key".into());
            self.captured_secrets
                .lock()
                .unwrap()
                .push(recovery_key.to_owned());
            self.unlock_recovery_result.lock().unwrap().clone()
        }

        fn recover_and_sync(
            &self,
            recovery_secret: &str,
            new_system_password: &str,
        ) -> Result<(), BackendError> {
            self.calls.lock().unwrap().push("recover_and_sync".into());
            let mut secrets = self.captured_secrets.lock().unwrap();
            secrets.push(recovery_secret.to_owned());
            secrets.push(new_system_password.to_owned());
            self.recover_result.lock().unwrap().clone()
        }
    }

    fn input() -> Input {
        Input::new((460.0, 340.0), 1.0 / 60.0)
    }

    fn run_frame(ui_ctx: &mut Ui, state: &mut PrompterState, input: &Input) {
        ui_ctx.frame(input, |frame| ui::build(state, frame, input));
    }

    fn wait_until_idle(ui_ctx: &mut Ui, state: &mut PrompterState) {
        let deadline = Instant::now() + Duration::from_secs(2);
        while state.busy && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
            run_frame(ui_ctx, state, &input());
        }
        assert!(!state.busy, "worker did not finish in time");
    }

    #[test]
    fn empty_password_fails_but_whitespace_in_passwords_is_preserved() {
        let mut ui_ctx = Ui::headless().expect("headless ui");
        let backend = Arc::new(MockBackend::new());
        let mut state = PrompterState::new(backend.clone(), PromptMode::UnlockPassword);
        assert_eq!(state.banner, None);
        assert!(!state.can_submit());

        state.submit();
        assert_eq!(
            state.banner.as_ref().map(|b| (b.tone, b.message.as_str())),
            Some((BannerTone::Error, "Password cannot be empty."))
        );
        assert!(backend.calls().is_empty());

        // Leading/trailing whitespace is valid in master passwords and must NOT be stripped.
        state.primary_secret = TextBuf::new(256, "  spaced pass  ");
        assert!(state.can_submit());
        state.submit();
        wait_until_idle(&mut ui_ctx, &mut state);
        assert!(state.should_close);
        assert_eq!(backend.captured_secrets(), vec!["  spaced pass  "]);

        // Recovery keys trim accidental copy-paste whitespace and reject whitespace-only input.
        let rk_backend = Arc::new(MockBackend::new());
        let mut rk_state = PrompterState::new(rk_backend.clone(), PromptMode::UnlockRecoveryKey);
        rk_state.primary_secret = TextBuf::new(256, "   ");
        assert!(!rk_state.can_submit());
        rk_state.submit();
        assert_eq!(
            rk_state.banner.as_ref().map(|b| b.message.as_str()),
            Some("Recovery key cannot be empty.")
        );
        assert!(rk_backend.calls().is_empty());

        rk_state.primary_secret = TextBuf::new(256, "  SIGIL-XXXX-YYYY  ");
        assert!(rk_state.can_submit());
        rk_state.submit();
        wait_until_idle(&mut ui_ctx, &mut rk_state);
        assert_eq!(rk_backend.captured_secrets(), vec!["SIGIL-XXXX-YYYY"]);

        // Desync recovery preserves exact whitespace on both old and new passwords.
        let rec_backend = Arc::new(MockBackend::new());
        let mut rec_state = PrompterState::new(rec_backend.clone(), PromptMode::RecoverDesync);
        rec_state.primary_secret = TextBuf::new(256, " old pass ");
        rec_state.new_password = TextBuf::new(256, " new pass ");
        rec_state.submit();
        wait_until_idle(&mut ui_ctx, &mut rec_state);
        assert_eq!(
            rec_backend.captured_secrets(),
            vec![" old pass ", " new pass "]
        );
    }

    fn assert_clean_frame_stats(ui_ctx: &Ui) {
        let stats = ui_ctx.stats();
        assert_eq!(stats.duplicate_count, 0);
        assert!(stats.overflow.is_empty());
    }

    #[test]
    fn headless_frames_register_icons_and_render_all_modes() {
        let mut ui_ctx = Ui::headless().expect("headless ui");
        let backend = Arc::new(MockBackend::new());
        let mut state = PrompterState::new(backend, PromptMode::UnlockPassword);
        state.icons = PrompterIcons::register(&mut ui_ctx);
        assert!(!state.icons.shield_lock.is_none());
        assert!(!state.icons.lock.is_none());
        assert!(!state.icons.key.is_none());
        assert!(!state.icons.eye.is_none());
        assert!(!state.icons.eye_off.is_none());
        assert!(!state.icons.alert.is_none());

        // Password mode auto-focuses primary field on first frame.
        assert_eq!(state.focus_request, Some(FIELD_PRIMARY_SECRET));
        run_frame(&mut ui_ctx, &mut state, &input());
        assert_eq!(state.focus_request, None);
        assert_clean_frame_stats(&ui_ctx);

        // Switch to recovery key mode.
        state.set_mode(PromptMode::UnlockRecoveryKey);
        assert_eq!(state.focus_request, Some(FIELD_PRIMARY_SECRET));
        run_frame(&mut ui_ctx, &mut state, &input());
        assert_eq!(state.focus_request, None);
        assert_clean_frame_stats(&ui_ctx);

        // Switch to desync recovery mode.
        state.set_mode(PromptMode::RecoverDesync);
        assert_eq!(
            state.banner.as_ref().map(|b| b.tone),
            Some(BannerTone::Warning)
        );
        run_frame(&mut ui_ctx, &mut state, &input());
        assert_eq!(state.pending_announcement, None);
        assert_clean_frame_stats(&ui_ctx);

        state.icons.unregister(&mut ui_ctx);
        assert!(state.icons.shield_lock.is_none());
        assert!(state.icons.lock.is_none());
        assert!(state.icons.key.is_none());
        assert!(state.icons.eye.is_none());
        assert!(state.icons.eye_off.is_none());
        assert!(state.icons.alert.is_none());
    }

    #[test]
    fn switching_modes_wipes_typed_secrets() {
        let backend = Arc::new(MockBackend::new());
        let mut state = PrompterState::new(backend, PromptMode::UnlockPassword);
        state.primary_secret.set("super-secret");
        state.reveal_primary = true;

        state.set_mode(PromptMode::UnlockRecoveryKey);
        assert_eq!(state.primary_secret.as_str(), "");
        assert!(!state.reveal_primary);
    }

    #[test]
    fn password_unlock_success_wipes_buffer_and_closes() {
        let mut ui_ctx = Ui::headless().expect("headless ui");
        let backend = MockBackend::with_password_result(Ok(()));
        let mut state = PrompterState::new(backend.clone(), PromptMode::UnlockPassword);
        state.primary_secret.set("correct-password");

        state.submit();
        assert_eq!(state.primary_secret.as_str(), "");
        assert!(state.busy);

        wait_until_idle(&mut ui_ctx, &mut state);
        assert!(state.should_close);
        assert_eq!(backend.calls(), vec!["unlock_password"]);
    }

    #[test]
    fn incorrect_password_shows_error_shakes_and_refocuses() {
        let mut ui_ctx = Ui::headless().expect("headless ui");
        let backend = MockBackend::with_password_result(Err(BackendError::IncorrectCredentials));
        let mut state = PrompterState::new(backend, PromptMode::UnlockPassword);
        state.primary_secret.set("wrong");

        state.submit();
        wait_until_idle(&mut ui_ctx, &mut state);

        assert!(!state.should_close);
        assert_eq!(state.failed_attempts, 1);
        assert_eq!(
            state.banner.as_ref().map(|b| (b.tone, b.message.as_str())),
            Some((BannerTone::Error, "Incorrect password. Please try again."))
        );

        // Second failure surfaces helpful Caps Lock / Recovery Key hint.
        state.primary_secret.set("still-wrong");
        state.submit();
        wait_until_idle(&mut ui_ctx, &mut state);
        assert_eq!(state.failed_attempts, 2);
        assert!(state
            .banner
            .as_ref()
            .unwrap()
            .message
            .contains("Recovery Key"));
    }

    #[test]
    fn desynced_unlock_transitions_into_recovery_mode() {
        let mut ui_ctx = Ui::headless().expect("headless ui");
        let backend = MockBackend::with_password_result(Err(BackendError::Desynced));
        let mut state = PrompterState::new(backend, PromptMode::UnlockPassword);
        state.primary_secret.set("my-password");

        state.submit();
        wait_until_idle(&mut ui_ctx, &mut state);

        assert_eq!(state.mode, PromptMode::RecoverDesync);
        assert_eq!(
            state.banner.as_ref().map(|b| b.tone),
            Some(BannerTone::Warning)
        );
    }

    #[test]
    fn recovery_key_and_desync_recovery_actions_dispatch_correctly() {
        let mut ui_ctx = Ui::headless().expect("headless ui");

        let rk_backend = MockBackend::with_recovery_key_result(Ok(()));
        let mut rk_state = PrompterState::new(rk_backend.clone(), PromptMode::UnlockRecoveryKey);
        rk_state.primary_secret.set("SIGIL-XXXX-YYYY");
        rk_state.submit();
        wait_until_idle(&mut ui_ctx, &mut rk_state);
        assert!(rk_state.should_close);
        assert_eq!(rk_backend.calls(), vec!["unlock_recovery_key"]);

        let rec_backend = MockBackend::with_recover_result(Ok(()));
        let mut rec_state = PrompterState::new(rec_backend.clone(), PromptMode::RecoverDesync);
        rec_state.primary_secret.set("old-password");
        // Missing new password fails validation and focuses second field.
        rec_state.submit();
        assert!(!rec_state.busy);
        assert_eq!(rec_state.focus_request, Some(FIELD_NEW_PASSWORD));

        rec_state.new_password.set("new-system-password");
        rec_state.submit();
        assert_eq!(rec_state.primary_secret.as_str(), "");
        assert_eq!(rec_state.new_password.as_str(), "");
        wait_until_idle(&mut ui_ctx, &mut rec_state);
        assert!(rec_state.should_close);
        assert_eq!(rec_backend.calls(), vec!["recover_and_sync"]);
    }

    #[test]
    fn return_and_escape_keys_behave_correctly() {
        let mut ui_ctx = Ui::headless().expect("headless ui");
        let backend = Arc::new(MockBackend::new());
        let mut state = PrompterState::new(backend, PromptMode::UnlockPassword);
        run_frame(&mut ui_ctx, &mut state, &input());

        // Key release is ignored.
        let mut released = input();
        released.push_key(key::RETURN, false, false);
        run_frame(&mut ui_ctx, &mut state, &released);
        assert_eq!(state.banner, None);

        // Return press submits empty input and produces validation error.
        let mut enter = input();
        enter.push_key(key::RETURN, true, false);
        run_frame(&mut ui_ctx, &mut state, &enter);
        assert_eq!(
            state.banner.as_ref().map(|b| b.message.as_str()),
            Some("Password cannot be empty.")
        );
        assert_eq!(state.pending_announcement, None);

        // Escape closes without submitting.
        let mut escape = input();
        escape.push_key(key::ESCAPE, true, false);
        run_frame(&mut ui_ctx, &mut state, &escape);
        assert!(state.should_close);
    }

    #[test]
    fn reduced_motion_snaps_shake_spring_to_zero() {
        let backend = Arc::new(MockBackend::new());
        let mut state = PrompterState::new(backend, PromptMode::UnlockPassword);
        state.trigger_shake();
        let anim = state.tick(1.0 / 60.0, true);
        assert!(!anim);
        assert_eq!(state.shake_offset_px(), 0.0);
    }
}
