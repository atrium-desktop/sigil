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
        // NOTE: Do NOT call `mlockall(MCL_CURRENT | MCL_FUTURE)` here.
        // `sigil-prompter` is a Vulkan/Wayland/FreeType GUI process whose
        // virtual mappings (GPU buffers, glyph atlases, font files, glibc
        // arenas) easily exceed default `RLIMIT_MEMLOCK`. With `MCL_FUTURE`
        // active, Linux fails subsequent `mmap()` calls with `EAGAIN`,
        // breaking font loading and crashing the renderer (`Platform(1)` /
        // SIGSEGV). Sensitive input buffers are zeroized on drop, and the
        // master key itself lives inside the headless `sigil` daemon's
        // `LockedKeyBox`.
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
    let event_state = Rc::clone(&state);
    let start_state = Rc::clone(&state);
    let stop_state = Rc::clone(&state);

    let config = Config::new("Unlock Sigil Vault")?
        .app_id("org.sigil.Prompter")?
        .size(init_w, init_h)
        .devtools(DevtoolsMode::Env);

    Application::builder(config)
        .on_event(move |ev| ui::handle_window_event(&mut event_state.borrow_mut(), ev))
        .on_start(move |host| {
            window::window_set_min_size(bounds.min.0, bounds.min.1);
            window::window_set_max_size(bounds.max.0, bounds.max.1);
            let mut ui_ctx = host.ui();
            #[cfg(debug_assertions)]
            ui_ctx.set_panic_on_duplicate_id(true);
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
    use optics_app::ui::{key, A11yRole, TextBuf};
    use optics_app::{HeadlessApp, HeadlessConfig, Input, Ui};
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

    fn headless_ui() -> Ui {
        let mut ui_ctx = Ui::headless().expect("headless ui");
        ui_ctx.set_panic_on_duplicate_id(true);
        ui_ctx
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
        let mut ui_ctx = headless_ui();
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
        let mut ui_ctx = headless_ui();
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
        let mut ui_ctx = headless_ui();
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
        let mut ui_ctx = headless_ui();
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
        let mut ui_ctx = headless_ui();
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
        let mut ui_ctx = headless_ui();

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
    fn return_key_fallback_submits_on_press_only() {
        let mut ui_ctx = headless_ui();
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

    fn start_headless_prompter_with_motion(
        backend: Arc<dyn VaultBackend>,
        initial_mode: PromptMode,
        reduced_motion: bool,
    ) -> (HeadlessApp<'static>, Rc<RefCell<PrompterState>>) {
        let bounds = initial_mode.window_bounds();
        let (init_w, init_h) = bounds.initial;
        let state = Rc::new(RefCell::new(PrompterState::new(backend, initial_mode)));
        let event_state = Rc::clone(&state);
        let start_state = Rc::clone(&state);
        let stop_state = Rc::clone(&state);
        let build_state = Rc::clone(&state);

        let config = Config::new("Unlock Sigil Vault")
            .expect("valid title")
            .app_id("org.sigil.Prompter.Test")
            .expect("valid app_id")
            .size(init_w, init_h);

        let app = HeadlessApp::builder(config, HeadlessConfig::cpu())
            .on_event(move |ev| ui::handle_window_event(&mut event_state.borrow_mut(), ev))
            .on_start(move |host| {
                let mut ui_ctx = host.ui();
                ui_ctx.set_panic_on_duplicate_id(true);
                ui_ctx.set_reduced_motion(reduced_motion);
                start_state.borrow_mut().icons = PrompterIcons::register(&mut ui_ctx);
                true
            })
            .on_stop(move |host| {
                let mut ui_ctx = host.ui();
                stop_state.borrow_mut().icons.unregister(&mut ui_ctx);
            })
            .start(move |frame, input| {
                ui::build(&mut build_state.borrow_mut(), frame, input);
            })
            .expect("start headless prompter");

        (app, state)
    }

    fn start_headless_prompter(
        backend: Arc<dyn VaultBackend>,
        initial_mode: PromptMode,
    ) -> (HeadlessApp<'static>, Rc<RefCell<PrompterState>>) {
        start_headless_prompter_with_motion(backend, initial_mode, false)
    }

    fn step_until_idle(app: &mut HeadlessApp<'_>, state: &Rc<RefCell<PrompterState>>) {
        let deadline = Instant::now() + Duration::from_secs(2);
        while state.borrow().busy && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
            app.step(1.0 / 60.0).expect("step headless app");
        }
        assert!(!state.borrow().busy, "worker did not finish in time");
        // Step one more frame so UI observes the worker outcome and calls Application::quit().
        app.step(1.0 / 60.0).expect("step after worker completion");
    }

    #[test]
    fn headless_app_semantic_unlock_flow_renders_and_quits_on_success() {
        let backend = MockBackend::with_password_result(Ok(()));
        let (mut app, state) = start_headless_prompter(backend.clone(), PromptMode::UnlockPassword);

        assert!(app.last_presented());
        assert!(!app.is_closed());
        assert!(!state.borrow().icons.shield_lock.is_none());

        let pixels = app.read_pixels().expect("read headless pixels");
        assert!(!pixels.is_empty());

        app.type_into_role(A11yRole::TextField, "my-secret-pass")
            .expect("type password into text field");
        assert_eq!(state.borrow().primary_secret.as_str(), "my-secret-pass");

        app.click(A11yRole::Button, "Unlock")
            .expect("click Unlock button");
        step_until_idle(&mut app, &state);

        assert!(state.borrow().should_close);
        assert!(app.is_closed());
        assert_eq!(backend.calls(), vec!["unlock_password"]);
        assert_eq!(backend.captured_secrets(), vec!["my-secret-pass"]);

        drop(app);
        assert!(state.borrow().icons.shield_lock.is_none());
    }

    #[test]
    fn headless_app_cancel_button_quits_without_calling_backend() {
        let backend = Arc::new(MockBackend::new());
        let (mut app, state) = start_headless_prompter(backend.clone(), PromptMode::UnlockPassword);

        app.click(A11yRole::Button, "Cancel")
            .expect("click Cancel button");

        assert!(state.borrow().should_close);
        assert!(app.is_closed());
        assert!(backend.calls().is_empty());
    }

    #[test]
    fn headless_app_wrong_password_shows_error_banner_and_stays_open() {
        let backend = MockBackend::with_password_result(Err(BackendError::IncorrectCredentials));
        let (mut app, state) = start_headless_prompter(backend.clone(), PromptMode::UnlockPassword);

        let before = app.read_pixels().expect("pixels before submit");
        app.type_into_role(A11yRole::TextField, "wrong-pass")
            .expect("type wrong password");
        app.click(A11yRole::Button, "Unlock")
            .expect("click Unlock button");
        step_until_idle(&mut app, &state);

        assert!(!app.is_closed());
        assert_eq!(state.borrow().failed_attempts, 1);
        app.find(A11yRole::Label, "Incorrect password. Please try again.")
            .expect("error banner label must appear in accessibility tree");

        let after = app.read_pixels().expect("pixels after error");
        assert_ne!(
            before, after,
            "error banner must visibly change rendered pixels"
        );
    }

    #[test]
    fn headless_app_escape_key_quits_without_calling_backend() {
        let backend = Arc::new(MockBackend::new());
        let (mut app, state) = start_headless_prompter(backend.clone(), PromptMode::UnlockPassword);

        // Focus the text field and type partial input to verify pre-fold
        // `on_event` interception claims bare Escape even while a field has focus.
        app.type_into_role(A11yRole::TextField, "partial-pass")
            .expect("type partial password");

        // Modified Escape chords must not cancel the dialog.
        app.press_key(key::ESCAPE, window::sys::OPTICS_WINDOW_MOD_CTRL)
            .expect("press Ctrl+Escape");
        assert!(!state.borrow().should_close);
        assert!(!app.is_closed());

        app.press_key(key::ESCAPE, 0).expect("press Escape");

        assert!(state.borrow().should_close);
        assert!(app.is_closed());
        assert!(backend.calls().is_empty());
    }

    #[test]
    fn headless_app_recovery_key_tab_switches_mode_and_trims_submission() {
        let backend = MockBackend::with_recovery_key_result(Ok(()));
        let (mut app, state) = start_headless_prompter(backend.clone(), PromptMode::UnlockPassword);

        app.click(A11yRole::Button, "Recovery Key")
            .expect("click Recovery Key tab");
        assert_eq!(state.borrow().mode, PromptMode::UnlockRecoveryKey);
        app.step(1.0 / 60.0).expect("step after mode switch");
        app.find(A11yRole::Label, "Unlock with Recovery Key")
            .expect("recovery key header must render");

        app.type_into_role(A11yRole::TextField, "  SIGIL-ABCD-EFGH  ")
            .expect("type recovery key");
        app.click(A11yRole::Button, "Unlock").expect("click Unlock");
        step_until_idle(&mut app, &state);

        assert!(app.is_closed());
        assert_eq!(backend.calls(), vec!["unlock_recovery_key"]);
        assert_eq!(backend.captured_secrets(), vec!["SIGIL-ABCD-EFGH"]);
    }

    #[test]
    fn headless_app_desync_transitions_renders_badge_and_completes_recovery() {
        let backend = MockBackend::with_password_result(Err(BackendError::Desynced));
        let (mut app, state) = start_headless_prompter(backend.clone(), PromptMode::UnlockPassword);

        app.type_into_role(A11yRole::TextField, "old-pass")
            .expect("type old password");
        app.click(A11yRole::Button, "Unlock").expect("click Unlock");
        step_until_idle(&mut app, &state);

        assert!(!app.is_closed());
        assert_eq!(state.borrow().mode, PromptMode::RecoverDesync);
        app.find(A11yRole::Label, "Desynced")
            .expect("native Desynced badge must appear in accessibility tree");
        app.find(A11yRole::Button, "Recover & Unlock")
            .expect("recovery submit button must appear");

        // Populate both fields and submit recovery.
        let fields: Vec<_> = app
            .accessibility_nodes()
            .into_iter()
            .filter(|n| n.role == A11yRole::TextField)
            .collect();
        assert_eq!(
            fields.len(),
            2,
            "desync recovery must render two secret fields"
        );

        let (x0, y0) = (
            fields[0].bounds.x + fields[0].bounds.w * 0.5,
            fields[0].bounds.y + fields[0].bounds.h * 0.5,
        );
        app.click_at(x0, y0).expect("focus previous secret field");
        app.type_text("old-pass").expect("type previous secret");

        let (x1, y1) = (
            fields[1].bounds.x + fields[1].bounds.w * 0.5,
            fields[1].bounds.y + fields[1].bounds.h * 0.5,
        );
        app.click_at(x1, y1).expect("focus new password field");
        app.type_text("new-system-pass")
            .expect("type new system password");

        app.click(A11yRole::Button, "Recover & Unlock")
            .expect("click Recover & Unlock");
        step_until_idle(&mut app, &state);

        assert!(app.is_closed());
        assert_eq!(backend.calls(), vec!["unlock_password", "recover_and_sync"]);
        assert_eq!(
            backend.captured_secrets(),
            vec!["old-pass", "old-pass", "new-system-pass"]
        );
    }

    #[test]
    fn headless_app_respects_frame_reduced_motion_flag() {
        let backend = MockBackend::with_password_result(Err(BackendError::IncorrectCredentials));
        let (mut app, state) =
            start_headless_prompter_with_motion(backend, PromptMode::UnlockPassword, true);

        app.type_into_role(A11yRole::TextField, "wrong")
            .expect("type wrong password");
        app.click(A11yRole::Button, "Unlock").expect("click Unlock");
        step_until_idle(&mut app, &state);

        assert_eq!(state.borrow().failed_attempts, 1);
        assert_eq!(
            state.borrow().shake_offset_px(),
            0.0,
            "Frame::reduced_motion() must snap shake spring to zero"
        );
    }
}
