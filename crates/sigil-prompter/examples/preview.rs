//! Standalone UI preview & visual acceptance harness for `sigil-prompter`.
//!
//! Strictly for UI testing, visual verification, and acceptance:
//! - Never connects to a live Sigil daemon or inspects real vault lock state.
//! - Always opens the window regardless of whether the system vault is unlocked.
//! - Simulates unlock/recovery outcomes and latency, and supports automated
//!   frame capture via `OPTICS_WINDOW_CAPTURE=/path/to/out.ppm --auto-close-frames 3`.
//!
//! Examples:
//!   cargo run -p sigil-prompter --example preview
//!   cargo run -p sigil-prompter --example preview -- --mode desync --theme dark
//!   cargo run -p sigil-prompter --example preview -- --mode password --error
//!   OPTICS_DEVTOOLS=1 cargo run -p sigil-prompter --example preview

use clap::{Parser, ValueEnum};
use optics_app::ui::Theme;
use optics_app::{window, Application, Config, DevtoolsMode};
use sigil_prompter::backend::{BackendError, VaultBackend};
use sigil_prompter::icons::PrompterIcons;
use sigil_prompter::state::{BannerTone, PromptMode, PrompterState};
use sigil_prompter::ui;
use sigil_types::LockState;
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ModeArg {
    Password,
    RecoveryKey,
    Desync,
}

impl From<ModeArg> for PromptMode {
    fn from(value: ModeArg) -> Self {
        match value {
            ModeArg::Password => PromptMode::UnlockPassword,
            ModeArg::RecoveryKey => PromptMode::UnlockRecoveryKey,
            ModeArg::Desync => PromptMode::RecoverDesync,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum OutcomeArg {
    /// Unlock / recovery succeeds and closes the dialog.
    Ok,
    /// Simulates wrong password / invalid recovery key (shows error + shake).
    Wrong,
    /// Simulates a desynchronized vault (transitions into recovery mode).
    Desync,
    /// Simulates unreachable daemon error.
    Unavailable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum ThemeArg {
    System,
    Dark,
    Light,
}

#[derive(Parser, Debug)]
#[command(
    name = "sigil-prompter-preview",
    about = "Standalone UI preview & acceptance harness for sigil-prompter (mock backend)"
)]
struct Cli {
    /// Initial dialog mode to display.
    #[arg(long, value_enum, default_value_t = ModeArg::Password)]
    mode: ModeArg,

    /// Simulated backend outcome when submitting.
    #[arg(long, value_enum, default_value_t = OutcomeArg::Wrong)]
    outcome: OutcomeArg,

    /// Simulated Argon2id verification delay in milliseconds.
    #[arg(long, default_value_t = 450)]
    delay_ms: u64,

    /// Start with an inline error banner already visible.
    #[arg(long)]
    error: bool,

    /// Hold the dialog in the busy verifying state for visual inspection.
    #[arg(long)]
    busy: bool,

    /// Color theme override (defaults to system preference).
    #[arg(long, value_enum, default_value_t = ThemeArg::System)]
    theme: ThemeArg,

    /// Automatically close after rendering N frames (for OPTICS_WINDOW_CAPTURE).
    #[arg(long)]
    auto_close_frames: Option<u32>,
}

struct PreviewBackend {
    outcome: OutcomeArg,
    delay: Duration,
}

impl PreviewBackend {
    fn result(&self) -> Result<(), BackendError> {
        if !self.delay.is_zero() {
            std::thread::sleep(self.delay);
        }
        match self.outcome {
            OutcomeArg::Ok => Ok(()),
            OutcomeArg::Wrong => Err(BackendError::IncorrectCredentials),
            OutcomeArg::Desync => Err(BackendError::Desynced),
            OutcomeArg::Unavailable => Err(BackendError::DaemonUnavailable),
        }
    }
}

impl VaultBackend for PreviewBackend {
    fn lock_status(&self) -> Result<LockState, BackendError> {
        Ok(LockState::Locked)
    }

    fn unlock_password(&self, _password: &str) -> Result<(), BackendError> {
        self.result()
    }

    fn unlock_recovery_key(&self, _recovery_key: &str) -> Result<(), BackendError> {
        self.result()
    }

    fn recover_and_sync(
        &self,
        _recovery_secret: &str,
        _new_system_password: &str,
    ) -> Result<(), BackendError> {
        self.result()
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    let initial_mode: PromptMode = cli.mode.into();

    let backend: Arc<dyn VaultBackend> = Arc::new(PreviewBackend {
        outcome: cli.outcome,
        delay: Duration::from_millis(cli.delay_ms),
    });

    let mut initial_state = PrompterState::new(backend, initial_mode);
    if cli.error {
        let msg = match initial_mode {
            PromptMode::UnlockPassword => "Incorrect password. Please try again.",
            PromptMode::UnlockRecoveryKey => "Invalid recovery key. Please verify and try again.",
            PromptMode::RecoverDesync => {
                "Verification failed. Check your previous password or recovery key."
            }
        };
        initial_state.set_banner(BannerTone::Error, msg);
    }
    if cli.busy {
        initial_state.busy = true;
        initial_state.busy_elapsed = 0.55;
    }

    let bounds = initial_mode.window_bounds();
    let (init_w, init_h) = bounds.initial;

    let state = Rc::new(RefCell::new(initial_state));
    let event_state = Rc::clone(&state);
    let start_state = Rc::clone(&state);
    let stop_state = Rc::clone(&state);
    let auto_close = cli.auto_close_frames;
    let mut rendered_frames: u32 = 0;

    let mut config = Config::new("Unlock Sigil Vault (Preview)")?
        .app_id("org.sigil.Prompter.Preview")?
        .size(init_w, init_h)
        .devtools(DevtoolsMode::Env);
    if cli.theme == ThemeArg::Dark {
        config = config.force_dark();
    }
    let force_light = cli.theme == ThemeArg::Light;

    Application::builder(config)
        .on_event(move |ev| ui::handle_window_event(&mut event_state.borrow_mut(), ev))
        .on_start(move |host| {
            window::window_set_min_size(bounds.min.0, bounds.min.1);
            window::window_set_max_size(bounds.max.0, bounds.max.1);
            let mut ui_ctx = host.ui();
            #[cfg(debug_assertions)]
            ui_ctx.set_panic_on_duplicate_id(true);
            if force_light {
                ui_ctx.set_theme(Theme::light());
            }
            start_state.borrow_mut().icons = PrompterIcons::register(&mut ui_ctx);
            true
        })
        .on_stop(move |host| {
            let mut ui_ctx = host.ui();
            stop_state.borrow_mut().icons.unregister(&mut ui_ctx);
        })
        .run(move |frame, input| {
            if force_light {
                frame.set_theme(Theme::light());
            }
            ui::build(&mut state.borrow_mut(), frame, input);
            if let Some(limit) = auto_close {
                rendered_frames = rendered_frames.saturating_add(1);
                if rendered_frames >= limit {
                    Application::quit();
                } else {
                    Application::request_frame();
                }
            }
        })?;

    Ok(())
}
