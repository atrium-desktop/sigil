//! Prompter state machine, validation, secret hygiene, and motion state.

use crate::backend::{
    spawn_action, BackendError, SecretPayload, VaultAction, VaultBackend, VaultOutcome,
};
use crate::icons::PrompterIcons;
use optics_app::ui::motion::{dt_clamp, ease_in_out_cubic, Spring, SpringParams};
use optics_app::ui::TextBuf;
use std::sync::atomic::{compiler_fence, Ordering};
use std::sync::{mpsc, Arc};

/// Stable widget ID for the primary secret input field.
pub const FIELD_PRIMARY_SECRET: &str = "sigil-primary-secret";
/// Stable widget ID for the current system password field in desync recovery mode.
pub const FIELD_NEW_PASSWORD: &str = "sigil-new-password";

/// Active interaction mode of the prompter dialog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromptMode {
    /// Standard master password unlock (Slot 0).
    UnlockPassword,
    /// Emergency recovery key unlock (Slot 1).
    UnlockRecoveryKey,
    /// Self-healing re-synchronization after an out-of-band password reset.
    RecoverDesync,
}

impl PromptMode {
    pub fn is_recovery(self) -> bool {
        matches!(self, Self::RecoverDesync)
    }

    /// Index into the two-tab unlock switcher (`0 = Password`, `1 = Recovery Key`).
    pub fn unlock_tab_index(self) -> usize {
        match self {
            Self::UnlockRecoveryKey => 1,
            Self::UnlockPassword | Self::RecoverDesync => 0,
        }
    }

    /// Recommended logical window geometry `(initial, min, max)` for this mode.
    pub fn window_bounds(self) -> WindowBounds {
        if self.is_recovery() {
            WindowBounds {
                initial: (420, 385),
                min: (400, 360),
                max: (460, 420),
            }
        } else {
            WindowBounds {
                initial: (400, 320),
                min: (380, 300),
                max: (440, 360),
            }
        }
    }
}

/// Logical pixel window size constraints for a prompter mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WindowBounds {
    pub initial: (i32, i32),
    pub min: (i32, i32),
    pub max: (i32, i32),
}

/// Visual severity for the inline feedback banner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BannerTone {
    Error,
    Warning,
}

/// Inline status/error message shown inside the dialog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Banner {
    pub tone: BannerTone,
    pub message: String,
}

/// Complete UI and interaction state for `sigil-prompter`.
pub struct PrompterState {
    backend: Arc<dyn VaultBackend>,
    pub mode: PromptMode,
    pub primary_secret: TextBuf,
    pub new_password: TextBuf,
    pub reveal_primary: bool,
    pub reveal_new_password: bool,
    pub banner: Option<Banner>,
    pub pending_announcement: Option<String>,
    pub busy: bool,
    pub busy_elapsed: f32,
    pub failed_attempts: u32,
    pub focus_request: Option<&'static str>,
    pub shake_spring: Spring,
    pub icons: PrompterIcons,
    pub should_close: bool,
    pub applied_recovery_bounds: Option<bool>,
    pending_rx: Option<mpsc::Receiver<VaultOutcome>>,
}

const SHAKE_PARAMS: SpringParams = SpringParams::new(920.0, 0.32);

/// Overwrite a `TextBuf` and prevent the compiler from eliding the clear.
pub fn wipe_textbuf(buf: &mut TextBuf) {
    buf.set("");
    std::hint::black_box(buf.as_str().as_ptr());
    compiler_fence(Ordering::SeqCst);
}

impl PrompterState {
    pub fn new(backend: Arc<dyn VaultBackend>, initial_mode: PromptMode) -> Self {
        let mut state = Self {
            backend,
            mode: initial_mode,
            primary_secret: TextBuf::new(256, ""),
            new_password: TextBuf::new(256, ""),
            reveal_primary: false,
            reveal_new_password: false,
            banner: None,
            pending_announcement: None,
            busy: false,
            busy_elapsed: 0.0,
            failed_attempts: 0,
            focus_request: Some(FIELD_PRIMARY_SECRET),
            shake_spring: Spring::new(0.0),
            icons: PrompterIcons::default(),
            should_close: false,
            applied_recovery_bounds: None,
            pending_rx: None,
        };
        if initial_mode == PromptMode::RecoverDesync {
            state.set_banner(
                BannerTone::Warning,
                "System password changed out of band. Enter your previous secret and current password to re-sync.",
            );
        }
        state
    }

    /// Set the inline feedback banner and queue an assistive announcement.
    pub fn set_banner(&mut self, tone: BannerTone, msg: impl Into<String>) {
        let msg = msg.into();
        self.pending_announcement = Some(msg.clone());
        self.banner = Some(Banner { tone, message: msg });
    }

    /// Clear error banners when the user starts correcting their input.
    /// Warning banners (such as the desync explanation) stay visible until resolved.
    pub fn clear_error_banner(&mut self) {
        if matches!(
            self.banner.as_ref().map(|b| b.tone),
            Some(BannerTone::Error)
        ) {
            self.banner = None;
        }
    }

    /// Switch mode cleanly, wiping any typed secrets and focusing the primary input.
    pub fn set_mode(&mut self, mode: PromptMode) {
        if self.mode == mode || self.busy {
            return;
        }
        self.mode = mode;
        wipe_textbuf(&mut self.primary_secret);
        wipe_textbuf(&mut self.new_password);
        self.reveal_primary = false;
        self.reveal_new_password = false;
        self.focus_request = Some(FIELD_PRIMARY_SECRET);
        if mode == PromptMode::RecoverDesync {
            self.set_banner(
                BannerTone::Warning,
                "System password changed out of band. Enter your previous secret and current password to re-sync.",
            );
        } else {
            self.banner = None;
        }
    }

    /// Trigger a tactile horizontal shake impulse (ignored under reduced motion).
    pub fn trigger_shake(&mut self) {
        self.shake_spring.velocity = 260.0;
    }

    /// Whether the submit button should be enabled right now.
    pub fn can_submit(&self) -> bool {
        if self.busy {
            return false;
        }
        match self.mode {
            // Passwords may legitimately contain leading/trailing whitespace.
            PromptMode::UnlockPassword => !self.primary_secret.as_str().is_empty(),
            PromptMode::UnlockRecoveryKey => !self.primary_secret.as_str().trim().is_empty(),
            PromptMode::RecoverDesync => {
                !self.primary_secret.as_str().is_empty() && !self.new_password.as_str().is_empty()
            }
        }
    }

    /// Advance animation springs and poll any in-flight IPC worker.
    /// Returns `true` while an animation or busy pulse needs another frame.
    pub fn tick(&mut self, dt_seconds: f32, reduced_motion: bool) -> bool {
        self.poll_pending();

        let dt = dt_clamp(dt_seconds);
        self.shake_spring
            .advance(0.0, SHAKE_PARAMS, dt, reduced_motion);

        let shaking = !self.shake_spring.settled(0.0, 0.2, 1.0);
        if self.busy {
            self.busy_elapsed += dt;
        }
        shaking || self.busy
    }

    /// Current horizontal shake offset in logical pixels.
    pub fn shake_offset_px(&self) -> f32 {
        self.shake_spring.value.clamp(-10.0, 10.0)
    }

    /// Normalized `[0, 1]` progress sweep for the busy indicator bar.
    pub fn busy_progress(&self) -> f32 {
        // Smooth ping-pong sweep at ~0.85 cycles/sec.
        let phase = (self.busy_elapsed * 1.4) % 2.0;
        let t = if phase <= 1.0 { phase } else { 2.0 - phase };
        ease_in_out_cubic(t)
    }

    /// Validate fields and dispatch the unlock or recovery action asynchronously.
    pub fn submit(&mut self) {
        if self.busy {
            return;
        }

        let primary_raw = self.primary_secret.as_str();
        // Trim whitespace only for copy-pasted recovery keys; preserve exact
        // password bytes so leading/trailing spaces are never silently stripped.
        let primary = match self.mode {
            PromptMode::UnlockRecoveryKey => primary_raw.trim(),
            PromptMode::UnlockPassword | PromptMode::RecoverDesync => primary_raw.as_ref(),
        };
        if primary.is_empty() {
            let msg = match self.mode {
                PromptMode::UnlockPassword => "Password cannot be empty.",
                PromptMode::UnlockRecoveryKey => "Recovery key cannot be empty.",
                PromptMode::RecoverDesync => "Enter your previous password or recovery key.",
            };
            self.set_banner(BannerTone::Error, msg);
            self.trigger_shake();
            self.focus_request = Some(FIELD_PRIMARY_SECRET);
            return;
        }

        let action = match self.mode {
            PromptMode::UnlockPassword => VaultAction::UnlockPassword(SecretPayload::new(primary)),
            PromptMode::UnlockRecoveryKey => {
                VaultAction::UnlockRecoveryKey(SecretPayload::new(primary))
            }
            PromptMode::RecoverDesync => {
                let new_pwd_raw = self.new_password.as_str();
                let new_pwd = new_pwd_raw.as_ref();
                if new_pwd.is_empty() {
                    self.set_banner(
                        BannerTone::Error,
                        "Enter your current system password to complete re-sync.",
                    );
                    self.trigger_shake();
                    self.focus_request = Some(FIELD_NEW_PASSWORD);
                    return;
                }
                VaultAction::RecoverAndSync {
                    recovery_secret: SecretPayload::new(primary),
                    new_system_password: SecretPayload::new(new_pwd),
                }
            }
        };

        // Immediately wipe UI buffers before spawning the worker.
        drop(primary_raw);
        wipe_textbuf(&mut self.primary_secret);
        wipe_textbuf(&mut self.new_password);
        self.clear_error_banner();
        self.busy = true;
        self.busy_elapsed = 0.0;
        self.pending_rx = Some(spawn_action(Arc::clone(&self.backend), action));
    }

    /// Poll the background worker without blocking the UI thread.
    pub fn poll_pending(&mut self) {
        let outcome = match self.pending_rx.as_ref() {
            Some(rx) => match rx.try_recv() {
                Ok(res) => Some(res),
                Err(mpsc::TryRecvError::Empty) => return,
                Err(mpsc::TryRecvError::Disconnected) => Some(Err(BackendError::DaemonError(
                    "Unlock worker terminated unexpectedly.".into(),
                ))),
            },
            None => return,
        };

        self.pending_rx = None;
        self.busy = false;

        if let Some(res) = outcome {
            self.apply_outcome(res);
        }
    }

    fn apply_outcome(&mut self, outcome: VaultOutcome) {
        match outcome {
            Ok(()) => {
                self.should_close = true;
            }
            Err(BackendError::Desynced) => {
                self.mode = PromptMode::RecoverDesync;
                self.reveal_primary = false;
                self.reveal_new_password = false;
                self.set_banner(
                    BannerTone::Warning,
                    "Vault is desynchronized. Enter your previous secret and current password to re-sync.",
                );
                self.focus_request = Some(FIELD_PRIMARY_SECRET);
            }
            Err(BackendError::IncorrectCredentials) => {
                self.failed_attempts = self.failed_attempts.saturating_add(1);
                let msg = match self.mode {
                    PromptMode::UnlockPassword if self.failed_attempts >= 2 => {
                        "Incorrect password. Check Caps Lock or switch to Recovery Key."
                    }
                    PromptMode::UnlockPassword => "Incorrect password. Please try again.",
                    PromptMode::UnlockRecoveryKey => {
                        "Invalid recovery key. Please verify and try again."
                    }
                    PromptMode::RecoverDesync => {
                        "Verification failed. Check your previous password or recovery key."
                    }
                };
                self.set_banner(BannerTone::Error, msg);
                self.trigger_shake();
                self.focus_request = Some(FIELD_PRIMARY_SECRET);
            }
            Err(BackendError::DaemonUnavailable) => {
                self.set_banner(
                    BannerTone::Error,
                    "Cannot connect to the Sigil daemon. Ensure sigil.service is running.",
                );
                self.focus_request = Some(FIELD_PRIMARY_SECRET);
            }
            Err(BackendError::AccessDenied(reason)) => {
                self.set_banner(BannerTone::Error, format!("Access denied: {reason}"));
                self.focus_request = Some(FIELD_PRIMARY_SECRET);
            }
            Err(BackendError::DaemonError(reason)) => {
                self.set_banner(BannerTone::Error, reason);
                self.focus_request = Some(FIELD_PRIMARY_SECRET);
            }
        }
    }
}

impl Drop for PrompterState {
    fn drop(&mut self) {
        wipe_textbuf(&mut self.primary_secret);
        wipe_textbuf(&mut self.new_password);
    }
}
