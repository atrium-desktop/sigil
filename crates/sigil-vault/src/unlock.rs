//! Transport- and UI-agnostic interactive unlock port for Layer 2 (`sigil-vault`).
//!
//! Layer 3 protocol adapters (`sigil-ipc-server`, `sigil-dbus-secrets`) depend
//! only on [`UnlockCoordinator`] and [`UnlockOutcome`], keeping `sigil-vault`
//! completely decoupled from subprocess spawning, display discovery, and IPC
//! socket paths (`[INV-ARCH-05]`).

use crate::SigilService;
use std::future::Future;
use std::pin::Pin;

/// Outcome of an interactive unlock attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnlockOutcome {
    /// Vault is now unlocked.
    Unlocked,
    /// Interactive prompting was attempted and the user dismissed/cancelled or
    /// the prompt timed out without unlocking.
    Cancelled,
    /// The external prompter exited abnormally (non-zero status or signal)
    /// without unlocking the vault, or the crash cooldown is active.
    PrompterFailed,
    /// Interactive prompting is disabled, headless, or no prompter binary is
    /// available; callers should receive the non-interactive lock/desync code.
    Unavailable,
}

/// Object-safe async port for coordinating interactive vault unlocks across
/// protocol adapters.
pub trait UnlockCoordinator: Send + Sync {
    /// Join an existing interactive unlock flight or start a new one, racing
    /// completion against the caller-supplied `cancel` future (e.g., IPC peer
    /// EOF or D-Bus `Prompt.Dismiss`).
    ///
    /// Returns `None` if `cancel` resolved before the flight finished.
    fn wait_for_unlock<'a>(
        &'a self,
        service: &'a SigilService,
        window_id: Option<&'a str>,
        cancel: Pin<Box<dyn Future<Output = ()> + Send + 'a>>,
    ) -> Pin<Box<dyn Future<Output = Option<UnlockOutcome>> + Send + 'a>>;
}

/// Non-interactive coordinator that never spawns external UI processes.
///
/// Returns [`UnlockOutcome::Unlocked`] if the vault is already unlocked, and
/// [`UnlockOutcome::Unavailable`] otherwise.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoopUnlockCoordinator;

impl UnlockCoordinator for NoopUnlockCoordinator {
    fn wait_for_unlock<'a>(
        &'a self,
        service: &'a SigilService,
        _window_id: Option<&'a str>,
        _cancel: Pin<Box<dyn Future<Output = ()> + Send + 'a>>,
    ) -> Pin<Box<dyn Future<Output = Option<UnlockOutcome>> + Send + 'a>> {
        Box::pin(async move {
            if !service.is_locked().await {
                Some(UnlockOutcome::Unlocked)
            } else {
                Some(UnlockOutcome::Unavailable)
            }
        })
    }
}
