//! Starvation-proof hang detection for tests.
//!
//! `tokio::time::timeout` is driven by the runtime. If a task spins without
//! ever returning `Pending`, the worker that should fire the timer never gets
//! back to the scheduler, the timeout never fires, and the test hangs at 100%
//! CPU indefinitely. That is exactly how a single test once ran for 13 hours.
//!
//! [`Watchdog`] runs on its own OS thread, outside any runtime. If the guard is
//! not dropped within its budget it prints a diagnostic (label, elapsed time,
//! per-thread scheduler state and CPU time) and terminates the process with
//! exit code [`EXIT_CODE`]. Children spawned through
//! [`crate::process::spawn_guarded`] die with it via `PR_SET_PDEATHSIG`.
//!
//! The nextest `slow-timeout` in `.config/nextest.toml` is the outer guard;
//! the watchdog is the inner one that also works under plain `cargo test` and
//! explains *which* thread was stuck.

use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::cpu::thread_report;

/// Exit code used when a watchdog fires (mirrors `timeout(1)`).
pub const EXIT_CODE: i32 = 124;

/// Environment variable that scales every watchdog budget (e.g. `3` on slow
/// CI machines or under `valgrind`).
pub const SCALE_ENV: &str = "SIGIL_TEST_WATCHDOG_SCALE";

/// A hang guard. Dropping it disarms the watchdog.
#[must_use = "the watchdog disarms as soon as the guard is dropped"]
pub struct Watchdog {
    disarm: Option<Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl Watchdog {
    /// Arm a watchdog that kills the process if not dropped within `budget`.
    pub fn arm(label: impl Into<String>, budget: Duration) -> Self {
        let label = label.into();
        let budget = budget.mul_f64(scale());
        let (tx, rx) = mpsc::channel::<()>();
        let started = Instant::now();
        let thread = std::thread::Builder::new()
            .name("sigil-test-watchdog".into())
            .spawn(move || match rx.recv_timeout(budget) {
                Ok(()) | Err(RecvTimeoutError::Disconnected) => {}
                Err(RecvTimeoutError::Timeout) => fire(&label, started.elapsed()),
            })
            .expect("spawn watchdog thread");
        Self {
            disarm: Some(tx),
            thread: Some(thread),
        }
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        if let Some(tx) = self.disarm.take() {
            let _ = tx.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn scale() -> f64 {
    std::env::var(SCALE_ENV)
        .ok()
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v > 0.0)
        .unwrap_or(1.0)
}

fn fire(label: &str, elapsed: Duration) -> ! {
    let pid = std::process::id();
    eprintln!(
        "\n=== sigil-test watchdog fired ===\n\
         test:    {label}\n\
         elapsed: {elapsed:?}\n\
         pid:     {pid}\n\
         threads (a runnable `R` thread with growing CPU is a busy-spin; \
         all-`S` means a deadlock or a lost wakeup):\n{}\
         =================================\n",
        thread_report(pid)
    );
    // `_exit` instead of `exit`/`abort`: the stuck thread may hold locks that
    // atexit handlers or the panic machinery would need, and the core-dump
    // limit may be zero.
    // SAFETY: `_exit` is async-signal-safe and never returns.
    unsafe { libc::_exit(EXIT_CODE) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disarmed_watchdog_does_not_fire() {
        let guard = Watchdog::arm("disarmed", Duration::from_millis(50));
        drop(guard);
        std::thread::sleep(Duration::from_millis(100));
    }

    const CHILD_ENV: &str = "SIGIL_TEST_WATCHDOG_CHILD";

    /// Reproduces the 2026-11-27 failure shape: a Tokio task that never
    /// yields starves the runtime, so `tokio::time::timeout` cannot fire.
    /// Only the OS-thread watchdog can end the process.
    #[test]
    fn starved_runtime_timeout_never_fires_but_watchdog_does() {
        if std::env::var_os(CHILD_ENV).is_some() {
            let _wd = Watchdog::arm("starved-runtime child", Duration::from_millis(500));
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .unwrap();
            rt.block_on(async {
                let spin = async {
                    loop {
                        std::hint::spin_loop();
                    }
                };
                // Would return Err(Elapsed) after 50ms if the runtime could
                // ever get back to its timer.
                let _ = tokio::time::timeout(Duration::from_millis(50), spin).await;
            });
            unreachable!("timeout cannot fire while the task spins");
        }

        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "watchdog::tests::starved_runtime_timeout_never_fires_but_watchdog_does",
                "--nocapture",
            ])
            .env(CHILD_ENV, "1")
            .env_remove(SCALE_ENV)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(EXIT_CODE), "stderr:\n{stderr}");
        assert!(stderr.contains("sigil-test watchdog fired"), "{stderr}");
        assert!(
            stderr.contains("state=R"),
            "spinning thread must be reported: {stderr}"
        );
    }
}
