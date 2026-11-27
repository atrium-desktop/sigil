//! Child-process hygiene.
//!
//! A test that spawns a daemon must never leak it: a leaked daemon keeps its
//! socket bound, can hold a core at 100% CPU, and gets re-parented to
//! `systemd --user`, where it outlives the test run unnoticed.
//!
//! [`spawn_guarded`] applies two independent defences:
//!
//! 1. `PR_SET_PDEATHSIG(SIGKILL)`: the kernel kills the child if the spawning
//!    thread dies, which covers a test process killed by a watchdog, by
//!    nextest, or by `^C`.
//! 2. [`ChildGuard`]: on drop, `SIGTERM`, a short grace period, then `SIGKILL`
//!    and reap, which covers normal completion and panics.

use std::io;
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::time::{Duration, Instant};

/// Grace period between `SIGTERM` and `SIGKILL` on drop.
const TERM_GRACE: Duration = Duration::from_secs(2);

/// Spawn `cmd` so that it can never outlive the test.
///
/// The parent-death signal is tied to the *thread* that forks. Spawn from the
/// test's own thread (or a thread that lives at least as long as the child),
/// not from a short-lived helper thread.
pub fn spawn_guarded(cmd: &mut Command) -> io::Result<ChildGuard> {
    // SAFETY: the closure runs between fork and exec and only calls
    // async-signal-safe functions (`prctl`, `getppid`, `_exit`).
    unsafe {
        cmd.pre_exec(|| {
            if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong) != 0 {
                return Err(io::Error::last_os_error());
            }
            // The parent may already have died between fork and prctl.
            if libc::getppid() == 1 {
                libc::_exit(1);
            }
            Ok(())
        });
    }
    let child = cmd.spawn()?;
    Ok(ChildGuard { child: Some(child) })
}

/// A child process that is terminated and reaped when dropped.
#[derive(Debug)]
pub struct ChildGuard {
    child: Option<Child>,
}

impl ChildGuard {
    /// The child's process id.
    pub fn pid(&self) -> u32 {
        self.child.as_ref().expect("child present").id()
    }

    /// Borrow the underlying child (e.g. to take its stdio).
    pub fn child_mut(&mut self) -> &mut Child {
        self.child.as_mut().expect("child present")
    }

    /// `Some(status)` if the child has exited, without blocking.
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        self.child_mut().try_wait()
    }

    /// Send `signal` to the child.
    pub fn signal(&self, signal: libc::c_int) -> io::Result<()> {
        // SAFETY: plain syscall on a pid we own and have not reaped yet.
        if unsafe { libc::kill(self.pid() as libc::pid_t, signal) } == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// `SIGTERM`, wait up to `grace`, then `SIGKILL`. Returns the exit status.
    pub fn terminate(&mut self, grace: Duration) -> io::Result<ExitStatus> {
        if let Some(status) = self.try_wait()? {
            return Ok(status);
        }
        let _ = self.signal(libc::SIGTERM);
        let deadline = Instant::now() + grace;
        while Instant::now() < deadline {
            if let Some(status) = self.try_wait()? {
                return Ok(status);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let child = self.child_mut();
        let _ = child.kill();
        child.wait()
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if self.child.is_some() {
            let _ = self.terminate(TERM_GRACE);
        }
    }
}

/// Run `cmd` to completion with a hard deadline and capture its output.
///
/// stdin is closed so an unexpected interactive prompt fails fast instead of
/// blocking; stdout/stderr are drained on helper threads so a chatty child can
/// never deadlock on a full pipe. Panics (after killing the child) if
/// `timeout` elapses.
pub fn output_with_timeout(cmd: &mut Command, timeout: Duration) -> Output {
    let mut guard = spawn_guarded(
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    )
    .expect("spawn command");
    let drain = |pipe: Option<Box<dyn Read + Send>>| {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            if let Some(mut pipe) = pipe {
                let _ = pipe.read_to_end(&mut buf);
            }
            buf
        })
    };
    let child = guard.child_mut();
    let stdout = drain(
        child
            .stdout
            .take()
            .map(|p| Box::new(p) as Box<dyn Read + Send>),
    );
    let stderr = drain(
        child
            .stderr
            .take()
            .map(|p| Box::new(p) as Box<dyn Read + Send>),
    );

    let deadline = Instant::now() + timeout;
    let status = loop {
        if let Some(status) = guard.try_wait().expect("poll child") {
            break status;
        }
        if Instant::now() >= deadline {
            let pid = guard.pid();
            let _ = guard.terminate(Duration::ZERO);
            let stderr = String::from_utf8_lossy(&stderr.join().unwrap_or_default()).into_owned();
            panic!("command {cmd:?} (pid {pid}) exceeded {timeout:?}\nstderr:\n{stderr}");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    Output {
        status,
        stdout: stdout.join().unwrap_or_default(),
        stderr: stderr.join().unwrap_or_default(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dropped_guard_kills_and_reaps_child() {
        let guard = spawn_guarded(Command::new("sleep").arg("30")).unwrap();
        let pid = guard.pid();
        drop(guard);
        // SAFETY: probing with signal 0 only.
        let alive = unsafe { libc::kill(pid as libc::pid_t, 0) } == 0;
        assert!(!alive, "child {pid} survived its guard");
    }

    #[test]
    fn output_with_timeout_captures_both_streams() {
        let out = output_with_timeout(
            Command::new("sh").args(["-c", "echo out; echo err >&2; exit 3"]),
            Duration::from_secs(5),
        );
        assert_eq!(out.status.code(), Some(3));
        assert_eq!(out.stdout, b"out\n");
        assert_eq!(out.stderr, b"err\n");
    }

    #[test]
    #[should_panic(expected = "exceeded")]
    fn output_with_timeout_kills_hung_command() {
        output_with_timeout(Command::new("sleep").arg("30"), Duration::from_millis(100));
    }
}
