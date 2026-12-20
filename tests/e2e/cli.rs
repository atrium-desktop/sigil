//! Daemon lifecycle driven through the `sigil` CLI.

use std::time::Duration;

use sigil_tests::{begin, daemon::message, daemon::Daemon, TEST_PASSWORD};

fn stdout(out: &std::process::Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn boot_logs_lifecycle_and_cli_drives_lock_state() {
    let _t = begin("e2e::cli::boot_logs_lifecycle_and_cli_drives_lock_state");
    let Some(daemon) = Daemon::builder("e2e-cli")
        .unlocked_with(TEST_PASSWORD)
        .start()
    else {
        return;
    };

    // Observability contract: lifecycle records are structured and attributed.
    let start = daemon.wait_for_event("startup record", Duration::from_secs(5), |e| {
        message(e).starts_with("Starting sigil daemon")
    });
    assert_eq!(start["level"], "INFO");
    assert_eq!(start["fields"]["pid"], daemon.pid());
    daemon.wait_for_event("D-Bus registration", Duration::from_secs(5), |e| {
        message(e).contains("registered on D-Bus")
    });

    let status = daemon.cli(&["status"]);
    assert!(status.status.success(), "{status:?}");
    let text = stdout(&status);
    assert!(text.contains("RUNNING"), "{text}");
    assert!(text.contains("Unlocked"), "{text}");
    // Logs go to stderr; stdout carries only the command's result.
    assert!(
        !text.contains("\"level\""),
        "log records leaked to stdout: {text}"
    );

    let lock = daemon.cli(&["lock"]);
    assert!(lock.status.success(), "{lock:?}");
    assert!(stdout(&daemon.cli(&["status"])).contains("Locked"));

    let unlock = daemon.cli(&["unlock", "--password", TEST_PASSWORD]);
    assert!(unlock.status.success(), "{unlock:?}");
    assert!(stdout(&daemon.cli(&["status"])).contains("Unlocked"));

    let bad = daemon.cli(&["unlock", "--password", "wrong"]);
    assert!(!bad.status.success(), "wrong password must fail: {bad:?}");
}

#[test]
fn status_reports_stopped_when_no_daemon_listens() {
    let _t = begin("e2e::cli::status_reports_stopped_when_no_daemon_listens");
    let Some(daemon) = Daemon::builder("e2e-stopped").start() else {
        return;
    };
    let socket = daemon.socket().to_path_buf();
    drop(daemon);
    let _ = std::fs::remove_file(&socket);

    // Point a fresh CLI at the dead socket.
    let dir = sigil_test_support::TestDir::new("e2e-stopped-cli");
    let out = sigil_test_support::process::output_with_timeout(
        std::process::Command::new(sigil_test_support::workspace::binary("sigil"))
            .env_clear()
            .env("HOME", dir.path())
            .env("RUST_LOG", "off")
            .args(["--socket-path"])
            .arg(&socket)
            .args(["--data-dir"])
            .arg(dir.subdir("vault"))
            .arg("status"),
        Duration::from_secs(20),
    );
    assert!(out.status.success(), "{out:?}");
    assert!(stdout(&out).contains("STOPPED"), "{}", stdout(&out));
}

#[test]
fn finite_memlock_budget_does_not_abort_vault_initialization() {
    use std::os::unix::process::CommandExt;
    let _t = begin("e2e::cli::finite_memlock_budget_does_not_abort_vault_initialization");
    let dir = sigil_test_support::TestDir::new("e2e-memlock");
    for mb in [160, 192, 0] {
        let mut cmd = std::process::Command::new(sigil_test_support::workspace::binary("sigil"));
        cmd.env_clear()
            .env("HOME", dir.path())
            .env("SIGIL_PASSWORD", TEST_PASSWORD)
            .arg("--data-dir")
            .arg(dir.subdir("vault"))
            .arg("--socket-path")
            .arg(dir.path().join("unused.sock"))
            .args(["export-vault", "--output"])
            .arg(dir.path().join(format!("archive-{mb}")));
        // SAFETY: only async-signal-safe resource-limit operations in the child.
        unsafe {
            cmd.pre_exec(move || {
                let mut limit = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                if libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limit) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                limit.rlim_cur = limit.rlim_cur.min(mb * 1024 * 1024);
                if libc::setrlimit(libc::RLIMIT_MEMLOCK, &limit) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let output =
            sigil_test_support::process::output_with_timeout(&mut cmd, Duration::from_secs(20));
        if mb == 0 {
            assert_eq!(output.status.code(), Some(1), "{output:?}");
            assert!(
                String::from_utf8_lossy(&output.stderr).contains("RLIMIT_MEMLOCK"),
                "{output:?}"
            );
        } else {
            assert!(output.status.success(), "{output:?}");
        }
    }
}
