//! End-to-end tests for `sigil overlay` over a real private D-Bus session.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::process::{ChildStdout, Command, Stdio};
use std::time::Duration;

use sigil_dbus_secrets::SecretStruct;
use sigil_tests::{begin, daemon::message, daemon::Daemon, TEST_PASSWORD};
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};

const SERVICE: &str = "org.freedesktop.secrets";
const SERVICE_PATH: &str = "/org/freedesktop/secrets";
const LOGIN_PATH: &str = "/org/freedesktop/secrets/collection/login";
const IFACE_SERVICE: &str = "org.freedesktop.Secret.Service";
const IFACE_COLLECTION: &str = "org.freedesktop.Secret.Collection";
const IFACE_ITEM: &str = "org.freedesktop.Secret.Item";

/// Reads from a child process's stdout until `needle` is observed (eliminates
/// timing-dependent sleeps before mutating the vault during `overlay capture`).
async fn wait_for_stdout(
    mut stdout: ChildStdout,
    needle: &'static str,
    timeout: Duration,
) -> (ChildStdout, String) {
    tokio::time::timeout(
        timeout,
        tokio::task::spawn_blocking(move || {
            let mut captured = Vec::new();
            let mut buf = [0u8; 256];
            loop {
                let n = stdout.read(&mut buf).expect("read child stdout");
                assert!(
                    n > 0,
                    "child stdout reached EOF before seeing {needle:?}; captured={}",
                    String::from_utf8_lossy(&captured)
                );
                captured.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&captured);
                if text.contains(needle) {
                    return (stdout, text.into_owned());
                }
            }
        }),
    )
    .await
    .expect("timed out waiting for overlay capture prompt")
    .expect("stdout reader task panicked")
}

async fn connect_bus(addr: &str) -> zbus::Connection {
    tokio::time::timeout(
        Duration::from_secs(5),
        zbus::connection::Builder::address(addr).unwrap().build(),
    )
    .await
    .expect("connect to private bus")
    .unwrap()
}

async fn open_plain_session(conn: &zbus::Connection) -> OwnedObjectPath {
    let svc = zbus::Proxy::new(conn, SERVICE, SERVICE_PATH, IFACE_SERVICE)
        .await
        .unwrap();
    let (_out, session): (OwnedValue, OwnedObjectPath) = svc
        .call("OpenSession", &("plain", Value::from("")))
        .await
        .unwrap();
    session
}

async fn put_login_secret(
    conn: &zbus::Connection,
    session: &OwnedObjectPath,
    label: &str,
    service: &str,
    username: &str,
    secret: &[u8],
) {
    let col = zbus::Proxy::new(conn, SERVICE, LOGIN_PATH, IFACE_COLLECTION)
        .await
        .unwrap();
    let mut attrs = HashMap::new();
    attrs.insert("service".to_string(), service.to_string());
    attrs.insert("username".to_string(), username.to_string());

    let mut props: HashMap<&str, Value<'_>> = HashMap::new();
    props.insert("org.freedesktop.Secret.Item.Label", Value::from(label));
    props.insert("org.freedesktop.Secret.Item.Attributes", Value::from(attrs));

    let payload = SecretStruct {
        session: session.clone(),
        parameters: Vec::new(),
        value: secret.to_vec(),
        content_type: "text/plain".to_string(),
    };
    let (_item, _prompt): (OwnedObjectPath, OwnedObjectPath) = col
        .call("CreateItem", &(props, payload, true))
        .await
        .unwrap();
}

async fn get_login_secret(
    conn: &zbus::Connection,
    session: &OwnedObjectPath,
    service: &str,
    username: &str,
) -> Option<Vec<u8>> {
    let col = zbus::Proxy::new(conn, SERVICE, LOGIN_PATH, IFACE_COLLECTION)
        .await
        .unwrap();
    let mut attrs = HashMap::new();
    attrs.insert("service".to_string(), service.to_string());
    attrs.insert("username".to_string(), username.to_string());
    let paths: Vec<OwnedObjectPath> = col.call("SearchItems", &(attrs,)).await.unwrap();
    let first = paths.first()?.clone();

    let svc = zbus::Proxy::new(conn, SERVICE, SERVICE_PATH, IFACE_SERVICE)
        .await
        .unwrap();
    let map: HashMap<OwnedObjectPath, SecretStruct> = svc
        .call("GetSecrets", &(vec![first.clone()], session.clone()))
        .await
        .unwrap();
    map.get(&first).map(|s| s.value.clone())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn overlay_capture_refresh_enable_and_delete() {
    let _t = begin("e2e::overlay::overlay_capture_refresh_enable_and_delete");
    let Some(daemon) = Daemon::builder("e2e-overlay")
        .unlocked_with(TEST_PASSWORD)
        .start()
    else {
        return;
    };
    daemon.wait_for_event("D-Bus registration", Duration::from_secs(5), |e| {
        message(e).contains("registered on D-Bus")
    });

    let conn = connect_bus(daemon.bus_address()).await;
    let session = open_plain_session(&conn).await;

    // Seed Account A (simulating already-logged-in `agy` CLI).
    put_login_secret(
        &conn,
        &session,
        "Password for 'antigravity' on 'gemini'",
        "gemini",
        "antigravity",
        b"TOP_SECRET_TOKEN_A",
    )
    .await;

    // Verify Collection.Items returns registered, addressable D-Bus Item objects (ADR-0012).
    let col = zbus::Proxy::new(&conn, SERVICE, LOGIN_PATH, IFACE_COLLECTION)
        .await
        .unwrap();
    let items: Vec<OwnedObjectPath> = col.get_property("Items").await.unwrap();
    assert_eq!(items.len(), 1);
    let item_proxy = zbus::Proxy::new(&conn, SERVICE, items[0].as_str(), IFACE_ITEM)
        .await
        .unwrap();
    let lbl: String = item_proxy.get_property("Label").await.unwrap();
    assert_eq!(lbl, "Password for 'antigravity' on 'gemini'");

    // Hiding pre-existing items must never be reviewed as deletion.
    let output = daemon.cli(&["overlay", "capture", "empty", "--clean", "--", "/bin/true"]);
    assert!(output.status.success(), "{output:?}");
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("No net credential changes") && !text.contains("TOP_SECRET"));
    assert_eq!(
        get_login_secret(&conn, &session, "gemini", "antigravity")
            .await
            .unwrap(),
        b"TOP_SECRET_TOKEN_A"
    );

    // Start `sigil overlay capture agy-personal --save-previous agy-work --yes` with piped stdin.
    let mut child = Command::new(sigil_test_support::workspace::binary("sigil"))
        .env_clear()
        .env("DBUS_SESSION_BUS_ADDRESS", daemon.bus_address())
        .env("RUST_LOG", "off")
        .args([
            "overlay",
            "capture",
            "agy-personal",
            "--save-previous",
            "agy-work",
            "--yes",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sigil overlay capture");

    // Wait deterministically for the baseline snapshot prompt before mutating.
    let child_stdout = child.stdout.take().expect("piped stdout");
    let (child_stdout, stdout_prefix) = wait_for_stdout(
        child_stdout,
        "Perform your login now",
        Duration::from_secs(5),
    )
    .await;

    put_login_secret(
        &conn,
        &session,
        "Password for 'antigravity' on 'gemini'",
        "gemini",
        "antigravity",
        b"TOP_SECRET_TOKEN_B",
    )
    .await;

    // Activity must be visible before Enter, without exposing labels or values.
    let (mut child_stdout, activity) =
        wait_for_stdout(child_stdout, "1 changed", Duration::from_secs(5)).await;
    assert!(!activity.contains("TOP_SECRET"));
    assert!(!activity.contains("antigravity"));
    let stdout_prefix = stdout_prefix + &activity;
    // Press Enter to finish capture and compute diff.
    {
        let stdin = child.stdin.as_mut().unwrap();
        stdin.write_all(b"\n").unwrap();
        stdin.flush().unwrap();
    }
    let (rec_status, stdout_rest, stderr_bytes) = tokio::task::spawn_blocking(move || {
        let mut rest = String::new();
        child_stdout.read_to_string(&mut rest).unwrap();
        let mut stderr_buf = Vec::new();
        if let Some(mut se) = child.stderr.take() {
            se.read_to_end(&mut stderr_buf).unwrap();
        }
        let status = child.wait().unwrap();
        (status, rest, stderr_buf)
    })
    .await
    .unwrap();
    let rec_stdout = format!("{stdout_prefix}{stdout_rest}");
    let rec_stderr = String::from_utf8_lossy(&stderr_bytes);
    assert!(
        rec_status.success(),
        "capture failed: stdout={rec_stdout} stderr={rec_stderr}"
    );
    assert!(rec_stdout.contains("agy-personal"), "{rec_stdout}");
    assert!(rec_stdout.contains("agy-work"), "{rec_stdout}");
    assert!(!rec_stdout.contains("TOP_SECRET_TOKEN_A"));
    assert!(!rec_stdout.contains("TOP_SECRET_TOKEN_B"));

    let run = |args: &[&str]| {
        let out = daemon.cli(args);
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout).unwrap()
    };
    let list = run(&["overlay", "list"]);
    assert!(list
        .lines()
        .any(|l| l.starts_with("agy-personal") && l.contains("enabled")));
    assert!(list
        .lines()
        .any(|l| l.starts_with("agy-work") && l.contains("disabled")));
    let show = run(&["overlay", "show", "agy-personal"]);
    assert!(show.contains("service=gemini, username=antigravity"));
    assert!(!show.contains("TOP_SECRET"));
    assert!(run(&["overlay", "enable", "agy-work"]).contains("Disabled overlay 'agy-personal'"));
    assert!(run(&["overlay", "enable", "agy-personal"]).contains("Disabled overlay 'agy-work'"));
    assert!(!daemon
        .cli(&[
            "overlay",
            "capture",
            "agy-personal",
            "-y",
            "--",
            "/bin/true"
        ])
        .status
        .success());
    put_login_secret(
        &conn,
        &session,
        "new label",
        "gemini",
        "antigravity",
        b"refreshed",
    )
    .await;
    run(&["overlay", "enable", "agy-personal"]);
    assert_eq!(run(&["overlay", "show", "agy-personal"]), show);
    assert_eq!(
        get_login_secret(&conn, &session, "gemini", "antigravity")
            .await
            .unwrap(),
        b"refreshed"
    );
    run(&["overlay", "disable", "agy-personal"]);
    assert_eq!(
        get_login_secret(&conn, &session, "gemini", "antigravity")
            .await
            .unwrap(),
        b"TOP_SECRET_TOKEN_A"
    );
    put_login_secret(
        &conn,
        &session,
        "Origin",
        "gemini",
        "antigravity",
        b"origin-update",
    )
    .await;
    run(&["overlay", "enable", "agy-personal"]);
    assert_eq!(
        get_login_secret(&conn, &session, "gemini", "antigravity")
            .await
            .unwrap(),
        b"refreshed"
    );
    run(&["overlay", "delete", "agy-personal"]);
    assert_eq!(
        get_login_secret(&conn, &session, "gemini", "antigravity")
            .await
            .unwrap(),
        b"origin-update"
    );
    assert!(!daemon
        .cli(&["overlay", "show", "agy-personal"])
        .status
        .success());
    run(&["overlay", "enable", "agy-work"]);
    assert_eq!(
        get_login_secret(&conn, &session, "gemini", "antigravity")
            .await
            .unwrap(),
        b"TOP_SECRET_TOKEN_A"
    );
    // Keep an unrelated credential and a previously resolved path across both attempts.
    put_login_secret(
        &conn,
        &session,
        "Other",
        "independent",
        "user",
        b"unrelated",
    )
    .await;
    let filter = HashMap::from([("service", "independent")]);
    let cached: Vec<OwnedObjectPath> = col.call("SearchItems", &(filter,)).await.unwrap();
    assert_eq!(cached.len(), 1);
    let svc = zbus::Proxy::new(&conn, SERVICE, SERVICE_PATH, IFACE_SERVICE)
        .await
        .unwrap();
    for cancel in [true, false] {
        let mut child = Command::new(sigil_test_support::workspace::binary("sigil"))
            .env_clear()
            .env("DBUS_SESSION_BUS_ADDRESS", daemon.bus_address())
            .args(["overlay", "capture", "agy-yig", "--clean", "--yes"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let (stdout, _) = wait_for_stdout(
            child.stdout.take().unwrap(),
            "Perform your login now",
            Duration::from_secs(5),
        )
        .await;
        child.stdout = Some(stdout);
        assert!(get_login_secret(&conn, &session, "gemini", "antigravity")
            .await
            .is_none());
        let secrets: HashMap<OwnedObjectPath, SecretStruct> =
            svc.call("GetSecrets", &(&cached, &session)).await.unwrap();
        assert!(secrets.is_empty());
        assert!(get_login_secret(&conn, &session, "independent", "user")
            .await
            .is_none());
        put_login_secret(&conn, &session, "Third", "gemini", "antigravity", b"third").await;
        if cancel {
            child.kill().unwrap();
            child.wait().unwrap();
            tokio::time::timeout(Duration::from_secs(5), async {
                while get_login_secret(&conn, &session, "gemini", "antigravity")
                    .await
                    .unwrap()
                    != b"TOP_SECRET_TOKEN_A"
                {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
        } else {
            child.stdin.take().unwrap().write_all(b"\n").unwrap();
            let output = child.wait_with_output().unwrap();
            assert!(output.status.success(), "{output:?}");
            assert!(String::from_utf8_lossy(&output.stderr).contains("agy-work"));
        }
        assert_eq!(
            get_login_secret(&conn, &session, "independent", "user")
                .await
                .unwrap(),
            b"unrelated"
        );
    }
    let conflicts = run(&["overlay", "list", "--conflicts"]);
    assert!(conflicts.contains("service=gemini, username=antigravity"));
    assert!(conflicts
        .lines()
        .any(|line| line.contains("agy-yig") && line.contains("enabled")));
    assert!(conflicts
        .lines()
        .any(|line| line.contains("agy-work") && line.contains("disabled")));
    assert!(!conflicts.contains("TOP_SECRET"));
    for (name, secret) in [
        ("agy-work", b"TOP_SECRET_TOKEN_A".as_slice()),
        ("agy-yig", b"third"),
    ] {
        run(&["overlay", "enable", name]);
        assert_eq!(
            get_login_secret(&conn, &session, "gemini", "antigravity")
                .await
                .unwrap(),
            secret
        );
    }
    run(&["lock"]);
    assert!(!daemon.cli(&["overlay", "list"]).status.success());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn overlay_persists_across_daemon_restart_and_post_boot_unlock() {
    let _t = begin("e2e::overlay::overlay_persists_across_daemon_restart_and_post_boot_unlock");
    let shared_dir = sigil_test_support::TestDir::new("e2e-overlay-restart");
    let vault_dir = shared_dir.subdir("vault");

    // Boot daemon #1 unlocked and capture two overlays.
    {
        let Some(daemon1) = Daemon::builder("e2e-overlay-d1")
            .data_dir(vault_dir.clone())
            .unlocked_with(TEST_PASSWORD)
            .start()
        else {
            return;
        };
        daemon1.wait_for_event("D-Bus registration", Duration::from_secs(5), |e| {
            message(e).contains("registered on D-Bus")
        });

        let conn = connect_bus(daemon1.bus_address()).await;
        let session = open_plain_session(&conn).await;
        put_login_secret(
            &conn,
            &session,
            "Password for 'antigravity' on 'gemini'",
            "gemini",
            "antigravity",
            b"RESTART_TOKEN_WORK",
        )
        .await;

        let mut child = Command::new(sigil_test_support::workspace::binary("sigil"))
            .env_clear()
            .env("DBUS_SESSION_BUS_ADDRESS", daemon1.bus_address())
            .env("RUST_LOG", "off")
            .args([
                "overlay",
                "capture",
                "agy-personal",
                "--save-previous",
                "agy-work",
                "--yes",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn capture");

        let child_stdout = child.stdout.take().expect("piped stdout");
        let (mut child_stdout, _prefix) = wait_for_stdout(
            child_stdout,
            "Perform your login now",
            Duration::from_secs(5),
        )
        .await;
        put_login_secret(
            &conn,
            &session,
            "Password for 'antigravity' on 'gemini'",
            "gemini",
            "antigravity",
            b"RESTART_TOKEN_PERSONAL",
        )
        .await;
        {
            let stdin = child.stdin.as_mut().unwrap();
            stdin.write_all(b"\n").unwrap();
            stdin.flush().unwrap();
        }
        let (status, rest, err_bytes) = tokio::task::spawn_blocking(move || {
            let mut rest = String::new();
            child_stdout.read_to_string(&mut rest).unwrap();
            let mut err_buf = Vec::new();
            if let Some(mut se) = child.stderr.take() {
                se.read_to_end(&mut err_buf).unwrap();
            }
            let status = child.wait().unwrap();
            (status, rest, err_buf)
        })
        .await
        .unwrap();
        assert!(
            status.success(),
            "capture failed: stdout={rest} stderr={}",
            String::from_utf8_lossy(&err_bytes)
        );
        put_login_secret(
            &conn,
            &session,
            "updated",
            "gemini",
            "antigravity",
            b"runtime-update",
        )
        .await;
        // Stop the daemon during a clean capture with no Cancel or Commit.
        let control = zbus::Proxy::new(
            &conn,
            SERVICE,
            "/org/atrium/Sigil/Overlay",
            "org.atrium.Sigil.Overlay2",
        )
        .await
        .unwrap();
        let _: u32 = control
            .call("Begin", &("login", "pending", "", true))
            .await
            .unwrap();
        put_login_secret(
            &conn,
            &session,
            "temp",
            "gemini",
            "antigravity",
            b"discard-on-restart",
        )
        .await;
        assert_eq!(
            get_login_secret(&conn, &session, "gemini", "antigravity")
                .await
                .unwrap(),
            b"discard-on-restart"
        );
        drop(daemon1);
    }

    // Boot daemon #2 against the SAME vault_dir, initially LOCKED (real systemd/PAM boot path).
    let Some(daemon2) = Daemon::builder("e2e-overlay-d2")
        .data_dir(vault_dir)
        .start()
    else {
        return;
    };
    daemon2.wait_for_event("D-Bus registration", Duration::from_secs(5), |e| {
        message(e).contains("registered on D-Bus")
    });

    // While freshly-restarted daemon #2 is still LOCKED, every read/write
    // `sigil overlay` command must report VaultLocked — never "No credential
    // overlays saved" or "not found".
    for args in [
        &["overlay", "list"][..],
        &["overlay", "show", "agy-work"][..],
        &["overlay", "enable", "agy-work"][..],
        &["overlay", "delete", "agy-work"][..],
    ] {
        let out = daemon2.cli(args);
        assert!(
            !out.status.success(),
            "{args:?} unexpectedly succeeded while locked"
        );
        let stderr = String::from_utf8_lossy(&out.stderr).to_ascii_lowercase();
        assert!(
            stderr.contains("locked"),
            "{args:?} should report locked vault, got stderr={stderr:?} stdout={:?}",
            String::from_utf8_lossy(&out.stdout)
        );
    }

    // Open a long-lived D-Bus client session BEFORE unlocking to verify that
    // post-unlock reads see the enabled view without an additional OpenSession.
    let conn2 = connect_bus(daemon2.bus_address()).await;
    let session2 = open_plain_session(&conn2).await;

    // Unlock daemon #2 AFTER startup via `sigil unlock` (native IPC).
    let unlock = daemon2.cli(&["unlock", "--password", TEST_PASSWORD]);
    assert!(unlock.status.success(), "{unlock:?}");

    assert_eq!(
        get_login_secret(&conn2, &session2, "gemini", "antigravity")
            .await
            .unwrap(),
        b"runtime-update"
    );
    let list = daemon2.cli(&["overlay", "list"]);
    assert!(list.status.success(), "{list:?}");
    assert!(String::from_utf8_lossy(&list.stdout)
        .lines()
        .any(|l| l.contains("agy-personal") && l.contains("enabled")));
    assert!(daemon2
        .cli(&["overlay", "disable", "agy-personal"])
        .status
        .success());
    assert_eq!(
        get_login_secret(&conn2, &session2, "gemini", "antigravity")
            .await
            .unwrap(),
        b"RESTART_TOKEN_WORK"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn capture_reviews_net_changes_and_restores_both_directions() {
    let _t = begin("e2e::overlay::capture_reviews_net_changes_and_restores_both_directions");
    let Some(daemon) = Daemon::builder("capture-review")
        .unlocked_with(TEST_PASSWORD)
        .start()
    else {
        return;
    };
    daemon.wait_for_event("D-Bus registration", Duration::from_secs(5), |e| {
        message(e).contains("registered on D-Bus")
    });
    let conn = connect_bus(daemon.bus_address()).await;
    let session = open_plain_session(&conn).await;
    put_login_secret(&conn, &session, "old", "demo", "a", b"old-value").await;
    let col = zbus::Proxy::new(&conn, SERVICE, LOGIN_PATH, IFACE_COLLECTION)
        .await
        .unwrap();
    let items: Vec<OwnedObjectPath> = col.get_property("Items").await.unwrap();
    let old = zbus::Proxy::new(&conn, SERVICE, items[0].as_str(), IFACE_ITEM)
        .await
        .unwrap();

    let mut child = Command::new(sigil_test_support::workspace::binary("sigil"))
        .env_clear()
        .env("DBUS_SESSION_BUS_ADDRESS", daemon.bus_address())
        .args([
            "overlay",
            "capture",
            "next",
            "--save-previous",
            "prior",
            "--restore",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let timeout = Duration::from_secs(5);
    let (stdout, _) = wait_for_stdout(
        child.stdout.take().unwrap(),
        "Listening for collection",
        timeout,
    )
    .await;
    let _: OwnedObjectPath = old.call("Delete", &()).await.unwrap();
    let (stdout, _) = wait_for_stdout(stdout, "1 deleted", timeout).await;
    put_login_secret(&conn, &session, "new", "demo", "b", b"new-value").await;
    let (stdout, _) = wait_for_stdout(stdout, "1 created", timeout).await;
    put_login_secret(&conn, &session, "unrelated", "other", "c", b"other-value").await;
    let (stdout, _) = wait_for_stdout(stdout, "2 created", timeout).await;
    child.stdout = Some(stdout);
    // Canonical attributes put both demo items before the unrelated item.
    child.stdin.take().unwrap().write_all(b"\n1,2\n").unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let summary = String::from_utf8(output.stdout).unwrap();
    assert!(
        summary.contains("2 added · 0 modified · 1 removed"),
        "{summary}"
    );
    assert!(!summary.contains("-value"));
    let check = |name: &str| {
        let output = daemon.cli(&["overlay", "enable", name]);
        assert!(output.status.success(), "{output:?}");
    };
    for state in ["restored", "next", "prior"] {
        if state == "prior" {
            assert!(daemon.cli(&["overlay", "disable", "next"]).status.success());
        }
        if state != "restored" {
            check(state);
        }
        let a = get_login_secret(&conn, &session, "demo", "a").await;
        let b = get_login_secret(&conn, &session, "demo", "b").await;
        assert_eq!(a.as_deref(), (state != "next").then_some(&b"old-value"[..]));
        assert_eq!(b.as_deref(), (state == "next").then_some(&b"new-value"[..]));
        assert_eq!(
            get_login_secret(&conn, &session, "other", "c")
                .await
                .unwrap(),
            b"other-value"
        );
    }
    let show = daemon.cli(&["overlay", "show", "next"]);
    assert!(String::from_utf8_lossy(&show.stdout).contains("[absent]"));
}

#[tokio::test]
async fn capture_cancel_and_wrapped_noop_leave_no_overlay() {
    let _t = begin("e2e::overlay::capture_cancel_and_wrapped_noop_leave_no_overlay");
    let Some(daemon) = Daemon::builder("capture-cancel")
        .unlocked_with(TEST_PASSWORD)
        .start()
    else {
        return;
    };
    daemon.wait_for_event("D-Bus registration", Duration::from_secs(5), |e| {
        message(e).contains("registered on D-Bus")
    });
    let eof = daemon.cli(&["overlay", "capture", "cancelled"]);
    assert!(!eof.status.success());
    let output = daemon.cli(&[
        "overlay",
        "capture",
        "nothing",
        "-y",
        "--",
        "/bin/true",
        "private-argument",
    ]);
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("No net credential changes"));
    assert!(!stdout.contains("private-argument"));
    assert!(!daemon
        .cli(&["overlay", "show", "cancelled"])
        .status
        .success());
    assert!(!daemon.cli(&["overlay", "show", "nothing"]).status.success());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn review_is_peer_bound_and_cannot_cross_unlock() {
    let _t = begin("e2e::overlay::review_is_peer_bound_and_cannot_cross_unlock");
    let Some(daemon) = Daemon::builder("overlay-owner")
        .unlocked_with(TEST_PASSWORD)
        .start()
    else {
        return;
    };
    daemon.wait_for_event("D-Bus registration", Duration::from_secs(5), |e| {
        message(e).contains("registered on D-Bus")
    });
    let owner = connect_bus(daemon.bus_address()).await;
    let other = connect_bus(daemon.bus_address()).await;
    let path = "/org/atrium/Sigil/Overlay";
    let iface = "org.atrium.Sigil.Overlay2";
    let control = zbus::Proxy::new(&owner, SERVICE, path, iface)
        .await
        .unwrap();
    let stranger = zbus::Proxy::new(&other, SERVICE, path, iface)
        .await
        .unwrap();
    let _: u32 = control
        .call("Begin", &("login", "review", "", false))
        .await
        .unwrap();
    let review: zbus::Result<(String, u32)> = stranger.call("Review", &()).await;
    assert!(review.is_err());
    let commit: zbus::Result<Vec<String>> = stranger.call("Commit", &(vec![0u32], false)).await;
    assert!(commit.is_err());
    let _: (String, u32) = control.call("Review", &()).await.unwrap();
    assert!(daemon.cli(&["lock"]).status.success());
    assert!(daemon
        .cli(&["unlock", "--password", TEST_PASSWORD])
        .status
        .success());
    let stale: zbus::Result<(String, u32)> = control.call("Review", &()).await;
    assert!(stale.is_err());
    let _: u32 = stranger
        .call("Begin", &("login", "fresh", "", false))
        .await
        .unwrap();
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn capture_skips_ambiguous_targets_without_disclosing_metadata() {
    let _t = begin("e2e::overlay::capture_skips_ambiguous_targets_without_disclosing_metadata");
    let Some(daemon) = Daemon::builder("overlay-duplicates")
        .unlocked_with(TEST_PASSWORD)
        .start()
    else {
        return;
    };
    daemon.wait_for_event("D-Bus registration", Duration::from_secs(5), |e| {
        message(e).contains("registered on D-Bus")
    });
    let conn = connect_bus(daemon.bus_address()).await;
    let session = open_plain_session(&conn).await;
    let col = zbus::Proxy::new(&conn, SERVICE, LOGIN_PATH, IFACE_COLLECTION)
        .await
        .unwrap();
    put_login_secret(&conn, &session, "unique", "gemini", "different", b"private").await;
    for label in ["first", "second\nlabel"] {
        let attrs = HashMap::from([("service", "gemini"), ("username", "antigravity")]);
        let props = HashMap::from([
            ("org.freedesktop.Secret.Item.Label", Value::from(label)),
            ("org.freedesktop.Secret.Item.Attributes", Value::from(attrs)),
        ]);
        let payload = SecretStruct {
            session: session.clone(),
            parameters: vec![],
            value: b"TOP_SECRET".to_vec(),
            content_type: "text/plain".into(),
        };
        let _: (OwnedObjectPath, OwnedObjectPath) = col
            .call("CreateItem", &(props, payload, false))
            .await
            .unwrap();
    }
    let capture = daemon.cli(&["overlay", "capture", "test", "-y", "--", "/bin/true"]);
    assert!(capture.status.success());
    let warnings = String::from_utf8(capture.stderr).unwrap();
    assert!(warnings.contains("skipped 1 target") && warnings.contains("identical attributes"));
    assert!(!warnings.contains("antigravity"));
    let output = String::from_utf8(capture.stdout).unwrap();
    assert!(output.contains("No net credential changes"));
    assert!(!output.contains("TOP_SECRET"));
    let items: Vec<OwnedObjectPath> = col.get_property("Items").await.unwrap();
    assert_eq!(items.len(), 3);
}
