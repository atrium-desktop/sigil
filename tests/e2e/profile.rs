//! End-to-end tests for `sigil profile` over a real private D-Bus session.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::process::{ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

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
/// timing-dependent sleeps before mutating the vault during `profile record`).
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
    .expect("timed out waiting for profile record prompt")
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
async fn profile_record_use_syncback_list_show_delete_e2e() {
    let _t = begin("e2e::profile::profile_record_use_syncback_list_show_delete_e2e");
    let Some(daemon) = Daemon::builder("e2e-profile")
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

    // Start `sigil profile record agy-personal --save-previous agy-work --yes` with piped stdin.
    let mut child = Command::new(sigil_test_support::workspace::binary("sigil"))
        .env_clear()
        .env("DBUS_SESSION_BUS_ADDRESS", daemon.bus_address())
        .env("RUST_LOG", "off")
        .args([
            "profile",
            "record",
            "agy-personal",
            "--save-previous",
            "agy-work",
            "--yes",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn sigil profile record");

    // Wait deterministically for the baseline snapshot prompt before mutating.
    let child_stdout = child.stdout.take().expect("piped stdout");
    let (mut child_stdout, stdout_prefix) = wait_for_stdout(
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

    // Press Enter to finish recording and compute diff.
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
        "record failed: stdout={rec_stdout} stderr={rec_stderr}"
    );
    assert!(rec_stdout.contains("agy-personal"), "{rec_stdout}");
    assert!(rec_stdout.contains("agy-work"), "{rec_stdout}");
    assert!(!rec_stdout.contains("TOP_SECRET_TOKEN_A"));
    assert!(!rec_stdout.contains("TOP_SECRET_TOKEN_B"));

    // `sigil profile list` shows agy-personal active and agy-work inactive.
    let list_out = daemon.cli(&["profile", "list"]);
    assert!(list_out.status.success(), "{list_out:?}");
    let list_stdout = String::from_utf8_lossy(&list_out.stdout);
    assert!(list_stdout.contains("* agy-personal"), "{list_stdout}");
    assert!(list_stdout.contains("  agy-work"), "{list_stdout}");
    assert!(!list_stdout.contains("TOP_SECRET_TOKEN"));

    // `sigil profile show` prints metadata & fingerprint, never plaintext.
    let show_out = daemon.cli(&["profile", "show", "agy-work"]);
    assert!(show_out.status.success(), "{show_out:?}");
    let show_stdout = String::from_utf8_lossy(&show_out.stdout);
    assert!(show_stdout.contains("service=gemini, username=antigravity"));
    assert!(show_stdout.contains("sha256:"));
    assert!(!show_stdout.contains("TOP_SECRET_TOKEN"));

    // Simulate in-place OAuth token refresh while agy-personal is active.
    put_login_secret(
        &conn,
        &session,
        "Password for 'antigravity' on 'gemini'",
        "gemini",
        "antigravity",
        b"TOP_SECRET_TOKEN_B_REFRESHED",
    )
    .await;

    // Dry run shows sync-back without modifying live vault.
    let dry_out = daemon.cli(&["profile", "use", "agy-work", "--dry-run"]);
    assert!(dry_out.status.success(), "{dry_out:?}");
    let dry_stdout = String::from_utf8_lossy(&dry_out.stdout);
    assert!(dry_stdout.contains("Sync-back"), "{dry_stdout}");
    assert_eq!(
        get_login_secret(&conn, &session, "gemini", "antigravity")
            .await
            .as_deref(),
        Some(&b"TOP_SECRET_TOKEN_B_REFRESHED"[..])
    );

    // Switch to agy-work -> syncs refreshed token back to agy-personal and applies A.
    let use_work = daemon.cli(&["profile", "use", "agy-work"]);
    assert!(use_work.status.success(), "{use_work:?}");
    assert_eq!(
        get_login_secret(&conn, &session, "gemini", "antigravity")
            .await
            .as_deref(),
        Some(&b"TOP_SECRET_TOKEN_A"[..])
    );

    // Switch back to agy-personal -> must restore the REFRESHED token!
    let use_personal = daemon.cli(&["profile", "use", "agy-personal"]);
    assert!(use_personal.status.success(), "{use_personal:?}");
    assert_eq!(
        get_login_secret(&conn, &session, "gemini", "antigravity")
            .await
            .as_deref(),
        Some(&b"TOP_SECRET_TOKEN_B_REFRESHED"[..])
    );

    // Delete agy-work -> removes profile without touching live agy-personal secret.
    let del_out = daemon.cli(&["profile", "delete", "agy-work"]);
    assert!(del_out.status.success(), "{del_out:?}");
    assert_eq!(
        get_login_secret(&conn, &session, "gemini", "antigravity")
            .await
            .as_deref(),
        Some(&b"TOP_SECRET_TOKEN_B_REFRESHED"[..])
    );

    // Locking vault causes `sigil profile list` to fail cleanly with VaultLocked message.
    assert!(daemon.cli(&["lock"]).status.success());
    let locked_list = daemon.cli(&["profile", "list"]);
    assert!(!locked_list.status.success());
    let locked_stderr = String::from_utf8_lossy(&locked_list.stderr);
    assert!(locked_stderr.contains("locked"), "{locked_stderr}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn profile_persists_across_daemon_restart_and_post_boot_unlock() {
    let _t = begin("e2e::profile::profile_persists_across_daemon_restart_and_post_boot_unlock");
    let shared_dir = sigil_test_support::TestDir::new("e2e-profile-restart");
    let vault_dir = shared_dir.subdir("vault");

    // Boot daemon #1 unlocked and record two profiles.
    {
        let Some(daemon1) = Daemon::builder("e2e-profile-d1")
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
                "profile",
                "record",
                "agy-personal",
                "--save-previous",
                "agy-work",
                "--yes",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn record");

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
            "record failed: stdout={rest} stderr={}",
            String::from_utf8_lossy(&err_bytes)
        );
        // Drop daemon1 -> kills daemon #1 cleanly.
    }

    // Boot daemon #2 against the SAME vault_dir, initially LOCKED (real systemd/PAM boot path).
    let Some(daemon2) = Daemon::builder("e2e-profile-d2")
        .data_dir(vault_dir)
        .start()
    else {
        return;
    };
    daemon2.wait_for_event("D-Bus registration", Duration::from_secs(5), |e| {
        message(e).contains("registered on D-Bus")
    });

    // While freshly-restarted daemon #2 is still LOCKED, every read/write
    // `sigil profile` command must report VaultLocked — never "No credential
    // profiles saved" or "not found".
    for args in [
        &["profile", "list"][..],
        &["profile", "show", "agy-work"][..],
        &["profile", "use", "agy-work"][..],
        &["profile", "delete", "agy-work"][..],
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
    // reactive post-unlock object registration exposes `sigil_profiles` and its
    // items without requiring a fresh `OpenSession` call.
    let conn2 = connect_bus(daemon2.bus_address()).await;
    let session2 = open_plain_session(&conn2).await;

    // Unlock daemon #2 AFTER startup via `sigil unlock` (native IPC).
    let unlock = daemon2.cli(&["unlock", "--password", TEST_PASSWORD]);
    assert!(unlock.status.success(), "{unlock:?}");

    // Using ONLY the pre-unlock `conn2` (no new OpenSession), wait briefly for
    // the reactive unlock watcher to register `sigil_profiles` and verify its
    // `Label` and `Items` are immediately addressable on ObjectServer.
    let svc2 = zbus::Proxy::new(&conn2, SERVICE, SERVICE_PATH, IFACE_SERVICE)
        .await
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut found_profiles_col = false;
    while Instant::now() < deadline {
        let cols: Vec<OwnedObjectPath> = svc2.get_property("Collections").await.unwrap();
        for col_path in cols {
            if col_path.as_str() == LOGIN_PATH {
                continue;
            }
            let col_proxy = zbus::Proxy::new(&conn2, SERVICE, col_path.as_str(), IFACE_COLLECTION)
                .await
                .unwrap();
            if let Ok(label) = col_proxy.get_property::<String>("Label").await {
                if label == "sigil_profiles" {
                    let items: Vec<OwnedObjectPath> =
                        col_proxy.get_property("Items").await.unwrap();
                    assert!(!items.is_empty());
                    let item_proxy =
                        zbus::Proxy::new(&conn2, SERVICE, items[0].as_str(), IFACE_ITEM)
                            .await
                            .unwrap();
                    let _item_label: String = item_proxy.get_property("Label").await.unwrap();
                    found_profiles_col = true;
                    break;
                }
            }
        }
        if found_profiles_col {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        found_profiles_col,
        "sigil_profiles collection and its items were not registered on ObjectServer after IPC unlock"
    );

    // `sigil profile list` and `sigil profile use` must find `sigil_profiles` cleanly across restart!
    let list = daemon2.cli(&["profile", "list"]);
    assert!(list.status.success(), "{list:?}");
    let list_out = String::from_utf8_lossy(&list.stdout);
    assert!(list_out.contains("* agy-personal"), "{list_out}");
    assert!(list_out.contains("  agy-work"), "{list_out}");

    let switch = daemon2.cli(&["profile", "use", "agy-work"]);
    assert!(switch.status.success(), "{switch:?}");

    assert_eq!(
        get_login_secret(&conn2, &session2, "gemini", "antigravity")
            .await
            .as_deref(),
        Some(&b"RESTART_TOKEN_WORK"[..])
    );
}
