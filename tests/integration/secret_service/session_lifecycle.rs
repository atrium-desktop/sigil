use sigil_dbus_secrets::{spawn_session_reaper, Collection, SecretServiceDbus};
use sigil_test_support::TestDir;
use sigil_tests::{begin, private_bus};
use sigil_vault::{FileVaultStore, MasterKey, SigilService};
use std::time::Duration;
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};
use zbus::Connection;

#[tokio::test]
async fn test_session_owner_isolation_close_deregistration_and_reaper() {
    let _t = begin("secret_service::session_lifecycle::test_session_owner_isolation_close_deregistration_and_reaper");
    let Some(bus) = private_bus() else {
        return;
    };

    let scratch = TestDir::new("session-lifecycle");
    let temp_dir = scratch.path().to_path_buf();

    let store = FileVaultStore::new(temp_dir.clone());
    let service = SigilService::new(store);
    service
        .unlock_with_master_key(MasterKey::generate())
        .await
        .unwrap();

    let secret_service = SecretServiceDbus::new(service.clone());
    let sessions = secret_service.sessions.clone();
    let default_col = Collection {
        id: "login".into(),
        service: service.clone(),
        sessions: sessions.clone(),
    };

    let server_conn = zbus::connection::Builder::address(bus.address())
        .unwrap()
        .name("org.freedesktop.secrets")
        .unwrap()
        .serve_at("/org/freedesktop/secrets", secret_service)
        .unwrap()
        .serve_at("/org/freedesktop/secrets/collection/login", default_col)
        .unwrap()
        .build()
        .await
        .unwrap();
    spawn_session_reaper(server_conn.clone(), sessions.clone());

    let peer_a: Connection = zbus::connection::Builder::address(bus.address())
        .unwrap()
        .build()
        .await
        .unwrap();
    let peer_b: Connection = zbus::connection::Builder::address(bus.address())
        .unwrap()
        .build()
        .await
        .unwrap();

    // Peer A opens a session.
    let (_, session_a): (OwnedValue, OwnedObjectPath) = peer_a
        .call_method(
            Some("org.freedesktop.secrets"),
            "/org/freedesktop/secrets",
            Some("org.freedesktop.Secret.Service"),
            "OpenSession",
            &("plain", Value::from("")),
        )
        .await
        .unwrap()
        .body()
        .deserialize()
        .unwrap();
    assert_eq!(sessions.read().await.len(), 1);

    // Peer B must NOT be allowed to close Peer A's session.
    let err = peer_b
        .call_method(
            Some("org.freedesktop.secrets"),
            session_a.as_str(),
            Some("org.freedesktop.Secret.Session"),
            "Close",
            &(),
        )
        .await
        .expect_err("foreign peer must not close another peer's session");
    assert!(
        err.to_string().contains("AccessDenied") || err.to_string().contains("does not own"),
        "expected AccessDenied, got {err}"
    );
    assert_eq!(sessions.read().await.len(), 1);

    // Peer A closes its own session -> removed from table AND deregistered.
    peer_a
        .call_method(
            Some("org.freedesktop.secrets"),
            session_a.as_str(),
            Some("org.freedesktop.Secret.Session"),
            "Close",
            &(),
        )
        .await
        .unwrap();
    assert_eq!(sessions.read().await.len(), 0);

    // Calling Close again on the deregistered path must fail.
    assert!(peer_a
        .call_method(
            Some("org.freedesktop.secrets"),
            session_a.as_str(),
            Some("org.freedesktop.Secret.Session"),
            "Close",
            &(),
        )
        .await
        .is_err());

    // Peer B opens a session and disconnects without calling Close -> reaper purges it.
    let (_, _session_b): (OwnedValue, OwnedObjectPath) = peer_b
        .call_method(
            Some("org.freedesktop.secrets"),
            "/org/freedesktop/secrets",
            Some("org.freedesktop.Secret.Service"),
            "OpenSession",
            &("plain", Value::from("")),
        )
        .await
        .unwrap()
        .body()
        .deserialize()
        .unwrap();
    assert_eq!(sessions.read().await.len(), 1);

    drop(peer_b);

    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while !sessions.read().await.is_empty() && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        sessions.read().await.is_empty(),
        "session reaper must purge sessions when their owning peer disconnects"
    );

    drop(peer_a);
    drop(server_conn);
}
