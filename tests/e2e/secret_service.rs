//! `org.freedesktop.secrets` as seen by a D-Bus client on the private bus.

use std::time::Duration;

use sigil_tests::{begin, daemon::Daemon, TEST_PASSWORD};
use zbus::zvariant::{OwnedObjectPath, OwnedValue, Value};

const SERVICE: &str = "org.freedesktop.secrets";
const PATH: &str = "/org/freedesktop/secrets";
const IFACE: &str = "org.freedesktop.Secret.Service";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn service_is_registered_and_exposes_login_collection() {
    let _t = begin("e2e::secret_service::service_is_registered_and_exposes_login_collection");
    let Some(daemon) = Daemon::builder("e2e-dbus")
        .unlocked_with(TEST_PASSWORD)
        .start()
    else {
        return;
    };
    let conn = tokio::time::timeout(
        Duration::from_secs(5),
        zbus::connection::Builder::address(daemon.bus_address())
            .unwrap()
            .build(),
    )
    .await
    .expect("connect to private bus")
    .unwrap();

    let dbus = zbus::fdo::DBusProxy::new(&conn).await.unwrap();
    let owned = dbus
        .name_has_owner(SERVICE.try_into().unwrap())
        .await
        .unwrap();
    assert!(owned, "daemon must own {SERVICE} on the private bus");

    let service = zbus::Proxy::new(&conn, SERVICE, PATH, IFACE).await.unwrap();

    let (_output, session): (OwnedValue, OwnedObjectPath) = service
        .call("OpenSession", &("plain", Value::from("")))
        .await
        .expect("OpenSession(plain)");
    assert!(
        session
            .as_str()
            .starts_with("/org/freedesktop/secrets/session/"),
        "unexpected session path {session}"
    );

    let collections: Vec<OwnedObjectPath> = service.get_property("Collections").await.unwrap();
    assert!(
        collections
            .iter()
            .any(|c| c.as_str() == "/org/freedesktop/secrets/collection/login"),
        "login collection missing: {collections:?}"
    );

    let alias: OwnedObjectPath = service
        .call("ReadAlias", &("default",))
        .await
        .expect("ReadAlias(default)");
    assert_eq!(alias.as_str(), "/org/freedesktop/secrets/collection/login");
}
