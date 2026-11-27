//! Shared harnesses for the `integration` and `e2e` suites.
//!
//! - [`server::TestServer`]: a real `NativeIpcServer` + `SigilService` running
//!   inside the test process (integration tier).
//! - [`daemon::Daemon`]: the production `sigil` binary spawned as a separate,
//!   hermetic process on a private D-Bus (end-to-end tier).
//!
//! Both are built on `sigil-test-support`; see `docs/dev/testing.md`.

pub use sigil_test_support as support;

pub mod daemon;
pub mod server;

/// Default vault password used by fixtures.
pub const TEST_PASSWORD: &str = "correct horse battery staple";

/// A private `dbus-daemon` for tests that serve or call D-Bus objects.
///
/// Never use `zbus::connection::Builder::session()` in a test: that registers
/// names on the developer's real session bus. Returns `None` (after printing
/// a skip notice) when `dbus-daemon` is unavailable, unless
/// `SIGIL_TEST_REQUIRE_DBUS` is set, in which case it panics.
pub fn private_bus() -> Option<support::dbus::PrivateBus> {
    let bus = support::dbus::PrivateBus::start();
    if bus.is_none() {
        assert!(
            std::env::var_os("SIGIL_TEST_REQUIRE_DBUS").is_none(),
            "SIGIL_TEST_REQUIRE_DBUS is set but dbus-daemon could not be started"
        );
        eprintln!("SKIP: dbus-daemon unavailable; this test needs a private bus");
    }
    bus
}

/// Arm the standard watchdog and log capture for one test.
///
/// Every suite test starts with `let _t = common::begin("name");`.
pub fn begin(name: &str) -> support::Watchdog {
    support::log::init();
    support::Watchdog::arm(name, std::time::Duration::from_secs(30))
}
