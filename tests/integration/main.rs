//! Integration tier: real Sigil crates wired together inside one process.
//!
//! The server, vault service, D-Bus objects, and client are the production
//! types; only the process boundary, the bus (a private `dbus-daemon`), and
//! the GUI prompter (a shell script) are substituted. See `tests/README.md`.

mod client_lifecycle;
mod interactive_unlock;
mod portal_derivation;
mod recovery_key;
mod secret_service;
