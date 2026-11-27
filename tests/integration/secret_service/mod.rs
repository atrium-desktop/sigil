//! `org.freedesktop.secrets` objects (`sigil-dbus-secrets`) served on a
//! private bus over a real `SigilService`.

mod collection_item_lifecycle;
mod create_item_replace;
mod get_secret_wire;
mod prompt_lifecycle;
mod session_lifecycle;
