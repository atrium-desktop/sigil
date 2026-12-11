//! Procedural 24x24 vector icons registered per Optics UI context.
//!
//! Optics intentionally avoids bundling third-party icon packs or SVG parsers;
//! these lightweight stroked vector paths render crisp at any DPI and follow
//! the active light/dark theme foreground color automatically.

use optics_app::ui::{IconId, IconPath, VectorIcon};
use optics_app::Ui;

/// Handle set for all runtime-registered icons used by `sigil-prompter`.
#[derive(Debug, Clone, Copy, Default)]
pub struct PrompterIcons {
    pub shield_lock: IconId,
    pub lock: IconId,
    pub key: IconId,
    pub eye: IconId,
    pub eye_off: IconId,
    pub alert: IconId,
}

impl PrompterIcons {
    /// Register all prompter icons on the given Optics `Ui` context.
    pub fn register(ui: &mut Ui) -> Self {
        Self {
            shield_lock: register_stroke(ui, shield_lock_path()),
            lock: register_stroke(ui, lock_path()),
            key: register_stroke(ui, key_path()),
            eye: register_stroke(ui, eye_path()),
            eye_off: register_stroke(ui, eye_off_path()),
            alert: register_stroke(ui, alert_path()),
        }
    }

    /// Unregister all runtime icons from the given Optics `Ui` context.
    pub fn unregister(&mut self, ui: &mut Ui) {
        for slot in [
            &mut self.shield_lock,
            &mut self.lock,
            &mut self.key,
            &mut self.eye,
            &mut self.eye_off,
            &mut self.alert,
        ] {
            if !slot.is_none() {
                ui.unregister_icon(*slot);
                *slot = IconId::NONE;
            }
        }
    }
}

fn register_stroke(ui: &mut Ui, path: IconPath) -> IconId {
    let icon = VectorIcon::new().stroke(path);
    ui.register_icon(&icon).unwrap_or(IconId::NONE)
}

/// Shield outline with a central keyhole emblem (24x24).
fn shield_lock_path() -> IconPath {
    IconPath::new()
        .move_to(12.0, 2.5)
        .line_to(19.5, 5.5)
        .line_to(19.5, 11.5)
        .cubic_to(19.5, 16.5, 16.2, 19.8, 12.0, 21.5)
        .cubic_to(7.8, 19.8, 4.5, 16.5, 4.5, 11.5)
        .line_to(4.5, 5.5)
        .close()
        .circle(12.0, 10.5, 2.0)
        .move_to(12.0, 12.5)
        .line_to(12.0, 15.8)
}

/// Classic padlock outline for password fields (24x24).
fn lock_path() -> IconPath {
    IconPath::new()
        .rect(5.0, 11.0, 14.0, 9.5)
        .move_to(8.0, 11.0)
        .line_to(8.0, 7.8)
        .cubic_to(8.0, 5.2, 9.8, 3.5, 12.0, 3.5)
        .cubic_to(14.2, 3.5, 16.0, 5.2, 16.0, 7.8)
        .line_to(16.0, 11.0)
        .circle(12.0, 15.6, 1.3)
}

/// Recovery key icon (24x24).
fn key_path() -> IconPath {
    IconPath::new()
        .circle(8.2, 12.0, 4.0)
        .move_to(12.2, 12.0)
        .line_to(20.5, 12.0)
        .move_to(17.2, 12.0)
        .line_to(17.2, 15.2)
        .move_to(20.2, 12.0)
        .line_to(20.2, 14.8)
}

/// Eye icon for revealing secrets (24x24).
fn eye_path() -> IconPath {
    IconPath::new()
        .move_to(2.5, 12.0)
        .quad_to(12.0, 4.5, 21.5, 12.0)
        .quad_to(12.0, 19.5, 2.5, 12.0)
        .close()
        .circle(12.0, 12.0, 3.0)
}

/// Crossed eye icon for hiding secrets (24x24).
fn eye_off_path() -> IconPath {
    IconPath::new()
        .move_to(2.5, 12.0)
        .quad_to(12.0, 4.5, 21.5, 12.0)
        .quad_to(12.0, 19.5, 2.5, 12.0)
        .close()
        .circle(12.0, 12.0, 2.8)
        .move_to(4.0, 4.0)
        .line_to(20.0, 20.0)
}

/// Warning triangle with exclamation mark (24x24).
fn alert_path() -> IconPath {
    IconPath::new()
        .move_to(12.0, 3.2)
        .line_to(21.0, 19.5)
        .line_to(3.0, 19.5)
        .close()
        .move_to(12.0, 9.2)
        .line_to(12.0, 14.0)
        .circle(12.0, 16.8, 0.9)
}
