use clap::Parser;
use optics_app::ui::{key, AnnouncementPriority, TextBuf};
use optics_app::{window, Application, Config, Frame, Input};
use sigil_client::SigilSyncClient;

/// Interactive graphical credential prompter for Sigil vault.
#[derive(Parser, Debug)]
#[command(
    name = "sigil-prompter",
    author,
    version,
    about = "Interactive graphical credential prompter for Sigil vault"
)]
struct Cli {}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let _cli = Cli::parse();

    let mut state = PrompterState::new();
    let config = Config::new("Vault Unlock")?
        .app_id("org.sigil.Prompter")?
        .size(420, 260);

    Application::run(config, move |frame, input| state.build(frame, input))?;

    Ok(())
}

struct PrompterState {
    password: TextBuf,
    error_message: Option<&'static str>,
    pending_announcement: Option<&'static str>,
}

impl PrompterState {
    fn new() -> Self {
        Self {
            password: TextBuf::new(256, ""),
            error_message: None,
            pending_announcement: None,
        }
    }

    fn set_error(&mut self, msg: &'static str) {
        self.error_message = Some(msg);
        self.pending_announcement = Some(msg);
    }

    fn submit(&mut self) {
        let text = self.password.as_str();
        let pwd = text.trim();
        if pwd.is_empty() {
            self.set_error("Password cannot be empty.");
        } else {
            let res = send_password(pwd);
            // Immediately wipe password from UI memory buffer with compiler fence
            self.password.set("");
            std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
            match res {
                Ok(_) => {
                    window::window_close();
                }
                Err(UnlockError::Desynced) => {
                    self.set_error(
                        "Vault desynchronized! Run 'sigil recover' in terminal to sync.",
                    );
                }
                Err(_) => {
                    self.set_error("Incorrect password. Please try again.");
                }
            }
        }
    }

    fn build(&mut self, frame: &mut Frame, input: &Input) {
        for ev in input.pressed_keys() {
            if ev.key == key::ESCAPE {
                window::window_close();
                return;
            }
            if ev.key == key::RETURN {
                self.submit();
                if let Some(msg) = self.pending_announcement.take() {
                    frame.announce(msg, AnnouncementPriority::Assertive);
                }
                return;
            }
        }

        if let Some(msg) = self.pending_announcement.take() {
            frame.announce(msg, AnnouncementPriority::Assertive);
        }

        let mut trigger_submit = false;
        let mut trigger_cancel = false;

        frame
            .column()
            .padding(24.0)
            .gap(12.0)
            .items_center()
            .show(|frame| {
                frame
                    .text("Enter Vault Password")
                    .size(18.0)
                    .weight(600.0)
                    .show();

                let muted = frame.theme().fg().with_alpha(160);
                frame
                    .text("Please provide the master password to continue.")
                    .color(muted)
                    .show();

                frame.spacer(4.0);

                let field = frame
                    .field("##pwd", &mut self.password)
                    .placeholder("Master Password")
                    .password(true)
                    .show();
                if field.changed && self.error_message.is_some() {
                    self.error_message = None;
                }

                if let Some(err) = self.error_message {
                    let err_color = frame.theme().error();
                    frame
                        .text(err)
                        .size(12.0)
                        .color(err_color)
                        .wrap(true)
                        .show();
                } else {
                    frame.spacer(14.0);
                }

                frame.spacer(4.0);

                frame.row().gap(16.0).items_center().show(|frame| {
                    if frame.action("Cancel").subtle().show().clicked {
                        trigger_cancel = true;
                    }
                    if frame.action("Unlock").primary().show().clicked {
                        trigger_submit = true;
                    }
                });
            });

        if trigger_cancel {
            window::window_close();
        } else if trigger_submit {
            self.submit();
            if let Some(msg) = self.pending_announcement.take() {
                frame.announce(msg, AnnouncementPriority::Assertive);
            }
        }
    }
}

impl Drop for PrompterState {
    fn drop(&mut self) {
        self.password.set("");
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

enum UnlockError {
    IncorrectPassword,
    Desynced,
}

fn send_password(password: &str) -> Result<(), UnlockError> {
    let client = SigilSyncClient::connect_default();
    match client.unlock_with_password(password) {
        Ok(_) => Ok(()),
        Err(sigil_client::ClientError::Desynced) => Err(UnlockError::Desynced),
        Err(_) => Err(UnlockError::IncorrectPassword),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_prompter_state_validation() {
        let mut state = PrompterState::new();
        assert_eq!(state.error_message, None);

        // Empty password triggers error
        state.submit();
        assert_eq!(state.error_message, Some("Password cannot be empty."));

        // Whitespace only also triggers error
        state.password = TextBuf::new(256, "   ");
        state.submit();
        assert_eq!(state.error_message, Some("Password cannot be empty."));
    }

    // Headless frames drive the real widget tree through Optics without a GPU
    // or compositor. `window::window_close` is a no-op with no active window.
    // Every case keeps the password empty so `send_password` never contacts a
    // daemon.

    fn input() -> Input {
        Input::new((420.0, 260.0), 1.0 / 60.0)
    }

    fn run_frame(ui: &mut optics_app::Ui, state: &mut PrompterState, input: &Input) {
        ui.frame(input, |frame| state.build(frame, input));
    }

    #[test]
    fn headless_frames_build_prompt_and_error_states() {
        let mut ui = optics_app::Ui::headless().expect("headless ui");
        let mut state = PrompterState::new();

        run_frame(&mut ui, &mut state, &input());
        assert_eq!(state.error_message, None);

        state.set_error("Password cannot be empty.");
        run_frame(&mut ui, &mut state, &input());
        assert_eq!(state.error_message, Some("Password cannot be empty."));
        assert_eq!(state.pending_announcement, None);
    }

    #[test]
    fn return_key_submits_from_anywhere() {
        let mut ui = optics_app::Ui::headless().expect("headless ui");
        let mut state = PrompterState::new();
        run_frame(&mut ui, &mut state, &input());

        let mut enter = input();
        enter.push_key(key::RETURN, true, false);
        run_frame(&mut ui, &mut state, &enter);
        assert_eq!(state.error_message, Some("Password cannot be empty."));
        assert_eq!(state.pending_announcement, None);
    }

    #[test]
    fn escape_key_does_not_submit() {
        let mut ui = optics_app::Ui::headless().expect("headless ui");
        let mut state = PrompterState::new();
        run_frame(&mut ui, &mut state, &input());

        let mut escape = input();
        escape.push_key(key::ESCAPE, true, false);
        run_frame(&mut ui, &mut state, &escape);
        assert_eq!(state.error_message, None);
    }

    #[test]
    fn key_release_is_ignored() {
        let mut ui = optics_app::Ui::headless().expect("headless ui");
        let mut state = PrompterState::new();
        run_frame(&mut ui, &mut state, &input());

        let mut released = input();
        released.push_key(key::RETURN, false, false);
        run_frame(&mut ui, &mut state, &released);
        assert_eq!(state.error_message, None);
    }
}
