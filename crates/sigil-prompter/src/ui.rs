//! Modern Optics immediate-mode view for `sigil-prompter`.

use crate::state::{
    Banner, BannerTone, PromptMode, PrompterState, FIELD_NEW_PASSWORD, FIELD_PRIMARY_SECRET,
};
use optics_app::ui::sys;
use optics_app::ui::{
    key, Align, AnnouncementPriority, Color, IconId, Insets, SegmentedControl, SegmentedItem,
    Shadow, Style,
};
use optics_app::{window, Frame, Input};

/// Build one complete frame of the prompter UI.
pub fn build(state: &mut PrompterState, frame: &mut Frame<'_>, input: &Input) {
    // SAFETY: `frame.as_raw()` is a live `optics_ui*` for this frame.
    let reduced_motion = unsafe { sys::optics_ui_reduced_motion(frame.as_raw()) };
    let needs_anim = state.tick(input.dt(), reduced_motion);

    if state.should_close {
        window::window_close();
        return;
    }

    if needs_anim {
        window::request_animation_frame();
    }

    // Global Escape cancels immediately; Return acts as a fallback submit when
    // no text field currently owns focus (fields handle Return via `submit_on_enter`).
    let mut fallback_return = false;
    for ev in input.pressed_keys() {
        if ev.key == key::ESCAPE {
            state.should_close = true;
            window::window_close();
            return;
        }
        if ev.key == key::RETURN {
            fallback_return = true;
        }
    }

    flush_announcement(state, frame);

    let is_recovery = state.mode.is_recovery();
    let bounds = state.mode.window_bounds();
    if state.applied_recovery_bounds != Some(is_recovery) {
        window::window_set_min_size(bounds.min.0, bounds.min.1);
        window::window_set_max_size(bounds.max.0, bounds.max.1);
        state.applied_recovery_bounds = Some(is_recovery);
    }

    let theme = frame.theme();
    let (display_w, display_h) = input.display_size();
    // Clamp the dialog's inner content area to the mode's max window bounds so
    // even a tiling compositor that ignores `xdg_toplevel_set_max_size` never
    // stretches the card or leaves awkward empty whitespace.
    let max_dialog_w = bounds.max.0 as f32;
    let max_dialog_h = bounds.max.1 as f32;
    let dialog_w = display_w.min(max_dialog_w);
    let dialog_h = display_h.min(max_dialog_h);
    let extra_x = ((display_w - dialog_w) * 0.5).max(0.0);
    let extra_y = ((display_h - dialog_h) * 0.5).max(0.0);

    let compact = is_recovery && dialog_h < 390.0;
    let pad_h = 20.0;
    let pad_v = if compact { 14.0 } else { 18.0 };
    let content_width = (dialog_w - pad_h * 2.0).max(240.0);
    let outer_pad = Insets::xy(pad_h + extra_x, pad_v + extra_y);
    let outer_gap = if compact { 9.0 } else { 12.0 };
    let mut trigger_submit = false;
    let mut trigger_cancel = false;
    let mut field_handled_return = false;
    let mut focus_target: Option<u64> = None;

    frame
        .column()
        .padding(outer_pad)
        .gap(outer_gap)
        .bg(theme.bg())
        .show(|frame| {
            build_header(state, content_width, frame);

            if !is_recovery {
                build_mode_switcher(state, frame);
            }

            build_form_card(
                state,
                compact,
                frame,
                &mut trigger_submit,
                &mut field_handled_return,
                &mut focus_target,
            );

            if let Some(banner) = state.banner.clone() {
                build_banner(&banner, state.icons.alert, content_width, compact, frame);
            }

            // Push footer cleanly to the bottom of the clamped dialog region.
            frame.flex(1.0);
            frame.spacer(0.0);

            build_footer(state, frame, &mut trigger_cancel, &mut trigger_submit);
        });

    if let Some(widget_id) = focus_target {
        if widget_id != 0 {
            // SAFETY: `widget_id` was produced by a widget built in this frame.
            unsafe { sys::optics_ui_set_focus(frame.as_raw(), widget_id) };
        }
    }

    if trigger_cancel {
        state.should_close = true;
        window::window_close();
        return;
    }

    if trigger_submit || (fallback_return && !field_handled_return) {
        state.submit();
        if state.busy {
            window::request_animation_frame();
        }
        flush_announcement(state, frame);
    }
}

fn flush_announcement(state: &mut PrompterState, frame: &mut Frame<'_>) {
    if let Some(msg) = state.pending_announcement.take() {
        frame.announce(&msg, AnnouncementPriority::Assertive);
    }
}

fn build_header(state: &PrompterState, content_width: f32, frame: &mut Frame<'_>) {
    let theme = frame.theme();
    let is_recovery = state.mode.is_recovery();
    let badge_tint = if is_recovery {
        theme.warning()
    } else {
        theme.accent()
    };
    let emblem_icon = if is_recovery {
        state.icons.alert
    } else {
        state.icons.shield_lock
    };

    let (title, subtitle) = match state.mode {
        PromptMode::UnlockPassword => (
            "Unlock Sigil Vault",
            "Enter your master password to unlock credentials for this session.",
        ),
        PromptMode::UnlockRecoveryKey => (
            "Unlock with Recovery Key",
            "Enter your emergency recovery key to restore vault access.",
        ),
        PromptMode::RecoverDesync => (
            "Recover Sigil Vault",
            "Re-sync your vault with your current system password.",
        ),
    };
    let subtitle_max_w = (content_width - 52.0).max(180.0);

    frame.row().gap(12.0).items_center().show(|frame| {
        // Elevated squircle security emblem.
        frame
            .column()
            .width(40.0)
            .height(40.0)
            .bg(badge_tint.with_alpha(28))
            .border(badge_tint.with_alpha(76))
            .border_width(1.0)
            .corner_radii(11.0)
            .corner_curvature(1.0)
            .align(Align::Center)
            .items_center()
            .show(|frame| {
                if !emblem_icon.is_none() {
                    frame.push_style(Style::new().with_fg(badge_tint));
                    frame.icon(emblem_icon, 20.0);
                    frame.pop_style();
                }
            });

        // Title, optional status pill, and wrapped subtitle.
        frame.column().flex(1.0).gap(2.0).show(|frame| {
            frame.row().gap(8.0).items_center().show(|frame| {
                frame.text(title).size(16.0).weight(650.0).show();

                if is_recovery {
                    frame
                        .row()
                        .padding_xy(8.0, 2.0)
                        .bg(theme.warning().with_alpha(28))
                        .border(theme.warning().with_alpha(96))
                        .border_width(1.0)
                        .corner_radii(999.0)
                        .items_center()
                        .show(|frame| {
                            frame
                                .text("Desynced")
                                .size(11.0)
                                .weight(600.0)
                                .color(theme.warning())
                                .show();
                        });
                }
            });

            frame
                .text(subtitle)
                .size(12.5)
                .color(theme.fg().with_alpha(168))
                .wrap(true)
                .max_width(subtitle_max_w)
                .show();
        });
    });
}

fn build_mode_switcher(state: &mut PrompterState, frame: &mut Frame<'_>) {
    let mut tab = state.mode.unlock_tab_index();
    let items = [
        SegmentedItem::icon_text(state.icons.lock, "Password"),
        SegmentedItem::icon_text(state.icons.key, "Recovery Key"),
    ];
    let control = SegmentedControl::new("sigil-unlock-mode")
        .height(30.0)
        .min_item_width(110.0)
        .compact(false);

    if control.show(frame, &items, &mut tab) && !state.busy {
        let next = if tab == 1 {
            PromptMode::UnlockRecoveryKey
        } else {
            PromptMode::UnlockPassword
        };
        state.set_mode(next);
    }
}

fn build_form_card(
    state: &mut PrompterState,
    compact: bool,
    frame: &mut Frame<'_>,
    trigger_submit: &mut bool,
    field_handled_return: &mut bool,
    focus_target: &mut Option<u64>,
) {
    let theme = frame.theme();
    let has_error = matches!(
        state.banner.as_ref().map(|b| b.tone),
        Some(BannerTone::Error)
    );
    let dx = state.shake_offset_px();
    let pad_v = if compact { 10.0 } else { 14.0 };
    let card_gap = if compact { 8.0 } else { 10.0 };
    let field_h = if compact { 32.0 } else { 34.0 };
    let card_padding = Insets::trbl(pad_v, (14.0 - dx).max(4.0), pad_v, (14.0 + dx).max(4.0));

    let (primary_label, primary_placeholder, primary_icon) = match state.mode {
        PromptMode::UnlockPassword => {
            ("Master Password", "Enter master password", state.icons.lock)
        }
        PromptMode::UnlockRecoveryKey => (
            "Emergency Recovery Key",
            "Enter recovery key",
            state.icons.key,
        ),
        PromptMode::RecoverDesync => (
            "Previous Password or Recovery Key",
            "Previous password or key",
            state.icons.key,
        ),
    };

    let card_shadow = Shadow::new(0.0, 2.0, 12.0, 0.0, Color::rgba(0, 0, 0, 28));

    frame
        .column()
        .padding(card_padding)
        .gap(card_gap)
        .bg(theme.surface_elevated())
        .border(if has_error {
            theme.error().with_alpha(120)
        } else {
            theme.border()
        })
        .border_width(1.0)
        .corner_radii(12.0)
        .corner_curvature(1.0)
        .shadow(card_shadow)
        .show(|frame| {
            // Primary secret field.
            frame
                .column()
                .gap(if compact { 4.0 } else { 6.0 })
                .show(|frame| {
                    frame
                        .text(primary_label)
                        .size(12.0)
                        .weight(600.0)
                        .color(theme.fg().with_alpha(196))
                        .show();

                    let field_resp = build_secret_row(
                        frame,
                        FIELD_PRIMARY_SECRET,
                        &mut state.primary_secret,
                        primary_placeholder,
                        primary_icon,
                        &mut state.reveal_primary,
                        state.icons.eye,
                        state.icons.eye_off,
                        "toggle-primary-visibility",
                        state.busy,
                        has_error,
                        field_h,
                    );

                    if field_resp.changed {
                        state.clear_error_banner();
                    }

                    if state.focus_request == Some(FIELD_PRIMARY_SECRET) {
                        *focus_target = Some(field_resp.id);
                        state.focus_request = None;
                    }

                    if field_resp.submitted {
                        *field_handled_return = true;
                        if state.mode == PromptMode::RecoverDesync
                            && state.new_password.as_str().is_empty()
                        {
                            state.focus_request = Some(FIELD_NEW_PASSWORD);
                        } else {
                            *trigger_submit = true;
                        }
                    }
                });

            // Secondary field for desync self-healing recovery.
            if state.mode == PromptMode::RecoverDesync {
                frame
                    .column()
                    .gap(if compact { 4.0 } else { 6.0 })
                    .show(|frame| {
                        frame
                            .text("Current System Password")
                            .size(12.0)
                            .weight(600.0)
                            .color(theme.fg().with_alpha(196))
                            .show();

                        let new_resp = build_secret_row(
                            frame,
                            FIELD_NEW_PASSWORD,
                            &mut state.new_password,
                            "Current login password",
                            state.icons.lock,
                            &mut state.reveal_new_password,
                            state.icons.eye,
                            state.icons.eye_off,
                            "toggle-new-password-visibility",
                            state.busy,
                            false,
                            field_h,
                        );

                        if new_resp.changed {
                            state.clear_error_banner();
                        }

                        if state.focus_request == Some(FIELD_NEW_PASSWORD) {
                            *focus_target = Some(new_resp.id);
                            state.focus_request = None;
                        }

                        if new_resp.submitted {
                            *field_handled_return = true;
                            *trigger_submit = true;
                        }
                    });
            }

            // Busy progress strip while Argon2id key derivation runs on the worker thread.
            if state.busy {
                frame.row().gap(10.0).items_center().show(|frame| {
                    let status_text = if state.mode.is_recovery() {
                        "Re-synchronizing vault..."
                    } else {
                        "Verifying credentials..."
                    };
                    frame
                        .text(status_text)
                        .size(12.0)
                        .color(theme.fg().with_alpha(160))
                        .flex(1.0)
                        .show();
                    frame.progress(state.busy_progress(), 130.0, 5.0);
                });
            }
        });
}

#[allow(clippy::too_many_arguments)]
fn build_secret_row(
    frame: &mut Frame<'_>,
    id: &str,
    buf: &mut optics_app::ui::TextBuf,
    placeholder: &str,
    leading_icon: IconId,
    reveal: &mut bool,
    eye_icon: IconId,
    eye_off_icon: IconId,
    toggle_id: &str,
    busy: bool,
    error_highlight: bool,
    row_height: f32,
) -> optics_app::ui::Response {
    let theme = frame.theme();
    let (_, resp) = frame.row().gap(8.0).items_center().show(|frame| {
        let mut field = frame
            .field(id, buf)
            .placeholder(placeholder)
            .password(!*reveal)
            .readonly(busy)
            .submit_on_enter(true)
            .radius(8.0)
            .flex(1.0)
            .height(row_height);

        if !leading_icon.is_none() {
            field = field.leading(leading_icon, 16.0);
        }

        if error_highlight {
            field = field.style(
                Style::new()
                    .with_corner_radius(8.0)
                    .with_border(theme.error()),
            );
        }

        let resp = field.show();

        let toggle_icon = if *reveal { eye_off_icon } else { eye_icon };
        let tip = if *reveal {
            "Hide secret"
        } else {
            "Show secret"
        };
        if !toggle_icon.is_none() {
            let toggle = frame
                .icon_action(toggle_id, toggle_icon)
                .size(row_height, row_height)
                .active(*reveal)
                .disabled(busy)
                .tooltip(tip)
                .show();
            if toggle.clicked {
                *reveal = !*reveal;
            }
        } else {
            let label = if *reveal { "Hide" } else { "Show" };
            let toggle = frame
                .action(label)
                .id(toggle_id)
                .subtle()
                .height(row_height)
                .disabled(busy)
                .tooltip(tip)
                .show();
            if toggle.clicked {
                *reveal = !*reveal;
            }
        }

        resp
    });
    resp
}

fn build_banner(
    banner: &Banner,
    alert_icon: IconId,
    content_width: f32,
    compact: bool,
    frame: &mut Frame<'_>,
) {
    let theme = frame.theme();
    let (accent, bg_alpha, border_alpha) = match banner.tone {
        BannerTone::Error => (theme.error(), 22, 96),
        BannerTone::Warning => (theme.warning(), 24, 96),
    };
    let text_max_w = (content_width - 52.0).max(180.0);

    frame
        .row()
        .padding_xy(12.0, if compact { 7.0 } else { 10.0 })
        .gap(10.0)
        .bg(accent.with_alpha(bg_alpha))
        .border(accent.with_alpha(border_alpha))
        .border_width(1.0)
        .corner_radii(10.0)
        .corner_curvature(1.0)
        .items_center()
        .show(|frame| {
            if !alert_icon.is_none() {
                frame.push_style(Style::new().with_fg(accent));
                frame.icon(alert_icon, 16.0);
                frame.pop_style();
            }

            frame
                .text(&banner.message)
                .size(if compact { 12.0 } else { 12.5 })
                .color(accent)
                .wrap(true)
                .max_width(text_max_w)
                .flex(1.0)
                .show();
        });
}

fn build_footer(
    state: &mut PrompterState,
    frame: &mut Frame<'_>,
    trigger_cancel: &mut bool,
    trigger_submit: &mut bool,
) {
    let theme = frame.theme();

    frame.row().gap(10.0).items_center().show(|frame| {
        if state.mode.is_recovery() {
            if frame
                .action("Back")
                .subtle()
                .height(34.0)
                .tooltip("Return to standard unlock")
                .disabled(state.busy)
                .show()
                .clicked
            {
                state.set_mode(PromptMode::UnlockPassword);
            }
        } else {
            frame
                .text("Esc to cancel")
                .size(11.5)
                .color(theme.fg().with_alpha(120))
                .show();
        }

        frame.flex(1.0);
        frame.spacer(0.0);

        if frame.action("Cancel").subtle().height(34.0).show().clicked {
            *trigger_cancel = true;
        }

        let submit_label = if state.busy {
            if state.mode.is_recovery() {
                "Syncing..."
            } else {
                "Unlocking..."
            }
        } else if state.mode.is_recovery() {
            "Recover & Unlock"
        } else {
            "Unlock"
        };

        if frame
            .action(submit_label)
            .primary()
            .height(34.0)
            .disabled(!state.can_submit())
            .show()
            .clicked
        {
            *trigger_submit = true;
        }
    });
}
