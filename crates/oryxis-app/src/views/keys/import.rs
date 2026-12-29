//! Key import side panel (private/public/cert paste + browse). Split out of views/keys.rs.

use iced::Widget as _;
use super::*;
use iced::widget::column;

impl Oryxis {
    pub(crate) fn view_key_import_panel(&self) -> Element<'_, Message> {
        // Keyboard rows are recorded in visual order (row mode: Up/Down from any input).
        self.panel_nav_reset();
        let has_content = !self.vaults.cur().keys_ui.import_form.pem.is_empty();
        // Public-only rows (B3 security keys) save with no private
        // material at all, so a filled public line also arms Save.
        let can_save =
            has_content || !self.vaults.cur().keys_ui.import_form.public_key.trim().is_empty();
        let panel_title = if self.vaults.cur().keys_ui.import_form.editing_id.is_some() { t("edit_key") } else { t("add_key") };

        // Panel header
        let panel_header = crate::widgets::panel_header(
            panel_title,
            Vec::new(),
            Message::Keys(KeysMessage::HideKeyPanel),
        );

        // Name field
        let name_field = column![
            self.panel_nav_slot(
                crate::keynav::RowAction::input(iced::widget::Id::new("panel-key-import-name")),
                10.0,
                text_input(t("label"), &self.vaults.cur().keys_ui.import_form.label).size(crate::widgets::FIELD_TEXT_SIZE)
                    .id(iced::widget::Id::new("panel-key-import-name"))
                    .on_input(|v| Message::Keys(KeysMessage::KeyImportLabelChanged(v)))
                    .padding(crate::widgets::FIELD_PADDING)
                    .style(crate::widgets::rounded_input_style).align_x(dir_align_x())
                    .boxed(),
            ),
        ]
        .width(Length::Fill)
        .align_x(dir_align_x());

        // File selector: the same small "Browse..." affordance the
        // Certificate section header uses, so all three sections share
        // one visual pattern (label leading, Browse trailing).

        // Status indicator
        let file_status: Element<'_, Message> = if has_content {
            container(
                dir_row(vec![
                    iced_fonts::lucide::circle_check()
                        .size(13)
                        .color(OryxisColors::t().success)
                        .boxed(),
                    Space::new().width(6).boxed(),
                    text(
                        t("loaded_bytes")
                            .replacen("{bytes}", &self.vaults.cur().keys_ui.import_form.pem.len().to_string(), 1),
                    )
                    .size(12).color(OryxisColors::t().success).boxed(),
                ]).align_y(iced::Alignment::Center),
            )
            .padding(Padding { top: 4.0, right: 0.0, bottom: 4.0, left: 0.0 })
            .boxed()
        } else {
            Space::new().boxed()
        };

        // Editable key content (text_editor = multi-line)
        let editor = self.panel_nav_slot(
            crate::keynav::RowAction::input(iced::widget::Id::new("panel-key-import-content")),
            10.0,
            text_editor(&self.vaults.cur().keys_ui.import_content)
                .id(iced::widget::Id::new("panel-key-import-content"))
                .on_action(|v| Message::Keys(KeysMessage::KeyContentAction(v)))
                .padding(10)
                .height(90)
                .placeholder(t("private_key_ph"))
                .font(key_field_font(&self.vaults.cur().keys_ui.import_content).0)
                .size(key_field_font(&self.vaults.cur().keys_ui.import_content).1)
                .style(crate::widgets::rounded_editor_style)
                .boxed(),
        );

        // Passphrase prompt, shown only after import_key signals the key
        // is encrypted. The hint explains the one-time-decrypt model so
        // users understand we're not storing the passphrase anywhere.
        // Recorded only when rendered, so the keyboard row appears in
        // place between the content editor and the Save button.
        let passphrase_section: Element<'_, Message> = if self.vaults.cur().keys_ui.import_form.passphrase_required {
            // Keyboard rows: the field, then its reveal eye.
            self.panel_nav_record(crate::keynav::RowAction::input(
                iced::widget::Id::new("panel-key-import-passphrase"),
            ));
            column![
                Space::new().height(12),
                text(t("key_passphrase_label")).size(12).color(OryxisColors::t().text_secondary),
                Space::new().height(6),
                dir_row(vec![
                    iced_fonts::lucide::lock().size(13).color(OryxisColors::t().text_muted).boxed(),
                    Space::new().width(10).boxed(),
                    crate::widgets::password_input_with_eye_nav(
                        t("key_passphrase_placeholder"),
                        &self.vaults.cur().keys_ui.import_form.passphrase,
                        |v| Message::Keys(KeysMessage::KeyImportPassphraseChanged(v.into())),
                        Some(Message::Keys(KeysMessage::ImportKey)),
                        self.vaults.cur().keys_ui.import_form.passphrase_visible,
                        Message::Keys(KeysMessage::KeyImportPassphraseToggleVisibility),
                        10.0,
                        Some(iced::widget::Id::new("panel-key-import-passphrase")),
                        |eye| self.panel_nav_slot(
                            crate::keynav::RowAction::activate(
                                Message::Keys(KeysMessage::KeyImportPassphraseToggleVisibility),
                            ),
                            6.0,
                            eye,
                        ),
                    ),
                ]).align_y(iced::Alignment::Center),
                Space::new().height(6),
                text(t("key_passphrase_hint")).size(11).color(OryxisColors::t().text_muted),
            ]
            .width(Length::Fill)
            .align_x(dir_align_x())
            .boxed()
        } else {
            Space::new().boxed()
        };

        // Editable public-key line (B2.1, Termius parity): empty derives
        // from the private key on save; a pasted / edited line must match
        // the private key (the comment may differ, that is the point,
        // it is what the ssh-agent serves). Prefilled from `<key>.pub`
        // on browse and from the stored key on edit. A wrapping textarea
        // rather than a one-line input: OpenSSH public lines are far
        // wider than the panel.
        let public_section = column![
            Space::new().height(10),
            self.panel_nav_slot(
                crate::keynav::RowAction::input(iced::widget::Id::new("panel-key-import-public")),
                10.0,
                text_editor(&self.vaults.cur().keys_ui.import_public_content)
                    .id(iced::widget::Id::new("panel-key-import-public"))
                    .on_action(|v| Message::Keys(KeysMessage::KeyImportPublicAction(v)))
                    .placeholder(t("public_key"))
                    .padding(10)
                    .height(90)
                    .font(key_field_font(&self.vaults.cur().keys_ui.import_public_content).0)
                    .size(key_field_font(&self.vaults.cur().keys_ui.import_public_content).1)
                    .style(crate::widgets::rounded_editor_style)
                    .boxed(),
            ),
        ]
        .width(Length::Fill)
        .align_x(dir_align_x());

        // Attached-certificate section (B2): a paste field + Browse
        // button for a signed `-cert.pub` user certificate. Optional; the
        // auto-probe on file pick prefills it and raises the hint below.
        // Keyboard rows record in build order: Browse, then the field.
        let mut cert_section = column![
            Space::new().height(10),
            self.panel_nav_slot(
                crate::keynav::RowAction::input(iced::widget::Id::new("panel-key-import-cert")),
                10.0,
                text_editor(&self.vaults.cur().keys_ui.import_cert_content)
                    .id(iced::widget::Id::new("panel-key-import-cert"))
                    .on_action(|v| Message::Keys(KeysMessage::KeyImportCertAction(v)))
                    .placeholder(t("certificate"))
                    .padding(10)
                    .height(90)
                    .font(key_field_font(&self.vaults.cur().keys_ui.import_cert_content).0)
                    .size(key_field_font(&self.vaults.cur().keys_ui.import_cert_content).1)
                    .style(crate::widgets::rounded_editor_style)
                    .boxed(),
            ),
        ]
        .width(Length::Fill)
        .align_x(dir_align_x());
        cert_section = cert_section.push(Space::new().height(4).boxed()).push(self.panel_nav_slot(
            crate::keynav::RowAction::activate(Message::Keys(KeysMessage::BrowseCertFile)),
            6.0,
            button(text(t("cert_browse_file")).size(12).color(OryxisColors::t().text_secondary))
                .on_press(Message::Keys(KeysMessage::BrowseCertFile))
                .padding(Padding { top: 4.0, right: 6.0, bottom: 4.0, left: 6.0 })
                .style(|_, status| button::Style {
                    background: matches!(status, BtnStatus::Hovered | BtnStatus::Pressed)
                        .then(|| Background::Color(OryxisColors::t().bg_hover)),
                    border: Border { radius: Radius::from(6.0), ..Default::default() },
                    ..Default::default()
                })
                .boxed(),
        ));
        if self.vaults.cur().keys_ui.import_form.cert_detected {
            cert_section = cert_section.push(Space::new().height(6).boxed()).push(
                dir_row(vec![
                    iced_fonts::lucide::circle_check()
                        .size(12)
                        .color(OryxisColors::t().success)
                        .boxed(),
                    Space::new().width(6).boxed(),
                    text(t("cert_detected_hint")).size(11).color(OryxisColors::t().success).boxed(),
                ]).align_y(iced::Alignment::Center).boxed(),
            );
        }

        // Shared form chrome: inline error above the footer, disabled
        // Save while there is no key content (structural gating
        // instead of the old color-only hint that still took clicks).
        let browse_btn = self.panel_nav_slot(
            crate::keynav::RowAction::activate(Message::Keys(KeysMessage::BrowseKeyFile)),
            6.0,
            button(
                container(
                    text(t("import_from_key_file"))
                        .size(14)
                        .font(crate::theme::system_ui_bold())
                        .color(OryxisColors::t().button_text),
                )
                .center_x(Length::Fill)
                .center_y(Length::Fixed(36.0)),
            )
            .on_press(Message::Keys(KeysMessage::BrowseKeyFile))
            .padding(0)
            .width(Length::Fill)
            .style(|_, status| button::Style {
                background: Some(Background::Color(match status {
                    BtnStatus::Hovered | BtnStatus::Pressed => OryxisColors::t().button_bg_hover,
                    _ => OryxisColors::t().button_bg,
                })),
                border: Border { radius: Radius::from(8.0), ..Default::default() },
                ..Default::default()
            })
            .boxed(),
        );

        let panel_error = crate::widgets::form_error(self.vaults.cur().keys_ui.error.as_deref());
        let save_label = if self.vaults.cur().keys_ui.import_form.editing_id.is_some() { t("update_key") } else { t("save_key") };
        let footer = crate::widgets::form_footer(
            self.panel_nav_slot(
                crate::keynav::RowAction::activate(Message::Keys(KeysMessage::HideKeyPanel)),
                6.0,
                crate::widgets::form_cancel_button(Message::Keys(KeysMessage::HideKeyPanel)),
            ),
            self.panel_nav_slot(
                crate::keynav::RowAction::activate(Message::Keys(KeysMessage::ImportKey)),
                6.0,
                crate::widgets::form_save_button(
                    save_label,
                    can_save.then_some(Message::Keys(KeysMessage::ImportKey)),
                ),
            ),
        );

        let panel_content = column![
            panel_header,
            scrollable(
                column![
                    crate::widgets::panel_section(column![
                        name_field,
                        Space::new().height(10),
                        editor,
                        file_status,
                        passphrase_section,
                        public_section,
                        cert_section,
                    ]),
                    Space::new().height(15),
                    crate::widgets::panel_section(column![
                        key_drop_zone(self.os_drop_hover),
                        Space::new().height(20),
                        browse_btn,
                    ]),
                ]
                .padding(Padding { top: 0.0, right: 15.0, bottom: 15.0, left: 15.0 }),
            )
            .id(iced::widget::Id::new("side-panel-scroll"))
            .direction(crate::widgets::thin_scroll())
            .style(crate::widgets::thin_scroll_style)
            .height(Length::Fill),
            panel_error,
            footer,
        ]
        .height(Length::Fill);

        crate::widgets::side_panel_frame(panel_content.boxed(), self.vaults.cur().panel_width)
    }
}

/// Where a private key file can be dropped, lit while one hovers. The
/// whole panel takes the drop; this says so.
fn key_drop_zone<'a>(hover: bool) -> Element<'a, Message> {
    let c = OryxisColors::t();
    let ink = if hover { c.accent } else { c.text_secondary };
    container(
        column![
            iced_fonts::lucide::file_key().size(30).color(ink),
            Space::new().height(12),
            text(t("key_drop_hint")).size(12).color(ink),
        ]
        .align_x(iced::Alignment::Center),
    )
    .center_x(Length::Fill)
    .center_y(Length::Fixed(110.0))
    .style(move |_| container::Style {
        border: Border {
            radius: Radius::from(8.0),
            color: if hover { OryxisColors::t().accent } else { OryxisColors::t().bg_selected },
            width: 1.0,
        },
        ..Default::default()
    })
    .boxed()
}

/// Key material reads in a fixed-width face; the empty field's
/// placeholder like every other one.
fn key_field_font(content: &text_editor::Content) -> (iced::Font, f32) {
    if content.is_empty() {
        (crate::theme::system_ui(), crate::widgets::FIELD_TEXT_SIZE)
    } else {
        (iced::Font::MONOSPACE, 11.0)
    }
}
