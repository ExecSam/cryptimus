//! Host editor: the collapsible-section machinery of the two-tier form.
//!
//! The essential fields (label / address / port / username / password)
//! stay always visible in `mod.rs`; everything else lives under one of
//! the [`HostEditorSection`] headers, closed by default. Two contracts
//! keep this honest:
//!
//! - A closed section's body is NEVER BUILT (the `body` closure only
//!   runs while open): `panel_nav_slot` records keyboard rows at build
//!   time, so an ungated build would record invisible Tab targets.
//!   Same `empty()` discipline as the reduced Telnet / Serial forms.
//! - A closed header carries a summary of every non-default value it
//!   hides ([`Oryxis::hp_section_summary`]), so progressive disclosure
//!   never silently hides configured state. "Non-default" is measured
//!   against the untouched-host baseline, not against the user's
//!   new-connection defaults: the summary reports what is ACTIVE on
//!   this host, wherever the value came from. Group-inherited values
//!   (D4) are deliberately absent, they are not stored on the host and
//!   already announce themselves through the inline "inherited from"
//!   hints once the section is open.

use super::*;
use crate::state::HostEditorSection;
use iced::widget::column;

/// How many summary tokens a closed header spells out before the rest
/// collapse into a "+N" tail. Keeps a fully-configured host's header
/// to one or two lines in the ~400px drawer.
const SUMMARY_TOKENS_SHOWN: usize = 4;

/// How much of the note's first line a closed Note header shows: about
/// one line of the ~400px drawer.
const NOTE_SUMMARY_CHARS: usize = 48;

impl Oryxis {
    /// One collapsible section card: a chevron header that toggles on
    /// click / Enter (recorded as a panel keyboard row), the non-default
    /// summary while closed, and the body built by `body` only while
    /// open. The closure runs AFTER the header records, so keyboard
    /// rows land in visual order.
    pub(super) fn hp_section<'a>(
        &'a self,
        section: HostEditorSection,
        body: impl FnOnce() -> Element<'a, Message>,
    ) -> Element<'a, Message> {
        let open = self.host_editor_open_sections.contains(&section);
        let toggle = Message::Editor(EditorMessage::EditorSectionToggled(section));
        // Closed points at the content along the reading direction,
        // open points down (the platform-wide disclosure idiom).
        let chevron = if open {
            iced_fonts::lucide::chevron_down()
        } else if crate::i18n::is_rtl_layout() {
            iced_fonts::lucide::chevron_left()
        } else {
            iced_fonts::lucide::chevron_right()
        };
        // A glyph per section gives the closed stack a scannable
        // hierarchy: the eye finds "the key one" / "the globe one"
        // before reading a word.
        let glyph = match section {
            HostEditorSection::Note => iced_fonts::lucide::sticky_note(),
            HostEditorSection::Authentication => iced_fonts::lucide::key(),
            HostEditorSection::Network => iced_fonts::lucide::globe(),
            HostEditorSection::Compatibility => iced_fonts::lucide::wrench(),
            HostEditorSection::Integration => iced_fonts::lucide::blocks(),
            HostEditorSection::Terminal => iced_fonts::lucide::terminal(),
        };
        // Closed, a section reads as one more option of the card: its
        // name, and what it holds on the trailing edge.
        let c = OryxisColors::t();
        let summary = (!open).then(|| summary_line(self.hp_section_summary(section))).flatten();
        let mut cells = vec![
            glyph.size(14).color(c.text_muted).boxed(),
            Space::new().width(7).boxed(),
            text(t(section.title_key()))
                .size(crate::widgets::FIELD_TEXT_SIZE)
                .color(if open { c.text_primary } else { c.text_secondary })
                .wrapping(iced::widget::text::Wrapping::None)
                .boxed(),
            Space::new().width(10).boxed(),
            container(
                text(summary.unwrap_or_default())
                    .size(12)
                    .color(c.accent)
                    .wrapping(iced::widget::text::Wrapping::None),
            )
            .width(Length::Fill)
            .align_x(if crate::i18n::is_rtl_layout() {
                iced::alignment::Horizontal::Left
            } else {
                iced::alignment::Horizontal::Right
            })
            .clip(true)
            .boxed(),
        ];
        cells.push(Space::new().width(6).boxed());
        cells.push(chevron.size(14).color(c.text_muted).boxed());
        let header: Element<'a, Message> = self.panel_nav_slot(
            crate::keynav::RowAction::activate(toggle.clone()),
            crate::widgets::INPUT_RADIUS,
            button(
                container(dir_row(cells).align_y(iced::Alignment::Center))
                    .center_y(Length::Fixed(36.0))
                    .width(Length::Fill),
            )
            .on_press(toggle)
            .width(Length::Fill)
            .padding(Padding { top: 0.0, right: 10.0, bottom: 0.0, left: 10.0 })
            .style(|_, status| button::Style {
                background: matches!(status, BtnStatus::Hovered | BtnStatus::Pressed)
                    .then(|| Background::Color(OryxisColors::t().bg_hover)),
                border: Border {
                    radius: Radius::from(crate::widgets::INPUT_RADIUS),
                    color: OryxisColors::t().bg_selected,
                    width: 1.0,
                },
                ..Default::default()
            })
            .boxed(),
        );
        let mut col = column![header];
        if open {
            col = col
                .push(Space::new().height(GROUP_GAP).boxed())
                .push(body())
                .push(Space::new().height(GROUP_GAP).boxed());
        }
        col.width(Length::Fill).boxed()
    }

    /// The non-default values a closed `section` header must not hide:
    /// one short token per configured thing, existing row labels and
    /// raw values only (so no summary-specific i18n keys to keep in 23
    /// languages). Order follows the rows inside the section.
    pub(super) fn hp_section_summary(&self, section: HostEditorSection) -> Vec<String> {
        use oryxis_core::models::connection::{AddressFamily, AuthMethod};
        let form = &self.vaults.cur().editor_form;
        let mut tokens: Vec<String> = Vec::new();
        match section {
            HostEditorSection::Note => {
                // The first line with something on it: enough to tell a
                // host that has a note from one that does not, and
                // usually what the note is about. A heading's `#` marks
                // say nothing here.
                if let Some(line) = self.vaults.cur().editor_note.text()
                    .lines()
                    .map(|l| l.trim_start_matches('#').trim())
                    .find(|l| !l.is_empty())
                {
                    tokens.push(crate::util::elide_chars(line, NOTE_SUMMARY_CHARS));
                }
                tokens.extend(self.editor_fields().map(|(def, _)| def.name.clone()));
            }
            HostEditorSection::Authentication => {
                // An identity announces itself in the always-visible
                // credentials banner, so it is not repeated here; the
                // method / key only matter while no identity overrides
                // them.
                if form.selected_identity.is_none() {
                    if form.auth_method != AuthMethod::Auto {
                        tokens.push(crate::util::auth_method_label(&form.auth_method));
                    }
                    if matches!(
                        form.auth_method,
                        AuthMethod::Key | AuthMethod::Certificate | AuthMethod::Agent
                    ) && let Some(key) = &form.selected_key
                        && key != "(none)"
                    {
                        tokens.push(key.clone());
                    }
                }
                if form.agent_forwarding {
                    tokens.push(t("forward_ssh_agent").into());
                }
                if form.x11_forwarding {
                    tokens.push(t("forward_x11").into());
                }
                if form.use_totp || form.has_existing_totp {
                    // A protocol name, not a translatable label.
                    tokens.push("TOTP".into());
                }
            }
            HostEditorSection::Network => {
                if !form.jump_chain.is_empty() {
                    tokens.push(format!(
                        "{} ({})",
                        t("host_chaining"),
                        form.jump_chain.len()
                    ));
                }
                match form.proxy_kind {
                    crate::state::ProxyKind::None => {}
                    crate::state::ProxyKind::Identity(id) => tokens.push(
                        self.vaults.cur().proxy_identities
                            .iter()
                            .find(|pi| pi.id == id)
                            .map(|pi| pi.label.clone())
                            .unwrap_or_else(|| {
                                t("proxy_type_identity_deleted").into()
                            }),
                    ),
                    kind => tokens.push(kind.to_string()),
                }
                if !form.port_forwards.is_empty() {
                    tokens.push(format!(
                        "{} ({})",
                        t("port_forwarding"),
                        form.port_forwards.len()
                    ));
                }
                if !form.keepalive_interval.is_empty() {
                    tokens.push(format!(
                        "{}: {}",
                        t("host_keepalive"),
                        form.keepalive_interval
                    ));
                }
                if form.address_family != AddressFamily::Auto {
                    tokens.push(form.address_family.to_string());
                }
                if !form.mac_address.trim().is_empty() {
                    tokens.push(t("host_mac_address").into());
                }
                if form.auto_title.is_some() {
                    tokens.push(t("host_auto_title").into());
                }
            }
            HostEditorSection::Compatibility => {
                let pinned = crate::state::AlgoCategory::ALL
                    .iter()
                    .filter(|cat| form.algo_list(**cat).is_some())
                    .count();
                if pinned > 0 {
                    tokens.push(format!("{} ({pinned})", t("algo_overrides")));
                }
                if form.quirks
                    != oryxis_core::models::terminal_quirks::TerminalQuirks::default()
                {
                    tokens.push(t("quirks_section_title").into());
                }
                if !form.rekey_limit_mb.trim().is_empty() {
                    tokens.push(t("quirks_rekey_limit").into());
                }
            }
            HostEditorSection::Integration => {
                if form.mcp_enabled {
                    tokens.push(t("expose_to_mcp").into());
                }
                if form.monitor_enabled {
                    tokens.push(t("monitor_enable_host").into());
                }
                if !form.env_vars.is_empty() {
                    tokens.push(format!("{} ({})", t("env_vars"), form.env_vars.len()));
                }
                if !matches!(self.vaults.cur().editor_startup_choice, crate::state::StartupChoice::None) {
                    tokens.push(t("initial_command_label").into());
                }
                if form.login_script_id.is_some() {
                    tokens.push(t("login_script_label").into());
                }
                if !form.sftp_initial_path.trim().is_empty() {
                    tokens.push(t("host_sftp_initial_path").into());
                }
                if form.zmodem_drops {
                    tokens.push(t("host_zmodem_drops").into());
                }
            }
            HostEditorSection::Terminal => {
                if let Some(theme) = &form.terminal_theme {
                    tokens.push(theme.clone());
                }
                if form.icon_style.is_some() {
                    tokens.push(t("host_icon_style").into());
                }
                if let Some(encoding) = form.encoding.as_deref()
                    && encoding != "UTF-8"
                {
                    tokens.push(encoding.to_string());
                }
                if let Some(term) = form.terminal_type.as_deref()
                    && term != "xterm-256color"
                {
                    tokens.push(term.to_string());
                }
                if form.terminal_appearance.opacity.is_some() {
                    tokens.push(t("terminal_opacity").into());
                }
                if form.terminal_appearance.image.is_some() {
                    tokens.push(t("terminal_bg_image").into());
                }
                if !form.highlight_rules.rules.is_empty() || form.highlight_rules.replace {
                    tokens.push(format!(
                        "{} ({})",
                        t("highlight_rules"),
                        form.highlight_rules.rules.len()
                    ));
                }
                if let Some(on) = form.session_logging {
                    tokens.push(format!(
                        "{}: {}",
                        t("session_logging"),
                        t(if on { "session_log_on" } else { "session_log_off" })
                    ));
                }
                if form.privacy_mode.is_some() {
                    tokens.push(t("host_privacy_mode").into());
                }
                if form.sidebar_auto_open.is_some() {
                    tokens.push(t("sidebar_auto_open").into());
                }
            }
        }
        tokens
    }
}

/// Join the summary tokens into the closed header's one-liner,
/// spelling out the first few and folding the rest into "+N".
fn summary_line(tokens: Vec<String>) -> Option<String> {
    if tokens.is_empty() {
        return None;
    }
    let extra = tokens.len().saturating_sub(SUMMARY_TOKENS_SHOWN);
    let mut line = tokens
        .iter()
        .take(SUMMARY_TOKENS_SHOWN)
        .cloned()
        .collect::<Vec<_>>()
        .join(" · ");
    if extra > 0 {
        line.push_str(&format!(" · +{extra}"));
    }
    Some(line)
}
