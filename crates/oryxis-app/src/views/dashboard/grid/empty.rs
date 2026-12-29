//! Dashboard grid: empty state. Split out of views/dashboard/grid/mod.rs.

use super::*;
use iced::widget::column;

/// Width of the centered input and its button.
const BLOCK_WIDTH: f32 = 380.0;

impl Oryxis {
    /// Centered empty state shown when no hosts/groups/session groups
    /// exist, under the page header and its actions.
    pub(crate) fn dashboard_empty_state(&self) -> Element<'_, Message> {
        // Termius-style empty state, centered "Create host" with input
        let has_input = !self.cur_nav().quick_host_input.is_empty();
        let btn_bg = if has_input { OryxisColors::t().button_bg } else { OryxisColors::t().bg_selected };
        // An explicit connect target (user@, a port, an IP literal)
        // makes Enter / the button quick-connect directly instead of
        // opening the editor (issue #97, see `QuickHostContinue`), so
        // the button must say so instead of lying with "Continue".
        let connects_directly = oryxis_core::ssh_target::SshTarget::parse(
            self.cur_nav().quick_host_input.trim(),
        )
        .is_some_and(|t| t.is_explicit())
            && self.quick_connect_target(self.cur_nav().quick_host_input.trim()).is_some();

        let toolbar = self.dashboard_toolbar();
        let items: Vec<Element<'_, Message>> = vec![
            crate::widgets::empty_state_icon(
                crate::ui_icons::Ico::Hosts.view(28.0, OryxisColors::t().text_primary),
            ),
            Space::new().height(20).boxed(),
            text(crate::i18n::t("create_host_title"))
                .size(18)
                .font(crate::theme::system_ui_semibold())
                .color(OryxisColors::t().text_primary)
                .boxed(),
            Space::new().height(8).boxed(),
            text(crate::i18n::t("create_host_desc"))
                .size(14)
                .color(OryxisColors::t().text_secondary)
                .boxed(),
            Space::new().height(24).boxed(),
            // Hostname input. Enter on its keyboard row focuses it (the
            // id), typing then submits with the same Enter.
            self.content_action_slot(
                crate::keynav::RowAction::input(iced::widget::Id::new(QUICK_HOST_INPUT_ID)),
                8.0,
                text_input(t("type_ip_or_hostname"), &self.cur_nav().quick_host_input).size(crate::widgets::FIELD_TEXT_SIZE)
                    .id(QUICK_HOST_INPUT_ID)
                    .on_input(|v| Message::Navigation(NavigationMessage::QuickHostInput(v)))
                    // No submit binding while a side panel is open: the
                    // fork's `text_input` fires on_submit on ANY Enter,
                    // focused or not, and the empty state stays mounted
                    // BEHIND the host editor, so an Enter meant for the
                    // editor also landed here and rebuilt its form (the
                    // dispatcher's modal guard cannot help, the message
                    // itself must not exist). The click path is
                    // unaffected: the Continue button below keeps its
                    // own on_press.
                    .on_submit_maybe(
                        (!self.side_panel_open())
                            .then(|| Message::Navigation(NavigationMessage::QuickHostContinue)),
                    )
                    .padding(11)
                    .width(BLOCK_WIDTH)
                    .style(crate::widgets::rounded_input_style)
                    .align_x(dir_align_x())
                    .boxed(),
            ),
            Space::new().height(12).boxed(),
            // Continue button
            self.content_action_slot(
                crate::keynav::RowAction::activate(Message::Navigation(NavigationMessage::QuickHostContinue)),
                8.0,
                button(
                    container(
                        text(crate::i18n::t(if connects_directly {
                            "connect"
                        } else {
                            "continue_btn"
                        }))
                        .size(14)
                        .color(OryxisColors::t().text_primary),
                    )
                    .padding(Padding { top: 5.0, right: 0.0, bottom: 5.0, left: 0.0 })
                    .width(BLOCK_WIDTH)
                    .center_x(BLOCK_WIDTH),
                )
                .on_press(Message::Navigation(NavigationMessage::QuickHostContinue))
                .width(BLOCK_WIDTH)
                .style(move |_, status| {
                    // Hover / press lift the fill a step in both states
                    // (idle surface and the input-filled success fill).
                    let bg = match status {
                        BtnStatus::Hovered | BtnStatus::Pressed if has_input => {
                            OryxisColors::t().button_bg_hover
                        }
                        BtnStatus::Hovered | BtnStatus::Pressed => OryxisColors::t().bg_hover,
                        _ => btn_bg,
                    };
                    button::Style {
                        background: Some(Background::Color(bg)),
                        border: Border { radius: Radius::from(8.0), ..Default::default() },
                        ..Default::default()
                    }
                })
                .boxed(),
            ),
        ];

        let empty_state = container(column(items).align_x(iced::Alignment::Center)).center(Length::Fill);

        column![toolbar, empty_state].width(Length::Fill).height(Length::Fill).boxed()
    }
}

/// Text-input id of the quick-host field, shared by the widget and its
/// keyboard row (`RowAction::input` focuses by id).
const QUICK_HOST_INPUT_ID: &str = "empty-quick-host";


