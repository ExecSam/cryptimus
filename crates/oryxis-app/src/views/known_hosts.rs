//! Known SSH hosts list screen.

use iced::Widget as _;
use iced::border::Radius;
use iced::widget::button::Status as BtnStatus;
use iced::widget::{button, column, container, scrollable, text, Space};
use iced::{Background, Border, Color, Element, Length, Padding};

use crate::app::{KnownHostMessage, Message, Oryxis};
use crate::i18n::t;
use crate::theme::OryxisColors;
use crate::widgets::dir_row;

impl Oryxis {
    pub(crate) fn view_known_hosts(&self) -> Element<'_, Message> {
        // Header with a "Re-verify all" / "Clear all" action so users can wipe
        // every entry at once (e.g. when every host was auto-accepted by an
        // older build and they want the verification dialog back).
        let has_entries = !self.vaults.cur().known_hosts.is_empty();
        // Solid destructive style, matching the Logs "CLEAR ALL"
        // primary action. Only requests the wipe; the actual
        // ClearAllKnownHosts runs from the confirm dialog.
        let clear_all_btn: Element<'_, Message> = if has_entries {
            crate::widgets::header_plain(
                t("re_verify_all"),
                Message::KnownHost(KnownHostMessage::RequestClearAllKnownHosts),
            )
        } else {
            Space::new().boxed()
        };

        // Privacy reveal toggle, shown only when the global Privacy Mode is on
        // (known hosts follow the global setting). Same eye affordance as Logs.
        // `keynav_toolbar_slot` records each rendered action for the
        // keyboard router (push order == visual order here; the empty
        // state has no actions, so nothing is recorded there).
        self.keynav_toolbar_reset();
        let mut toolbar_items: Vec<Element<'_, Message>> = Vec::new();
        if has_entries {
            toolbar_items
                .push(self.keynav_toolbar_slot(crate::keynav::ToolbarItem::Primary, clear_all_btn));
        }
        toolbar_items.push(Space::new().width(Length::Fill).boxed());
        if self.privacy_global_active() {
            toolbar_items.push(self.keynav_toolbar_slot(
                crate::keynav::ToolbarItem::PrivacyReveal,
                crate::widgets::privacy_reveal_btn(self.vaults.cur().privacy.revealed),
            ));
        }
        // The band keeps its height with no button in it.
        toolbar_items.push(Space::new().height(30).boxed());
        let toolbar = crate::widgets::page_header(toolbar_items);

        if self.vaults.cur().known_hosts.is_empty() {
            // Nothing navigable in the empty state.
            self.keynav_clear_content();
            let empty = crate::widgets::empty_state(
                crate::ui_icons::Ico::Fingerprint.view(28.0, OryxisColors::t().text_primary),
                t("no_known_hosts_yet").to_string(),
                t("known_hosts_empty_desc").to_string(),
                None,
            );
            return column![toolbar, empty]
                .width(Length::Fill)
                .height(Length::Fill)
                .boxed();
        }

        let mut cards: Vec<Element<'_, Message>> = Vec::new();
        // Keyboard-navigation order: every entry (no filter on
        // this view). Enter triggers the row's only action, the
        // confirm-gated Remove.
        let available = (self.cur_window_size().width
            - self.vault_rail_width()
            - self.side_strip_reserve()
            - 2.0 * crate::widgets::PAGE_GUTTER)
            .max(0.0);
        let cols = crate::widgets::card_grid_columns(available, crate::app::CARD_WIDTH, 10.0);
        let order: Vec<_> =
            (0..self.vaults.cur().known_hosts.len()).map(crate::keynav::NavItem::KnownHost).collect();
        self.keynav_set_content_rows(order.chunks(cols).map(<[_]>::to_vec).collect());

        for (idx, kh) in self.vaults.cur().known_hosts.iter().enumerate() {
            let kb_selected = self.kn().selected_in(crate::keynav::FocusZone::Content)
                == Some(crate::keynav::NavItem::KnownHost(idx));
            let fp_short = if kh.fingerprint.len() > 40 {
                format!("{}...", &kh.fingerprint[..40])
            } else {
                kh.fingerprint.clone()
            };
            // Stored UTC; show it in the user's local timezone.
            let seen = kh
                .last_seen
                .with_timezone(&chrono::Local)
                .format("%Y-%m-%d %H:%M")
                .to_string();

            // The card's one action, behind the confirm dialog.
            let del_btn = crate::views::terminal::icon_tooltip(
                button(
                    container(
                        iced_fonts::lucide::trash().size(14).color(OryxisColors::t().text_secondary),
                    )
                    .center_x(Length::Fixed(26.0))
                    .center_y(Length::Fixed(26.0)),
                )
                .padding(0)
                .on_press(Message::KnownHost(KnownHostMessage::RequestDeleteKnownHost(idx)))
                .style(|_, status| button::Style {
                    background: matches!(status, BtnStatus::Hovered | BtnStatus::Pressed)
                        .then(|| Background::Color(OryxisColors::t().bg_selected)),
                    border: Border { radius: Radius::from(8.0), ..Default::default() },
                    ..Default::default()
                })
                .boxed(),
                t("remove"),
            );

            // Privacy Mode masks the hostname:port; the eye toggle in the
            // toolbar reveals. Known hosts aren't tied to a saved connection,
            // so this follows the global setting.
            let host_title = format!("{}:{}", kh.hostname, kh.port);
            let host_title = if self.privacy_global_active() && !self.vaults.cur().privacy.revealed {
                crate::widgets::mask_blocks(&host_title)
            } else {
                host_title
            };

            let entry = container(
                dir_row(vec![
                    crate::widgets::host_icon(
                        crate::widgets::resolve_host_icon_style(
                            None,
                            &self.vaults.cur().prefs.default_host_icon,
                        ),
                        crate::theme::tile_bg(),
                        &kh.hostname,
                        Some(crate::ui_icons::Ico::Fingerprint.view(20.0, Color::WHITE)),
                        40.0,
                    ),
                    Space::new().width(10).boxed(),
                    column![
                        text(host_title)
                            .size(14)
                            .font(crate::theme::system_ui_medium())
                            .color(OryxisColors::t().text_primary)
                            .wrapping(iced::widget::text::Wrapping::None),
                        Space::new().height(2),
                        text(kh.key_type.clone())
                            .size(11)
                            .color(OryxisColors::t().text_secondary)
                            .wrapping(iced::widget::text::Wrapping::None),
                    ]
                    .width(Length::Fill)
                    .align_x(crate::widgets::dir_align_x())
                    .clip(true)
                    .boxed(),
                    Space::new().width(8).boxed(),
                    del_btn,
                ]).align_y(iced::Alignment::Center),
            )
            .padding(Padding { top: 10.0, right: 12.0, bottom: 10.0, left: 12.0 })
            .width(Length::Fill)
            .style(|_| container::Style {
                background: Some(Background::Color(OryxisColors::t().bg_surface)),
                border: Border { radius: Radius::from(12.0), ..Default::default() },
                ..Default::default()
            });
            // The fingerprint and the last visit read on hover.
            let entry = crate::views::terminal::icon_tooltip_owned(
                entry.boxed(),
                format!("{fp_short}\n{} {seen}", t("last_seen")),
            );

            cards.push(crate::widgets::select_ring_opt(
                entry,
                12.0,
                kb_selected.then(|| OryxisColors::t().accent),
            ));
        }

        let list = scrollable(
            column![
                crate::widgets::section_title(t("known_hosts")),
                crate::widgets::distribute_card_grid(cards, cols, 10.0, 10.0),
            ]
            .padding(Padding {
                top: 0.0,
                right: crate::widgets::PAGE_GUTTER,
                bottom: 24.0,
                left: crate::widgets::PAGE_GUTTER,
            }),
        )
        // Stable id so the keyboard router can keep the selected row
        // scrolled into view.
        .id(iced::widget::Id::new("known-hosts-scroll"))
        .direction(crate::widgets::thin_scroll())
        .style(crate::widgets::thin_scroll_style)
        .height(Length::Fill);

        column![toolbar, list]
            .width(Length::Fill)
            .height(Length::Fill)
            .boxed()
    }
}
