//! Keys screen: toolbar, key + identity card grids. Split out of views/keys.rs.

use iced::Widget as _;
use super::*;
use iced::widget::column;

impl Oryxis {
    pub(crate) fn view_keys(&self) -> Element<'_, Message> {
        // ── Header toolbar ──
        let add_btn: Element<'_, Message> = crate::widgets::bounds_reporter(
            dir_row(vec![
                crate::widgets::header_add_split(
                    t("new_key_btn"),
                    Message::Keys(KeysMessage::ShowKeyPanel),
                ),
                Space::new().width(2).boxed(),
                crate::widgets::header_chevron(Message::Keys(KeysMessage::ToggleKeychainAddMenu)),
            ])
            .align_y(iced::Alignment::Center)
            .boxed(),
            self.toolbar_split_btn_bounds.clone(),
        );

        let sort_btn = crate::widgets::bounds_reporter(
            crate::widgets::sort_toolbar_button(
                crate::state::SortMenuKind::Keys,
                self.vaults.cur().keys_sort,
            ),
            self.toolbar_sort_btn_bounds.clone(),
        );

        // Responsive collapse: search yields first, then folds to an
        // icon; when the buttons can't fit they all move into a `…` menu.
        // `keynav_toolbar_slot` records each rendered action for the
        // keyboard router (push order == visual order here).
        let (search_collapsed, buttons_overflow) = self.toolbar_tiers();
        self.keynav_toolbar_reset();
        let mut row_items = self.page_header_lead(buttons_overflow, add_btn);
        if !buttons_overflow {
            row_items.push(Space::new().width(10).boxed());
            row_items.push(crate::widgets::header_link(
                crate::ui_icons::Ico::Certificate,
                t("certificate"),
                Message::Keys(KeysMessage::ShowKeyPanelCertFocus),
            ));
        }
        self.page_header_search(&mut row_items, search_collapsed);
        if !buttons_overflow {
            row_items.push(Space::new().width(6).boxed());
            row_items.push(self.keynav_toolbar_slot(crate::keynav::ToolbarItem::Sort, sort_btn));
        }
        let toolbar = crate::widgets::page_header(row_items);

        let search_bar: Element<'_, Message> = Space::new().boxed();

        // ── Status message ──
        // While the import / identity sidebars are open, the panel surfaces
        // its own error/success right next to the field that caused it
        // duplicating the message in the main keychain area is just noise.
        let panel_open =
            self.vaults.cur().panels.key_panel || self.vaults.cur().panels.identity_panel || self.vaults.cur().panels.key_generate_panel;
        let status: Element<'_, Message> = if panel_open {
            Space::new().boxed()
        } else if let Some(err) = &self.vaults.cur().keys_ui.error {
            container(text(err.clone()).size(12).color(OryxisColors::t().error).boxed())
                .padding(Padding { top: 0.0, right: 24.0, bottom: 8.0, left: 24.0 })
                .boxed()
        } else if let Some(ok) = &self.vaults.cur().keys_ui.success {
            container(text(ok.clone()).size(12).color(OryxisColors::t().success).boxed())
                .padding(Padding { top: 0.0, right: 24.0, bottom: 8.0, left: 24.0 })
                .boxed()
        } else {
            Space::new().boxed()
        };

        // ── Keys grid ──
        // Section title in a Fill container so it anchors to the
        // card grid's leading edge (column align_x can push a
        // shrink-fit text past the card border otherwise).
        let section_title = crate::widgets::section_title(t("keys_section"));

        let search_lower = self.vaults.cur().keys_ui.search.to_lowercase();
        let mut key_order: Vec<usize> = (0..self.vaults.cur().keys.len()).collect();
        self.vaults.cur().keys_sort.sort_items(
            &mut key_order,
            |&i| self.vaults.cur().keys[i].label.clone(),
            |&i| self.vaults.cur().keys[i].created_at,
        );
        let filtered_keys: Vec<(usize, &SshKey)> = key_order
            .into_iter()
            .map(|i| (i, &self.vaults.cur().keys[i]))
            .filter(|(_, k)| {
                search_lower.is_empty() || k.label.to_lowercase().contains(&search_lower)
            })
            .collect();

        let mut cards: Vec<Element<'_, Message>> = Vec::new();

        // The full-page empty state only applies when the whole keychain
        // is empty: a vault with identities but no SSH keys must still
        // render the identities section below (issue #70, credentials
        // looked "lost" because this early return hid them).
        if self.vaults.cur().keys.is_empty() && self.vaults.cur().identities.is_empty() {
            // The header stays, with the actions that fill this page.
            // Side panels are hoisted to `view_main` (active_side_panel).
            self.keynav_clear_content();
            let empty_state = crate::widgets::empty_state(
                crate::ui_icons::Ico::Key.view(28.0, OryxisColors::t().text_primary),
                t("add_key_title").to_string(),
                t("add_key_desc").to_string(),
                None,
            );
            return column![toolbar, status, empty_state]
                .width(Length::Fill)
                .height(Length::Fill)
                .boxed();
        } else if filtered_keys.is_empty() && !self.vaults.cur().keys.is_empty() {
            let no_results = container(
                text(t("no_keys_match")).size(13).color(OryxisColors::t().text_muted),
            )
            .padding(24)
            .width(CARD_WIDTH);
            cards.push(no_results.boxed());
        }

        for &(idx, key) in &filtered_keys {
            let algo = format!("{} {}", t("type_label"), key.algorithm);
            let key_style = crate::widgets::resolve_host_icon_style(
                None,
                &self.vaults.cur().prefs.default_host_icon,
            );
            let glyph_el: Element<'_, Message> =
                crate::ui_icons::Ico::Key.view(20.0, Color::WHITE);
            let icon_box = crate::widgets::host_icon(
                key_style,
                crate::theme::tile_bg(),
                &key.label,
                Some(glyph_el),
                40.0,
            );

            // Floating ⋮ kebab: lives in a Stack overlay on the trailing
            // corner so it doesn't take inline width. Always mounted with
            // a transparent glyph + no-hover bg when not active so the
            // surrounding MouseArea bounds stay stable.
            let key_kb_selected = self.kn().selected_in(crate::keynav::FocusZone::Content)
                == Some(crate::keynav::NavItem::Key(idx));
            let key_show_dots = self.cur_nav().hover.key_card == Some(idx)
                || self.vaults.cur().keys_ui.context_menu == Some(idx)
                || key_kb_selected;
            let key_rtl = crate::i18n::is_rtl_layout();
            // Match the dashboard host-card geometry exactly: the host
            // card wraps its row in `container(...).padding(...)` and
            // lets the outer button add its `DEFAULT_PADDING` (5/10/5
            // /10), producing a 13/16/13/12 effective padding. Since
            // keychain cards override `button.padding()` directly,
            // they need explicit values that match that effective
            // size, otherwise they render ~10 px shorter and ~4 px
            // tighter on the leading edge than the host cards next to
            // them. Trailing stays at 24 to clear the kebab overlay.
            let card_pad_trailing = 24.0_f32;
            let card_padding = if key_rtl {
                Padding { top: 10.0, right: 12.0, bottom: 10.0, left: card_pad_trailing }
            } else {
                Padding { top: 10.0, right: card_pad_trailing, bottom: 10.0, left: 12.0 }
            };

            // Subtitle line: the algorithm, plus a type flag (B2.1 /
            // B3, Termius-style: the row reads as the key's kind). A
            // security key wins over the certificate flag when both
            // apply, it is the more load-bearing fact (signing happens
            // on the hardware token, natively; the cert shows in
            // the editor).
            let algo_text: Element<'_, Message> = text(algo)
                .size(11)
                .color(OryxisColors::t().text_secondary)
                .wrapping(iced::widget::text::Wrapping::None)
                .boxed();
            let flag = if key.algorithm.is_security_key() {
                Some(t("key_badge_security_key"))
            } else if key.certificate.is_some() {
                Some(t("cert_flag"))
            } else {
                None
            };
            let key_subtitle: Element<'_, Message> = if let Some(flag) = flag {
                dir_row(vec![
                    algo_text,
                    text(" · ").size(11).color(OryxisColors::t().text_muted).boxed(),
                    text(flag)
                        .size(11)
                        .color(OryxisColors::t().accent)
                        .wrapping(iced::widget::text::Wrapping::None)
                        .boxed(),
                ])
                .align_y(iced::Alignment::Center)
                .boxed()
            } else {
                algo_text
            };

            let card = button(
                dir_row(vec![
                    icon_box,
                    Space::new().width(10).boxed(),
                    column![
                        text(&key.label)
                            .size(14)
                            .font(crate::theme::system_ui_medium())
                            .color(OryxisColors::t().text_primary)
                            .wrapping(iced::widget::text::Wrapping::None),
                        Space::new().height(2),
                        key_subtitle,
                    ]
                    .width(Length::Fill)
                    .align_x(crate::widgets::dir_align_x())
                    .clip(true)
                    .boxed(),
                ]).align_y(iced::Alignment::Center),
            )
            .on_press(Message::Keys(KeysMessage::EditKey(idx)))
            .padding(card_padding)
            .width(Length::Fill)
            .style(|_: &iced::Theme, status| {
                let (bg, border_color, border_width) = match status {
                    BtnStatus::Hovered => (OryxisColors::t().bg_hover, Color::TRANSPARENT, 0.0),
                    BtnStatus::Pressed => (OryxisColors::t().bg_selected, Color::TRANSPARENT, 0.0),
                    _ => (OryxisColors::t().bg_surface, Color::TRANSPARENT, 0.0),
                };
                button::Style {
                    background: Some(Background::Color(bg)),
                    border: Border { radius: Radius::from(12.0), color: border_color, width: border_width },
                    ..Default::default()
                }
            });

            let key_dots_glyph_color = if key_show_dots {
                OryxisColors::t().text_muted
            } else {
                Color::TRANSPARENT
            };
            let dots_btn = crate::widgets::card_kebab_button(
                key_dots_glyph_color,
                key_show_dots,
                Message::Keys(KeysMessage::ShowKeyMenu(idx)),
            );
            let key_dots_align = if key_rtl {
                iced::alignment::Horizontal::Left
            } else {
                iced::alignment::Horizontal::Right
            };
            let key_dots_pad = if key_rtl {
                Padding { top: 0.0, right: 0.0, bottom: 0.0, left: 8.0 }
            } else {
                Padding { top: 0.0, right: 8.0, bottom: 0.0, left: 0.0 }
            };
            let dots_overlay = container::<_, iced::Theme>(dots_btn)
                .width(Length::Fill)
                .height(Length::Fill)
                .align_x(key_dots_align)
                .align_y(iced::alignment::Vertical::Center)
                .padding(key_dots_pad);
            let card_element: Element<'_, Message> = iced::widget::Stack::<iced::Element<'_, _>>::new()
                .push(card.boxed())
                .push(dots_overlay.boxed())
                .boxed();

            // Wrap in MouseArea for right-click + hover events that
            // drive the dots-button visibility.
            let wrapped = MouseArea::new(card_element)
                .on_enter(Message::Tabs(TabsMessage::KeyCardHovered(idx)))
                .on_exit(Message::Tabs(TabsMessage::KeyCardUnhovered(idx)))
                .on_right_press(Message::Keys(KeysMessage::ShowKeyMenu(idx)));

            let card_el: Element<'_, Message> =
                container(wrapped).width(Length::Fill).clip(true).boxed();
            let card_el = self.card_wash(card_el, OryxisColors::t().accent);
            cards.push(self.keynav_ring_content(key_kb_selected, card_el));
        }

        // Responsive grid: column count derived from the current window
        // width minus the visible chrome (left nav + optional right panel
        // + horizontal padding around the grid). When the user resizes
        // the window or opens/closes the side panel, the next view()
        // recomputes `cols` and the cards rewrap accordingly instead of
        // disappearing into clipped overflow.
        let nav_width = self.vault_rail_width();
        let panel_width = if self.vaults.cur().panels.key_panel
            || self.vaults.cur().panels.identity_panel
            || self.vaults.cur().panels.key_generate_panel
        {
            self.vaults.cur().panel_width
        } else {
            0.0
        };
        // 24 px of horizontal padding on each side of the grid column,
        // plus ~12 px reserved for the scrollbar gutter on the trailing
        // edge. Keep this in sync with the `padding` set on the
        // scrollable column further down.
        let available = (self.cur_window_size().width
            - nav_width
            - self.side_strip_reserve()
            - panel_width
            - 60.0)
            .max(0.0);
        let cols = card_grid_columns(available, CARD_WIDTH, 10.0);
        let keys_grid_elem = distribute_card_grid(cards, cols, 10.0, 10.0);

        // ── Identities section ──
        let identity_section_title = crate::widgets::section_title(t("identities"));

        let mut identity_order: Vec<usize> = (0..self.vaults.cur().identities.len()).collect();
        self.vaults.cur().keys_sort.sort_items(
            &mut identity_order,
            |&i| self.vaults.cur().identities[i].label.clone(),
            |&i| self.vaults.cur().identities[i].created_at,
        );
        let filtered_identities: Vec<(usize, &Identity)> = identity_order
            .into_iter()
            .map(|i| (i, &self.vaults.cur().identities[i]))
            .filter(|(_, i)| {
                search_lower.is_empty() || i.label.to_lowercase().contains(&search_lower)
            })
            .collect();

        let mut identity_cards: Vec<Element<'_, Message>> = Vec::new();

        if filtered_identities.is_empty() && self.vaults.cur().identities.is_empty() {
            // Don't show identities section at all when empty
        } else if filtered_identities.is_empty() {
            let no_results = container(
                text(t("no_identities_match")).size(13).color(OryxisColors::t().text_muted),
            )
            .padding(24)
            .width(CARD_WIDTH);
            identity_cards.push(no_results.boxed());
        }

        for (idx, identity) in &filtered_identities {
            let idx = *idx;
            // Build subtitle describing auth methods
            let mut parts: Vec<String> = Vec::new();
            if let Some(u) = &identity.username {
                parts.push(u.clone());
            }
            let has_pw = self.vaults.cur().identities_with_password.contains(&identity.id);
            if has_pw {
                parts.push("\u{25CF}\u{25CF}\u{25CF}\u{25CF}".into());
            }
            if let Some(kid) = identity.key_id
                && let Some(k) = self.vaults.cur().keys.iter().find(|k| k.id == kid) {
                    parts.push(k.label.clone());
            }
            let subtitle = if parts.is_empty() { t("no_credentials").to_string() } else { parts.join(", ") };

            let id_style = crate::widgets::resolve_host_icon_style(
                None,
                &self.vaults.cur().prefs.default_host_icon,
            );
            let id_glyph_el: Element<'_, Message> = iced_fonts::lucide::user()
                .size(16)
                .line_height(1.0)
                .color(Color::WHITE)
                .boxed();
            let icon_box = crate::widgets::host_icon(
                id_style,
                OryxisColors::t().accent,
                &identity.label,
                Some(id_glyph_el),
                40.0,
            );

            // Floating ⋮ kebab in a Stack overlay on the trailing corner,
            // same pattern as host / key cards.
            let id_kb_selected = self.kn().selected_in(crate::keynav::FocusZone::Content)
                == Some(crate::keynav::NavItem::Identity(idx));
            let id_show_dots = self.cur_nav().hover.identity_card == Some(idx)
                || self.vaults.cur().identity_context_menu == Some(idx)
                || id_kb_selected;
            let id_rtl = crate::i18n::is_rtl_layout();
            // Match the host-card geometry (see key card comment
            // above): 13 top/bottom + 12 leading + 24 trailing brings
            // the identity card to the same visible footprint as the
            // host folder cards on the dashboard, fixing the "card has
            // no padding" feel (was 2 leading) and the 9-px height
            // gap to host cards (was 8 top/bottom).
            let id_pad_trailing = 24.0_f32;
            let id_card_padding = if id_rtl {
                Padding { top: 13.0, right: 12.0, bottom: 13.0, left: id_pad_trailing }
            } else {
                Padding { top: 13.0, right: id_pad_trailing, bottom: 13.0, left: 12.0 }
            };

            let card = button(
                dir_row(vec![
                    icon_box,
                    Space::new().width(10).boxed(),
                    column![
                        text(&identity.label)
                            .size(14)
                            .font(crate::theme::system_ui_medium())
                            .color(OryxisColors::t().text_primary)
                            .wrapping(iced::widget::text::Wrapping::None),
                        Space::new().height(2),
                        text(subtitle)
                            .size(11)
                            .color(OryxisColors::t().text_secondary)
                            .wrapping(iced::widget::text::Wrapping::None),
                    ]
                    .width(Length::Fill)
                    .align_x(crate::widgets::dir_align_x())
                    .clip(true)
                    .boxed(),
                ]).align_y(iced::Alignment::Center),
            )
            .on_press(Message::Keys(KeysMessage::EditIdentity(idx)))
            .padding(id_card_padding)
            .width(Length::Fill)
            .style(|_: &iced::Theme, status| {
                let (bg, border_color, border_width) = match status {
                    BtnStatus::Hovered => (OryxisColors::t().bg_hover, Color::TRANSPARENT, 0.0),
                    BtnStatus::Pressed => (OryxisColors::t().bg_selected, Color::TRANSPARENT, 0.0),
                    _ => (OryxisColors::t().bg_surface, Color::TRANSPARENT, 0.0),
                };
                button::Style {
                    background: Some(Background::Color(bg)),
                    border: Border { radius: Radius::from(12.0), color: border_color, width: border_width },
                    ..Default::default()
                }
            });

            let id_dots_glyph_color = if id_show_dots {
                OryxisColors::t().text_muted
            } else {
                Color::TRANSPARENT
            };
            let dots_btn = crate::widgets::card_kebab_button(
                id_dots_glyph_color,
                id_show_dots,
                Message::Keys(KeysMessage::ShowIdentityMenu(idx)),
            );
            let id_dots_align = if id_rtl {
                iced::alignment::Horizontal::Left
            } else {
                iced::alignment::Horizontal::Right
            };
            let id_dots_pad = if id_rtl {
                Padding { top: 0.0, right: 0.0, bottom: 0.0, left: 8.0 }
            } else {
                Padding { top: 0.0, right: 8.0, bottom: 0.0, left: 0.0 }
            };
            let dots_overlay = container::<_, iced::Theme>(dots_btn)
                .width(Length::Fill)
                .height(Length::Fill)
                .align_x(id_dots_align)
                .align_y(iced::alignment::Vertical::Center)
                .padding(id_dots_pad);
            let card_element: Element<'_, Message> = iced::widget::Stack::<iced::Element<'_, _>>::new()
                .push(card.boxed())
                .push(dots_overlay.boxed())
                .boxed();

            let wrapped = MouseArea::new(card_element)
                .on_enter(Message::Tabs(TabsMessage::IdentityCardHovered(idx)))
                .on_exit(Message::Tabs(TabsMessage::IdentityCardUnhovered(idx)))
                .on_right_press(Message::Keys(KeysMessage::ShowIdentityMenu(idx)));

            let id_card_el: Element<'_, Message> =
                container(wrapped).width(Length::Fill).clip(true).boxed();
            let id_card_el = self.card_wash(id_card_el, OryxisColors::t().accent);
            identity_cards.push(self.keynav_ring_content(id_kb_selected, id_card_el));
        }

        let identity_grid_elem = distribute_card_grid(identity_cards, cols, 10.0, 10.0);

        // Record the keyboard-navigation order as two Tab sections
        // (Keys, then Identities), both chunked to the same column
        // count the grids render with; arrows flow across both.
        {
            let cw = cols.max(1);
            let key_nav: Vec<crate::keynav::NavItem> = filtered_keys
                .iter()
                .map(|(i, _)| crate::keynav::NavItem::Key(*i))
                .collect();
            let id_nav: Vec<crate::keynav::NavItem> = filtered_identities
                .iter()
                .map(|(i, _)| crate::keynav::NavItem::Identity(*i))
                .collect();
            self.keynav_set_content_sections(vec![
                key_nav.chunks(cw).map(|c| c.to_vec()).collect(),
                id_nav.chunks(cw).map(|c| c.to_vec()).collect(),
            ]);
        }

        // Combine keys and identities into one scrollable area. Either
        // section hides entirely when its list is empty (the both-empty
        // case never reaches here, it takes the empty-state return above).
        let mut all_rows: Vec<Element<'_, Message>> = Vec::new();
        if !self.vaults.cur().keys.is_empty() {
            all_rows.push(section_title.boxed());
            all_rows.push(keys_grid_elem);
        }
        if !self.vaults.cur().identities.is_empty() {
            all_rows.push(identity_section_title.boxed());
            all_rows.push(identity_grid_elem);
        }

        // Right padding here also pushes the content away from the
        // scrollbar, keep it slim so the scrollbar reads as flush
        // against the panel edge rather than floating in dead space.
        // The column needs `Length::Fill` for `align_x` to have any
        // slack to align inside, without it the column shrinks to
        // content and rows hug the leading edge regardless.
        let grid = scrollable(
            column(all_rows)
                .width(Length::Fill)
                .padding(Padding { top: 0.0, right: crate::widgets::PAGE_GUTTER, bottom: 24.0, left: crate::widgets::PAGE_GUTTER })
                .align_x(crate::widgets::dir_align_x()),
        )
        // Stable id so the keyboard router can keep the selected card
        // scrolled into view.
        .id(iced::widget::Id::new("keys-grid-scroll"))
        .direction(crate::widgets::thin_scroll())
        .style(crate::widgets::thin_scroll_style)
        .height(Length::Fill);

        // ── Main content ──
        // Side panels (key import / identity editor) are hoisted to
        // `view_main` (active_side_panel) so they cover the sub-nav band.
        column![toolbar, search_bar, status, grid]
            .width(Length::Fill)
            .height(Length::Fill)
            .boxed()
    }
}
