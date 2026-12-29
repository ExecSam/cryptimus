//! What an export takes or an import brings in: a box per category, each
//! unfolding into a box per record.

use iced::Widget as _;
use iced::border::Radius;
use iced::widget::{button, checkbox, container, text, Space};
use iced::{Background, Border, Color, Element, Length, Padding};
use oryxis_vault::{ExportCategory, ExportSummary};

use super::category_label_key;
use crate::app::{Message, Oryxis, ShareMessage};
use crate::i18n::t;
use crate::keynav::RowAction;
use crate::theme::OryxisColors;
use crate::widgets::dir_row;

/// Width of the list, and how tall an unfolded category grows before it
/// scrolls.
const LIST_W: f32 = 460.0;
const RECORDS_MAX_H: f32 = 260.0;
const RECORD_H: f32 = 28.0;

impl Oryxis {
    /// The checklist of the export dialog, or of the import one over an
    /// opened file.
    pub(super) fn transfer_checklist<'a>(
        &'a self,
        importing: bool,
        summary: &'a ExportSummary,
    ) -> Element<'a, Message> {
        let slot = self.vaults.cur();
        let (selection, expanded) = if importing {
            (&slot.vault_import.selection, &slot.vault_import.expanded)
        } else {
            (&slot.export_selection, &slot.export_expanded)
        };
        let c = OryxisColors::t();
        let heading = t(if importing { "import_select_what" } else { "export_select_what" });
        let mut list = iced::widget::Column::<Element<'a, Message>>::new()
            .push(text(heading).size(12).color(c.text_muted).boxed())
            .push(Space::new().height(6).boxed());
        for cat in ExportCategory::ALL {
            let label = t(category_label_key(cat));
            let total = summary.count(cat);
            if total == 0 {
                let empty = if importing {
                    format!("{label} ({})", t("import_not_in_file"))
                } else {
                    format!("{label} (0)")
                };
                list = list.push(
                    container(text(empty).size(13).color(c.text_muted))
                        .padding(Padding { left: 26.0, ..Padding::ZERO })
                        .center_y(Length::Fixed(RECORD_H))
                        .boxed(),
                );
                continue;
            }
            let picked = summary.selected(cat, selection);
            let toggle = Message::Share(if importing {
                ShareMessage::ImportToggleCategory(cat)
            } else {
                ShareMessage::ExportToggleCategory(cat)
            });
            let count = if picked == total {
                format!("{label} ({total})")
            } else {
                format!("{label} ({picked} / {total})")
            };
            let on_toggle = toggle.clone();
            let tick = self.settings_nav_slot(
                RowAction::activate(toggle),
                4.0,
                checkbox(picked > 0)
                    .label(count)
                    .on_toggle(move |_| on_toggle.clone())
                    .size(16)
                    .text_size(13)
                    // Part of the category: the box is on, but quieter.
                    .style(move |theme, status| {
                        let mut style = checkbox::primary(theme, status);
                        if picked > 0 && picked < total {
                            style.background = Background::Color(Color { a: 0.45, ..OryxisColors::t().accent });
                        }
                        style
                    })
                    .boxed(),
            );
            let mut row = vec![
                container(tick).center_y(Length::Fixed(RECORD_H)).boxed(),
                Space::new().width(Length::Fill).boxed(),
            ];
            // Settings go whole or not at all.
            let unfolds = summary.items_of(cat).next().is_some();
            let open = unfolds && expanded.contains(&cat);
            if unfolds {
                let expand = Message::Share(if importing {
                    ShareMessage::ImportExpandCategory(cat)
                } else {
                    ShareMessage::ExportExpandCategory(cat)
                });
                let glyph = if open {
                    iced_fonts::lucide::chevron_up()
                } else {
                    iced_fonts::lucide::chevron_down()
                };
                row.push(self.settings_nav_slot(
                    RowAction::activate(expand.clone()),
                    6.0,
                    button(
                        dir_row(vec![
                            text(t("transfer_choose")).size(12).color(c.text_secondary).boxed(),
                            Space::new().width(5).boxed(),
                            glyph.size(13).color(c.text_secondary).boxed(),
                        ])
                        .align_y(iced::Alignment::Center),
                    )
                    .on_press(expand)
                    .padding(Padding { top: 4.0, right: 8.0, bottom: 4.0, left: 8.0 })
                    .style(|_, status| button::Style {
                        background: Some(Background::Color(match status {
                            button::Status::Hovered | button::Status::Pressed => OryxisColors::t().bg_hover,
                            _ => Color::TRANSPARENT,
                        })),
                        border: Border { radius: Radius::from(6.0), ..Default::default() },
                        ..Default::default()
                    })
                    .boxed(),
                ));
            }
            list = list.push(dir_row(row).align_y(iced::Alignment::Center).boxed());
            if open {
                list = list.push(self.transfer_records(importing, cat, summary));
            }
        }
        container(list).width(Length::Fill.max(LIST_W)).boxed()
    }

    /// The records of one unfolded category.
    fn transfer_records<'a>(
        &'a self,
        importing: bool,
        cat: ExportCategory,
        summary: &'a ExportSummary,
    ) -> Element<'a, Message> {
        let slot = self.vaults.cur();
        let selection = if importing { &slot.vault_import.selection } else { &slot.export_selection };
        let c = OryxisColors::t();
        let mut rows = iced::widget::Column::<Element<'a, Message>>::new();
        let mut count = 0;
        for item in summary.items_of(cat) {
            count += 1;
            let id = item.id;
            let toggle = Message::Share(if importing {
                ShareMessage::ImportToggleItem(cat, id)
            } else {
                ShareMessage::ExportToggleItem(cat, id)
            });
            let on_toggle = toggle.clone();
            rows = rows.push(self.settings_nav_slot(
                RowAction::activate(toggle),
                4.0,
                dir_row(vec![
                    checkbox(selection.includes(item))
                        .label(item.label.as_str())
                        .on_toggle(move |_| on_toggle.clone())
                        .size(15)
                        .text_size(13)
                        .boxed(),
                    Space::new().width(10).boxed(),
                    text(item.detail.as_str())
                        .size(12)
                        .color(c.text_muted)
                        .width(Length::Fill)
                        .wrapping(iced::widget::text::Wrapping::None)
                        .ellipsis(iced::widget::text::Ellipsis::End)
                        .boxed(),
                ])
                .height(Length::Fixed(RECORD_H))
                .align_y(iced::Alignment::Center)
                .boxed(),
            ));
        }
        let height = (count as f32 * RECORD_H).min(RECORDS_MAX_H);
        container(
            iced::widget::scrollable(container(rows).padding(Padding {
                top: 0.0,
                right: 12.0,
                bottom: 0.0,
                left: 12.0,
            }))
            .direction(crate::widgets::thin_scroll())
            .style(crate::widgets::thin_scroll_style)
            .width(Length::Fill)
            .height(Length::Fixed(height)),
        )
        .padding(Padding { top: 6.0, right: 0.0, bottom: 6.0, left: 0.0 })
        .style(|_| container::Style {
            background: Some(Background::Color(OryxisColors::t().bg_primary)),
            border: Border { radius: Radius::from(8.0), ..Default::default() },
            ..Default::default()
        })
        .width(Length::Fill)
        .boxed()
    }
}
