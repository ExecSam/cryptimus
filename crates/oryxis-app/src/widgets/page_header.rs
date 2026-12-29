//! The band at the top of every vault page: its action buttons on the
//! leading edge, search / view / sort glyphs on the trailing one.

use iced::Widget as _;
use super::*;
use crate::ui_icons::Ico;

const BTN_H: f32 = 30.0;
pub(crate) const HEADER_RADIUS: f32 = 8.0;

/// Corner radii of the two halves of a split button, leading first.
fn split_radii() -> (Radius, Radius) {
    let r = HEADER_RADIUS;
    let left = Radius { top_left: r, bottom_left: r, top_right: 0.0, bottom_right: 0.0 };
    let right = Radius { top_left: 0.0, bottom_left: 0.0, top_right: r, bottom_right: r };
    if crate::i18n::is_rtl_layout() { (right, left) } else { (left, right) }
}

/// Style of a header button: the neutral fill of the page's main action,
/// or none at all for the flat ones beside it.
fn style(filled: bool, radius: Radius) -> impl Fn(&Theme, BtnStatus) -> button::Style {
    move |_, status| {
        let c = OryxisColors::t();
        let hot = matches!(status, BtnStatus::Hovered | BtnStatus::Pressed);
        let bg = match (filled, hot) {
            (true, true) => crate::theme::mix(c.bg_selected, c.text_primary, 0.08),
            (true, false) => c.bg_selected,
            (false, true) => c.bg_hover,
            (false, false) => Color::TRANSPARENT,
        };
        button::Style {
            background: Some(Background::Color(bg)),
            text_color: c.text_primary,
            border: Border { radius, ..Default::default() },
            ..Default::default()
        }
    }
}

fn label<'a>(s: String) -> Element<'a, Message> {
    text(s)
        .size(14)
        .line_height(1.0)
        .font(crate::theme::system_ui_bold())
        .wrapping(iced::widget::text::Wrapping::None)
        .color(OryxisColors::t().text_primary)
        .boxed()
}

fn action<'a>(content: Vec<Element<'a, Message>>, msg: Message, filled: bool, radius: Radius) -> Element<'a, Message> {
    button(
        container(dir_row(content).align_y(iced::Alignment::Center))
            .center_y(Length::Fixed(BTN_H))
            .padding(Padding { top: 0.0, right: 10.0, bottom: 0.0, left: 10.0 }),
    )
    .padding(0)
    .on_press(msg)
    .style(style(filled, radius))
    .boxed()
}

fn plus_label<'a>(s: String) -> Vec<Element<'a, Message>> {
    vec![
        iced_fonts::lucide::plus().size(15).color(OryxisColors::t().text_primary).boxed(),
        Space::new().width(5).boxed(),
        label(s),
    ]
}

/// "+ New ...", the page's main action.
pub(crate) fn header_add<'a>(s: &str, msg: Message) -> Element<'a, Message> {
    action(plus_label(s.to_string()), msg, true, Radius::from(HEADER_RADIUS))
}

/// The same button as the leading half of a split one.
pub(crate) fn header_add_split<'a>(s: &str, msg: Message) -> Element<'a, Message> {
    action(plus_label(s.to_string()), msg, true, split_radii().0)
}

/// The chevron half that completes [`header_add_split`].
pub(crate) fn header_chevron<'a>(msg: Message) -> Element<'a, Message> {
    button(
        container(
            iced_fonts::lucide::chevron_down().size(14).color(OryxisColors::t().text_primary),
        )
        .center_x(Length::Fixed(BTN_H))
        .center_y(Length::Fixed(BTN_H)),
    )
    .padding(0)
    .on_press(msg)
    .style(style(true, split_radii().1))
    .boxed()
}

/// A plain filled header button, no glyph.
pub(crate) fn header_plain<'a>(s: &str, msg: Message) -> Element<'a, Message> {
    action(vec![label(s.to_string())], msg, true, Radius::from(HEADER_RADIUS))
}

/// A flat glyph + label action beside the main one.
pub(crate) fn header_link<'a>(icon: Ico, s: &str, msg: Message) -> Element<'a, Message> {
    let c = OryxisColors::t();
    action(
        vec![icon.view(15.0, c.text_primary), Space::new().width(9).boxed(), label(s.to_string())],
        msg,
        false,
        Radius::from(HEADER_RADIUS),
    )
}

/// A flat square glyph button on the trailing edge. `active` keeps the
/// fill on (its menu is open, its filter is set).
pub(crate) fn header_glyph<'a>(
    glyph: Element<'a, Message>,
    msg: Message,
    active: bool,
) -> Element<'a, Message> {
    button(
        container(glyph)
            .center_x(Length::Fixed(HEADER_GLYPH_W))
            .center_y(Length::Fixed(BTN_H)),
    )
    .padding(0)
    .on_press(msg)
    .style(style(active, Radius::from(HEADER_RADIUS)))
    .boxed()
}

pub(crate) const HEADER_GLYPH_W: f32 = 34.0;

/// The one-row header band.
pub(crate) fn page_header<'a>(items: Vec<Element<'a, Message>>) -> Element<'a, Message> {
    container(dir_row(items).align_y(iced::Alignment::Center))
        .padding(Padding { top: 19.0, right: 13.0, bottom: 7.0, left: 12.0 })
        .width(Length::Fill)
        .style(header_band)
        .boxed()
}

/// Fill of the header band.
pub(crate) fn header_band(_: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(OryxisColors::t().bg_sidebar)),
        ..Default::default()
    }
}

/// The page's content gutter.
pub(crate) const PAGE_GUTTER: f32 = 30.0;

/// Heading over a section of cards.
pub(crate) fn section_title<'a>(s: &str) -> Element<'a, Message> {
    container(
        text(s.to_string())
            .size(14)
            .font(crate::theme::system_ui_bold())
            .color(OryxisColors::t().text_primary),
    )
    .width(Length::Fill)
    .align_x(dir_align_x())
    .padding(Padding { top: 20.0, right: 0.0, bottom: 14.0, left: 0.0 })
    .boxed()
}

/// Height [`section_title`] takes, for the windowed grids' estimates.
pub(crate) const SECTION_TITLE_H: f32 = 52.0;
