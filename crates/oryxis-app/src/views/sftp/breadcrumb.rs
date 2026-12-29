//! SFTP view helpers: breadcrumb. Split out of views/sftp/mod.rs.

use super::*;

/// One step of the path row.
struct Crumb {
    label: String,
    msg: Message,
    kind: CrumbKind,
}

#[derive(Clone, Copy, PartialEq)]
enum CrumbKind {
    Dir,
    /// A Windows drive: the press opens the drive picker.
    Drive,
    /// The archive being browsed, tinted so "inside an archive" shows.
    Archive,
}

const CRUMB_TEXT: f32 = 13.0;

impl Crumb {
    fn width(&self) -> f32 {
        // Icon, its gap, the button's padding and the chevron after it.
        measure_text_width(&self.label, CRUMB_TEXT) + 54.0
    }

    fn view<'a>(self) -> Element<'a, Message> {
        let c = OryxisColors::t();
        let ink = if self.kind == CrumbKind::Archive { c.accent } else { c.text_primary };
        let icon: Element<'a, Message> = match self.kind {
            CrumbKind::Archive => iced_fonts::lucide::archive().size(14).color(ink).boxed(),
            _ => file_icon(true, false),
        };
        let mut content = vec![
            icon,
            Space::new().width(6).boxed(),
            text(self.label)
                .size(CRUMB_TEXT)
                .font(crate::theme::system_ui_semibold())
                .wrapping(iced::widget::text::Wrapping::None)
                .color(ink)
                .boxed(),
        ];
        if self.kind == CrumbKind::Drive {
            content.push(Space::new().width(4).boxed());
            content.push(iced_fonts::lucide::chevron_down().size(10).color(c.text_muted).boxed());
        }
        crumb_button(crate::widgets::dir_row(content).align_y(iced::Alignment::Center).boxed(), self.msg)
    }
}

fn crumb_button<'a>(content: Element<'a, Message>, msg: Message) -> Element<'a, Message> {
    button(content)
        .on_press(msg)
        .padding(Padding { top: 4.0, right: 5.0, bottom: 4.0, left: 3.0 })
        .style(|_, status| button::Style {
            background: Some(Background::Color(match status {
                BtnStatus::Hovered | BtnStatus::Pressed => OryxisColors::t().bg_hover,
                _ => Color::TRANSPARENT,
            })),
            border: Border { radius: Radius::from(6.0), ..Default::default() },
            ..Default::default()
        })
        .boxed()
}

/// The path of a pane as a row of folders, `avail` px wide. A path too
/// long for it keeps its first step and the last ones; the `...` between
/// them opens the path field.
pub(crate) fn breadcrumb<'a>(
    side: SftpPaneSide,
    pane: &crate::state::PaneState,
    avail: f32,
) -> Element<'a, Message> {
    let mut crumbs = match &pane.zip {
        Some(zip) => zip_crumbs(side, pane.is_remote, zip),
        None if pane.is_remote => remote_crumbs(side, &pane.remote_path),
        None => local_crumbs(side, &pane.local_path),
    };
    let mut width: f32 = crumbs.iter().map(Crumb::width).sum();
    let mut hidden = 0;
    while width > avail && crumbs.len() > 2 {
        width -= crumbs.remove(1).width();
        if hidden == 0 {
            width += 40.0;
        }
        hidden += 1;
    }
    let c = OryxisColors::t();
    let chevron = || iced_fonts::lucide::chevron_right().size(13).color(c.text_primary).boxed();
    let mut items: Vec<Element<'a, Message>> = Vec::with_capacity(crumbs.len() * 2 + 2);
    for (i, crumb) in crumbs.into_iter().enumerate() {
        if i > 0 {
            items.push(chevron());
        }
        if i == 1 && hidden > 0 {
            items.push(crumb_button(
                text("...").size(CRUMB_TEXT).color(c.text_primary).boxed(),
                Message::Sftp(SftpMessage::SftpStartEditPath(side)),
            ));
            items.push(chevron());
        }
        items.push(crumb.view());
    }
    crate::widgets::dir_row(items).spacing(3).align_y(iced::Alignment::Center).boxed()
}

fn remote_crumbs(side: SftpPaneSide, path: &str) -> Vec<Crumb> {
    let dir = |label: &str, full: &str| Crumb {
        label: label.to_string(),
        msg: Message::Sftp(SftpMessage::SftpNavigateRemote(side, full.to_string())),
        kind: CrumbKind::Dir,
    };
    let mut crumbs = vec![dir("/", "/")];
    let mut full = String::new();
    for segment in path.split('/').filter(|s| !s.is_empty()) {
        full.push('/');
        full.push_str(segment);
        crumbs.push(dir(segment, &full));
    }
    crumbs
}

fn local_crumbs(side: SftpPaneSide, path: &std::path::Path) -> Vec<Crumb> {
    use std::path::Component;
    let mut crumbs = Vec::new();
    let mut full = std::path::PathBuf::new();
    for component in path.components() {
        let (label, kind) = match component {
            Component::Prefix(p) => (p.as_os_str().to_string_lossy().into_owned(), CrumbKind::Drive),
            Component::RootDir => ("/".to_string(), CrumbKind::Dir),
            Component::Normal(s) => (s.to_string_lossy().into_owned(), CrumbKind::Dir),
            Component::CurDir | Component::ParentDir => continue,
        };
        full.push(component.as_os_str());
        crumbs.push(Crumb {
            label,
            msg: Message::Sftp(if kind == CrumbKind::Drive {
                SftpMessage::SftpToggleDrives(side)
            } else {
                SftpMessage::SftpNavigateLocal(side, full.clone())
            }),
            kind,
        });
    }
    crumbs
}

/// The archive's own folder, the archive, then the virtual tree inside it.
fn zip_crumbs(side: SftpPaneSide, is_remote: bool, zip: &crate::state::ZipBrowse) -> Vec<Crumb> {
    let mut crumbs = if is_remote {
        remote_crumbs(side, &zip.return_remote_path)
    } else {
        local_crumbs(side, &zip.return_local_path)
    };
    let inside = |label: &str, inner: &str, kind| Crumb {
        label: label.to_string(),
        msg: Message::Sftp(SftpMessage::SftpZipNavigate(side, inner.to_string())),
        kind,
    };
    crumbs.push(inside(&zip.archive_name, "", CrumbKind::Archive));
    let mut inner = String::new();
    for segment in zip.inner.split('/').filter(|s| !s.is_empty()) {
        if !inner.is_empty() {
            inner.push('/');
        }
        inner.push_str(segment);
        crumbs.push(inside(segment, &inner, CrumbKind::Dir));
    }
    crumbs
}

/// The back / forward arrow ahead of the path; dim with nowhere to go.
pub(crate) fn nav_arrow<'a>(side: SftpPaneSide, back: bool, enabled: bool) -> Element<'a, Message> {
    let c = OryxisColors::t();
    let glyph = if back == crate::i18n::is_rtl_layout() {
        iced_fonts::lucide::chevron_right()
    } else {
        iced_fonts::lucide::chevron_left()
    };
    let color = if enabled { c.text_primary } else { c.text_muted };
    let glyph = container(glyph.size(16).color(color))
        .center_x(Length::Fixed(26.0))
        .center_y(Length::Fixed(26.0));
    if enabled {
        button(glyph)
            .padding(0)
            .on_press(Message::Sftp(SftpMessage::SftpNavStep(side, back)))
            .style(|_, status| button::Style {
                background: Some(Background::Color(match status {
                    BtnStatus::Hovered | BtnStatus::Pressed => OryxisColors::t().bg_hover,
                    _ => Color::TRANSPARENT,
                })),
                border: Border { radius: Radius::from(6.0), ..Default::default() },
                ..Default::default()
            })
            .boxed()
    } else {
        glyph.boxed()
    }
}
