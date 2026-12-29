//! The app's own chrome icons: solid 16x16 glyphs drawn for the nav rail,
//! the title bar, the toolbars and the editor fields. Lucide (thin
//! outlines) still serves every smaller affordance.

use iced::widget::svg::Handle;
use iced::Widget as _;
use iced::{Color, Element, Length};

macro_rules! icons {
    ($($variant:ident => $file:literal),+ $(,)?) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub(crate) enum Ico { $($variant),+ }

        impl Ico {
            #[cfg(test)]
            const ALL: &'static [Ico] = &[$(Ico::$variant),+];

            fn bytes(self) -> &'static [u8] {
                match self {
                    $(Ico::$variant => include_bytes!(concat!(
                        "../../../resources/icons/ui/", $file, ".svg"
                    ))),+
                }
            }
        }
    };
}

icons! {
    Hosts => "hosts",
    Key => "key",
    Forward => "forward",
    Snippets => "snippets",
    Fingerprint => "fingerprint",
    Clock => "clock",
    Vault => "vault",
    Folder => "folder",
    FolderFlat => "folder-flat",
    File => "file",
    LinkArrow => "link-arrow",
    CloudOff => "cloud-off",
    Terminal => "terminal",
    Serial => "serial",
    Grid => "grid",
    List => "list",
    Tag => "tag",
    Calendar => "calendar",
    Certificate => "certificate",
    Plug => "plug",
    Group => "group",
    User => "user",
    Password => "password",
    CollapseRight => "collapse-right",
    Proxy => "proxy",
    Network => "network",
    Cloud => "cloud",
    Activity => "activity",
}

impl Ico {
    pub(crate) fn handle(self) -> Handle {
        Handle::from_memory(self.bytes())
    }

    /// The icon as a `size` px square painted in `color`.
    pub(crate) fn view<'a, Message: 'a>(self, size: f32, color: Color) -> Element<'a, Message> {
        iced::widget::svg(self.handle())
            .width(Length::Fixed(size))
            .height(Length::Fixed(size))
            .style(move |_: &iced::Theme, _| iced::widget::svg::Style { color: Some(color) })
            .boxed()
    }
}

#[cfg(test)]
mod tests {
    use super::Ico;

    #[test]
    fn every_icon_is_a_16px_svg() {
        for ico in Ico::ALL {
            let s = std::str::from_utf8(ico.bytes()).expect("utf-8");
            assert!(s.starts_with("<svg") && s.contains("viewBox=\"0 0 16 16\""), "{ico:?}");
        }
    }
}
