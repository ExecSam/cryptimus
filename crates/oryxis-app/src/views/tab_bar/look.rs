//! The title bar's colours for the surface underneath it: a vault page,
//! a terminal (the bar takes the terminal's own colours) or a dial in
//! progress.

use super::*;
use crate::theme::mix;

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct ChromeLook {
    /// The bar itself.
    pub(crate) bg: Color,
    /// Label of the active pill / tab.
    pub(crate) ink: Color,
    /// Labels of the rest.
    pub(crate) quiet: Color,
    /// Bare glyph buttons (burger, `+`, window controls).
    pub(crate) icon: Color,
    /// Fill of an inactive pill, and of the active one.
    pub(crate) pill: Color,
    pub(crate) pill_active: Color,
    /// The rule under the bar. A terminal has none: bar and grid are one
    /// surface.
    pub(crate) line: Option<Color>,
}

impl ChromeLook {
    pub(crate) fn page() -> Self {
        let c = OryxisColors::t();
        let bg = crate::theme::titlebar_bg();
        Self {
            bg,
            ink: c.text_primary,
            quiet: c.text_primary,
            icon: mix(bg, c.text_primary, 0.4),
            pill: mix(bg, c.text_primary, 0.05),
            pill_active: mix(bg, c.text_primary, 0.10),
            line: Some(c.border),
        }
    }

    pub(crate) fn terminal(bg: Color, fg: Color) -> Self {
        Self {
            bg,
            ink: fg,
            quiet: mix(bg, fg, 0.6),
            icon: mix(bg, fg, 0.6),
            pill: mix(bg, fg, 0.05),
            pill_active: mix(bg, fg, 0.2),
            line: None,
        }
    }

    pub(crate) fn connecting() -> Self {
        let c = OryxisColors::t();
        let bg = crate::theme::titlebar_bg();
        Self {
            bg,
            ink: c.success,
            quiet: c.text_muted,
            icon: mix(bg, c.accent, 0.6),
            pill: mix(bg, c.text_primary, 0.07),
            pill_active: mix(bg, c.success, 0.2),
            line: None,
        }
    }
}

thread_local! {
    static LOOK: std::cell::Cell<Option<ChromeLook>> = const { std::cell::Cell::new(None) };
}

/// The look of the bar being built (`with_chrome_look`), else a page's.
/// Read it while building: a style closure runs later, out of scope.
pub(crate) fn chrome_look() -> ChromeLook {
    LOOK.with(std::cell::Cell::get).unwrap_or_else(ChromeLook::page)
}

/// Build a bar with `look` in scope.
pub(crate) fn with_chrome_look<R>(look: ChromeLook, f: impl FnOnce() -> R) -> R {
    struct Restore(Option<ChromeLook>);
    impl Drop for Restore {
        fn drop(&mut self) {
            LOOK.with(|l| l.set(self.0));
        }
    }
    let _restore = Restore(LOOK.with(|l| l.replace(Some(look))));
    f()
}

impl Oryxis {
    /// The look the title bar takes over what is on screen now.
    pub(crate) fn title_bar_look(&self) -> ChromeLook {
        if self.connect_progress_on_screen() {
            return ChromeLook::connecting();
        }
        self.cur_active_tab()
            .and_then(|i| self.tabs.get(i))
            .and_then(|tab| tab.active_term())
            .and_then(|pane| {
                let state = pane.terminal.lock().ok()?;
                Some(ChromeLook::terminal(state.palette.background, state.palette.foreground))
            })
            .unwrap_or_else(ChromeLook::page)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_scope_restores_what_was_there() {
        let a = ChromeLook::terminal(Color::BLACK, Color::WHITE);
        with_chrome_look(a, || {
            assert_eq!(chrome_look(), a);
            with_chrome_look(ChromeLook::connecting(), || {
                assert_eq!(chrome_look(), ChromeLook::connecting());
            });
            assert_eq!(chrome_look(), a);
        });
        assert_eq!(chrome_look(), ChromeLook::page());
    }
}
