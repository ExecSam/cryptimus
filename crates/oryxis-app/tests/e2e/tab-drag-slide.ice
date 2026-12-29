viewport: 1200x750
mode: Zen
-----
# In-strip reorder drag, Chrome's rule: while the button is held, the
# dragged tab lands beside the chip under the cursor, on the side of its
# middle the cursor is on, and the release selects it.
#
# Three local shells, alpha / beta / gamma (gamma active). alpha is
# dragged right: past gamma's middle it lands last; the release lights
# it up. gamma is dragged left onto beta's left half: it lands first.
#
# After the move that promotes the drag, a `find` rebuilds the widget
# tree: the chips hear the cursor only during a drag (`on_move`, set in
# `view()`), and the emulator does not rebuild the view after an update
# no widget event caused (the promotion comes from the global cursor
# subscription). The windowed app rebuilds after every update.
#
# Then the strip overflows and sits scrolled to its end. A drag there
# used to reset the scroll (the ghost's Stack came and went, and widget
# state is matched by position) and land the tab by unscrolled
# rectangles, several slots off; epsilon dragged onto delta's left half
# lands right before delta.
expect "Welcome to Cryptimus"
click "Skip"
click "Continue without password"
expect "Create host"
# The status bar names the tab in front ("● <label>") and is off by
# default: turn it on (the search scrolls to its switch), then close the
# Settings tab.
click (24, 24)
settle 300
click "Settings"
settle 500
click "Search settings"
type "status bar"
settle 300
# Scrolled from the top, not where the search leaves it: the page ends in a
# tray section on Windows only, which moves a row reached from the bottom.
scroll (0, 60) (600, 400)
settle 200
scroll pixels (0, -1200) (600, 400)
settle 300
click (1145, 579)
settle 300
click (242, 26)
settle 300
expect "No active connection"
timeout 800
type ctrl+shift+l
# The sandbox's first shell scans PATH on a thread before it opens,
# silent to `settle`: wait for its tab.
wait "bash (default)"
settle 500
click right "bash (default)"
settle 250
click "Rename Tab"
settle 250
type ctrl+a
type "alpha"
type enter
settle 300
type ctrl+shift+l
settle 500
click right "bash (default)"
settle 250
click "Rename Tab"
settle 250
type ctrl+a
type "beta"
type enter
settle 300
type ctrl+shift+l
settle 700
click right "bash (default)"
settle 250
click "Rename Tab"
settle 250
type ctrl+a
type "gamma"
type enter
settle 300
order "alpha" "beta" "gamma"
expect "● gamma"
# alpha (~221..331) right, past gamma's middle (gamma ~451..691).
press (275, 26)
move (285, 28)
find "beta"
move (400, 26)
move (590, 26)
settle 200
screenshot slide-1-alpha-dragged-right
release (590, 26)
settle 400
order "beta" "gamma" "alpha"
expect "● alpha"
# gamma (now ~336..446) left onto beta's left half (beta ~221..331).
press (390, 26)
move (380, 28)
find "beta"
move (250, 26)
settle 200
release (250, 26)
settle 400
order "gamma" "beta" "alpha"
expect "● gamma"
screenshot slide-2-gamma-dragged-left
# Overflow: ten more shells, then delta and epsilon at the strip's end
# (epsilon active, the strip scrolled to show it).
type ctrl+shift+l
settle 300
type ctrl+shift+l
settle 300
type ctrl+shift+l
settle 300
type ctrl+shift+l
settle 300
type ctrl+shift+l
settle 300
type ctrl+shift+l
settle 300
type ctrl+shift+l
settle 300
type ctrl+shift+l
settle 300
type ctrl+shift+l
settle 300
type ctrl+shift+l
settle 300
type ctrl+shift+l
settle 500
click right (800, 26)
settle 250
click "Rename Tab"
settle 250
type ctrl+a
type "epsilon"
type enter
settle 300
click right (620, 26)
settle 250
click "Rename Tab"
settle 250
type ctrl+a
type "delta"
type enter
settle 300
order "gamma" "delta" "epsilon"
screenshot slide-3-overflow-scrolled
# epsilon (~685..923) onto delta's left half (delta ~570..678).
press (800, 26)
move (790, 28)
find "delta"
move (600, 26)
settle 200
screenshot slide-4-scrolled-drag
release (600, 26)
settle 400
order "gamma" "epsilon" "delta"
expect "● epsilon"
screenshot slide-5-scrolled-released
