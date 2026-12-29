viewport: 1200x750
mode: Zen
-----
# The reorder drag across a right-to-left strip: the strip runs from the
# Home tab leftwards, so the far half of a chip, the one past its middle
# in strip order, is its LEFT half.
#
# Three local shells, then Settings > Interface > Layout Direction =
# Right to Left: alpha sits rightmost, then beta, then gamma. beta is
# dragged onto gamma's left half and lands after it (to its left); the
# release selects it. `order` reads left to right, so the strip lists in
# reverse. The `move` before the press hovers the chip: the harness
# press does not, and the drag arms on the hovered chip. The `find`
# after the promoting move rebuilds the widget tree (see
# tab-drag-slide.ice).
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
click (24, 24)
settle 300
click "Settings"
settle 500
click "Search settings"
type "layout direction"
settle 300
click "Auto (follow language)"
settle 300
click "Right to Left"
settle 500
click "alpha"
settle 500
order "gamma" "beta" "alpha"
move (690, 28)
settle 200
press (690, 26)
move (682, 28)
find "gamma"
move (535, 26)
settle 200
screenshot rtl-1-beta-dragged-left
release (535, 26)
settle 400
order "beta" "gamma" "alpha"
expect "● beta"
screenshot rtl-2-released
