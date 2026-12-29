viewport: 1200x750
mode: Zen
-----
# The reorder drag down a side-docked strip: the rows are read top to
# bottom, the ghost is a row wide, and the gap the dragged tab leaves is
# as tall as a chip (it was the content box, 10 px short, and every row
# under it jumped up on pickup).
#
# Three local shells, then Settings > Interface > Tab bar position =
# Left (found by the settings search; the value reads "Top", and "Left"
# at y 202 of the open menu, since "Left" is also another picker's
# value). Rows (35 px): alpha, beta, gamma, Settings. alpha dragged
# onto gamma's lower half lands after gamma; beta (now first) dragged
# onto alpha's lower half lands last. Each release selects the tab.
# The `find` after the promoting move rebuilds the widget tree (see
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
type "tab bar position"
settle 300
click "Top"
settle 300
click (1070, 202)
settle 500
click "alpha"
settle 500
order "alpha" "beta" "gamma"
press (60, 83)
move (62, 91)
find "beta"
move (60, 163)
settle 200
screenshot side-1-alpha-dragged-down
release (60, 163)
settle 400
order "beta" "gamma" "alpha"
expect "● alpha"
press (60, 83)
move (62, 91)
find "gamma"
move (60, 163)
settle 200
release (60, 163)
settle 400
order "gamma" "alpha" "beta"
expect "● beta"
screenshot side-2-beta-dragged-down
