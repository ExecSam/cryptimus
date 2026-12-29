viewport: 1200x750
mode: Zen
-----
# Issue #208 item 4, the two gestures that take a pane OUT of its grid:
# dragged by its header onto another tab's chip, and broken out into a
# tab of its own by each of its four doors (tab menu, header menu, the
# chord, the header button). Same prologue as pane-drag.ice: headers on
# through the settings search, then a split of two local shells.
#
# The pane that travels is KILLED first, so every landing can be told
# apart from a rebuild: a moved pane still carries its verdict, in its
# header when it lands in a split and as the end-of-session card when it
# lands alone.
#
# "Broadcast" is the status-bar segment a SPLIT tab shows and a lone one
# does not, so it doubles as "which tab is on screen": after the drop it
# proves the view followed the pane into the destination split (the chip
# under a release is a button, and a button does not fire on a release
# whose press began elsewhere, so the app has to select it), and after a
# break-out its absence proves the new lone tab is the one displayed.
#
# Coordinates: (300, 64) is the left pane's header pick area (between
# the label and the controls); (677, 24) the third chip while the second
# is displayed; (642, 24) that same chip once it is the active, wider
# one; (40, 64) the left header's NAME; (566, 64) the left header's
# break-out button, the middle of its three controls.
expect "Welcome to Cryptimus"
click "Skip"
click "Continue without password"
expect "Create host"
click (24, 24)
settle 300
click "Settings"
settle 300
expect "Terminal Settings"
click (95, 68)
type "title bar"
settle 400
expect "Title bar on each pane"
type enter
settle 500
click (1145, 79)
settle 400
# The status bar is off by default and "Broadcast" lives in it, so turn
# it on too (same search, its own row).
click (95, 68)
type ctrl+a
type "show status bar"
settle 400
expect "Show status bar"
type enter
settle 500
# Scrolled from the top, not where the search leaves it: the page ends in a
# tray section on Windows only, which moves a row reached from the bottom.
scroll (0, 60) (600, 400)
settle 200
scroll pixels (0, -1200) (600, 400)
settle 300
click (1145, 579)
settle 300
expect "No active connection"
click (482, 24)
expect "Local Shell"
timeout 800
click "Local Shell"
# The sandbox's first shell scans PATH on a thread before it opens,
# silent to `settle`: wait for its tab.
wait "bash (default)"
settle 900
type ctrl+shift+p
settle 400
type "split side by side"
settle 400
type enter
settle 800
click "Local Shell"
settle 1200
# Kill the LEFT pane: it is the one every gesture below moves.
click (200, 300)
settle 300
type "exit"
type enter
settle 1400
expect "bash (default) (exited)"
expect "Broadcast"
# A third tab to drop onto, then back to the split.
click (606, 24)
expect "Local Shell"
click "Local Shell"
settle 1200
absent "Broadcast"
click (451, 24)
settle 800
expect "Broadcast"
# Drag the dead pane by its header onto the third tab's chip. The two
# moves clear iced's 10 px drag deadband before the strip is reached.
press (300, 64)
settle 200
move (340, 80)
settle 200
move (677, 24)
settle 400
release (677, 24)
settle 900
# The view followed the pane into the destination split, and the pane
# arrived whole: its header still says how its session ended.
expect "Broadcast"
expect "bash (default) (exited)"
screenshot pane-out-of-grid-dropped
# Tab menu: the arriving pane took the focus, so the row breaks it out
# again, into a lone tab of its own where its card answers for it.
click right (642, 24)
settle 300
expect "Move to a new tab"
click "Move to a new tab"
settle 900
absent "Broadcast"
expect "Session ended"
# Header menu: right-click on the pane's NAME raises its whole menu,
# whatever the terminal does with a right-click.
type ctrl+shift+p
settle 400
type "split side by side"
settle 400
type enter
settle 600
click "Local Shell"
settle 1200
expect "Broadcast"
click right (40, 64)
settle 300
expect "Move to a new tab"
type escape
settle 300
# The chord acts on the focused pane, which the right-click just made
# the dead one.
type ctrl+alt+p
settle 900
absent "Broadcast"
expect "Session ended"
# The header button, on the same pane after one more split.
type ctrl+shift+p
settle 400
type "split side by side"
settle 400
type enter
settle 600
click "Local Shell"
settle 1200
expect "Broadcast"
click (566, 64)
settle 900
absent "Broadcast"
expect "Session ended"
screenshot pane-out-of-grid-end
