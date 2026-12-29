viewport: 1200x750
mode: Zen
-----
# Issue #225 follow-up: a touchpad pinch over a pane zooms the terminal
# font as the Ctrl+wheel chord it is on Windows, so the "Zoom with Ctrl
# + wheel" switch covers it. `pinch <delta>` replays one whole gesture
# (start, one move, end), and the widget fires ONE step per event that
# completes one (a real trackpad delivers a gesture as dozens of small
# moves), so three gestures of 0.12 are three steps of `PINCH_STEP`
# (0.1), each leaving a remainder the end phase discards. The zoom is a
# session delta over the preference, so the stepper still reads 13 and
# the line under it says 16.
#
# `timeout 800` once the local shell is open: the live PTY keeps the
# zen emulator from ever quiescing. The pinch lands at (600, 400), the
# middle of the lone pane; the gesture has no position of its own, the
# cursor is what "over this pane" means. (289, 24) is the strip's "+"
# with no tab open, (306, 24) the shell's chip while Settings is in front
# and (506, 24) the Settings chip while the shell is (the front chip is
# the wide one).
expect "Welcome to Cryptimus"
click "Skip"
click "Continue without password"
expect "Create host"
click (289, 24)
settle 300
expect "Local Shell"
timeout 800
click "Local Shell"
# The sandbox's first shell scans PATH on a thread before it opens,
# silent to `settle`: wait for its tab.
wait "bash (default)"
settle 900
pinch 0.12 (600, 400)
pinch 0.12 (600, 400)
pinch 0.12 (600, 400)
settle 400
# Settings from the strip's Vaults tab: the pane keeps its zoom.
click (96, 24)
settle 400
click (24, 24)
settle 300
click "Settings"
settle 300
settle
click "Terminal Settings"
settle
expect "Terminal Font Size"
expect "Zoomed to 16 for this session"

# With the chord off, a pinch is nothing: back to the pane, pinch out
# once more, and the line still says 16.
click #search-settings
type ctrl+a
type "wheel"
settle
type enter
settle 500
click (1145, 79)
settle
click (306, 24)
settle 600
pinch 0.12 (600, 400)
settle 400
click (506, 24)
settle 400
expect "Zoomed to 16 for this session"
