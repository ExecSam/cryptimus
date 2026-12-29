viewport: 1200x750
mode: Zen
-----
# "Close Other Tabs" on an SFTP tab closes the other SFTP tabs of the
# window it is used in, not every SFTP tab in the app: a tab another
# window shows is not on screen here to be closed from here.
#
# The fixed "SFTP" tab is the first SFTP tab, and every window draws it,
# so the tabs that tell the windows apart are renamed ones. The first
# window gets "two" and "one" beside the fixed tab. "one" moves to an
# extra window, which then gets a second SFTP tab of its own, "three".
# Closing the others THERE leaves "one" alone in that window, and the
# first window's "two" is still in its strip when "one" comes back. The
# emulator shows the last window opened, so the first strip is only
# visible again after the move back (see tab-move-windows.ice).
click "Skip"
click "Continue without password"
settle
type ctrl+shift+e
settle 500
click right "SFTP"
settle 300
click "New Tab"
settle 500
# The new tab also reads "SFTP", after the fixed one: a coordinate.
click right (342, 26)
settle 300
click "Rename Tab"
settle 300
type ctrl+a
type "two"
type enter
settle 300
expect "two"
click right "two"
settle 300
click "New Tab"
settle 500
# The third tab, in the slot after "two".
click right (543, 26)
settle 300
click "Rename Tab"
settle 300
type ctrl+a
type "one"
type enter
settle 300
order "two" "one"
# Alone in its new window, "one" has no other tab to close.
click right "one"
settle 300
click "Move to New Window"
settle 700
expect "one"
absent "two"
click right "one"
settle 300
expect "Close Tab"
absent "Close Other Tabs"
# A second SFTP tab of this window's own, then close the others here.
click "New Tab"
settle 500
click right (543, 26)
settle 300
click "Rename Tab"
settle 300
type ctrl+a
type "three"
type enter
settle 300
order "one" "three"
click right "one"
settle 300
click "Close Other Tabs"
settle 500
expect "one"
absent "three"
# Back in the first window, its own SFTP tab was never touched.
click right "one"
settle 300
click "Move to Window: SFTP"
settle 700
order "two" "one"
