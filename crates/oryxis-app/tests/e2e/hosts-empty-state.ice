viewport: 1200x750
mode: Zen
-----
# First-run Hosts screen. With an empty vault the block in the middle is
# a hostname field and Continue, and the other ways in sit in the menu
# on the "New host" chevron. The keyboard reaches the block through the
# content zone: Tab rings the hostname field, Enter focuses it, and
# submitting opens the pre-filled host editor.
#
# The target MUST be a bare name. An explicit one (a username, a port
# or an IP literal, `SshTarget::is_explicit()`) quick-connects straight
# away instead of stopping at the editor (#97, 170654f0), which is a
# different assertion and would burn the 15 s connect timeout here.
settle 250
click "Skip"
click "Continue without password"
settle 250
expect "Create host"
# One Import entry since the hub landed (single standardized import,
# format detected from the picked file). The chevron beside "New host"
# (icon only) holds it, under "New group".
click (317, 130)
settle 250
expect "New group"
expect "Import"
screenshot hosts-empty-state
type escape
settle 250
absent "Import"
# The first Tab rings the toolbar's "New host", the second the field.
type tab
type tab
type enter
# Let the focus land before typing, or the first character is lost.
settle 250
# Enter only focused the field: no editor yet. A ring left on "New host"
# would have opened it here.
absent "New Host"
type "myserver.example.com"
settle 250
type enter
settle 250
expect "New Host"
