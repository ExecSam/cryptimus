viewport: 1200x750
mode: Zen
-----
# The chevron beside "New key" opens the add menu on the first click, every
# time: after an entry replaced the menu with a panel, one click must bring
# the menu back, not be spent closing a menu that is no longer there.
# "Generate key" and the identity form are driven by
# vault-stats-keychain.ice; this covers the import panel's entries.
expect "Welcome to Cryptimus"
click "Skip"
click "Continue without password"
expect "Create host"
click "Keychain"
expect "Add a key"
absent "New Identity"
click (312, 86)
settle 300
expect "New Identity"
# Not "Certificate": the header has a link of that name, first in the tree.
click "Import public key"
settle 300
absent "New Identity"
# The panel is open: the chevron closes it and shows its menu, under the
# button. The entry is clicked by position to pin where the menu hangs.
click (312, 86)
settle 300
expect "New Identity"
click (272, 246)
settle 300
expect "Save Identity"
