viewport: 1200x750
mode: Zen
-----
# Two doors into the host list, two answers, and this test pins both.
#
# The Home tab ("Vaults") comes back to the FOLDER the user was
# standing in; the Hosts entries (left rail, burger row, and the
# shortcut it renders) stay the one-click way back out to the root.
#
# The discriminator is the subgroup: "WebTier" only renders while
# "Prod" is open, so an `expect` on it proves which of the two the
# click landed on. "Groups" is the mirror image: the root list's
# section header, absent inside a folder.
click "Skip"
click "Continue without password"
settle 250
# A group at the root, then a subgroup inside it.
# "New group" lives in the New host chevron menu.
click (317.00, 130.00)
settle 250
click "New group"
settle 250
click #group-edit-name
type "Prod"
settle 250
click "Save"
settle 250
click "Prod"
settle 250
# The New host chevron menu carries "New subgroup" while a folder is open.
click (317.00, 130.00)
settle 250
click "New subgroup"
settle 250
click #group-edit-name
type "WebTier"
settle 250
click "Save"
settle 250
expect "WebTier"
# Leave the host list, then come back through the Vaults tab: the
# folder survives the round trip.
click "Keychain"
settle 250
click "Vaults"
settle 250
expect "WebTier"
# The rail entry is the opposite door: root, from inside the folder.
click "Hosts"
settle 250
expect "Groups"
# And its burger row mirrors the rail rather than the Vaults tab (it
# renders the Hosts shortcut next to itself, so they must agree).
click "Prod"
settle 250
click (24.00, 24.00)
settle 250
click (56.00, 98.00)
settle 250
expect "Groups"
