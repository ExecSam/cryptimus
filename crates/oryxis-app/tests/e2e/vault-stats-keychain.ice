viewport: 1200x750
mode: Zen
-----
# Issue #148: Settings > About counted only SSH keys under "Keychain",
# so a vault whose keychain held identities reported 0. Seed one key
# plus one identity and assert the row reads 2.
#
# The count is the only "2" on the About screen: no other stat reads 2
# on a freshly wiped sandbox, so the assertion fails if the row ever
# drops one of the two lists again.
expect "Welcome to Cryptimus"
click "Skip"
click "Continue without password"
expect "Create host"
click "Keychain"
expect "Add a key"
# The chevron beside "New key" (icon only) opens the add menu.
click (312, 86)
settle 300
click "Generate key"
expect "Algorithm"
click #keygen-label
type "e2e-key"
click "Generate"
settle 800
expect "Key generated and saved to the vault"
click "Done"
settle 300
expect "e2e-key"
# The same chevron's menu carries the identity entry, and one click must
# open it again. Screenshot first so the menu anchors on the freshly
# drawn button bounds.
screenshot vault-stats-keychain-keys
click (312, 86)
settle 300
expect "New Identity"
click "New Identity"
expect "Save Identity"
click #panel-identity-label
type "e2e-identity"
click #panel-identity-username
type "root"
click "Save Identity"
settle 300
expect "e2e-identity"
click (24, 24)
settle 300
click "Settings"
settle 300
expect "About"
click "About"
expect "Vault Statistics"
expect "Keychain"
expect "2"
screenshot vault-stats-keychain-about
