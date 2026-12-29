viewport: 1200x750
mode: Zen
-----
# The empty keychain used to offer the two key CTAs only, so a fresh
# vault had no way to reach the identity form. The page keeps its header
# while empty: "New key", its chevron with the whole add catalog
# (views/add_actions.rs) and the "Certificate" link. All of it has to
# work on a vault with nothing in it, by keyboard too.
expect "Welcome to Cryptimus"
click "Skip"
click "Continue without password"
expect "Create host"
click "Keychain"
expect "Add a key"
expect "New key"
expect "Certificate"
# With no search field on this screen, the first Tab rings the header's
# add split, and Enter opens its menu. Down then walks the five rows in
# catalog order (Generate key, Import Key, Import public key,
# Certificate, New Identity), and Enter opens the last one.
type tab
type enter
settle 300
expect "Generate key"
expect "Import Key"
expect "Import public key"
expect "New Identity"
type down
type down
type down
type down
type enter
settle 300
expect "Save Identity"
click "Cancel"
settle 300
# The same entry by mouse, through the chevron beside "New key" (icon
# only, no text selector).
click (312, 86)
settle 300
click "New Identity"
expect "Save Identity"
click #panel-identity-label
type "e2e-identity"
click #panel-identity-username
type "root"
click "Save Identity"
settle 300
expect "e2e-identity"
screenshot keychain-empty-identity
