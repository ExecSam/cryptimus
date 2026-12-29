viewport: 1200x750
mode: Zen
-----
# "Forgot password" erases a vault without its password, so it takes more
# than a click: the word typed out. And nothing of the old vault comes
# along: a session the soft lock kept ends with it, instead of waiting
# behind the next first-run screen for whoever pressed the button.
click "Skip"
click "Master password (optional)..."
type "testpass123"
settle
click "Create Vault"
settle
expect "Create host"
pane blank "Kept session"
settle
expect "Kept session"

# The lock that keeps the sessions.
click (24, 24)
settle
click "Lock Vault"
settle
click "Sleep"
settle
expect "Enter your master password to unlock."
absent "Kept session"

click "Forgot password? Reset vault"
settle
expect "Type DESTROY, or the name of the vault, to confirm."
screenshot vault-destroy-ask
# Not armed yet.
click "Yes, destroy vault"
settle
expect "Enter your master password to unlock."
# The field, by position: a placeholder is invisible to the selectors.
click (600, 599)
type "destroy"
settle
click "Yes, destroy vault"
settle
expect "Enter your master password to unlock."
# The press on the button took the keyboard away from the field.
click (600, 599)
type backspace
type backspace
type backspace
type backspace
type backspace
type backspace
type backspace
type "DESTROY"
settle
screenshot vault-destroy-armed
click "Yes, destroy vault"
settle
expect "Welcome to Cryptimus"
click "Skip"
click "Continue without password"
settle
expect "Create host"
absent "Kept session"
