viewport: 1200x750
mode: Zen
-----
# Issue #304: hosts move and copy between two vaults of this device.
# A move into a LOCKED vault asks that vault's master password (a wrong
# one is refused, nothing moves), writes it on a worker, and only then
# takes the host out of the source; the other vault, unlocked later,
# holds it. A copy into a vault unlocked here asks nothing and leaves
# the host in both. The closure (folders, keys, forwards, pins) is
# pinned by oryxis-vault's transfer tests.
click "Skip"
click "Continue without password"
expect "Create host"
click "Continue"
expect "New Host"
click #editor-label
type "Box304"
click "IP or Hostname"
type "10.9.9.9"
click "Save"
settle 400
expect "Box304"
# A second vault, "Work", with a master password.
click (170, 26)
settle 300
click "New vault…"
settle 300
type "Work"
type enter
settle 600
click "Master password (optional)..."
type "work-pass-304"
click "Create Vault"
settle 800
wait 1500
settle 400
expect "Create host"
# Back to Personal, and Work locked from Settings > Vaults.
click (170, 26)
settle 300
click "Personal"
settle 600
expect "Box304"
click (24, 24)
settle
click "Settings"
settle
click "Vaults"
settle 300
click "Lock"
settle 400
expect "Locked"
click "Personal"
settle 400
# Move: the locked vault's password is asked.
click right "Box304"
settle 300
click "Move to vault…"
settle 400
expect "Move to another vault"
expect "Master password of Work"
type "nope"
type enter
wait 3000
settle 300
expect "Wrong master password for that vault."
expect "Box304"
click (600, 390)
type ctrl+a
type "work-pass-304"
type enter
wait 3000
settle 400
absent "Move to another vault"
absent "Box304"
# Work holds it once unlocked.
click (170, 26)
settle 300
click "Work"
settle 600
type "work-pass-304"
type enter
wait 2500
settle 400
expect "Box304"
# Copy back into Personal, unlocked here: no password, both keep it.
click right "Box304"
settle 300
click "Copy to vault…"
settle 400
expect "Copy to another vault"
absent "Master password of Personal"
click "Copy"
settle 500
absent "Copy to another vault"
expect "Box304"
click (170, 26)
settle 300
click "Personal"
settle 600
expect "Box304"
