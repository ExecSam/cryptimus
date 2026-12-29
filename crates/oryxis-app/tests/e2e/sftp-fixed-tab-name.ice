viewport: 1200x750
mode: Zen
-----
# The fixed "SFTP" tab stands for the first SFTP tab, so it carries the name
# that tab was given: "Rename Tab" on it shows, and a renamed tab that
# becomes the first one ("Close Other Tabs" on it) keeps its name instead
# of vanishing behind the word "SFTP". An empty name brings "SFTP" back.
expect "Welcome to Cryptimus"
click "Skip"
click "Continue without password"
settle
type ctrl+shift+e
settle 500
# Renaming the fixed tab itself.
click right "SFTP"
settle 300
click "Rename Tab"
settle 300
type ctrl+a
type "mine"
type enter
settle 300
expect "mine"
# A second tab, renamed, then left alone in the strip.
click right "mine"
settle 300
click "New Tab"
settle 500
expect "SFTP"
click right "SFTP"
settle 300
click "Rename Tab"
settle 300
type ctrl+a
type "other"
type enter
settle 300
order "mine" "other"
click right "other"
settle 300
click "Close Other Tabs"
settle 500
expect "other"
absent "mine"
screenshot sftp-fixed-tab-name
# Clearing the name.
click right "other"
settle 300
click "Rename Tab"
settle 300
type ctrl+a
type backspace
type enter
settle 300
expect "SFTP"
absent "other"
