viewport: 1200x750
mode: Zen
-----
# D1 unified form chrome on the reference editor: empty submit shows
# the standard inline error above the Cancel/Save footer, a valid fill
# saves and lands the card in the list.
expect "Welcome to Cryptimus"
click "Skip"
click "Continue without password"
expect "Create host"
# Proxies sits in the burger menu until one exists.
click (24, 24)
settle 300
click "Proxies"
expect "New proxy"
click "New proxy"
expect "Add"
click "Add"
expect "Label is required"
click #panel-proxy-identity-label
type "corp-bastion"
click #panel-proxy-identity-host
type "proxy.corp.local"
click "Add"
settle 500
expect "corp-bastion"
