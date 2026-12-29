viewport: 1240x1500
mode: Zen
-----
# Issue #293: adding a hop to a host's chain. The picker's search has
# the keyboard the moment it opens (no click into the field first), and
# a host other hosts already hop through comes first, above the
# alphabetical rest.
expect "Welcome to Cryptimus"
click "Skip"
click "Continue without password"
expect "Create host"
click "Continue"
settle 400
find "Label"
type "10.0.0.1"
click #editor-label
type "bastion-a"
settle 200
click "Save"
settle 700
click "New host"
settle 500
type "10.0.0.2"
click #editor-label
type "aaa-target"
settle 200
click "Save"
settle 700

# web-1 hops through bastion-a. Typed straight after "Add a Host":
# only the field having the focus makes the list narrow.
click "New host"
settle 500
type "10.0.0.3"
click #editor-label
type "web-1"
click "Network"
settle 400
click "Host Chaining"
settle 400
click "Add a Host"
settle 400
type "bas"
settle 300
type enter
settle 400
click (902, 509)
settle 300
click "Save"
settle 700

# A fourth host's picker: bastion-a above aaa-target. The dashboard is
# filtered first so its cards do not repeat the names `order` reads.
click "Find a host or ssh user@hostname..."
type "nothing-matches"
settle 300
click "New host"
settle 500
type "10.0.0.4"
click #editor-label
type "db-1"
# The Network section stays open from web-1's editor.
settle 400
click "Host Chaining"
settle 400
click "Add a Host"
settle 400
order "bastion-a" "aaa-target" "web-1"
