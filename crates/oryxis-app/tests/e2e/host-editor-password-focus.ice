viewport: 1240x1500
mode: Zen
-----
# Two things sit above the host editor's password field and both leave
# with its first keystroke: the identity suggestions (they show while
# the username was the last field typed into) and the "Inherits <identity>
# from <group>" line (a typed password answers the credential family).
# Either one leaving used to shift the password row and drop its focus
# (the issue #241 sweep). A backspace that brings the line back is the
# proof the focus stayed: it only shows while the password is empty.
click "Skip"
click "Continue without password"
settle 250
# An identity, so the username field has something to suggest.
click "Keychain"
settle 250
# "New Identity" lives in the New key chevron menu.
click (312.00, 86.00)
settle 250
click "New Identity"
settle 250
click #panel-identity-label
type "ops"
click #panel-identity-username
type "deploy"
click "Save Identity"
settle 250
click "Hosts"
settle 250
# A folder whose hosts inherit that identity (the identity picker's
# second option).
# "New group" lives in the New host chevron menu.
click (317.00, 130.00)
settle 250
click "New group"
settle 250
click #group-edit-name
type "Prod"
click "Defaults for hosts in this group"
settle 250
click #group-default-identity
settle 250
click "ops"
settle 250
click "Save"
settle 250
click "Prod"
settle 250
click "New host"
settle 250
expect "Inherits ops from Prod"
# Typing in the username raises the suggestions above the password.
click #editor-username
type "o"
settle 250
expect "ops"
# First password keystroke: suggestions and the inherited line go.
click #editor-password
type "a"
settle 250
absent "Inherits ops from Prod"
absent "ops"
# Still focused: the backspace empties the field and the line returns.
type backspace
settle 250
expect "Inherits ops from Prod"
