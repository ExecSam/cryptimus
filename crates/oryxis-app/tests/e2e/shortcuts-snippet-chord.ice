viewport: 1200x750
mode: Zen
-----
# A snippet's shortcut is not the Shortcuts editor's to take: the binding
# table dispatches first, so handing the chord to an action would silence
# the snippet with no sign of why. The capture refuses it, names the
# snippet in a toast and stays armed for another chord; a free chord
# lands as usual. (The emulator does not redraw after a modified key, so
# the toast is not asserted here: the armed capture is the proof.)
expect "Welcome to Cryptimus"
click "Skip"
click "Continue without password"
settle 250
click "Snippets"
settle
click "New snippet"
settle
# The name by id. The command is an editor, clicked by position.
click #panel-snippet-name
type "deploy"
click (1029, 648)
type "echo deploy"
click "Record"
settle 250
type ctrl+alt+k
settle 250
expect "Ctrl + Alt + K"
click "Save"
settle 300
# The snippet is in the list: without it no chord is taken.
expect "deploy"
# Settings, through the burger menu.
click (24, 24)
settle 300
click "Settings"
settle 300
click "Shortcuts"
settle
# The chip of the "Reconnect" row.
click (251, 709)
settle 250
expect "Press a key or mouse button…"
type ctrl+alt+k
settle 250
expect "Press a key or mouse button…"
type escape
settle 250
absent "Press a key or mouse button"
# A chord no snippet holds lands at once.
click (251, 709)
settle 250
type ctrl+alt+j
settle 250
absent "Press a key or mouse button"
