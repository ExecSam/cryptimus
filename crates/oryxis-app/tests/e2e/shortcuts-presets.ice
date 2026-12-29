viewport: 1200x750
mode: Zen
-----
# Settings > Shortcuts: a preset is picked in the selector, confirmed
# (the dialog names the actions it leaves with no shortcut), applied, and
# the selector then names it; picking Cryptimus (default) the same way brings
# the factory table back. The selector's options are clicked by position
# (a dropdown's rows are not text-selectable): Cryptimus first, then the
# platform's presets, Tabby alone on Linux. The rows a preset changes and
# what it keeps (mouse and wheel chords) are pinned by the unit tests in
# hotkeys/presets.rs; this pins the door.
expect "Welcome to Cryptimus"
click "Skip"
click "Continue without password"
settle 250
# Settings, through the burger menu.
click (24, 24)
settle 300
click "Settings"
settle 300
click "Shortcuts"
settle
expect "Cryptimus (default)"
expect "Export…"
expect "Import…"
click (1075.00, 132.00)
settle 300
click (1075.00, 214.00)
settle 300
expect "Apply"
click "Apply"
expect "Shortcuts set: Tabby"
settle 300
expect "Tabby"
absent "Cryptimus (default)"
# Back to the app's own through the same selector.
click (1075.00, 132.00)
settle 300
click (1075.00, 173.00)
settle 300
expect "Apply"
click "Apply"
expect "Shortcuts set: Cryptimus"
settle 300
expect "Cryptimus (default)"
