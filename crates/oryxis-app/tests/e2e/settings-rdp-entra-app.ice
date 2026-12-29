viewport: 1200x750
mode: Zen
-----
# Settings > Advanced, the Microsoft Entra ID app remote desktops sign
# in as: a client id that is not a GUID is refused with the inline line,
# a GUID and a tenant domain are taken (the line goes; the save toast is
# gone before `expect` looks in a batch run). Empty fields mean the app's
# own one (the field values are not visible to `expect`; the shape check
# is `entra_app_is_valid`'s unit test). The fields are
# clicked by their widget ids.
expect "Welcome to Cryptimus"
click "Skip"
click "Continue without password"
expect "Create host"
click (24, 24)
settle 300
click "Settings"
settle 300
expect "Advanced"
click "Advanced"
expect "Microsoft Entra ID app for remote desktops"
click #set-rdp-entra-client
settle 200
type "not-a-guid"
click "Save"
settle 200
expect "The application ID is a GUID; the tenant is a GUID or a domain."
click #set-rdp-entra-client
settle 200
type ctrl+a
type "b5cc3899-961b-4874-aec2-5cfb1e138f42"
click #set-rdp-entra-tenant
settle 200
type "contoso.onmicrosoft.com"
click "Save"
settle 200
absent "The application ID is a GUID"
