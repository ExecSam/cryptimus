# Makes the key that signs Cryptimus releases. Run once, before the first one:
#
#   powershell -ExecutionPolicy Bypass -File scripts\new-signing-key.ps1
#
# The private half goes to your password manager (through the clipboard) and to
# the repository secret CRYPTIMUS_SIGNING_KEY. It is never printed or written to
# disk. The public half goes to resources\app-signing.pub: commit that file.
#
# Installed apps take updates signed with this key and no other, so losing it
# means every user has to reinstall by hand.

$ErrorActionPreference = 'Stop'
$repo = 'ExecSam/cryptimus'
$secret = 'CRYPTIMUS_SIGNING_KEY'
$public = 'resources\app-signing.pub'

function Copy-Secret([string]$text) {
    Add-Type -AssemblyName System.Windows.Forms
    $data = New-Object System.Windows.Forms.DataObject
    $data.SetText($text)
    # Keeps it out of the clipboard history (Win+V) and its cloud copy.
    $data.SetData('ExcludeClipboardContentFromMonitorProcessing', (New-Object System.IO.MemoryStream (,[byte[]](1, 0, 0, 0))))
    [System.Windows.Forms.Clipboard]::SetDataObject($data, $true)
}

Set-Location (Split-Path $PSScriptRoot)
$env:Path = "$HOME\.cargo\bin;$env:Path"
# Plain ASCII into gh: a UTF-8 console would put a byte order mark first.
[Console]::InputEncoding = [Text.Encoding]::ASCII
$OutputEncoding = [Text.Encoding]::ASCII

$secrets = gh secret list -R $repo
if ($LASTEXITCODE -ne 0) { throw "gh cannot reach the secrets of $repo. Run: gh auth login" }
if ($secrets -match "^$secret\s") { throw "$repo already has a $secret. Installed apps depend on it." }

$key = cargo run --quiet -p oryxis-plugin-signer -- keygen $public
if ($LASTEXITCODE -ne 0 -or $key -notmatch '^[0-9a-f]{64}$') { throw 'No key was made.' }

# GitHub never shows a secret again, so nothing goes there before the copy in
# the password manager is proven. Stopped here, the key is dropped whole.
$saved = $false
try {
    Copy-Secret $key
    Write-Host 'The private key is on the clipboard. Paste it into your password manager and save it.'
    for ($try = 0; $try -lt 5 -and -not $saved; $try++) {
        $saved = "$(Read-Host 'Then type the last 6 characters of the saved entry')".Trim() -eq $key.Substring(58)
    }
    if (-not $saved) { throw 'That is not the end of this key. Nothing was stored: run this again.' }
} finally {
    if (-not $saved) { Set-Content $public ('0' * 64) -Encoding ascii }
}

$key | gh secret set $secret -R $repo
$stored = $LASTEXITCODE -eq 0
$key = $null
if (-not $stored) {
    throw "GitHub did not take the secret. Run this and paste the key: gh secret set $secret -R $repo"
}
Copy-Secret ' '
Write-Host "Done. Commit $public, which is safe to share."
