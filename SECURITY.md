# Security Policy

Cryptimus stores SSH credentials, so security reports get priority over
everything else.

## Reporting a vulnerability

Please do **not** open a public issue for security problems. Report
privately via
[GitHub Security Advisories](https://github.com/ExecSam/cryptimus/security/advisories/new)
("Report a vulnerability" on the Security tab).

Reporters are credited in the release notes unless they prefer otherwise.

## Supported versions

Only the latest release receives security fixes, so upgrading is always
the way to get one.

## Security model

What Cryptimus does to protect your data:

- **Encryption at rest.** A vault with a master password is encrypted as a
  whole: every page of the SQLite file and of its write-ahead log, with
  ChaCha20-Poly1305 (SQLite3 Multiple Ciphers). Host names, notes, snippets,
  history and settings are as unreadable as passwords. The file's key is
  random and is kept in a key file beside it (`vault.db.key`, with a copy in
  `vault.db.key.bak`), wrapped under a key derived from the password with
  Argon2id (64 MiB or more, 3 passes). Passwords, private keys and tokens are
  also encrypted one by one inside, each with its own nonce. A new password
  makes a new key and encrypts the file again, so an old copy of the key file
  is worth nothing with it.
- **Older vaults.** A vault with a password from before files were encrypted
  is converted at its first unlock: a complete encrypted copy is made and
  compared before it takes the old file's place. If that cannot be done (the
  file is open in another program, the disk is full), the vault still opens
  and a bar over every screen says that it is not encrypted yet.
- **Locking.** The lock closes the vault, forgets its key and what was read
  from it, and refuses everything but the unlock. It also takes down what
  other places show: notifications, tray and taskbar entries, a password the
  app copied. The app locks after 10 minutes without input unless you choose
  otherwise. The idle lock and "Sleep" leave your sessions connected behind
  the lock screen; "Lock" ends them. Files the app keeps beside the vault for
  a while (a remote file open in your editor, a kubeconfig, a download that
  waits for a folder) are encrypted by the lock and at the exit too; after a
  crash the next start does it. A download that is still being received when
  the vault locks is encrypted as soon as it ends. After five wrong passwords
  each further try has to wait longer.
- **Biometric unlock.** Optional. On Windows the stored password is encrypted
  under a Windows Hello key and cannot be read without a Hello gesture. On
  macOS it sits in the login Keychain and the Touch ID question is asked by
  the app. On Linux the login keyring releases it with no check while you are
  logged in.
- **Host verification.** TOFU host key pinning, verified on every
  connection.
- **Sync.** P2P payloads are end-to-end encrypted with X25519 +
  XChaCha20-Poly1305. The pairing code is proven with SPAKE2 and never sent.
  A relay carries sealed messages it can delay or drop, but not read, change,
  repeat or write; it does see which devices talk, when and how much.
  Password sync is opt-in and off by default. Sync through a folder, a server
  or a cloud account leaves one encrypted snapshot there, as strong as its
  passphrase: a new one needs at least 10 characters. A shorter one saved by
  an earlier version keeps working and protects that little; the sync
  settings say so. Replacing it takes a new snapshot, and copies of the old
  one that somebody already has still open with the short one.
- **Plugins and updates.** Both are Ed25519-signed, each with its own key
  baked into the app: Oryxis's for the plugins, this repository's for the app.
  Neither key counts for the other. The signature covers the product, version
  and platform they were published as, so a download server cannot pass an old build off as a new one. It can
  still withhold an update. A plugin's signature is checked again before
  every execution.
- **AI.** Bring-your-own-key, stored encrypted and sent only to the endpoint
  it was saved for. Passwords, tokens and private keys recognised in terminal
  text are masked before it reaches any model, always; Privacy Mode also
  masks host names, addresses and users. Recognition works on patterns, so
  treat what is on screen as visible to the provider you chose. The auto-exec
  path has a deterministic block-list floor plus an independent judge.
- **No telemetry.** The app makes no phone-home calls. Network traffic is
  limited to what you ask for: your SSH/Telnet sessions, update checks
  against GitHub Releases, plugin downloads, your AI provider, and your
  sync peers.
- **Cryptography.** RustCrypto for everything but the vault file itself,
  which SQLite3 Multiple Ciphers encrypts (C, compiled from the source in the
  pinned `sqlite3mc-src` crate).

What it does **not** protect:

- **A vault without a master password.** Its file is a plain database that
  anyone who can read your files can read. The app labels it "Not protected".
- **A forgotten password or a lost key file.** There is no recovery and no
  back door. Every vault is two files that only open together: `vault.db` and
  `vault.db.key`, and for each further vault `vaults/<id>.db` and
  `vaults/<id>.db.key`. Back up the whole `.oryxis` folder, and a vault you
  keep elsewhere with the `.key` file beside it.
- **What is kept outside the vault.** `device.json` holds the settings of the
  app itself: the names, icons and file paths of your vaults, this device's name for
  sync, the editor and the folders you chose, window positions, shortcuts, and
  for a host given a shortcut or a shared folder of its own, that choice under
  the host's random id. The debug log (off unless you turn it on) has a tag in
  place of every name and address the vault holds. Files you saved yourself
  (exported recordings, terminal logs written to a file, downloads) are
  yours, and as readable as you left them.
- **What was there before.** The conversion of an old vault overwrites the
  plain file, but an SSD, a backup or a cloud folder may keep earlier copies.
  A plain file that had a second name on the disk (a hard link, as some backup
  tools make) stays readable under that name; the app tells you so, but cannot
  tell you which name it is.
  A credential that matters should be changed. A debug log an earlier version
  wrote is deleted when the vault gets its password or is converted. Damaged
  vaults kept by an old repair stay until you delete them; the app lists them
  and offers to.
- **An AI client set up with your password.** The MCP server opens a protected
  vault only with its password in an environment variable. The app never
  writes it anywhere; whoever can read where you put it can open the vault.
- **What a killed app was working on.** A remote file open in your editor, a
  kubeconfig or a waiting download lies readable in a private folder while the
  vault is open. If the app is killed, or ended by the system shutting down,
  it stays so until the next start. The exit waits up to 15 seconds for large
  downloads to be encrypted; what is not done by then, and a download still
  being received, is left to the next start as well.
- **A running, unlocked app**, and malware or an administrator on the same
  machine. Sessions kept connected behind the lock screen are still in
  memory.

## Binaries

The Windows downloads on the
[releases page](https://github.com/ExecSam/cryptimus/releases) are built from
this repository by GitHub Actions. They carry no Windows code-signing
certificate; the app checks its updates against its own key instead. There are
no macOS or Linux downloads yet. The plugins it downloads are published and signed by
[Oryxis](https://github.com/wilsonglasser/oryxis).

## Out of scope

- Vulnerabilities in servers you connect to.
- The Telnet and serial protocols being cleartext (inherent to the
  protocols; the UI says so where it matters).
- Attacks requiring an already-compromised local machine (a keylogger or
  root malware can defeat any local vault).
