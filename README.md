<p align="center">
  <img src="docs/assets/readme/logo.png" width="520" alt="Cryptimus: a terminal window and a padlock in front of a neon cloud, above the Cryptimus wordmark">
</p>

<p align="center">
  An SSH, SFTP and remote desktop client with an encrypted vault.<br>
  Native Rust. No Electron, no account, no telemetry.
</p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#screenshots">Screenshots</a> ·
  <a href="#what-it-does">Features</a> ·
  <a href="#moving-between-machines">Moving between machines</a> ·
  <a href="#security-model">Security</a> ·
  <a href="#building-from-source">Building</a> ·
  <a href="https://github.com/ExecSam/cryptimus/issues">Issues</a>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-4f46e5" alt="License AGPL-3.0"></a>
  <a href="#building-from-source"><img src="https://img.shields.io/badge/built%20with-Rust-b7410e" alt="Built with Rust"></a>
  <a href="#building-from-source"><img src="https://img.shields.io/badge/platforms-Windows%20%7C%20macOS%20%7C%20Linux-0078D4" alt="Platforms: Windows, macOS, Linux"></a>
  <a href="#security-model"><img src="https://img.shields.io/badge/vault-ChaCha20--Poly1305-14b8a6" alt="Vault: ChaCha20-Poly1305"></a>
  <a href="https://github.com/wilsonglasser/oryxis"><img src="https://img.shields.io/badge/fork%20of-Oryxis-6b7280" alt="Fork of Oryxis"></a>
</p>

<p align="center">
  <img src="docs/assets/readme/hosts.png" width="860" alt="The Hosts page: folders and host cards with the icon of each server's system">
</p>

Cryptimus keeps your servers, keys and passwords in **a vault on your own computer**, encrypted as soon as you give it a password, and puts a fast terminal, a two-pane file browser and remote desktops on top of it. It is a single native program: nothing to sign up for, and nothing of yours on somebody else's server.

It is a fork of [Oryxis](https://github.com/wilsonglasser/oryxis) by Wilson Glasser, with a new interface and finer control over what you export and import. The engine underneath is Oryxis's work; see [Credits](#credits).

## Install

**Windows 10 and 11**

| | 64-bit (most PCs) | ARM64 |
|---|---|---|
| Installer, just for you | [Download](https://github.com/ExecSam/cryptimus/releases/latest/download/oryxis-user-setup-x86_64.exe) | [Download](https://github.com/ExecSam/cryptimus/releases/latest/download/oryxis-user-setup-aarch64.exe) |
| Installer, for every user of the PC | [Download](https://github.com/ExecSam/cryptimus/releases/latest/download/oryxis-setup-x86_64.exe) | [Download](https://github.com/ExecSam/cryptimus/releases/latest/download/oryxis-setup-aarch64.exe) |
| Portable zip | [Download](https://github.com/ExecSam/cryptimus/releases/latest/download/oryxis-windows-x86_64.zip) | [Download](https://github.com/ExecSam/cryptimus/releases/latest/download/oryxis-windows-aarch64.zip) |

Windows may say it protected your PC, because the files carry no paid code-signing certificate. **More info > Run anyway** gets past it. If you would rather not, build it yourself.

**macOS and Linux:** no downloads yet. [Build it from source](#building-from-source): it is one `cargo` command.

On first launch, choose a master password or carry on without one. You can add one later in **Settings > Security & Privacy**, and you should: see the [security model](#security-model).

Coming from another client? **Import** reads `~/.ssh/config`, PuTTY, KiTTY, WinSCP, mRemoteNG, MobaXterm, SecureCRT, Xshell, FinalShell, Termius and CSV.

## Screenshots

<table>
  <tr>
    <td width="50%"><img src="docs/assets/readme/terminal.png" alt="A terminal tab"><br><p align="center"><em>Terminal: tabs, split panes, 31 palettes</em></p></td>
    <td width="50%"><img src="docs/assets/readme/sftp.png" alt="The two-pane SFTP browser"><br><p align="center"><em>SFTP: this computer on one side, a host on the other</em></p></td>
  </tr>
  <tr>
    <td><img src="docs/assets/readme/keychain.png" alt="The Keychain page with keys and identities"><br><p align="center"><em>Keychain: keys and reusable identities</em></p></td>
    <td><img src="docs/assets/readme/export.png" alt="The export checklist with one category unfolded"><br><p align="center"><em>Export: tick exactly what should travel</em></p></td>
  </tr>
</table>

The hosts in these pictures are made up.

## What it does

| | |
|---|---|
| **Connect** | SSH with jump chains, proxies, agent forwarding and port forwarding. RDP and VNC in a tab. mosh, Telnet, serial, raw TCP and local shells. YubiKey and other FIDO2 keys. |
| **Terminal** | Split panes, tabs you can tear off into windows, per-host themes, command history as you type, snippets, session recording. |
| **Files** | Two-pane SFTP with drag and drop, edit in place and server-to-server copy. A Files sidebar that follows your shell's directory. |
| **Vault** | Every secret encrypted, auto-lock, biometric unlock, several vaults side by side, TOTP codes for 2FA hosts. |
| **Sync** | Optional, device to device, end-to-end encrypted. The relay is [self-hostable](SELF_HOSTING.md). |
| **Cloud and AI** | Discovery for AWS, Google Cloud, Azure, Alibaba, Tencent and Kubernetes. An AI assistant with your own key, and an MCP server. |

The [feature tour](docs/FEATURES.md) has all of it in detail. The guides there come from Oryxis and still use its name.

## Moving between machines

Export and import work **item by item**, so a work laptop and a home desktop need not carry the same things.

1. **Settings > Security & Privacy > Export Vault.** Set a password for the file.
2. Tick the categories you want. **Choose** unfolds one, so you can pick single hosts, keys, snippets or port forwards.
3. Copy the `.oryxis` file across, or send it straight to one of your hosts with **To SFTP**.
4. On the other machine, **Import Vault**, enter the password and press **Inspect**. You see what the file holds before anything is written, and can leave out what you don't want.

```mermaid
flowchart LR
    A[("Vault<br/>machine 1")] -->|"tick what<br/>should travel"| B["Encrypted<br/>.oryxis file"]
    B -->|"password,<br/>then Inspect"| C["Checklist of<br/>what is inside"]
    C -->|"tick what<br/>should land"| D[("Vault<br/>machine 2")]
```

- What you untick is **not in the file**, not merely hidden.
- Private keys only travel if **Include SSH Private Keys** is on.
- Importing the same file twice does not make duplicates. When both sides have a host, the newer edit wins.

## Security model

- **With a master password, the whole vault file is encrypted.** Host names, addresses, notes, snippets, history and recordings included, page by page with ChaCha20-Poly1305. The key is random and wrapped with a key derived from your password with Argon2id. A vault made by an earlier version is encrypted the first time you unlock it.
- **Without a master password, nothing protects it.** The app says "Not protected" and means it: anyone who can read your files can read the vault. Set one.
- **A forgotten password cannot be recovered.** Not by us, not by anyone.
- **A vault is two files.** `vault.db` and the key file `vault.db.key` beside it; further vaults are `vaults/<id>.db` and `vaults/<id>.db.key`. Neither opens without the other, so back up the whole `~/.oryxis` folder ([how](docs/BACKUP.md)).
- **Locking closes the vault.** Nothing of it is on screen or in a readable file, and the app forgets the key. "Sleep" and the auto-lock (after 10 minutes, unless you change it) keep your open sessions connected behind the lock screen; "Lock" ends them.
- **What stays readable:** your vaults' names, window positions and other settings of the app itself, plus any file you saved outside the vault. [SECURITY.md](SECURITY.md) has the full list.
- **Host keys are pinned** the first time you connect, and a changed key is called out.
- **Export files are encrypted as a whole** with the password you give them, names included. The file is only as strong as that password.
- **No telemetry.** The app connects to what you set up, checks for updates, and fetches fonts and plugins when they are needed. **Offline mode** in Settings turns off everything it does by itself.

Found a security problem? Please report it privately, not as a public issue: [SECURITY.md](SECURITY.md).

## Building from source

You need stable Rust from [rustup](https://rustup.rs/), plus:

| System | Also needed |
|---|---|
| Windows | Visual Studio Build Tools with the C++ workload |
| macOS | `xcode-select --install` |
| Debian / Ubuntu | `sudo apt install -y build-essential pkg-config libssl-dev libgtk-3-dev libwayland-dev libxkbcommon-dev libasound2-dev` |

```bash
git clone https://github.com/ExecSam/cryptimus.git
cd cryptimus
cargo run --release -p oryxis-app
```

The program lands in `target/release` as `oryxis`. The crates, the `.oryxis` file type and the `~/.oryxis` data folder keep their original names on purpose: the signed plugins look for them there. That also means Cryptimus and Oryxis share their data if you run both, as long as the vault has no master password: Oryxis cannot open an encrypted vault and takes it for a damaged one. Never let it "repair" one.

```bash
cargo test --workspace   # the tests
```

How the code is laid out: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Driving the app from a script: [docs/HARNESS.md](docs/HARNESS.md).

## Contributing

Issues and pull requests are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) first, and never commit a vault, an export file or a real host name.

## Credits

Cryptimus stands on [Oryxis](https://github.com/wilsonglasser/oryxis) by Wilson Glasser and its contributors: the SSH engine, the vault, the terminal, the plugins and most of the code here are theirs. If you like what it does, [their project](https://github.com/wilsonglasser/oryxis) deserves the star too.

The interface font is [Figtree](https://github.com/erikdkennedy/figtree) (SIL Open Font License). Cryptimus is not affiliated with Oryxis or with any other SSH client.

## License

[AGPL-3.0-or-later](LICENSE). Copyright © 2026 Wilson Glasser; changes in this fork © 2026 Sam Jackaman. If you share a modified version, or run one for others over a network, you must share its source too. See [NOTICE](NOTICE).
