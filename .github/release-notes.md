The first Cryptimus release, for Windows 10 and 11.

Cryptimus is an SSH, SFTP and remote desktop client that keeps your servers, keys and passwords in an encrypted vault on your own computer. It is a fork of [Oryxis](https://github.com/wilsonglasser/oryxis) by Wilson Glasser.

## New compared with Oryxis

- A new interface: hosts, keychain, terminal, SFTP and settings
- With a master password the whole vault is encrypted, not only the passwords in it
- An app lock, by hand or after a set time, with Windows Hello if you want it
- Export and import item by item, to move just what you need between machines

## Which file

| | 64-bit (most PCs) | ARM64 |
|---|---|---|
| Installer, just for you | `oryxis-user-setup-x86_64.exe` | `oryxis-user-setup-aarch64.exe` |
| Installer, for every user of the PC | `oryxis-setup-x86_64.exe` | `oryxis-setup-aarch64.exe` |
| Portable: unzip and run | `oryxis-windows-x86_64.zip` | `oryxis-windows-aarch64.zip` |

The `.sig` files are for the app's own updater. You do not need them.

## Good to know

- Windows may say it protected your PC, because the files carry no paid code-signing certificate. **More info > Run anyway** gets past it.
- Set a master password. Without one the vault is not encrypted. A forgotten one cannot be recovered.
- Cryptimus uses the same `.oryxis` data folder as Oryxis, and Oryxis cannot open an encrypted vault. If you have Oryxis, back up that folder first and do not run both.
- The ARM64 files were built but not tried on an ARM64 PC.
