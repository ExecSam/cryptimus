# Packaging

Package manager recipes for Cryptimus. They all install what a `v*` release of
[ExecSam/cryptimus](https://github.com/ExecSam/cryptimus/releases) carries, so
none of them works before the first release exists. Until then their hashes are
zeros, which match no file: a recipe published too early refuses to install.

The program and the release files keep the name `oryxis`, so Cryptimus and
Oryxis cannot be installed side by side from Arch or Debian packages.

| Where | Recipe | On a release |
|--|--|--|
| Arch (AUR) | `aur/` | published by `release.yml` once the key is set |
| winget | none kept here | updated by `release.yml` once the token is set |
| Scoop | `scoop/cryptimus.json` | update by hand |
| Flathub | `flatpak/` | update by hand |

Without its key or token a job skips the publishing step and the release goes
through.

## Making a release

1. Set the version in `crates/oryxis-app/Cargo.toml` and write
   `.github/release-notes.md`.
2. Push to a branch named `trial/<anything>`. That builds and tries everything
   and publishes nothing. Delete the branch afterwards.
3. Push the tag `v<version>`. That publishes.

Releases are Windows only until the repository variable
`RELEASE_ALL_PLATFORMS` is `true`. The Arch package and the offline bundle need
the other platforms and wait for that too.

## Before the first release: the signing key

Every release file is signed, and an installed app takes no update signed with
another key. `release.yml` and `nightly.yml` stop at the signing step until
there is one. Make it once:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\new-signing-key.ps1
```

It puts the private half on the clipboard for your password manager and stores
it as the repository secret `CRYPTIMUS_SIGNING_KEY`. Then commit
`resources/app-signing.pub`, the public half.

Keep the private half. Without it, everyone who installed Cryptimus has to
reinstall by hand to get another update.

## Arch (AUR): `cryptimus-bin`

The `aur` job stamps `pkgver` and the `sha256sums` into `aur/PKGBUILD`,
regenerates `.SRCINFO` and pushes both.

Once, before the first release:

1. Make a key for this alone: `ssh-keygen -t ed25519 -f aur -C aur@ci`
2. Add the **public** key at https://aur.archlinux.org/ under My Account.
3. Add the **private** key as the repository secret `AUR_SSH_PRIVATE_KEY`.

The first push creates the package.

## winget: `ExecSam.Cryptimus`

The `winget` job updates a package winget already has, so the first version
goes in by hand:

1. After the first release, run `wingetcreate new` with the addresses of its
   four installers (`oryxis-setup-*.exe` and `oryxis-user-setup-*.exe`) and use
   the identifier `ExecSam.Cryptimus`. It opens the pull request.
2. Once that is merged, fork `microsoft/winget-pkgs` and add a token that can
   push to the fork as the repository secret `WINGET_TOKEN`.

## Scoop

After a release, let Scoop fill in the version and hashes, and commit the file:

```powershell
& "$(scoop prefix scoop)\bin\checkver.ps1" -App cryptimus -Dir packaging\scoop -Update
```

It installs straight from this repository:

```powershell
scoop install https://raw.githubusercontent.com/ExecSam/cryptimus/main/packaging/scoop/cryptimus.json
```

Keep the `"persist": "data"` line: Scoop unpacks every version into its own
folder, and the portable `data` folder has to survive `scoop update`.

## Flathub: `io.github.execsam.Cryptimus`

`flatpak/` builds the tag named in the manifest from source, offline.
`cargo-sources.json` lists every crate of `Cargo.lock`. Write it again whenever
`Cargo.lock` changes (Python 3.11 or later, nothing to install):

```bash
cargo fetch --locked
python packaging/flatpak/cargo-sources.py
```

For a release:

1. Before tagging, set the version and date in
   `resources/io.github.execsam.Cryptimus.metainfo.xml`.
2. After tagging, set `tag:` in the manifest and add the tag's `commit:`.
3. Copy the manifest and `cargo-sources.json` to the Flathub repository. The
   first time, that is a pull request to `flathub/flathub`, branch `new-pr`.

Local test:

```bash
flatpak install flathub org.freedesktop.Sdk//25.08 org.freedesktop.Platform//25.08 \
  org.freedesktop.Sdk.Extension.rust-stable//25.08
flatpak-builder --user --install --force-clean build-dir packaging/flatpak/io.github.execsam.Cryptimus.yml
```

## Debian

The `.deb` is a release file named `cryptimus`. There is no apt repository: the
one Oryxis runs carries Oryxis, so the package does not enroll it, and updates
are installed from the release page.
