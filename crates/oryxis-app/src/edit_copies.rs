//! The local copies behind Open / Edit on a remote file, from the download
//! to the moment nothing of them is left in the clear.
//!
//! A copy is the remote file's content in a plain file, because the
//! application it opens in has to read it. It used to sit in the shared
//! temp folder and stay there. It now lives in a folder of this process,
//! `~/.oryxis/runtime/edit/<pid>/<n>/`, one folder per copy so whatever an
//! editor leaves beside the file (a swap file, a backup) goes with it, and:
//!
//! - the surface that opened it closes: a copy the server already has is
//!   deleted, one with changes the server never got stays;
//! - the vault locks or the app exits: a copy the server has is deleted,
//!   one with unsent changes is sealed under a key of its vault
//!   (`VaultStore::local_files_key`) into `~/.oryxis/kept-edits/<vault>/`,
//!   and the plain file goes;
//! - the vault unlocks: a sealed copy whose connection is still up goes back
//!   where the editor has it, watched again, and asks about the upload as
//!   any save does. Any other is offered as a file to save;
//! - the next start sweeps the folder of a process that is gone: what was
//!   never sent is sealed for its vault, before the lock screen is drawn.
//!   No vault is open then, so a vault with a password keeps the half of its
//!   key that only seals ([`SealKey`]) beside its sealed copies.
//!
//! So an unsent change is never thrown away without the user saying so, and
//! it is only ever in the clear while its vault is open. A process that is
//! killed leaves its open copies as they are, until the next start.
//!
//! Everything here runs on the UI thread, on files of the size one edits.

use std::cell::RefCell;
use std::collections::HashSet;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use oryxis_vault::{EphemeralKey, SealKey};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::state::EditSession;

const SEALED_EXT: &str = "sealed";
const INDEX: &str = "index.json";
/// A vault's [`SealKey`], in its folder of kept copies.
const SEAL_KEY: &str = "seal-key";

/// What the header of a sealed file says of the plain one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SealedHeader {
    /// The file's name for the user (an edit copy), or the path the plain
    /// file goes back to (a managed kubeconfig).
    pub(crate) name: String,
}

/// Seal `bytes` with `header` into `path`, whole or not at all.
pub(crate) fn write_sealed(path: &Path, key: &SealKey, header: &SealedHeader, bytes: &[u8]) -> std::io::Result<()> {
    let head = serde_json::to_vec(header)?;
    let mut plain = zeroize::Zeroizing::new(Vec::with_capacity(4 + head.len() + bytes.len()));
    plain.extend_from_slice(&(head.len() as u32).to_le_bytes());
    plain.extend_from_slice(&head);
    plain.extend_from_slice(bytes);
    let blob = key.seal(&plain).map_err(std::io::Error::other)?;
    let dir = path.parent().ok_or_else(|| std::io::Error::other("no parent folder"))?;
    private_dir(dir)?;
    let tmp = path.with_extension("tmp");
    let write = || {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(&blob)?;
        f.sync_all()
    };
    write().and_then(|()| std::fs::rename(&tmp, path)).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

/// Inverse of [`write_sealed`], with the first of `keys` that opens it.
pub(crate) fn read_sealed(path: &Path, keys: &[EphemeralKey]) -> std::io::Result<(SealedHeader, zeroize::Zeroizing<Vec<u8>>)> {
    let bad = || std::io::Error::new(std::io::ErrorKind::InvalidData, "not a sealed file of this vault");
    let blob = std::fs::read(path)?;
    let plain = zeroize::Zeroizing::new(keys.iter().find_map(|key| key.open(&blob).ok()).ok_or_else(bad)?);
    let (len, rest) = plain.split_first_chunk::<4>().ok_or_else(bad)?;
    let (head, body) = rest.split_at_checked(u32::from_le_bytes(*len) as usize).ok_or_else(bad)?;
    Ok((serde_json::from_slice(head)?, zeroize::Zeroizing::new(body.to_vec())))
}

/// The sealed files of a folder, in no order.
pub(crate) fn sealed_in(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == SEALED_EXT))
        .collect()
}

/// The folders in `dir` named after a vault that is not in `known`: it was
/// taken off the list.
pub(crate) fn unlisted(dir: &Path, known: &[Uuid]) -> Vec<PathBuf> {
    let gone = |e: &std::fs::DirEntry| {
        let id = e.file_name().to_str().and_then(|n| Uuid::parse_str(n).ok());
        id.is_some_and(|id| !known.contains(&id))
    };
    std::fs::read_dir(dir).into_iter().flatten().flatten().filter(gone).map(|e| e.path()).collect()
}

/// The key vault `vault` left to seal its files with while it is closed.
fn seal_key_in(kept: &Path, vault: Uuid) -> Option<SealKey> {
    Some(SealKey(std::fs::read(kept.join(vault.to_string()).join(SEAL_KEY)).ok()?.try_into().ok()?))
}

/// A folder only this user reads (0700 on Unix; on Windows it inherits the
/// profile's own access list).
pub(crate) fn private_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    opts.open(path)?.write_all(bytes)
}

fn mtime(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path).ok()?.modified().ok()
}

/// One copy, from the moment its download starts.
struct EditCopy {
    /// `None` only for a copy a killed process left without its index row.
    vault: Option<Uuid>,
    path: PathBuf,
    name: String,
    /// The mtime of the content the server has: the download's, then each
    /// upload's. Anything else on disk was never sent.
    synced: Option<SystemTime>,
    /// The watch on it, kept to put it back after a lock, and the SFTP
    /// surface it was on.
    session: Option<EditSession>,
    owner: Option<Uuid>,
    /// Sealed (or gone) while its vault is locked.
    parked: bool,
    /// Where it was sealed, while parked.
    sealed: Option<PathBuf>,
    /// Passes of [`EditCopies::reap`] in a row that found no surface on it.
    unclaimed: u8,
}

#[derive(Debug, PartialEq, Eq)]
enum OnDisk {
    Missing,
    /// The server has exactly this.
    Sent,
    Unsent,
}

impl EditCopy {
    fn on_disk(&self) -> OnDisk {
        match mtime(&self.path) {
            None => OnDisk::Missing,
            now if now == self.synced => OnDisk::Sent,
            _ => OnDisk::Unsent,
        }
    }

    fn folder(&self) -> &Path {
        self.path.parent().unwrap_or(&self.path)
    }

    /// Take the copy and everything beside it away.
    fn discard(&self) -> std::io::Result<()> {
        match std::fs::remove_dir_all(self.folder()) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
}

/// A copy as the index file lists it, for the start after a crash.
#[derive(Serialize, Deserialize)]
struct IndexRow {
    /// `<n>/<file>`, relative to the process folder.
    path: String,
    vault: Option<Uuid>,
    name: String,
    synced: Option<(u64, u32)>,
}

fn stamp(t: SystemTime) -> Option<(u64, u32)> {
    t.duration_since(UNIX_EPOCH).ok().map(|d| (d.as_secs(), d.subsec_nanos()))
}

/// What an unlock found.
#[derive(Default)]
pub(crate) struct Reopened {
    /// Watches to put back, with the surface each was on.
    pub(crate) watches: Vec<(EditSession, Option<Uuid>)>,
    /// How many unsent copies nobody watches: to be offered as files.
    pub(crate) unsent: usize,
    /// How many sealed copies none of the vault's keys opens.
    pub(crate) unread: usize,
    /// How many are still sealed, those and another live process's.
    pub(crate) left: usize,
}

pub(crate) struct EditCopies {
    /// Holds one folder per process.
    root: PathBuf,
    /// Holds one folder of sealed copies per vault.
    kept: PathBuf,
    pid: u32,
    next: u32,
    list: Vec<EditCopy>,
}

impl EditCopies {
    fn new(root: PathBuf, kept: PathBuf, pid: u32) -> Self {
        Self { root, kept, pid, next: 0, list: Vec::new() }
    }

    fn dir(&self) -> PathBuf {
        self.root.join(self.pid.to_string())
    }

    /// Where a copy called `file` goes. Nothing is created.
    fn place(&mut self, file: &str) -> PathBuf {
        self.next += 1;
        self.dir().join(self.next.to_string()).join(file)
    }

    fn begin(&mut self, vault: Uuid, path: &Path, name: &str) -> std::io::Result<()> {
        private_dir(&self.dir())?;
        private_dir(path.parent().ok_or_else(|| std::io::Error::other("no parent folder"))?)?;
        self.list.push(EditCopy {
            vault: Some(vault),
            path: path.to_path_buf(),
            name: name.to_string(),
            synced: None,
            session: None,
            owner: None,
            parked: false,
            sealed: None,
            unclaimed: 0,
        });
        self.save_index();
        Ok(())
    }

    fn watched(&mut self, session: &EditSession, owner: Option<Uuid>) {
        if let Some(c) = self.list.iter_mut().find(|c| c.path == session.temp_path) {
            c.synced = session.initial_mtime;
            c.session = Some(session.clone());
            c.owner = owner;
        }
        self.save_index();
    }

    /// The server has the content the copy held at `at`.
    fn uploaded(&mut self, path: &Path, at: SystemTime) {
        if let Some(c) = self.list.iter_mut().find(|c| c.path == path) {
            c.synced = Some(at);
        }
        self.save_index();
    }

    /// Let go of the copies no surface has any more (`live` holds the
    /// others): one the server has is deleted, and tried again on the next
    /// pass while an application holds it open. A copy goes on the second
    /// pass that finds it alone: between the end of a download and its watch
    /// there is a message where nothing holds it.
    fn reap(&mut self, live: &HashSet<PathBuf>) {
        let before = self.list.len();
        self.list.retain_mut(|c| {
            if c.parked || live.contains(&c.path) {
                c.unclaimed = 0;
                return true;
            }
            c.unclaimed = c.unclaimed.saturating_add(1);
            if c.unclaimed < 2 {
                return true;
            }
            // A download that never became a watch, or a watch that ended.
            c.session = None;
            match c.on_disk() {
                OnDisk::Unsent if c.synced.is_some() => true,
                _ => c.discard().is_err(),
            }
        });
        if self.list.len() != before {
            self.save_index();
        }
    }

    /// Whether [`Self::reap`] may still have something to do.
    fn any_open(&self) -> bool {
        self.list.iter().any(|c| !c.parked && (c.session.is_some() || c.synced.is_none() || c.on_disk() == OnDisk::Sent))
    }

    /// Leave nothing of vault `vault` in the clear. Without a key an unsent
    /// copy stays as it is, rather than be lost.
    fn close_vault(&mut self, vault: Uuid, key: Option<&SealKey>) {
        let dir = self.kept.join(vault.to_string());
        let pid = self.pid;
        for c in self.list.iter_mut().filter(|c| !c.parked && c.vault == Some(vault)) {
            if c.on_disk() == OnDisk::Unsent {
                let to = dir.join(format!("{pid}-{}.{SEALED_EXT}", Uuid::new_v4()));
                let at = mtime(&c.path);
                let sealed = key.ok_or_else(|| std::io::Error::other("the vault is already locked")).and_then(|key| {
                    let bytes = zeroize::Zeroizing::new(std::fs::read(&c.path)?);
                    write_sealed(&to, key, &SealedHeader { name: c.name.clone() }, &bytes)
                });
                if let Err(e) = sealed {
                    tracing::warn!("an edited copy could not be sealed and stays as it is: {e}");
                    continue;
                }
                c.sealed = Some(to);
                // The plain file is spare from here on: should an
                // application keep it from going now, the next sweep may
                // take it.
                if c.discard().is_err() {
                    c.synced = at;
                    c.sealed = None;
                    tracing::warn!("an application holds an edited copy open; it goes at the next chance");
                }
            } else if c.discard().is_err() {
                tracing::warn!("an application holds an edit copy open; it goes at the next chance");
            }
            c.parked = true;
        }
        self.save_index();
    }

    /// Whether another process, still running, sealed `file`.
    fn is_anothers(&self, file: &Path, alive: &impl Fn(u32) -> bool) -> bool {
        let pid = file
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.split_once('-'))
            .and_then(|(pid, _)| pid.parse::<u32>().ok());
        pid.is_some_and(|p| p != self.pid && alive(p))
    }

    /// Bring back what [`Self::close_vault`] sealed, in this process or in
    /// one that is gone (`alive` tells). `known` are the vaults in the list:
    /// what is of none of them may be this one's.
    fn open_vault(&mut self, vault: Uuid, keys: &[EphemeralKey], alive: impl Fn(u32) -> bool, known: &[Uuid]) -> Reopened {
        let mut out = Reopened::default();
        self.adopt_sealed(vault, keys, &alive, known);
        self.adopt_left_behind(vault, &alive, known);
        for from in sealed_in(&self.kept.join(vault.to_string())) {
            // A second Cryptimus that locked this vault too: its own.
            if self.is_anothers(&from, &alive) {
                continue;
            }
            let (header, bytes) = match read_sealed(&from, keys) {
                Ok(read) => read,
                Err(e) => {
                    out.unread += 1;
                    tracing::warn!("a kept edit could not be opened and stays where it is: {e}");
                    continue;
                }
            };
            let at = match self.list.iter().position(|c| c.sealed.as_ref() == Some(&from)) {
                Some(at) => at,
                None => {
                    let path = self.place(&crate::util::edit_file_name(&header.name));
                    if self.begin(vault, &path, &header.name).is_err() {
                        continue;
                    }
                    self.list.len() - 1
                }
            };
            let c = &mut self.list[at];
            if let Err(e) = private_dir(c.folder()).and_then(|()| write_private(&c.path, &bytes)) {
                tracing::warn!("a kept edit could not be put back and stays sealed: {e}");
                continue;
            }
            c.sealed = None;
            // Never equal to the mtime it just got, so it reads as unsent.
            c.synced = Some(c.synced.unwrap_or(UNIX_EPOCH));
            let _ = std::fs::remove_file(&from);
        }
        out.left = sealed_in(&self.kept.join(vault.to_string())).len();
        self.list.retain_mut(|c| {
            if c.vault != Some(vault) {
                return true;
            }
            if std::mem::take(&mut c.parked) && c.sealed.is_some() {
                // Still sealed, by the failure above.
                c.parked = true;
                return true;
            }
            let session = c.session.take().filter(|s| s.client.as_ref().is_some_and(|client| client.is_alive()));
            if let Some(mut session) = session {
                // The application may save to it again: its folder has to be
                // there, the file itself only when it was kept.
                if private_dir(c.folder()).is_ok() {
                    session.initial_mtime = c.synced;
                    session.dirty = false;
                    session.uploading = false;
                    c.session = Some(session.clone());
                    out.watches.push((session, c.owner));
                    return true;
                }
            }
            match c.on_disk() {
                OnDisk::Unsent => {
                    out.unsent += 1;
                    true
                }
                _ => c.discard().is_err(),
            }
        });
        self.save_index();
        out
    }

    /// Take over what was sealed for vault `vault` under an id it no longer
    /// has: it was taken off the list and opened again. That one of its
    /// `keys` opens a copy is the proof that it is its own.
    fn adopt_sealed(&mut self, vault: Uuid, keys: &[EphemeralKey], alive: &impl Fn(u32) -> bool, known: &[Uuid]) {
        let own = self.kept.join(vault.to_string());
        for dir in unlisted(&self.kept, known) {
            for from in sealed_in(&dir) {
                if self.is_anothers(&from, alive) || read_sealed(&from, keys).is_err() {
                    continue;
                }
                let to = own.join(from.file_name().unwrap_or_default());
                if let Err(e) = private_dir(&own).and_then(|()| std::fs::rename(&from, &to)) {
                    tracing::warn!("a kept edit of a vault that was opened again stays sealed: {e}");
                    continue;
                }
                if let Some(c) = self.list.iter_mut().find(|c| c.sealed.as_ref() == Some(&from)) {
                    c.vault = Some(vault);
                    c.sealed = Some(to);
                }
            }
            // Goes only when nothing is in it.
            let _ = std::fs::remove_dir(&dir);
        }
    }

    /// Vault `vault` is deleted, with everything it had sealed. A copy it
    /// left in the clear is of no vault now: the first one that opens gets it.
    fn forget_vault(&mut self, vault: Uuid) {
        let _ = std::fs::remove_dir_all(self.kept.join(vault.to_string()));
        self.list.retain_mut(|c| {
            if c.vault == Some(vault) {
                c.vault = None;
                return !c.parked;
            }
            true
        });
        self.save_index();
    }

    /// Take over the unsent copies of vault `vault` (or of none in the list)
    /// that lie in the clear: a killed process left them, or a vault without
    /// a password that was taken off the list.
    fn adopt_left_behind(&mut self, vault: Uuid, alive: &impl Fn(u32) -> bool, known: &[Uuid]) {
        let anothers = |of: Option<Uuid>| of.is_some_and(|v| v != vault && known.contains(&v));
        for c in self.list.iter_mut().filter(|c| !c.parked && !anothers(c.vault)) {
            c.vault = Some(vault);
        }
        for dir in dead_dirs(&self.root, self.pid, alive) {
            for (from, row) in left_in(&dir) {
                if anothers(row.vault) {
                    continue;
                }
                let to = self.place(&from.file_name().unwrap_or_default().to_string_lossy());
                if self.begin(vault, &to, &row.name).is_err() {
                    continue;
                }
                if std::fs::rename(&from, &to).is_err() {
                    self.list.pop();
                    continue;
                }
                if let Some(c) = self.list.last_mut() {
                    c.synced = Some(UNIX_EPOCH);
                }
                if let Some(folder) = from.parent().filter(|p| *p != dir) {
                    let _ = std::fs::remove_dir_all(folder);
                }
            }
        }
    }

    /// Unsent copies of `vault` nobody watches, by name.
    fn unsent(&self, vault: Uuid) -> Vec<&EditCopy> {
        self.list
            .iter()
            .filter(|c| c.vault == Some(vault) && c.session.is_none() && !c.parked && c.on_disk() == OnDisk::Unsent)
            .collect()
    }

    /// Write the unsent copies of `vault` nobody watches into `to` as
    /// ordinary files, under names that take nothing's place, and let go of
    /// them. Answers how many.
    fn save_unsent(&mut self, vault: Uuid, to: &Path) -> std::io::Result<usize> {
        let mut saved: Vec<PathBuf> = Vec::new();
        let mut failed = None;
        for c in self.unsent(vault) {
            let target = free_name(to, &crate::util::safe_file_name(&c.name));
            match std::fs::copy(&c.path, &target) {
                Ok(_) => saved.push(c.path.clone()),
                Err(e) => failed = Some(e),
            }
        }
        for c in self.list.iter_mut().filter(|c| saved.contains(&c.path)) {
            // Saved elsewhere: as good as sent.
            c.synced = mtime(&c.path);
        }
        self.list.retain(|c| !saved.contains(&c.path) || c.discard().is_err());
        self.save_index();
        match failed {
            Some(e) => Err(e),
            None => Ok(saved.len()),
        }
    }

    /// The copies still in the clear, for a start that follows a crash. A
    /// parked one is not listed: its name has no business on disk.
    fn save_index(&self) {
        let dir = self.dir();
        let rows: Vec<IndexRow> = self
            .list
            .iter()
            .filter(|c| c.path.exists() || !c.parked)
            .filter_map(|c| {
                Some(IndexRow {
                    path: c.path.strip_prefix(&dir).ok()?.to_str()?.to_string(),
                    vault: c.vault,
                    name: c.name.clone(),
                    synced: c.synced.and_then(stamp),
                })
            })
            .collect();
        let path = dir.join(INDEX);
        if rows.is_empty() {
            let _ = std::fs::remove_file(path);
            // Goes only when nothing is in it.
            let _ = std::fs::remove_dir(&dir);
        } else if let Ok(bytes) = serde_json::to_vec(&rows)
            && let Err(e) = write_private(&path, &bytes)
        {
            tracing::warn!("the edit copies' index could not be written: {e}");
        }
    }
}

/// `name` in `dir`, numbered when it is taken.
pub(crate) fn free_name(dir: &Path, name: &str) -> PathBuf {
    let first = dir.join(name);
    if !first.exists() {
        return first;
    }
    let (stem, ext) = match name.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => (stem, format!(".{ext}")),
        _ => (name, String::new()),
    };
    (2..).map(|n| dir.join(format!("{stem} ({n}){ext}"))).find(|p| !p.exists()).unwrap_or(first)
}

/// The process folders in `root` whose process is gone.
fn dead_dirs(root: &Path, own: u32, alive: impl Fn(u32) -> bool) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            let pid = p.file_name().and_then(|n| n.to_str()).and_then(|n| n.parse::<u32>().ok());
            p.is_dir() && !pid.is_some_and(|pid| pid == own || alive(pid))
        })
        .collect()
}

/// The copies with unsent changes in a dead process's folder. One the index
/// does not know counts as unsent.
fn left_in(dir: &Path) -> Vec<(PathBuf, IndexRow)> {
    let mut rows: Vec<IndexRow> =
        std::fs::read(dir.join(INDEX)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    let mut out = Vec::new();
    let folders = std::fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.is_dir());
    for folder in folders {
        let files = std::fs::read_dir(&folder).into_iter().flatten().flatten().map(|e| e.path());
        for file in files.filter(|p| p.is_file()) {
            let known = rows.iter().position(|r| dir.join(&r.path) == file);
            let row = known.map(|at| rows.swap_remove(at));
            if row.as_ref().is_some_and(|r| r.synced.is_some() && mtime(&file).and_then(stamp) == r.synced) {
                continue;
            }
            // A download the crash cut short, or what an editor left beside
            // a copy, is not a copy.
            let Some(row) = row.or_else(|| {
                let name = file.file_name()?.to_str()?;
                (name.starts_with(COPY_PREFIX) && !name.ends_with(".oryxis-part")).then(|| IndexRow {
                    path: String::new(),
                    vault: None,
                    name: name.get(COPY_PREFIX.len() + 37..).unwrap_or(name).to_string(),
                    synced: None,
                })
            }) else {
                continue;
            };
            out.push((file, row));
        }
    }
    out
}

/// What the file name of every copy starts with, a UUID and a dash after it
/// (`util::edit_temp_file`).
const COPY_PREFIX: &str = "oryxis-";

/// Take away what processes that are gone left behind. Copies with unsent
/// changes are sealed into `kept` for the first unlock of their vault, or
/// stay when it has no password. One of a vault that is not in `known`, the
/// list, is of nobody in particular. `own` is this process, whose folder can
/// only be one from an earlier process with the same id: it is put aside, so
/// its number is free and the first unlock still finds it.
fn sweep(root: &Path, kept: &Path, own: u32, alive: impl Fn(u32) -> bool, known: &[Uuid]) {
    let stale = root.join(own.to_string());
    if stale.exists() {
        let _ = std::fs::rename(&stale, root.join(format!("{own}-{}", Uuid::new_v4().simple())));
    }
    for dir in dead_dirs(root, own, alive) {
        let mut left = left_in(&dir);
        left.retain(|(file, row)| match seal_left_behind(file, row, kept, own, known) {
            Some(Ok(())) => false,
            Some(Err(e)) => {
                tracing::warn!("an edited copy a crash left could not be sealed: {e}");
                true
            }
            None => true,
        });
        let keep: HashSet<PathBuf> = left.into_iter().filter_map(|(f, _)| f.parent().map(Path::to_path_buf)).collect();
        if keep.is_empty() {
            let _ = std::fs::remove_dir_all(&dir);
            continue;
        }
        for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten().map(|e| e.path()) {
            if entry.is_dir() && !keep.contains(&entry) {
                let _ = std::fs::remove_dir_all(&entry);
            }
        }
    }
}

/// Seal one of them for its vault, for any with a password when nothing
/// says whose it is. `None` when there is no such vault.
fn seal_left_behind(
    file: &Path,
    row: &IndexRow,
    kept: &Path,
    own: u32,
    known: &[Uuid],
) -> Option<std::io::Result<()>> {
    let vault = match row.vault {
        Some(vault) if known.contains(&vault) || seal_key_in(kept, vault).is_some() => vault,
        _ => any_sealing_vault(kept)?,
    };
    let key = seal_key_in(kept, vault)?;
    let to = kept.join(vault.to_string()).join(format!("{own}-{}.{SEALED_EXT}", Uuid::new_v4()));
    let header = SealedHeader { name: row.name.clone() };
    Some(std::fs::read(file).map(zeroize::Zeroizing::new).and_then(|bytes| write_sealed(&to, &key, &header, &bytes)))
}

/// The first vault in `kept` that left a [`SealKey`].
fn any_sealing_vault(kept: &Path) -> Option<Uuid> {
    let mut vaults: Vec<Uuid> = std::fs::read_dir(kept)
        .ok()?
        .flatten()
        .filter_map(|e| Uuid::parse_str(e.file_name().to_str()?).ok())
        .filter(|v| seal_key_in(kept, *v).is_some())
        .collect();
    vaults.sort();
    vaults.first().copied()
}

/// The folder a file of `kind` goes to: under the app's own tree. A unit
/// test gets a folder of its own instead, never the user's.
fn base(kind: &str) -> PathBuf {
    let tree = if cfg!(test) { None } else { oryxis_core::paths::oryxis_dir() };
    tree.unwrap_or_else(|| std::env::temp_dir().join(format!("cryptimus-{}", std::process::id()))).join(kind)
}

fn edit_root() -> PathBuf {
    base("runtime").join("edit")
}

fn kept_root() -> PathBuf {
    base("kept-edits")
}

fn scratch_root() -> PathBuf {
    base("runtime").join("scratch")
}

thread_local! {
    /// The copies of this process. The UI thread's: every caller is an
    /// `update` or a subscription being built.
    static COPIES: RefCell<EditCopies> =
        RefCell::new(EditCopies::new(edit_root(), kept_root(), std::process::id()));
}

fn with<R>(f: impl FnOnce(&mut EditCopies) -> R) -> R {
    COPIES.with(|c| f(&mut c.borrow_mut()))
}

/// Where the next copy called `file` goes.
pub(crate) fn place(file: &str) -> PathBuf {
    with(|c| c.place(file))
}

/// A download into `path` ([`place`]) starts, for vault `vault`.
pub(crate) fn begin(vault: Uuid, path: &Path, name: &str) -> std::io::Result<()> {
    with(|c| c.begin(vault, path, name))
}

/// The download ended and the copy is watched.
pub(crate) fn watched(session: &EditSession, owner: Option<Uuid>) {
    with(|c| c.watched(session, owner));
}

pub(crate) fn uploaded(path: &Path, at: SystemTime) {
    with(|c| c.uploaded(path, at));
}

pub(crate) fn reap(live: &HashSet<PathBuf>) {
    with(|c| c.reap(live));
}

pub(crate) fn any_open() -> bool {
    with(|c| c.any_open())
}

pub(crate) fn close_vault(vault: Uuid, key: Option<&SealKey>) {
    with(|c| c.close_vault(vault, key));
}

pub(crate) fn open_vault(vault: Uuid, keys: &[EphemeralKey], known: &[Uuid]) -> Reopened {
    with(|c| c.open_vault(vault, keys, crate::tray_ipc::is_live_oryxis, known))
}

pub(crate) fn forget_vault(vault: Uuid) {
    with(|c| c.forget_vault(vault));
}

/// Leave `key` where a start finds it before vault `vault` is open; `None`
/// (a vault without a password) takes it away.
pub(crate) fn leave_seal_key(vault: Uuid, key: Option<SealKey>) {
    let dir = kept_root().join(vault.to_string());
    let done = match key {
        Some(key) if seal_key_in(&kept_root(), vault) == Some(key) => Ok(()),
        Some(key) => private_dir(&dir).and_then(|()| write_private(&dir.join(SEAL_KEY), &key.0)),
        None => match std::fs::remove_file(dir.join(SEAL_KEY)) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        },
    };
    if let Err(e) = done {
        tracing::warn!("what a crash leaves behind cannot be sealed at the next start: {e}");
    }
}

/// The key vault `vault` left for a start that did not open it yet.
pub(crate) fn seal_key_left(vault: Uuid) -> Option<SealKey> {
    seal_key_in(&kept_root(), vault)
}

pub(crate) fn unsent_names(vault: Uuid) -> Vec<String> {
    with(|c| c.unsent(vault).iter().map(|c| c.name.clone()).collect())
}

pub(crate) fn save_unsent(vault: Uuid, to: &Path) -> std::io::Result<usize> {
    with(|c| c.save_unsent(vault, to))
}

/// A fresh path for a file the app itself needs for a moment (the recording
/// a GIF is made from, the staging folder of an archive copy). Its folder
/// goes whole at exit, at a lock with nothing else open, and at the next
/// start.
pub(crate) fn scratch(name: &str) -> std::io::Result<PathBuf> {
    let dir = scratch_root().join(std::process::id().to_string());
    private_dir(&dir)?;
    Ok(dir.join(name))
}

pub(crate) fn clear_scratch() {
    let _ = std::fs::remove_dir_all(scratch_root().join(std::process::id().to_string()));
}

/// At boot, before anything of this process is there. `known` are the vaults
/// in the list.
pub(crate) fn sweep_left_behind(known: &[Uuid]) {
    let own = std::process::id();
    // Versions before this folder left their copies in the shared temp
    // folder. An emulated run stays inside its own tree. Before the sweep,
    // which seals what this finds.
    if !cfg!(test) && !crate::app::harness_active() {
        sweep_shared_temp(&std::env::temp_dir(), &edit_root(), SystemTime::now());
    }
    sweep(&edit_root(), &kept_root(), own, crate::tray_ipc::is_live_oryxis, known);
    clear_scratch();
    for dir in dead_dirs(&scratch_root(), own, crate::tray_ipc::is_live_oryxis) {
        let _ = std::fs::remove_dir_all(dir);
    }
}

/// How old a leftover in the shared temp folder has to be: a version from
/// before may still run, with an editor on it.
const SHARED_TEMP_AGE: Duration = Duration::from_secs(24 * 3600);

/// Empty the shared temp folder of what earlier versions left there. A copy
/// that was changed after it was made may hold an edit nobody sent: it moves
/// into the private folder, where the next unlock offers it.
fn sweep_shared_temp(temp: &Path, root: &Path, now: SystemTime) {
    let Ok(entries) = std::fs::read_dir(temp) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else { continue };
        let scratch = name.starts_with("oryxis-gif-") && name.ends_with(".cast") || name.starts_with("oryxis-zipcopy-");
        // `oryxis-<uuid>-<name>`, the shape this app alone writes.
        let copy = name.strip_prefix(COPY_PREFIX).is_some_and(|rest| {
            rest.get(..36).is_some_and(|id| Uuid::parse_str(id).is_ok()) && rest.as_bytes().get(36) == Some(&b'-')
        });
        let Ok(meta) = entry.metadata() else { continue };
        let old = meta.modified().ok().and_then(|t| now.duration_since(t).ok()).is_some_and(|age| age > SHARED_TEMP_AGE);
        if !(scratch || copy) || !old || meta.is_symlink() {
            continue;
        }
        if scratch && meta.is_dir() {
            let _ = std::fs::remove_dir_all(&path);
        } else if scratch || !changed_since_made(&meta) {
            let _ = std::fs::remove_file(&path);
        } else {
            let folder = root.join("shared-temp").join(Uuid::new_v4().simple().to_string());
            if private_dir(&folder).is_ok() && std::fs::rename(&path, folder.join(name)).is_err() {
                let _ = std::fs::remove_dir(&folder);
            }
        }
    }
}

/// Whether a file was written again after it was made. The download itself
/// takes a moment, so a few seconds count as one write; where the birth time
/// is not known the answer is yes.
fn changed_since_made(meta: &std::fs::Metadata) -> bool {
    match (meta.created(), meta.modified()) {
        (Ok(made), Ok(changed)) => changed.duration_since(made).is_ok_and(|d| d > Duration::from_secs(5)),
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture {
        tmp: tempfile::TempDir,
        vault: Uuid,
        key: EphemeralKey,
    }

    impl Fixture {
        fn new() -> Self {
            Self {
                tmp: tempfile::tempdir().expect("dir"),
                vault: Uuid::new_v4(),
                key: EphemeralKey::generate().expect("key"),
            }
        }

        fn keys(&self) -> &[EphemeralKey] {
            std::slice::from_ref(&self.key)
        }

        fn sweep(&self, own: u32, alive: impl Fn(u32) -> bool) {
            sweep(&self.tmp.path().join("edit"), &self.tmp.path().join("kept"), own, alive, &self.known());
        }

        fn known(&self) -> [Uuid; 1] {
            [self.vault]
        }

        fn copies(&self, pid: u32) -> EditCopies {
            EditCopies::new(self.tmp.path().join("edit"), self.tmp.path().join("kept"), pid)
        }

        /// A downloaded, watched copy holding `text`.
        fn open(&self, copies: &mut EditCopies, name: &str, text: &str) -> PathBuf {
            let path = copies.place(&format!("oryxis-{}-{name}", Uuid::new_v4()));
            copies.begin(self.vault, &path, name).expect("begin");
            std::fs::write(&path, text).expect("write");
            copies.watched(&session(&path, name), None);
            path
        }

        /// Every byte of every file under the fixture's tree, names too.
        fn everything_on_disk(&self) -> String {
            fn walk(dir: &Path, out: &mut String) {
                for e in std::fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.path()) {
                    out.push_str(&e.to_string_lossy());
                    if e.is_dir() {
                        walk(&e, out);
                    } else {
                        out.push_str(&String::from_utf8_lossy(&std::fs::read(&e).expect("read")));
                    }
                }
            }
            let mut out = String::new();
            walk(self.tmp.path(), &mut out);
            out
        }
    }

    fn session(path: &Path, name: &str) -> EditSession {
        EditSession {
            client: None,
            remote_path: format!("/srv/{name}"),
            temp_path: path.to_path_buf(),
            label: name.into(),
            host: "host".into(),
            opener: crate::state::SftpEditOpener::OsDefault,
            initial_mtime: mtime(path),
            dirty: false,
            uploading: false,
        }
    }

    /// Save `text` into the copy the way an editor does, a moment later.
    fn edit(path: &Path, text: &str) {
        let before = mtime(path).expect("copy is there");
        std::fs::write(path, text).expect("save");
        let f = std::fs::File::options().write(true).open(path).expect("open");
        f.set_modified(before + Duration::from_secs(10)).expect("stamp");
    }

    const NOBODY: fn(u32) -> bool = |_| false;

    #[test]
    fn a_lock_leaves_neither_the_text_nor_the_name_of_a_copy() {
        let f = Fixture::new();
        let mut copies = f.copies(1);
        let sent = f.open(&mut copies, "sent.conf", "PLAIN-SENT");
        let unsent = f.open(&mut copies, "unsent.conf", "PLAIN-OLD");
        edit(&unsent, "PLAIN-EDITED");
        // What an editor leaves beside the file goes too.
        std::fs::write(unsent.with_file_name(".unsent.conf.swp"), "PLAIN-SWAP").expect("swap");
        copies.close_vault(f.vault, Some(&f.key.seal_key()));
        assert!(!sent.exists() && !unsent.exists());
        let disk = f.everything_on_disk();
        for leak in ["PLAIN", "sent.conf"] {
            assert!(!disk.contains(leak), "{leak} is still on disk");
        }
        assert_eq!(sealed_in(&f.tmp.path().join("kept").join(f.vault.to_string())).len(), 1);
    }

    #[test]
    fn an_unsent_edit_comes_back_with_the_unlock_and_a_sent_one_does_not() {
        let f = Fixture::new();
        let mut copies = f.copies(1);
        f.open(&mut copies, "sent.conf", "a");
        let unsent = f.open(&mut copies, "unsent.conf", "a");
        edit(&unsent, "edited");
        copies.close_vault(f.vault, Some(&f.key.seal_key()));
        let back = copies.open_vault(f.vault, f.keys(), NOBODY, &f.known());
        // No connection to watch it for: offered as a file.
        assert!(back.watches.is_empty());
        assert_eq!(back.unsent, 1);
        assert_eq!(copies.unsent(f.vault)[0].name, "unsent.conf");
        assert_eq!(std::fs::read_to_string(&unsent).expect("back in place"), "edited");
        // Locked again without an answer, it is sealed again.
        copies.close_vault(f.vault, Some(&f.key.seal_key()));
        assert!(!f.everything_on_disk().contains("edited"));
        assert_eq!(copies.open_vault(f.vault, f.keys(), NOBODY, &f.known()).unsent, 1);
        // Saved, it is gone from here for good.
        let to = f.tmp.path().join("saved");
        std::fs::create_dir(&to).expect("dir");
        std::fs::write(to.join("unsent.conf"), "the user's own").expect("own file");
        assert_eq!(copies.save_unsent(f.vault, &to).expect("save"), 1);
        assert_eq!(std::fs::read_to_string(to.join("unsent.conf")).expect("read"), "the user's own");
        assert_eq!(std::fs::read_to_string(to.join("unsent (2).conf")).expect("read"), "edited");
        assert!(copies.list.is_empty() && !copies.dir().exists());
    }

    #[test]
    fn a_kept_edit_survives_the_process_and_another_live_one_leaves_it_alone() {
        let f = Fixture::new();
        let mut first = f.copies(1);
        let path = f.open(&mut first, "a.conf", "a");
        edit(&path, "edited");
        first.close_vault(f.vault, Some(&f.key.seal_key()));
        // The first process still runs, locked: the edit is its own.
        assert_eq!(f.copies(2).open_vault(f.vault, f.keys(), |p| p == 1, &f.known()).unsent, 0);
        // It is gone: whoever unlocks the vault next gets the edit.
        let mut next = f.copies(3);
        assert_eq!(next.open_vault(f.vault, f.keys(), NOBODY, &f.known()).unsent, 1);
        assert_eq!(std::fs::read_to_string(&next.unsent(f.vault)[0].path).expect("read"), "edited");
    }

    #[test]
    fn another_vaults_lock_and_key_do_not_touch_a_copy() {
        let f = Fixture::new();
        let mut copies = f.copies(1);
        let path = f.open(&mut copies, "a.conf", "a");
        edit(&path, "edited");
        copies.close_vault(Uuid::new_v4(), Some(&EphemeralKey::generate().expect("key").seal_key()));
        assert!(path.exists());
        copies.close_vault(f.vault, Some(&f.key.seal_key()));
        let wrong = EphemeralKey::generate().expect("key");
        assert_eq!(copies.open_vault(f.vault, &[wrong], NOBODY, &f.known()).unread, 1);
        assert_eq!(sealed_in(&f.tmp.path().join("kept").join(f.vault.to_string())).len(), 1, "the sealed edit was dropped");
    }

    #[test]
    fn without_a_key_an_unsent_edit_stays_rather_than_go() {
        let f = Fixture::new();
        let mut copies = f.copies(1);
        let sent = f.open(&mut copies, "sent.conf", "a");
        let unsent = f.open(&mut copies, "unsent.conf", "a");
        edit(&unsent, "edited");
        copies.close_vault(f.vault, None);
        assert!(!sent.exists());
        assert_eq!(std::fs::read_to_string(&unsent).expect("still there"), "edited");
    }

    #[test]
    fn a_closed_surface_takes_the_sent_copies_only() {
        let f = Fixture::new();
        let mut copies = f.copies(1);
        let open = f.open(&mut copies, "open.conf", "a");
        let sent = f.open(&mut copies, "sent.conf", "a");
        let unsent = f.open(&mut copies, "unsent.conf", "a");
        edit(&sent, "b");
        copies.uploaded(&sent, mtime(&sent).expect("mtime"));
        edit(&unsent, "b");
        assert!(copies.any_open());
        let live = HashSet::from([open.clone()]);
        copies.reap(&live);
        assert!(sent.exists(), "gone on the first pass");
        copies.reap(&live);
        assert!(open.exists() && !sent.exists() && unsent.exists());
        copies.reap(&HashSet::new());
        copies.reap(&HashSet::new());
        assert!(!open.exists() && unsent.exists());
        // Nothing left to poll for, though the unsent one is still kept.
        assert!(!copies.any_open());
        copies.close_vault(f.vault, Some(&f.key.seal_key()));
        assert!(!unsent.exists());
    }

    #[test]
    fn a_start_after_a_crash_drops_what_was_sent_and_keeps_what_was_not() {
        let f = Fixture::new();
        let mut killed = f.copies(1);
        let sent = f.open(&mut killed, "sent.conf", "a");
        let unsent = f.open(&mut killed, "unsent.conf", "a");
        edit(&unsent, "edited");
        // The same pid again: its folder is not this process's.
        f.sweep(1, NOBODY);
        assert!(!sent.exists() && !unsent.exists());
        let mut copies = f.copies(1);
        // Another vault does not get it.
        assert_eq!(copies.open_vault(Uuid::new_v4(), f.keys(), NOBODY, &f.known()).unsent, 0);
        assert_eq!(copies.open_vault(f.vault, f.keys(), NOBODY, &f.known()).unsent, 1);
        assert_eq!(copies.unsent(f.vault)[0].name, "unsent.conf");
        // A live process's folder is never touched.
        let mut live = f.copies(7);
        let theirs = f.open(&mut live, "x.conf", "a");
        f.sweep(1, |p| p == 7);
        assert!(theirs.exists());
    }

    /// The start after a crash has no key yet, and leaves nothing readable
    /// of a vault with a password all the same.
    #[test]
    fn a_start_after_a_crash_seals_what_it_finds() {
        let f = Fixture::new();
        let folder = f.tmp.path().join("kept").join(f.vault.to_string());
        private_dir(&folder).expect("dir");
        write_private(&folder.join(SEAL_KEY), &f.key.seal_key().0).expect("key");
        let mut killed = f.copies(1);
        let unsent = f.open(&mut killed, "unsent.conf", "a");
        edit(&unsent, "PLAIN-EDITED");
        // One the index does not know of.
        let stray = f.tmp.path().join("edit/1/9").join(format!("oryxis-{}-stray.conf", Uuid::new_v4()));
        std::fs::create_dir_all(stray.parent().expect("dir")).expect("dir");
        std::fs::write(&stray, "PLAIN-STRAY").expect("write");
        f.sweep(2, NOBODY);
        let disk = f.everything_on_disk();
        for leak in ["PLAIN", "unsent.conf", "stray.conf"] {
            assert!(!disk.contains(leak), "{leak} is still on disk");
        }
        let mut copies = f.copies(2);
        assert_eq!(copies.open_vault(f.vault, f.keys(), NOBODY, &f.known()).unsent, 2);
        let mut names: Vec<_> = copies.unsent(f.vault).iter().map(|c| c.name.clone()).collect();
        names.sort();
        assert_eq!(names, ["stray.conf", "unsent.conf"]);
    }

    /// A vault without a password went off the list, and its copy waits for
    /// whoever opens next: a vault with a password, sealed, or any other.
    #[test]
    fn an_edit_of_a_vault_off_the_list_is_of_nobody_in_particular() {
        for protected in [false, true] {
            let f = Fixture::new();
            let next = Uuid::new_v4();
            if protected {
                let folder = f.tmp.path().join("kept").join(next.to_string());
                private_dir(&folder).expect("dir");
                write_private(&folder.join(SEAL_KEY), &f.key.seal_key().0).expect("key");
            }
            let mut gone = f.copies(1);
            let path = f.open(&mut gone, "a.conf", "a");
            edit(&path, "PLAIN-EDITED");
            // Still in the list: it stays for its own vault.
            f.sweep(2, NOBODY);
            assert_eq!(f.copies(2).open_vault(next, f.keys(), NOBODY, &[next, f.vault]).unsent, 0);
            let (edits, kept) = (f.tmp.path().join("edit"), f.tmp.path().join("kept"));
            sweep(&edits, &kept, 2, NOBODY, &[next]);
            assert_ne!(f.everything_on_disk().contains("PLAIN"), protected);
            let mut copies = f.copies(2);
            assert_eq!(copies.open_vault(next, f.keys(), NOBODY, &[next]).unsent, 1);
            assert_eq!(copies.unsent(next)[0].name, "a.conf");
        }
    }

    /// The vault's key changed since the copy was sealed.
    #[test]
    fn an_earlier_key_still_opens_a_kept_edit() {
        let f = Fixture::new();
        let mut copies = f.copies(1);
        let path = f.open(&mut copies, "a.conf", "a");
        edit(&path, "edited");
        copies.close_vault(f.vault, Some(&f.key.seal_key()));
        let keys = [EphemeralKey::generate().expect("key"), EphemeralKey::generate().expect("key")];
        let back = f.copies(2).open_vault(f.vault, &keys, NOBODY, &f.known());
        assert_eq!((back.unsent, back.unread, back.left), (0, 1, 1));
        let Fixture { tmp, vault, key } = f;
        let [now, _] = keys;
        let f = Fixture { tmp, vault, key: now };
        let back = f.copies(2).open_vault(vault, &[EphemeralKey::generate().expect("key"), key], NOBODY, &f.known());
        assert_eq!((back.unsent, back.unread, back.left), (1, 0, 0));
    }

    #[test]
    fn the_shared_temp_folder_is_emptied_of_old_leftovers_alone() {
        let f = Fixture::new();
        let (temp, root) = (f.tmp.path().join("temp"), f.tmp.path().join("edit"));
        std::fs::create_dir_all(&temp).expect("dir");
        let copy = |name: &str| {
            let p = temp.join(format!("oryxis-{}-{name}", Uuid::new_v4()));
            std::fs::write(&p, name).expect("write");
            p
        };
        let (untouched, edited) = (copy("untouched.conf"), copy("edited.conf"));
        std::fs::File::options()
            .write(true)
            .open(&edited)
            .and_then(|h| h.set_modified(SystemTime::now() + Duration::from_secs(60)))
            .expect("stamp");
        let cast = temp.join(format!("oryxis-gif-{}.cast", Uuid::new_v4()));
        let foreign = temp.join("oryxis-notes.txt");
        for p in [&cast, &foreign] {
            std::fs::write(p, "x").expect("write");
        }
        // Too recent: another version may be using them.
        sweep_shared_temp(&temp, &root, SystemTime::now());
        assert!(untouched.exists() && edited.exists() && cast.exists());
        sweep_shared_temp(&temp, &root, SystemTime::now() + Duration::from_secs(48 * 3600));
        assert!(!untouched.exists() && !edited.exists() && !cast.exists());
        assert!(foreign.exists(), "a file that is not ours was taken");
        // The edited one waits for an unlock, whichever vault it was of.
        let mut copies = f.copies(1);
        assert_eq!(copies.open_vault(f.vault, f.keys(), NOBODY, &f.known()).unsent, 1);
        assert_eq!(copies.unsent(f.vault)[0].name, "edited.conf");
    }
}
