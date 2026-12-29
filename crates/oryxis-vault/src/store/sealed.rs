//! Sealed vault files: the whole of `vault.db`, its WAL included,
//! encrypted page by page (SQLite3 Multiple Ciphers, ChaCha20-Poly1305,
//! see `vendor/libsqlite3-sys/README.md`).
//!
//! **A vault with a master password is sealed; one without is a plain
//! SQLite file.** Encrypting the latter would mean keeping its key beside
//! it, which protects nothing and says otherwise.
//!
//! An engine given no key writes a plain database without a word, so ONE
//! function opens vault files ([`connect`]) and it looks at the bytes on
//! disk afterwards.
//!
//! **Locked.** The file cannot be read without its key, so a locked store
//! holds no handle on it at all: `VaultStore::db` is an empty in-memory
//! database that refuses every statement ([`placeholder`]), which the
//! error conversion turns into [`VaultError::Locked`]. Locking therefore
//! drops the page cache and the cipher's key with the handle.
//!
//! **Converting** (sealing, removing the password) never writes into the
//! file it converts. A complete copy is made beside it, compared with the
//! original table by table, made durable, and renamed over it: that rename
//! is the one instant the vault changes. A failure or a power cut before
//! it leaves the vault as it was, one after it leaves the converted vault,
//! complete. Everything that would write to the original meanwhile is
//! kept out first: openers by [`FileLock`], handles already open by
//! SQLite's own exclusive locking (an older build knows nothing of the
//! lock file).

use std::collections::BTreeMap;
use std::ffi::{c_char, c_int, c_void};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use rusqlite::{ffi, OpenFlags};
use sha2::{Digest, Sha256};

use super::keyfile::{sibling, FileKey, VaultKeys, KEY, KEY_BAK};
use super::*;

/// The copy a conversion builds.
pub(super) const SEALING: &str = ".sealing";
/// What the vault file is called from the moment its destruction can no
/// longer be taken back until everything of it is gone.
pub(super) const DESTROYED: &str = ".destroyed";
/// What a key file found beside a PLAIN vault is renamed to before a new
/// one is written: it may be the only key of a vault file kept elsewhere.
pub(super) const STALE_KEY: &str = ".key.stale-";

const PLAIN_HEADER: &[u8; 16] = b"SQLite format 3\0";

/// How long a conversion waits for a passing handle (a sync round, a
/// second window reading) before it gives up with
/// [`VaultError::SealBusy`].
const EXCLUSIVE_WAIT: Duration = Duration::from_secs(2);
/// How long an open waits for another process converting the file.
const OPEN_WAIT: Duration = Duration::from_secs(20);
/// The same on a thread that draws ([`VaultStore::open_waits_briefly_here`]).
const BRIEF_OPEN_WAIT: Duration = Duration::from_millis(300);

thread_local! {
    static WAIT: std::cell::Cell<Duration> = const { std::cell::Cell::new(OPEN_WAIT) };
}

unsafe extern "C" {
    /// SQLite3 Multiple Ciphers' key call. Bound directly rather than
    /// through `PRAGMA key`: a build that lost the patched
    /// `libsqlite3-sys` ignores an unknown pragma and writes plaintext,
    /// and does not link this.
    fn sqlite3_key_v2(
        db: *mut ffi::sqlite3,
        name: *const c_char,
        key: *const c_void,
        len: c_int,
    ) -> c_int;
}

// ---------------------------------------------------------------------------
// Opening
// ---------------------------------------------------------------------------

/// Key a connection that has not run a statement yet.
fn apply_key(db: &SqliteConn, key: &FileKey) -> Result<(), VaultError> {
    // Named, never the engine's default of the day.
    let cipher: String = db.query_row("PRAGMA cipher='chacha20'", [], |r| r.get(0))?;
    if cipher != "chacha20" {
        return Err(VaultError::Crypto(format!("the vault's cipher is not available (got {cipher})")));
    }
    let text = key.cipher_text();
    // SAFETY: the handle is live for the call, the name is NUL-terminated,
    // and SQLite reads `len` bytes of the key and keeps no pointer to it.
    let rc = unsafe {
        sqlite3_key_v2(db.handle(), c"main".as_ptr(), text.as_ptr().cast(), text.len() as c_int)
    };
    if rc != ffi::SQLITE_OK {
        return Err(VaultError::Crypto(format!("the engine refused the vault's key (code {rc})")));
    }
    Ok(())
}

/// Where a vault path leads when it is a symbolic link, else the path. The
/// files beside a vault, the renames and the clean-up belong to the file
/// itself: renaming over the link would leave the real file, which other
/// computers may share, behind.
pub(crate) fn follow_link(path: &Path) -> PathBuf {
    let mut at = path.to_path_buf();
    for _ in 0..16 {
        match std::fs::read_link(&at) {
            Ok(to) => at = at.parent().unwrap_or(Path::new("")).join(to),
            Err(_) => return at,
        }
    }
    path.to_path_buf()
}

/// `path` as SQLite has to be given it: Windows takes a name of 260
/// characters or more in the `\\?\` form only (`std::fs` sees to that by
/// itself), and the longest name beside a vault counts, not the vault's.
pub(crate) fn engine_path(path: &Path) -> std::borrow::Cow<'_, Path> {
    #[cfg(windows)]
    if let Ok(full) = std::path::absolute(path)
        && let Some(name) = full.to_str()
        && name.len() > 200
        && !name.starts_with(r"\\?\")
    {
        return PathBuf::from(match name.strip_prefix(r"\\") {
            Some(share) => format!(r"\\?\UNC\{share}"),
            None => format!(r"\\?\{name}"),
        })
        .into();
    }
    path.into()
}

/// The first bytes of a vault file, read through SQLite's own file layer.
///
/// Not `std::fs`: on Unix, closing ANY descriptor of a file drops every
/// POSIX lock this process holds on it, so a plain read here would take
/// the locks away from a second handle at work on the same vault (the sync
/// engine's), which is how a database gets corrupted. SQLite keeps count.
fn read_head(path: &Path, buf: &mut [u8]) -> Result<(), VaultError> {
    let db = SqliteConn::open_with_flags(
        engine_path(path),
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let mut file: *mut ffi::sqlite3_file = std::ptr::null_mut();
    // SAFETY: `FILE_POINTER` stores the open database's `sqlite3_file`,
    // valid while the connection lives, which outlasts both calls; `xRead`
    // writes at most `buf.len()` bytes and zero-fills a short read.
    let rc = unsafe {
        let rc = ffi::sqlite3_file_control(
            db.handle(),
            c"main".as_ptr(),
            ffi::SQLITE_FCNTL_FILE_POINTER,
            (&raw mut file).cast(),
        );
        if rc != ffi::SQLITE_OK || file.is_null() || (*file).pMethods.is_null() {
            ffi::SQLITE_ERROR
        } else {
            match (*(*file).pMethods).xRead {
                Some(read) => read(file, buf.as_mut_ptr().cast(), buf.len() as c_int, 0),
                None => ffi::SQLITE_ERROR,
            }
        }
    };
    match rc {
        ffi::SQLITE_OK | ffi::SQLITE_IOERR_SHORT_READ => Ok(()),
        rc => Err(VaultError::Io(std::io::Error::other(format!(
            "could not read the start of {} (SQLite code {rc})",
            path.display()
        )))),
    }
}

/// Whether the file is an unencrypted SQLite database, by its first bytes.
pub(crate) fn is_plain(path: &Path) -> Result<bool, VaultError> {
    Ok(&file_id(path)? == PLAIN_HEADER)
}

/// The 16 bytes a vault file opens with: a sealed one's id, which its key
/// file carries too.
pub(super) fn file_id(path: &Path) -> Result<[u8; 16], VaultError> {
    let mut head = [0u8; 16];
    read_head(path, &mut head)?;
    Ok(head)
}

/// Whether a file that opens with `found` is the one a key file names by
/// `id`. Ids are random, so another vault's agrees with this one's in no
/// more than a byte or two: half of them right is this file with damage
/// there. The page cipher does not read those bytes, so it still opens.
pub(super) fn same_file(id: &[u8; 16], found: &[u8; 16]) -> bool {
    id.iter().zip(found).filter(|(a, b)| a == b).count() >= 8
}

fn is_sealed_with(path: &Path, key: &FileKey) -> Result<bool, VaultError> {
    Ok(same_file(&key.id, &file_id(path)?))
}

/// The header of a database file. No commit leaves it as it was: it holds
/// the change counter and the journal mode, and in a sealed file it is
/// encrypted anew with every write.
fn header_of(path: &Path) -> Result<[u8; 100], VaultError> {
    let mut head = [0u8; 100];
    read_head(path, &mut head)?;
    Ok(head)
}

/// Open a vault file for use: the one place that does. `key` is the file's
/// key when it is sealed; `create` makes the file when it is not there.
pub(super) fn connect(path: &Path, key: Option<&FileKey>, create: bool) -> Result<SqliteConn, VaultError> {
    // Tighten file permissions to 0600 on Unix, the vault holds
    // encrypted credentials but if another local user can read the
    // ciphertext they can attempt offline brute force at leisure.
    // Best-effort: a missing chmod (e.g., readonly fs, exotic mount)
    // shouldn't break vault open, just log and move on. BEFORE the
    // open: an owner's file at 0444 (a restore from read-only
    // media) opens read-only and would be refused below, where the
    // chmod makes it writable first; SQLite mirrors the file's mode
    // onto the `-wal` / `-shm` it creates.
    VaultStore::tighten_perms(path);
    let mut flags = OpenFlags::default();
    flags.set(OpenFlags::SQLITE_OPEN_CREATE, create);
    let db = SqliteConn::open_with_flags(engine_path(path), flags)
        .map_err(VaultError::from)
        .map_err(VaultError::at_open_step("open"))?;
    // SQLite falls back to a read-only open when the file cannot be
    // opened for writing (EACCES, EROFS) and says nothing; the first
    // write (the WAL pragma on a rollback-journal file, else the
    // schema step) would fail with a text that names the statement,
    // not the cause. The flag is set at open time, so it is read
    // before any statement runs.
    if db
        .is_readonly(rusqlite::MAIN_DB)
        .map_err(VaultError::from)
        .map_err(VaultError::at_open_step("open"))?
    {
        return Err(VaultError::Open { step: "open", source: Box::new(VaultError::ReadOnly) });
    }
    if let Some(key) = key {
        apply_key(&db, key).map_err(VaultError::at_open_step("key"))?;
        // The first read is what proves the key, so it comes before
        // anything that could write.
        first_read(&db, path, key).map_err(|e| match e {
            // Not a step of the open that failed: the wrong file.
            VaultError::KeyFileMismatch => e,
            e => VaultError::at_open_step("key")(e),
        })?;
        // Sorts and temporary tables hold decrypted rows.
        db.execute_batch("PRAGMA temp_store=MEMORY;")
            .map_err(VaultError::from)
            .map_err(VaultError::at_open_step("pragmas"))?;
    }
    // WAL lets readers and a writer coexist; `busy_timeout` covers
    // the rare two-writer overlap (e.g. the sync engine opens its
    // own handle on the same file, see `oryxis-app::sync_runtime`)
    // so a contended write waits briefly instead of failing with
    // SQLITE_BUSY.
    //
    // `synchronous=NORMAL` is the SQLite-recommended pairing with WAL:
    // the writer no longer fsyncs on every commit (only at checkpoint),
    // which is what made high-frequency writers (session-log appends)
    // hammer the disk. The durability trade-off is bounded: a power
    // loss can drop the last committed transaction, never corrupt the
    // file. Acceptable here, the vault is re-derivable user state.
    //
    // For a plain file the first statement is the first read of it: a file
    // that is not a database, or a schema the engine cannot parse, fails
    // here, so the step is named.
    db.execute_batch(
        "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000;",
    )
    .map_err(VaultError::from)
    .map_err(VaultError::at_open_step("pragmas"))?;
    // Again AFTER the open: a file SQLite just created (the first
    // run, a rebuild's staging file) did not exist for the chmod
    // above and was made with the umask's mode, and the WAL pragma
    // has just created its `-wal` / `-shm` siblings.
    VaultStore::tighten_perms(path);
    if key.is_some() && is_plain(path)? {
        return Err(VaultError::Crypto("refusing a vault file that should be encrypted and is not".into()));
    }
    Ok(db)
}

/// Read a sealed file's schema: the first page that has to decrypt. The
/// key opened its own wrapping, so a refusal here is never a password.
fn first_read(db: &SqliteConn, path: &Path, key: &FileKey) -> Result<(), VaultError> {
    match db.query_row("SELECT count(*) FROM sqlite_master", [], |_| Ok(())) {
        Ok(()) => Ok(()),
        Err(e) if e.sqlite_error_code() == Some(rusqlite::ErrorCode::NotADatabase) => {
            if is_sealed_with(path, key)? {
                Err(VaultError::Corrupt("its first page does not decrypt".into()))
            } else {
                Err(VaultError::KeyFileMismatch)
            }
        }
        Err(e) => Err(e.into()),
    }
}

/// A sealed file read without a single write, for the rebuild: its source
/// may be too damaged for [`connect`]'s pragmas.
pub(super) fn connect_read_only(path: &Path, key: Option<&FileKey>) -> Result<SqliteConn, VaultError> {
    let db = SqliteConn::open_with_flags(
        engine_path(path),
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    if let Some(key) = key {
        apply_key(&db, key)?;
        first_read(&db, path, key)?;
    }
    Ok(db)
}

/// What a locked store's `db` is: the vault's schema in memory with no
/// rows, and an authorizer that denies every statement. The schema is
/// there so that a statement fails for being denied and not for naming a
/// table that does not exist.
pub(super) fn placeholder(path: &Path) -> Result<SqliteConn, VaultError> {
    let mut store = VaultStore::over(SqliteConn::open_in_memory()?, path.to_path_buf(), None);
    store.create_tables()?;
    let mut db = store.db;
    db.authorizer(Some(|_: rusqlite::hooks::AuthContext<'_>| rusqlite::hooks::Authorization::Deny))?;
    Ok(db)
}

// ---------------------------------------------------------------------------
// The lock file
// ---------------------------------------------------------------------------

/// The OS lock on `vault.db.rebuild-lock`: SHARED for the moment an open
/// takes to find out what the file is and open it, EXCLUSIVE for as long
/// as something replaces the file (sealing, removing the password, a
/// rebuild). Released with the value, and by the OS when the process dies.
/// The file stays: removing a lock file lets a process that opened it just
/// before lock the removed copy while a third one locks a new file, two
/// holders at once.
pub(super) struct FileLock {
    _file: Option<std::fs::File>,
}

impl FileLock {
    pub(super) fn shared(vault: &Path) -> Result<Self, VaultError> {
        Self::take(vault, WAIT.get(), std::fs::File::try_lock_shared)
    }

    pub(super) fn exclusive(vault: &Path) -> Result<Self, VaultError> {
        Self::take(vault, EXCLUSIVE_WAIT, std::fs::File::try_lock)
    }

    /// [`VaultError::SealBusy`] when somebody else holds it for longer
    /// than `wait`.
    fn take(
        vault: &Path,
        wait: Duration,
        lock: impl Fn(&std::fs::File) -> Result<(), std::fs::TryLockError>,
    ) -> Result<Self, VaultError> {
        let path = sibling(vault, ".rebuild-lock");
        let file = match std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(&path) {
            Ok(file) => file,
            // A folder that takes no new file: nothing can be converted
            // there either, and the open says what is wrong on its own.
            Err(e) => {
                tracing::debug!(error = %e, "no lock file beside the vault; going on without one");
                return Ok(Self { _file: None });
            }
        };
        let deadline = Instant::now() + wait;
        loop {
            match lock(&file) {
                Ok(()) => return Ok(Self { _file: Some(file) }),
                Err(std::fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(std::fs::TryLockError::WouldBlock) => return Err(VaultError::SealBusy),
                // A file system with no locks (some network mounts):
                // SQLite's own locking still stands between a conversion
                // and a handle, and refusing would leave the vault
                // unrepairable there.
                Err(std::fs::TryLockError::Error(e)) => {
                    tracing::warn!(error = %e, "no file locks beside the vault; going on without one");
                    return Ok(Self { _file: Some(file) });
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Files
// ---------------------------------------------------------------------------

/// Flush a file no SQLite handle of this process has open.
fn sync_file(path: &Path) -> std::io::Result<()> {
    std::fs::OpenOptions::new().write(true).open(path)?.sync_all()
}

/// Make a rename in `path`'s folder durable. `false` when that could not
/// be done.
pub(super) fn sync_dir(path: &Path) -> bool {
    #[cfg(unix)]
    {
        path.parent()
            .and_then(|dir| std::fs::File::open(if dir.as_os_str().is_empty() { Path::new(".") } else { dir }).ok())
            .is_some_and(|dir| dir.sync_all().is_ok())
    }
    // Windows has no folder to flush: NTFS journals its metadata in order,
    // and flushing the renamed file (what the callers do) writes the
    // journal up to its rename.
    #[cfg(not(unix))]
    {
        sync_file(path).is_ok()
    }
}

/// Whether the OS refused because somebody has the file open (Windows; a
/// rename or a removal never fails for that elsewhere).
fn is_in_use(e: &std::io::Error) -> bool {
    // ERROR_ACCESS_DENIED, ERROR_SHARING_VIOLATION
    cfg!(windows) && matches!(e.raw_os_error(), Some(5 | 32))
}

/// Rename over an existing file. On Windows a virus scanner or an indexer
/// can hold either file for a moment, so a refusal is retried briefly.
pub(super) fn rename_over(from: &Path, to: &Path) -> std::io::Result<()> {
    let mut tries = 0;
    loop {
        match std::fs::rename(from, to) {
            Err(e) if is_in_use(&e) && tries < 20 => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(50));
            }
            done => return done,
        }
    }
}

fn remove_if_there(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// A database with every file SQLite keeps beside it.
fn remove_database(path: &Path) -> std::io::Result<()> {
    for suffix in ["", "-wal", "-shm", "-journal"] {
        remove_if_there(&sibling(path, suffix))?;
    }
    Ok(())
}

/// How many names the file goes by, `None` when that cannot be told. A hard
/// link made of it (a snapshot, a backup tool) shares its content:
/// overwriting it here would empty that copy too.
fn names_of(file: &std::fs::File) -> Option<u64> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        file.metadata().ok().map(|m| m.nlink())
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle as _;
        use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION};
        // SAFETY: the struct is plain data the call fills, and the handle
        // is open for the length of it.
        unsafe {
            let mut info: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
            (GetFileInformationByHandle(file.as_raw_handle(), &mut info) != 0).then(|| info.nNumberOfLinks.into())
        }
    }
}

/// Open the vault file so that no SQLite handle can be opened on it while
/// this one lives (Windows; elsewhere nothing keeps one out). Refused while
/// there is one. The `DELETE` access does it: SQLite opens its files
/// without sharing that.
fn hold_out_databases(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true).write(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        // GENERIC_READ | GENERIC_WRITE | DELETE
        options.access_mode(0x8000_0000 | 0x4000_0000 | 0x0001_0000);
    }
    options.open(path)
}

/// [`header_of`], through a handle there is already.
fn header_in(mut file: &std::fs::File) -> std::io::Result<[u8; 100]> {
    use std::io::{Read as _, Seek as _};
    let mut head = [0u8; 100];
    file.rewind()?;
    file.read_exact(&mut head)?;
    Ok(head)
}

/// Overwrite a file nobody reads any more, best effort: worth doing on a
/// spinning disk, and no promise anywhere (an SSD writes elsewhere, a
/// snapshot or a backup keeps its own copy).
fn scrub(mut file: std::fs::File) {
    use std::io::{Seek as _, Write as _};
    let wipe = |file: &mut std::fs::File| -> std::io::Result<()> {
        let mut left = file.metadata()?.len();
        file.seek(std::io::SeekFrom::Start(0))?;
        let zeros = vec![0u8; 1 << 20];
        while left > 0 {
            let n = left.min(zeros.len() as u64) as usize;
            file.write_all(&zeros[..n])?;
            left -= n as u64;
        }
        file.sync_all()
    };
    if let Err(e) = wipe(&mut file) {
        tracing::warn!("could not overwrite the old vault file: {e}");
    }
}

/// The files beside `vault` whose name continues it with `suffix`.
pub(super) fn siblings_starting(vault: &Path, suffix: &str) -> Vec<PathBuf> {
    let prefix = sibling(vault, suffix);
    let (Some(dir), Some(prefix)) = (vault.parent(), prefix.file_name().map(|n| n.as_encoded_bytes().to_vec())) else {
        return Vec::new();
    };
    let dir = if dir.as_os_str().is_empty() { Path::new(".") } else { dir };
    let mut found: Vec<PathBuf> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_name().as_encoded_bytes().starts_with(&prefix))
        .map(|e| e.path())
        .collect();
    found.sort();
    found
}

// ---------------------------------------------------------------------------
// Copying and comparing
// ---------------------------------------------------------------------------

/// `path` as the URI `VACUUM INTO` takes, carrying the copy's key. Every
/// byte that is not plainly safe is escaped, separators included: a path
/// may hold spaces, quotes, `?`, `#` and `%`, and one starting with two
/// slashes would read as a host name.
fn keyed_uri(path: &Path, key: &FileKey) -> std::io::Result<Zeroizing<String>> {
    use std::fmt::Write as _;
    let path = std::path::absolute(path)?;
    let path = engine_path(&path);
    let bytes = path.as_os_str().as_encoded_bytes();
    let mut uri = Zeroizing::new(String::with_capacity(3 * bytes.len() + 160));
    uri.push_str("file:");
    for b in bytes {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(b) {
            uri.push(*b as char);
        } else {
            let _ = write!(uri, "%{b:02X}");
        }
    }
    uri.push_str("?cipher=chacha20&key=");
    uri.push_str(&key.cipher_text());
    Ok(uri)
}

/// Write a complete copy of `db` to `to`, sealed with `key`. `VACUUM INTO`
/// reads one consistent state, leaves the free pages (deleted rows) out
/// and keeps each table's row order.
fn copy_sealed(db: &SqliteConn, to: &Path, key: &FileKey) -> Result<(), VaultError> {
    let uri = keyed_uri(to, key)?;
    match db.execute("VACUUM INTO ?1", [uri.as_str()]) {
        Ok(_) => Ok(()),
        // The engine's text can quote the target, and the target carries
        // the key: only its code goes further.
        Err(e) => match e.sqlite_error_code() {
            Some(rusqlite::ErrorCode::DatabaseCorrupt) => {
                Err(VaultError::Corrupt("part of it could not be read while copying it".into()))
            }
            code => Err(VaultError::Io(std::io::Error::other(format!(
                "the encrypted copy could not be written, is the disk full or the folder read-only? ({code:?})",
            )))),
        },
    }
}

/// Every table's row count and a digest of its rows in order, plus the
/// schema itself under the empty name.
pub(super) type Contents = BTreeMap<String, (u64, [u8; 32])>;

/// The contents of a vault file, to prove a copy equal. Row ids are left
/// out: `VACUUM` may renumber those of a table with no integer key, and
/// only their order means anything.
pub(super) fn contents(db: &SqliteConn) -> Result<Contents, VaultError> {
    let digest = |sql: &str| -> Result<(u64, [u8; 32]), rusqlite::Error> {
        let mut stmt = db.prepare(sql)?;
        let columns = stmt.column_count();
        let mut rows = stmt.query([])?;
        let mut hash = Sha256::new();
        let mut count = 0u64;
        while let Some(row) = rows.next()? {
            count += 1;
            for i in 0..columns {
                use rusqlite::types::ValueRef;
                let number;
                let (tag, bytes): (u8, &[u8]) = match row.get_ref(i)? {
                    ValueRef::Null => (0, &[]),
                    ValueRef::Integer(n) => {
                        number = n.to_le_bytes();
                        (1, &number)
                    }
                    ValueRef::Real(f) => {
                        number = f.to_bits().to_le_bytes();
                        (2, &number)
                    }
                    ValueRef::Text(t) => (3, t),
                    ValueRef::Blob(b) => (4, b),
                };
                hash.update([tag]);
                hash.update((bytes.len() as u64).to_le_bytes());
                hash.update(bytes);
            }
        }
        Ok((count, hash.finalize().into()))
    };
    let mut out = Contents::new();
    out.insert(
        String::new(),
        digest("SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name")?,
    );
    let tables: Vec<String> = db
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\'")?
        .query_map([], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    for table in tables {
        let quoted = format!("\"{}\"", table.replace('"', "\"\""));
        let ordered = format!("SELECT * FROM {quoted} ORDER BY rowid");
        // A table made `WITHOUT ROWID` (by a newer build) has none to
        // order by and is read in key order.
        let sql = if db.prepare(&ordered).is_ok() { ordered } else { format!("SELECT * FROM {quoted}") };
        out.insert(table, digest(&sql)?);
    }
    Ok(out)
}

/// Refuse a copy that differs from its original in any way.
fn verify_copy(original: &SqliteConn, copy: &SqliteConn) -> Result<(), VaultError> {
    let check: String = copy.query_row("PRAGMA integrity_check", [], |r| r.get(0))?;
    if check != "ok" {
        return Err(VaultError::Corrupt(format!("the copy failed its check: {check}")));
    }
    let version = |db: &SqliteConn| db.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0));
    if version(original)? != version(copy)? || contents(original)? != contents(copy)? {
        return Err(VaultError::Io(std::io::Error::other("the copy differs from the vault it was made from")));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Conversions
// ---------------------------------------------------------------------------

/// What the vault's field key becomes in a sealed file.
#[derive(Clone, Copy, PartialEq)]
enum FieldKey {
    /// As it is: a vault that already had its password. No field is
    /// rewritten, so a blob that no longer decrypts cannot stop it.
    Keep,
    /// A random one, every field re-encrypted in the copy: the old key
    /// came from the empty password (or from the one being replaced) and
    /// can be derived from any older copy of the file.
    Fresh,
}

/// Name the step a conversion failed at. Busy and locked stay themselves:
/// callers act on them.
fn at_step(step: &'static str) -> impl FnOnce(VaultError) -> VaultError {
    move |source| match source {
        VaultError::SealBusy | VaultError::Locked | VaultError::Sealing { .. } => source,
        source => VaultError::Sealing { step, source: Box::new(source) },
    }
}

impl VaultStore {
    /// Whether this vault has a master password and its file is still
    /// plain: one made before files were sealed. [`Self::seal_file`] it
    /// right after the unlock, before anything else opens the file.
    pub fn needs_sealing(&self) -> bool {
        if self.sealed || self.is_locked() {
            return false;
        }
        match self.password_flag() {
            Ok(Some(flag)) => flag,
            // A vault older than the flag: only the empty password tells.
            Ok(None) => matches!(self.verify_password(""), Ok(false)),
            Err(_) => false,
        }
    }

    /// Whether the vault file is encrypted whole.
    pub fn is_sealed(&self) -> bool {
        self.sealed
    }

    /// Encrypt the file of a vault that already has a master password
    /// ([`Self::needs_sealing`]), under that same `password` (checked) and
    /// `params` for the key file. The vault stays open. A vault that is
    /// sealed already is left as it is.
    ///
    /// On an error the vault is what it was and stays usable, and the call
    /// can be repeated: [`VaultError::SealBusy`] when another handle (this
    /// app's agent or sync, another window, an AI client's MCP server) has
    /// the file open. Copies a rebuild kept are not touched; tell the user
    /// about [`Self::plaintext_copies`].
    pub fn seal_file(&mut self, password: &str, params: KdfParams) -> Result<(), VaultError> {
        self.require_unlocked()?;
        if self.sealed {
            return Ok(());
        }
        if !self.verify_password(password)? {
            return Err(VaultError::InvalidPassword);
        }
        self.seal_as(password, params, FieldKey::Keep)
    }

    /// Change the password of a sealed vault and with it both of its keys:
    /// the file is encrypted anew, so an old copy of the key file, and the
    /// password it was made with, open nothing of the vault any more. Takes
    /// what sealing takes, the file to itself included
    /// ([`VaultError::SealBusy`]), and [`Self::keys`] handed out before are
    /// good for nothing after it. On an error the old password stands.
    pub fn change_password_and_keys(&mut self, new_password: &str, params: KdfParams) -> Result<(), VaultError> {
        self.require_unlocked()?;
        self.seal_as(new_password, params, FieldKey::Fresh)
    }

    /// Set up a new vault with its first password: the field key is random
    /// already.
    pub(super) fn seal_with_first_password(&mut self, password: &str, params: KdfParams) -> Result<(), VaultError> {
        self.seal_as(password, params, FieldKey::Keep)
    }

    /// Give a password to a vault that had none, or another one to a vault
    /// that is still plain.
    pub(super) fn seal_with_new_password(
        &mut self,
        password: &str,
        params: KdfParams,
    ) -> Result<(), VaultError> {
        self.seal_as(password, params, FieldKey::Fresh)
    }

    fn seal_as(&mut self, password: &str, params: KdfParams, field: FieldKey) -> Result<(), VaultError> {
        if password.is_empty() {
            return Err(VaultError::Crypto("a vault cannot be encrypted with an empty password".into()));
        }
        params.check()?;
        let old_field = self.field_key()?;
        let new_field = match field {
            FieldKey::Keep => old_field.clone(),
            FieldKey::Fresh => {
                let mut fresh = Zeroizing::new([0u8; KEY_LEN]);
                os_random(&mut *fresh)?;
                fresh
            }
        };
        match self.seed_device_settings() {
            // Sealed already: they come along in the copy.
            Err(e) if self.sealed => tracing::warn!("{e}"),
            seeded => seeded?,
        }
        let path = self.db_path.clone();
        let staging = sibling(&path, SEALING);
        let lock = FileLock::exclusive(&path)?;
        // Of a vault that is sealed already: what it opens with until the
        // rename.
        let previous = match self.keys() {
            Some(keys) if self.sealed => Some((keyfile::read(&path)?, keys)),
            _ => None,
        };
        match &previous {
            Some(_) => remove_database(&staging).map_err(VaultError::from),
            None => put_aside_leftovers(&path, &staging),
        }
        .map_err(at_step("clean up"))?;
        let file = FileKey::generate()?;

        let prepared = (|| {
            self.hold_exclusively()?;
            step("exclusive")?;
            copy_sealed(&self.db, &staging, &file).map_err(at_step("copy"))?;
            step("copy")?;
            let copy = open_staging(&staging, &file).map_err(at_step("open copy"))?;
            verify_copy(&self.db, &copy.db).map_err(at_step("compare"))?;
            step("compare")?;
            copy.in_transaction(|copy| {
                if field == FieldKey::Fresh {
                    copy.convert_all_fields(
                        &|b| decrypt_with_key(b, &*old_field),
                        &|p| encrypt_with_key(p, &*new_field),
                        true,
                    )?;
                    copy.keep_files_key(&*old_field, &*new_field)?;
                }
                // The key file answers for these from now on.
                copy.db.execute(
                    "DELETE FROM vault_meta WHERE key IN ('kdf_salt', 'kdf_params', 'password_check')",
                    [],
                )?;
                copy.write_password_flag(true)
            })
            .map_err(at_step("finish copy"))?;
            copy.close().map_err(at_step("finish copy"))?;
            if !is_sealed_with(&staging, &file)? {
                return Err(VaultError::Crypto("the encrypted copy is not encrypted".into()));
            }
            sync_file(&staging)?;
            step("durable copy")?;
            // Before the rename, so there is no instant at which the
            // sealed file is in place without what opens it. With one of
            // each kind there meanwhile, an unlock takes the one that goes
            // with the file it finds.
            match &previous {
                Some((current, _)) => keyfile::write_beside(&path, current, &file, &new_field, password, params),
                None => keyfile::write(&path, &file, &new_field, password, params),
            }
            .map_err(at_step("key file"))?;
            step("key file")
        })();
        if let Err(e) = prepared.and_then(|()| self.swap_in(&staging, Some(&file)))
            // A network drive may report a rename that happened as one that
            // failed. The file itself says which key it needs.
            && !matches!(is_sealed_with(&path, &file), Ok(true))
        {
            // Nothing was committed. The key file goes with the copy it
            // was for; the vault opens as before.
            let _ = remove_database(&staging);
            match previous {
                Some((current, keys)) => {
                    keyfile::put_back(&path, &current);
                    self.reattach_sealed(&keys);
                }
                None => {
                    // Not when the file cannot be read right now: it may be
                    // the sealed one, and these are its only keys.
                    if matches!(is_plain(&path), Ok(true)) {
                        for suffix in [KEY, KEY_BAK] {
                            let _ = std::fs::remove_file(sibling(&path, suffix));
                        }
                    }
                    self.reattach_plain();
                }
            }
            return Err(e);
        }

        // Committed: from here on the vault IS the sealed file.
        self.sealed = true;
        self.master_key = None;
        self.wipe_session_log_key();
        step("rename")?;
        let keys = VaultKeys { file: Some(file), field: new_field };
        self.attach_sealed(&keys).map_err(at_step("reopen"))?;
        if previous.is_some()
            && let Ok(header) = keyfile::read(&path)
        {
            keyfile::repair_copies(&path, &header);
        }
        drop(lock);
        step("reopen")?;
        tracing::info!("Vault file encrypted");
        Ok(())
    }

    /// Turn a sealed vault back into a plain file with no password. Same
    /// steps, other direction; the key files go last, after the plain file
    /// is in place.
    pub(super) fn unseal_file(&mut self) -> Result<(), VaultError> {
        let old_field = self.field_key()?;
        let old_file = self.file_key.clone().ok_or(VaultError::Locked)?;
        let old_id = old_file.id;
        let (salt, new_field) = self.rotate_vault_key("", KdfParams::DEFAULT)?;
        let path = self.db_path.clone();
        let staging = sibling(&path, SEALING);
        let lock = FileLock::exclusive(&path)?;
        remove_database(&staging)?;

        let prepared = (|| {
            self.hold_exclusively()?;
            step("exclusive")?;
            // The engine cannot copy sealed to plain in one go: a sealed
            // copy first, and that COPY has its encryption taken off. The
            // vault's own file is never re-keyed.
            copy_sealed(&self.db, &staging, &old_file).map_err(at_step("copy"))?;
            step("copy")?;
            let copy = open_staging(&staging, &old_file).map_err(at_step("open copy"))?;
            copy.db.query_row("PRAGMA rekey=''", [], |_| Ok(()))?;
            copy.close().map_err(at_step("decrypt copy"))?;
            if !is_plain(&staging)? {
                return Err(VaultError::Crypto("the copy could not be decrypted".into()));
            }
            let copy = Self::over(connect_staging(&staging)?, staging.clone(), None);
            verify_copy(&self.db, &copy.db).map_err(at_step("compare"))?;
            step("compare")?;
            copy.in_transaction(|copy| {
                copy.convert_all_fields(
                    &|b| decrypt_with_key(b, &*old_field),
                    &|p| encrypt_with_key(p, &new_field),
                    true,
                )?;
                copy.keep_files_key(&*old_field, &new_field)?;
                copy.write_password_rows(&salt, KdfParams::DEFAULT, &new_field)?;
                copy.write_password_flag(false)
            })
            .map_err(at_step("finish copy"))?;
            copy.close().map_err(at_step("finish copy"))?;
            sync_file(&staging)?;
            step("durable copy")
        })();
        let durable = match prepared.and_then(|()| self.swap_in(&staging, None)) {
            Ok(durable) => durable,
            // As above: reported as failed, and done.
            Err(_) if matches!(is_plain(&path), Ok(true)) => false,
            Err(e) => {
                let _ = remove_database(&staging);
                self.reattach_sealed(&VaultKeys { file: Some(old_file), field: old_field });
                return Err(e);
            }
        };

        self.sealed = false;
        self.file_key = None;
        self.wipe_session_log_key();
        self.master_key = None;
        step("rename")?;
        self.attach_plain().map_err(at_step("reopen"))?;
        // Last, and only when a power cut cannot bring the encrypted file
        // back: it would come back without what opens it. Nor while a copy
        // a rebuild kept still needs them.
        let durable = durable && !kept_copy_needs(&path, &old_id);
        for suffix in [KEY, KEY_BAK] {
            let gone = if durable {
                remove_if_there(&sibling(&path, suffix)).map_err(VaultError::from)
            } else {
                put_key_aside(&path, suffix)
            };
            if let Err(e) = gone {
                tracing::warn!("could not remove the vault's old key file: {e}");
            }
        }
        self.master_key = Some(Zeroizing::new(new_field));
        drop(lock);
        self.clear_lock_hints();
        tracing::info!("Vault file decrypted: it has no password now");
        Ok(())
    }

    /// Be the only handle on the vault file and stay that until this one
    /// is closed. Leaving WAL needs every other handle, of any process and
    /// any build, to be gone, and folds the WAL into the file on the way.
    fn hold_exclusively(&mut self) -> Result<(), VaultError> {
        self.db.busy_timeout(EXCLUSIVE_WAIT)?;
        let hold = || -> rusqlite::Result<bool> {
            self.db.query_row("PRAGMA locking_mode=EXCLUSIVE", [], |_| Ok(()))?;
            let mode: String = self.db.query_row("PRAGMA journal_mode=DELETE", [], |r| r.get(0))?;
            // Takes the lock now, not at the first statement that needs it.
            self.db.execute_batch("BEGIN EXCLUSIVE; COMMIT;")?;
            Ok(mode.eq_ignore_ascii_case("delete"))
        };
        match hold() {
            Ok(true) => Ok(()),
            Ok(false) => Err(VaultError::SealBusy),
            Err(e)
                if matches!(
                    e.sqlite_error_code(),
                    Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
                ) =>
            {
                Err(VaultError::SealBusy)
            }
            Err(e) => Err(at_step("exclusive")(e.into())),
        }
    }

    /// The commit: close this store's handle and rename `staging` over the
    /// vault file. An error means nothing was renamed; the caller reopens.
    /// `sealed` is the staging file's key when it is encrypted, and then
    /// what it replaces is overwritten once the rename is durable. Answers
    /// whether it is.
    fn swap_in(&mut self, staging: &Path, sealed: Option<&FileKey>) -> Result<bool, VaultError> {
        let path = self.db_path.clone();
        let before = header_of(&path)?;
        let db = std::mem::replace(&mut self.db, placeholder(&path)?);
        self.attached = false;
        db.close().map_err(|(_, e)| VaultError::from(e))?;
        step("close")?;
        // Between the close and the rename nothing of SQLite's stands in
        // the way of a build that does not know the lock file. If one got
        // in, its write is in the old file only: start over. Asked before
        // EVERY attempt, because its open file is just what makes one fail.
        let written = |held: Option<&std::fs::File>| -> Result<bool, VaultError> {
            let now = match held {
                Some(file) => header_in(file)?,
                None => header_of(&path)?,
            };
            Ok(now != before || ["-wal", "-journal"].iter().any(|s| sibling(&path, s).exists()))
        };
        let mut tries = 0;
        let old = loop {
            // Kept across the rename, which takes the name away from it.
            let held = hold_out_databases(&path);
            // Somebody at work on it right now is waited for.
            if !held.as_ref().is_err_and(is_in_use) {
                if written(held.as_ref().ok())? {
                    return Err(VaultError::SealBusy);
                }
                // Asked before the rename takes one of them away.
                let names = held.as_ref().ok().and_then(names_of);
                match std::fs::rename(staging, &path) {
                    Ok(()) => break held.ok().map(|old| (old, names)),
                    Err(e) if is_in_use(&e) => {
                        // Not every file system replaces a file that is open.
                        drop(held);
                        if std::fs::rename(staging, &path).is_ok() {
                            break None;
                        }
                    }
                    Err(e) => return Err(at_step("rename")(e.into())),
                }
            }
            if tries == 20 {
                return Err(VaultError::SealBusy);
            }
            tries += 1;
            std::thread::sleep(Duration::from_millis(50));
        };
        // Only once the new file is certain to be what the name leads to:
        // overwriting the old one before that could cost both.
        let durable = sync_dir(&path);
        if let Some((old, names)) = old {
            self.plain_name_left = !self.sealed && sealed.is_some() && names.is_some_and(|n| n > 1);
            if keep_late_writes(&old, &before, &path) {
                tracing::warn!("another program wrote to the vault while its file was replaced; the old one is kept");
            } else if durable
                && names == Some(1)
                && let Some(key) = sealed
                && matches!(is_sealed_with(&path, key), Ok(true))
            {
                scrub(old);
            }
        }
        Ok(durable)
    }

    // -- the handle -----------------------------------------------------

    /// Close the file: `db` becomes the placeholder, and with the handle go
    /// the page cache and the engine's copy of the key.
    pub(super) fn detach(&mut self) {
        if self.attached {
            // The WAL is encrypted like the file; emptying it only keeps
            // the pair small. Never worth waiting for another handle.
            let _ = self.db.busy_timeout(Duration::from_millis(100));
            let _ = self.db.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()));
        }
        if let Err(e) = self.let_go() {
            tracing::error!("could not close the vault file: {e}");
        }
        self.file_key = None;
    }

    /// Drop this store's handle, whatever locks it holds. Fails only for
    /// want of memory for an empty database.
    fn let_go(&mut self) -> Result<(), VaultError> {
        if self.attached {
            let empty = placeholder(&self.db_path)?;
            drop(std::mem::replace(&mut self.db, empty));
            self.attached = false;
        }
        Ok(())
    }

    /// Open the sealed file with `keys`, which their wrapping (or another
    /// handle) vouches for. [`VaultError::Corrupt`] here is damage, never a
    /// wrong password.
    pub(super) fn attach_sealed(&mut self, keys: &VaultKeys) -> Result<(), VaultError> {
        let file = keys.file.as_ref().ok_or(VaultError::KeyFileMismatch)?;
        self.let_go()?;
        let db = connect(&self.db_path, Some(file), false)?;
        let mut store = Self::over(db, self.db_path.clone(), self.device.clone());
        // The schema step runs on the store being built, so a failure
        // leaves this one locked rather than half open.
        store.create_tables().map_err(VaultError::at_open_step("schema"))?;
        self.db = store.db;
        self.attached = true;
        self.sealed = true;
        self.file_key = Some(file.clone());
        self.master_key = Some(Zeroizing::new(keys.field.to_vec()));
        self.command_history_migrated = std::sync::atomic::AtomicBool::new(false);
        self.remove_remnants();
        self.refresh_lock_hints();
        if let Err(e) = self.seed_device_settings() {
            tracing::warn!("{e}");
        }
        Ok(())
    }

    pub(super) fn attach_plain(&mut self) -> Result<(), VaultError> {
        // First: after a conversion this handle's exclusive lock would
        // refuse the new one.
        self.let_go()?;
        let db = connect(&self.db_path, None, false)?;
        let mut store = Self::over(db, self.db_path.clone(), self.device.clone());
        store.create_tables().map_err(VaultError::at_open_step("schema"))?;
        self.db = store.db;
        self.attached = true;
        self.sealed = false;
        self.file_key = None;
        self.command_history_migrated = std::sync::atomic::AtomicBool::new(false);
        Ok(())
    }

    /// After a conversion that failed: a fresh handle in the vault's usual
    /// modes, the key still held. The file opened a moment ago, so the
    /// error branch is a disk that went away; the vault is then locked, and
    /// the next unlock opens it.
    fn reattach_plain(&mut self) {
        if let Err(e) = self.attach_plain() {
            tracing::error!("the vault did not reopen: {e}");
            self.master_key = None;
        }
    }

    /// The same for a vault that was sealed before.
    fn reattach_sealed(&mut self, keys: &VaultKeys) {
        if let Err(e) = self.attach_sealed(keys) {
            tracing::error!("the vault did not reopen: {e}");
            self.detach();
            self.master_key = None;
        }
    }

    /// On this thread, from now on, an open or unlock of a vault that is
    /// being converted elsewhere answers [`VaultError::SealBusy`] almost at
    /// once instead of waiting for it: for the thread that draws.
    pub fn open_waits_briefly_here() {
        WAIT.set(BRIEF_OPEN_WAIT);
    }

    // -- leftovers ------------------------------------------------------

    /// What a crashed conversion or rebuild left beside a sealed vault.
    /// Runs at every unlock, under the shared lock, so no live one owns
    /// them. The `.damaged-*` copies stay: they may be the only salvage.
    fn remove_remnants(&self) {
        for suffix in [SEALING, rebuild::REBUILDING, rebuild::REBUILT] {
            if let Err(e) = remove_database(&sibling(&self.db_path, suffix)) {
                tracing::warn!("could not remove what a conversion left beside the vault: {e}");
            }
        }
    }

    /// The `.damaged-<stamp>` copies a rebuild kept beside a sealed vault
    /// that are NOT encrypted with its key: the vault as it was before it
    /// was sealed, readable by anyone. For the user to decide on (they may
    /// hold rows the rebuild could not carry over).
    pub fn plaintext_copies(&self) -> Vec<PathBuf> {
        let Some(key) = self.file_key.as_ref() else {
            return Vec::new();
        };
        // One kept before a password change is encrypted with the key of
        // then, which was put aside for it.
        let mut ids = vec![key.id];
        for file in siblings_starting(&self.db_path, STALE_KEY) {
            ids.extend(keyfile::parse_at(&file).map(|h| h.file_id));
        }
        kept_copies(&self.db_path)
            .filter(|p| !file_id(p).is_ok_and(|found| ids.iter().any(|id| same_file(id, &found))))
            .collect()
    }

    /// Whether the plain file this handle encrypted went by a second name (a
    /// hard link, as backup tools make): under that one the vault is still
    /// there in the clear. Which name it is, is not known.
    pub fn plain_file_has_another_name(&self) -> bool {
        self.plain_name_left
    }

    /// Delete the vault and everything beside it under its name, and start
    /// an empty, never set up one in its place. Needs no password and no
    /// readable file: this is what is left to someone who forgot theirs.
    ///
    /// [`VaultError::SealBusy`], with nothing deleted, when another handle
    /// has the file open on a system where it could not be replaced then.
    /// Files the user put there are left alone ([`remove_vault`]).
    pub fn destroy_and_recreate(&mut self) -> Result<(), VaultError> {
        let path = self.db_path.clone();
        let lock = FileLock::exclusive(&path)?;
        self.detach();
        self.master_key = None;
        self.wipe_session_log_key();
        if let Err(e) = shred_vault(&path) {
            if !self.sealed && path.exists() {
                self.attach_plain()?;
            }
            return Err(e);
        }
        self.clear_lock_hints();
        self.sealed = false;
        let db = connect(&path, None, true)?;
        let mut fresh = Self::over(db, path, self.device.clone());
        fresh.create_tables()?;
        *self = fresh;
        drop(lock);
        tracing::info!("Vault destroyed and recreated");
        Ok(())
    }

    // -- helpers --------------------------------------------------------

    /// Settings of this machine that an install from before the device
    /// store still keeps in its first vault are read by a start that has no
    /// password yet: copied out while the vault is open. Also what a
    /// `device.json` that went missing gets back.
    fn seed_device_settings(&self) -> Result<(), VaultError> {
        let Some(device) = self.device.as_deref().filter(|d| !d.is_seeded() && d.is_first_vault(&self.db_path)) else {
            return Ok(());
        };
        let failed = |e: String| VaultError::Sealing {
            step: "device settings",
            source: Box::new(VaultError::Io(std::io::Error::other(e))),
        };
        let rows = crate::device::device_rows(&self.db).map_err(|e| failed(e.to_string()))?;
        device.seed_with(rows).map_err(|e| failed(e.to_string()))?;
        Ok(())
    }

    /// Run `f` on this store inside one transaction.
    fn in_transaction(&self, f: impl FnOnce(&Self) -> Result<(), VaultError>) -> Result<(), VaultError> {
        self.db.execute_batch("BEGIN")?;
        match f(self).and_then(|()| Ok(self.db.execute_batch("COMMIT")?)) {
            Ok(()) => Ok(()),
            Err(e) => {
                let _ = self.db.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    fn close(self) -> Result<(), VaultError> {
        self.db.close().map_err(|(_, e)| e.into())
    }

    /// This vault's field key, as the array the key file takes.
    pub(super) fn field_key(&self) -> Result<Zeroizing<[u8; KEY_LEN]>, VaultError> {
        let key = self.require_unlocked()?;
        let mut out = Zeroizing::new([0u8; KEY_LEN]);
        if key.len() != KEY_LEN {
            return Err(VaultError::Crypto("malformed vault key".into()));
        }
        out.copy_from_slice(key);
        Ok(out)
    }
}

/// A conversion's copy: never WAL, every commit on disk, one handle.
fn connect_staging(path: &Path) -> Result<SqliteConn, VaultError> {
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let db = SqliteConn::open_with_flags(engine_path(path), flags)?;
    VaultStore::tighten_perms(path);
    Ok(db)
}

fn open_staging(path: &Path, key: &FileKey) -> Result<VaultStore, VaultError> {
    let db = connect_staging(path)?;
    apply_key(&db, key)?;
    first_read(&db, path, key)?;
    db.execute_batch("PRAGMA temp_store=MEMORY; PRAGMA synchronous=FULL;")?;
    Ok(VaultStore::over(db, path.to_path_buf(), None))
}

/// Before sealing a plain vault: remove the copy a crashed attempt left,
/// with the key file it wrote (told by the id both carry). Any other key
/// file is somebody else's, perhaps the only key of a vault file kept
/// elsewhere, and is renamed out of the way.
fn put_aside_leftovers(vault: &Path, staging: &Path) -> Result<(), VaultError> {
    // An unreadable leftover pairs with nothing.
    let staged = if staging.exists() { file_id(staging).ok() } else { None };
    let mut kept: Option<[u8; 16]> = None;
    for suffix in [KEY, KEY_BAK] {
        match keyfile::read_one(vault, suffix)? {
            Some(header) if Some(header.file_id) != staged && Some(header.file_id) != kept => {
                put_key_aside(vault, suffix)?;
                kept = Some(header.file_id);
            }
            _ => remove_if_there(&sibling(vault, suffix))?,
        }
    }
    remove_database(staging)?;
    Ok(())
}

/// The copies a rebuild kept beside `vault`, encrypted or not.
fn kept_copies(vault: &Path) -> impl Iterator<Item = PathBuf> {
    siblings_starting(vault, ".damaged-").into_iter().filter(|p| !is_side_file(p))
}

/// Whether one of them opens with the key of file `id` only.
pub(super) fn kept_copy_needs(vault: &Path, id: &[u8; 16]) -> bool {
    kept_copies(vault).any(|p| file_id(&p).is_ok_and(|found| same_file(id, &found)))
}

/// Rename a key file that opens another vault file than the one it lies
/// beside, rather than write over it.
pub(super) fn put_key_aside(vault: &Path, suffix: &str) -> Result<(), VaultError> {
    let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S%3f");
    // Two put aside at once must not end up as one.
    let aside = (0..)
        .map(|n| sibling(vault, &if n == 0 { format!("{STALE_KEY}{stamp}") } else { format!("{STALE_KEY}{stamp}-{n}") }))
        .find(|p| !p.exists())
        .expect("an unbounded range finds a free name");
    rename_over(&sibling(vault, suffix), &aside)?;
    tracing::warn!(kept = %aside.display(), "a key file of another vault file was beside this one");
    Ok(())
}

/// Keep what another program wrote into the vault file after the last
/// check and before the rename took its name away. It cannot happen on
/// Windows, where the file was held; elsewhere the window is the rename
/// itself. The copy is listed with the other unencrypted ones.
fn keep_late_writes(mut old: &std::fs::File, before: &[u8; 100], path: &Path) -> bool {
    use std::io::Seek as _;
    let same = header_in(old).is_ok_and(|now| now == *before);
    if same && !sibling(path, "-wal").exists() {
        return false;
    }
    let aside = sibling(path, &format!(".damaged-{}", chrono::Local::now().format("%Y%m%d-%H%M%S")));
    let kept = old.rewind().and_then(|()| std::io::copy(&mut old, &mut std::fs::File::create(&aside)?));
    if let Err(e) = kept {
        tracing::error!("could not keep the old vault file: {e}");
    }
    // A WAL is replayed into whatever file it lies beside.
    for suffix in ["-wal", "-shm"] {
        let _ = std::fs::rename(sibling(path, suffix), sibling(&aside, suffix));
    }
    true
}

/// Overwrite and delete copies the user said may go
/// ([`VaultStore::plaintext_copies`]). Answers how many went.
pub fn remove_copies(copies: &[PathBuf]) -> Result<usize, VaultError> {
    for copy in copies {
        for suffix in ["", "-wal", "-shm", "-journal"] {
            shred(&sibling(copy, suffix))?;
        }
    }
    Ok(copies.len())
}

/// Delete the vault at `path`, no handle of this process on it, with
/// everything the app keeps beside it: the key file and its copy, the
/// journals, what a conversion or a repair left, its `.damaged-*` copies.
/// All of it or, with [`VaultError::SealBusy`], nothing: a vault somebody
/// has open keeps its key. What the user put there (`vault.db.bak`) stays,
/// and so do key files put aside: each may open a vault kept elsewhere.
pub fn remove_vault(path: &Path) -> Result<(), VaultError> {
    let path = follow_link(path);
    let lock = FileLock::exclusive(&path)?;
    shred_vault(&path)?;
    drop(lock);
    // There is no vault left for anyone to lock.
    let _ = remove_if_there(&sibling(&path, ".rebuild-lock"));
    Ok(())
}

fn shred_vault(path: &Path) -> Result<(), VaultError> {
    if is_open_elsewhere(path) {
        return Err(VaultError::SealBusy);
    }
    // The commit: from here on the next open finishes the job.
    match rename_over(path, &sibling(path, DESTROYED)) {
        Err(e) if is_in_use(&e) => return Err(VaultError::SealBusy),
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e.into()),
        _ => {}
    }
    Ok(finish_destroying(path)?)
}

/// The keys first: from that moment a sealed file is noise, whatever
/// happens to the rest. The renamed file last, since it says there is
/// something to finish.
fn finish_destroying(path: &Path) -> std::io::Result<()> {
    for name in [KEY, KEY_BAK, "-wal", "-journal", "-shm"] {
        shred(&sibling(path, name))?;
    }
    for prefix in
        [".key.tmp-", ".key.bak.tmp-", ".key.new", SEALING, rebuild::REBUILDING, rebuild::REBUILT, ".damaged-", DESTROYED]
    {
        for file in siblings_starting(path, prefix) {
            shred(&file)?;
        }
    }
    sync_dir(path);
    Ok(())
}

/// Whether [`finish_interrupted`] has something to do.
pub(crate) fn was_interrupted(path: &Path) -> bool {
    let path = follow_link(path);
    !path.exists() && [DESTROYED, rebuild::REBUILT].iter().any(|s| sibling(&path, s).exists())
}

/// The vault file is not there because the process that was replacing or
/// destroying it died between two renames: do the second. Under the
/// shared lock, so nobody is at it now.
pub(super) fn finish_interrupted(path: &Path) -> Result<(), VaultError> {
    if path.exists() {
        // One that died before the first. It must not take the place of a
        // vault file that goes missing later.
        for suffix in [DESTROYED, rebuild::REBUILT] {
            if sibling(path, suffix).exists()
                && let Err(e) = remove_database(&sibling(path, suffix))
            {
                tracing::warn!("could not remove what was left beside the vault: {e}");
            }
        }
        return Ok(());
    }
    if sibling(path, DESTROYED).exists() {
        return Ok(finish_destroying(path)?);
    }
    let rebuilt = sibling(path, rebuild::REBUILT);
    if !rebuilt.exists() {
        return Ok(());
    }
    // The damaged file may have gone without its WAL, which must not end up
    // beside the new one.
    let damaged = siblings_starting(path, ".damaged-").into_iter().rfind(|p| !is_side_file(p));
    for suffix in ["-wal", "-shm"] {
        match &damaged {
            Some(damaged) if sibling(path, suffix).exists() => {
                rename_over(&sibling(path, suffix), &sibling(damaged, suffix))?;
            }
            _ => remove_if_there(&sibling(path, suffix))?,
        }
    }
    match rename_over(&rebuilt, path) {
        // Another open was faster.
        Err(e) if !path.exists() => Err(e.into()),
        _ => {
            tracing::warn!("a repair of the vault that was interrupted is finished");
            Ok(())
        }
    }
}

/// Whether a file is a journal of a database rather than one.
fn is_side_file(path: &Path) -> bool {
    let name = path.to_string_lossy();
    ["-shm", "-wal", "-journal"].iter().any(|s| name.ends_with(s))
}

/// Overwrite a file and delete it. One that is not there is fine.
pub fn shred(path: &Path) -> std::io::Result<()> {
    if let Ok(file) = std::fs::OpenOptions::new().write(true).open(path)
        && names_of(&file) == Some(1)
    {
        scrub(file);
    }
    let mut tries = 0;
    loop {
        match remove_if_there(path) {
            Err(e) if is_in_use(&e) && tries < 20 => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(50));
            }
            done => return done,
        }
    }
}

/// Whether another handle has the vault file open in a way that keeps it
/// from being deleted. Only Windows has such a thing.
fn is_open_elsewhere(path: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt as _;
        // Without sharing the open is refused while anyone holds the file.
        let probe = || std::fs::OpenOptions::new().read(true).share_mode(0).open(path);
        let mut tries = 0;
        loop {
            match probe() {
                Err(e) if e.raw_os_error() == Some(32) => {
                    if tries == 10 {
                        return true;
                    }
                    tries += 1;
                    std::thread::sleep(Duration::from_millis(50));
                }
                _ => return false,
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        false
    }
}

/// A point between two steps, where the tests stop, fail or kill a
/// conversion.
#[cfg(not(test))]
fn step(_name: &'static str) -> Result<(), VaultError> {
    Ok(())
}

#[cfg(test)]
use super::tests::sealing::step;
