use std::path::{Path, PathBuf};

use argon2::Argon2;
use chacha20poly1305::{
    aead::{Aead, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use rusqlite::{params, Connection as SqliteConn, OptionalExtension as _};
use zeroize::{Zeroize, Zeroizing};
use uuid::Uuid;

pub(crate) use oryxis_core::models::cloud::{CloudQuery, CloudRef};
pub(crate) use oryxis_core::models::cloud_profile::CloudProfile;
pub(crate) use oryxis_core::models::custom_terminal_theme::CustomTerminalTheme;
pub(crate) use oryxis_core::models::custom_ui_theme::CustomUiTheme;
pub(crate) use oryxis_core::models::connection::{
    AddressFamily, AmbiguousWidth, AuthMethod, Connection, ConnectionProtocol, ProxyType,
};
pub(crate) use oryxis_core::models::remote_desktop::RemoteDesktopKind;
pub(crate) use oryxis_core::models::group::{Group, GroupDefaults};
pub(crate) use oryxis_core::models::identity::Identity;
pub(crate) use oryxis_core::models::proxy_identity::ProxyIdentity;
pub(crate) use oryxis_core::models::session_group::SessionGroup;
pub(crate) use oryxis_core::models::key::{KeyAlgorithm, SshKey};
pub(crate) use oryxis_core::models::snippet::Snippet;
pub(crate) use oryxis_core::models::port_forward_rule::{ForwardKind, PortForwardRule};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use chrono::{DateTime, Utc};
use thiserror::Error;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("Vault is locked")]
    Locked,

    #[error("Invalid master password")]
    InvalidPassword,

    #[error("Database error: {0}")]
    Database(String),

    #[error("Crypto error: {0}")]
    Crypto(String),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Not found: {0}")]
    NotFound(String),

    #[error("Key is encrypted; passphrase required")]
    KeyNeedsPassphrase,

    #[error("Wrong key passphrase")]
    WrongKeyPassphrase,

    /// PPK file references an algorithm or KDF we don't implement
    /// (e.g. DSA, or an unknown PPK version). Caller surfaces an i18n
    /// message with the verbatim spec name in `0` so the user can act
    /// on it. Separate from `Crypto(_)` because we want a structural
    /// match path in the UI.
    #[error("Unsupported key kind: {0}")]
    UnsupportedKeyKind(String),

    /// `VaultStore::open` did not finish: `step` names the phase that
    /// failed (the SQLite open, the pragmas, the schema and its
    /// migrations) and `source` is what it met there. Open runs before
    /// any UI and, on a cold boot, before the log sink, so the error
    /// text is the whole diagnostic a report comes with: it has to say
    /// WHERE on its own (issue #250 arrived as "Failed to open vault
    /// database", nothing else).
    #[error("Could not open the vault at step \"{step}\": {source}")]
    Open { step: &'static str, source: Box<VaultError> },

    /// SQLite could only open the file read-only (its permissions, its
    /// folder's, or a read-only mount). Up to 0.19 such a vault opened,
    /// unlocked and listed, and only its writes failed, one by one and
    /// in silence; since 0.20 the open runs a migration and would fail
    /// deep inside it with "attempt to write a readonly database"
    /// (issue #250's shape). Named here so the error screen can say
    /// what to check.
    #[error("The vault file is read-only for this user: check the permissions of the file and its folder, and that the mount is writable")]
    ReadOnly,

    /// SQLite answered `SQLITE_CORRUPT` ("database disk image is
    /// malformed"): a b-tree of the file is damaged. Kept apart from
    /// `Database` so the boot can offer the rebuild (`store::rebuild`)
    /// for exactly this and nothing else; the text is the engine's.
    #[error("The vault file is damaged: {0}")]
    Corrupt(String),

    /// The vault file is encrypted (or its first bytes are damaged) and
    /// the key file that opens it is not beside it, nor its copy, in a
    /// readable state. Not a new vault and not a damaged one: the file has
    /// to be found, and nothing may be written over either meanwhile.
    #[error("The vault's key file is missing or damaged. It is the file with the vault's name plus \".key\" and belongs in the same folder: without it an encrypted vault cannot be opened, not even with its password")]
    KeyFileMissing,

    /// The key file opened with the password, and what it holds is the key
    /// of another vault file.
    #[error("The key does not belong to this vault file: the \".key\" file beside it comes from another vault, or from another copy of this one")]
    KeyFileMismatch,

    /// There is no vault file, and files that only exist beside one are
    /// there (`.key`, a half-done conversion). Creating an empty vault
    /// would look like the loss of everything.
    #[error("The vault file is missing, but files that belong to it are still in its folder. Put the vault file back beside them")]
    VaultFileMissing,

    /// The vault file has to be replaced and something else has it open.
    #[error("The vault is in use by another program: close other Cryptimus windows and AI clients, then try again")]
    SealBusy,

    /// Encrypting the vault file, or decrypting it, did not finish. The
    /// vault is what it was before, except at the step "reopen", which
    /// comes after the change: then it is locked and opens with an unlock.
    #[error("Could not convert the vault file at step \"{step}\": {source}")]
    Sealing { step: &'static str, source: Box<VaultError> },
}

impl VaultError {
    /// Tag an error with the `open` step it came from.
    fn at_open_step(step: &'static str) -> impl FnOnce(VaultError) -> VaultError {
        move |source| VaultError::Open { step, source: Box::new(source) }
    }

    /// For a read of one row that has to be there: no such row is
    /// [`VaultError::NotFound`], and any other failure stays what it is (a
    /// locked vault holds its hosts, it only does not say).
    fn not_found_or(what: impl FnOnce() -> String) -> impl FnOnce(rusqlite::Error) -> Self {
        |e| match e {
            rusqlite::Error::QueryReturnedNoRows => VaultError::NotFound(what()),
            e => e.into(),
        }
    }

    /// Whether this is damage of the vault file, wrapped or not: what
    /// [`rebuild_vault`](rebuild::rebuild_vault) is for.
    pub fn is_corrupt(&self) -> bool {
        match self {
            VaultError::Corrupt(_) => true,
            VaultError::Open { source, .. } | VaultError::Sealing { source, .. } => source.is_corrupt(),
            _ => false,
        }
    }
}

impl From<rusqlite::Error> for VaultError {
    fn from(e: rusqlite::Error) -> Self {
        match e.sqlite_error_code() {
            Some(rusqlite::ErrorCode::DatabaseCorrupt) => VaultError::Corrupt(e.to_string()),
            // The placeholder of a locked sealed vault, and nothing else,
            // denies statements (`sealed::placeholder`).
            Some(rusqlite::ErrorCode::AuthorizationForStatementDenied) => VaultError::Locked,
            _ => VaultError::Database(e.to_string()),
        }
    }
}

// ---------------------------------------------------------------------------
// Session log entry (for terminal recording)
// ---------------------------------------------------------------------------

/// Metadata for a recorded terminal session.
#[derive(Debug, Clone)]
pub struct SessionLogEntry {
    pub id: Uuid,
    pub connection_id: Uuid,
    pub label: String,
    pub started_at: DateTime<Utc>,
    pub ended_at: Option<DateTime<Utc>>,
    pub data_size: usize,
}

/// One timed event of a recorded session, for the asciicast export:
/// output bytes (`kind = 'o'`) or a terminal resize (`kind = 'r'`,
/// data `"<cols>x<rows>"`). `offset_ms` is capture time relative to
/// the log's `started_at`; `None` on chunks recorded before timing
/// existed (replayed with a fixed small delta).
#[derive(Debug, Clone)]
pub struct SessionLogEvent {
    pub offset_ms: Option<i64>,
    pub kind: char,
    pub data: Vec<u8>,
}

// ---------------------------------------------------------------------------
// Command history entry (terminal sidebar History tab)
// ---------------------------------------------------------------------------

/// One distinct command executed on a host, frequency-counted.
#[derive(Debug, Clone)]
pub struct CommandHistoryEntry {
    pub id: Uuid,
    pub connection_id: Uuid,
    pub command: String,
    pub use_count: i64,
    pub last_used_at: DateTime<Utc>,
}

/// Row from the sync_peers table.
#[derive(Debug, Clone)]
pub struct SyncPeerRow {
    pub peer_id: Uuid,
    pub device_name: String,
    pub public_key: Vec<u8>,
    pub last_known_ip: Option<String>,
    pub last_known_port: Option<u16>,
    pub last_synced_at: Option<DateTime<Utc>>,
    pub paired_at: DateTime<Utc>,
    pub is_active: bool,
}

/// A deletion record from the `sync_metadata` table. Every `delete_*`
/// records one so the sync engine can propagate the removal: without
/// it, a peer that still holds the entity would push its stale copy
/// back on the next sync and the delete would silently undo itself.
///
/// `entity_type` is the wire string from `oryxis_sync::protocol::
/// EntityType`'s `Display` impl (`"connection"`, `"key"`, …). The vault
/// stays string-typed here to avoid a dependency cycle on `oryxis-sync`.
#[derive(Debug, Clone)]
pub struct Tombstone {
    pub entity_type: String,
    pub entity_id: Uuid,
    pub deleted_at: DateTime<Utc>,
}

// ---------------------------------------------------------------------------
// Crypto helpers
// ---------------------------------------------------------------------------

const SALT_LEN: usize = 32;
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;

/// Fill `buf` with entropy from the OS.
///
/// This used to be `aead::OsRng.fill_bytes`, which aead 0.6 removed: the
/// type was a four-line wrapper whose `try_fill_bytes` called `getrandom`
/// and nothing else, so the alias went away and the real source is called
/// directly now. Same syscall, same entropy. Still deliberately NOT via
/// `rand`: going through aead existed so the at-rest crypto would not pin
/// a `rand` version, and that reason is unchanged.
///
/// A failure propagates instead of panicking, which the old `fill_bytes`
/// could not do.
pub(crate) fn os_random(buf: &mut [u8]) -> Result<(), VaultError> {
    getrandom::fill(buf).map_err(|e| VaultError::Crypto(format!("OS RNG: {e}")))
}

/// Derive a 256-bit key from a password using Argon2id with the crate's
/// DEFAULT parameters. Frozen forever: this backs [`derive_sync_secret`]
/// (whose key must be identical across devices and app versions) and the
/// [`encrypt`] / [`decrypt`] blob format (whose parameters are implicit
/// in the wire layout used by portable export and legacy per-field
/// blobs). Tuning happens only in [`VaultStore::derive_vault_key`] via
/// [`derive_key_with_params`]; never route those two consumers here with
/// non-default params or cross-version compatibility breaks.
fn derive_key(password: &[u8], salt: &[u8]) -> Result<[u8; KEY_LEN], VaultError> {
    let mut key = [0u8; KEY_LEN];
    Argon2::default()
        .hash_password_into(password, salt, &mut key)
        .map_err(|e| VaultError::Crypto(format!("Argon2 error: {}", e)))?;
    Ok(key)
}

/// Auto-tuned Argon2id parameters for the vault master-key KDF (E1).
/// Stored as JSON in `vault_meta` under `kdf_params`, alongside
/// `kdf_salt`. Absent = the implicit crate defaults (every pre-E1 vault),
/// so a missing row is never an error, just "untuned".
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct KdfParams {
    /// Memory cost in KiB.
    pub m_kib: u32,
    /// Time cost (iterations).
    pub t: u32,
    /// Parallelism (lanes). Always 1 here: reproducible timing and no
    /// thread-pool coupling.
    pub p: u32,
}

impl KdfParams {
    /// The argon2 0.5 crate defaults (Argon2id v0x13, 19 MiB, t=2, p=1).
    /// The floor: a tuned vault is never weaker than an untuned one.
    pub const DEFAULT: KdfParams = KdfParams { m_kib: 19456, t: 2, p: 1 };

    /// The least a password typed into the app is stretched with: the file
    /// is open to guessing by whoever copies it, and [`Self::DEFAULT`]
    /// makes that cheap. [`calibrate_kdf`] never answers less.
    pub const FLOOR: KdfParams = KdfParams { m_kib: 65536, t: 3, p: 1 };

    /// These parameters, raised to [`Self::FLOOR`] where they are below it
    /// (a vault from before the calibration being sealed).
    pub fn at_least_floor(self) -> Self {
        Self { m_kib: self.m_kib.max(Self::FLOOR.m_kib), t: self.t.max(Self::FLOOR.t), p: self.p.max(1) }
    }

    /// Refuse parameters read from a file that no build ever wrote: too
    /// weak to have been chosen, or enough to hang or exhaust the machine.
    fn check(self) -> Result<(), VaultError> {
        let sane = (Self::DEFAULT.m_kib..=1 << 20).contains(&self.m_kib)
            && (Self::DEFAULT.t..=16).contains(&self.t)
            && (1..=4).contains(&self.p);
        if !sane {
            return Err(VaultError::Crypto(format!("key derivation parameters out of range: {self:?}")));
        }
        Ok(())
    }

    fn to_argon2(self) -> Result<argon2::Params, VaultError> {
        argon2::Params::new(self.m_kib, self.t, self.p, Some(KEY_LEN))
            .map_err(|e| VaultError::Crypto(format!("Argon2 params: {}", e)))
    }
}

/// Derive a 256-bit key with EXPLICIT Argon2id parameters (E1). Used
/// only for the vault master key, whose parameters travel inside the
/// vault file (`kdf_params`), so a tuned vault unlocks anywhere.
fn derive_key_with_params(
    password: &[u8],
    salt: &[u8],
    params: KdfParams,
) -> Result<[u8; KEY_LEN], VaultError> {
    let a2 = Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        params.to_argon2()?,
    );
    let mut key = [0u8; KEY_LEN];
    a2.hash_password_into(password, salt, &mut key)
        .map_err(|e| VaultError::Crypto(format!("Argon2 error: {}", e)))?;
    Ok(key)
}

/// Calibrate Argon2id to roughly one second on THIS machine (E1). Pure
/// (no db); runs off the UI thread inside the caller's `Task::perform`.
///
/// Strategy: probe the fixed memory steps 64/128/256 MiB at t=1, pick the
/// largest whose probe stays under ~350 ms, then scale t to hit ~1 s and
/// confirm once. Floors at [`KdfParams::FLOOR`]: a slow or busy machine
/// waits longer, it does not get a weaker vault.
pub fn calibrate_kdf() -> KdfParams {
    use std::time::Instant;
    const TARGET_MS: u128 = 1000;
    const PROBE_BUDGET_MS: u128 = 350;
    const MEM_STEPS_KIB: [u32; 3] = [65536, 131072, 262144]; // 64/128/256 MiB
    let salt = [0u8; SALT_LEN];
    let pw = b"calibration-probe";

    // Time a single t=1 hash at `m_kib`; None if the allocation fails.
    let probe = |m_kib: u32| -> Option<u128> {
        let params = KdfParams { m_kib, t: 1, p: 1 };
        let start = Instant::now();
        derive_key_with_params(pw, &salt, params).ok()?;
        Some(start.elapsed().as_millis())
    };

    // Largest memory step whose t=1 probe fits the per-probe budget.
    let mut chosen_m = KdfParams::DEFAULT.m_kib;
    let mut chosen_probe_ms = 0u128;
    for &m in &MEM_STEPS_KIB {
        match probe(m) {
            Some(ms) if ms <= PROBE_BUDGET_MS => {
                chosen_m = m;
                chosen_probe_ms = ms;
            }
            // Too slow, or allocation failed: stop climbing.
            _ => break,
        }
    }
    // Not even the smallest step fit the budget.
    if chosen_probe_ms == 0 {
        return KdfParams::FLOOR;
    }

    // Scale t so t * probe_ms ~ 1 s, clamped to [2, 8].
    let t = ((TARGET_MS / chosen_probe_ms.max(1)) as u32).clamp(2, 8);
    let mut params = KdfParams { m_kib: chosen_m, t, p: 1 };

    // Confirm once; nudge t by one if we missed 1 s by > 40 percent.
    let start = Instant::now();
    if derive_key_with_params(pw, &salt, params).is_ok() {
        let ms = start.elapsed().as_millis();
        if ms < TARGET_MS * 6 / 10 && params.t < 8 {
            params.t += 1;
        } else if ms > TARGET_MS * 14 / 10 && params.t > 2 {
            params.t -= 1;
        }
    }

    params.at_least_floor()
}

/// Application-wide salt for the SFTP-sync group secret. Unlike vault
/// encryption (random per-blob salt stored in the header), the sync
/// secret must be **deterministic across devices**: every member derives
/// the same key from the same passphrase, so any of them can create the
/// shared snapshot file first without a salt-negotiation handshake. A
/// fixed public salt is sound here because the only entropy is the
/// passphrase, which the UX requires to be strong; the salt's job is just
/// to domain-separate this derivation from any other Argon2 use.
const SYNC_SECRET_SALT: &[u8; SALT_LEN] = b"oryxis-sftp-sync group secret v1";

/// Derive the 32-byte group secret for the SFTP sync transport from a
/// user passphrase. All devices sharing a passphrase derive the same key,
/// which both seals the snapshot blob and feeds the per-entity AEAD in the
/// sync engine. See [`SYNC_SECRET_SALT`] for why the salt is fixed.
pub fn derive_sync_secret(passphrase: &str) -> Result<[u8; KEY_LEN], VaultError> {
    derive_key(passphrase.as_bytes(), SYNC_SECRET_SALT)
}

/// Encrypt data with ChaCha20Poly1305. Returns: salt(32) + nonce(12) + ciphertext.
pub(crate) fn encrypt(plaintext: &[u8], password: &[u8]) -> Result<Vec<u8>, VaultError> {
    let mut salt = [0u8; SALT_LEN];
    os_random(&mut salt)?;
    let key = derive_key(password, &salt)?;

    let mut nonce_bytes = [0u8; NONCE_LEN];
    os_random(&mut nonce_bytes)?;
    let nonce = Nonce::from(nonce_bytes);

    let cipher = ChaCha20Poly1305::new_from_slice(&key)
        .map_err(|e| VaultError::Crypto(format!("Cipher init: {}", e)))?;
    let ciphertext = cipher
        .encrypt(&nonce, plaintext)
        .map_err(|e| VaultError::Crypto(format!("Encrypt: {}", e)))?;

    let mut result = Vec::with_capacity(SALT_LEN + NONCE_LEN + ciphertext.len());
    result.extend_from_slice(&salt);
    result.extend_from_slice(&nonce_bytes);
    result.extend_from_slice(&ciphertext);
    Ok(result)
}

/// Decrypt data encrypted by `encrypt`. Input: salt(32) + nonce(12) + ciphertext.
pub(crate) fn decrypt(data: &[u8], password: &[u8]) -> Result<Vec<u8>, VaultError> {
    if data.len() < SALT_LEN + NONCE_LEN + 16 {
        return Err(VaultError::Crypto("Data too short".into()));
    }
    let salt = &data[..SALT_LEN];
    let nonce_bytes = &data[SALT_LEN..SALT_LEN + NONCE_LEN];
    let ciphertext = &data[SALT_LEN + NONCE_LEN..];

    let key = derive_key(password, salt)?;
    let nonce = Nonce::try_from(nonce_bytes).expect("nonce length is a constant");

    let cipher = ChaCha20Poly1305::new_from_slice(&key)
        .map_err(|e| VaultError::Crypto(format!("Cipher init: {}", e)))?;
    cipher
        .decrypt(&nonce, ciphertext)
        .map_err(|_| VaultError::InvalidPassword)
}

/// Byte-to-byte field codec used by `convert_all_fields` (decrypt with
/// one key/format, re-encrypt with another).
type FieldCodec<'a> = &'a dyn Fn(&[u8]) -> Result<Vec<u8>, VaultError>;

/// Format tag for fields encrypted directly with the derived vault key.
/// Legacy blobs (per-field Argon2id, `encrypt` above) start with a
/// random salt byte and are at least 60 bytes; the tag plus the AEAD
/// makes the two formats unambiguous in practice, and the eager
/// migration on unlock removes legacy blobs from the vault anyway.
const FIELD_FORMAT_V2: u8 = 2;

/// Encrypt with an already-derived 256-bit key. Returns:
/// tag(1) + nonce(12) + ciphertext. No KDF, so per-field operations
/// are microseconds instead of an Argon2id pass each.
pub(crate) fn encrypt_with_key(plaintext: &[u8], key: &[u8]) -> Result<Vec<u8>, VaultError> {
    let mut nonce_bytes = [0u8; NONCE_LEN];
    os_random(&mut nonce_bytes)?;
    let cipher = ChaCha20Poly1305::new_from_slice(key)
        .map_err(|e| VaultError::Crypto(format!("Cipher init: {}", e)))?;
    let ciphertext = cipher
        .encrypt(&Nonce::from(nonce_bytes), plaintext)
        .map_err(|e| VaultError::Crypto(format!("Encrypt: {}", e)))?;
    let mut result = Vec::with_capacity(1 + NONCE_LEN + ciphertext.len());
    result.push(FIELD_FORMAT_V2);
    result.extend_from_slice(&nonce_bytes);
    result.extend_from_slice(&ciphertext);
    Ok(result)
}

/// The plaintext the `password_check` row encrypts.
const CHECK_PLAIN: &[u8] = b"oryxis_vault_ok";

/// Whether a stored `password_check` is in the derived-key format.
///
/// The tag byte alone cannot say: a legacy blob opens with its random
/// salt, and one salt in 256 starts with the same byte. The check value
/// has a fixed plaintext, so its two formats have two fixed lengths (the
/// legacy one carries a `SALT_LEN` salt where this one carries a tag),
/// and the length settles it.
fn check_is_derived_key_format(check: &[u8]) -> bool {
    check.first() == Some(&FIELD_FORMAT_V2)
        && check.len() == 1 + NONCE_LEN + CHECK_PLAIN.len() + 16
}

/// Decrypt data produced by `encrypt_with_key`.
pub(crate) fn decrypt_with_key(data: &[u8], key: &[u8]) -> Result<Vec<u8>, VaultError> {
    if data.len() < 1 + NONCE_LEN + 16 || data[0] != FIELD_FORMAT_V2 {
        return Err(VaultError::Crypto("not a derived-key field".into()));
    }
    let nonce_bytes = &data[1..1 + NONCE_LEN];
    let ciphertext = &data[1 + NONCE_LEN..];
    let cipher = ChaCha20Poly1305::new_from_slice(key)
        .map_err(|e| VaultError::Crypto(format!("Cipher init: {}", e)))?;
    cipher
        .decrypt(&Nonce::try_from(nonce_bytes).expect("nonce length is a constant"), ciphertext)
        .map_err(|_| VaultError::InvalidPassword)
}

// ---------------------------------------------------------------------------
// VaultStore
// ---------------------------------------------------------------------------

/// The settings rows sealed with the master key (base64 of the field
/// ciphertext), re-sealed by key rotation. None of them may be a device
/// key: the device store is plaintext and readable with every vault
/// locked (`crate::device`, pinned by its tests).
pub const ENCRYPTED_SETTING_KEYS: &[&str] = &[
    "ai_api_key",
    "files_recent_folders",
    "sync_sftp_passphrase",
    "sync_webdav_password",
    "sync_onedrive_grant",
    "sync_dropbox_grant",
    "sync_github_grant",
    "sync_device_identity",
];

/// The rows the cloud sync transports seal their grants in (every one of
/// them in [`ENCRYPTED_SETTING_KEYS`]).
pub const SYNC_CLOUD_GRANT_KEYS: [&str; 3] = ["sync_onedrive_grant", "sync_dropbox_grant", "sync_github_grant"];

/// Vault store, manages SQLite database with encrypted secrets.
pub struct VaultStore {
    /// The open vault file; while a sealed vault is locked, a database in
    /// memory that refuses every statement (`sealed::placeholder`).
    db: SqliteConn,
    /// The file is encrypted whole: the vault has a master password
    /// (`sealed`).
    sealed: bool,
    /// `db` is the file and not the placeholder.
    attached: bool,
    /// What the file was opened with, for the key file's next rewrite and
    /// for [`Self::keys`]. `None` while locked, and for a plain file.
    file_key: Option<keyfile::FileKey>,
    /// See [`Self::plain_file_has_another_name`].
    plain_name_left: bool,
    /// The vault key derived once at unlock (Argon2id over the master
    /// password and the vault-level `kdf_salt`). Field operations use
    /// it directly, so they don't pay a KDF each. `Zeroizing` wipes
    /// the buffer on lock/replace/drop.
    master_key: Option<Zeroizing<Vec<u8>>>,
    /// Unwrapped session-recording content key, cached after first use so
    /// chunk writes don't pay the master-key KDF. Interior mutability
    /// because append/read paths only hold `&self`. Cleared on `lock()`.
    session_log_key: std::sync::Mutex<Option<[u8; KEY_LEN]>>,
    /// "Nothing left to migrate" cache for the one-shot upgrade of
    /// legacy plaintext `command_history` rows to the sealed format.
    /// Purely an optimization: the truth lives in the table
    /// (`command_enc IS NULL` rows), re-checked on every open.
    command_history_migrated: std::sync::atomic::AtomicBool,
    db_path: PathBuf,
    /// Where the device keys go (`crate::device`): the store installed
    /// for the process when this one was opened, or one a test attached.
    /// `None` = every setting is this vault's own row (the MCP server,
    /// tests that attach nothing).
    device: Option<std::sync::Arc<crate::device::DeviceStore>>,
}


mod chat;
mod cloud;
mod command_history;
mod connections;
mod forwarding;
mod groups;
mod identities;
mod inheritance;
mod keyfile;
mod keys;
mod known_hosts;
mod custom_fields;
mod login_scripts;
mod logs;
mod mcp_consent;
#[cfg(any(test, feature = "old-vaults"))]
mod old_vault;
#[cfg(any(test, feature = "old-vaults"))]
pub use old_vault::old_password_vault;
mod proxy_trust;
mod rdp_certificates;
pub mod rebuild;
mod schema;
pub(crate) mod sealed;
mod settings;
mod snippets;
mod sync;

pub use keyfile::VaultKeys;
pub use chat::{ChatConversationEntry, ChatMessageEntry};
pub use logs::{SealedSessionOutput, CONTENT_SEARCH_MAX_SCAN_BYTES};
pub use proxy_trust::TrustedProxyCommand;

#[cfg(test)]
mod tests;

pub(crate) fn key_file_of(vault: &Path) -> PathBuf {
    keyfile::sibling(&sealed::follow_link(vault), keyfile::KEY)
}

/// Whether the vault file at `path` is sealed: `None` when it is neither a
/// plain database nor has a key file that says so.
pub(crate) fn is_sealed_file(path: &Path) -> Option<bool> {
    match keyfile::file_state(&sealed::follow_link(path)) {
        Ok(keyfile::FileState::Sealed(_)) => Some(true),
        Ok(_) => Some(false),
        Err(_) => None,
    }
}

impl VaultStore {
    /// Open or create the vault database at the default location
    /// (~/.oryxis/vault.db), resolved through `oryxis_core::paths` so
    /// the `ORYXIS_HOME` override applies (the harness sandbox relies
    /// on it on Windows, where `dirs::home_dir()` is a WinAPI call
    /// that ignores `$HOME` / `%USERPROFILE%`; without the override
    /// the harness would read and write the REAL profile vault).
    /// Where `open_default` looks: `vault.db` in the app's own tree
    /// (every override of `oryxis_core::paths` included). The error screen names it and
    /// the rebuild (`store::rebuild`) works on it.
    pub fn default_path() -> Option<std::path::PathBuf> {
        oryxis_core::paths::oryxis_dir().map(|dir| dir.join("vault.db"))
    }

    pub fn open_default() -> Result<Self, VaultError> {
        let dir = oryxis_core::paths::oryxis_dir()
            .ok_or_else(|| VaultError::Io(std::io::Error::other("No home directory")))?;
        std::fs::create_dir_all(&dir)?;
        Self::open(dir.join("vault.db"))
    }

    /// Open or create the vault a start opens: the device registry's
    /// boot vault (`crate::device::boot_vault_path`), which is the
    /// install's `vault.db` until there are more. Only the app's own
    /// folder is created; a vault registered elsewhere is opened where it
    /// is, never a folder made for it.
    pub fn open_boot() -> Result<Self, VaultError> {
        Self::open_boot_at(crate::device::boot_vault_path())
    }

    /// [`Self::open_boot`] of a boot vault the caller already chose
    /// (`None`: no home to resolve one in, the default file): the app's
    /// folder is made first, as a first start needs.
    pub fn open_boot_at(path: Option<PathBuf>) -> Result<Self, VaultError> {
        let dir = oryxis_core::paths::oryxis_dir()
            .ok_or_else(|| VaultError::Io(std::io::Error::other("No home directory")))?;
        std::fs::create_dir_all(&dir)?;
        Self::open(path.unwrap_or_else(|| dir.join("vault.db")))
    }

    /// Open or create the vault database at a specific path.
    ///
    /// A sealed vault (`store::sealed`) opens LOCKED: nothing of it can be
    /// read before [`Self::unlock`], and until then every read answers
    /// [`VaultError::Locked`]. Callers open and then unlock either kind
    /// the same way.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, VaultError> {
        let path = sealed::follow_link(path.as_ref());
        let _lock = sealed::FileLock::shared(&path)?;
        sealed::finish_interrupted(&path).map_err(VaultError::at_open_step("open"))?;
        match keyfile::file_state(&path) {
            Ok(keyfile::FileState::New | keyfile::FileState::Plain) => {
                let db = sealed::connect(&path, None, true)?;
                let mut store = Self::over(db, path, crate::device::installed());
                store.create_tables().map_err(VaultError::at_open_step("schema"))?;
                Ok(store)
            }
            Ok(keyfile::FileState::Sealed(_)) => {
                let mut store = Self::over(sealed::placeholder(&path)?, path, crate::device::installed());
                store.sealed = true;
                store.attached = false;
                Ok(store)
            }
            // Said as they are: each has its own way out, and none of them
            // is a step of the open that failed.
            Err(
                e @ (VaultError::KeyFileMissing | VaultError::KeyFileMismatch | VaultError::VaultFileMissing),
            ) => Err(e),
            Err(e) => Err(VaultError::at_open_step("open")(e)),
        }
    }

    /// A store on an open connection, locked, no schema step run.
    fn over(
        db: SqliteConn,
        db_path: PathBuf,
        device: Option<std::sync::Arc<crate::device::DeviceStore>>,
    ) -> Self {
        Self {
            db,
            sealed: false,
            attached: true,
            file_key: None,
            plain_name_left: false,
            master_key: None,
            session_log_key: std::sync::Mutex::new(None),
            command_history_migrated: std::sync::atomic::AtomicBool::new(false),
            db_path,
            device,
        }
    }

    /// For the parts of the store that live outside this module.
    pub(crate) fn db(&self) -> &SqliteConn {
        &self.db
    }

    /// Filesystem path of the SQLite database backing this vault. The
    /// sync engine opens its own handle on this same path (see
    /// `oryxis-app::sync_runtime`).
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    /// Route this store's device keys to `device` (or, with `None`, keep
    /// every setting in the vault's own table). `open` attaches the
    /// store installed for the process; tests attach their own here
    /// instead of installing one (`crate::device` module docs).
    pub fn attach_device(&mut self, device: Option<std::sync::Arc<crate::device::DeviceStore>>) {
        self.device = device;
    }

    /// The device store this vault routes device keys to, if any.
    pub fn device(&self) -> Option<&std::sync::Arc<crate::device::DeviceStore>> {
        self.device.as_ref()
    }

    #[cfg(unix)]
    fn tighten_perms(path: &Path) {
        use std::os::unix::fs::PermissionsExt as _;
        for ext in ["", "-wal", "-shm", keyfile::KEY, keyfile::KEY_BAK] {
            let mut p = path.to_path_buf();
            if !ext.is_empty()
                && let Some(name) = p.file_name().and_then(|n| n.to_str())
            {
                p.set_file_name(format!("{}{}", name, ext));
            }
            if !p.exists() {
                continue;
            }
            if let Err(e) = std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)) {
                tracing::warn!("vault chmod 0600 on {}: {e}", p.display());
            }
        }
    }

    #[cfg(not(unix))]
    fn tighten_perms(_path: &Path) {
        // Windows ACL hardening is a separate effort, the default
        // user-profile ACL already keeps other local users out of
        // %APPDATA%, so we no-op here for now.
    }
    // -----------------------------------------------------------------------
    // Vault state
    // -----------------------------------------------------------------------

    pub fn is_locked(&self) -> bool {
        self.master_key.is_none()
    }

    /// Check if the vault was set up: sealed, or `vault_meta` has a
    /// `password_check` (a vault without a password has one too).
    pub fn has_master_password(&self) -> Result<bool, VaultError> {
        if self.sealed {
            return Ok(true);
        }
        let exists: bool = self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM vault_meta WHERE key = 'password_check')",
            [],
            |row| row.get(0),
        )?;
        Ok(exists)
    }

    /// Set the master password for the first time with the DEFAULT (fast,
    /// untuned) KDF parameters. The interactive app never calls this: it
    /// runs [`calibrate_kdf`] off the UI thread and passes the result to
    /// [`set_master_password_with_params`] (E1). This convenience keeps
    /// headless callers, default passwordless vaults and the test suite
    /// deterministic and cheap (no ~1s calibration per call).
    pub fn set_master_password(&mut self, password: &str) -> Result<(), VaultError> {
        self.set_master_password_with_params(password, KdfParams::DEFAULT)
    }

    /// Set the master password for the first time with EXPLICIT KDF
    /// parameters (E1): the app calibrates off-thread and passes the
    /// result here, so the UI shows a "calibrating" spinner instead of
    /// freezing. The params are persisted with the vault and used for
    /// this and every future unlock of it.
    ///
    /// With a password this encrypts the file (`sealed`), which nothing
    /// else may have open then ([`VaultError::SealBusy`]). On an error the
    /// vault is still not set up, with nothing written. The empty password
    /// (a vault without one) leaves the file plain.
    pub fn set_master_password_with_params(
        &mut self,
        password: &str,
        params: KdfParams,
    ) -> Result<(), VaultError> {
        if self.has_master_password()? {
            return Err(VaultError::Crypto(
                "Master password already set. Use unlock() instead.".into(),
            ));
        }
        if !password.is_empty() {
            // The field key owes nothing to the password: it is random and
            // travels wrapped in the key file.
            let mut field = Zeroizing::new(vec![0u8; KEY_LEN]);
            os_random(&mut field)?;
            self.master_key = Some(field);
            let sealed = self.seal_with_first_password(password, params);
            if sealed.is_err() && !self.sealed {
                self.master_key = None;
            }
            sealed?;
            tracing::info!("Vault master password set");
            return Ok(());
        }
        params.check()?;
        let mut salt = [0u8; SALT_LEN];
        os_random(&mut salt)?;
        let key = Zeroizing::new(derive_key_with_params(b"", &salt, params)?);
        self.db.execute_batch("BEGIN")?;
        // The flag is what lets a start skip the wake-up Argon2id KDF
        // without running an empty-password unlock to discover the state.
        let written = self
            .write_password_rows(&salt, params, &*key)
            .and_then(|()| self.write_password_flag(false))
            .and_then(|()| Ok(self.db.execute_batch("COMMIT")?));
        if let Err(e) = written {
            let _ = self.db.execute_batch("ROLLBACK");
            return Err(e);
        }
        self.master_key = Some(Zeroizing::new(key.to_vec()));
        tracing::info!("Vault set up without a password");
        Ok(())
    }

    /// Unlock the vault by verifying the master password.
    ///
    /// A sealed vault's file is opened here, so an unlock can also fail for
    /// what the file is: [`VaultError::is_corrupt`] after a password that
    /// was RIGHT means damage ([`Self::keys_for`] and
    /// [`rebuild_vault`](rebuild::rebuild_vault) are the way on).
    pub fn unlock(&mut self, mut password: &str) -> Result<(), VaultError> {
        if self.sealed && self.attached {
            // Open already: only the password is in question.
            return keyfile::read(&self.db_path)?.unwrap(password).map(drop);
        }
        if !self.attached {
            let _lock = sealed::FileLock::shared(&self.db_path)?;
            match keyfile::file_state(&self.db_path)? {
                keyfile::FileState::Sealed(header) => {
                    let keys = header.unwrap(password)?;
                    self.attach_sealed(&keys)?;
                    keyfile::repair_copies(&self.db_path, &header);
                    tracing::info!("Vault unlocked");
                    return Ok(());
                }
                // Another process removed the password meanwhile. Whatever
                // was typed, there is none to check it against.
                keyfile::FileState::Plain => {
                    self.attach_plain()?;
                    if self.password_flag()? == Some(false) {
                        password = "";
                    }
                }
                keyfile::FileState::New => return Err(VaultError::VaultFileMissing),
            }
        }
        let check = self.password_check()?.ok_or(VaultError::Locked)?;

        let pw_bytes = password.as_bytes();
        if check_is_derived_key_format(&check) {
            // Current format: one KDF over the vault salt, then the
            // check value verifies password + key in one shot.
            let key = self.derive_vault_key(pw_bytes)?;
            let plain = decrypt_with_key(&check, &key)?;
            if plain != CHECK_PLAIN {
                return Err(VaultError::InvalidPassword);
            }
            self.master_key = Some(Zeroizing::new(key.to_vec()));
        } else {
            // Vault written by an older version: verify through the
            // legacy per-field-KDF path, then migrate every encrypted
            // blob to the derived-key format. One-time cost (an Argon2
            // pass per stored secret), after which every field
            // operation is microseconds.
            let plain = decrypt(&check, pw_bytes)?;
            if plain != CHECK_PLAIN {
                return Err(VaultError::InvalidPassword);
            }
            let key = self.migrate_fields_to_derived_key(pw_bytes)?;
            self.master_key = Some(Zeroizing::new(key.to_vec()));
        }
        tracing::info!("Vault unlocked");
        Ok(())
    }

    /// What this unlocked vault opens with, for a second handle on it that
    /// should not hold the master password ([`Self::unlock_with_keys`]).
    /// Good until the vault's password is set, changed or removed: each of
    /// those gives it new ones. `None` while locked.
    pub fn keys(&self) -> Option<VaultKeys> {
        let field = self.field_key().ok()?;
        Some(VaultKeys { file: self.file_key.clone(), field })
    }

    /// Unlock with the [`Self::keys`] of another handle on the same vault:
    /// no password, no Argon2. [`VaultError::KeyFileMismatch`] or
    /// [`VaultError::InvalidPassword`] when they are not (or no longer)
    /// this vault's.
    pub fn unlock_with_keys(&mut self, keys: &VaultKeys) -> Result<(), VaultError> {
        if !self.attached {
            let _lock = sealed::FileLock::shared(&self.db_path)?;
            match keyfile::file_state(&self.db_path)? {
                keyfile::FileState::Sealed(_) => {
                    self.attach_sealed(keys)?;
                    tracing::info!("Vault unlocked");
                    return Ok(());
                }
                keyfile::FileState::Plain => self.attach_plain()?,
                keyfile::FileState::New => return Err(VaultError::VaultFileMissing),
            }
        } else if self.sealed {
            return match (&self.file_key, &keys.file) {
                (Some(mine), Some(theirs)) if mine.id == theirs.id => Ok(()),
                _ => Err(VaultError::KeyFileMismatch),
            };
        }
        let check = self.password_check()?.ok_or(VaultError::Locked)?;
        if decrypt_with_key(&check, &*keys.field)? != CHECK_PLAIN {
            return Err(VaultError::InvalidPassword);
        }
        self.master_key = Some(Zeroizing::new(keys.field.to_vec()));
        tracing::info!("Vault unlocked");
        Ok(())
    }

    /// The keys of the sealed vault at `path`, without opening it: what
    /// [`rebuild_vault`](rebuild::rebuild_vault) needs for a vault whose
    /// unlock answered damage. [`VaultError::InvalidPassword`] for a wrong
    /// password.
    pub fn keys_for(path: &Path, password: &str) -> Result<VaultKeys, VaultError> {
        keyfile::read(&sealed::follow_link(path))?.unwrap(password)
    }

    /// Verify `password` against the stored check value without touching
    /// the unlocked state. Used to confirm the current master password
    /// before rotating it, so a rotation can't run on a wrong guess.
    /// Returns `Ok(false)` for a wrong password (decryption fails);
    /// real errors (locked / no check row / corrupt salt) propagate.
    pub fn verify_password(&self, password: &str) -> Result<bool, VaultError> {
        if self.sealed {
            return match keyfile::read(&self.db_path)?.unwrap(password) {
                Ok(_) => Ok(true),
                Err(VaultError::InvalidPassword) => Ok(false),
                Err(e) => Err(e),
            };
        }
        let check = self.password_check()?.ok_or(VaultError::Locked)?;
        let pw_bytes = password.as_bytes();
        let plain = if check_is_derived_key_format(&check) {
            let key = self.derive_vault_key(pw_bytes)?;
            decrypt_with_key(&check, &key)
        } else {
            decrypt(&check, pw_bytes)
        };
        Ok(matches!(plain, Ok(p) if p == CHECK_PLAIN))
    }

    /// One value of `vault_meta`: `None` only when the row is not there. A
    /// read that FAILS is an error: taking it for an absent row is how a
    /// salt gets replaced, and with it every secret lost.
    fn meta_value<T: rusqlite::types::FromSql>(&self, key: &str) -> Result<Option<T>, VaultError> {
        Ok(self
            .db
            .query_row("SELECT value FROM vault_meta WHERE key = ?1", params![key], |row| row.get(0))
            .optional()?)
    }

    /// The stored check value, `None` on a vault never set up.
    fn password_check(&self) -> Result<Option<Vec<u8>>, VaultError> {
        self.meta_value("password_check")
    }

    /// Argon2id over the vault-level salt stored in `vault_meta`
    /// (`kdf_salt`). The parameters come from the `kdf_params` row (E1
    /// auto-tuning); a missing row means the crate defaults, so every
    /// pre-E1 vault unlocks unchanged. A missing salt is an error, never
    /// the occasion to make one: a new salt derives another key.
    fn derive_vault_key(&self, password: &[u8]) -> Result<[u8; KEY_LEN], VaultError> {
        let salt: Vec<u8> = self
            .meta_value("kdf_salt")?
            .ok_or_else(|| VaultError::Crypto("the vault's key derivation salt is missing".into()))?;
        if salt.len() != SALT_LEN {
            return Err(VaultError::Crypto("the vault's key derivation salt is damaged".into()));
        }
        derive_key_with_params(password, &salt, self.read_kdf_params()?)
    }

    /// Read the vault's tuned KDF parameters (E1), or the crate defaults
    /// when the `kdf_params` row is absent (pre-E1 vaults). An unparseable
    /// or unreasonable row is an error: other parameters derive another
    /// key, which would read as a wrong password.
    fn read_kdf_params(&self) -> Result<KdfParams, VaultError> {
        let Some(json) = self.meta_value::<String>("kdf_params")? else {
            return Ok(KdfParams::DEFAULT);
        };
        let params: KdfParams = serde_json::from_str(&json)
            .map_err(|e| VaultError::Crypto(format!("kdf_params unreadable: {e}")))?;
        params.check()?;
        Ok(params)
    }

    /// Persist the vault's tuned KDF parameters (E1). Participates in the
    /// caller's transaction when one is open.
    fn write_kdf_params(&self, params: KdfParams) -> Result<(), VaultError> {
        let json = serde_json::to_string(&params)
            .map_err(|e| VaultError::Crypto(format!("kdf_params serialize: {}", e)))?;
        self.db.execute(
            "INSERT OR REPLACE INTO vault_meta (key, value) VALUES ('kdf_params', ?1)",
            params![json],
        )?;
        Ok(())
    }

    /// The rows a plain vault's unlock needs: the salt, the KDF parameters
    /// and the check value under `key`, derived from them. Participates in
    /// the caller's transaction.
    fn write_password_rows(&self, salt: &[u8; SALT_LEN], params: KdfParams, key: &[u8]) -> Result<(), VaultError> {
        self.db.execute(
            "INSERT OR REPLACE INTO vault_meta (key, value) VALUES ('kdf_salt', ?1)",
            params![salt.to_vec()],
        )?;
        self.write_kdf_params(params)?;
        let check = encrypt_with_key(CHECK_PLAIN, key)?;
        self.db.execute(
            "INSERT OR REPLACE INTO vault_meta (key, value) VALUES ('password_check', ?1)",
            params![check],
        )?;
        Ok(())
    }

    fn write_password_flag(&self, has_password: bool) -> Result<(), VaultError> {
        self.db.execute(
            "INSERT OR REPLACE INTO settings (key, value) VALUES ('has_user_password', ?1)",
            params![if has_password { "1" } else { "0" }],
        )?;
        Ok(())
    }

    /// The `has_user_password` row, `None` on a vault that predates it.
    fn password_flag(&self) -> Result<Option<bool>, VaultError> {
        let flag: Option<String> = self
            .db
            .query_row("SELECT value FROM settings WHERE key = 'has_user_password'", [], |row| row.get(0))
            .optional()?;
        Ok(flag.map(|f| f == "1"))
    }

    /// The vault's effective KDF parameters, for the read-only display in
    /// Settings > Advanced (E1). `None` = untuned (crate defaults), or not
    /// readable.
    pub fn kdf_params(&self) -> Option<KdfParams> {
        if self.sealed {
            return keyfile::read(&self.db_path).ok().map(|h| h.params);
        }
        let json = self.meta_value::<String>("kdf_params").ok().flatten()?;
        serde_json::from_str::<KdfParams>(&json).ok()
    }

    /// One-time migration from the legacy per-field-KDF format to the
    /// derived-key format, run inside a transaction during the first
    /// unlock after the update. Lenient per row: a blob that fails to
    /// decrypt was already unreadable, so it's left in place rather
    /// than blocking the unlock. Answers the new key.
    fn migrate_fields_to_derived_key(&mut self, password: &[u8]) -> Result<Zeroizing<[u8; KEY_LEN]>, VaultError> {
        // A vault this old has no salt of its own yet (one that does keeps
        // it: an interrupted earlier migration).
        let salt: [u8; SALT_LEN] = match self.meta_value::<Vec<u8>>("kdf_salt")?.map(<[u8; SALT_LEN]>::try_from) {
            Some(Ok(salt)) => salt,
            _ => {
                let mut salt = [0u8; SALT_LEN];
                os_random(&mut salt)?;
                salt
            }
        };
        let params = self.read_kdf_params()?;
        let key = Zeroizing::new(derive_key_with_params(password, &salt, params)?);
        let dec = |b: &[u8]| decrypt(b, password);
        let enc = |p: &[u8]| encrypt_with_key(p, &*key);
        self.db.execute_batch("BEGIN")?;
        let result = self
            .convert_all_fields(&dec, &enc, true)
            .and_then(|()| self.write_password_rows(&salt, params, &*key));
        match result {
            Ok(()) => {
                self.db.execute_batch("COMMIT")?;
                tracing::info!("Vault fields migrated to derived-key format");
                Ok(key)
            }
            Err(e) => {
                let _ = self.db.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    /// Forget the keys. A sealed vault's file is closed with them, so
    /// nothing of it, names included, can be read through this store until
    /// the next unlock.
    pub fn lock(&mut self) {
        if self.sealed {
            self.detach();
        }
        self.master_key = None;
        self.wipe_session_log_key();
        tracing::info!("Vault locked");
    }

    /// [`Self::lock`], and close the file of a vault that is not sealed
    /// too: another process may be about to seal it, which needs every
    /// handle gone. The next unlock opens it again.
    pub fn release(&mut self) {
        self.lock();
        self.detach();
    }

    /// Clear the cached session-recording content key, zeroizing the
    /// 32 key bytes in place first (setting the `Option` to `None`
    /// alone would leave the bytes in the mutex's memory); same
    /// hygiene as the `Zeroizing`-wrapped master key next to it.
    fn wipe_session_log_key(&self) {
        if let Ok(mut cached) = self.session_log_key.lock() {
            if let Some(key) = cached.as_mut() {
                key.zeroize();
            }
            *cached = None;
        }
    }

    pub(crate) fn require_unlocked(&self) -> Result<&[u8], VaultError> {
        self.master_key
            .as_ref()
            .map(|k| k.as_slice())
            .ok_or(VaultError::Locked)
    }

    // -----------------------------------------------------------------------
    // Encrypt / decrypt field helpers
    // -----------------------------------------------------------------------

    fn encrypt_field(&self, plaintext: &str) -> Result<Vec<u8>, VaultError> {
        let key = self.require_unlocked()?;
        encrypt_with_key(plaintext.as_bytes(), key)
    }

    fn decrypt_field(&self, data: &[u8]) -> Result<String, VaultError> {
        let key = self.require_unlocked()?;
        let plain = decrypt_with_key(data, key)?;
        String::from_utf8(plain).map_err(|e| VaultError::Crypto(e.to_string()))
    }
    // -----------------------------------------------------------------------
    // Password-less vault support
    // -----------------------------------------------------------------------

    /// Check if the vault has a user-set master password (vs the default empty password).
    pub fn has_user_password(&self) -> Result<bool, VaultError> {
        if self.sealed {
            return Ok(true);
        }
        Ok(self.password_flag()? == Some(true))
    }

    /// Open a vault that was set up without a password. One that was never
    /// set up stays that way and reads as `Locked`: sync, the agent and the
    /// MCP server open the file on their own, and creating it here would
    /// take the choice of a password away from the setup screen.
    pub fn open_without_password(&mut self) -> Result<(), VaultError> {
        self.unlock("")
    }

    /// The user's choice to go without a password: set the vault up with an
    /// empty one, or open it if that was done already.
    pub fn create_without_password(&mut self) -> Result<(), VaultError> {
        if self.has_master_password()? {
            // Vault already set up, try unlocking with empty password
            self.unlock("")
        } else {
            // First time: set up with empty password
            self.set_master_password("")?;
            Ok(())
        }
    }

    /// Check if the vault has ANY master password set (regardless of user
    /// flag). An error is not "no": a vault that cannot be read right now
    /// must not be offered the first-run setup.
    pub fn is_initialized(&self) -> Result<bool, VaultError> {
        self.has_master_password()
    }

    /// Set a user password on the vault with the DEFAULT (fast, untuned)
    /// KDF parameters. Like [`set_master_password`], the interactive app
    /// calibrates off-thread and calls [`set_user_password_with_params`]
    /// instead (a password change is E1's upgrade moment); this stays
    /// cheap for tests / headless.
    pub fn set_user_password(&mut self, new_password: &str) -> Result<(), VaultError> {
        self.set_user_password_with_params(new_password, KdfParams::DEFAULT)
    }

    /// Set a user password with EXPLICIT KDF parameters (E1).
    ///
    /// On a vault that has one, only the key file is rewritten: the vault
    /// file and every other handle on it are untouched, and so an old copy
    /// of the key file still opens it with the old password
    /// ([`Self::change_password_and_keys`] ends that). On a vault without
    /// one this encrypts the file (`sealed`), which nothing else may have
    /// open then: [`VaultError::SealBusy`], and like any error it leaves
    /// the vault with the password it had, or none.
    pub fn set_user_password_with_params(
        &mut self,
        new_password: &str,
        params: KdfParams,
    ) -> Result<(), VaultError> {
        self.require_unlocked()?;
        if new_password.is_empty() {
            return Err(VaultError::Crypto("the password is empty; remove it instead".into()));
        }
        if self.sealed {
            let file = self.file_key.as_ref().ok_or(VaultError::Locked)?;
            keyfile::write(&self.db_path, file, &*self.field_key()?, new_password, params)?;
        } else {
            self.seal_with_new_password(new_password, params)?;
        }
        tracing::info!("Vault user password set");
        Ok(())
    }

    /// Generate a fresh `kdf_salt` and derive the vault key for `password`
    /// over it (E1). Pure computation: NOTHING is written here. The salt
    /// and params are persisted by [`Self::change_master_key`] inside the
    /// same transaction as the re-encryption, so a failure or crash
    /// mid-change can never leave a new salt on disk with the secrets
    /// still under the old key (which would brick the vault: neither the
    /// old nor the new password could ever unlock it again).
    fn rotate_vault_key(
        &self,
        password: &str,
        params: KdfParams,
    ) -> Result<([u8; SALT_LEN], Vec<u8>), VaultError> {
        let mut salt = [0u8; SALT_LEN];
        os_random(&mut salt)?;
        let key = derive_key_with_params(password.as_bytes(), &salt, params)?.to_vec();
        Ok((salt, key))
    }

    /// Take the password off a vault that is still plain: persist the new
    /// `kdf_salt` + KDF params, re-encrypt every field, rewrite the
    /// password check and the `has_user_password` flag, all inside one
    /// transaction so a crash mid-change can't leave the vault half
    /// re-encrypted or the salt out of step with the secrets.
    fn change_master_key(
        &mut self,
        old_key: &[u8],
        new_key: &[u8],
        salt: &[u8; SALT_LEN],
        params: KdfParams,
    ) -> Result<(), VaultError> {
        self.db.execute_batch("BEGIN")?;
        let result = self
            .re_encrypt_all(old_key, new_key)
            .and_then(|()| self.keep_files_key(old_key, new_key))
            .and_then(|()| self.write_password_rows(salt, params, new_key))
            .and_then(|()| self.write_password_flag(false));
        match result {
            Ok(()) => {
                self.db.execute_batch("COMMIT")?;
                self.master_key = Some(Zeroizing::new(new_key.to_vec()));
                Ok(())
            }
            Err(e) => {
                let _ = self.db.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    /// Remove the user password, reverting to the default empty password.
    /// Re-encrypts all encrypted fields from the current key to empty string.
    ///
    /// The file of a sealed vault becomes a PLAIN one anyone can read, so
    /// ask for the current password first ([`Self::verify_password`]). It
    /// is replaced for that, and nothing else may have it open
    /// ([`VaultError::SealBusy`]); on an error it stays sealed.
    pub fn remove_user_password(&mut self) -> Result<(), VaultError> {
        if self.sealed {
            return self.unseal_file();
        }
        let old_key = self.require_unlocked()?.to_vec();
        // A passwordless vault derives over the empty string, so there is
        // no password entropy to protect: reset to the default (untuned)
        // KDF params rather than calibrating for a moot secret.
        let (salt, new_key) = self.rotate_vault_key("", KdfParams::DEFAULT)?;

        self.change_master_key(&old_key, &new_key, &salt, KdfParams::DEFAULT)?;
        tracing::info!("Vault user password removed");
        Ok(())
    }
    // -----------------------------------------------------------------------
    // Re-encryption helpers
    // -----------------------------------------------------------------------

    /// Re-encrypt every encrypted field from `old_key` to `new_key`
    /// (both derived vault keys). This list must cover everything
    /// `encrypt_field` ever writes; a column missed here becomes
    /// undecryptable after a master password change.
    fn re_encrypt_all(&self, old_key: &[u8], new_key: &[u8]) -> Result<(), VaultError> {
        let dec = |b: &[u8]| decrypt_with_key(b, old_key);
        let enc = |p: &[u8]| encrypt_with_key(p, new_key);
        self.convert_all_fields(&dec, &enc, false)
    }

    /// Walk every encrypted field, decoding with `dec` and re-encoding
    /// with `enc`. `lenient` skips rows whose blob fails to decode
    /// (used by the format migration, where an unreadable blob was
    /// already unreadable); the strict mode aborts, used by password
    /// changes where every secret is expected to convert.
    fn convert_all_fields(
        &self,
        dec: FieldCodec,
        enc: FieldCodec,
        lenient: bool,
    ) -> Result<(), VaultError> {
        for (table, id_col, col) in [
            ("connections", "id", "password"),
            ("connections", "id", "proxy_password"),
            ("connections", "id", "totp_secret"),
            ("connections", "id", "target_password"),
            ("custom_field_secrets", "id", "value"),
            ("keys", "id", "private_key"),
            ("identities", "id", "password"),
            ("proxy_identities", "id", "password"),
            ("cloud_profiles", "id", "secret"),
            ("sync_peers", "peer_id", "shared_secret"),
        ] {
            self.convert_blob_column(table, id_col, col, dec, enc, lenient)?;
        }
        for key in ENCRYPTED_SETTING_KEYS {
            self.convert_settings_b64(key, dec, enc, lenient)?;
        }
        // The session-recording content key only needs its wrapper
        // converted; the chunks themselves are sealed with the
        // (unchanged) content key.
        self.convert_meta_blob("session_log_key", dec, enc, lenient)?;
        self.convert_meta_blob(crate::ephemeral::EARLIER_KEYS, dec, enc, lenient)?;
        Ok(())
    }

    /// Convert one BLOB column of one table. The identifiers are
    /// compile-time constants from `convert_all_fields`, never user
    /// input, so the `format!`-built SQL stays injection-free.
    fn convert_blob_column(
        &self,
        table: &str,
        id_col: &str,
        col: &str,
        dec: FieldCodec,
        enc: FieldCodec,
        lenient: bool,
    ) -> Result<(), VaultError> {
        let mut stmt = self.db.prepare(&format!(
            "SELECT {id_col}, {col} FROM {table} WHERE {col} IS NOT NULL"
        ))?;
        let rows: Vec<(String, Vec<u8>)> = stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        for (id, blob) in rows {
            let plain = match dec(&blob) {
                Ok(p) => p,
                Err(e) if lenient => {
                    tracing::warn!("skipping unreadable {table}.{col} for {id}: {e}");
                    continue;
                }
                Err(e) => return Err(e),
            };
            let re_encrypted = enc(&plain)?;
            self.db.execute(
                &format!("UPDATE {table} SET {col} = ?1 WHERE {id_col} = ?2"),
                params![re_encrypted, id],
            )?;
        }
        Ok(())
    }

    /// Convert a base64-encoded encrypted value in the `settings` table.
    fn convert_settings_b64(
        &self,
        setting: &str,
        dec: FieldCodec,
        enc: FieldCodec,
        lenient: bool,
    ) -> Result<(), VaultError> {
        let encoded: Option<String> = self
            .db
            .query_row(
                "SELECT value FROM settings WHERE key = ?1",
                params![setting],
                |row| row.get(0),
            )
            .ok();
        if let Some(encoded) = encoded
            && let Ok(encrypted) = BASE64.decode(encoded.as_bytes())
        {
            let plain = match dec(&encrypted) {
                Ok(p) => p,
                Err(e) if lenient => {
                    tracing::warn!("skipping unreadable setting {setting}: {e}");
                    return Ok(());
                }
                Err(e) => return Err(e),
            };
            let re_encoded = BASE64.encode(&enc(&plain)?);
            self.db.execute(
                "INSERT OR REPLACE INTO settings (key, value) VALUES (?1, ?2)",
                params![setting, re_encoded],
            )?;
        }
        Ok(())
    }

    /// Convert a raw encrypted BLOB in `vault_meta`.
    fn convert_meta_blob(
        &self,
        key_name: &str,
        dec: FieldCodec,
        enc: FieldCodec,
        lenient: bool,
    ) -> Result<(), VaultError> {
        let wrapped: Option<Vec<u8>> = self
            .db
            .query_row(
                "SELECT value FROM vault_meta WHERE key = ?1",
                params![key_name],
                |row| row.get(0),
            )
            .ok();
        if let Some(w) = wrapped {
            let plain = match dec(&w) {
                Ok(p) => p,
                Err(e) if lenient => {
                    tracing::warn!("skipping unreadable vault_meta {key_name}: {e}");
                    return Ok(());
                }
                Err(e) => return Err(e),
            };
            self.db.execute(
                "INSERT OR REPLACE INTO vault_meta (key, value) VALUES (?1, ?2)",
                params![key_name, enc(&plain)?],
            )?;
        }
        Ok(())
    }



}
