//! `SyncRuntime`: owns the live `SyncEngine` while P2P sync is enabled.
//!
//! The engine needs an `Arc<Mutex<VaultStore>>`, but `Oryxis` holds its
//! vault as a plain `Option<VaultStore>` (one owner, ~160 call sites).
//! Rather than refactor every one, the runtime opens its OWN
//! `VaultStore` handle on the same database file. SQLite WAL mode makes
//! concurrent handles safe; the `busy_timeout` set in `VaultStore::open`
//! covers the rare two-writer overlap.
//!
//! The handle opens with the app's own keys (`VaultStore::keys`), which a
//! password change leaves alone; a conversion of the file (first password,
//! password removed) stops the engine and starts it again after.

use std::sync::{Arc, Mutex};

use iced::Task;
use tokio::sync::mpsc;

use oryxis_sync::crypto::DeviceIdentity;
use oryxis_sync::{PeerGuard, SyncConfig, SyncEngine, SyncError, SyncEvent, SyncHandle, SyncListener, SyncMode};
use oryxis_vault::{VaultError, VaultKeys, VaultStore};

use crate::app::{SyncMessage, Message, Oryxis};

/// The device's one sync listener, shared by every open vault's engine
/// (`oryxis_sync::SyncListener`): the first engine to start binds it,
/// the others attach, and it closes with the last of them (only the
/// engines hold it). One per process, which is one per device as far
/// as the port goes.
static SYNC_LISTENER: Mutex<std::sync::Weak<SyncListener>> = Mutex::new(std::sync::Weak::new());

/// The device setting the listener's automatic port is remembered in.
const AUTO_PORT_SETTING: &str = "sync_listen_port_auto";

/// The live shared listener, or a new one on `port` (0 = automatic,
/// the remembered one first). A live listener on another port than a
/// newly configured one is kept: the change applies once every vault's
/// engine has restarted (the next start), as a port change always did.
fn shared_listener(port: u16, vault: &Arc<Mutex<VaultStore>>) -> Result<Arc<SyncListener>, SyncError> {
    let mut slot = SYNC_LISTENER.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(listener) = slot.upgrade() {
        if port != 0 && listener.port() != port {
            tracing::warn!(
                "sync: the listener stays on port {} until every vault's sync restarts (configured {port})",
                listener.port()
            );
        }
        return Ok(listener);
    }
    let remembered = if port == 0 {
        vault
            .lock()
            .ok()
            .and_then(|v| v.get_setting(AUTO_PORT_SETTING).ok().flatten())
            .and_then(|raw| raw.parse::<u16>().ok())
    } else {
        None
    };
    let listener = SyncListener::bind(port, remembered)?;
    if port == 0
        && let Ok(v) = vault.lock()
        && let Err(e) = v.set_setting(AUTO_PORT_SETTING, &listener.port().to_string())
    {
        tracing::warn!("sync: could not remember the listen port: {e}");
    }
    *slot = Arc::downgrade(&listener);
    Ok(listener)
}

/// The devices each vault opened in this process is paired with, by its
/// file: for [`peer_guard`], which runs on the engine's threads.
static SEEN_PEERS: std::sync::LazyLock<Mutex<std::collections::HashMap<std::path::PathBuf, Vec<uuid::Uuid>>>> =
    std::sync::LazyLock::new(Mutex::default);

impl crate::vault_slots::OpenVault {
    pub(crate) fn reload_sync_peers(&mut self) {
        let Some(store) = &self.store else {
            return;
        };
        self.sync.peers = store.list_sync_peers().unwrap_or_default();
        let active = self.sync.peers.iter().filter(|p| p.is_active).map(|p| p.peer_id).collect();
        SEEN_PEERS
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(store.db_path().to_path_buf(), active);
    }
}

/// Refuses pairing a remote identity another registered vault of this
/// device already paired (read from its file, open or not), so the
/// shared listener has one vault to route that peer to. An encrypted
/// vault's file cannot say: what it held when it was last open here
/// answers for it ([`SEEN_PEERS`]), and one not opened yet refuses.
fn peer_guard(own_db: std::path::PathBuf) -> PeerGuard {
    PeerGuard::new(move |peer_id| {
        let Some(device) = oryxis_vault::device::installed() else {
            return false;
        };
        let same = |a: &std::path::Path, b: &std::path::Path| {
            std::fs::canonicalize(a).ok().zip(std::fs::canonicalize(b).ok()).is_some_and(|(a, b)| a == b) || a == b
        };
        device
            .vaults()
            .iter()
            .map(|v| device.resolve(v))
            .filter(|path| !same(path, &own_db))
            .any(|path| {
                oryxis_vault::device::file_holds_sync_peer(&path, *peer_id)
                    .or_else(|| {
                        let seen = SEEN_PEERS.lock().unwrap_or_else(|p| p.into_inner());
                        seen.get(&path).map(|peers| peers.contains(peer_id))
                    })
                    .unwrap_or(true)
            })
    })
}

/// Live sync engine owned by `Oryxis` while sync is enabled.
pub(crate) struct SyncRuntime {
    engine: SyncEngine,
    handle: SyncHandle,
    /// The engine's own vault handle, locked by [`Self::stop`].
    store: Arc<Mutex<VaultStore>>,
}

/// Result of an off-thread engine spawn: the runtime plus its event
/// stream, or the failure. Neither the runtime nor the receiver is
/// `Clone`, so this crosses the task boundary through a oneshot rather
/// than riding a message payload.
pub(crate) type EngineSpawnResult =
    Result<(SyncRuntime, mpsc::UnboundedReceiver<SyncEvent>), SyncError>;

impl SyncRuntime {
    /// Open a dedicated vault handle, build the engine, start its
    /// background tasks, and hand back the event receiver so the caller
    /// can pump it into a `Task::stream`.
    ///
    /// `keys` are the ones the app's own handle holds.
    ///
    /// Must be awaited on the Tokio runtime (`start()` calls
    /// `tokio::spawn`). The SQLite open and the device identity run on a
    /// blocking thread, not on the UI thread.
    pub(crate) async fn spawn(
        config: SyncConfig,
        device_name: String,
        db_path: std::path::PathBuf,
        keys: VaultKeys,
    ) -> Result<(Self, mpsc::UnboundedReceiver<SyncEvent>), SyncError> {
        let guard = peer_guard(db_path.clone());
        // Dedicated handle on the same SQLite file as the app's vault.
        let (vault, identity) = tokio::task::spawn_blocking(move || {
            let vault = open_with_keys(&db_path, &keys)
                .map_err(|e| SyncError::Vault(format!("open sync vault handle: {e}")))?;
            // Persistent device identity, generated + stored on first run.
            let identity = DeviceIdentity::load_or_generate(&vault, &device_name)?;
            Ok::<_, SyncError>((Arc::new(Mutex::new(vault)), identity))
        })
        .await
        .map_err(|e| SyncError::Vault(format!("join: {e}")))??;

        // One listener for every vault on this device: this engine
        // attaches to it rather than binding a port of its own.
        let listener = shared_listener(config.listen_port, &vault)?;
        let store = Arc::clone(&vault);
        let mut engine = SyncEngine::new(config, identity, vault)
            .with_listener(listener)
            .with_peer_guard(guard);
        let event_rx = engine
            .take_events()
            .expect("a freshly created engine always has its event receiver");
        if let Err(e) = engine.start() {
            // A partial `start()` (QUIC up, mDNS not) leaves spawned
            // tasks running; stop them before reporting the failure so a
            // quick toggle off/on can't stack engines.
            engine.stop();
            return Err(e);
        }
        let handle = engine.handle();

        Ok((Self { engine, handle, store }, event_rx))
    }

    /// A cloneable handle for triggering a manual sync off-thread.
    pub(crate) fn handle(&self) -> SyncHandle {
        self.handle.clone()
    }

    /// Stop all background tasks and lock the engine's own handle: a
    /// session still unwinding holds a clone of it, and must find neither
    /// the key nor an open file. Idempotent.
    pub(crate) fn stop(&mut self) {
        self.engine.stop();
        lock_shared_store(&self.store);
    }
}

/// A second handle on an open vault's file, for work beside the app's own.
pub(crate) fn open_with_keys(path: &std::path::Path, keys: &VaultKeys) -> Result<VaultStore, VaultError> {
    let mut vault = VaultStore::open(path)?;
    vault.unlock_with_keys(keys)?;
    Ok(vault)
}

/// Lock a vault handle others may be using, and close its file (a
/// conversion of the vault needs every handle gone): at once when it is
/// free, else as soon as whoever is mid-write lets go, without holding up
/// the window for it.
pub(crate) fn lock_shared_store(store: &Arc<Mutex<VaultStore>>) {
    if let Ok(mut store) = store.try_lock() {
        store.release();
        return;
    }
    let store = Arc::clone(store);
    std::thread::spawn(move || match store.lock() {
        Ok(mut store) => store.release(),
        Err(poisoned) => poisoned.into_inner().release(),
    });
}

impl Drop for SyncRuntime {
    fn drop(&mut self) {
        // Belt-and-braces: an explicit `stop_sync_engine` is the normal
        // path, but a dropped runtime must never leave the QUIC socket
        // and background tasks dangling.
        self.stop();
    }
}

impl Oryxis {
    /// Build a `SyncConfig` from the current in-memory sync settings.
    fn build_sync_config(&self) -> SyncConfig {
        let mut config = SyncConfig {
            enabled: true,
            mode: if self.vaults.cur().sync.mode == "auto" {
                SyncMode::Auto
            } else {
                SyncMode::Manual
            },
            relay_url: if self.vaults.cur().sync.relay_url.trim().is_empty() {
                None
            } else {
                Some(self.vaults.cur().sync.relay_url.clone())
            },
            listen_port: self.device_prefs.sync_listen_port.trim().parse().unwrap_or(0),
            auto_interval_secs: 300,
            ..SyncConfig::default()
        };
        // A signaling URL typed in Settings overrides the build-time
        // default; an explicit empty string switches the engine back
        // to LAN-only (`None`). The token follows the same rule and
        // is `None` (so the signaling client sends no `Authorization`)
        // when the field is empty.
        let url = self.vaults.cur().sync.signaling_url.trim();
        config.signaling_url = if url.is_empty() {
            None
        } else {
            Some(url.to_string())
        };
        let token = self.vaults.cur().sync.signaling_token.trim();
        config.signaling_token = if token.is_empty() {
            None
        } else {
            Some(token.to_string())
        };
        config
    }

    /// Whether the selected transport is the one with a background
    /// engine. Every snapshot transport (SFTP, folder, Git, WebDAV)
    /// reconciles on demand and must leave QUIC and mDNS down.
    ///
    /// An ALLOWLIST on purpose. The four callers used to ask
    /// `transport != "sftp"`, written when SFTP was the only other
    /// option, and each new transport silently inherited a live P2P
    /// engine: the user picked a folder and the app was still
    /// advertising itself on the LAN and syncing over QUIC behind the
    /// file it thought it was writing. Phrased this way, a transport
    /// nobody taught this function about runs no engine, which is the
    /// safe answer, including for a settings row written by a newer
    /// build.
    pub(crate) fn sync_uses_p2p(&self) -> bool {
        self.vaults.cur().sync.transport == "p2p"
    }

    /// Whether a snapshot round may run right now: only with the vault
    /// unlocked. The automated tick already checks this, but the manual
    /// "Sync now" buttons relied on the lock screen simply not rendering
    /// their view. That holds today, yet it makes a security invariant
    /// depend on view gating rather than stating it locally; each
    /// `run_*_sync_round` calls this so the guard travels with the code
    /// that needs the master key. A soft auto-lock keeps `self.vaults.cur().store`
    /// set (established sessions survive it), so the `let Some(vault)`
    /// check inside those functions is NOT the gate.
    pub(crate) fn sync_round_allowed(&self) -> bool {
        self.vaults.cur().vault_ui.state == crate::state::VaultState::Unlocked
    }

    /// Spawn the sync engine from current settings, off the UI thread.
    /// Returns a `Task` that resolves to `SyncMessage::EngineSpawned`
    /// when the spawn finishes; that handler stores the runtime and
    /// returns the `Task::stream` pumping `EngineEvent`s. No-op
    /// (`Task::none`) if the engine is already running (or a spawn is
    /// in flight) or the vault isn't open: the onboarding has the sync
    /// toggle on screen before there is a vault, and opening it starts the
    /// engine then (`finish_vault_open`).
    pub(crate) fn start_sync_engine(&mut self) -> Task<Message> {
        if !self.sync_round_allowed() {
            return Task::none();
        }
        if self.vaults.cur().sync.runtime.is_some() || self.vaults.cur().sync.pending_engine.is_some() {
            return Task::none();
        }
        let Some((db_path, keys)) = self.vaults.cur().second_handle() else {
            return Task::none();
        };
        let config = self.build_sync_config();
        let device_name = if self.device_prefs.sync_device_name.trim().is_empty() {
            "oryxis-device".to_string()
        } else {
            self.device_prefs.sync_device_name.clone()
        };

        // The spawn opens the vault and binds QUIC / mDNS; it must not
        // run on the UI thread. The runtime and its event receiver aren't Clone, so they come
        // back through a oneshot and a signal message; the handler
        // stores the runtime and pumps the event stream.
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.vaults.cur_mut().sync.pending_engine = Some(rx);
        Task::perform(
            async move {
                let result =
                    SyncRuntime::spawn(config, device_name, db_path, keys).await;
                let _ = tx.send(result);
                Message::Sync(SyncMessage::EngineSpawned)
            },
            |msg| msg,
        )
    }

    /// Stop the sync engine if it is running. Idempotent. Also drops a
    /// pending spawn: its oneshot receiver disappears, the spawn task's
    /// `send` fails, and the just-built runtime drops, which stops the
    /// engine's background tasks.
    pub(crate) fn stop_sync_engine(&mut self) {
        if let Some(mut runtime) = self.vaults.cur_mut().sync.runtime.take() {
            runtime.stop();
        }
        self.vaults.cur_mut().sync.pending_engine = None;
        self.vaults.cur_mut().sync.engine_running = false;
    }
}

/// The keys of the vault at `path`, for a test's round.
#[cfg(test)]
pub(crate) fn keys_of(path: &std::path::Path, password: &str) -> VaultKeys {
    let mut store = VaultStore::open(path).unwrap();
    store.unlock(password).unwrap();
    store.keys().unwrap()
}
