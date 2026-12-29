//! The lock, driven through `Oryxis::update` on a real vault file.
//!
//! Each test runs in a process of its own (`own_process`): the data
//! folder is an environment variable, and the theme, the language and
//! the clipboard queue belong to the process, so none of it may touch
//! the tests running beside these.

use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use iced::futures::StreamExt as _;
use iced::Task;
use oryxis_core::models::connection::Connection;
use oryxis_vault::VaultStore;
use uuid::Uuid;

use crate::app::{
    AiMessage, HistoryMessage, Message, MultiVaultMessage, Oryxis, RemoteDesktopMessage, SettingsMessage, SftpMessage,
    SshMessage, SyncMessage, TabsMessage, TerminalMessage, TrayMessage, VaultMessage,
};
use crate::state::{Modal, Pane, TerminalTab, TerminalTransport, VaultState};
use crate::vault_slots::OpenVault;

mod convert;
mod forwards;
mod outside;
mod waiting;

const PASSWORD: &str = "correct horse battery";
const RUN_IN_CHILD: &str = "ORYXIS_LOCK_TEST_CHILD";

/// Where a test process keeps its edited files: not in its home
/// (`edit_copies::base`).
fn edits_of(pid: u32) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("cryptimus-{pid}"))
}

/// A child of this test binary that ran to its end. What it left in
/// [`edits_of`] goes with this: a later process may get the same id.
struct Child {
    ok: bool,
    said: String,
    edits: std::path::PathBuf,
}

impl Drop for Child {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.edits);
    }
}

/// Run `test` alone in a [`Child`] on the data folder `home`, with `env` set.
fn run_child(test: &str, home: &Path, env: &[&str]) -> Child {
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([&format!("lock_tests::{test}"), "--exact", "--nocapture", "--test-threads=1"])
        .env(RUN_IN_CHILD, "1")
        .envs(env.iter().map(|name| (name, "1")))
        .env("ORYXIS_HOME", home)
        .env_remove("ORYXIS_DATA_DIR")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let edits = edits_of(child.id());
    let out = child.wait_with_output().unwrap();
    let said = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    Child { ok: out.status.success(), said, edits }
}

/// Run `body` in a child of this test binary whose data folder is a new,
/// empty one.
fn own_process(test: &str, body: impl FnOnce(&Path)) {
    if std::env::var_os(RUN_IN_CHILD).is_some() {
        let home = std::env::var_os("ORYXIS_HOME").expect("the parent sets the folder");
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let _guard = runtime.enter();
        assert!(VaultStore::default_path().unwrap().starts_with(&home), "never the real data");
        assert!(oryxis_vault::device::install(Arc::new(oryxis_vault::device::for_app_dir().unwrap())));
        // One that was killed had this id before.
        let _ = std::fs::remove_dir_all(edits_of(std::process::id()));
        body(Path::new(&home));
        return;
    }
    let home = tempfile::tempdir().unwrap();
    let child = run_child(test, home.path(), &[]);
    assert!(child.ok && child.said.contains("1 passed"), "{}", child.said);
}

fn vault_file() -> std::path::PathBuf {
    VaultStore::default_path().unwrap()
}

/// A vault under [`PASSWORD`] at `path`, holding one host.
fn make_vault(path: &Path, host: &str) -> Connection {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let mut store = VaultStore::open(path).unwrap();
    store.set_master_password(PASSWORD).unwrap();
    let conn = Connection::new(host, "192.0.2.10");
    store.save_connection(&conn, Some("host secret")).unwrap();
    conn
}

/// The app over a vault under [`PASSWORD`] with one host, unlocked.
fn unlocked_app() -> (Oryxis, Connection) {
    let conn = make_vault(&vault_file(), "web-01");
    let (mut app, _) = Oryxis::boot();
    assert_eq!(state(&app), VaultState::Locked);
    unlock(&mut app);
    assert_eq!(state(&app), VaultState::Unlocked, "{:?}", app.vaults.cur().vault_ui.error);
    assert_eq!(app.vaults.cur().connections.len(), 1);
    (app, conn)
}

fn state(app: &Oryxis) -> VaultState {
    app.vaults.cur().vault_ui.state
}

fn vault(app: &mut Oryxis, message: VaultMessage) {
    let _ = app.update(Message::Vault(message));
}

fn type_password(app: &mut Oryxis, password: &str) {
    vault(app, VaultMessage::VaultPasswordChanged(password.to_string().into()));
    vault(app, VaultMessage::VaultUnlock);
}

fn unlock(app: &mut Oryxis) {
    type_password(app, PASSWORD);
}

/// A second vault under [`PASSWORD`], open beside the one in the window.
fn second_vault(app: &mut Oryxis, home: &Path) -> Uuid {
    let path = home.join("second").join("vault.db");
    make_vault(&path, "db-01");
    let (entry, _) = oryxis_vault::device::installed().unwrap().register_existing(&path, "Second").unwrap();
    app.vaults.insert(app.new_open_vault(entry.id, Some(path.clone()), VaultStore::open(&path)));
    on_vault(app, entry.id, VaultMessage::VaultPasswordChanged(PASSWORD.to_string().into()));
    on_vault(app, entry.id, VaultMessage::VaultUnlock);
    assert!(is_open(app, entry.id));
    entry.id
}

fn on_vault(app: &mut Oryxis, id: Uuid, message: VaultMessage) {
    let _ = app.update(Message::ForVault(id, Box::new(Message::Vault(message))));
}

fn is_open(app: &Oryxis, id: Uuid) -> bool {
    app.vaults.all().find(|v| v.id == id).is_some_and(OpenVault::unlocked)
}

/// The messages `task` yields within a moment.
fn yields(task: Task<Message>) -> Vec<Message> {
    let Some(mut stream) = iced_runtime::task::into_stream(task) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    tokio::runtime::Handle::current().block_on(async {
        while let Ok(Some(action)) = tokio::time::timeout(Duration::from_millis(500), stream.next()).await {
            if let iced_runtime::Action::Output(m) = action {
                out.push(m);
            }
        }
    });
    out
}

/// A session with a real peer: what the lock writes to or cuts is seen
/// from the other end.
struct Peer(std::net::TcpStream);

impl Peer {
    /// What arrives until `until` is in it or the line closes; the flag
    /// says it closed.
    fn read(&mut self, until: &[u8]) -> (Vec<u8>, bool) {
        use std::io::Read as _;
        self.0.set_read_timeout(Some(Duration::from_millis(1500))).unwrap();
        let (mut got, mut buf) = (Vec::new(), [0u8; 256]);
        loop {
            match self.0.read(&mut buf) {
                Ok(0) => return (got, true),
                Ok(n) => got.extend(&buf[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => return (got, true),
                Err(_) => return (got, false),
            }
            if !until.is_empty() && got.windows(until.len()).any(|w| w == until) {
                return (got, false);
            }
        }
    }
}

fn live_session() -> (TerminalTransport, Peer) {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let config = oryxis_telnet::TelnetConfig {
        host: "127.0.0.1".into(),
        port: listener.local_addr().unwrap().port(),
        mode: oryxis_telnet::TelnetMode::Raw,
        ..Default::default()
    };
    let (session, rx) = tokio::runtime::Handle::current()
        .block_on(oryxis_telnet::TelnetSession::connect(config))
        .unwrap();
    // The app's reader stream, as far as the session can tell.
    tokio::spawn(async move {
        let mut rx = rx;
        while rx.recv().await.is_some() {}
    });
    (TerminalTransport::Telnet(Arc::new(session)), Peer(listener.accept().unwrap().0))
}

/// A tab of vault `owner` on a live session, in front.
fn open_tab(app: &mut Oryxis, label: &str, owner: Option<Uuid>) -> (Uuid, TerminalTransport, Peer) {
    let terminal = oryxis_terminal::TerminalState::new_no_pty(80, 24).unwrap();
    let mut pane = Pane::new(label.into(), Arc::new(std::sync::Mutex::new(terminal)));
    let id = pane.id;
    let (session, peer) = live_session();
    pane.term_mut().unwrap().session = Some(session.clone());
    let mut tab = TerminalTab::adopting(pane);
    tab.vault = owner;
    app.tabs.push(tab);
    app.active_tab = Some(app.tabs.len() - 1);
    app.active_view = crate::state::View::Terminal;
    (id, session, peer)
}

fn output(app: &mut Oryxis, pane: Uuid, bytes: &[u8]) -> Task<Message> {
    app.update(Message::ForPane(pane, Box::new(Message::Terminal(TerminalMessage::PtyOutput(pane, bytes.to_vec())))))
}

fn screen_has(app: &Oryxis, pane: Uuid, text: &str) -> bool {
    app.term_by_id(pane).unwrap().terminal.lock().unwrap().visible_text().contains(text)
}

/// locked-access-1, locked-access-13. A soft lock keeps the sessions; "Forgot password",
/// Destroy, then "no password" used to walk straight back into them.
#[test]
fn destroying_a_locked_vault_severs_its_sessions_and_starts_empty() {
    own_process("destroying_a_locked_vault_severs_its_sessions_and_starts_empty", |_| {
        let (mut app, _) = unlocked_app();
        let owner = app.vaults.current_id();
        let (_, session, mut peer) = open_tab(&mut app, "web-01", Some(owner));
        vault(&mut app, VaultMessage::SoftLockVault);
        assert_eq!(state(&app), VaultState::Locked);
        assert_eq!(app.tabs.len(), 1, "a soft lock keeps the session");
        assert!(session.is_alive());

        // One click is not enough, nor is anything but the word.
        vault(&mut app, VaultMessage::VaultDestroyConfirm);
        vault(&mut app, VaultMessage::VaultDestroy);
        for wrong in ["", "destroy", "DESTROY IT"] {
            vault(&mut app, VaultMessage::VaultDestroyInputChanged(wrong.into()));
            vault(&mut app, VaultMessage::VaultDestroy);
            assert_eq!(state(&app), VaultState::Locked, "{wrong:?} destroyed the vault");
        }
        assert!(session.is_alive());
        // Nor can the first-run page's buttons be reached from here.
        vault(&mut app, VaultMessage::VaultSkipPassword);
        assert_eq!(state(&app), VaultState::Locked);

        vault(&mut app, VaultMessage::VaultDestroyInputChanged("DESTROY".into()));
        vault(&mut app, VaultMessage::VaultDestroy);
        assert_eq!(state(&app), VaultState::NeedSetup, "{:?}", app.vaults.cur().vault_ui.error);
        assert!(app.tabs.is_empty() && app.sftp_tabs.is_empty());
        assert!(peer.read(b"").1, "the session is cut");

        vault(&mut app, VaultMessage::VaultSkipPassword);
        assert_eq!(state(&app), VaultState::Unlocked);
        assert!(app.tabs.is_empty() && app.active_tab.is_none());
        assert!(app.vaults.cur().connections.is_empty());
        assert!(app.vaults.cur().closed_tabs.is_empty());
        assert!(!app.vaults.cur().vault_ui.has_user_password);
    });
}

/// The vault's own name confirms too, and only its own.
#[test]
fn the_name_of_the_vault_confirms_its_destruction() {
    own_process("the_name_of_the_vault_confirms_its_destruction", |_| {
        let (mut app, _) = unlocked_app();
        let name = app.vault_name(app.vaults.current_id());
        vault(&mut app, VaultMessage::SoftLockVault);
        assert!(!app.destroy_confirmed());
        vault(&mut app, VaultMessage::VaultDestroyInputChanged(name));
        assert!(app.destroy_confirmed());
    });
}

/// lock-screen-7, key-handling-14: what was read is gone
/// from memory, the session is not, and the unlock brings the rest back.
#[test]
fn a_soft_lock_forgets_the_vault_and_keeps_the_session() {
    own_process("a_soft_lock_forgets_the_vault_and_keeps_the_session", |_| {
        let (mut app, conn) = unlocked_app();
        let owner = app.vaults.current_id();
        let (pane, session, mut peer) = open_tab(&mut app, "web-01", Some(owner));
        app.vaults.cur_mut().vault_ui.new_password = "half typed".into();
        app.vaults.cur_mut().cloud_profiles.clear();
        vault(&mut app, VaultMessage::SoftLockVault);

        let ov = app.vaults.cur();
        assert!(ov.connections.is_empty() && ov.keys.is_empty() && ov.logs.is_empty());
        assert!(ov.session_logs.is_empty() && ov.groups.is_empty() && ov.snippets.is_empty());
        assert!(ov.vault_ui.new_password.is_empty() && ov.vault_ui.password_input.is_empty());
        assert!(ov.store.as_ref().is_some_and(|s| s.is_locked()));

        // Hidden, but connected: its output is read, and shown after.
        let _ = output(&mut app, pane, b"while away\r\n");
        assert!(session.is_alive());
        unlock(&mut app);
        assert_eq!(state(&app), VaultState::Unlocked);
        assert_eq!(app.vaults.cur().connections.iter().map(|c| c.id).collect::<Vec<_>>(), [conn.id]);
        assert!(screen_has(&app, pane, "while away"));
        assert_eq!(app.tabs.len(), 1);
        app.term_by_id(pane).unwrap().session.as_ref().unwrap().write(b"uptime\n").unwrap();
        assert!(String::from_utf8_lossy(&peer.read(b"uptime").0).contains("uptime"));
    });
}

/// locked-access-9, locked-access-16. The full lock ends the sessions; the recording's tail is in the vault
/// because it was written before the key went.
#[test]
fn a_full_lock_writes_first_and_severs_after() {
    own_process("a_full_lock_writes_first_and_severs_after", |_| {
        let (mut app, conn) = unlocked_app();
        let owner = app.vaults.current_id();
        let (pane, _session, mut peer) = open_tab(&mut app, "web-01", Some(owner));
        let log = Uuid::new_v4();
        app.vaults.cur().store.as_ref().unwrap().create_session_log(&log, &conn.id, "web-01").unwrap();
        app.term_by_id_mut(pane).unwrap().start_session_log(log);
        let _ = output(&mut app, pane, b"last words\r\n");
        vault(&mut app, VaultMessage::LockVault);
        assert_eq!(state(&app), VaultState::Locked);
        assert!(app.tabs.is_empty());
        assert!(peer.read(b"").1, "the session is cut");

        let mut store = VaultStore::open(vault_file()).unwrap();
        store.unlock(PASSWORD).unwrap();
        let data = store.get_session_data(&log).unwrap().unwrap();
        assert!(String::from_utf8_lossy(&data).contains("last words"));
        assert!(store.get_session_log(&log).unwrap().unwrap().ended_at.is_some());
    });
}

/// locked-access-9. A session that ends behind the lock screen is in the history after.
#[test]
fn a_session_lost_while_locked_is_logged_at_the_unlock() {
    own_process("a_session_lost_while_locked_is_logged_at_the_unlock", |_| {
        let (mut app, _) = unlocked_app();
        let owner = app.vaults.current_id();
        app.persist_setting("connection_history", "true");
        app.vaults.cur_mut().prefs.connection_history = true;
        let (pane, session, peer) = open_tab(&mut app, "web-01", Some(owner));
        vault(&mut app, VaultMessage::SoftLockVault);
        drop(peer);
        for _ in 0..100 {
            if !session.is_alive() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!session.is_alive());
        let _ = app.update(Message::ForPane(pane, Box::new(Message::Ssh(SshMessage::SshDisconnected(pane)))));
        assert_eq!(app.vaults.cur().queued_logs.len(), 1);
        assert!(app.vaults.cur().session_logs.is_empty());
        unlock(&mut app);
        assert!(app.vaults.cur().queued_logs.is_empty());
        let rows = app.vaults.cur().store.as_ref().unwrap().list_logs(10).unwrap();
        assert!(rows.iter().any(|r| r.message == "Session ended"));
    });
}

/// lock-screen-3, lock-screen-11, lock-screen-19: a message for the open vault does
/// nothing on a locked one.
#[test]
fn a_locked_vault_takes_no_orders() {
    own_process("a_locked_vault_takes_no_orders", |home| {
        let (mut app, conn) = unlocked_app();
        let owner = app.vaults.current_id();
        let (pane, _session, mut peer) = open_tab(&mut app, "web-01", Some(owner));
        let tab_id = app.tabs[0]._id;
        app.active_tab = None;
        app.active_view = crate::state::View::Dashboard;
        vault(&mut app, VaultMessage::SoftLockVault);
        for message in [
            Message::Tabs(TabsMessage::SelectTab(0)),
            Message::Tabs(TabsMessage::ShowCommandPalette),
            Message::Tabs(TabsMessage::ShowNewTabPicker),
            Message::Ssh(SshMessage::ConnectSavedHost(conn.id)),
            Message::Terminal(TerminalMessage::TerminalInput(b"rm\n".to_vec())),
            Message::Terminal(TerminalMessage::TerminalPasteResolved(tab_id, Some("rm\n".into()))),
            Message::Ai(AiMessage::ChatToolExec {
                tab_id,
                command: "rm -rf /tmp/x".into(),
                risk: "safe".into(),
                thought_signature: None,
            }),
            Message::Sftp(SftpMessage::SftpFileDropped(home.join("dropped.txt"))),
            Message::Terminal(TerminalMessage::TerminalDropFlush),
            Message::History(HistoryMessage::ClearLogs),
            Message::Settings(SettingsMessage::MouseButtonPressed(iced::mouse::Button::Back)),
            Message::RemoteDesktop(RemoteDesktopMessage::DesktopPowerConfirm),
            Message::Vault(VaultMessage::ConfirmRemoveVaultPassword),
            Message::Vault(VaultMessage::VaultSetup),
            Message::Vault(VaultMessage::VaultSkipPassword),
        ] {
            let said = format!("{message:?}");
            // As a window delivers it, as a pane's stream does, and as a
            // follow-up of the vault does.
            for message in [
                message.clone(),
                Message::ForPane(pane, Box::new(message.clone())),
                Message::ForVault(owner, Box::new(message)),
            ] {
                assert!(yields(app.update(message)).is_empty(), "{said} led somewhere");
                assert_eq!(state(&app), VaultState::Locked, "{said}");
                assert_eq!(app.active_tab, None, "{said}");
                assert_eq!(app.tabs.len(), 1, "{said}");
                assert!(app.pending_terminal_drops.is_empty(), "{said}");
                assert!(!Modal::ALL.iter().any(|m| app.is_modal_open(*m)), "{said} opened a dialog");
            }
        }
        let (got, closed) = peer.read(b"");
        assert!(got.is_empty() && !closed, "the shell got {got:?}");
    });
}

/// lock-screen-5: a dial parked on a question is told
/// no, and one that finishes late is not kept.
#[test]
fn a_question_nobody_can_see_is_answered_no() {
    own_process("a_question_nobody_can_see_is_answered_no", |_| {
        let (mut app, _) = unlocked_app();
        let owner = app.vaults.current_id();
        let (pane, _session, _peer) = open_tab(&mut app, "web-01", Some(owner));
        vault(&mut app, VaultMessage::SoftLockVault);
        let ask = |app: &mut Oryxis, m: SshMessage| {
            let _ = app.update(Message::ForPane(pane, Box::new(Message::Ssh(m))));
        };

        let (tx, mut host_key) = tokio::sync::mpsc::channel(1);
        app.host_key_response_tx = Some(tx);
        ask(
            &mut app,
            SshMessage::SshHostKeyVerify(oryxis_ssh::HostKeyQuery {
                hostname: "192.0.2.10".into(),
                port: 22,
                key_type: "ssh-ed25519".into(),
                fingerprint: "SHA256:x".into(),
                status: oryxis_ssh::HostKeyStatus::Unknown,
            }),
        );
        assert_eq!(host_key.try_recv(), Ok(false));
        assert!(app.pending_host_key.is_none());

        let (tx, mut proxy) = tokio::sync::mpsc::channel(1);
        app.proxy_command_response_tx = Some(tx);
        ask(
            &mut app,
            SshMessage::SshProxyCommandVerify(
                Box::new(oryxis_ssh::ProxyCommandQuery {
                    command: "nc 192.0.2.10 22".into(),
                    target_host: "192.0.2.10".into(),
                    target_port: 22,
                }),
                crate::state::ProxyConsentMode::Ask,
            ),
        );
        assert_eq!(proxy.try_recv(), Ok(false));
        assert!(app.pending_proxy_command.is_none());

        let (tx, mut kbi) = tokio::sync::mpsc::channel(1);
        app.kbi_response_tx = Some(tx);
        ask(
            &mut app,
            SshMessage::SshKbiPrompt(
                None,
                oryxis_ssh::KbiQuery { name: "2FA".into(), instructions: String::new(), prompts: Vec::new() },
            ),
        );
        assert_eq!(kbi.try_recv(), Ok(None));
        assert!(app.pending_kbi_prompt.is_none());

        // A second dial of the same pane comes up only now.
        let (late, mut late_peer) = live_session();
        ask(&mut app, SshMessage::SshConnected(pane, late));
        assert!(late_peer.read(b"").1, "the late session is closed");
        assert_eq!(app.tabs[0].label, "web-01 (disconnected)", "the retry loop finds it after the unlock");
    });
}

/// locked-access-3, locked-access-9: neither a reload nor a setting goes
/// through while locked, and a device key still does.
#[test]
fn nothing_is_read_or_written_while_locked() {
    own_process("nothing_is_read_or_written_while_locked", |_| {
        let (mut app, _) = unlocked_app();
        app.persist_setting("auto_lock_minutes", "15");
        vault(&mut app, VaultMessage::SoftLockVault);
        app.load_data_from_vault();
        assert!(app.vaults.cur().connections.is_empty());
        app.persist_setting("auto_lock_minutes", "0");
        assert!(oryxis_vault::device::is_device_key("language"));
        app.persist_setting("language", "de");
        app.open_tabs_signature = 42;
        unlock(&mut app);
        let store = app.vaults.cur().store.as_ref().unwrap();
        assert_eq!(store.get_setting("auto_lock_minutes").unwrap().as_deref(), Some("15"));
        assert_eq!(app.vaults.cur().prefs.auto_lock_minutes, "15");
        assert_eq!(oryxis_vault::device::installed().unwrap().get("language").as_deref(), Some("de"));
        assert_ne!(app.open_tabs_signature, 42, "the strip is written again after the unlock");
    });
}

/// locked-access-2: the sync engine holds a key of its own.
#[test]
fn a_sync_engine_still_starting_is_abandoned_by_the_lock() {
    own_process("a_sync_engine_still_starting_is_abandoned_by_the_lock", |_| {
        let (mut app, _) = unlocked_app();
        let (tx, rx) = tokio::sync::oneshot::channel();
        app.vaults.cur_mut().sync.pending_engine = Some(rx);
        vault(&mut app, VaultMessage::SoftLockVault);
        assert!(tx.is_closed(), "the engine has nobody to report to, so it stops");
        let _ = app.update(Message::Sync(SyncMessage::EngineSpawned));
        assert!(!app.vaults.cur().sync.engine_running);
        assert!(app.vaults.cur().sync.runtime.is_none());
        let _ = app.update(Message::Sync(SyncMessage::Now));
        assert!(app.vaults.cur().sync.pending_engine.is_none());
    });
}

/// locked-access-2: a stopped engine's handle is locked under the
/// sessions still sharing it, one in the middle of a write included.
#[test]
fn a_stopped_sync_engine_keeps_no_open_vault() {
    own_process("a_stopped_sync_engine_keeps_no_open_vault", |_| {
        make_vault(&vault_file(), "web-01");
        let mut store = VaultStore::open(vault_file()).unwrap();
        store.unlock(PASSWORD).unwrap();
        let store = Arc::new(std::sync::Mutex::new(store));
        let writing = store.lock().unwrap();
        crate::sync_runtime::lock_shared_store(&store);
        assert!(!writing.is_locked());
        drop(writing);
        let deadline = Instant::now() + Duration::from_secs(5);
        while !store.lock().unwrap().is_locked() {
            assert!(Instant::now() < deadline, "never locked");
            std::thread::sleep(Duration::from_millis(5));
        }
        store.lock().unwrap().unlock(PASSWORD).unwrap();
        crate::sync_runtime::lock_shared_store(&store);
        assert!(store.lock().unwrap().is_locked());
    });
}

/// lock-screen-12, lock-screen-22: the far side of a hidden session gets
/// neither the clipboard nor a file, and starts nothing here.
#[test]
fn a_hidden_session_cannot_reach_this_machine() {
    own_process("a_hidden_session_cannot_reach_this_machine", |_| {
        const COPY: &[u8] = b"\x1b]52;c;c3RvbGVu\x07";
        let (mut app, _) = unlocked_app();
        let owner = app.vaults.current_id();
        let (pane, _session, mut peer) = open_tab(&mut app, "web-01", Some(owner));
        let _ = oryxis_terminal::take_clipboard_requests();
        // The control: this is what reaches the clipboard queue.
        oryxis_terminal::set_clipboard_access(true, true);
        app.term_by_id(pane).unwrap().terminal.lock().unwrap().process(COPY);
        assert_eq!(oryxis_terminal::take_clipboard_requests().len(), 1);

        vault(&mut app, VaultMessage::SoftLockVault);
        oryxis_terminal::set_clipboard_access(true, true);
        assert_eq!(output(&mut app, pane, COPY).units(), 0, "nothing is handed to the clipboard");
        assert!(oryxis_terminal::take_clipboard_requests().is_empty());

        // A remote `sz`: refused on the wire, no transfer here.
        let _ = output(&mut app, pane, b"rz\r**\x18B00000000000000\r\n\x11");
        assert!(app.term_by_id(pane).unwrap().zmodem.is_none());
        let (got, _) = peer.read(oryxis_zmodem::CANCEL);
        assert!(got.windows(10).any(|w| w == [0x18; 10]), "cancelled on the wire, got {got:?}");

        // A trigger types nothing and tells nobody.
        let said = app.run_trigger_action(
            pane,
            "rule",
            "rule",
            "secret line",
            &oryxis_core::models::highlight_rule::TriggerAction::Notify,
        );
        assert_eq!(said.units(), 0);
        assert!(app.toast.is_none() && app.trigger_confirm.is_none());
    });
}

/// lock-screen-18, lock-screen-21: a dialog of the open app neither
/// survives the lock nor acts, and the lock screen's keys stay its own.
#[test]
fn only_the_ways_out_ask_over_the_lock_screen() {
    own_process("only_the_ways_out_ask_over_the_lock_screen", |_| {
        let (mut app, _) = unlocked_app();
        let clear = || Message::History(HistoryMessage::ClearLogs);
        app.confirm_remove("web-01".into(), clear());
        assert!(app.is_modal_open(Modal::ErrorDialog));
        vault(&mut app, VaultMessage::SoftLockVault);
        assert!(app.error_dialog.is_none());

        // One raised behind the lock waits for the unlock, unseen.
        app.confirm_remove("web-01".into(), clear());
        assert!(!app.error_dialog_shown());
        assert!(!app.is_modal_open(Modal::ErrorDialog) && !app.any_modal_blocks_input());

        app.confirm_remove("quit".into(), Message::Tray(TrayMessage::ConfirmQuit));
        assert!(app.error_dialog_shown() && app.is_modal_open(Modal::ErrorDialog));
        app.error_dialog = None;

        // A flag that outlived the lock takes no keys either.
        app.clear_history_confirm = true;
        app.palette.open = true;
        assert!(!app.any_modal_blocks_input());
        let _ = app.view();
    });
}

/// lock-screen-20: what somebody asked of the locked app is asked again,
/// not done, once the owner is back.
#[test]
fn a_connection_asked_for_while_locked_needs_a_yes() {
    own_process("a_connection_asked_for_while_locked_needs_a_yes", |_| {
        let (mut app, conn) = unlocked_app();
        vault(&mut app, VaultMessage::SoftLockVault);
        let _ = app.update(Message::Tray(TrayMessage::OpenHost(conn.id)));
        assert!(app.tabs.is_empty());
        assert!(!app.error_dialog_shown());
        unlock(&mut app);
        assert!(app.tabs.is_empty(), "nothing dials by itself");
        assert!(app.pending_auto_connect.is_none());
        let dialog = app.error_dialog.as_ref().expect("the question");
        assert!(dialog.body.contains("web-01"));
        assert!(matches!(
            &*dialog.action.as_ref().unwrap().message,
            Message::Tray(TrayMessage::OpenHost(id)) if *id == conn.id
        ));
    });
}

/// key-handling-14, lock-screen-21: a typed password does not wait in the
/// field, and guessing gets slower.
#[test]
fn a_wrong_password_is_wiped_and_the_sixth_waits() {
    own_process("a_wrong_password_is_wiped_and_the_sixth_waits", |_| {
        make_vault(&vault_file(), "web-01");
        let (mut app, _) = Oryxis::boot();
        for miss in 1..=5 {
            type_password(&mut app, "wrong horse");
            assert!(app.vaults.cur().vault_ui.password_input.is_empty(), "miss {miss}");
            assert!(app.vaults.cur().vault_ui.error.is_some());
        }
        // The right one too, while the wait lasts; and it is not a miss.
        unlock(&mut app);
        assert_eq!(state(&app), VaultState::Locked);
        assert_eq!(app.vaults.cur().vault_ui.failed_unlocks, 5);
        // An empty Enter is no attempt.
        app.vaults.cur_mut().vault_ui.retry_at = Some(Instant::now());
        type_password(&mut app, "");
        assert_eq!(app.vaults.cur().vault_ui.failed_unlocks, 5);
        unlock(&mut app);
        assert_eq!(state(&app), VaultState::Unlocked);
        assert_eq!(app.vaults.cur().vault_ui.failed_unlocks, 0);
        // The wait survives a lock of the vault only as long as it must:
        // opening it cleared it.
        vault(&mut app, VaultMessage::SoftLockVault);
        unlock(&mut app);
        assert_eq!(state(&app), VaultState::Unlocked);
    });
}

/// key-handling-12: an unlocked window left alone is not enough to take
/// the password off.
#[test]
fn removing_the_password_asks_for_it() {
    own_process("removing_the_password_asks_for_it", |_| {
        let (mut app, _) = unlocked_app();
        vault(&mut app, VaultMessage::ToggleVaultPassword);
        assert!(app.vaults.cur().vault_ui.confirm_remove_password);
        for wrong in ["", "wrong horse"] {
            vault(&mut app, VaultMessage::VaultCurrentPasswordChanged(wrong.to_string().into()));
            vault(&mut app, VaultMessage::ConfirmRemoveVaultPassword);
            assert!(app.vaults.cur().vault_ui.has_user_password, "{wrong:?} took it off");
            assert!(app.vaults.cur().vault_ui.password_error.is_some());
            assert!(app.vaults.cur().vault_ui.current_password.is_empty());
        }
        vault(&mut app, VaultMessage::VaultCurrentPasswordChanged(PASSWORD.to_string().into()));
        let task = app.update(Message::Vault(VaultMessage::ConfirmRemoveVaultPassword));
        let _ = convert::converted(&mut app, task);
        assert!(!app.vaults.cur().vault_ui.has_user_password, "{:?}", app.vaults.cur().vault_ui.password_error);
        assert!(app.vaults.cur().vault_ui.current_password.is_empty());

        // And the lock then says it protects nothing.
        vault(&mut app, VaultMessage::LockVault);
        assert_eq!(state(&app), VaultState::Unlocked);
        assert!(app.toast.is_some());
    });
}

/// Locking one vault leaves another alone; "Lock all" takes both.
#[test]
fn each_vault_locks_by_itself_and_lock_all_takes_every_one() {
    own_process("each_vault_locks_by_itself_and_lock_all_takes_every_one", |home| {
        let (mut app, _) = unlocked_app();
        let first = app.vaults.current_id();
        let path = home.join("second").join("vault.db");
        make_vault(&path, "db-01");
        let second = Uuid::new_v4();
        app.vaults.insert(app.new_open_vault(second, Some(path.clone()), VaultStore::open(&path)));
        let on = |m: VaultMessage| Message::ForVault(second, Box::new(Message::Vault(m)));
        let open_second = |app: &mut Oryxis| {
            let _ = app.update(on(VaultMessage::VaultPasswordChanged(PASSWORD.to_string().into())));
            let _ = app.update(on(VaultMessage::VaultUnlock));
        };
        open_second(&mut app);
        let open = |app: &Oryxis, id: Uuid| app.vaults.all().find(|v| v.id == id).is_some_and(OpenVault::unlocked);
        assert!(open(&app, first) && open(&app, second));
        let (_, second_session, mut second_peer) = open_tab(&mut app, "db-01", Some(second));
        let (first_pane, first_session, mut first_peer) = open_tab(&mut app, "web-01", Some(first));

        // The second one, from the background.
        let _ = app.update(on(VaultMessage::LockVault));
        assert!(open(&app, first) && !open(&app, second));
        assert!(second_peer.read(b"").1 && !second_session.is_alive());
        assert!(first_session.is_alive());
        assert_eq!(app.tabs.len(), 1);
        assert_eq!(app.active_tab, Some(0), "the window keeps its tab in front");
        assert_eq!(app.vaults.cur().connections.len(), 1);
        // The open one still works, clipboard included.
        let _ = output(&mut app, first_pane, b"still here\r\n");
        assert!(screen_has(&app, first_pane, "still here"));

        open_second(&mut app);
        assert!(open(&app, second));
        let asked = yields(app.update(Message::MultiVault(MultiVaultMessage::LockAllVaultsConfirmed)));
        assert_eq!(asked.len(), 2);
        for message in asked {
            let _ = app.update(message);
        }
        assert!(!open(&app, first) && !open(&app, second));
        assert!(app.tabs.is_empty());
        assert!(first_peer.read(b"").1);
    });
}

/// Deleting a vault ends what it was doing the way a lock does, and
/// leaves nothing of it on disk.
#[test]
fn deleting_a_vault_ends_its_sessions_and_removes_its_files() {
    own_process("deleting_a_vault_ends_its_sessions_and_removes_its_files", |home| {
        let (mut app, _) = unlocked_app();
        let first = app.vaults.current_id();
        let path = home.join("second").join("vault.db");
        make_vault(&path, "db-01");
        let device = oryxis_vault::device::installed().unwrap();
        // The first vault's registry row comes with the first write.
        let (entry, _) = device.register_existing(&path, "Second").unwrap();
        app.vaults.insert(app.new_open_vault(entry.id, Some(path.clone()), VaultStore::open(&path)));
        let on = |m: VaultMessage| Message::ForVault(entry.id, Box::new(Message::Vault(m)));
        let _ = app.update(on(VaultMessage::VaultPasswordChanged(PASSWORD.to_string().into())));
        let _ = app.update(on(VaultMessage::VaultUnlock));
        let (_, _, mut peer) = open_tab(&mut app, "db-01", Some(entry.id));
        let (tx, rx) = tokio::sync::oneshot::channel();
        app.vaults.act_on(entry.id);
        app.vaults.cur_mut().sync.pending_engine = Some(rx);
        app.vaults.act_back(first);

        let _ = app.update(Message::MultiVault(MultiVaultMessage::ShowDeleteVault(entry.id)));
        let _ = app.update(Message::MultiVault(MultiVaultMessage::VaultDialogNameChanged("Second".into())));
        let _ = app.update(Message::MultiVault(MultiVaultMessage::VaultDialogSubmit));
        assert!(!app.vaults.is_open(entry.id), "{:?}", app.vault_dialog.as_ref().and_then(|d| d.error.clone()));
        assert!(peer.read(b"").1 && tx.is_closed());
        assert!(app.tabs.is_empty());
        assert_eq!(state(&app), VaultState::Unlocked);
        assert_eq!(std::fs::read_dir(path.parent().unwrap()).unwrap().count(), 0, "files left behind");
    });
}

/// The lock screen draws in every state the lock can be in.
#[test]
fn the_lock_screen_draws() {
    own_process("the_lock_screen_draws", |_| {
        let (mut app, _) = unlocked_app();
        vault(&mut app, VaultMessage::ToggleVaultPassword);
        app.active_view = crate::state::View::Settings;
        app.settings_section = crate::state::SettingsSection::Security;
        let _ = app.view();
        vault(&mut app, VaultMessage::SoftLockVault);
        let _ = app.view();
        vault(&mut app, VaultMessage::VaultDestroyConfirm);
        let _ = app.view();
        vault(&mut app, VaultMessage::VaultDestroyInputChanged("DESTROY".into()));
        let _ = app.view();
        vault(&mut app, VaultMessage::VaultDestroy);
        assert_eq!(state(&app), VaultState::NeedSetup);
        let _ = app.view();
    });
}

/// Windows locks while the window stands on a vault that is locked already.
#[test]
fn the_os_lock_reaches_every_open_vault() {
    own_process("the_os_lock_reaches_every_open_vault", |home| {
        let (mut app, _) = unlocked_app();
        let second = second_vault(&mut app, home);
        vault(&mut app, VaultMessage::SoftLockVault);
        assert!(is_open(&app, second));
        let _ = app.update(Message::Settings(SettingsMessage::OsLocked));
        assert!(!is_open(&app, second));
    });
}
