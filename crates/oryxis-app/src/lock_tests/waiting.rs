//! Downloads that wait for a folder, and the other plain files, through a
//! lock, a password change, an exit, a kill and the end of their vault.

use super::convert::{conversion, converted, set_password};
use super::outside::unsent_edit;
use super::*;
use crate::state::VaultPwOp;
use crate::zmodem_delivery::{
    relay, scan_staging, settle, staging_of, staging_root, DeliveryEvent, Placement, StagingClaim,
};

const NEW: &str = "another long password";
const FILE: &[u8] = b"zqxMARK waiting download";

fn folder(vault: Uuid) -> std::path::PathBuf {
    staging_of(&staging_root().unwrap(), vault)
}

fn park_in(folder: &Path, body: &[u8]) {
    std::fs::create_dir_all(folder).unwrap();
    std::fs::write(folder.join("report.csv"), body).unwrap();
}

/// A download of vault `vault` that waits for a folder.
fn park(vault: Uuid) {
    park_in(&folder(vault), FILE);
}

fn is_back(vault: Uuid) -> bool {
    std::fs::read(folder(vault).join("report.csv")).is_ok_and(|b| b == FILE)
}

fn sealed_folder(vault: Uuid) -> std::path::PathBuf {
    staging_root().unwrap().with_file_name("incoming-sealed").join(vault.to_string())
}

fn sealed(vault: Uuid) -> usize {
    settled();
    crate::edit_copies::sealed_in(&sealed_folder(vault)).len()
}

fn settled() {
    assert!(settle(Duration::from_secs(60)));
}

/// Every file under `home`, or the edits' folder, that shows [`FILE`] or an
/// edit's text.
fn plain(home: &Path) -> Vec<std::path::PathBuf> {
    plain_in(home, edits_of(std::process::id()))
}

fn plain_in(home: &Path, edits: std::path::PathBuf) -> Vec<std::path::PathBuf> {
    let (mut found, mut dirs) = (Vec::new(), vec![home.to_path_buf(), edits]);
    while let Some(dir) = dirs.pop() {
        for path in std::fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.path()) {
            if path.is_dir() {
                dirs.push(path);
            } else if std::fs::read(&path).is_ok_and(|b| b.windows(7).any(|w| w == b"zqxMARK")) {
                found.push(path);
            }
        }
    }
    found
}

fn earlier_keys(app: &Oryxis) -> usize {
    app.vaults.cur().store.as_ref().unwrap().earlier_files_keys().unwrap().len()
}

fn change_password(app: &mut Oryxis, password: &str) {
    app.vaults.cur_mut().vault_ui.pending_kdf_pw = Some(password.into());
    let done = VaultMessage::VaultKdfCalibrated(VaultPwOp::Change, oryxis_vault::KdfParams::DEFAULT);
    let task = app.update(Message::Vault(done));
    let task = converted(app, task);
    assert_eq!(state(app), VaultState::Unlocked, "{:?}", app.vaults.cur().vault_ui.error);
    finish(app, task);
}

/// Hand the app what `task` says about its own files. The rest (fetches,
/// timers) has no end.
fn finish(app: &mut Oryxis, task: Task<Message>) {
    settled();
    for message in yields(task) {
        let _ = app.update(message);
    }
}

fn unlock_with(app: &mut Oryxis, password: &str) {
    vault(app, VaultMessage::VaultPasswordChanged(password.to_string().into()));
    let task = app.update(Message::Vault(VaultMessage::VaultUnlock));
    assert_eq!(state(app), VaultState::Unlocked, "{:?}", app.vaults.cur().vault_ui.error);
    finish(app, task);
}

#[test]
fn a_waiting_download_survives_every_change_of_the_password() {
    own_process("waiting::a_waiting_download_survives_every_change_of_the_password", |_| {
        let (mut app, _) = Oryxis::boot();
        vault(&mut app, VaultMessage::VaultSkipPassword);
        let id = app.vaults.current_id();
        park(id);

        let task = set_password(&mut app, VaultPwOp::SetUser);
        assert!(!is_back(id) || !settle(Duration::ZERO) || sealed(id) == 1, "in the clear while the file is encrypted");
        let task = converted(&mut app, task);
        finish(&mut app, task);
        assert!(is_back(id), "a first password");
        assert_eq!(earlier_keys(&app), 0, "nothing needs the old key any more");

        change_password(&mut app, NEW);
        assert!(is_back(id), "another password");
        assert_eq!(earlier_keys(&app), 0);
        vault(&mut app, VaultMessage::LockVault);
        assert_eq!(sealed(id), 1);
        unlock_with(&mut app, NEW);
        assert!(is_back(id));

        vault(&mut app, VaultMessage::ToggleVaultPassword);
        vault(&mut app, VaultMessage::VaultCurrentPasswordChanged(NEW.to_string().into()));
        let task = app.update(Message::Vault(VaultMessage::ConfirmRemoveVaultPassword));
        let task = converted(&mut app, task);
        finish(&mut app, task);
        assert!(!app.vaults.cur().vault_ui.has_user_password);
        assert!(is_back(id), "no password");
    });
}

/// Something keeps the download from coming back right after the change: its
/// key stays until it does.
#[test]
fn the_key_before_a_password_change_stays_while_a_file_needs_it() {
    own_process("waiting::the_key_before_a_password_change_stays_while_a_file_needs_it", |_| {
        let (mut app, _) = unlocked_app();
        let id = app.vaults.current_id();
        park(id);
        vault(&mut app, VaultMessage::LockVault);
        assert_eq!(sealed(id), 1);
        // A transfer of another window is in the folder from here on.
        let claim = std::fs::File::options().write(true).open(folder(id).join(".lock")).unwrap();
        claim.lock_shared().unwrap();
        unlock_with(&mut app, PASSWORD);
        change_password(&mut app, NEW);
        assert_eq!((sealed(id), earlier_keys(&app)), (1, 1), "the only key to it is gone");
        for _ in 0..2 {
            vault(&mut app, VaultMessage::LockVault);
            unlock_with(&mut app, NEW);
            assert_eq!(earlier_keys(&app), 1);
        }
        drop(claim);
        vault(&mut app, VaultMessage::LockVault);
        unlock_with(&mut app, NEW);
        assert!(is_back(id));
        assert_eq!(earlier_keys(&app), 0);
    });
}

#[test]
fn a_waiting_download_belongs_to_the_vault_of_its_tab() {
    own_process("waiting::a_waiting_download_belongs_to_the_vault_of_its_tab", |home| {
        let (mut app, _) = unlocked_app();
        let first = app.vaults.current_id();
        let second = second_vault(&mut app, home);
        let (pane, _session, _peer) = open_tab(&mut app, "db-01", Some(second));
        let staging = app.staging_for_pane(pane).unwrap();
        assert_eq!(staging, folder(second), "received for the vault in the window instead");
        park_in(&staging, FILE);

        vault(&mut app, VaultMessage::LockVault);
        assert_eq!((sealed(first), sealed(second)), (0, 0));
        assert!(is_back(second), "its vault is open");
        on_vault(&mut app, second, VaultMessage::LockVault);
        assert_eq!((sealed(first), sealed(second)), (0, 1));
        assert!(plain(home).is_empty());

        // The other vault goes, and takes nothing along.
        vault(&mut app, VaultMessage::VaultDestroyInputChanged("DESTROY".into()));
        vault(&mut app, VaultMessage::VaultDestroy);
        assert_eq!(state(&app), VaultState::NeedSetup);
        assert_eq!(sealed(second), 1);
        on_vault(&mut app, second, VaultMessage::VaultPasswordChanged(PASSWORD.to_string().into()));
        on_vault(&mut app, second, VaultMessage::VaultUnlock);
        settled();
        assert!(is_back(second));
    });
}

/// A version with one folder for every vault left a download: a start seals
/// it for each vault it may be of, and the first to open has it.
#[test]
fn a_download_of_no_known_vault_is_neither_lost_nor_left_open() {
    own_process("waiting::a_download_of_no_known_vault_is_neither_lost_nor_left_open", |home| {
        let (mut app, _) = unlocked_app();
        let first = app.vaults.current_id();
        let second = second_vault(&mut app, home);
        on_vault(&mut app, second, VaultMessage::LockVault);
        vault(&mut app, VaultMessage::LockVault);
        settled();
        drop(app);
        park_in(&staging_root().unwrap(), FILE);
        // One of a vault that is not in the list any more.
        park_in(&folder(Uuid::new_v4()), FILE);

        let (mut app, _) = Oryxis::boot();
        assert_eq!((sealed(first), sealed(second)), (2, 2));
        assert!(plain(home).is_empty(), "{:?}", plain(home));
        unlock_with(&mut app, PASSWORD);
        assert!(is_back(first) && folder(first).join("report (2).csv").exists());
        assert_eq!((sealed(first), sealed(second)), (0, 0));

        // With no vault a start could seal them for, the one that opens
        // offers them.
        std::fs::remove_dir_all(folder(first)).unwrap();
        crate::edit_copies::leave_seal_key(first, None);
        vault(&mut app, VaultMessage::LockVault);
        settled();
        drop(app);
        park_in(&staging_root().unwrap(), FILE);
        let (mut app, _) = Oryxis::boot();
        settled();
        unlock_with(&mut app, PASSWORD);
        assert!(is_back(first));
        let offer = app.error_dialog.as_ref().expect("the user hears of it");
        assert_eq!(offer.title, crate::i18n::t("zmodem_orphans_title"));
    });
}

/// What a kill leaves of a download that was being brought back is plain.
#[test]
fn half_opened_downloads_go_at_the_start_the_lock_and_the_exit() {
    own_process("waiting::half_opened_downloads_go_at_the_start_the_lock_and_the_exit", |home| {
        let (mut app, _) = unlocked_app();
        let id = app.vaults.current_id();
        let half = sealed_folder(id).join(format!("{}.opening", Uuid::new_v4()));
        let leave = || park_in_file(&half);
        leave();
        vault(&mut app, VaultMessage::LockVault);
        settled();
        assert!(!half.exists(), "at the lock");
        leave();
        crate::lock_outside::on_exit(&app);
        assert!(!half.exists(), "at the exit");
        leave();
        // Another process is just writing it.
        std::fs::create_dir_all(folder(id)).unwrap();
        let writer = std::fs::File::create(folder(id).join(".lock")).unwrap();
        writer.lock().unwrap();
        crate::lock_outside::on_exit(&app);
        assert!(half.exists(), "taken from under the unlock that writes it");
        drop(writer);
        // A transfer that runs is none of its business.
        let transfer = std::fs::File::options().write(true).open(folder(id).join(".lock")).unwrap();
        transfer.lock_shared().unwrap();
        crate::lock_outside::on_boot_sweep(id, false);
        settled();
        assert!(!half.exists(), "at the start");
        assert!(plain(home).is_empty());
    });
}

fn park_in_file(path: &Path) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, FILE).unwrap();
}

/// Lock, then quit at once: the exit waits for what the lock started, and
/// tries again for a vault that was locked while a transfer had its folder.
#[test]
fn the_exit_waits_for_downloads_being_sealed() {
    own_process("waiting::the_exit_waits_for_downloads_being_sealed", |home| {
        let (mut app, _) = unlocked_app();
        let id = app.vaults.current_id();
        park_in(&folder(id), &FILE.repeat((8 << 20) / FILE.len()));
        vault(&mut app, VaultMessage::LockVault);
        crate::lock_outside::on_exit(&app);
        assert!(plain(home).is_empty(), "left in the clear");
        assert!(settle(Duration::ZERO));
        assert_eq!(sealed(id), 1);

        std::fs::remove_dir_all(sealed_folder(id)).unwrap();
        unlock_with(&mut app, PASSWORD);
        park(id);
        let transfer = std::fs::File::options().write(true).open(folder(id).join(".lock")).unwrap();
        transfer.lock_shared().unwrap();
        vault(&mut app, VaultMessage::LockVault);
        settled();
        assert!(is_back(id), "or this proves nothing");
        drop(transfer);
        crate::lock_outside::on_exit(&app);
        assert!(plain(home).is_empty());
        assert_eq!(sealed(id), 1);
    });
}

/// A managed kubeconfig of the acting vault, with its account.
fn kubeconfig(app: &mut Oryxis, cluster: &str) -> std::path::PathBuf {
    use oryxis_core::models::CloudProfile;
    let file = crate::kubeconfig_file::path_for("ack", Uuid::new_v4(), cluster).unwrap();
    crate::kubeconfig_file::write_secret_file(&file, "token: zqxMARK\n").unwrap();
    let mut account = CloudProfile::new(cluster, "k8s");
    account.config = serde_json::json!({ "kubeconfig": file.display().to_string() }).to_string();
    app.vaults.cur().store.as_ref().unwrap().save_cloud_profile(&account, None).unwrap();
    app.load_data_from_vault();
    file
}

fn sealed_kubeconfigs(vault: Uuid) -> usize {
    let all = crate::edit_copies::sealed_in(&crate::kubeconfig_file::dir().unwrap());
    all.iter().filter(|p| p.file_name().unwrap().to_str().unwrap().starts_with(&vault.to_string())).count()
}

fn kept_edits(vault: Uuid) -> usize {
    std::fs::read_dir(edits_of(std::process::id()).join("kept-edits").join(vault.to_string())).into_iter().flatten().count()
}

/// The files a deleted vault had sealed open for nobody any more, and would
/// be told of at every start.
#[test]
fn a_destroyed_vault_takes_its_own_sealed_files_along() {
    own_process("waiting::a_destroyed_vault_takes_its_own_sealed_files_along", |home| {
        let (mut app, _) = unlocked_app();
        let first = app.vaults.current_id();
        let second = second_vault(&mut app, home);
        for id in [first, second] {
            park(id);
            app.vaults.act_on(id);
            unsent_edit_of(&app);
            kubeconfig(&mut app, &format!("c-{}", &id.to_string()[..8]));
            app.vaults.act_back(first);
            on_vault(&mut app, id, VaultMessage::LockVault);
        }
        let left = |id| (sealed(id), sealed_kubeconfigs(id), kept_edits(id));
        // The edit, and the key a start seals with.
        assert_eq!((left(first), left(second)), ((1, 1, 2), (1, 1, 2)));
        vault(&mut app, VaultMessage::VaultDestroyInputChanged("DESTROY".into()));
        vault(&mut app, VaultMessage::VaultDestroy);
        assert_eq!(state(&app), VaultState::NeedSetup, "{:?}", app.vaults.cur().vault_ui.error);
        assert_eq!((left(first), left(second)), ((0, 0, 0), (1, 1, 2)));

        vault(&mut app, VaultMessage::VaultSkipPassword);
        // Deleted from the list instead, which takes an open one.
        on_vault(&mut app, second, VaultMessage::VaultPasswordChanged(PASSWORD.to_string().into()));
        on_vault(&mut app, second, VaultMessage::VaultUnlock);
        settled();
        assert!(is_back(second));
        for message in [
            MultiVaultMessage::ShowDeleteVault(second),
            MultiVaultMessage::VaultDialogNameChanged(app.vault_name(second)),
            MultiVaultMessage::VaultDialogSubmit,
        ] {
            let _ = app.update(Message::MultiVault(message));
        }
        assert!(app.vaults.all().all(|v| v.id != second));
        assert_eq!(left(second), (0, 0, 0));
        assert!(plain(home).is_empty(), "{:?}", plain(home));
    });
}

fn unsent_edit_of(app: &Oryxis) {
    let path = crate::edit_copies::place("nginx.conf");
    crate::edit_copies::begin(app.vaults.current_id(), &path, "nginx.conf").unwrap();
    std::fs::write(&path, b"downloaded").unwrap();
    crate::edit_copies::uploaded(&path, std::fs::metadata(&path).unwrap().modified().unwrap());
    std::thread::sleep(Duration::from_millis(50));
    std::fs::write(&path, b"zqxMARK hours of work").unwrap();
}

/// "Remove from list", then "Open existing vault…" on the same file, which
/// was moved meanwhile: it has another id, and its files all the same.
#[test]
fn a_vault_opened_again_after_its_removal_has_its_files_back() {
    own_process("waiting::a_vault_opened_again_after_its_removal_has_its_files_back", |home| {
        let (mut app, _) = unlocked_app();
        let first = app.vaults.current_id();
        let multi = |app: &mut Oryxis, message| {
            let task = app.update(Message::MultiVault(message));
            finish(app, task);
        };
        let remove = |app: &mut Oryxis, id| {
            multi(app, MultiVaultMessage::RemoveVaultFromListConfirmed(id));
            settled();
            assert!(app.vaults.all().all(|v| v.id != id));
        };
        let open = |app: &mut Oryxis, file: &Path| {
            multi(app, MultiVaultMessage::ExistingVaultPicked(Some(file.to_path_buf())));
            assert_ne!(app.vaults.current_id(), first);
            app.vaults.current_id()
        };
        let fill = |app: &mut Oryxis, id, cluster| {
            assert_eq!(plain(home).len(), 0, "{:?}", plain(home));
            park(id);
            unsent_edit_of(app);
            kubeconfig(app, cluster)
        };
        let all_back = |app: &Oryxis, id, config: &Path| {
            assert!(is_back(id), "the download");
            assert_eq!(crate::edit_copies::unsent_names(id), ["nginx.conf"], "the edit");
            assert!(config.exists(), "the kubeconfig");
            assert_eq!(plain(home).len(), 3, "{:?}", plain(home));
            assert!(app.error_dialog.is_some(), "the user hears of it");
        };
        let drop_plain = |id, config: &Path| {
            std::fs::remove_dir_all(folder(id)).unwrap();
            std::fs::remove_file(config).unwrap();
            let to = tempfile::tempdir().unwrap();
            assert_eq!(crate::edit_copies::save_unsent(id, to.path()).unwrap(), 1);
        };

        // With a password.
        let second = second_vault(&mut app, home);
        app.vaults.act_on(second);
        let config = fill(&mut app, second, "c-sealed");
        app.vaults.act_back(first);
        remove(&mut app, second);
        assert!(plain(home).is_empty(), "{:?}", plain(home));
        std::fs::rename(home.join("second"), home.join("moved")).unwrap();
        let again = open(&mut app, &home.join("moved").join("vault.db"));
        assert_ne!(again, second);
        assert_eq!(state(&app), VaultState::Locked);
        // Another vault that opens first gets none of it.
        on_vault(&mut app, first, VaultMessage::LockVault);
        on_vault(&mut app, first, VaultMessage::VaultPasswordChanged(PASSWORD.to_string().into()));
        on_vault(&mut app, first, VaultMessage::VaultUnlock);
        settled();
        assert!(plain(home).is_empty(), "{:?}", plain(home));
        unlock_with(&mut app, PASSWORD);
        all_back(&app, again, &config);
        app.error_dialog = None;
        drop_plain(again, &config);
        remove(&mut app, again);

        // Without one: nothing is sealed, and what lies there is offered.
        let file = home.join("third").join("vault.db");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        VaultStore::open(&file).unwrap().create_without_password().unwrap();
        let third = open(&mut app, &file);
        assert_eq!(state(&app), VaultState::Unlocked);
        let config = fill(&mut app, third, "c-plain");
        remove(&mut app, third);
        let again = open(&mut app, &file);
        assert_ne!(again, third);
        all_back(&app, again, &config);
    });
}

/// The app dies when the file is decrypted and before it hears of it: the key
/// that sealed for the password is still there.
#[test]
fn a_password_removal_cut_short_leaves_the_download_at_hand() {
    own_process("waiting::a_password_removal_cut_short_leaves_the_download_at_hand", |home| {
        let (mut app, _) = unlocked_app();
        let id = app.vaults.current_id();
        park(id);
        unsent_edit_of(&app);
        vault(&mut app, VaultMessage::ToggleVaultPassword);
        vault(&mut app, VaultMessage::VaultCurrentPasswordChanged(PASSWORD.to_string().into()));
        let task = app.update(Message::Vault(VaultMessage::ConfirmRemoveVaultPassword));
        let _ = conversion(task);
        assert_eq!(sealed(id), 1);
        assert!(plain(home).is_empty(), "{:?}", plain(home));
        assert!(crate::edit_copies::seal_key_left(id).is_some(), "or this proves nothing");
        drop(app);

        let (app, _) = Oryxis::boot();
        assert_eq!(state(&app), VaultState::Unlocked);
        assert_eq!(sealed(id), 0);
        assert!(is_back(id));
        assert_eq!(plain(home).len(), 2, "{:?}", plain(home));
        assert!(crate::edit_copies::seal_key_left(id).is_none());
    });
}

/// The same with a first password: the next start stands before a locked
/// vault.
#[test]
fn a_first_password_cut_short_leaves_nothing_readable() {
    own_process("waiting::a_first_password_cut_short_leaves_nothing_readable", |home| {
        let (mut app, _) = Oryxis::boot();
        vault(&mut app, VaultMessage::VaultSkipPassword);
        let id = app.vaults.current_id();
        park(id);
        unsent_edit_of(&app);
        let config = kubeconfig(&mut app, "c-first");
        assert_eq!(plain(home).len(), 3);
        let task = set_password(&mut app, VaultPwOp::SetUser);
        settled();
        assert!(plain(home).is_empty(), "{:?}", plain(home));
        let _ = conversion(task);
        drop(app);

        let (mut app, _) = Oryxis::boot();
        assert_eq!(state(&app), VaultState::Locked);
        settled();
        assert!(plain(home).is_empty(), "{:?}", plain(home));
        unlock_with(&mut app, PASSWORD);
        assert!(is_back(id) && config.exists());
        assert_eq!(plain(home).len(), 3, "{:?}", plain(home));
    });
}

/// An earlier version left a download of any vault. One without a password
/// may be its owner too, and has it when the vault of the start is destroyed.
#[test]
fn a_download_of_no_known_vault_outlives_the_vault_of_the_start() {
    own_process("waiting::a_download_of_no_known_vault_outlives_the_vault_of_the_start", |home| {
        let (mut app, _) = unlocked_app();
        let first = app.vaults.current_id();
        let file = home.join("open").join("vault.db");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        VaultStore::open(&file).unwrap().create_without_password().unwrap();
        let (entry, _) = oryxis_vault::device::installed().unwrap().register_existing(&file, "Open").unwrap();
        vault(&mut app, VaultMessage::LockVault);
        settled();
        drop(app);
        park_in(&staging_root().unwrap(), FILE);

        let (mut app, _) = Oryxis::boot();
        assert_eq!((app.vaults.current_id(), state(&app)), (first, VaultState::Locked));
        assert_eq!((sealed(first), sealed(entry.id)), (1, 1));
        assert!(plain(home).is_empty(), "{:?}", plain(home));
        vault(&mut app, VaultMessage::VaultDestroyInputChanged("DESTROY".into()));
        vault(&mut app, VaultMessage::VaultDestroy);
        assert_eq!((sealed(first), sealed(entry.id)), (0, 1));
        let task = app.update(Message::MultiVault(MultiVaultMessage::SwitchToVault(entry.id)));
        finish(&mut app, task);
        assert_eq!((app.vaults.current_id(), state(&app)), (entry.id, VaultState::Unlocked));
        assert!(is_back(entry.id));
        let offer = app.error_dialog.as_ref().expect("the user hears of it");
        assert_eq!(offer.title, crate::i18n::t("zmodem_orphans_title"));
    });
}

/// A download with its folder dialog up, on the relay the app runs.
struct Asked {
    driver: Option<tokio::sync::mpsc::UnboundedSender<oryxis_zmodem::Progress>>,
    dialog: tokio::sync::oneshot::Sender<Option<std::path::PathBuf>>,
    events: tokio::sync::mpsc::UnboundedReceiver<DeliveryEvent>,
    relay: tokio::task::JoinHandle<()>,
}

impl Asked {
    fn start(vault: Uuid) -> Self {
        let staging = folder(vault);
        std::fs::create_dir_all(&staging).unwrap();
        let runtime = tokio::runtime::Handle::current();
        let claim = runtime.block_on(StagingClaim::shared(staging.clone())).unwrap();
        let (driver, progress) = tokio::sync::mpsc::unbounded_channel();
        let (dialog, picked) = tokio::sync::oneshot::channel();
        let (events_tx, events) = tokio::sync::mpsc::unbounded_channel();
        let answer = Box::pin(async move { picked.await.unwrap_or(None) });
        let placement = Placement::Staged { staging, answer, claim };
        let wire = tokio::sync::mpsc::unbounded_channel().0;
        let relay = runtime.spawn(relay(progress, placement, Default::default(), wire, events_tx));
        Self { driver: Some(driver), dialog, events, relay }
    }

    /// The driver finished `report.csv`, and the relay knows.
    fn received(&mut self, vault: Uuid) {
        park(vault);
        let path = Some(folder(vault).join("report.csv"));
        let done = oryxis_zmodem::Progress::FileDone { name: "report.csv".into(), path };
        self.driver.as_ref().unwrap().send(done).unwrap();
        assert!(matches!(self.next(), Some(DeliveryEvent::Progress(_))));
    }

    /// The transfer is over, but for the folder.
    fn ended(&mut self) {
        self.driver = None;
        // The relay hears of it on its own thread.
        std::thread::sleep(Duration::from_millis(200));
    }

    fn next(&mut self) -> Option<DeliveryEvent> {
        let next = async { tokio::time::timeout(Duration::from_secs(10), self.events.recv()).await.unwrap() };
        tokio::runtime::Handle::current().block_on(next)
    }

    /// Answer the dialog, and say what the relay had to report until its end.
    fn answer(mut self, dir: Option<&Path>) -> Vec<DeliveryEvent> {
        self.dialog.send(dir.map(Path::to_path_buf)).unwrap();
        tokio::runtime::Handle::current().block_on(self.relay).unwrap();
        std::iter::from_fn(|| self.events.try_recv().ok()).collect()
    }
}

/// `sz`, walk away, and the lock comes with the folder dialog still up.
#[test]
fn a_download_whose_dialog_is_up_is_sealed_by_the_lock() {
    own_process("waiting::a_download_whose_dialog_is_up_is_sealed_by_the_lock", |home| {
        let (mut app, _) = unlocked_app();
        let id = app.vaults.current_id();
        let to = home.join("picked");
        for lock in [VaultMessage::SoftLockVault, VaultMessage::LockVault] {
            for dir in [Some(to.as_path()), None] {
                let mut asked = Asked::start(id);
                asked.received(id);
                asked.ended();
                vault(&mut app, lock.clone());
                assert_eq!(sealed(id), 1);
                assert!(plain(home).is_empty(), "{:?}", plain(home));
                // Answered behind the lock screen: not a file moves.
                let said = asked.answer(dir);
                assert_eq!(said.len(), usize::from(dir.is_some()), "{said:?}");
                assert!(said.iter().all(|e| matches!(e, DeliveryEvent::PutAway)), "{said:?}");
                assert!(!to.exists() && sealed(id) == 1);

                app.error_dialog = None;
                unlock_with(&mut app, PASSWORD);
                assert!(is_back(id));
                let offer = app.error_dialog.as_ref().expect("offered again");
                assert_eq!(offer.title, crate::i18n::t("zmodem_orphans_title"));
                std::fs::remove_file(folder(id).join("report.csv")).unwrap();
            }
        }

        // Answered after the unlock, for a file that is on offer by now.
        let mut asked = Asked::start(id);
        asked.received(id);
        asked.ended();
        vault(&mut app, VaultMessage::SoftLockVault);
        unlock_with(&mut app, PASSWORD);
        assert!(is_back(id));
        assert!(asked.answer(None).is_empty());
        assert!(is_back(id), "a late no deleted what the unlock offered");

        // The exit seals it like the lock.
        let mut asked = Asked::start(id);
        asked.received(id);
        asked.ended();
        crate::lock_outside::on_exit(&app);
        assert!(plain(home).is_empty(), "{:?}", plain(home));
        drop(asked);
    });
}

/// A transfer that still runs keeps its folder through the lock. What it
/// leaves is sealed when it ends.
#[test]
fn a_download_that_ends_behind_the_lock_is_sealed_then() {
    own_process("waiting::a_download_that_ends_behind_the_lock_is_sealed_then", |home| {
        let (mut app, _) = unlocked_app();
        let id = app.vaults.current_id();
        let part = folder(id).join(format!("rest.bin{}", oryxis_zmodem::PART_SUFFIX));
        // With the dialog still up, and with an answer it had before.
        for answered in [false, true] {
            let mut asked = Asked::start(id);
            asked.received(id);
            park_in_file(&part);
            vault(&mut app, VaultMessage::SoftLockVault);
            settled();
            assert!(is_back(id), "taken from under the transfer");
            let kept = if answered {
                let Asked { driver, dialog, relay, events } = asked;
                dialog.send(Some(home.join("picked"))).unwrap();
                drop(driver);
                tokio::runtime::Handle::current().block_on(relay).unwrap();
                drop(events);
                assert_eq!(std::fs::read(home.join("picked").join("report.csv")).unwrap(), FILE);
                std::fs::remove_dir_all(home.join("picked")).unwrap();
                1
            } else {
                asked.ended();
                2
            };
            assert_eq!(sealed(id), kept);
            assert!(plain(home).is_empty(), "{:?}", plain(home));
            unlock_with(&mut app, PASSWORD);
            assert!(part.exists());
            std::fs::remove_dir_all(folder(id)).unwrap();
        }
    });
}

/// The look through the folder after an unlock holds it for a moment. A lock
/// in that moment is made good by the look itself.
#[test]
fn a_lock_during_the_scan_of_the_folder_is_made_good() {
    own_process("waiting::a_lock_during_the_scan_of_the_folder_is_made_good", |home| {
        let (mut app, _) = unlocked_app();
        let id = app.vaults.current_id();
        park(id);
        let scan = StagingClaim::try_exclusive(&folder(id)).unwrap().unwrap();
        vault(&mut app, VaultMessage::LockVault);
        settled();
        assert!(is_back(id), "or this proves nothing");
        drop(scan);
        let runtime = tokio::runtime::Handle::current();
        let _ = runtime.block_on(scan_staging(&folder(id), Duration::from_secs(60)));
        assert_eq!(sealed(id), 1);
        assert!(plain(home).is_empty(), "{:?}", plain(home));
        // And one of an open vault is left alone.
        unlock_with(&mut app, PASSWORD);
        let _ = runtime.block_on(scan_staging(&folder(id), Duration::from_secs(60)));
        assert_eq!(sealed(id), 0);
        assert!(is_back(id));
    });
}

/// Whether `task` ends the app.
fn exits(task: Task<Message>) -> bool {
    let Some(mut stream) = iced_runtime::task::into_stream(task) else {
        return false;
    };
    tokio::runtime::Handle::current().block_on(async {
        while let Ok(Some(action)) = tokio::time::timeout(Duration::from_secs(10), stream.next()).await {
            if matches!(action, iced_runtime::Action::Exit) {
                return true;
            }
        }
        false
    })
}

/// The app with an open vault and one of each plain file it may have.
fn app_with_plain_files(home: &Path) -> Oryxis {
    let (mut app, _) = unlocked_app();
    let id = app.vaults.current_id();
    park(id);
    kubeconfig(&mut app, "c-exit");
    unsent_edit(&app);
    assert_eq!(plain(home).len(), 3, "{:?}", plain(home));
    app
}

/// Every way out with an open vault, as the window and the tray ask for it.
#[test]
fn a_quit_with_an_open_vault_leaves_nothing_readable() {
    own_process("waiting::a_quit_with_an_open_vault_leaves_nothing_readable", |home| {
        let mut app = app_with_plain_files(home);
        let id = app.vaults.current_id();
        app.device_prefs.close_to_tray = false;
        for quit in [
            Message::Tabs(TabsMessage::WindowClose),
            Message::Tabs(TabsMessage::ConfirmCloseWindow { whole_app: true }),
            Message::Tray(TrayMessage::Quit),
            Message::Tray(TrayMessage::ConfirmQuit),
        ] {
            let said = format!("{quit:?}");
            let task = app.update(quit);
            assert!(plain(home).is_empty(), "{said}: {:?}", plain(home));
            assert!(exits(task), "{said} did not end the app");
            // The next one needs them back.
            vault(&mut app, VaultMessage::LockVault);
            unlock_with(&mut app, PASSWORD);
            assert!(is_back(id));
            assert_eq!(plain(home).len(), 3, "{said}: {:?}", plain(home));
        }
    });
}

/// The restart leaves through `process::exit`. The program it starts here is
/// this test binary, which does not know the flag and ends.
#[test]
fn a_restart_with_an_open_vault_leaves_nothing_readable() {
    const STAGE: &str = "ORYXIS_LOCK_TEST_RESTART";
    if std::env::var_os(STAGE).is_some() {
        own_process("", |home| {
            let mut app = app_with_plain_files(home);
            app.relaunch_self();
            println!("still here");
        });
        return;
    }
    let home = tempfile::tempdir().unwrap();
    let child = run_child("waiting::a_restart_with_an_open_vault_leaves_nothing_readable", home.path(), &[STAGE]);
    assert!(child.ok && !child.said.contains("still here"), "{}", child.said);
    let left = plain_in(home.path(), child.edits.clone());
    assert!(left.is_empty(), "{left:?}");
    let kinds = |ext: &str| {
        let (mut n, mut dirs) = (0, vec![home.path().to_path_buf()]);
        while let Some(dir) = dirs.pop() {
            for path in std::fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.path()) {
                n += usize::from(path.extension().is_some_and(|e| e == ext));
                dirs.extend(path.is_dir().then_some(path));
            }
        }
        n
    };
    // The download and the kubeconfig; a test keeps its edits elsewhere.
    assert_eq!(kinds("sealed"), 2, "or there was nothing to take away");
}

/// Every door goes through the one function that cleans up. A new one that
/// does not is what this finds.
#[test]
fn the_app_ends_in_two_places_only() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let (mut found, mut dirs) = (Vec::new(), vec![root.clone()]);
    while let Some(dir) = dirs.pop() {
        for path in std::fs::read_dir(dir).unwrap().map(|e| e.unwrap().path()) {
            let name = path.strip_prefix(&root).unwrap().to_string_lossy().replace('\\', "/");
            // Neither runs the app of a user; nor do the first lines of
            // `main` or the update's helper, which have no vault open.
            if name.starts_with("harness") || name.starts_with("lock_tests") {
                continue;
            }
            if path.is_dir() {
                dirs.push(path);
                continue;
            }
            let text = std::fs::read_to_string(&path).unwrap_or_default();
            let code = text.lines().map(str::trim).filter(|l| !l.starts_with("//"));
            let ends = code.filter(|l| l.contains("iced::exit()") || l.contains("process::exit(")).count();
            if ends > 0 {
                found.push((name, ends));
            }
        }
    }
    found.sort();
    let expected =
        [("boot/persist.rs", 1), ("main.rs", 2), ("shortcuts/process.rs", 1), ("update_helper.rs", 2)];
    assert_eq!(found, expected.map(|(name, n)| (name.to_string(), n)));
}
