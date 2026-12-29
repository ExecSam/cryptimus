//! `store::sealed` and `store::keyfile`: what is on disk at each stage,
//! and what is left when a conversion stops half way.

use std::cell::Cell;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::*;
use crate::device::{self, DeviceStore, VaultFileKind};
use crate::store::keyfile::sibling;
use crate::store::rebuild::rebuild_vault;

/// Fast on purpose: these tests are about files.
const CHEAP: KdfParams = KdfParams::DEFAULT;
const PW: &str = "an old password";
const MARK: &str = "MARKER-host-name";
/// Steps before the rename (a stop there leaves the vault as it was) and
/// after it (a stop there leaves the converted vault).
const SEAL_BEFORE: [&str; 6] = ["exclusive", "copy", "compare", "durable copy", "key file", "close"];
const SEAL_AFTER: [&str; 2] = ["rename", "reopen"];
const UNSEAL_BEFORE: [&str; 5] = ["exclusive", "copy", "compare", "durable copy", "close"];

thread_local! {
    static FAIL_AT: Cell<Option<&'static str>> = const { Cell::new(None) };
}

/// Called by a conversion between its steps.
pub(in crate::store) fn step(name: &'static str) -> Result<(), VaultError> {
    if FAIL_AT.get() == Some(name) {
        return Err(VaultError::Io(std::io::Error::other(format!("injected at {name}"))));
    }
    if std::env::var("OXV_HOLD_AT").is_ok_and(|at| at == name) {
        std::fs::write(std::env::var("OXV_REACHED").unwrap(), name).unwrap();
        std::thread::sleep(std::time::Duration::from_secs(120));
    }
    Ok(())
}

fn failing_at<T>(name: &'static str, f: impl FnOnce() -> T) -> T {
    FAIL_AT.set(Some(name));
    let out = f();
    FAIL_AT.set(None);
    out
}

struct Filled {
    host: Connection,
    log: Uuid,
    chat: Uuid,
}

/// Rows in most tables, the marker in each kind of place text can be.
fn fill(v: &VaultStore) -> Filled {
    let group = Group::new(format!("{MARK} folder"));
    v.save_group(&group).unwrap();
    let mut host = Connection::new(MARK, "MARKER.example.com");
    host.group_id = Some(group.id);
    v.save_connection(&host, Some("a host password")).unwrap();
    v.save_key(&SshKey::new(MARK, KeyAlgorithm::Ed25519), Some("PEM")).unwrap();
    v.save_identity(&Identity::new(MARK), Some("identity password")).unwrap();
    v.set_ai_api_key("api key").unwrap();
    v.set_setting("app_theme", "Nord").unwrap();
    v.record_command(&host.id, "MARKER command").unwrap();

    // Two of each, interleaved, one deleted: the ids left have gaps.
    let (log, gone) = (Uuid::new_v4(), Uuid::new_v4());
    for id in [&log, &gone] {
        v.create_session_log(id, &host.id, MARK).unwrap();
    }
    for i in 0..50 {
        v.append_session_data(&gone, b"dropped", Some(i), false).unwrap();
        v.append_session_data(&log, format!("line {i}\n").as_bytes(), Some(i), false).unwrap();
    }
    v.delete_session_log(&gone).unwrap();
    let (chat, gone) = (Uuid::new_v4(), Uuid::new_v4());
    for id in [&chat, &gone] {
        v.upsert_chat_conversation(id, Some(&host.id), None, MARK, "provider", "model").unwrap();
    }
    for i in 0..20 {
        v.append_chat_message(&gone, "user", "dropped", None).unwrap();
        v.append_chat_message(&chat, "user", &format!("turn {i}"), None).unwrap();
    }
    v.delete_chat_conversation(&gone).unwrap();
    Filled { host, log, chat }
}

fn assert_filled(v: &VaultStore, f: &Filled) {
    let hosts = v.list_connections().unwrap();
    assert_eq!(hosts.len(), 1);
    assert_eq!((hosts[0].id, hosts[0].label.as_str()), (f.host.id, MARK));
    assert_eq!(v.get_connection_password(&f.host.id).unwrap().as_deref(), Some("a host password"));
    assert_eq!(v.get_ai_api_key().unwrap().as_deref(), Some("api key"));
    assert_eq!(v.get_setting("app_theme").unwrap().as_deref(), Some("Nord"));
    assert_eq!(v.list_command_history(&f.host.id).unwrap().len(), 1);
    let lines: String = (0..50).map(|i| format!("line {i}\n")).collect();
    assert_eq!(v.get_session_data(&f.log).unwrap().as_deref(), Some(lines.as_bytes()), "in order");
    let turns: Vec<String> = v.chat_messages(&f.chat).unwrap().into_iter().map(|m| m.content).collect();
    assert_eq!(turns, (0..20).map(|i| format!("turn {i}")).collect::<Vec<_>>(), "in order");
}

/// The files in `dir` that hold readable vault content: the marker, or a
/// plain SQLite header. `-shm` (page numbers, and locked on Windows) is
/// left out.
fn readable_files(dir: &Path) -> Vec<String> {
    let mut hits = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.ends_with("-shm") {
            continue;
        }
        let bytes = std::fs::read(entry.path()).unwrap();
        let has = |needle: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);
        if has(b"MARKER") || has(b"SQLite format 3") || has(b"CREATE TABLE") {
            hits.push(name);
        }
    }
    hits.sort();
    hits
}

fn open_with(path: &Path, password: &str) -> VaultStore {
    let mut v = VaultStore::open(path).unwrap();
    v.unlock(password).unwrap();
    v
}

fn exists(path: &Path, suffix: &str) -> bool {
    sibling(path, suffix).exists()
}

// ── What is on disk ──

#[test]
fn nothing_readable_is_on_disk_at_any_stage_of_a_sealed_vault() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let mut v = old_password_vault(&path, PW);
    let f = fill(&v);
    let plain = readable_files(dir.path());
    assert!(plain.contains(&"vault.db".to_string()), "the scan sees what is there: {plain:?}");

    let clean = |stage: &str| assert_eq!(readable_files(dir.path()), Vec::<String>::new(), "{stage}");
    assert!(v.needs_sealing());
    v.seal_file(PW, CHEAP).unwrap();
    assert!(v.is_sealed() && !v.needs_sealing() && !v.is_locked());
    clean("sealed, open");
    assert_filled(&v, &f);

    v.save_snippet(&Snippet::new(MARK, "MARKER echo")).unwrap();
    assert!(std::fs::metadata(sibling(&path, "-wal")).unwrap().len() > 0);
    clean("rows in the WAL");
    // Sorting far more than the page cache holds.
    v.db.query_row(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 60000)
         SELECT count(*) FROM (SELECT 'MARKER' || (i * 7919 % 60000) AS s FROM n ORDER BY s LIMIT 60000)",
        [],
        |_| Ok(()),
    )
    .unwrap();
    clean("after a large sort");

    v.lock();
    clean("locked");
    assert_eq!(std::fs::metadata(sibling(&path, "-wal")).map_or(0, |m| m.len()), 0, "the WAL is emptied");
    v.unlock(PW).unwrap();
    v.set_user_password_with_params("another password", CHEAP).unwrap();
    clean("password changed");
    assert_filled(&v, &f);
    drop(v);
    clean("closed");

    let keys = VaultStore::keys_for(&path, "another password").unwrap();
    rebuild_vault(&path, Some(&keys)).unwrap();
    clean("rebuilt, the damaged copy included");
    let mut v = open_with(&path, "another password");
    assert_filled(&v, &f);

    v.remove_user_password().unwrap();
    assert!(!v.is_sealed() && !v.is_locked());
    assert!(readable_files(dir.path()).contains(&"vault.db".to_string()));
    assert!(!exists(&path, ".key") && !exists(&path, ".key.bak"));
    assert_filled(&v, &f);
}

#[test]
fn a_new_vaults_first_password_seals_it_before_anything_is_stored() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a folder #1 100% o'clock").join("vault.db");
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let mut v = VaultStore::open(&path).unwrap();
    assert!(!v.is_initialized().unwrap());
    v.set_master_password(PW).unwrap();
    assert!(v.is_sealed() && v.is_initialized().unwrap() && v.has_user_password().unwrap());
    let f = fill(&v);
    drop(v);
    assert_eq!(readable_files(path.parent().unwrap()), Vec::<String>::new());
    let mut v = VaultStore::open(&path).unwrap();
    assert!(v.is_locked() && v.is_initialized().unwrap());
    assert!(matches!(v.unlock("wrong"), Err(VaultError::InvalidPassword)));
    assert!(matches!(v.list_connections(), Err(VaultError::Locked)));
    v.unlock(PW).unwrap();
    assert_filled(&v, &f);
}

#[test]
fn a_vault_without_a_password_is_sealed_when_it_gets_one() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let mut v = VaultStore::open(&path).unwrap();
    v.create_without_password().unwrap();
    assert!(!v.is_sealed() && !v.needs_sealing());
    let old_key = v.keys().unwrap().field;
    let f = fill(&v);
    assert!(v.set_user_password("").is_err(), "an empty password is not one");
    v.set_user_password_with_params(PW, CHEAP).unwrap();
    assert_eq!(readable_files(dir.path()), Vec::<String>::new());
    assert_filled(&v, &f);
    assert!(v.keys().unwrap().field != old_key, "the key of the empty password opens nothing");
    drop(v);
    assert_filled(&open_with(&path, PW), &f);
}

// ── Migration ──

#[test]
fn migrating_an_old_vault_keeps_every_row() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let mut v = old_password_vault(&path, PW);
    let f = fill(&v);
    let all = |v: &VaultStore| {
        let mut c = sealed::contents(&v.db).unwrap();
        // Its password rows moved to the key file.
        c.remove("vault_meta");
        // The flag's row is written again, so it comes last now.
        c.remove("settings");
        (c, v.list_settings().unwrap())
    };
    let before = all(&v);
    assert!(before.0.len() > 20, "{} tables", before.0.len());

    assert!(matches!(v.seal_file("wrong", CHEAP), Err(VaultError::InvalidPassword)));
    assert!(!v.is_sealed());
    // As the app does it: open, unlock, seal.
    drop(v);
    let mut v = open_with(&path, PW);
    v.seal_file(PW, CHEAP).unwrap();
    assert!(all(&v) == before, "bit for bit, secrets included");
    v.seal_file(PW, CHEAP).expect("a second time is nothing to do");
    drop(v);
    let v = open_with(&path, PW);
    assert!(all(&v) == before);
    assert_filled(&v, &f);
    let left: i64 = v
        .db
        .query_row(
            "SELECT count(*) FROM vault_meta WHERE key IN ('kdf_salt', 'kdf_params', 'password_check')",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(left, 0, "only the key file checks the password");
    for suffix in ["-journal", ".sealing", ".sealing-wal", ".rebuilding"] {
        assert!(!exists(&path, suffix), "{suffix}");
    }
}

/// The oldest format: every field under its own salt, no flag row.
#[test]
fn a_vault_in_the_legacy_format_migrates_twice_in_one_start() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let host = Connection::new("h", "h.example.com");
    {
        let v = VaultStore::open(&path).unwrap();
        v.save_connection(&host, None).unwrap();
        let sealed = |p: &[u8]| encrypt(p, PW.as_bytes()).unwrap();
        v.db.execute("INSERT INTO vault_meta (key, value) VALUES ('password_check', ?1)", [sealed(CHECK_PLAIN)])
            .unwrap();
        v.db.execute("UPDATE connections SET password = ?1", [sealed(b"old secret")]).unwrap();
    }
    let mut v = open_with(&path, PW);
    assert!(v.needs_sealing(), "told by the empty password not opening it");
    v.seal_file(PW, CHEAP).unwrap();
    drop(v);
    let v = open_with(&path, PW);
    assert_eq!(v.get_connection_password(&host.id).unwrap().as_deref(), Some("old secret"));
}

// ── Failures and crashes ──

#[test]
fn a_failure_at_any_step_of_sealing_leaves_a_working_vault() {
    for name in SEAL_BEFORE.into_iter().chain(SEAL_AFTER) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.db");
        let mut v = old_password_vault(&path, PW);
        let f = fill(&v);
        failing_at(name, || v.seal_file(PW, CHEAP)).expect_err(name);
        if SEAL_BEFORE.contains(&name) {
            assert!(!v.is_sealed() && !v.is_locked(), "{name}");
            assert_filled(&v, &f);
            v.set_setting("probe", "written after").unwrap();
            for suffix in [".key", ".key.bak", ".sealing"] {
                assert!(!exists(&path, suffix), "{name}: {suffix} left");
            }
            drop(v);
            let mut v = open_with(&path, PW);
            assert_filled(&v, &f);
            assert_eq!(v.get_setting("probe").unwrap().as_deref(), Some("written after"));
            v.seal_file(PW, CHEAP).unwrap_or_else(|e| panic!("{name}: again: {e}"));
            assert_filled(&v, &f);
            drop(v);
        } else {
            assert!(v.is_sealed(), "{name}");
            v.unlock(PW).unwrap();
            assert_filled(&v, &f);
            drop(v);
        }
        assert_filled(&open_with(&path, PW), &f);
        assert_eq!(readable_files(dir.path()), Vec::<String>::new(), "{name}");
    }
}

#[test]
fn a_failed_first_password_leaves_the_vault_not_set_up() {
    for name in SEAL_BEFORE {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.db");
        let mut v = VaultStore::open(&path).unwrap();
        failing_at(name, || v.set_master_password(PW)).expect_err(name);
        assert!(v.is_locked() && !v.is_initialized().unwrap() && !v.is_sealed(), "{name}");
        v.set_master_password(PW).unwrap();
        assert!(v.is_sealed());
    }
}

#[test]
fn a_failure_while_removing_the_password_keeps_the_vault_sealed() {
    for name in UNSEAL_BEFORE {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.db");
        let mut v = VaultStore::open(&path).unwrap();
        v.set_master_password(PW).unwrap();
        let f = fill(&v);
        failing_at(name, || v.remove_user_password()).expect_err(name);
        assert!(v.is_sealed() && !v.is_locked(), "{name}");
        assert_filled(&v, &f);
        assert_eq!(readable_files(dir.path()), Vec::<String>::new(), "{name}: no plain copy is left");
        drop(v);
        let mut v = open_with(&path, PW);
        v.remove_user_password().unwrap();
        assert_filled(&v, &f);
        drop(v);
        let mut v = VaultStore::open(&path).unwrap();
        v.open_without_password().unwrap();
        assert_filled(&v, &f);
    }
}

/// Not a test of its own: the process the next one kills.
#[test]
#[ignore = "run by a_killed_process_leaves_a_vault_that_opens"]
fn the_process_that_is_killed() {
    let Ok(path) = std::env::var("OXV_VAULT") else {
        return;
    };
    let mut v = open_with(Path::new(&path), std::env::var("OXV_PASSWORD").as_deref().unwrap_or(PW));
    if let Ok(password) = std::env::var("OXV_CHANGE") {
        let _ = v.change_password_and_keys(&password, CHEAP);
        return;
    }
    if std::env::var("OXV_UNSEAL").is_ok() {
        v.remove_user_password().unwrap();
    } else {
        v.seal_file(PW, CHEAP).unwrap();
    }
}

fn kill_at(path: &Path, name: &str, unseal: bool) {
    kill_with(path, name, if unseal { &[("OXV_UNSEAL", "1")] } else { &[] });
}

fn kill_with(path: &Path, name: &str, vars: &[(&str, &str)]) {
    let reached = sibling(path, ".reached");
    let _ = std::fs::remove_file(&reached);
    let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
    cmd.args(["--exact", "store::tests::sealing::the_process_that_is_killed", "--ignored"])
        .env("OXV_VAULT", path)
        .env("OXV_HOLD_AT", name)
        .env("OXV_REACHED", &reached)
        .envs(vars.iter().copied())
        .stdout(std::process::Stdio::null());
    let mut child = cmd.spawn().unwrap();
    let start = std::time::Instant::now();
    while !reached.exists() {
        assert!(child.try_wait().unwrap().is_none(), "{name}: ended before it got there");
        assert!(start.elapsed().as_secs() < 60, "{name}: never got there");
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    child.kill().unwrap();
    child.wait().unwrap();
    std::fs::remove_file(&reached).unwrap();
}

#[test]
fn a_killed_process_leaves_a_vault_that_opens() {
    for name in SEAL_BEFORE.into_iter().chain(SEAL_AFTER) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.db");
        let v = old_password_vault(&path, PW);
        let f = fill(&v);
        drop(v);
        kill_at(&path, name, false);
        let mut v = open_with(&path, PW);
        assert_filled(&v, &f);
        assert_eq!(v.is_sealed(), SEAL_AFTER.contains(&name), "{name}");
        v.seal_file(PW, CHEAP).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_filled(&v, &f);
        drop(v);
        assert_eq!(readable_files(dir.path()), Vec::<String>::new(), "{name}");
        assert!(!exists(&path, ".sealing"), "{name}");

        // And the way back.
        if let Some(name) = UNSEAL_BEFORE.iter().find(|n| **n == name) {
            kill_at(&path, name, true);
            let v = open_with(&path, PW);
            assert!(v.is_sealed(), "{name}");
            assert_filled(&v, &f);
            assert_eq!(readable_files(dir.path()), Vec::<String>::new(), "unseal, {name}: removed at the unlock");
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let mut v = old_password_vault(&path, PW);
    let f = fill(&v);
    v.seal_file(PW, CHEAP).unwrap();
    drop(v);
    // Killed with the plain file in place and the key files still there.
    kill_at(&path, "rename", true);
    assert!(exists(&path, ".key"));
    let mut v = VaultStore::open(&path).unwrap();
    v.open_without_password().unwrap();
    assert!(!v.is_sealed() && !v.needs_sealing());
    assert_filled(&v, &f);
    v.set_user_password_with_params("next", CHEAP).unwrap();
    drop(v);
    assert_filled(&open_with(&path, "next"), &f);
}

// ── Other handles ──

#[test]
fn a_second_handle_blocks_a_conversion_and_harms_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let mut v = old_password_vault(&path, PW);
    let f = fill(&v);
    let other = open_with(&path, PW);
    assert!(matches!(v.seal_file(PW, CHEAP), Err(VaultError::SealBusy)));
    assert!(!v.is_sealed() && !v.is_locked());
    // Both go on working, on the same file.
    other.set_setting("probe", "from the other").unwrap();
    assert_eq!(v.get_setting("probe").unwrap().as_deref(), Some("from the other"));
    v.set_setting("probe", "from this one").unwrap();
    assert_eq!(other.get_setting("probe").unwrap().as_deref(), Some("from this one"));
    drop(other);
    v.seal_file(PW, CHEAP).unwrap();
    assert_filled(&v, &f);

    let other = open_with(&path, PW);
    assert!(matches!(v.remove_user_password(), Err(VaultError::SealBusy)));
    assert!(v.is_sealed() && !v.is_locked());
    v.set_setting("probe", "still sealed").unwrap();
    assert_eq!(other.get_setting("probe").unwrap().as_deref(), Some("still sealed"));
    drop(other);
    v.remove_user_password().unwrap();
    assert_filled(&v, &f);
}

#[test]
fn a_password_change_leaves_other_handles_working() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let mut v = VaultStore::open(&path).unwrap();
    v.set_master_password(PW).unwrap();
    let f = fill(&v);
    let keys = v.keys().unwrap();
    let mut other = VaultStore::open(&path).unwrap();
    other.unlock_with_keys(&keys).unwrap();
    let before = std::fs::read(sibling(&path, ".key")).unwrap();
    v.set_user_password_with_params("another password", KdfParams { m_kib: 32768, t: 3, p: 1 }).unwrap();
    assert_ne!(std::fs::read(sibling(&path, ".key")).unwrap(), before);
    assert_eq!(v.kdf_params(), Some(KdfParams { m_kib: 32768, t: 3, p: 1 }));

    assert_filled(&other, &f);
    other.set_setting("probe", "x").unwrap();
    assert_eq!(v.get_setting("probe").unwrap().as_deref(), Some("x"));
    // Only the new password opens it, in either copy of the key file.
    for v in [&mut v, &mut other] {
        assert!(!v.verify_password(PW).unwrap());
        assert!(v.verify_password("another password").unwrap());
        v.lock();
        assert!(matches!(v.unlock(PW), Err(VaultError::InvalidPassword)));
    }
    std::fs::remove_file(sibling(&path, ".key")).unwrap();
    assert!(matches!(v.unlock(PW), Err(VaultError::InvalidPassword)));
    // The agent's keys outlive it.
    v.unlock_with_keys(&keys).unwrap();
    assert_filled(&v, &f);
}

#[test]
fn a_handle_that_was_locked_follows_the_file_through_a_conversion() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let mut v = VaultStore::open(&path).unwrap();
    v.set_master_password(PW).unwrap();
    let mut other = open_with(&path, PW);
    other.lock();
    // A locked handle on a sealed vault has the file closed.
    v.remove_user_password().unwrap();
    other.unlock("").unwrap();
    assert!(!other.is_sealed());
    drop(other);
    let old = v.keys().unwrap();
    v.set_user_password_with_params("next", CHEAP).unwrap();
    let mut other = VaultStore::open(&path).unwrap();
    assert!(matches!(other.unlock_with_keys(&old), Err(VaultError::KeyFileMismatch)));
    other.unlock("next").unwrap();
}

#[test]
fn a_plain_vaults_keys_open_it_and_no_other() {
    let dir = tempfile::tempdir().unwrap();
    let mut a = VaultStore::open(dir.path().join("a.db")).unwrap();
    assert!(a.keys().is_none(), "locked");
    a.create_without_password().unwrap();
    let mut b = VaultStore::open(dir.path().join("b.db")).unwrap();
    b.create_without_password().unwrap();
    let mut again = VaultStore::open(dir.path().join("a.db")).unwrap();
    assert!(again.unlock_with_keys(&b.keys().unwrap()).is_err());
    assert!(again.is_locked());
    again.unlock_with_keys(&a.keys().unwrap()).unwrap();
}

/// The one line a relaunch pipes to its replacement.
#[test]
fn keys_survive_the_handover_to_another_process() {
    let dir = tempfile::tempdir().unwrap();
    for sealed in [true, false] {
        let path = dir.path().join(format!("{sealed}.db"));
        let mut v = VaultStore::open(&path).unwrap();
        if sealed { v.set_master_password(PW).unwrap() } else { v.create_without_password().unwrap() }
        let line = v.keys().unwrap().to_handover();
        assert!(!line.contains('\n'));
        let mut other = VaultStore::open(&path).unwrap();
        other.unlock_with_keys(&VaultKeys::from_handover(&format!("{}\r\n", line.as_str())).unwrap()).unwrap();
        assert!(VaultKeys::from_handover(&line[2..]).is_none());
    }
    assert!(VaultKeys::from_handover("").is_none());
    assert!(VaultKeys::from_handover(&"zz".repeat(32)).is_none());
}

// ── Telling the failures apart ──

#[test]
fn a_wrong_password_damage_and_a_missing_key_are_three_answers() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let mut v = VaultStore::open(&path).unwrap();
    v.set_master_password(PW).unwrap();
    let f = fill(&v);
    drop(v);
    let key = std::fs::read(sibling(&path, ".key")).unwrap();

    // `.key` gone, then damaged: the copy serves, and both are repaired.
    for damage in [None, Some(&key[..100])] {
        match damage {
            None => std::fs::remove_file(sibling(&path, ".key")).unwrap(),
            Some(bytes) => std::fs::write(sibling(&path, ".key"), bytes).unwrap(),
        }
        assert_filled(&open_with(&path, PW), &f);
        assert_eq!(std::fs::read(sibling(&path, ".key")).unwrap(), key);
    }
    std::fs::remove_file(sibling(&path, ".key.bak")).unwrap();
    drop(open_with(&path, PW));
    assert_eq!(std::fs::read(sibling(&path, ".key.bak")).unwrap(), key);

    // Another vault's key file.
    let other = dir.path().join("other.db");
    VaultStore::open(&other).unwrap().set_master_password("other").unwrap();
    std::fs::copy(sibling(&other, ".key"), sibling(&path, ".key")).unwrap();
    assert_filled(&open_with(&path, PW), &f);
    assert_eq!(std::fs::read(sibling(&path, ".key")).unwrap(), key, "the right one is back");
    let aside = std::fs::read_dir(dir.path())
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("vault.db.key.stale-"))
        .count();
    assert_eq!(aside, 1, "and the other one is kept");
    for suffix in [".key", ".key.bak"] {
        std::fs::copy(sibling(&other, ".key"), sibling(&path, suffix)).unwrap();
    }
    assert!(matches!(VaultStore::open(&path), Err(VaultError::KeyFileMismatch)));

    // None at all: never a new vault, and nothing is touched.
    for suffix in [".key", ".key.bak"] {
        std::fs::remove_file(sibling(&path, suffix)).unwrap();
    }
    let bytes = std::fs::read(&path).unwrap();
    assert!(matches!(VaultStore::open(&path), Err(VaultError::KeyFileMissing)));
    assert!(std::fs::read(&path).unwrap() == bytes);
    std::fs::write(sibling(&path, ".key"), &key).unwrap();

    // Damage behind the right password; the wrong one is still wrong.
    let mut broken = bytes.clone();
    broken[2000] ^= 0xff;
    std::fs::write(&path, &broken).unwrap();
    let mut v = VaultStore::open(&path).unwrap();
    assert!(matches!(v.unlock("wrong"), Err(VaultError::InvalidPassword)));
    let err = v.unlock(PW).unwrap_err();
    assert!(err.is_corrupt(), "{err}");
    assert!(v.is_locked());

    // The vault file gone, its key file there.
    std::fs::remove_file(&path).unwrap();
    assert!(matches!(VaultStore::open(&path), Err(VaultError::VaultFileMissing)));
    assert!(!path.exists(), "no empty vault is made in its place");
}

#[test]
fn a_damaged_page_is_rebuilt_around_and_stays_sealed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let mut v = VaultStore::open(&path).unwrap();
    v.set_master_password(PW).unwrap();
    let f = fill(&v);
    let big = Uuid::new_v4();
    v.create_session_log(&big, &f.host.id, "big").unwrap();
    for i in 0..400 {
        v.append_session_data(&big, &[b'x'; 3000], Some(i), false).unwrap();
    }
    drop(v);
    let mut bytes = std::fs::read(&path).unwrap();
    let at = bytes.len() * 3 / 4 / 4096 * 4096 + 100;
    bytes[at] ^= 0xff;
    std::fs::write(&path, &bytes).unwrap();

    assert!(matches!(rebuild_vault(&path, None), Err(VaultError::Locked)), "not without its keys");
    let keys = VaultStore::keys_for(&path, PW).unwrap();
    let report = rebuild_vault(&path, Some(&keys)).unwrap();
    assert!(report.damaged_tables().iter().any(|t| t.name == "session_log_chunks"));
    assert_eq!(readable_files(dir.path()), Vec::<String>::new());
    let v = open_with(&path, PW);
    assert_filled(&v, &f);
    assert!(v.get_session_data(&big).unwrap().unwrap().len() > 1_000_000);
    assert_eq!(v.plaintext_copies(), Vec::<PathBuf>::new(), "the kept copy is sealed too");
}

// ── Locked means locked ──

/// Every read there is, on a locked sealed vault. The list is checked
/// against the source, so a new read has to be added here.
#[test]
fn every_read_of_a_locked_vault_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = VaultStore::open(dir.path().join("vault.db")).unwrap();
    v.set_master_password(PW).unwrap();
    let f = fill(&v);
    let (id, host) = (f.log, f.host.id);
    let conn = f.host.clone();
    v.attach_device(None);

    macro_rules! reads {
        ($check:expr; $($name:ident($($arg:expr),*);)*) => {{
            $( $check(stringify!($name), v.$name($($arg),*).map(drop)); )*
            [$(stringify!($name)),*]
        }};
    }
    macro_rules! all_reads {
        ($check:expr) => {
            reads! { $check;
                list_chat_conversations(); chat_messages(&f.chat);
                list_cloud_profiles(); get_cloud_profile_secret(&id);
                list_command_history(&host); search_command_history("MARKER");
                list_connections(); list_mcp_connections(); list_connection_ids_with_password();
                connection_has_password(&host); get_connection_password(&host);
                get_connection_totp_secret(&host); get_connection_target_password(&host); get_proxy_password(&host);
                list_custom_fields(); host_secret_fields(&host); get_custom_field_secret(&host, &id);
                host_field_secrets(&host);
                list_port_forward_rules(); list_groups(); list_session_groups();
                list_identities(); list_identity_ids_with_password(); get_identity_password(&id);
                identity_exists(&id); list_proxy_identities(); get_proxy_identity(&id);
                get_proxy_identity_password(&id);
                list_keys(); get_key_private(&id); list_known_hosts(); list_login_scripts(); login_script_usage();
                list_logs(10); list_logs_page(0, 10); count_logs();
                list_session_logs(); list_session_logs_page(0, 10); get_session_log(&id); count_session_logs();
                session_logs_total_bytes(); session_log_truncated(&id); get_session_data(&id);
                sealed_session_output(&id); sealed_session_output_scan(&id); list_session_log_scan_meta();
                search_session_commands("MARKER"); get_session_events(&id); get_session_commands(&id);
                list_trusted_proxy_commands(); list_rdp_certificates();
                get_setting("app_theme"); list_settings(); get_ai_api_key(); get_files_recent_folders();
                get_sync_sftp_passphrase(); get_sync_webdav_password(); get_sync_cloud_grant("dropbox");
                get_sync_device_identity();
                list_snippets(); list_install_runs(); list_custom_terminal_themes(); list_custom_ui_themes();
                list_sync_peers(); get_sync_peer_shared_secret(&id); list_tombstones();
                list_entity_stamps("connections");
            }
        };
    }
    let names = all_reads!(|name: &str, r: Result<(), VaultError>| {
        assert!(matches!(r, Ok(()) | Err(VaultError::NotFound(_))), "{name}: {r:?}");
    });

    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/store");
    for file in std::fs::read_dir(src).unwrap().flatten().filter(|e| e.path().is_file()) {
        let text = std::fs::read_to_string(file.path()).unwrap();
        for line in text.lines().filter_map(|l| l.strip_prefix("    pub fn ")) {
            let name = line.split(['(', '<']).next().unwrap();
            if ["list_", "get_", "count_", "search_"].iter().any(|p| name.starts_with(p)) {
                assert!(names.contains(&name), "{name} is missing from this test");
            }
        }
    }

    v.lock();
    all_reads!(|name: &str, r: Result<(), VaultError>| {
        assert!(matches!(r, Err(VaultError::Locked)), "{name}: {r:?}");
    });
    // Writes, raw statements and the answers that are no `Result`.
    assert!(matches!(v.save_connection(&conn, None), Err(VaultError::Locked)));
    assert!(matches!(v.set_setting("app_theme", "x"), Err(VaultError::Locked)));
    assert!(matches!(v.begin_batch(), Err(VaultError::Locked)));
    assert!(v.db.query_row("SELECT count(*) FROM sqlite_master", [], |_| Ok(())).is_err());
    assert!(!v.is_proxy_command_trusted("x"));
    assert!(v.keys().is_none());
    // What the lock screen asks.
    assert!(v.is_locked() && v.is_initialized().unwrap() && v.has_user_password().unwrap());
    assert_eq!(v.get_setting("has_user_password").unwrap().as_deref(), Some("1"));
    v.unlock(PW).unwrap();
    assert_filled(&v, &f);
}

#[test]
fn a_failed_read_is_never_taken_for_an_absent_value() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let mut v = old_password_vault(&path, PW);
    v.lock();
    // Unreadable (a blob where text belongs), then gone, then absurd.
    v.db.execute("UPDATE vault_meta SET value = 7 WHERE key = 'kdf_salt'", []).unwrap();
    assert!(v.unlock(PW).is_err());
    v.db.execute("DELETE FROM vault_meta WHERE key = 'kdf_salt'", []).unwrap();
    assert!(!matches!(v.unlock(PW), Ok(()) | Err(VaultError::InvalidPassword)), "a lost salt is not a wrong password");
    let salts: i64 =
        v.db.query_row("SELECT count(*) FROM vault_meta WHERE key = 'kdf_salt'", [], |r| r.get(0)).unwrap();
    assert_eq!(salts, 0, "and no new one is made up");
    v.write_password_rows(&[1; SALT_LEN], CHEAP, &[2; KEY_LEN]).unwrap();
    v.db.execute(
        r#"UPDATE vault_meta SET value = '{"m_kib":4000000000,"t":3,"p":1}' WHERE key = 'kdf_params'"#,
        [],
    )
    .unwrap();
    assert!(matches!(v.unlock(PW), Err(VaultError::Crypto(_))));
}

// ── From the outside ──

#[test]
fn a_sealed_vault_answers_unknown_to_a_probe_and_mirrors_its_lock_screen() {
    let dir = tempfile::tempdir().unwrap();
    let device = Arc::new(DeviceStore::at(dir.path()));
    let work = device.create_entry("Work").unwrap();
    let path = device.resolve(&work);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    let mut v = VaultStore::open(&path).unwrap();
    v.attach_device(Some(device.clone()));
    v.set_master_password(PW).unwrap();
    let f = fill(&v);
    v.set_setting("biometric_unlock_enabled", "true").unwrap();
    v.set_setting("default_username", "MARKER").unwrap();
    v.lock();
    // What the lock screen needs, and not one key more.
    assert_eq!(v.get_setting("app_theme").unwrap().as_deref(), Some("Nord"));
    assert_eq!(v.get_setting("biometric_unlock_enabled").unwrap().as_deref(), Some("true"));
    assert_eq!(v.get_setting("terminal_opacity").unwrap(), None);
    assert!(matches!(v.get_setting("default_username"), Err(VaultError::Locked)));
    let raw = std::fs::read_to_string(device.path()).unwrap();
    assert!(raw.contains("Nord") && !raw.contains("MARKER"), "{raw}");

    assert_eq!(device::file_holds_connection(&path, f.host.id), None);
    assert_eq!(device::file_holds_sync_peer(&path, Uuid::new_v4()), None);
    assert_eq!(device::read_plain_settings(&path, |_| true), None);
    assert_eq!(device::read_host_address(&path, f.host.id), None);
    assert_eq!(device::read_k8s_profile_configs(&path), None);
    assert_eq!(device::vault_file_kind(&path), VaultFileKind::Sealed);
    assert!(device::is_vault_file(&path));
    let missing = dir.path().join("missing.db");
    assert_eq!(device::file_holds_sync_peer(&missing, Uuid::new_v4()), Some(false));

    // Without its key file it is refused at the door.
    let copy = dir.path().join("copy.db");
    std::fs::copy(&path, &copy).unwrap();
    assert_eq!(device::vault_file_kind(&copy), VaultFileKind::SealedWithoutKey);
    let refused = device.register_existing(&copy, "Copy").unwrap_err();
    assert!(refused.to_string().contains("copy.db.key"), "{refused}");
    std::fs::copy(sibling(&path, ".key"), sibling(&copy, ".key")).unwrap();
    device.register_existing(&copy, "Copy").unwrap();

    // Plain again, the vault answers for itself.
    v.unlock(PW).unwrap();
    v.remove_user_password().unwrap();
    assert!(!std::fs::read_to_string(device.path()).unwrap().contains("lock_hints"));
    assert_eq!(device::file_holds_connection(&path, f.host.id), Some(true));
}

/// An install that never ran a build with a device store keeps its
/// language in the first vault; a start reads it before the password.
#[test]
fn sealing_the_first_vault_saves_the_device_settings_in_it() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let v = old_password_vault(&path, PW);
    v.set_setting("language", "pt-BR").unwrap();
    drop(v);
    let device = Arc::new(DeviceStore::at(dir.path()));
    let mut v = open_with(&path, PW);
    v.attach_device(Some(device.clone()));
    assert!(!device.is_seeded());
    v.seal_file(PW, CHEAP).unwrap();
    assert_eq!(device.get("language").as_deref(), Some("pt-BR"));
}

/// `vault.db` and its `.key` alone, put back on a new computer: the password
/// can be changed and removed there, and the settings of the device that the
/// vault still holds are taken over by the unlock.
#[test]
fn a_sealed_vault_without_its_device_file_takes_a_new_password() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let v = old_password_vault(&path, PW);
    v.set_setting("language", "pt-BR").unwrap();
    let f = fill(&v);
    drop(v);
    let mut v = open_with(&path, PW);
    v.seal_file(PW, CHEAP).unwrap();
    drop(v);
    let file = dir.path().join(device::FILE_NAME);
    let mut password = PW;
    for (content, next) in [(None, Some("second")), (Some(r#"{"version":1,"seeded":false}"#), Some("third")), (None, None)] {
        let _ = std::fs::remove_file(&file);
        if let Some(content) = content {
            std::fs::write(&file, content).unwrap();
        }
        let device = Arc::new(DeviceStore::at(dir.path()));
        assert_eq!(device.seed_from_first_vault().unwrap(), 0);
        assert!(!device.is_seeded(), "nothing was read, so nothing is settled");
        let mut v = VaultStore::open(&path).unwrap();
        v.attach_device(Some(device.clone()));
        v.unlock(password).unwrap();
        assert!(device.is_seeded());
        assert_eq!(device.get("language").as_deref(), Some("pt-BR"));
        // And for an app that was open while the file went.
        std::fs::remove_file(&file).unwrap();
        match next {
            Some(next) => {
                v.change_password_and_keys(next, CHEAP).unwrap();
                password = next;
            }
            None => v.remove_user_password().unwrap(),
        }
        assert_filled(&v, &f);
    }
    assert_eq!(device::vault_file_kind(&path), VaultFileKind::Plain);
}

#[test]
fn plaintext_copies_are_named_and_go_only_on_request() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let v = old_password_vault(&path, PW);
    let f = fill(&v);
    drop(v);
    rebuild_vault(&path, None).unwrap();
    let mut v = open_with(&path, PW);
    v.seal_file(PW, CHEAP).unwrap();
    let copies = v.plaintext_copies();
    assert_eq!(copies.len(), 1, "{copies:?}");
    assert!(copies[0].exists());
    assert_eq!(readable_files(dir.path()).len(), 1, "nothing else is readable");
    assert_eq!(sealed::remove_copies(&copies).unwrap(), 1);
    assert_eq!(v.plaintext_copies(), Vec::<PathBuf>::new());
    assert_eq!(readable_files(dir.path()), Vec::<String>::new());
    assert_filled(&v, &f);
}

#[test]
fn destroying_a_locked_vault_leaves_no_key_and_an_empty_one() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let mut v = VaultStore::open(&path).unwrap();
    v.set_master_password(PW).unwrap();
    fill(&v);
    drop(v);
    std::fs::write(sibling(&path, ".damaged-20260101-000000"), b"MARKER").unwrap();
    let mut v = VaultStore::open(&path).unwrap();
    assert!(v.is_locked());
    v.destroy_and_recreate().unwrap();
    for suffix in [".key", ".key.bak", ".damaged-20260101-000000"] {
        assert!(!exists(&path, suffix), "{suffix}");
    }
    assert!(!v.is_initialized().unwrap() && !v.is_sealed());
    assert!(v.list_connections().unwrap().is_empty());
    v.set_master_password("next").unwrap();
    drop(v);
    open_with(&path, "next");
}

/// Windows keeps a file somebody has open: nothing is deleted then, least
/// of all the key of a vault that stays. Elsewhere the delete goes through.
#[cfg(windows)]
#[test]
fn a_vault_open_elsewhere_is_not_half_destroyed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let mut v = VaultStore::open(&path).unwrap();
    v.set_master_password(PW).unwrap();
    let f = fill(&v);
    let other = open_with(&path, PW);
    v.lock();
    assert!(matches!(v.destroy_and_recreate(), Err(VaultError::SealBusy)));
    assert_filled(&other, &f);
    drop(other);
    v.unlock(PW).unwrap();
    assert_filled(&v, &f);
    v.lock();
    v.destroy_and_recreate().unwrap();
    assert!(!v.is_initialized().unwrap());
}

/// What the user keeps beside a vault is theirs, and what is given up in
/// one step stays given up when the process dies after it.
#[test]
fn a_removed_vault_takes_its_own_files_only_and_all_of_them() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let theirs = ["vault.db.bak", "vault.db.key.stale-20260101-000000000", "vault.db2", "vault.db.key-usb-copy"];
    let ours = [
        "vault.db-wal",
        "vault.db.sealing",
        "vault.db.rebuilding-wal",
        "vault.db.rebuilt",
        "vault.db.damaged-20260101-000000",
        "vault.db.damaged-20260101-000000-wal",
        "vault.db.key.tmp-7",
        "vault.db.key.bak.tmp-7",
    ];
    let set_up = || {
        let mut v = VaultStore::open(&path).unwrap();
        v.set_master_password(PW).unwrap();
        fill(&v);
        drop(v);
        for name in theirs.iter().chain(&ours) {
            std::fs::write(dir.path().join(name), b"MARKER").unwrap();
        }
    };
    let left = || {
        let mut names: Vec<String> =
            std::fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        names.retain(|n| n != "vault.db.rebuild-lock");
        names.sort();
        names
    };
    let mut expected = theirs.map(str::to_owned).to_vec();
    expected.sort();
    set_up();
    sealed::remove_vault(&path).unwrap();
    assert_eq!(left(), expected);
    sealed::remove_vault(&path).expect("a vault that is not there is fine");

    // Died right after the commit: the next open finishes it, and does not
    // ask for the file that is gone.
    set_up();
    std::fs::rename(&path, sibling(&path, sealed::DESTROYED)).unwrap();
    assert!(device::vault_file_is_there(&path));
    let v = VaultStore::open(&path).unwrap();
    assert!(!v.is_initialized().unwrap());
    drop(v);
    expected.push("vault.db".into());
    expected.sort();
    assert_eq!(left(), expected);
}

/// A program that does not know the lock file writes to the vault just as
/// its handle is closed for the swap. Either the write is kept or the
/// writer is refused; it never disappears.
#[test]
fn a_write_at_the_moment_of_the_swap_is_never_lost() {
    let mut written = 0;
    for round in 0..12u64 {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.db");
        let mut v = old_password_vault(&path, PW);
        fill(&v);
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let writer = std::thread::spawn({
            let (path, stop) = (path.clone(), stop.clone());
            move || {
                let mut kept = Vec::new();
                let mut n = 0;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    n += 1;
                    let wrote = SqliteConn::open_with_flags(&path, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)
                        .and_then(|db| {
                            db.execute_batch("PRAGMA busy_timeout=20; PRAGMA journal_mode=WAL;")?;
                            db.execute("INSERT INTO settings (key, value) VALUES (?1, 'x')", [format!("late {n}")])
                        });
                    if wrote.is_ok() {
                        kept.push(format!("late {n}"));
                    }
                    std::thread::sleep(std::time::Duration::from_millis(1 + round % 4));
                }
                kept
            }
        });
        let sealed = v.seal_file(PW, CHEAP);
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let kept = writer.join().unwrap();
        assert!(matches!(sealed, Ok(()) | Err(VaultError::SealBusy)), "{sealed:?}");
        assert_eq!(v.is_sealed(), sealed.is_ok());
        written += kept.len();
        for key in kept {
            let here = v.get_setting(&key).unwrap().is_some();
            // Where nothing holds the file, a write into the renamed one
            // is kept beside the vault.
            assert!(here || (cfg!(unix) && !v.plaintext_copies().is_empty()), "round {round}: {key} is lost");
        }
    }
    assert!(written > 0, "nothing got in, so this proved nothing");
}

/// `cp -l`, a snapshot tool: the other name of the file is the user's copy.
#[test]
fn a_hard_link_to_the_old_file_is_not_emptied() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let mut v = old_password_vault(&path, PW);
    let f = fill(&v);
    drop(v);
    let link = dir.path().join("snapshot.db");
    std::fs::hard_link(&path, &link).unwrap();
    v = open_with(&path, PW);
    v.seal_file(PW, CHEAP).unwrap();
    assert_filled(&v, &f);
    assert!(v.plain_file_has_another_name(), "a readable copy nobody hears of");
    // Encrypted by now, whatever else it is called.
    std::fs::hard_link(&path, dir.path().join("sealed.db")).unwrap();
    v.change_password_and_keys("next", CHEAP).unwrap();
    assert!(!v.plain_file_has_another_name());
    drop(v);
    assert_filled(&open_with(&link, PW), &f);

    let alone = dir.path().join("alone.db");
    let mut v = old_password_vault(&alone, PW);
    v.seal_file(PW, CHEAP).unwrap();
    assert!(!v.plain_file_has_another_name());
}

#[cfg(unix)]
#[test]
fn a_vault_behind_a_symbolic_link_is_sealed_where_it_is() {
    let dir = tempfile::tempdir().unwrap();
    let real = dir.path().join("shared");
    std::fs::create_dir(&real).unwrap();
    let path = real.join("vault.db");
    let f = fill(&old_password_vault(&path, PW));
    let link = dir.path().join("vault.db");
    std::os::unix::fs::symlink("shared/vault.db", &link).unwrap();
    let mut v = open_with(&link, PW);
    v.seal_file(PW, CHEAP).unwrap();
    drop(v);
    assert!(link.is_symlink());
    assert_eq!(readable_files(&real), Vec::<String>::new());
    assert_eq!(device::vault_file_kind(&link), VaultFileKind::Sealed);
    assert_filled(&open_with(&link, PW), &f);
}

/// A folder deep enough that the names beside the vault pass Windows'
/// 260 characters, and one where the vault's own does.
#[test]
fn a_long_path_is_no_obstacle() {
    for deep in [235, 300] {
        let dir = tempfile::tempdir().unwrap();
        let mut path = dir.path().to_path_buf();
        while path.as_os_str().len() + 60 < deep {
            path.push("d".repeat(40));
        }
        path.push("d".repeat(deep - 10 - path.as_os_str().len()));
        std::fs::create_dir_all(&path).unwrap();
        path.push("vault.db");
        let mut v = VaultStore::open(&path).unwrap();
        v.create_without_password().unwrap();
        let f = fill(&v);
        v.set_user_password_with_params(PW, CHEAP).unwrap();
        v.change_password_and_keys("next", CHEAP).unwrap();
        drop(v);
        assert_filled(&open_with(&path, "next"), &f);
        assert_eq!(readable_files(path.parent().unwrap()), Vec::<String>::new(), "{deep}");
    }
}

/// The id is in the key file too, and the cipher does not need the file's.
#[test]
fn damage_to_the_id_is_not_a_foreign_key_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let mut v = VaultStore::open(&path).unwrap();
    v.set_master_password(PW).unwrap();
    let f = fill(&v);
    drop(v);
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[3] ^= 0xff;
    bytes[9] ^= 0x10;
    std::fs::write(&path, &bytes).unwrap();
    let v = open_with(&path, PW);
    assert_filled(&v, &f);
    drop(v);
    assert_filled(&open_with(&path, PW), &f);
}

// ── Password change ──

#[test]
fn after_a_password_change_the_old_key_file_opens_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let mut v = VaultStore::open(&path).unwrap();
    v.set_master_password(PW).unwrap();
    let f = fill(&v);
    let old_key = std::fs::read(sibling(&path, ".key")).unwrap();
    let old_keys = v.keys().unwrap();
    v.change_password_and_keys("next", CHEAP).unwrap();
    assert_filled(&v, &f);
    drop(v);
    assert_eq!(std::fs::read(sibling(&path, ".key")).unwrap(), std::fs::read(sibling(&path, ".key.bak")).unwrap());

    // An old backup of the key file is put back over the current one.
    std::fs::write(sibling(&path, ".key"), &old_key).unwrap();
    let mut v = VaultStore::open(&path).unwrap();
    assert!(matches!(v.unlock(PW), Err(VaultError::InvalidPassword)));
    assert!(v.unlock_with_keys(&old_keys).is_err());
    v.unlock("next").unwrap();
    assert_filled(&v, &f);
    drop(v);
    assert_filled(&open_with(&path, "next"), &f);

    // The old one alone opens nothing at all.
    std::fs::write(sibling(&path, ".key"), &old_key).unwrap();
    std::fs::write(sibling(&path, ".key.bak"), &old_key).unwrap();
    assert!(matches!(VaultStore::open(&path), Err(VaultError::KeyFileMismatch)));
}

#[test]
fn a_password_change_that_stops_half_way_leaves_one_password() {
    for name in SEAL_BEFORE.into_iter().chain(SEAL_AFTER) {
        // An error.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.db");
        let mut v = VaultStore::open(&path).unwrap();
        v.set_master_password(PW).unwrap();
        let f = fill(&v);
        let before = SEAL_BEFORE.contains(&name);
        let now = if before { PW } else { "next" };
        failing_at(name, || v.change_password_and_keys("next", CHEAP)).expect_err(name);
        if before {
            assert_filled(&v, &f);
            assert!(v.verify_password(PW).unwrap());
        }
        drop(v);
        let v = open_with(&path, now);
        assert_filled(&v, &f);
        drop(v);
        // And a process that dies.
        let next = if before { "next" } else { "third" };
        let changed = open_with(&path, now);
        drop(changed);
        kill_with(&path, name, &[("OXV_PASSWORD", now), ("OXV_CHANGE", next)]);
        let v = open_with(&path, if before { now } else { next });
        assert_filled(&v, &f);
        drop(v);
        assert!(!exists(&path, ".sealing"), "{name}");
        assert_eq!(readable_files(dir.path()), Vec::<String>::new(), "{name}");
    }
}

/// A scanner that has the key file open for itself now and then: whatever
/// the call answers is what is on disk.
#[cfg(windows)]
#[test]
fn a_password_change_never_says_it_failed_when_it_did_not() {
    use std::os::windows::fs::OpenOptionsExt as _;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let mut v = VaultStore::open(&path).unwrap();
    v.set_master_password(PW).unwrap();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let scanner = std::thread::spawn({
        let (key, stop) = (sibling(&path, ".key"), stop.clone());
        move || {
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                let open = std::fs::OpenOptions::new().read(true).share_mode(0).open(&key);
                std::thread::sleep(std::time::Duration::from_millis(3));
                drop(open);
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        }
    });
    let mut now = PW.to_owned();
    let mut wrong = Vec::new();
    for round in 0..15 {
        let next = format!("password {round}");
        let changed = v.set_user_password_with_params(&next, CHEAP).is_ok();
        let opens = |pw: &str| loop {
            match v.verify_password(pw) {
                Ok(yes) => break yes,
                Err(_) => std::thread::sleep(std::time::Duration::from_millis(1)),
            }
        };
        if opens(&next) != changed || opens(&now) == changed {
            wrong.push(round);
        }
        if changed {
            now = next;
        }
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    scanner.join().unwrap();
    assert!(wrong.is_empty(), "rounds {wrong:?}");
}

/// A copy a rebuild kept before the change is still encrypted with the key
/// of then: it keeps that key, and is not taken for one anybody can read.
#[test]
fn a_kept_copy_keeps_its_key_through_a_password_change() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let mut v = VaultStore::open(&path).unwrap();
    v.set_master_password(PW).unwrap();
    let f = fill(&v);
    let keys = v.keys().unwrap();
    drop(v);
    let copy = rebuild_vault(&path, Some(&keys)).unwrap().damaged_path;
    let mut v = open_with(&path, PW);
    v.change_password_and_keys("next", CHEAP).unwrap();
    assert_eq!(v.plaintext_copies(), Vec::<PathBuf>::new());
    drop(v);
    let stale = sealed::siblings_starting(&path, sealed::STALE_KEY);
    assert_eq!(stale.len(), 1);
    std::fs::copy(&stale[0], sibling(&copy, ".key")).unwrap();
    assert_filled(&open_with(&copy, PW), &f);
}

/// The same when the app dies before it could see to that: the next unlock
/// renews `.key.bak`, which is then the copy's only key.
#[test]
fn a_kept_copy_keeps_its_key_when_a_password_change_is_cut_short() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let mut v = VaultStore::open(&path).unwrap();
    v.set_master_password(PW).unwrap();
    let f = fill(&v);
    let keys = v.keys().unwrap();
    drop(v);
    let copy = rebuild_vault(&path, Some(&keys)).unwrap().damaged_path;
    let mut v = open_with(&path, PW);
    assert!(failing_at("rename", || v.change_password_and_keys("next", CHEAP)).is_err());
    drop(v);
    assert_filled(&open_with(&path, "next"), &f);
    let (key, bak) = (sibling(&path, ".key"), sibling(&path, ".key.bak"));
    assert_eq!(std::fs::read(key).unwrap(), std::fs::read(bak).unwrap());
    let stale = sealed::siblings_starting(&path, sealed::STALE_KEY);
    assert_eq!(stale.len(), 1);
    std::fs::copy(&stale[0], sibling(&copy, ".key")).unwrap();
    assert_filled(&open_with(&copy, PW), &f);
}

#[test]
fn files_sealed_beside_the_vault_open_after_its_key_changed() {
    let dir = tempfile::tempdir().unwrap();
    let mut v = VaultStore::open(dir.path().join("vault.db")).unwrap();
    v.create_without_password().unwrap();
    assert!(v.earlier_files_keys().unwrap().is_empty());
    let first = v.local_files_key().unwrap().seal(b"first").unwrap();
    v.set_user_password_with_params(PW, CHEAP).unwrap();
    let second = v.local_files_key().unwrap().seal(b"second").unwrap();
    v.change_password_and_keys("next", CHEAP).unwrap();
    v.remove_user_password().unwrap();
    let keys = v.earlier_files_keys().unwrap();
    assert_eq!(keys.len(), 3);
    for (blob, text) in [(&first, b"first".as_slice()), (&second, b"second")] {
        assert!(v.local_files_key().unwrap().open(blob).is_err());
        assert!(keys.iter().any(|k| k.open(blob).is_ok_and(|t| t == text)));
    }
    v.forget_earlier_files_keys().unwrap();
    assert!(v.earlier_files_keys().unwrap().is_empty());
}

/// Another program removed the password while this one stood at its lock
/// screen: whatever is typed there, nothing is left to check it against.
#[test]
fn a_lock_screen_over_a_vault_without_a_password_opens() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let mut v = VaultStore::open(&path).unwrap();
    v.set_master_password(PW).unwrap();
    let mut other = VaultStore::open(&path).unwrap();
    v.remove_user_password().unwrap();
    other.unlock(PW).unwrap();
    assert!(!other.has_user_password().unwrap() && !other.is_locked());
}

/// A rebuild that died between its renames left a whole vault under
/// another name, or none too many.
#[test]
fn a_rebuild_that_dies_between_its_renames_is_finished_by_the_next_open() {
    for name in ["rebuilt", "damaged aside"] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("vault.db");
        let mut v = VaultStore::open(&path).unwrap();
        v.set_master_password(PW).unwrap();
        let f = fill(&v);
        let keys = v.keys().unwrap();
        drop(v);
        failing_at(name, || rebuild_vault(&path, Some(&keys))).expect_err(name);
        assert!(device::vault_file_is_there(&path), "{name}");
        assert_eq!(path.exists(), name == "rebuilt");
        let v = open_with(&path, PW);
        assert_filled(&v, &f);
        drop(v);
        assert!(!exists(&path, ".rebuilt"), "{name}");
        // What it left never stands in for a vault that goes missing later.
        std::fs::remove_file(&path).unwrap();
        assert!(matches!(VaultStore::open(&path), Err(VaultError::VaultFileMissing)), "{name}");
    }
}

/// The thread that draws does not stand still for another window's repair.
#[test]
fn an_open_on_the_drawing_thread_gives_up_soon() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    drop(VaultStore::open(&path).unwrap());
    let _held = sealed::FileLock::exclusive(&path).unwrap();
    std::thread::spawn(move || {
        VaultStore::open_waits_briefly_here();
        let start = std::time::Instant::now();
        assert!(matches!(VaultStore::open(&path), Err(VaultError::SealBusy)));
        assert!(start.elapsed().as_secs() < 2);
    })
    .join()
    .unwrap();
}

/// A build that loses the patched `libsqlite3-sys` must not get this far:
/// a stock SQLite would not even link. A newer amalgamation is a change to
/// make on purpose (`vendor/libsqlite3-sys/README.md`).
#[test]
fn linked_sqlite_is_the_pinned_multiple_ciphers_build() {
    assert_eq!(rusqlite::version(), "3.54.1");
    let db = SqliteConn::open_in_memory().unwrap();
    let mc: String = db.query_row("SELECT sqlite3mc_version()", [], |r| r.get(0)).unwrap();
    assert!(mc.contains("SQLite3 Multiple Ciphers"), "{mc}");
    let store: i64 = db
        .query_row("SELECT count(*) FROM pragma_compile_options WHERE compile_options = 'TEMP_STORE=2'", [], |r| {
            r.get(0)
        })
        .unwrap();
    assert_eq!(store, 1, "temporary tables stay in memory");
}

#[test]
#[ignore = "prints how long a large vault takes"]
fn sealing_a_large_vault_timed() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.db");
    let mut v = old_password_vault(&path, PW);
    let id = Uuid::new_v4();
    v.create_session_log(&id, &Uuid::new_v4(), "big").unwrap();
    v.begin_batch().unwrap();
    let mut chunk = vec![0u8; 16 * 1024];
    for i in 0..12_800 {
        os_random(&mut chunk).unwrap();
        v.append_session_data(&id, &chunk, Some(i), false).unwrap();
    }
    v.commit_batch().unwrap();
    let timed = |what: &str, f: &mut dyn FnMut()| {
        let start = std::time::Instant::now();
        f();
        println!("{what}: {:?}", start.elapsed());
    };
    timed("seal", &mut || v.seal_file(PW, KdfParams::FLOOR).unwrap());
    println!("file: {} MiB", std::fs::metadata(&path).unwrap().len() >> 20);
    timed("lock", &mut || v.lock());
    timed("unlock", &mut || v.unlock(PW).unwrap());
    timed("read it all", &mut || drop(v.get_session_data(&id).unwrap()));
    timed("change password", &mut || v.set_user_password_with_params("b", KdfParams::FLOOR).unwrap());
    timed("remove password", &mut || v.remove_user_password().unwrap());
}
