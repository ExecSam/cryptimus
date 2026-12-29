//! A start while another process converts the vault file.
//!
//! `main` opens the vault once before there is a window. That open must not
//! wait out the other process (20 s): for the user the app would just not
//! start. The harness runs the same `main`.
#![cfg(feature = "harness")]

use std::io::{BufRead as _, BufReader};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Ends the app this test started, whatever happens.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn a_start_does_not_wait_out_another_process() {
    let home = tempfile::tempdir().unwrap();
    // Where the app looks for it, whichever folder under `home` that is.
    for dir in [home.path().to_path_buf(), home.path().join(".oryxis")] {
        std::fs::create_dir_all(&dir).unwrap();
        let lock = std::fs::File::create(dir.join("vault.db.rebuild-lock")).unwrap();
        lock.lock().unwrap();
        std::mem::forget(lock);
    }
    // Free a moment ago, as good as it gets for a port given by number.
    let port = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap().local_addr().unwrap().port();
    let started = Instant::now();
    let mut app = Running(
        Command::new(env!("CARGO_BIN_EXE_oryxis"))
            .args(["--harness-serve", "--port", &port.to_string(), "--home"])
            .arg(home.path())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let out = BufReader::new(app.0.stdout.take().unwrap());
    let up = out.lines().map_while(Result::ok).any(|l| l.starts_with("harness listening"));
    let took = started.elapsed();
    assert!(up, "the app did not start");
    assert!(took < Duration::from_secs(15), "it took {took:?}");
}
