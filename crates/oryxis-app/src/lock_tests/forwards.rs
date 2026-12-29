//! The port forwards of a vault that locks: they go on behind a soft lock,
//! and nothing of them outlives a full one or the vault.

use oryxis_core::models::port_forward_rule::{ForwardKind, PortForwardRule};

use super::*;
use crate::app::PortForwardMessage;
use crate::dispatch_port_forwards::PfRetry;

/// Accepts everybody and answers every forwarded connection.
struct Srv;
impl russh::server::Handler for Srv {
    type Error = russh::Error;
    async fn auth_password(&mut self, _: &str, _: &str) -> Result<russh::server::Auth, Self::Error> {
        Ok(russh::server::Auth::Accept)
    }
    async fn channel_open_direct_tcpip(
        &mut self,
        channel: russh::Channel<russh::server::Msg>,
        _: &str,
        _: u32,
        _: &str,
        _: u32,
        reply: russh::server::ChannelOpenHandle,
        _: &mut russh::server::Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        tokio::spawn(async move {
            use tokio::io::AsyncWriteExt as _;
            let mut s = channel.into_stream();
            let _ = s.write_all(b"INTERNAL-SERVICE").await;
            let _ = s.shutdown().await;
        });
        Ok(())
    }
}

/// A live `-L` forward of `rule` over a loopback server.
fn tunnel(rule: &PortForwardRule) -> Arc<oryxis_ssh::ForwardSession> {
    let rule = rule.clone();
    tokio::runtime::Handle::current().block_on(async move {
        let mut config = russh::server::Config::default();
        let key = oryxis_vault::generate_ed25519("test server").unwrap().private_pem;
        config.keys.push(russh::keys::PrivateKey::from_openssh(&key).unwrap());
        let config = Arc::new(config);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let config = config.clone();
                tokio::spawn(async move {
                    if let Ok(running) = russh::server::run_stream(config, stream, Srv).await {
                        let _ = running.await;
                    }
                });
            }
        });
        let mut conn = Connection::new("server", "127.0.0.1");
        conn.port = port;
        conn.username = Some("user".into());
        conn.auth_method = oryxis_core::models::connection::AuthMethod::Password;
        let known: oryxis_ssh::HostKeyCheckCallback = Arc::new(|_, _, _, _| oryxis_ssh::HostKeyStatus::Known);
        let session = oryxis_ssh::SshEngine::new()
            .with_host_key_check(known)
            .connect_forward(&conn, Some("password"), None, &rule, None)
            .await;
        Arc::new(session.unwrap())
    })
}

/// What a connection to the forwarded port reads, `None` when it is dead.
fn through(port: u16) -> Option<String> {
    use std::io::Read as _;
    let mut stream =
        std::net::TcpStream::connect_timeout(&([127, 0, 0, 1], port).into(), Duration::from_secs(2)).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
    let mut out = String::new();
    stream.read_to_string(&mut out).ok()?;
    (!out.is_empty()).then_some(out)
}

fn run(app: &mut Oryxis, message: Message) {
    let task = app.update(message);
    for m in yields(task) {
        let _ = app.update(m);
    }
}

fn save_rule(app: &mut Oryxis, conn: &Connection) -> PortForwardRule {
    let mut rule = PortForwardRule::new("tunnel", ForwardKind::Local, conn.id);
    rule.listen_host = "127.0.0.1".into();
    rule.listen_port =
        std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    rule.target_host = "db.internal".into();
    rule.target_port = 5432;
    app.vaults.cur().store.as_ref().unwrap().save_port_forward_rule(&rule).unwrap();
    app.load_data_from_vault();
    rule
}

fn live_forward(app: &mut Oryxis, conn: &Connection) -> u16 {
    let rule = save_rule(app, conn);
    app.active_forwards.insert(rule.id, tunnel(&rule));
    assert_eq!(through(rule.listen_port).as_deref(), Some("INTERNAL-SERVICE"));
    rule.listen_port
}

#[test]
fn a_full_lock_ends_the_forwards_a_soft_lock_kept() {
    own_process("forwards::a_full_lock_ends_the_forwards_a_soft_lock_kept", |_| {
        let (mut app, conn) = unlocked_app();
        let port = live_forward(&mut app, &conn);
        run(&mut app, Message::Vault(VaultMessage::SoftLockVault));
        assert_eq!(through(port).as_deref(), Some("INTERNAL-SERVICE"), "a soft lock keeps it");
        run(&mut app, Message::Vault(VaultMessage::LockVault));
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(through(port), None);
        assert!(app.active_forwards.is_empty());
    });
}

#[test]
fn a_destroyed_vault_leaves_no_forward() {
    own_process("forwards::a_destroyed_vault_leaves_no_forward", |_| {
        let (mut app, conn) = unlocked_app();
        let port = live_forward(&mut app, &conn);
        run(&mut app, Message::Vault(VaultMessage::SoftLockVault));
        // Locked a second time: what is known of them is not forgotten.
        app.vaults.cur_mut().wipe_for_lock(true);
        vault(&mut app, VaultMessage::VaultDestroyInputChanged("DESTROY".into()));
        run(&mut app, Message::Vault(VaultMessage::VaultDestroy));
        assert_eq!(state(&app), VaultState::NeedSetup);
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(through(port), None);
        assert!(app.active_forwards.is_empty());
    });
}

/// A forward started by hand that dropped behind the lock, or was waiting
/// for its next try, comes back after the unlock.
#[test]
fn a_dropped_forward_waits_for_the_unlock() {
    own_process("forwards::a_dropped_forward_waits_for_the_unlock", |_| {
        let (mut app, conn) = unlocked_app();
        let rule = save_rule(&mut app, &conn);
        let later = Instant::now() + Duration::from_secs(600);
        app.port_forward_retry.insert(rule.id, PfRetry { next_at: later, attempts: 1 });
        vault(&mut app, VaultMessage::SoftLockVault);
        let _ = app.update(Message::PortForward(PortForwardMessage::PortForwardRetryTick));
        assert!(app.port_forward_retry.contains_key(&rule.id));
        assert!(app.vaults.cur().port_forward_rules.is_empty(), "nothing it says is kept");
        unlock(&mut app);
        assert!(app.port_forward_retry.contains_key(&rule.id));
        assert!(app.vaults.cur().locked_forwards.is_empty());
        vault(&mut app, VaultMessage::LockVault);
        assert!(app.port_forward_retry.is_empty());
    });
}
