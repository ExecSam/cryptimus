//! What a vault that is not open still answers to.
//!
//! The lock screen replaces the view, but messages do not come from the
//! view alone: dials end, pollers tick, dialogs of the system answer,
//! files are dropped on the window. Every message passes
//! [`lock_gate`] before it reaches its handler
//! (`Oryxis::dispatch_message`), judged against the vault it acts on, so
//! another open vault goes on undisturbed.
//!
//! The rule is refusal by default. The match on `Message` names every
//! domain (a new one does not compile without an answer here), and inside
//! a domain only what is listed passes: a message added later is refused
//! while the vault is locked until someone decides otherwise.

use iced::Task;

use crate::app::{
    AgentMessage, AiMessage, CloudMessage, McpMessage, Message, MultiVaultMessage, NavigationMessage, Oryxis,
    PluginMessage, PortForwardMessage, RemoteDesktopMessage, SettingsMessage, SftpMessage, SidebarFilesMessage,
    SshMessage, SyncMessage, TabsMessage, TerminalMessage, TrayMessage, UpdateMessage, VaultMessage, ZmodemMessage,
};
use crate::state::VaultState;

/// What happens to a message whose vault is not open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LockGate {
    /// Keeps a live session, a window or the lock screen itself going.
    Pass,
    /// The first-run pages' (and the failed-open screen's): there is no
    /// vault to protect yet. Refused on the lock screen and during a
    /// conversion.
    SetupOnly,
    /// Needs the vault, or acts on what the lock hides.
    Drop,
    /// Someone waits for the answer: it gets "no" (see
    /// `Oryxis::refuse_while_locked`) instead of silence.
    Refuse,
}

pub(crate) fn lock_gate(message: &Message) -> LockGate {
    use LockGate::*;
    match message {
        // Unwrapped (and gated again on the vault they name) before this.
        Message::InWindow(..) | Message::ForPane(..) | Message::ForVault(..) | Message::SftpFor(..) => Pass,

        Message::Vault(m) => match m {
            // The answer of the worker that holds the store.
            VaultMessage::VaultConverted
            | VaultMessage::RetryVaultOpen
            | VaultMessage::VaultPasswordChanged(_)
            | VaultMessage::VaultTogglePasswordVisibility
            | VaultMessage::VaultUnlock
            | VaultMessage::VaultDestroyConfirm
            | VaultMessage::VaultDestroyInputChanged(_)
            | VaultMessage::VaultDestroy
            | VaultMessage::BiometricUnlockRequested
            | VaultMessage::BiometricUnlockResult(_)
            | VaultMessage::VaultShowPasswordFallback
            | VaultMessage::LockVault
            | VaultMessage::SoftLockVault
            | VaultMessage::VaultChangedOutside { .. }
            | VaultMessage::RebuildDamagedVault
            | VaultMessage::DamagedVaultRebuilt(..)
            | VaultMessage::RestartAfterVaultRebuild => Pass,
            VaultMessage::VaultSetup
            | VaultMessage::VaultSkipPassword
            | VaultMessage::ToggleSetupBiometric
            | VaultMessage::VaultKdfCalibrated(..) => SetupOnly,
            _ => Drop,
        },
        Message::Onboarding(_) => SetupOnly,
        Message::MultiVault(m) => match m {
            MultiVaultMessage::SwitchToVault(_)
            | MultiVaultMessage::PickStartVault(_)
            | MultiVaultMessage::CancelVaultSetup
            | MultiVaultMessage::LockVaultById(_)
            | MultiVaultMessage::LockAllVaults
            | MultiVaultMessage::LockAllVaultsConfirmed => Pass,
            _ => Drop,
        },

        // Sessions go on behind a soft lock: their output is read, their
        // ends are noticed. Nothing types into them, starts or opens one.
        Message::Terminal(m) => match m {
            TerminalMessage::PtyOutput(..)
            | TerminalMessage::TerminalSyncFlush(_)
            | TerminalMessage::LocalStartupDue(..)
            | TerminalMessage::LoginScriptTick(..)
            // Enter, Tab and Esc of the lock screen; the handler never
            // lets a key through to a terminal while locked.
            | TerminalMessage::KeyboardEvent(_)
            | TerminalMessage::KeyboardEventCaptured(_)
            | TerminalMessage::LocalPaneEnded(..)
            | TerminalMessage::SessionLogFlushTick
            | TerminalMessage::TerminalDropProgress(..)
            | TerminalMessage::TerminalBellFlashEnd(_)
            | TerminalMessage::TerminalLinkTunnelClosed(..) => Pass,
            _ => Drop,
        },
        Message::Ssh(m) => match m {
            SshMessage::SshProgress(..)
            | SshMessage::SshBanner(..)
            | SshMessage::SshPaneBanner(..)
            | SshMessage::SshProxyOutput(..)
            | SshMessage::SshPaneProxyOutput(..)
            | SshMessage::SshPaneSecurityKey(..)
            | SshMessage::SshDisconnected(_)
            | SshMessage::SshError(..)
            | SshMessage::PaneConnectError(..) => Pass,
            SshMessage::SshConnected(..)
            | SshMessage::ReuseFailedDialFresh(_)
            | SshMessage::SshNoCommonAlgo { .. }
            | SshMessage::SshHostKeyVerify(_)
            | SshMessage::SshProxyCommandVerify(..)
            | SshMessage::SshKbiPrompt(..) => Refuse,
            _ => Drop,
        },
        Message::Sftp(m) => match m {
            SftpMessage::HostMounted(..)
            | SftpMessage::VncMounted(..)
            | SftpMessage::RemoteError(..)
            | SftpMessage::ZipIndexed(..)
            | SftpMessage::ArchiveDone(..)
            | SftpMessage::SftpRemoteLoaded(..)
            | SftpMessage::SftpRenamed(..)
            | SftpMessage::SftpEntriesRemoved(..)
            | SftpMessage::SftpLocalListed(..)
            | SftpMessage::SftpToolsProbed(..)
            | SftpMessage::SftpOpResult(..)
            // The watches of a locked vault are gone; another vault's
            // tick arrives here too.
            | SftpMessage::SftpEditWatchTick
            | SftpMessage::SftpEditWatchUploadDone(..)
            | SftpMessage::SftpEditFetchEnded(..)
            | SftpMessage::SftpTransferTick
            | SftpMessage::SftpTransferConflict(..)
            | SftpMessage::SftpTransferQueueReady(..)
            | SftpMessage::SftpTransferNext(..)
            | SftpMessage::SftpTransferItemDone(..)
            | SftpMessage::SftpTransferError(..) => Pass,
            SftpMessage::SftpEditWatchReady(_) => Refuse,
            _ => Drop,
        },
        Message::SidebarFiles(m) => match m {
            SidebarFilesMessage::SidebarFilesMounted(..)
            | SidebarFilesMessage::SidebarFilesListed(..)
            | SidebarFilesMessage::SidebarFilesError(..) => Pass,
            _ => Drop,
        },
        Message::Zmodem(m) => match m {
            ZmodemMessage::ZmodemProgress(..)
            | ZmodemMessage::ZmodemDropRzTimeout(..)
            | ZmodemMessage::ZmodemDelivered { .. }
            | ZmodemMessage::ZmodemMoveFailed { .. }
            | ZmodemMessage::ZmodemDeclined(..)
            | ZmodemMessage::ZmodemOrphansPlaced { .. } => Pass,
            _ => Drop,
        },
        Message::RemoteDesktop(m) => match m {
            RemoteDesktopMessage::RemoteDesktopClientClosed(..)
            | RemoteDesktopMessage::RemoteDesktopLaunched(..)
            | RemoteDesktopMessage::EmbeddedDesktopStarted(..)
            | RemoteDesktopMessage::EmbeddedDesktopEvent(..)
            | RemoteDesktopMessage::EmbeddedDesktopSigningIn(..)
            | RemoteDesktopMessage::EmbeddedDesktopSignedIn(..)
            | RemoteDesktopMessage::EmbeddedDesktopEnded(..)
            | RemoteDesktopMessage::DesktopPointerGrabbed(..) => Pass,
            _ => Drop,
        },
        Message::PortForward(m) => match m {
            PortForwardMessage::PortForwardConnReady(..)
            | PortForwardMessage::PortForwardConnAborted(..)
            | PortForwardMessage::PortForwardProxyOutput(..)
            | PortForwardMessage::PortForwardStarted(..)
            | PortForwardMessage::PortForwardLivenessTick
            | PortForwardMessage::PortForwardRetryTick
            | PortForwardMessage::PortForwardAgentCensus(..) => Pass,
            _ => Drop,
        },
        Message::Cloud(m) => match m {
            CloudMessage::PluginSessionEnded(_) => Pass,
            _ => Drop,
        },

        // Asked by something outside the app.
        Message::Agent(m) => match m {
            AgentMessage::AgentConfirmAsk(_) => Refuse,
            AgentMessage::AgentConfirmTimedOut(_) => Pass,
            AgentMessage::AgentServerToggled(_) => SetupOnly,
            _ => Drop,
        },
        Message::Mcp(m) => match m {
            McpMessage::McpSudoScanned(_) | McpMessage::McpSudoAnswered(_) | McpMessage::McpSudoExpired(_) => Pass,
            McpMessage::McpSudoClaimed(_) => Refuse,
            _ => Drop,
        },

        // The window and the application, not the vault.
        Message::Tabs(m) => match m {
            TabsMessage::MouseMoved(_)
            | TabsMessage::WindowResized(_)
            | TabsMessage::WindowRescaled(..)
            | TabsMessage::WindowMoved(_)
            | TabsMessage::WindowEnsureOnScreen
            | TabsMessage::WindowFocusChanged(_)
            | TabsMessage::WindowDrag
            | TabsMessage::WindowResizeDrag(_)
            | TabsMessage::WindowExpandVertical
            | TabsMessage::WindowMinimize
            | TabsMessage::WindowMaximizeToggle
            | TabsMessage::WindowStateSynced { .. }
            | TabsMessage::WindowFullscreenSettled(..)
            | TabsMessage::WindowFullscreenToggle
            | TabsMessage::FullscreenHintHide
            | TabsMessage::WindowClose
            | TabsMessage::ConfirmCloseWindow { .. }
            | TabsMessage::SsmKeepaliveTick
            | TabsMessage::BusyAnimTick
            | TabsMessage::HideOverlayMenu => Pass,
            _ => Drop,
        },
        // Shows or ends the app. What asks for a host is held until the
        // unlock, and a session's row only brings the window up: the
        // tab it then selects is refused as any other.
        Message::Tray(
            TrayMessage::MenuEvent(_)
            | TrayMessage::IconDoubleClick
            | TrayMessage::Poll
            | TrayMessage::DeepLink(_)
            | TrayMessage::ConnectTarget(_)
            | TrayMessage::Show
            | TrayMessage::Hide
            | TrayMessage::Quit
            | TrayMessage::ConfirmQuit
            | TrayMessage::ActivateSession(_)
            | TrayMessage::OpenHost(_),
        ) => Pass,
        Message::Update(m) => match m {
            UpdateMessage::SettingUpdateChannelChanged(_) | UpdateMessage::SettingToggleAutoCheckUpdates => Drop,
            _ => Pass,
        },
        Message::Plugin(m) => match m {
            PluginMessage::PluginManifestFetched(..) | PluginMessage::PluginInstallDone(..) => Pass,
            _ => Drop,
        },
        Message::Settings(m) => match m {
            SettingsMessage::AutoLockTick
            // For every vault, whichever this window happens to show.
            | SettingsMessage::OsLocked
            | SettingsMessage::AutoReconnectTick
            | SettingsMessage::ConnectAnimTick
            | SettingsMessage::CjkFontReady(..)
            | SettingsMessage::PackFontReady(..)
            | SettingsMessage::RendererInfoLoaded(..)
            | SettingsMessage::OpenH264Fetched(..)
            | SettingsMessage::LocalShellsDetected(..)
            | SettingsMessage::LocalTerminalsRescanned(..)
            | SettingsMessage::DownloadMirrorTestResult(..) => Pass,
            SettingsMessage::SettingToggleHostMonitoring
            | SettingsMessage::SettingToggleNetworkTools
            | SettingsMessage::SettingToggleOfflineMode
            | SettingsMessage::SettingToggleRemoteDesktop
            | SettingsMessage::SettingToggleSftpEnabled
            | SettingsMessage::SettingToggleTmuxManager => SetupOnly,
            _ => Drop,
        },
        Message::Navigation(m) => match m {
            NavigationMessage::ModalNavHover(_) | NavigationMessage::PickOpenChanged(_) => Pass,
            _ => Drop,
        },
        Message::Ai(m) => match m {
            AiMessage::ToggleAiEnabled => SetupOnly,
            _ => Drop,
        },
        Message::Sync(m) => match m {
            // An engine that came up after the lock is stopped by its
            // own handler.
            SyncMessage::EngineSpawned => Pass,
            SyncMessage::ToggleEnabled => SetupOnly,
            _ => Drop,
        },

        // Surfaces and stores of the open vault.
        Message::Editor(_)
        | Message::Monitor(_)
        | Message::Tmux(_)
        | Message::CommandHistory(_)
        | Message::SessionGroup(_)
        | Message::Snippet(_)
        | Message::ProxyIdentity(_)
        | Message::KnownHost(_)
        | Message::History(_)
        | Message::Player(_)
        | Message::NetTools(_)
        | Message::Keys(_)
        | Message::CloudSync(_)
        | Message::SyncSetup(_)
        | Message::Share(_)
        | Message::CopyToClipboard(_)
        | Message::TogglePrivacyReveal => Drop,

        Message::OpenUrl(_) => SetupOnly,
        // The dialog's own action comes back through this gate.
        Message::ClipboardWritten(_)
        | Message::ToastClear
        | Message::ToastDismiss
        | Message::ToastShow(_)
        | Message::ErrorDialogDismiss
        | Message::ErrorDialogRunAction
        | Message::NoOp => Pass,
    }
}

impl Oryxis {
    /// The gate in front of `dispatch_message`: hands the message back
    /// when it may run, or the task that answered it.
    pub(crate) fn pass_lock_gate(&mut self, message: Message) -> Result<Message, Task<Message>> {
        let state = &self.vaults.cur().vault_ui.state;
        if *state == VaultState::Unlocked {
            return Ok(message);
        }
        match lock_gate(&message) {
            LockGate::Pass => Ok(message),
            LockGate::SetupOnly if matches!(state, VaultState::NeedSetup | VaultState::Loading) => Ok(message),
            LockGate::SetupOnly | LockGate::Drop => {
                // The variant can carry what was typed: never logged.
                tracing::debug!("message refused: its vault is not open");
                Err(Task::none())
            }
            LockGate::Refuse => Err(self.refuse_while_locked(message)),
        }
    }

    /// Answer "no" to whoever waits on `message`: a dial parked on a
    /// question nobody can see would otherwise hang until its timeout,
    /// and a session or a file handed over after the lock would stay.
    fn refuse_while_locked(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::Ssh(SshMessage::SshHostKeyVerify(_)) => {
                if let Some(tx) = &self.host_key_response_tx {
                    let _ = tx.try_send(false);
                }
            }
            Message::Ssh(SshMessage::SshProxyCommandVerify(..)) => {
                if let Some(tx) = &self.proxy_command_response_tx {
                    let _ = tx.try_send(false);
                }
            }
            Message::Ssh(SshMessage::SshKbiPrompt(..)) => {
                if let Some(tx) = &self.kbi_response_tx {
                    let _ = tx.try_send(None);
                }
            }
            Message::Ssh(SshMessage::SshNoCommonAlgo { .. }) => {
                // As its Cancel: the dial already failed, only the
                // surfaces waiting on it have to hear it.
                return self.handle_ssh(SshMessage::LegacyAlgoCancel);
            }
            Message::Ssh(SshMessage::SshConnected(pane_id, session)) => {
                session.close();
                return self.refuse_dial(pane_id);
            }
            Message::Ssh(SshMessage::ReuseFailedDialFresh(pane_id)) => return self.refuse_dial(pane_id),
            Message::Sftp(SftpMessage::SftpEditWatchReady(session)) => {
                // Nobody watches the copy, so it is not left behind. The
                // application may hold it open: then the launch sweep of
                // the temp files takes it.
                let _ = std::fs::remove_file(&session.temp_path);
            }
            Message::Agent(AgentMessage::AgentConfirmAsk(card)) => {
                // The agent serves every open vault's keys; a locked
                // one's are gone from it. Any window can ask.
                if self.vaults.all().any(|v| v.unlocked()) {
                    return self.handle_agent(AgentMessage::AgentConfirmAsk(card));
                }
                card.respond(false);
            }
            Message::Mcp(McpMessage::McpSudoClaimed(claimed)) => self.mcp_sudo_refuse_locked(*claimed),
            m => return crate::dispatch::unrouted(m),
        }
        Task::none()
    }

    /// A dial that would only finish now: nothing opens while locked.
    fn refuse_dial(&mut self, pane_id: uuid::Uuid) -> Task<Message> {
        self.pending_reuse_keys.remove(&pane_id);
        if self.pane_tab_index(pane_id).is_none() {
            return Task::none();
        }
        let said = crate::i18n::t("dial_refused_locked").to_string();
        // The progress card's own dial, or one that runs in its pane (a
        // reconnect, a split): the second kind is retried after the
        // unlock.
        self.handle_ssh(if self.connecting.as_ref().is_some_and(|c| c.pane_id == pane_id) {
            SshMessage::SshError(pane_id, said)
        } else {
            SshMessage::PaneConnectError(pane_id, said)
        })
    }

    /// Whether the error dialog up may show over a vault that is not
    /// open. On the lock screen only what leaves the app or locks more:
    /// the text of any other names what is in the vault, and its button
    /// acts on it. Those wait for the unlock. The first-run and
    /// failed-open screens have nothing to hide.
    pub(crate) fn error_dialog_shown(&self) -> bool {
        let Some(dialog) = &self.error_dialog else {
            return false;
        };
        if self.vaults.cur().vault_ui.state != VaultState::Locked {
            return true;
        }
        dialog.action.as_ref().is_some_and(|a| lock_safe_action(&a.message))
    }
}

fn lock_safe_action(message: &Message) -> bool {
    match message {
        Message::InWindow(_, inner) | Message::ForVault(_, inner) => lock_safe_action(inner),
        Message::Tabs(TabsMessage::ConfirmCloseWindow { .. })
        | Message::Tray(TrayMessage::ConfirmQuit)
        | Message::MultiVault(MultiVaultMessage::LockAllVaultsConfirmed) => true,
        _ => false,
    }
}
