//! Identity CRUD, split out of `dispatch_keys` (mirroring the vault
//! store's file-per-entity discipline): panel open/close, form
//! fields, save / edit / delete, the per-card context menu, and the
//! keychain ADD split-button menu. Called from `handle_keys`.

#![allow(clippy::result_large_err)]

use iced::Task;

use oryxis_core::models::identity::Identity;

use crate::app::{KeysMessage, Message, Oryxis};
use crate::state::{OverlayContent, OverlayState};

impl Oryxis {
    pub(super) fn handle_keys_identities(
        &mut self,
        message: KeysMessage,
    ) -> Result<Task<Message>, KeysMessage> {
        match message {
            // ── Identities ──
            KeysMessage::ShowIdentityPanel => {
                self.vaults.cur_mut().panels.identity_panel = true;
                self.vaults.cur_mut().identity_form.label.clear();
                self.vaults.cur_mut().identity_form.username.clear();
                // SecretInput::clear also drops the touched flag.
                self.vaults.cur_mut().identity_form.password.clear();
                self.vaults.cur_mut().identity_form.key = None;
                self.vaults.cur_mut().identity_form.password_visible = false;
                self.vaults.cur_mut().identity_form.has_existing_password = false;
                self.vaults.cur_mut().identity_form.editing_id = None;
                self.vaults.cur_mut().identity_context_menu = None;
                self.overlay = None;
            }
            KeysMessage::HideIdentityPanel => {
                self.vaults.cur_mut().panels.identity_panel = false;
            }
            KeysMessage::IdentityLabelChanged(v) => {
                self.vaults.cur_mut().identity_form.label = v;
            }
            KeysMessage::IdentityUsernameChanged(v) => {
                self.vaults.cur_mut().identity_form.username = v;
            }
            KeysMessage::IdentityPasswordChanged(v) => {
                self.vaults.cur_mut().identity_form.password.set(v.into_inner());
            }
            KeysMessage::IdentityTogglePasswordVisibility => {
                self.vaults.cur_mut().identity_form.password_visible = !self.vaults.cur_mut().identity_form.password_visible;
            }
            KeysMessage::IdentityKeyChanged(v) => {
                self.vaults.cur_mut().identity_form.key = if v == "(none)" { None } else { Some(v) };
            }
            KeysMessage::SaveIdentity => {
                if self.vaults.cur().identity_form.label.trim().is_empty() {
                    return Ok(Task::none());
                }
                let mut identity = if let Some(id) = self.vaults.cur().identity_form.editing_id {
                    self.vaults.cur().identities.iter().find(|i| i.id == id).cloned()
                        .unwrap_or_else(|| Identity::new(""))
                } else {
                    Identity::new("")
                };
                identity.label = self.vaults.cur().identity_form.label.clone();
                identity.username = if self.vaults.cur().identity_form.username.is_empty() {
                    None
                } else {
                    Some(self.vaults.cur().identity_form.username.clone())
                };
                identity.key_id = self.vaults.cur().identity_form.key.as_ref().and_then(|label| {
                    self.vaults.cur().keys.iter().find(|k| k.label == *label).map(|k| k.id)
                });
                identity.updated_at = chrono::Utc::now();

                // Tri-state: untouched preserves the stored password,
                // cleared removes it, typed stores (SecretInput::resolve).
                let password = self.vaults.cur().identity_form.password.resolve();

                if let Some(vault) = &self.vaults.cur().store {
                    let _ = vault.save_identity(&identity, password);
                    self.load_data_from_vault();
                }
                self.vaults.cur_mut().panels.identity_panel = false;
            }
            KeysMessage::EditIdentity(idx) => {
                let ov = self.vaults.cur_mut();
                if let Some(identity) = ov.identities.get(idx) {
                    ov.identity_form.editing_id = Some(identity.id);
                    ov.identity_form.label = identity.label.clone();
                    ov.identity_form.username = identity.username.clone().unwrap_or_default();
                    ov.identity_form.password.clear();
                    ov.identity_form.password_visible = false;
                    ov.identity_form.has_existing_password = ov.store.as_ref()
                        .and_then(|v| v.get_identity_password(&identity.id).ok().flatten())
                        .is_some();
                    ov.identity_form.key = identity.key_id.and_then(|kid| {
                        ov.keys.iter().find(|k| k.id == kid).map(|k| k.label.clone())
                    });
                    ov.panels.identity_panel = true;
                    ov.identity_context_menu = None;
                    self.overlay = None;
                }
            }
            KeysMessage::RequestDeleteIdentity(idx) => {
                if let Some(identity) = self.vaults.cur().identities.get(idx) {
                    let name = identity.label.clone();
                    self.confirm_remove(name, Message::Keys(KeysMessage::DeleteIdentity(idx)));
                }
            }
            KeysMessage::DeleteIdentity(idx) => {
                if let Some(identity) = self.vaults.cur().identities.get(idx) {
                    let id = identity.id;
                    if let Some(vault) = &self.vaults.cur().store {
                        let _ = vault.delete_identity(&id);
                        self.load_data_from_vault();
                    }
                }
                self.vaults.cur_mut().identity_context_menu = None;
                self.overlay = None;
            }
            KeysMessage::ShowIdentityMenu(idx) => {
                if self.vaults.cur().identity_context_menu == Some(idx) {
                    self.vaults.cur_mut().identity_context_menu = None;
                    self.overlay = None;
                } else {
                    self.vaults.cur_mut().identity_context_menu = Some(idx);
                    let anchor = self.keynav_take_menu_anchor();
                    self.overlay = Some(OverlayState {
                        content: OverlayContent::IdentityActions(idx),
                        x: anchor.0,
                        y: anchor.1,
                    });
                }
            }
            KeysMessage::ToggleKeychainAddMenu => {
                // The overlay itself says whether the menu is up: a flag
                // beside it went stale on every entry that replaced the
                // menu with a panel, and the next click then "closed" a
                // menu nobody saw.
                let menu_open = self
                    .overlay
                    .as_ref()
                    .is_some_and(|o| matches!(o.content, OverlayContent::KeychainAdd));
                if menu_open {
                    self.overlay = None;
                } else {
                    // Opening the ADD menu closes any open editor panel
                    // (import / generate / identity). The menu's entries
                    // just reopen one of those, so a stale panel behind the
                    // menu is never wanted, and leaving it open mis-anchored
                    // the menu on top of the panel (the generate panel was
                    // not even counted in panel_width below).
                    self.vaults.cur_mut().panels.key_panel = false;
                    self.vaults.cur_mut().panels.key_generate_panel = false;
                    self.vaults.cur_mut().panels.identity_panel = false;
                    // Anchor below the split button, on its real drawn
                    // bounds, so the menu follows the button through every
                    // layout. The button leads the header, so closing a
                    // panel (trailing edge) does not move it. No
                    // panel is open now (closed just above), so the
                    // fallback estimate spans the full width.
                    // Sync with `overlay_menu_width` (KeychainAdd = the
                    // 150 default).
                    let menu_width = 150.0;
                    let (x, y) = self.toolbar_menu_anchor(
                        &self.toolbar_split_btn_bounds,
                        menu_width,
                        0.0,
                    );
                    self.overlay = Some(OverlayState {
                        content: OverlayContent::KeychainAdd,
                        x,
                        y,
                    });
                }
            }

            m => return Err(m),
        }
        Ok(Task::none())
    }
}
