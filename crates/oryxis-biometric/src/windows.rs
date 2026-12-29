//! Windows provider: the secret is encrypted under a Windows Hello key.
//!
//! Each vault gets its own Hello key (`KeyCredentialManager`, held by the
//! TPM where there is one). The key can only sign, and every signature
//! raises the Hello prompt (face / fingerprint / PIN), so the signature of a
//! stored random challenge is what the master password is encrypted under
//! (`wrap.rs`). Credential Manager holds the challenge and the ciphertext:
//! any process of the user can read that entry, and it is worth nothing
//! without the gesture.
//!
//! The format before this one (`LEGACY_PREFIX`) stored the master password
//! itself and only asked for Hello ahead of the read, so any process of the
//! user could take it with one `CredReadW`. It is never read again, only
//! deleted.
//!
//! What this does not stop: a program of the same user can ask Windows for a
//! signature with this key too, which puts a Hello prompt on screen. The
//! gesture is the consent, so a prompt nobody asked for is to be cancelled.
//!
//! # Checks by hand
//!
//! The tests cover the format against a fake key. Everything that needs a
//! person in front of a Hello prompt is this list, for any change here:
//!
//! 1. Settings > Security, switch Windows Hello unlock on: up to three
//!    prompts (make the key, then the two signatures of the determinism
//!    check), and the switch turns on after the last one.
//! 2. Cancel at the first, the second and the third prompt: the switch stays
//!    off, a message says so, `cmdkey /list` shows no `OryxisVaultHello:`
//!    entry.
//! 3. Lock, unlock with Hello: ONE prompt, on top and focused (it belongs to
//!    another process, see [`PromptFocus`]). Try it from a maximised and a
//!    fullscreen window, with the keyboard only, and on a second monitor.
//! 4. Cancel the unlock prompt: the password field comes up, and Hello still
//!    works on the next try.
//! 5. Press Enter several times on the lock screen: one prompt, not a queue.
//! 6. Change the master password: one prompt, and Hello opens the vault with
//!    the new one. Cancel that prompt instead: Hello unlock is switched off
//!    and a message says so.
//! 7. Upgrade: with an entry `OryxisVaultUnlock:bio1:...` present, start the
//!    app: the entry is gone before the unlock, the lock screen asks for the
//!    password, and a message asks to switch Hello on again.
//! 8. Remove the PIN in Windows Settings and set a new one: the unlock fails
//!    with "set it up again" (not a crash, not a wrong password), and
//!    switching it on again works.
//! 9. Two vaults enrolled: each opens with its own entry; deleting one
//!    leaves the other working.
//! 10. Set a password during the first run with the box ticked: the prompts
//!     come after the vault opened, and a cancel leaves the vault usable.

use std::future::IntoFuture;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use windows::core::{w, Interface, HSTRING, PCWSTR, PWSTR};
use windows::Security::Credentials::{
    KeyCredential, KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialRetrievalResult,
    KeyCredentialStatus,
};
use windows::Security::Cryptography::CryptographicBuffer;
use windows::Win32::Foundation::{ERROR_NOT_FOUND, HWND};
use windows::Win32::Security::Credentials::{
    CredDeleteW, CredEnumerateW, CredFree, CredReadW, CredWriteW, CREDENTIALW, CRED_PERSIST_LOCAL_MACHINE,
    CRED_TYPE_GENERIC,
};
use windows::Win32::System::Com::CoIncrementMTAUsage;
use windows::Win32::System::WinRT::IBufferByteAccess;
use windows::Win32::UI::WindowsAndMessaging::{
    FindWindowW, GetForegroundWindow, GetWindowThreadProcessId, IsWindowVisible, SetForegroundWindow,
};
use zeroize::{Zeroize, Zeroizing};

use crate::provider::{BioError, BiometricProvider};
use crate::wrap::{self, Signer};

/// Ensure the process has a COM multithreaded apartment so the WinRT calls
/// work from an arbitrary thread. The prompting calls run on a Tokio
/// blocking thread that never initialized an apartment, and WinRT delegates
/// to COM, so without this they fail with `CO_E_NOTINITIALIZED`.
/// `CoIncrementMTAUsage` guarantees an MTA for the process lifetime and lets
/// any thread that hasn't explicitly joined an apartment (STA on the UI
/// thread, none on a worker) use it. Cheap; the returned cookie is
/// intentionally leaked to keep the MTA alive. A thread already in an STA
/// (the winit main thread) keeps using its STA, which WinRT also supports.
fn ensure_com_apartment() {
    // Errors here are non-fatal: a failure just means the subsequent WinRT
    // call will surface its own error, which we already map to Backend.
    let _ = unsafe { CoIncrementMTAUsage() };
}

/// Prefix of the Credential Manager entry (challenge + ciphertext) and of
/// the Hello key's name; the per-vault account is appended to both.
const TARGET_PREFIX: &str = "OryxisVaultHello:";

/// Prefix of the retired entries, which hold a master password in clear to
/// every process of the user. Only ever deleted.
const LEGACY_PREFIX: &str = "OryxisVaultUnlock:";

pub struct WindowsHello;

impl WindowsHello {
    pub fn new() -> Self {
        Self
    }
}

impl Default for WindowsHello {
    fn default() -> Self {
        Self::new()
    }
}

fn name_of(account: &str) -> HSTRING {
    HSTRING::from(format!("{TARGET_PREFIX}{account}"))
}

fn backend(e: windows::core::Error) -> BioError {
    BioError::Backend(e.message())
}

// ── The Hello key ──

/// Map a Hello outcome that is not success to the contract.
fn status_error(status: KeyCredentialStatus) -> BioError {
    match status {
        // The key went with a removed PIN or a reset of Windows Hello.
        KeyCredentialStatus::NotFound => BioError::Invalidated,
        KeyCredentialStatus::UserCanceled | KeyCredentialStatus::UserPrefersPassword => BioError::Denied,
        KeyCredentialStatus::SecurityDeviceLocked => {
            BioError::Backend("the security device (TPM) is locked".into())
        }
        other => BioError::Backend(format!("Windows Hello status {}", other.0)),
    }
}

fn key_of(result: KeyCredentialRetrievalResult) -> Result<KeyCredential, BioError> {
    match result.Status().map_err(backend)? {
        KeyCredentialStatus::Success => result.Credential().map_err(backend),
        other => Err(status_error(other)),
    }
}

/// Make the vault's Hello key anew, replacing one that is there. Prompts.
fn create_key(account: &str) -> Result<KeyCredential, BioError> {
    let _focus = PromptFocus::start();
    let op = KeyCredentialManager::RequestCreateAsync(
        &name_of(account),
        KeyCredentialCreationOption::ReplaceExisting,
    )
    .map_err(backend)?;
    key_of(pollster::block_on(op.into_future()).map_err(backend)?)
}

/// Look the vault's Hello key up. No prompt; signing with it is what asks.
fn open_key(account: &str) -> Result<KeyCredential, BioError> {
    let op = KeyCredentialManager::OpenAsync(&name_of(account)).map_err(backend)?;
    key_of(pollster::block_on(op.into_future()).map_err(backend)?)
}

/// Best effort: a key left behind opens nothing once the entry is gone.
fn delete_key(account: &str) {
    let result = KeyCredentialManager::DeleteAsync(&name_of(account))
        .and_then(|op| pollster::block_on(op.into_future()));
    if let Err(e) = result {
        // Also what a key that never existed answers.
        tracing::debug!("Windows Hello key not deleted: {}", e.message());
    }
}

impl Signer for KeyCredential {
    fn sign(&self, message: &[u8]) -> Result<Zeroizing<Vec<u8>>, BioError> {
        let _focus = PromptFocus::start();
        let data = CryptographicBuffer::CreateFromByteArray(message).map_err(backend)?;
        let op = self.RequestSignAsync(&data).map_err(backend)?;
        let result = pollster::block_on(op.into_future()).map_err(backend)?;
        match result.Status().map_err(backend)? {
            KeyCredentialStatus::Success => {}
            other => return Err(status_error(other)),
        }
        let buffer = result.Result().map_err(backend)?;
        let len = buffer.Length().map_err(backend)? as usize;
        let access: IBufferByteAccess = buffer.cast().map_err(backend)?;
        // SAFETY: the pointer is valid for `Length` bytes while `buffer`
        // lives, and nobody else holds this result.
        unsafe {
            let ptr = access.Buffer().map_err(backend)?;
            if ptr.is_null() || len == 0 {
                return Err(BioError::Backend("Windows Hello returned no signature".into()));
            }
            let bytes = std::slice::from_raw_parts_mut(ptr, len);
            let signature = Zeroizing::new(bytes.to_vec());
            // The signature opens the entry, so the copy WinRT is about to
            // free is wiped like a key.
            bytes.zeroize();
            Ok(signature)
        }
    }
}

/// Brings the Hello prompt to the front while it is up.
///
/// `KeyCredentialManager` takes no owner window (the `UserConsentVerifier`
/// this replaces did, through its interop interface), and the prompt of a
/// desktop app is drawn by another process, so it can open behind the app or
/// without the keyboard. Only the foreground process may hand the foreground
/// over, so this runs only when the window in front is ours, as it is when
/// the user has just asked to unlock.
struct PromptFocus(Arc<AtomicBool>);

impl PromptFocus {
    fn start() -> Self {
        let done = Arc::new(AtomicBool::new(false));
        if foreground_is_ours() {
            let done = done.clone();
            std::thread::spawn(move || {
                let mut raised = HWND::default();
                while !done.load(Ordering::Relaxed) {
                    let prompt = unsafe { FindWindowW(w!("Credential Dialog Xaml Host"), PCWSTR::null()) };
                    // Once per window: a user who then clicks elsewhere is
                    // not pulled back.
                    if let Ok(prompt) = prompt
                        && prompt != raised
                        && unsafe { IsWindowVisible(prompt) }.as_bool()
                    {
                        let _ = unsafe { SetForegroundWindow(prompt) };
                        raised = prompt;
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
            });
        }
        Self(done)
    }
}

impl Drop for PromptFocus {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

fn foreground_is_ours() -> bool {
    let mut pid = 0u32;
    unsafe { GetWindowThreadProcessId(GetForegroundWindow(), Some(&mut pid)) };
    pid == std::process::id()
}

// ── The Credential Manager entry ──

fn write_entry(target: &HSTRING, blob: &mut [u8]) -> Result<(), BioError> {
    let cred = CREDENTIALW {
        Type: CRED_TYPE_GENERIC,
        // CredWriteW copies the string; casting the const pointer to
        // mut is sound because the call does not mutate it.
        TargetName: PWSTR(target.as_ptr() as *mut u16),
        CredentialBlobSize: blob.len() as u32,
        CredentialBlob: blob.as_mut_ptr(),
        Persist: CRED_PERSIST_LOCAL_MACHINE,
        ..Default::default()
    };
    // Overwrites an existing entry of the same target.
    unsafe { CredWriteW(&cred, 0) }.map_err(backend)
}

/// The stored bytes, `None` when there is no entry.
fn read_entry(target: &HSTRING) -> Result<Option<Vec<u8>>, BioError> {
    let mut pcred: *mut CREDENTIALW = std::ptr::null_mut();
    unsafe {
        if let Err(e) = CredReadW(PCWSTR(target.as_ptr()), CRED_TYPE_GENERIC, None, &mut pcred) {
            return if e.code() == ERROR_NOT_FOUND.to_hresult() { Ok(None) } else { Err(backend(e)) };
        }
        // CredReadW is documented to set the out pointer on success,
        // but nothing in the type system proves it; guard instead of
        // dereferencing blindly so a misbehaving credential provider
        // can't make us touch null (CodeQL rust/access-invalid-pointer).
        let Some(cred) = std::ptr::NonNull::new(pcred) else {
            return Err(BioError::Backend(
                "CredReadW succeeded but returned a null credential".into(),
            ));
        };
        // An empty credential may carry a null CredentialBlob, and
        // from_raw_parts requires a non-null pointer even for a
        // zero-length slice.
        let blob = if cred.as_ref().CredentialBlob.is_null() {
            Vec::new()
        } else {
            std::slice::from_raw_parts(cred.as_ref().CredentialBlob, cred.as_ref().CredentialBlobSize as usize)
                .to_vec()
        };
        CredFree(cred.as_ptr() as *const core::ffi::c_void);
        Ok(Some(blob))
    }
}

/// Delete an entry; one that is not there is success.
fn delete_entry(target: &HSTRING) -> Result<(), BioError> {
    match unsafe { CredDeleteW(PCWSTR(target.as_ptr()), CRED_TYPE_GENERIC, None) } {
        Ok(()) => Ok(()),
        Err(e) if e.code() == ERROR_NOT_FOUND.to_hresult() => Ok(()),
        Err(e) => Err(backend(e)),
    }
}

/// Delete every entry of the retired format, whichever vault it was for: the
/// account is a hash of the vault's path, so the entry of a vault that was
/// moved since is out of [`BiometricProvider::purge_legacy`]'s reach. Run
/// after a successful enrollment, that is with the user at the machine and
/// not from every process that happens to open a vault.
fn purge_every_legacy_entry() {
    let filter = HSTRING::from(format!("{LEGACY_PREFIX}bio1:*"));
    let mut count = 0u32;
    let mut list: *mut *mut CREDENTIALW = std::ptr::null_mut();
    // An error is "none found" in the ordinary case.
    if unsafe { CredEnumerateW(PCWSTR(filter.as_ptr()), None, &mut count, &mut list) }.is_err() || list.is_null() {
        return;
    }
    // SAFETY: CredEnumerateW returned `count` valid pointers in one block,
    // freed once below, after the last use of what it points to.
    unsafe {
        for &cred in std::slice::from_raw_parts(list, count as usize) {
            if let Some(cred) = cred.as_ref()
                && !cred.TargetName.is_null()
                && let Err(e) = delete_entry(&HSTRING::from_wide(cred.TargetName.as_wide()))
            {
                tracing::warn!("an old biometric entry was not deleted: {e}");
            }
        }
        CredFree(list as *const core::ffi::c_void);
    }
}

impl BiometricProvider for WindowsHello {
    /// True once the user has a Hello PIN (which every Hello key needs).
    fn is_available(&self) -> bool {
        ensure_com_apartment();
        KeyCredentialManager::IsSupportedAsync()
            .and_then(|op| pollster::block_on(op.into_future()))
            .unwrap_or(false)
    }

    fn enroll_prompts(&self) -> bool {
        true
    }

    fn is_enrolled(&self, account: &str) -> bool {
        matches!(read_entry(&name_of(account)), Ok(Some(blob)) if wrap::is_readable(&blob))
    }

    fn purge_legacy(&self, account: &str) -> Result<(), BioError> {
        delete_entry(&HSTRING::from(format!("{LEGACY_PREFIX}{account}")))
    }

    fn enroll(&self, account: &str, secret: &str) -> Result<(), BioError> {
        ensure_com_apartment();
        // The new key replaces the one an existing entry depends on, so the
        // entry goes first: nothing half-replaced is left if this stops.
        delete_entry(&name_of(account))?;
        let result = create_key(account)
            .and_then(|key| wrap::seal(&key, account, secret))
            .and_then(|mut blob| write_entry(&name_of(account), &mut blob));
        match result {
            Ok(()) => purge_every_legacy_entry(),
            Err(_) => delete_key(account),
        }
        result
    }

    fn refresh(&self, account: &str, secret: &str) -> Result<(), BioError> {
        ensure_com_apartment();
        let name = name_of(account);
        let old = read_entry(&name)?.ok_or(BioError::NotEnrolled)?;
        let mut blob = wrap::reseal(&open_key(account)?, account, &old, secret)?;
        write_entry(&name, &mut blob)
    }

    /// `_prompt` has nowhere to go: the text of a signing prompt is
    /// Windows' own.
    fn retrieve(&self, account: &str, _prompt: &str) -> Result<Zeroizing<String>, BioError> {
        ensure_com_apartment();
        let blob = read_entry(&name_of(account))?.ok_or(BioError::NotEnrolled)?;
        wrap::open(&open_key(account)?, account, &blob)
    }

    fn clear(&self, account: &str) -> Result<(), BioError> {
        ensure_com_apartment();
        let entry = delete_entry(&name_of(account));
        let legacy = self.purge_legacy(account);
        delete_key(account);
        entry.and(legacy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The calls that must never prompt, against an account nobody has:
    /// they only look things up, so this is safe on a developer's machine.
    #[test]
    fn looking_up_a_vault_that_never_enrolled_is_silent() {
        let hello = WindowsHello::new();
        let account = "test:no-such-vault";
        assert!(!hello.is_enrolled(account));
        hello.purge_legacy(account).unwrap();
        assert!(matches!(hello.retrieve(account, "Unlock"), Err(BioError::NotEnrolled)));
        assert!(matches!(hello.refresh(account, "pw"), Err(BioError::NotEnrolled)));
        println!("Windows Hello keys supported here: {}", hello.is_available());
    }

    #[test]
    fn a_cancelled_prompt_keeps_the_enrollment_and_a_missing_key_ends_it() {
        assert!(matches!(status_error(KeyCredentialStatus::UserCanceled), BioError::Denied));
        assert!(matches!(status_error(KeyCredentialStatus::UserPrefersPassword), BioError::Denied));
        assert!(matches!(status_error(KeyCredentialStatus::NotFound), BioError::Invalidated));
        assert!(matches!(status_error(KeyCredentialStatus::UnknownError), BioError::Backend(_)));
    }

    #[test]
    fn the_current_and_the_retired_entry_never_share_a_name() {
        assert!(!TARGET_PREFIX.starts_with(LEGACY_PREFIX) && !LEGACY_PREFIX.starts_with(TARGET_PREFIX));
    }
}
