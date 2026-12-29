//! The secret at rest for a keystore that can only SIGN (Windows Hello).
//!
//! `KeyCredentialManager` hands out a per-user key whose private half never
//! leaves the platform and whose one operation, signing, raises the Hello
//! prompt. So the prompt is turned into a decryption key: a random challenge
//! is stored in clear, its signature is the input of the wrapping key, and
//! what sits on disk (challenge + ciphertext) opens for nobody who cannot
//! make the user answer the prompt.
//!
//! That needs the same challenge to give the same signature every time. It
//! holds for RSA PKCS#1 v1.5, which is what Windows Hello produces, and not
//! for randomised schemes, so [`seal`] signs twice and refuses to enroll when
//! the two differ: the alternative is a vault secret that never opens again.
//!
//! Layout, all fixed offsets:
//!
//! ```text
//! magic "CMWH" | version 1 | challenge 32 | nonce 24 | ciphertext + tag
//! ```
//!
//! Magic, version, challenge and the account are authenticated, so a blob
//! copied to another vault's entry does not open there. The plaintext is
//! length-prefixed and padded: the stored entry is readable by every process
//! of the user, and its size must not say how long the password is.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::XChaCha20Poly1305;
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::provider::BioError;

const MAGIC: &[u8; 4] = b"CMWH";
const VERSION: u8 = 1;
const CHALLENGE_LEN: usize = 32;
const NONCE_LEN: usize = 24;
const HEADER_LEN: usize = MAGIC.len() + 1 + CHALLENGE_LEN;
const TAG_LEN: usize = 16;
/// The padded plaintext is a multiple of this.
const PAD_BLOCK: usize = 64;
/// Shorter than any signature the platform makes (RSA-2048 is 256 bytes).
/// An empty or stub answer would derive a key from public data alone.
const MIN_SIGNATURE_LEN: usize = 64;

/// Domain separation. The signed message and the derived key each name what
/// they are for, so neither can stand in for another use of the same key.
const SIGN_CONTEXT: &[u8] = b"cryptimus/vault-unlock/hello/v1/challenge\0";
const KEY_CONTEXT: &[u8] = b"cryptimus/vault-unlock/hello/v1/wrapping-key\0";

/// The one thing asked of the platform. Every call is a user gesture; the
/// tests stand in a fake so the format is covered without one.
pub(crate) trait Signer {
    fn sign(&self, message: &[u8]) -> Result<Zeroizing<Vec<u8>>, BioError>;
}

/// Wrap `secret` under a fresh challenge. Two gestures (see the module note).
pub(crate) fn seal(signer: &dyn Signer, account: &str, secret: &str) -> Result<Vec<u8>, BioError> {
    let challenge = random::<CHALLENGE_LEN>()?;
    let first = checked_sign(signer, account, &challenge)?;
    let second = checked_sign(signer, account, &challenge)?;
    if first != second {
        return Err(BioError::Backend(
            "the platform key does not sign the same way twice, so nothing can be locked to it".into(),
        ));
    }
    encrypt(&wrapping_key(&first, account, &challenge), account, &challenge, secret)
}

/// Unwrap a blob. One gesture.
pub(crate) fn open(signer: &dyn Signer, account: &str, blob: &[u8]) -> Result<Zeroizing<String>, BioError> {
    let parsed = Parsed::of(blob)?;
    let signature = checked_sign(signer, account, parsed.challenge)?;
    decrypt(&wrapping_key(&signature, account, parsed.challenge), account, &parsed)
}

/// Replace the secret in `blob` (a rotated password). One gesture: the key
/// proves itself by opening the old blob, so it needs no second signature.
pub(crate) fn reseal(
    signer: &dyn Signer,
    account: &str,
    blob: &[u8],
    new_secret: &str,
) -> Result<Vec<u8>, BioError> {
    let parsed = Parsed::of(blob)?;
    let signature = checked_sign(signer, account, parsed.challenge)?;
    let key = wrapping_key(&signature, account, parsed.challenge);
    decrypt(&key, account, &parsed)?;
    encrypt(&key, account, parsed.challenge, new_secret)
}

/// Whether `blob` has the shape this build reads. Says nothing about whether
/// the key behind it still exists, which only a gesture can tell.
pub(crate) fn is_readable(blob: &[u8]) -> bool {
    Parsed::of(blob).is_ok()
}

struct Parsed<'a> {
    header: &'a [u8],
    challenge: &'a [u8],
    nonce: &'a [u8],
    ciphertext: &'a [u8],
}

impl<'a> Parsed<'a> {
    fn of(blob: &'a [u8]) -> Result<Self, BioError> {
        // A damaged entry, or one of a format this build does not know, is
        // an enrollment that is gone: the way out is to enroll again.
        if blob.len() < HEADER_LEN + NONCE_LEN + PAD_BLOCK + TAG_LEN
            || &blob[..MAGIC.len()] != MAGIC
            || blob[MAGIC.len()] != VERSION
        {
            return Err(BioError::Invalidated);
        }
        let (header, rest) = blob.split_at(HEADER_LEN);
        let (nonce, ciphertext) = rest.split_at(NONCE_LEN);
        Ok(Self { header, challenge: &header[MAGIC.len() + 1..], nonce, ciphertext })
    }
}

fn random<const N: usize>() -> Result<[u8; N], BioError> {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).map_err(|e| BioError::Backend(format!("OS RNG: {e}")))?;
    Ok(buf)
}

fn checked_sign(signer: &dyn Signer, account: &str, challenge: &[u8]) -> Result<Zeroizing<Vec<u8>>, BioError> {
    let message = [SIGN_CONTEXT, account.as_bytes(), b"\0", challenge].concat();
    let signature = signer.sign(&message)?;
    if signature.len() < MIN_SIGNATURE_LEN {
        return Err(BioError::Backend(format!(
            "the platform key returned a {}-byte signature",
            signature.len()
        )));
    }
    Ok(signature)
}

fn wrapping_key(signature: &[u8], account: &str, challenge: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(challenge), signature)
        .expand_multi_info(&[KEY_CONTEXT, account.as_bytes()], key.as_mut())
        .expect("32 bytes is a valid HKDF-SHA256 length");
    key
}

fn aad(header: &[u8], account: &str) -> Vec<u8> {
    [header, account.as_bytes()].concat()
}

fn encrypt(key: &[u8; 32], account: &str, challenge: &[u8], secret: &str) -> Result<Vec<u8>, BioError> {
    let len = u16::try_from(secret.len()).map_err(|_| BioError::Backend("the secret is too long".into()))?;
    // Sized up front: growing would leave an unwiped copy behind.
    let padded = (2 + secret.len()).next_multiple_of(PAD_BLOCK);
    let mut plain = Zeroizing::new(Vec::with_capacity(padded));
    plain.extend_from_slice(&len.to_le_bytes());
    plain.extend_from_slice(secret.as_bytes());
    plain.resize(padded, 0);

    let nonce = random::<NONCE_LEN>()?;
    let mut blob = Vec::with_capacity(HEADER_LEN + NONCE_LEN + padded + TAG_LEN);
    blob.extend_from_slice(MAGIC);
    blob.push(VERSION);
    blob.extend_from_slice(challenge);
    let ciphertext = XChaCha20Poly1305::new(key.into())
        .encrypt(&nonce.into(), Payload { msg: plain.as_slice(), aad: &aad(&blob, account) })
        .map_err(|_| BioError::Backend("wrapping the secret failed".into()))?;
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ciphertext);
    Ok(blob)
}

fn decrypt(key: &[u8; 32], account: &str, parsed: &Parsed<'_>) -> Result<Zeroizing<String>, BioError> {
    let nonce: [u8; NONCE_LEN] = parsed.nonce.try_into().map_err(|_| BioError::Invalidated)?;
    // A failed tag is a different key (Hello was reset and the credential
    // made anew) or a touched entry. Neither opens on a second try.
    let plain = XChaCha20Poly1305::new(key.into())
        .decrypt(&nonce.into(), Payload { msg: parsed.ciphertext, aad: &aad(parsed.header, account) })
        .map(Zeroizing::new)
        .map_err(|_| BioError::Invalidated)?;
    let (len, rest) = plain.split_first_chunk::<2>().ok_or(BioError::Invalidated)?;
    let secret = rest.get(..u16::from_le_bytes(*len) as usize).ok_or(BioError::Invalidated)?;
    let secret = std::str::from_utf8(secret).map_err(|_| BioError::Invalidated)?;
    Ok(Zeroizing::new(secret.to_owned()))
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};

    use sha2::Digest;

    use super::*;

    /// Stands in for the platform key: deterministic like PKCS#1 v1.5, and
    /// counts the gestures it was asked for.
    struct FakeKey {
        id: u8,
        asked: Cell<usize>,
        randomised: bool,
        deny: Cell<bool>,
        len: usize,
        messages: RefCell<Vec<Vec<u8>>>,
    }

    impl FakeKey {
        fn new(id: u8) -> Self {
            Self {
                id,
                asked: Cell::new(0),
                randomised: false,
                deny: Cell::new(false),
                len: 256,
                messages: RefCell::default(),
            }
        }
    }

    impl Signer for FakeKey {
        fn sign(&self, message: &[u8]) -> Result<Zeroizing<Vec<u8>>, BioError> {
            if self.deny.get() {
                return Err(BioError::Denied);
            }
            self.asked.set(self.asked.get() + 1);
            self.messages.borrow_mut().push(message.to_vec());
            let salt = if self.randomised { self.asked.get() } else { 0 };
            let block = Sha256::new()
                .chain_update([self.id])
                .chain_update(salt.to_le_bytes())
                .chain_update(message)
                .finalize();
            Ok(Zeroizing::new(block.iter().copied().cycle().take(self.len).collect()))
        }
    }

    #[test]
    fn round_trip_costs_two_gestures_to_enroll_and_one_to_unlock() {
        let key = FakeKey::new(1);
        for secret in ["hunter2", "", "pässwörd", &"x".repeat(1500)] {
            key.asked.set(0);
            let blob = seal(&key, "vault:a", secret).unwrap();
            assert_eq!(key.asked.get(), 2);
            assert!(is_readable(&blob));
            assert_eq!(open(&key, "vault:a", &blob).unwrap().as_str(), secret);
            assert_eq!(key.asked.get(), 3);
        }
    }

    #[test]
    fn a_key_that_signs_differently_each_time_cannot_enroll() {
        let key = FakeKey { randomised: true, ..FakeKey::new(1) };
        assert!(matches!(seal(&key, "vault:a", "pw"), Err(BioError::Backend(_))));
    }

    #[test]
    fn a_stub_signature_is_refused() {
        // Equal twice, so the determinism check alone would let it through.
        let key = FakeKey { len: 0, ..FakeKey::new(1) };
        assert!(matches!(seal(&key, "vault:a", "pw"), Err(BioError::Backend(_))));
    }

    #[test]
    fn another_key_does_not_open_it() {
        let blob = seal(&FakeKey::new(1), "vault:a", "pw").unwrap();
        assert!(matches!(open(&FakeKey::new(2), "vault:a", &blob), Err(BioError::Invalidated)));
    }

    #[test]
    fn a_blob_moved_to_another_vault_does_not_open() {
        let key = FakeKey::new(1);
        let blob = seal(&key, "vault:a", "pw").unwrap();
        assert!(matches!(open(&key, "vault:b", &blob), Err(BioError::Invalidated)));
    }

    #[test]
    fn a_refused_gesture_is_denied_not_invalidated() {
        // The two part ways in the app: one keeps the enrollment.
        let key = FakeKey::new(1);
        let blob = seal(&key, "vault:a", "pw").unwrap();
        key.deny.set(true);
        assert!(matches!(open(&key, "vault:a", &blob), Err(BioError::Denied)));
        assert!(matches!(seal(&key, "vault:a", "pw"), Err(BioError::Denied)));
        assert!(matches!(reseal(&key, "vault:a", &blob, "new"), Err(BioError::Denied)));
    }

    #[test]
    fn every_byte_is_authenticated() {
        let key = FakeKey::new(1);
        let blob = seal(&key, "vault:a", "pw").unwrap();
        for i in 0..blob.len() {
            let mut touched = blob.clone();
            touched[i] ^= 1;
            assert!(matches!(open(&key, "vault:a", &touched), Err(BioError::Invalidated)), "byte {i}");
        }
        for len in 0..blob.len() {
            assert!(matches!(open(&key, "vault:a", &blob[..len]), Err(BioError::Invalidated)), "length {len}");
        }
    }

    #[test]
    fn a_blob_that_is_not_ours_asks_for_no_gesture() {
        let key = FakeKey::new(1);
        // What the retired format stored: the password itself.
        assert!(!is_readable(b"hunter2"));
        assert!(matches!(open(&key, "vault:a", b"hunter2"), Err(BioError::Invalidated)));
        assert_eq!(key.asked.get(), 0);
    }

    #[test]
    fn reseal_takes_one_gesture_and_only_the_same_key() {
        let key = FakeKey::new(1);
        let old = seal(&key, "vault:a", "old").unwrap();
        key.asked.set(0);
        let new = reseal(&key, "vault:a", &old, "new").unwrap();
        assert_eq!(key.asked.get(), 1);
        assert_eq!(open(&key, "vault:a", &new).unwrap().as_str(), "new");
        // Same challenge and key, so the nonce is what keeps it safe.
        assert_ne!(
            old[HEADER_LEN..HEADER_LEN + NONCE_LEN],
            new[HEADER_LEN..HEADER_LEN + NONCE_LEN]
        );
        assert!(matches!(
            reseal(&FakeKey::new(2), "vault:a", &old, "new"),
            Err(BioError::Invalidated)
        ));
    }

    #[test]
    fn the_blob_shows_neither_the_password_nor_its_length() {
        let key = FakeKey::new(1);
        let short = seal(&key, "vault:a", "pw").unwrap();
        let long = seal(&key, "vault:a", "a much longer master password").unwrap();
        assert_eq!(short.len(), long.len());
        let needle = b"a much longer master password";
        assert!(!long.windows(needle.len()).any(|w| w == needle));
    }

    #[test]
    fn each_enrollment_signs_a_fresh_challenge_that_names_the_vault() {
        let key = FakeKey::new(1);
        seal(&key, "vault:a", "pw").unwrap();
        seal(&key, "vault:a", "pw").unwrap();
        let messages = key.messages.borrow();
        assert_eq!(messages[0], messages[1]);
        assert_ne!(messages[0], messages[2]);
        assert!(messages.iter().all(|m| m.starts_with(SIGN_CONTEXT)));
        assert!(messages[0][SIGN_CONTEXT.len()..].starts_with(b"vault:a\0"));
    }
}
