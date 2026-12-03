/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The cipher of address validation tokens, as Fizz's `Aead128GCMTokenCipher` seals them, so that
//! mvfst servers and mvfstr servers open each other's Retry and NEW_TOKEN tokens.
//!
//! A token is a random salt, a sequence number and an AES-128-GCM ciphertext with its tag. The
//! key and IV come from HKDF-Expand over SHA-256 of the extracted secret, with the salt as the
//! info, and the nonce is the IV with the sequence number in its last eight bytes, as a TLS 1.3
//! record nonce. Sealing always writes sequence number 0, as Fizz does; opening takes whatever
//! sequence number the token carries.

use crate::backend::aead;
use crate::hkdf::SHA256_LEN;
use crate::hkdf::hkdf_expand_sha256;
use crate::hkdf::hkdf_extract_sha256;
use crate::packet::NONCE_LEN;
use crate::packet::TAG_LEN;

/// The length of a token's random salt.
pub const TOKEN_SALT_LEN: usize = 32;

/// The length of a token's header: the salt, then a 4-byte big-endian sequence number.
pub const TOKEN_HEADER_LEN: usize = TOKEN_SALT_LEN + 4;

/// The tag length of a token's ciphertext.
pub const TOKEN_TAG_LEN: usize = TAG_LEN;

/// The AES-128-GCM key length.
const KEY_LEN: usize = 16;

/// The secret from which a server derives the key of each token it seals or opens: HKDF-Extract
/// over SHA-256 of the server's token secret, computed once. Keep it out of logs.
#[derive(Clone)]
pub struct TokenKey {
    extracted: [u8; SHA256_LEN],
}

impl TokenKey {
    /// Extracts the key from `secret` with `context` as the salt, as Fizz's token cipher extracts
    /// its secret with each of its context strings; mvfst's single context is "RetryToken_V2".
    pub fn new(context: &[u8], secret: &[u8]) -> Self {
        Self {
            extracted: hkdf_extract_sha256(context, secret),
        }
    }

    /// Appends to `out` the token that seals `plaintext` with `aad` as its associated data, under
    /// the random `salt`.
    pub fn seal(
        &self,
        salt: &[u8; TOKEN_SALT_LEN],
        plaintext: &[u8],
        aad: &[u8],
        out: &mut Vec<u8>,
    ) {
        let (key, nonce) = self.record_key(salt, 0);
        let start = out.len();
        out.extend_from_slice(salt);
        out.extend_from_slice(&0_u32.to_be_bytes());
        out.extend_from_slice(plaintext);
        // Sealing fails only for inputs far longer than a token's.
        let tag = key
            .seal_in_place_separate_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(aad),
                &mut out[start + TOKEN_HEADER_LEN..],
            )
            .expect("should seal a token's few bytes");
        out.extend_from_slice(tag.as_ref());
    }

    /// Opens `token` with `aad` as its associated data in `out`, which it uses as scratch space,
    /// and returns the plaintext, or `None` if the token is shorter than its header and tag, does
    /// not authenticate, or has a ciphertext and tag longer than `out`.
    pub fn open<'a>(&self, token: &[u8], aad: &[u8], out: &'a mut [u8]) -> Option<&'a [u8]> {
        let (header, sealed) = token.split_first_chunk::<TOKEN_HEADER_LEN>()?;
        let plain_len = sealed.len().checked_sub(TOKEN_TAG_LEN)?;
        let buf = out.get_mut(..sealed.len())?;
        let (salt, seq) = header.split_at(TOKEN_SALT_LEN);
        let salt: &[u8; TOKEN_SALT_LEN] = salt.try_into().ok()?;
        let seq = u32::from_be_bytes(seq.try_into().ok()?);
        let (key, nonce) = self.record_key(salt, seq);
        buf.copy_from_slice(sealed);
        let plaintext = key
            .open_in_place(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(aad),
                buf,
            )
            .ok()?;
        debug_assert_eq!(plaintext.len(), plain_len);
        Some(&*plaintext)
    }

    /// Returns the AES-128-GCM key and the nonce of the token under `salt` with sequence number
    /// `seq`.
    fn record_key(
        &self,
        salt: &[u8; TOKEN_SALT_LEN],
        seq: u32,
    ) -> (aead::LessSafeKey, [u8; NONCE_LEN]) {
        let mut keys = [0; KEY_LEN + NONCE_LEN];
        hkdf_expand_sha256(&self.extracted, &[salt], &mut keys)
            .expect("should expand 28 bytes from a 32-byte key");
        let (key, iv) = keys.split_at(KEY_LEN);
        let mut nonce: [u8; NONCE_LEN] = iv.try_into().expect("should split at the key length");
        for (byte, seq_byte) in nonce[NONCE_LEN - 8..]
            .iter_mut()
            .zip(u64::from(seq).to_be_bytes())
        {
            *byte ^= seq_byte;
        }
        let key =
            aead::UnboundKey::new(&aead::AES_128_GCM, key).expect("should take a 16-byte AES key");
        (aead::LessSafeKey::new(key), nonce)
    }
}

impl std::fmt::Debug for TokenKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenKey").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONTEXT: &[u8] = b"RetryToken_V2";
    const SECRET: [u8; 32] = [0x5a; 32];
    const SALT: [u8; TOKEN_SALT_LEN] = [0x11; TOKEN_SALT_LEN];

    fn sealed(key: &TokenKey, plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
        let mut token = Vec::new();
        key.seal(&SALT, plaintext, aad, &mut token);
        token
    }

    /// Seals as Fizz would with sequence number `seq`, from the primitives.
    fn sealed_with_seq(seq: u32, plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
        let prk = hkdf_extract_sha256(CONTEXT, &SECRET);
        let mut keys = [0; KEY_LEN + NONCE_LEN];
        hkdf_expand_sha256(&prk, &[&SALT], &mut keys).unwrap();
        let mut nonce: [u8; NONCE_LEN] = keys[KEY_LEN..].try_into().unwrap();
        for (byte, seq_byte) in nonce[NONCE_LEN - 8..]
            .iter_mut()
            .zip(u64::from(seq).to_be_bytes())
        {
            *byte ^= seq_byte;
        }
        let key = aead::LessSafeKey::new(
            aead::UnboundKey::new(&aead::AES_128_GCM, &keys[..KEY_LEN]).unwrap(),
        );
        let mut body = plaintext.to_vec();
        let tag = key
            .seal_in_place_separate_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(aad),
                &mut body,
            )
            .unwrap();
        let mut token = SALT.to_vec();
        token.extend_from_slice(&seq.to_be_bytes());
        token.extend_from_slice(&body);
        token.extend_from_slice(tag.as_ref());
        token
    }

    #[test]
    fn a_sealed_token_is_the_salt_sequence_number_0_ciphertext_and_tag_and_opens_again() {
        let key = TokenKey::new(CONTEXT, &SECRET);
        let plaintext = 1_700_000_000_123_u64.to_be_bytes();
        let token = sealed(&key, &plaintext, b"NewToken10.0.0.1");
        assert_eq!(token, sealed_with_seq(0, &plaintext, b"NewToken10.0.0.1"));
        assert_eq!(
            token.len(),
            TOKEN_HEADER_LEN + plaintext.len() + TOKEN_TAG_LEN
        );
        let mut out = [0; 64];
        assert_eq!(
            key.open(&token, b"NewToken10.0.0.1", &mut out),
            Some(&plaintext[..])
        );
    }

    #[test]
    fn a_token_opens_only_under_its_associated_data_and_secret_and_unaltered() {
        let key = TokenKey::new(CONTEXT, &SECRET);
        let token = sealed(&key, b"12345678", b"NewToken10.0.0.1");
        let mut out = [0; 64];
        assert!(key.open(&token, b"NewToken10.0.0.1", &mut out).is_some());
        assert_eq!(key.open(&token, b"NewToken10.0.0.2", &mut out), None);
        let other = TokenKey::new(CONTEXT, &[0x5b; 32]);
        assert_eq!(other.open(&token, b"NewToken10.0.0.1", &mut out), None);
        let other_context = TokenKey::new(b"RetryToken_V1", &SECRET);
        assert_eq!(
            other_context.open(&token, b"NewToken10.0.0.1", &mut out),
            None
        );
        for i in 0..token.len() {
            let mut altered = token.clone();
            altered[i] ^= 0x01;
            assert_eq!(
                key.open(&altered, b"NewToken10.0.0.1", &mut out),
                None,
                "byte {i}"
            );
        }
    }

    #[test]
    fn opening_takes_the_sequence_number_the_token_carries() {
        let key = TokenKey::new(CONTEXT, &SECRET);
        let mut out = [0; 64];
        for seq in [1, 7, u32::MAX] {
            let token = sealed_with_seq(seq, b"12345678", b"aad");
            assert_eq!(
                key.open(&token, b"aad", &mut out),
                Some(&b"12345678"[..]),
                "{seq}"
            );
        }
    }

    #[test]
    fn a_token_shorter_than_its_header_and_tag_or_too_long_for_the_scratch_space_does_not_open() {
        let key = TokenKey::new(CONTEXT, &SECRET);
        let mut out = [0; 64];
        let empty = sealed(&key, b"", b"aad");
        assert_eq!(empty.len(), TOKEN_HEADER_LEN + TOKEN_TAG_LEN);
        assert_eq!(key.open(&empty, b"aad", &mut out), Some(&b""[..]));
        for len in 0..empty.len() {
            assert_eq!(
                key.open(&empty[..len], b"aad", &mut out),
                None,
                "{len} bytes"
            );
        }
        let token = sealed(&key, &[3; 30], b"aad");
        assert_eq!(
            key.open(&token, b"aad", &mut out[..30 + TOKEN_TAG_LEN - 1]),
            None
        );
        assert_eq!(
            key.open(&token, b"aad", &mut out[..30 + TOKEN_TAG_LEN]),
            Some(&[3; 30][..])
        );
    }

    #[test]
    fn tokens_under_different_salts_differ() {
        let key = TokenKey::new(CONTEXT, &SECRET);
        let (mut a, mut b) = (Vec::new(), Vec::new());
        key.seal(&[1; TOKEN_SALT_LEN], b"12345678", b"aad", &mut a);
        key.seal(&[2; TOKEN_SALT_LEN], b"12345678", b"aad", &mut b);
        assert_ne!(a[TOKEN_HEADER_LEN..], b[TOKEN_HEADER_LEN..]);
        let mut out = [0; 64];
        assert!(key.open(&a, b"aad", &mut out).is_some());
        assert!(key.open(&b, b"aad", &mut out).is_some());
    }
}
