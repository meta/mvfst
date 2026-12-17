/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! HKDF-Extract, HKDF-Expand and HKDF-Expand-Label (RFC 5869, RFC 8446).
//!
//! QUIC derives its Initial secrets, and the key, IV and header-protection key of any traffic
//! secret, with these functions (RFC 9001). The Initial secrets use SHA-256, and a traffic secret
//! uses the hash of its cipher suite, SHA-256 or SHA-384.

use std::fmt;

use crate::backend::digest;
use crate::backend::hkdf;
use crate::backend::hmac;
use crate::secrets::SecretHash;

/// The SHA-256 output length, which is the length of an Initial secret.
pub const SHA256_LEN: usize = 32;

/// The SHA-384 output length, which is the length of a traffic secret of a SHA-384 cipher suite.
pub(crate) const SHA384_LEN: usize = 48;

/// The longest secret taken as an HKDF pseudorandom key, the longest digest output. aws-lc-rs's
/// `Prk::new_less_safe` panics on a longer one and ring's takes any length; refusing a longer
/// secret on both keeps the backends alike.
const MAX_SECRET_LEN: usize = digest::MAX_OUTPUT_LEN;

/// Returns the HKDF-Extract pseudorandom key for `ikm` under `salt`, with SHA-256.
pub fn hkdf_extract_sha256(salt: &[u8], ikm: &[u8]) -> [u8; SHA256_LEN] {
    // HKDF-Extract is HMAC(salt, ikm). Computing it as an HMAC gives plain PRK bytes, which
    // `Salt::extract` does not return.
    let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, salt), ikm);
    let mut prk = [0; SHA256_LEN];
    prk.copy_from_slice(tag.as_ref());
    prk
}

/// Why HKDF-Expand or HKDF-Expand-Label refused its inputs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExpandLabelError {
    /// The label (with its "tls13 " prefix) or the context is longer than 255 bytes, or the
    /// output is longer than 255 hash lengths.
    TooLong,
    /// The secret or pseudorandom key is longer than 64 bytes, the longest digest output.
    SecretTooLong,
}

impl fmt::Display for ExpandLabelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLong => f.write_str("HKDF-Expand input or output too long"),
            Self::SecretTooLong => f.write_str("HKDF-Expand secret longer than 64 bytes"),
        }
    }
}

impl std::error::Error for ExpandLabelError {}

/// Fills `out` with HKDF-Expand-Label over SHA-256 (RFC 8446), from `secret`, `label` (without
/// the "tls13 " prefix) and `context`. Fails with [`ExpandLabelError`] when `secret`, `label`,
/// `context` or `out` is too long.
pub fn hkdf_expand_label(
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), ExpandLabelError> {
    expand_label(SecretHash::Sha256, secret, label, context, out)
}

#[cfg(test)]
thread_local! {
    /// The labels expanded on this thread by [`expand_label`] and [`LabelExpander`], for tests
    /// that count derivations.
    static LABELS: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
    /// The HMAC keys built on this thread for HKDF-Expand: one per [`expand`] call and one per
    /// [`LabelExpander`].
    static HMAC_KEYS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Returns the labels expanded on this thread since the last call, in order.
#[cfg(all(test, feature = "rustls"))]
pub(crate) fn take_labels() -> Vec<String> {
    LABELS.with(|labels| labels.take())
}

/// Records an expanded label, for [`take_labels`].
#[cfg(test)]
fn record_label(label: &[u8]) {
    let label = String::from_utf8_lossy(label).into_owned();
    LABELS.with(|labels| labels.borrow_mut().push(label));
}

#[cfg(not(test))]
fn record_label(_label: &[u8]) {}

/// Returns how many HMAC keys HKDF-Expand built on this thread since the last call.
#[cfg(all(test, feature = "rustls"))]
pub(crate) fn take_hmac_keys() -> usize {
    HMAC_KEYS.with(|keys| keys.replace(0))
}

/// Counts an HMAC key built for HKDF-Expand, for `take_hmac_keys`.
fn count_hmac_key() {
    #[cfg(test)]
    HMAC_KEYS.with(|keys| keys.set(keys.get() + 1));
}

/// Fills `out` with HKDF-Expand-Label over `hash`, as [`hkdf_expand_label`] does over SHA-256.
pub(crate) fn expand_label(
    hash: SecretHash,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), ExpandLabelError> {
    const PREFIX: &[u8] = b"tls13 ";
    record_label(label);
    let full_label_len =
        u8::try_from(PREFIX.len() + label.len()).map_err(|_| ExpandLabelError::TooLong)?;
    let context_len = u8::try_from(context.len()).map_err(|_| ExpandLabelError::TooLong)?;
    let out_len = u16::try_from(out.len()).map_err(|_| ExpandLabelError::TooLong)?;
    // The HkdfLabel structure, in pieces that HKDF-Expand concatenates.
    let out_len_bytes = out_len.to_be_bytes();
    let info: [&[u8]; 6] = [
        &out_len_bytes,
        &[full_label_len],
        PREFIX,
        label,
        &[context_len],
        context,
    ];
    let hash = match hash {
        SecretHash::Sha256 => hkdf::HKDF_SHA256,
        SecretHash::Sha384 => hkdf::HKDF_SHA384,
    };
    expand(hash, secret, &info, out)
}

/// Fills `out` with HKDF-Expand over SHA-256 (RFC 5869) of the pseudorandom key `prk`, with the
/// concatenation of the `info` parts as the info string. Fails with [`ExpandLabelError`] when
/// `prk` is longer than 64 bytes or `out` longer than 255 hash lengths.
pub fn hkdf_expand_sha256(
    prk: &[u8],
    info: &[&[u8]],
    out: &mut [u8],
) -> Result<(), ExpandLabelError> {
    expand(hkdf::HKDF_SHA256, prk, info, out)
}

/// Fills `out` with HKDF-Expand of `prk` over `hash`, with the concatenation of the `info` parts.
fn expand(
    hash: hkdf::Algorithm,
    prk: &[u8],
    info: &[&[u8]],
    out: &mut [u8],
) -> Result<(), ExpandLabelError> {
    if prk.len() > MAX_SECRET_LEN {
        return Err(ExpandLabelError::SecretTooLong);
    }
    count_hmac_key();
    hkdf::Prk::new_less_safe(hash, prk)
        .expand(info, OutLen(out.len()))
        .and_then(|okm| okm.fill(out))
        .map_err(|_| ExpandLabelError::TooLong)
}

/// HKDF-Expand-Label with an empty context for several labels over one secret, with HMAC keyed by
/// the secret once rather than for each label.
///
/// Each output is at most one hash length, as every QUIC key, IV and secret is, so HKDF-Expand is
/// its first block alone: HMAC(secret, HkdfLabel || 0x01) (RFC 5869, RFC 8446). HMAC takes a key
/// of any length, so unlike [`expand_label`] it takes a secret of any length.
pub(crate) struct LabelExpander {
    key: hmac::Key,
    hash_len: usize,
}

impl LabelExpander {
    /// Keys HMAC over `hash` with `secret`.
    pub(crate) fn new(hash: SecretHash, secret: &[u8]) -> LabelExpander {
        let algorithm = match hash {
            SecretHash::Sha256 => hmac::HMAC_SHA256,
            SecretHash::Sha384 => hmac::HMAC_SHA384,
        };
        count_hmac_key();
        LabelExpander {
            key: hmac::Key::new(algorithm, secret),
            hash_len: hash.output_len(),
        }
    }

    /// Fills `out` with HKDF-Expand-Label of the secret, `label` (without the "tls13 " prefix) and
    /// an empty context. Fails with [`ExpandLabelError::TooLong`] when the label is longer than
    /// 249 bytes or `out` longer than one hash length, and then writes nothing.
    pub(crate) fn expand(&self, label: &[u8], out: &mut [u8]) -> Result<(), ExpandLabelError> {
        const PREFIX: &[u8] = b"tls13 ";
        record_label(label);
        if out.len() > self.hash_len {
            return Err(ExpandLabelError::TooLong);
        }
        let full_label_len =
            u8::try_from(PREFIX.len() + label.len()).map_err(|_| ExpandLabelError::TooLong)?;
        // At most one hash length, so the HkdfLabel's 2-byte length holds it.
        let out_len_bytes = (out.len() as u16).to_be_bytes();
        // The HkdfLabel with an empty context, then the counter of HKDF-Expand's first block.
        let parts: [&[u8]; 5] = [&out_len_bytes, &[full_label_len], PREFIX, label, &[0, 1]];
        // The output length, the longest full label with its length, the context length and the
        // counter.
        let mut info = [0; 2 + 1 + 255 + 1 + 1];
        let mut at = 0;
        for part in parts {
            info[at..at + part.len()].copy_from_slice(part);
            at += part.len();
        }
        let tag = hmac::sign(&self.key, &info[..at]);
        out.copy_from_slice(&tag.as_ref()[..out.len()]);
        Ok(())
    }
}

/// An HKDF output length chosen at run time.
struct OutLen(usize);

impl hkdf::KeyType for OutLen {
    fn len(&self) -> usize {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testdata::RFC9001_DCID;
    use crate::testdata::hex;
    use crate::testdata::unhex;

    #[test]
    fn extract_matches_the_rfc9001_a1_initial_secret() {
        let salt = unhex("38762cf7f55934b34d179ae6a4c80cadccbb7f0a");
        assert_eq!(
            hkdf_extract_sha256(&salt, &RFC9001_DCID).to_vec(),
            unhex("7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44")
        );
    }

    #[test]
    fn expand_label_matches_rfc9001_a1() {
        let initial = unhex("7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44");
        let client = unhex("c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea");
        let cases: [(&[u8], &[u8], &str); 5] = [
            (
                &initial,
                b"client in",
                "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea",
            ),
            (
                &initial,
                b"server in",
                "3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b",
            ),
            (&client, b"quic key", "1f369613dd76d5467730efcbe3b1a22d"),
            (&client, b"quic iv", "fa044b2f42a3fd3b46fb255c"),
            (&client, b"quic hp", "9f50449e04a0e810283a1e9933adedd2"),
        ];
        for (secret, label, expected) in cases {
            let expected = unhex(expected);
            let mut out = vec![0; expected.len()];
            hkdf_expand_label(secret, label, &[], &mut out).unwrap();
            assert_eq!(out, expected, "{}", String::from_utf8_lossy(label));
        }
    }

    /// An expander gives what HKDF-Expand-Label gives over the same secret, for each label below at
    /// representative output lengths (1, 12, 16, 32 and the hash length).
    #[test]
    fn label_expander_matches_expand_label_for_both_hashes() {
        // The QUIC labels, an empty label and the longest one.
        let longest = [b'l'; 249];
        let labels = [
            &b"quic key"[..],
            b"quic iv",
            b"quic hp",
            b"quic ku",
            b"",
            &longest,
        ];
        for hash in [SecretHash::Sha256, SecretHash::Sha384] {
            let len = hash.output_len();
            let secret: Vec<u8> = (0..len as u8).collect();
            let expander = LabelExpander::new(hash, &secret);
            for label in labels {
                for out_len in [1, 12, 16, 32, len] {
                    let mut expected = vec![0; out_len];
                    expand_label(hash, &secret, label, &[], &mut expected).unwrap();
                    let mut out = vec![0; out_len];
                    expander.expand(label, &mut out).unwrap();
                    let name = String::from_utf8_lossy(&label[..label.len().min(8)]);
                    assert_eq!(hex(&out), hex(&expected), "{hash:?} {name} {out_len}");
                }
            }
        }
    }

    #[test]
    fn label_expander_refuses_an_output_longer_than_one_hash_length_and_writes_nothing() {
        for hash in [SecretHash::Sha256, SecretHash::Sha384] {
            let len = hash.output_len();
            let expander = LabelExpander::new(hash, &vec![7; len]);
            let mut long = vec![0; len + 1];
            assert_eq!(
                expander.expand(b"quic key", &mut long),
                Err(ExpandLabelError::TooLong),
                "{hash:?}"
            );
            assert!(long.iter().all(|&b| b == 0), "{hash:?}: writes nothing");
        }
    }

    #[test]
    fn label_expander_refuses_a_label_longer_than_249_bytes_and_writes_nothing() {
        let expander = LabelExpander::new(SecretHash::Sha256, &[7; SHA256_LEN]);
        let mut out = [0; 16];
        assert_eq!(
            expander.expand(&[b'l'; 250], &mut out),
            Err(ExpandLabelError::TooLong)
        );
        assert_eq!(out, [0; 16], "a refused expansion writes nothing");
    }

    #[test]
    fn expand_label_derives_the_rfc9001_a5_key_update_secret() {
        let secret = unhex("9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b");
        let mut next = [0; SHA256_LEN];
        hkdf_expand_label(&secret, b"quic ku", &[], &mut next).unwrap();
        assert_eq!(
            next.to_vec(),
            unhex("1223504755036d556342ee9361d253421a826c9ecdf3c7148684b36b714881f9")
        );
    }

    #[test]
    fn expand_label_rejects_inputs_its_encoding_cannot_carry() {
        let secret = [7; SHA256_LEN];
        let mut out = [0; 16];
        let long_label = [b'a'; 250];
        let long_context = [0; 256];
        assert_eq!(
            hkdf_expand_label(&secret, &long_label, &[], &mut out),
            Err(ExpandLabelError::TooLong)
        );
        assert_eq!(
            hkdf_expand_label(&secret, b"quic key", &long_context, &mut out),
            Err(ExpandLabelError::TooLong)
        );
        let mut huge = vec![0; 255 * SHA256_LEN + 1];
        assert_eq!(
            hkdf_expand_label(&secret, b"quic key", &[], &mut huge),
            Err(ExpandLabelError::TooLong)
        );
        assert_eq!(out, [0; 16], "a refused expansion writes nothing");
    }

    /// RFC 5869 Appendix A test cases 1-3, the SHA-256 ones, from their pseudorandom keys. Each
    /// info string is also split into parts, which expand as their concatenation.
    #[test]
    fn expand_matches_rfc5869_sha256_cases_with_info_in_parts() {
        let info_2: Vec<u8> = (0xb0..=0xff).collect();
        let cases = [
            (
                "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
                unhex("f0f1f2f3f4f5f6f7f8f9"),
                concat!(
                    "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf",
                    "34007208d5b887185865",
                ),
            ),
            (
                "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
                info_2,
                concat!(
                    "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c",
                    "59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71",
                    "cc30c58179ec3e87c14c01d5c1f3434f1d87",
                ),
            ),
            (
                "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
                Vec::new(),
                concat!(
                    "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d",
                    "9d201395faa4b61a96c8",
                ),
            ),
        ];
        for (prk, info, okm) in cases {
            let (prk, okm) = (unhex(prk), unhex(okm));
            let (head, tail) = info.split_at(info.len() / 3);
            for parts in [&[&info[..]][..], &[head, &[], tail]] {
                let mut out = vec![0; okm.len()];
                hkdf_expand_sha256(&prk, parts, &mut out).unwrap();
                assert_eq!(hex(&out), hex(&okm), "{} info parts", parts.len());
            }
        }
    }

    #[test]
    fn expand_refuses_a_long_output_or_key_and_writes_nothing() {
        let mut huge = vec![0; 255 * SHA256_LEN + 1];
        assert_eq!(
            hkdf_expand_sha256(&[7; SHA256_LEN], &[b"info"], &mut huge),
            Err(ExpandLabelError::TooLong)
        );
        assert!(
            huge.iter().all(|b| *b == 0),
            "a refused expansion writes nothing"
        );

        let mut out = [0; 16];
        assert_eq!(hkdf_expand_sha256(&[7; 64], &[b"info"], &mut out), Ok(()));
        let mut refused = [0; 16];
        assert_eq!(
            hkdf_expand_sha256(&[7; 65], &[b"info"], &mut refused),
            Err(ExpandLabelError::SecretTooLong)
        );
        assert_eq!(refused, [0; 16], "a refused expansion writes nothing");
    }

    #[test]
    fn expand_label_refuses_a_secret_longer_than_64_bytes() {
        let mut out = [0; 16];
        assert_eq!(
            hkdf_expand_label(&[7; 64], b"quic key", &[], &mut out),
            Ok(())
        );
        let mut refused = [0; 16];
        assert_eq!(
            hkdf_expand_label(&[7; 65], b"quic key", &[], &mut refused),
            Err(ExpandLabelError::SecretTooLong)
        );
        assert_eq!(refused, [0; 16], "a refused expansion writes nothing");
    }
}
