/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The Retry Integrity Tag (RFC 9001).

use mvfstr_wire::ConnectionId;
use mvfstr_wire::Version;

use crate::algorithm::AES_128_GCM;
use crate::packet::AeadPacketKey;
use crate::packet::PacketKey;

/// The length of a Retry Integrity Tag.
pub const RETRY_TAG_LEN: usize = 16;

/// The fixed QUIC v1 Retry key, from HKDF-Expand-Label of RFC 9001's Retry secret with
/// "quic key".
const RETRY_KEY_V1: [u8; 16] = [
    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
];

/// The fixed QUIC v1 Retry nonce, from the same secret with "quic iv".
const RETRY_NONCE_V1: [u8; 12] = [
    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
];

/// The draft-29 Retry key, with which mvfst tags the Retry of every version but QUIC v1.
const RETRY_KEY_DRAFT_29: [u8; 16] = [
    0xcc, 0xce, 0x18, 0x7e, 0xd0, 0x9a, 0x09, 0xd0, 0x57, 0x28, 0x15, 0x5a, 0x6c, 0xb9, 0x6b, 0xe1,
];

/// The draft-29 Retry nonce.
const RETRY_NONCE_DRAFT_29: [u8; 12] = [
    0xe5, 0x49, 0x30, 0xf9, 0x7f, 0x21, 0x36, 0xf0, 0x53, 0x0a, 0x8c, 0x1c,
];

/// Returns the AES-128-GCM key of the Retry tags of `version`, QUIC v1's for v1 and draft-29's
/// for every other version, aliases of v1 included, as mvfst's FizzRetryIntegrityTagGenerator
/// picks them. It is a packet key whose IV is the Retry nonce, so packet number 0 seals with that
/// nonce.
fn retry_key(version: Version) -> AeadPacketKey {
    let (key, nonce) = if version == Version::V1 {
        (&RETRY_KEY_V1, RETRY_NONCE_V1)
    } else {
        (&RETRY_KEY_DRAFT_29, RETRY_NONCE_DRAFT_29)
    };
    // Through the packet key, so that the backend's seal and open keep one caller each and stay
    // inlined in the packet key's methods. The key length matches AES-128-GCM.
    AeadPacketKey::new(&AES_128_GCM, key, nonce).expect("a 16-byte AES key")
}

/// Returns the Retry pseudo-packet, the tag's associated data: the original DCID,
/// length-prefixed, followed by the Retry packet without its tag.
fn pseudo_packet(original_dcid: &ConnectionId, retry: &[u8]) -> Vec<u8> {
    let mut pseudo = Vec::with_capacity(1 + original_dcid.len() + retry.len());
    // A `ConnectionId` holds at most 20 bytes.
    pseudo.push(original_dcid.len() as u8);
    pseudo.extend_from_slice(original_dcid);
    pseudo.extend_from_slice(retry);
    pseudo
}

/// Computes the Retry Integrity Tag of a Retry packet of `version`. `retry` is the packet without
/// its tag and `original_dcid` the Destination Connection ID of the client Initial it answers.
pub fn retry_integrity_tag(
    version: Version,
    original_dcid: &ConnectionId,
    retry: &[u8],
) -> [u8; RETRY_TAG_LEN] {
    let pseudo = pseudo_packet(original_dcid, retry);
    // Sealing an empty plaintext cannot fail.
    let tag = retry_key(version)
        .encrypt_in_place(0, &pseudo, &mut [])
        .expect("sealing an empty plaintext succeeds");
    let mut out = [0; RETRY_TAG_LEN];
    out.copy_from_slice(tag.as_ref());
    out
}

/// Returns whether a whole Retry packet of `version`, tag included, carries a valid tag for the
/// client Initial whose Destination Connection ID was `original_dcid`.
pub fn verify_retry_integrity(
    version: Version,
    original_dcid: &ConnectionId,
    packet: &[u8],
) -> bool {
    let Some(retry_len) = packet.len().checked_sub(RETRY_TAG_LEN) else {
        return false;
    };
    let (retry, tag) = packet.split_at(retry_len);
    let pseudo = pseudo_packet(original_dcid, retry);
    // The tag is the whole ciphertext of an empty plaintext, so opening it with the AEAD checks
    // it, in constant time.
    let mut tag: [u8; RETRY_TAG_LEN] = tag.try_into().expect("split at the tag length");
    retry_key(version)
        .decrypt_in_place(0, &pseudo, &mut tag)
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hkdf::hkdf_expand_label;
    use crate::testdata::A4_RETRY;
    use crate::testdata::RFC9001_DCID;
    use crate::testdata::hex;
    use crate::testdata::unhex;

    #[test]
    fn retry_tag_matches_rfc9001_a4() {
        let odcid = ConnectionId::new(&RFC9001_DCID).unwrap();
        let packet = unhex(A4_RETRY);
        let (retry, tag) = packet.split_at(packet.len() - RETRY_TAG_LEN);
        assert_eq!(
            hex(&retry_integrity_tag(Version::V1, &odcid, retry)),
            hex(tag)
        );

        // The fixed key and nonce come from RFC 9001's Retry secret.
        let secret = unhex("d9c9943e6101fd200021506bcc02814c73030f25c79d71ce876eca876e6fca8e");
        let (mut key, mut nonce) = ([0; 16], [0; 12]);
        hkdf_expand_label(&secret, b"quic key", &[], &mut key).unwrap();
        hkdf_expand_label(&secret, b"quic iv", &[], &mut nonce).unwrap();
        assert_eq!((key, nonce), (RETRY_KEY_V1, RETRY_NONCE_V1));
    }

    /// draft-ietf-quic-tls-29's Retry (appendix A.4) on version 0xff00001d, with its tag.
    const DRAFT_29_RETRY: &str =
        "ffff00001d0008f067a5502a4262b5746f6b656ed16926d81f6f9ca2953a8aa4575e1e49";

    #[test]
    fn every_version_but_v1_tags_with_the_draft_29_key_as_mvfst_does() {
        let odcid = ConnectionId::new(&RFC9001_DCID).unwrap();
        let packet = unhex(DRAFT_29_RETRY);
        let (retry, tag) = packet.split_at(packet.len() - RETRY_TAG_LEN);
        for version in [
            Version::MVFST,
            Version::QUIC_V1_ALIAS,
            Version::QUIC_V1_ALIAS2,
            Version::MVFST_ALIAS,
        ] {
            assert_eq!(
                hex(&retry_integrity_tag(version, &odcid, retry)),
                hex(tag),
                "{version:?}"
            );
            assert!(
                verify_retry_integrity(version, &odcid, &packet),
                "{version:?}"
            );
        }
        assert_ne!(
            hex(&retry_integrity_tag(Version::V1, &odcid, retry)),
            hex(tag)
        );
        assert!(!verify_retry_integrity(Version::V1, &odcid, &packet));
        let v1 = unhex(A4_RETRY);
        assert!(!verify_retry_integrity(Version::MVFST, &odcid, &v1));
    }

    #[test]
    fn verification_accepts_only_the_tag_for_the_original_dcid() {
        let odcid = ConnectionId::new(&RFC9001_DCID).unwrap();
        let packet = unhex(A4_RETRY);
        assert!(verify_retry_integrity(Version::V1, &odcid, &packet));

        let other_odcid = ConnectionId::new(&RFC9001_DCID[..7]).unwrap();
        assert!(!verify_retry_integrity(Version::V1, &other_odcid, &packet));
        for i in 0..RFC9001_DCID.len() {
            let mut altered = RFC9001_DCID;
            altered[i] ^= 0x01;
            let altered = ConnectionId::new(&altered).unwrap();
            assert!(
                !verify_retry_integrity(Version::V1, &altered, &packet),
                "DCID byte {i}"
            );
        }
        // A change to any byte of the packet or of its tag fails.
        for i in 0..packet.len() {
            let mut tampered = packet.clone();
            tampered[i] ^= 0x10;
            assert!(
                !verify_retry_integrity(Version::V1, &odcid, &tampered),
                "byte {i}"
            );
        }
        assert!(!verify_retry_integrity(
            Version::V1,
            &odcid,
            &packet[..RETRY_TAG_LEN - 1]
        ));
        assert!(!verify_retry_integrity(Version::V1, &odcid, &packet[1..]));
    }
}
