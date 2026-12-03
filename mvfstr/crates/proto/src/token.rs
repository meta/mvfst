/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Address validation tokens (RFC 9000) in mvfst's format, so that a server on either stack opens
//! the Retry and NEW_TOKEN tokens the other issued under the same secret.
//!
//! A token's plaintext is its issue time in Unix milliseconds, 8 bytes big-endian. A retry token
//! adds the Destination Connection ID of the client's first Initial, length-prefixed. Its
//! associated data binds it to the client's IP, as text, and a retry token also to the Retry's
//! Source Connection ID, which the retried Initial carries as its Destination Connection ID:
//! "RetryToken", that ID in lowercase hex and the IP, or "NewToken" and the IP. A retry token
//! without the original ID, which older mvfst servers wrote, still opens, and the original ID is
//! then the one it is bound to. The cipher is [`mvfstr_crypto::TokenKey`] with mvfst's context.
//!
//! A token is valid for 5 minutes after a Retry and for a day after a NEW_TOKEN, measured from the
//! issue time in either direction, since clocks synchronized by NTP move both ways.

use std::fmt;
use std::net::IpAddr;
use std::time::Duration;

use mvfstr_crypto::TOKEN_SALT_LEN;
use mvfstr_crypto::TokenKey;
use mvfstr_wire::ConnectionId;

/// The context string mvfst's servers extract their token secret with.
const CONTEXT: &[u8] = b"RetryToken_V2";

/// How long a retry token is valid, mvfst's `kMaxRetryTokenValidMs`.
pub const RETRY_TOKEN_LIFETIME: Duration = Duration::from_secs(5 * 60);

/// How long a NEW_TOKEN token is valid, mvfst's `kMaxNewTokenValidMs`.
pub const NEW_TOKEN_LIFETIME: Duration = Duration::from_secs(24 * 60 * 60);

/// The length of the token in a NEW_TOKEN frame: the header, the 8-byte issue time and the tag.
pub const NEW_TOKEN_LEN: usize =
    mvfstr_crypto::TOKEN_HEADER_LEN + TIME_LEN + mvfstr_crypto::TOKEN_TAG_LEN;

/// The length of a token's issue time.
const TIME_LEN: usize = 8;

/// The longest associated data: "RetryToken", a 20-byte ID in hex and the longest IP text.
const MAX_AAD: usize = 10 + 2 * ConnectionId::MAX_LEN + 45;

/// The scratch space a token opens in: room for a plaintext far longer than any server writes,
/// and its tag.
const SCRATCH: usize = 128;

/// Seals and opens an endpoint's address validation tokens under its 32-byte token secret, as
/// mvfst's `TokenGenerator` does. Keep it out of logs.
#[derive(Clone)]
pub struct TokenCipher {
    key: TokenKey,
}

impl TokenCipher {
    /// Creates the cipher of the token secret `secret`.
    pub fn new(secret: &[u8; 32]) -> Self {
        Self {
            key: TokenKey::new(CONTEXT, secret),
        }
    }

    /// Appends to `out` a NEW_TOKEN token for `client`, issued `issued` after the Unix epoch,
    /// under the random `salt`.
    pub fn seal_new_token(
        &self,
        salt: &[u8; TOKEN_SALT_LEN],
        client: IpAddr,
        issued: Duration,
        out: &mut Vec<u8>,
    ) {
        let aad = Aad::new_token(client);
        self.key
            .seal(salt, &millis(issued).to_be_bytes(), aad.as_bytes(), out);
    }

    /// Returns whether `token` is a NEW_TOKEN token for `client` still valid `now` after the Unix
    /// epoch. As mvfst does, it reads the issue time and ignores any bytes after it.
    pub fn opens_new_token(&self, token: &[u8], client: IpAddr, now: Duration) -> bool {
        let aad = Aad::new_token(client);
        let mut scratch = [0; SCRATCH];
        let Some(plaintext) = self.key.open(token, aad.as_bytes(), &mut scratch) else {
            return false;
        };
        let Some((issued, _)) = plaintext.split_first_chunk::<TIME_LEN>() else {
            return false;
        };
        let issued = u64::from_be_bytes(*issued);
        // mvfst's decryption returns 0 for a token that does not open.
        issued != 0 && within(issued, now, NEW_TOKEN_LIFETIME)
    }

    /// Appends to `out` the token of a Retry whose Source Connection ID is `retry_scid`, answering
    /// `client`'s Initial to `original_dcid`, issued `issued` after the Unix epoch, under the
    /// random `salt`.
    pub fn seal_retry_token(
        &self,
        salt: &[u8; TOKEN_SALT_LEN],
        original_dcid: &ConnectionId,
        retry_scid: &ConnectionId,
        client: IpAddr,
        issued: Duration,
        out: &mut Vec<u8>,
    ) {
        let aad = Aad::retry(retry_scid, client);
        let mut plaintext = [0; TIME_LEN + 1 + ConnectionId::MAX_LEN];
        plaintext[..TIME_LEN].copy_from_slice(&millis(issued).to_be_bytes());
        // A `ConnectionId` holds at most 20 bytes.
        plaintext[TIME_LEN] = original_dcid.len() as u8;
        let end = TIME_LEN + 1 + original_dcid.len();
        plaintext[TIME_LEN + 1..end].copy_from_slice(original_dcid);
        self.key.seal(salt, &plaintext[..end], aad.as_bytes(), out);
    }

    /// Opens `token`, from `client`'s Initial to `dcid`, as a retry token still valid `now` after
    /// the Unix epoch, and returns the Destination Connection ID of the client's first Initial.
    pub fn open_retry_token(
        &self,
        token: &[u8],
        dcid: &ConnectionId,
        client: IpAddr,
        now: Duration,
    ) -> Option<ConnectionId> {
        let aad = Aad::retry(dcid, client);
        let mut scratch = [0; SCRATCH];
        let plaintext = self.key.open(token, aad.as_bytes(), &mut scratch)?;
        let (issued, rest) = plaintext.split_first_chunk::<TIME_LEN>()?;
        if !within(u64::from_be_bytes(*issued), now, RETRY_TOKEN_LIFETIME) {
            return None;
        }
        // Older tokens do not carry the original ID: the Initial they were bound to was the
        // client's first.
        let Some((&len, rest)) = rest.split_first() else {
            return Some(*dcid);
        };
        ConnectionId::new(rest.get(..usize::from(len))?).ok()
    }
}

impl fmt::Debug for TokenCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenCipher").finish_non_exhaustive()
    }
}

/// Associated data built on the stack.
struct Aad {
    buf: [u8; MAX_AAD],
    len: usize,
}

impl Aad {
    /// Returns the associated data of a NEW_TOKEN token for `client`.
    fn new_token(client: IpAddr) -> Self {
        let mut aad = Self::empty();
        aad.push(b"NewToken");
        aad.ip(client);
        aad
    }

    /// Returns the associated data of a retry token bound to `dcid` and `client`.
    fn retry(dcid: &ConnectionId, client: IpAddr) -> Self {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut aad = Self::empty();
        aad.push(b"RetryToken");
        for byte in dcid.iter() {
            aad.push(&[HEX[usize::from(byte >> 4)], HEX[usize::from(byte & 0x0f)]]);
        }
        aad.ip(client);
        aad
    }

    fn empty() -> Self {
        Self {
            buf: [0; MAX_AAD],
            len: 0,
        }
    }

    fn push(&mut self, bytes: &[u8]) {
        let end = self.len + bytes.len();
        self.buf[self.len..end].copy_from_slice(bytes);
        self.len = end;
    }

    fn ip(&mut self, ip: IpAddr) {
        write_ip(ip, self).expect("should fit the longest IP text");
    }

    fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

impl fmt::Write for Aad {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if self.len + s.len() > MAX_AAD {
            return Err(fmt::Error);
        }
        self.push(s.as_bytes());
        Ok(())
    }
}

/// Returns `time` in whole milliseconds.
fn millis(time: Duration) -> u64 {
    u64::try_from(time.as_millis()).unwrap_or(u64::MAX)
}

/// Returns whether `issued`, in Unix milliseconds, is at most `lifetime` from `now`, either way.
fn within(issued: u64, now: Duration, lifetime: Duration) -> bool {
    millis(now).abs_diff(issued) <= millis(lifetime)
}

/// Writes `ip` as folly's `IPAddress::str()` writes it, which is what `inet_ntop` writes: an IPv4
/// address dotted, and an IPv6 address in lowercase hex with the first longest run of two or more
/// zero groups compressed, ending in a dotted IPv4 address when it is IPv4-mapped or
/// IPv4-compatible. An `IpAddr` has no scope ID, while folly appends `%` and the scope to a scoped
/// IPv6 address, so tokens for a link-local IPv6 client do not cross between the two stacks.
pub(crate) fn write_ip(ip: IpAddr, out: &mut impl fmt::Write) -> fmt::Result {
    let v6 = match ip {
        IpAddr::V4(v4) => return write!(out, "{v4}"),
        IpAddr::V6(v6) => v6,
    };
    let groups = v6.segments();
    // The first longest run of zero groups, as (start, len); a single zero group stays.
    let mut zeros = (0, 0);
    let mut run_start = None;
    for (i, &group) in groups.iter().enumerate() {
        if group != 0 {
            run_start = None;
            continue;
        }
        let start = *run_start.get_or_insert(i);
        if i + 1 - start > zeros.1 {
            zeros = (start, i + 1 - start);
        }
    }
    if zeros.1 < 2 {
        zeros = (groups.len(), 0);
    }
    let (start, len) = zeros;
    let embeds_v4 = start == 0 && (len == 6 || (len == 5 && groups[5] == 0xffff));
    for (i, &group) in groups.iter().enumerate() {
        if (start..start + len).contains(&i) {
            if i == start {
                out.write_char(':')?;
            }
            continue;
        }
        if i != 0 {
            out.write_char(':')?;
        }
        if i == 6 && embeds_v4 {
            let [.., a, b, c, d] = v6.octets();
            return write!(out, "{a}.{b}.{c}.{d}");
        }
        write!(out, "{group:x}")?;
    }
    if len > 0 && start + len == groups.len() {
        out.write_char(':')?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::net::Ipv6Addr;

    use super::*;

    const SECRET: [u8; 32] = [0x42; 32];
    const SALT: [u8; TOKEN_SALT_LEN] = [0x24; TOKEN_SALT_LEN];
    const ISSUED: Duration = Duration::from_millis(1_764_000_000_123);

    fn v4(text: &str) -> IpAddr {
        IpAddr::V4(text.parse::<Ipv4Addr>().unwrap())
    }

    fn v6(text: &str) -> IpAddr {
        IpAddr::V6(text.parse::<Ipv6Addr>().unwrap())
    }

    fn cid(bytes: &[u8]) -> ConnectionId {
        ConnectionId::new(bytes).unwrap()
    }

    fn ip_text(ip: IpAddr) -> String {
        let mut text = String::new();
        write_ip(ip, &mut text).unwrap();
        text
    }

    fn opened(token: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
        let mut out = [0; 64];
        TokenKey::new(b"RetryToken_V2", &SECRET)
            .open(token, aad, &mut out)
            .map(<[u8]>::to_vec)
    }

    #[test]
    fn ips_are_written_as_inet_ntop_writes_them() {
        let cases = [
            (v4("10.1.2.3"), "10.1.2.3"),
            (v4("0.0.0.0"), "0.0.0.0"),
            (v4("255.255.255.255"), "255.255.255.255"),
            (v6("2401:db00::1"), "2401:db00::1"),
            (v6("::"), "::"),
            (v6("::1"), "::1"),
            (v6("::2"), "::2"),
            (v6("1::"), "1::"),
            (v6("::ffff:10.1.2.3"), "::ffff:10.1.2.3"),
            (v6("::ffff:0.0.0.0"), "::ffff:0.0.0.0"),
            (v6("::10.1.2.3"), "::10.1.2.3"),
            (v6("::ffff:0:a01:203"), "::ffff:0:a01:203"),
            (v6("::1:0:0:a01:203"), "::1:0:0:a01:203"),
            (v6("2001:db8:0:1:1:1:1:1"), "2001:db8:0:1:1:1:1:1"),
            (v6("2001:db8::1:0:0:1"), "2001:db8::1:0:0:1"),
            (v6("2001:0:0:1::1"), "2001:0:0:1::1"),
            (
                v6("2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff"),
                "2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff",
            ),
            (v6("fe80::abcd:ef01:2345:6789"), "fe80::abcd:ef01:2345:6789"),
            (v6("1:0:0:0:1:0:0:0"), "1::1:0:0:0"),
        ];
        for (ip, text) in cases {
            assert_eq!(ip_text(ip), text);
        }
    }

    #[test]
    fn a_new_token_seals_its_issue_time_bound_to_the_client_ip() {
        let tokens = TokenCipher::new(&SECRET);
        let mut token = Vec::new();
        tokens.seal_new_token(&SALT, v4("10.1.2.3"), ISSUED, &mut token);
        assert_eq!(token.len(), NEW_TOKEN_LEN);
        assert_eq!(token[..TOKEN_SALT_LEN], SALT);
        assert_eq!(
            opened(&token, b"NewToken10.1.2.3"),
            Some(1_764_000_000_123_u64.to_be_bytes().to_vec())
        );
        let mut mapped = Vec::new();
        tokens.seal_new_token(&SALT, v6("::ffff:10.1.2.3"), ISSUED, &mut mapped);
        assert!(opened(&mapped, b"NewToken::ffff:10.1.2.3").is_some());
    }

    #[test]
    fn a_retry_token_seals_its_issue_time_and_original_id_bound_to_the_retry_id_and_ip() {
        let tokens = TokenCipher::new(&SECRET);
        let (odcid, scid) = (
            cid(&[1, 2, 3, 4, 5, 6, 7, 8, 9]),
            cid(&[0xab, 0xcd, 0, 1, 2, 3, 4, 0xef]),
        );
        let mut token = Vec::new();
        tokens.seal_retry_token(&SALT, &odcid, &scid, v6("2401:db00::1"), ISSUED, &mut token);
        let mut plaintext = 1_764_000_000_123_u64.to_be_bytes().to_vec();
        plaintext.push(9);
        plaintext.extend_from_slice(&odcid);
        assert_eq!(
            opened(&token, b"RetryTokenabcd0001020304ef2401:db00::1"),
            Some(plaintext)
        );
    }

    #[test]
    fn tokens_open_for_their_own_kind_ip_and_id_only() {
        let tokens = TokenCipher::new(&SECRET);
        let (odcid, scid) = (cid(&[9; 8]), cid(&[7; 8]));
        let client = v4("10.1.2.3");
        let mut new_token = Vec::new();
        tokens.seal_new_token(&SALT, client, ISSUED, &mut new_token);
        let mut retry = Vec::new();
        tokens.seal_retry_token(&SALT, &odcid, &scid, client, ISSUED, &mut retry);

        assert!(tokens.opens_new_token(&new_token, client, ISSUED));
        assert!(!tokens.opens_new_token(&new_token, v4("10.1.2.4"), ISSUED));
        assert!(!tokens.opens_new_token(&new_token, v6("::ffff:10.1.2.3"), ISSUED));
        assert!(!tokens.opens_new_token(&retry, client, ISSUED));
        assert!(!TokenCipher::new(&[0x43; 32]).opens_new_token(&new_token, client, ISSUED));

        assert_eq!(
            tokens.open_retry_token(&retry, &scid, client, ISSUED),
            Some(odcid)
        );
        assert_eq!(
            tokens.open_retry_token(&retry, &odcid, client, ISSUED),
            None
        );
        assert_eq!(
            tokens.open_retry_token(&retry, &scid, v4("10.1.2.4"), ISSUED),
            None
        );
        assert_eq!(
            tokens.open_retry_token(&new_token, &scid, client, ISSUED),
            None
        );
        assert_eq!(
            tokens.open_retry_token(&[0x5a; 60], &scid, client, ISSUED),
            None
        );
    }

    #[test]
    fn a_retry_token_without_the_original_id_names_the_id_it_is_bound_to() {
        let tokens = TokenCipher::new(&SECRET);
        let dcid = cid(&[0xab; 8]);
        let key = TokenKey::new(b"RetryToken_V2", &SECRET);
        let mut older = Vec::new();
        let aad = b"RetryTokenabababababababab10.1.2.3";
        key.seal(&SALT, &1_764_000_000_123_u64.to_be_bytes(), aad, &mut older);
        assert_eq!(
            tokens.open_retry_token(&older, &dcid, v4("10.1.2.3"), ISSUED),
            Some(dcid)
        );
        // A plaintext with a length but too few ID bytes, or a length past 20, does not decode.
        for plaintext in [
            [&1_764_000_000_123_u64.to_be_bytes()[..], &[8, 1, 2, 3]].concat(),
            [&1_764_000_000_123_u64.to_be_bytes()[..], &[21], &[0; 21]].concat(),
            1_764_000_000_123_u64.to_be_bytes()[..7].to_vec(),
        ] {
            let mut token = Vec::new();
            key.seal(&SALT, &plaintext, aad, &mut token);
            assert_eq!(
                tokens.open_retry_token(&token, &dcid, v4("10.1.2.3"), ISSUED),
                None
            );
        }
    }

    #[test]
    fn tokens_are_valid_for_their_lifetime_either_side_of_their_issue_time() {
        let tokens = TokenCipher::new(&SECRET);
        let client = v4("10.1.2.3");
        let (odcid, scid) = (cid(&[9; 8]), cid(&[7; 8]));
        let mut new_token = Vec::new();
        tokens.seal_new_token(&SALT, client, ISSUED, &mut new_token);
        let mut retry = Vec::new();
        tokens.seal_retry_token(&SALT, &odcid, &scid, client, ISSUED, &mut retry);
        let ms = Duration::from_millis(1);
        for (lifetime, valid) in [(NEW_TOKEN_LIFETIME, true), (NEW_TOKEN_LIFETIME + ms, false)] {
            assert_eq!(
                tokens.opens_new_token(&new_token, client, ISSUED + lifetime),
                valid
            );
            assert_eq!(
                tokens.opens_new_token(&new_token, client, ISSUED - lifetime),
                valid
            );
        }
        for (lifetime, valid) in [
            (RETRY_TOKEN_LIFETIME, true),
            (RETRY_TOKEN_LIFETIME + ms, false),
        ] {
            let opened = |now| {
                tokens
                    .open_retry_token(&retry, &scid, client, now)
                    .is_some()
            };
            assert_eq!(opened(ISSUED + lifetime), valid);
            assert_eq!(opened(ISSUED - lifetime), valid);
        }
    }

    #[test]
    fn a_new_token_issued_at_the_epoch_is_never_valid_as_mvfst_reads_0_as_a_failure() {
        let tokens = TokenCipher::new(&SECRET);
        let mut token = Vec::new();
        tokens.seal_new_token(&SALT, v4("10.1.2.3"), Duration::ZERO, &mut token);
        assert!(!tokens.opens_new_token(&token, v4("10.1.2.3"), Duration::ZERO));
    }
}
