/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Control messages for `sendmsg` and `recvmsg` (cmsg(3)), encoded and parsed over byte
//! buffers.

use std::mem::size_of;

use libc::c_int;
use libc::c_long;

/// The room for one message's control data, with slack. The largest receive set is an IPv6 GRO
/// run's: UDP_GRO, IPV6_PKTINFO, IPV6_HOPLIMIT (with `read_ttl`) and IPV6_TCLASS, behind the
/// software receive timestamp (SCM_TIMESTAMPING) that SO_TIMESTAMPING puts in front, 176 bytes on
/// 64-bit. The largest send set, UDP_SEGMENT, a TOS or traffic class, IPV6_PKTINFO, SCM_TXTIME and a
/// per-message SO_TIMESTAMPING request, takes 136. The 80 bytes to spare hold a few more receive
/// messages that whoever made the socket may turn on, such as SO_TIMESTAMPNS. A received datagram
/// whose control data does not fit is discarded. The largest error-queue entry, an ICMPv6 error
/// with the receive messages of the packet that carried it and IPV6_RECVERR with the offender's
/// address, takes 216, and a TX timestamp report, SCM_TIMESTAMPING and IPV6_RECVERR, 128.
pub(crate) const SPACE: usize = 256;

// The largest receive set.
const _: () = assert!(
    space(size_of::<[libc::timespec; 3]>())
        + space(size_of::<libc::in6_pktinfo>())
        + 3 * space(size_of::<c_int>())
        <= SPACE
);

// The largest error-queue entry.
const _: () = assert!(
    space(size_of::<[libc::timespec; 3]>())
        + space(size_of::<libc::in6_pktinfo>())
        + 2 * space(size_of::<c_int>())
        + space(size_of::<libc::sock_extended_err>() + size_of::<libc::sockaddr_in6>())
        <= SPACE
);

// The largest send set.
const _: () = assert!(
    space(size_of::<u16>())
        + space(size_of::<c_int>())
        + space(size_of::<libc::in6_pktinfo>())
        + space(size_of::<u64>())
        + space(size_of::<u32>())
        <= SPACE
);

/// Control data storage for one message, aligned for `cmsghdr`.
#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub(crate) struct CmsgSpace(pub(crate) [u8; SPACE]);

impl Default for CmsgSpace {
    fn default() -> Self {
        Self([0; SPACE])
    }
}

/// Appends control messages to a buffer.
pub(crate) struct Encoder<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl<'a> Encoder<'a> {
    pub(crate) fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, len: 0 }
    }

    /// Appends one control message. Returns false without writing when it does not fit.
    pub(crate) fn push(&mut self, level: c_int, ty: c_int, data: &[u8]) -> bool {
        let space = space(data.len());
        if self.buf.len() - self.len < space {
            return false;
        }
        let out = &mut self.buf[self.len..self.len + space];
        out.fill(0);
        // SAFETY: `cmsghdr` is a C struct of integers, for which all zeroes is valid.
        let mut hdr: libc::cmsghdr = unsafe { std::mem::zeroed() };
        hdr.cmsg_len = (align(HDR) + data.len()) as _;
        hdr.cmsg_level = level;
        hdr.cmsg_type = ty;
        // SAFETY: `out` holds at least `HDR` bytes, since `space` does, and `write_unaligned`
        // accepts any alignment.
        unsafe {
            out.as_mut_ptr()
                .cast::<libc::cmsghdr>()
                .write_unaligned(hdr)
        };
        out[align(HDR)..align(HDR) + data.len()].copy_from_slice(data);
        self.len += space;
        true
    }

    /// Returns the number of bytes written, for `msg_controllen`.
    pub(crate) fn len(&self) -> usize {
        self.len
    }
}

/// An iterator over the control messages in a received control buffer, as `(level, type, data)`.
/// It stops at the first malformed header.
pub(crate) struct Decoder<'a> {
    buf: &'a [u8],
}

impl<'a> Decoder<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Self { buf }
    }
}

impl<'a> Iterator for Decoder<'a> {
    type Item = (c_int, c_int, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        if self.buf.len() < HDR {
            return None;
        }
        // SAFETY: `buf` holds at least `HDR` bytes, `read_unaligned` accepts any alignment, and
        // every bit pattern is a valid `cmsghdr`.
        let hdr = unsafe { self.buf.as_ptr().cast::<libc::cmsghdr>().read_unaligned() };
        #[allow(clippy::unnecessary_cast, reason = "cmsg_len is u32 on musl")]
        let len = hdr.cmsg_len as usize;
        if len < align(HDR) || len > self.buf.len() {
            self.buf = &[];
            return None;
        }
        let data = &self.buf[align(HDR)..len];
        self.buf = &self.buf[align(len).min(self.buf.len())..];
        Some((hdr.cmsg_level, hdr.cmsg_type, data))
    }
}

/// Returns the stamp of an SCM_TIMESTAMPING message, its first timespec, the software one, in
/// nanoseconds of CLOCK_REALTIME; 0 when the message is too short to hold it. The kernel writes
/// each timespec as two `long`s.
pub(crate) fn timestamping_ns(data: &[u8]) -> u64 {
    let Some((sec, rest)) = data.split_first_chunk::<{ size_of::<c_long>() }>() else {
        return 0;
    };
    let Some(nsec) = rest.first_chunk::<{ size_of::<c_long>() }>() else {
        return 0;
    };
    (c_long::from_ne_bytes(*sec) as u64)
        .wrapping_mul(1_000_000_000)
        .wrapping_add(c_long::from_ne_bytes(*nsec) as u64)
}

/// Returns the `N` bytes at `at` in `control`, or zeroes past its end.
pub(crate) fn bytes<const N: usize>(control: &CmsgSpace, at: usize) -> [u8; N] {
    control
        .0
        .get(at..)
        .and_then(|rest| rest.first_chunk())
        .copied()
        .unwrap_or([0; N])
}

/// Returns whether the 16 bytes at each offset in `control` are the [`header`] paired with it.
/// All the pairs are compared before the one branch on the result.
#[inline(always)]
pub(crate) fn headers_at<const N: usize>(control: &CmsgSpace, headers: [(usize, u128); N]) -> bool {
    #[cfg(target_arch = "x86_64")]
    return headers_at_sse2(control, headers);
    #[cfg(not(target_arch = "x86_64"))]
    return headers_at_words(control, headers);
}

/// [`headers_at`] on 128-bit words. On x86-64, LLVM compares most of these in two general-purpose
/// registers with a branch per header, which costs the receive loop more instructions than the
/// SSE2 version.
#[cfg(any(test, not(target_arch = "x86_64")))]
fn headers_at_words<const N: usize>(control: &CmsgSpace, headers: [(usize, u128); N]) -> bool {
    headers.into_iter().fold(0, |differences, (at, header)| {
        differences | (u128::from_ne_bytes(bytes(control, at)) ^ header)
    }) == 0
}

/// [`headers_at`] in SSE2 registers, which every x86-64 CPU has: a load, an exclusive or and an or
/// per header, then one test.
#[cfg(target_arch = "x86_64")]
#[inline(always)]
fn headers_at_sse2<const N: usize>(control: &CmsgSpace, headers: [(usize, u128); N]) -> bool {
    use std::arch::x86_64::_mm_loadu_si128;
    use std::arch::x86_64::_mm_or_si128;
    use std::arch::x86_64::_mm_set_epi64x;
    use std::arch::x86_64::_mm_setzero_si128;
    use std::arch::x86_64::_mm_xor_si128;

    // SAFETY: every x86-64 CPU has SSE2.
    let mut differences = unsafe { _mm_setzero_si128() };
    for (at, header) in headers {
        let Some(word) = control.0.get(at..).and_then(<[u8]>::first_chunk::<16>) else {
            return false;
        };
        // SAFETY: every x86-64 CPU has SSE2, and the load reads the 16 bytes of `word`, at any
        // alignment.
        differences = unsafe {
            let word = _mm_loadu_si128(word.as_ptr().cast());
            let header = _mm_set_epi64x((header >> 64) as i64, header as i64);
            _mm_or_si128(differences, _mm_xor_si128(word, header))
        };
    }
    #[cfg(target_feature = "sse4.1")]
    // SAFETY: the build enables SSE4.1.
    return unsafe { std::arch::x86_64::_mm_testz_si128(differences, differences) } == 1;
    #[cfg(not(target_feature = "sse4.1"))]
    {
        use std::arch::x86_64::_mm_cmpeq_epi8;
        use std::arch::x86_64::_mm_movemask_epi8;
        // SAFETY: every x86-64 CPU has SSE2.
        unsafe { _mm_movemask_epi8(_mm_cmpeq_epi8(differences, _mm_setzero_si128())) == 0xffff }
    }
}

/// The header size; data starts at `align(HDR)`.
const HDR: usize = size_of::<libc::cmsghdr>();

/// Whether a header is 16 bytes with an 8-byte length in front, as on every 64-bit Linux, so that
/// [`header`] gives what the kernel writes.
pub(crate) const FIXED_HEADER: bool = HDR == 16 && size_of::<usize>() == 8;

/// Returns the header the kernel writes in front of a control message with `len` data bytes on
/// 64-bit Linux, read as one native-endian word: the length in 8 bytes, then the level and the
/// type.
pub(crate) const fn header(len: usize, level: c_int, ty: c_int) -> u128 {
    let (len, level, ty) = (
        ((align(HDR) + len) as u64).to_ne_bytes(),
        level.to_ne_bytes(),
        ty.to_ne_bytes(),
    );
    let mut word = [0; 16];
    let mut i = 0;
    while i < 8 {
        word[i] = len[i];
        i += 1;
    }
    let mut i = 0;
    while i < 4 {
        word[8 + i] = level[i];
        word[12 + i] = ty[i];
        i += 1;
    }
    u128::from_ne_bytes(word)
}

/// Rounds `len` up to the alignment of `size_t`, as `CMSG_ALIGN` does.
const fn align(len: usize) -> usize {
    let a = size_of::<usize>();
    (len + a - 1) & !(a - 1)
}

/// Returns the bytes one control message with `len` data bytes takes, as `CMSG_SPACE` does.
pub(crate) const fn space(len: usize) -> usize {
    align(HDR) + align(len)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn libc_space(len: usize) -> usize {
        // SAFETY: CMSG_SPACE is arithmetic on its argument.
        unsafe { libc::CMSG_SPACE(len as libc::c_uint) as usize }
    }

    fn libc_len(len: usize) -> usize {
        // SAFETY: CMSG_LEN is arithmetic on its argument.
        unsafe { libc::CMSG_LEN(len as libc::c_uint) as usize }
    }

    #[test]
    fn encodes_with_the_layout_of_the_libc_macros() {
        let mut space = CmsgSpace::default();
        let mut enc = Encoder::new(&mut space.0);
        assert!(enc.push(libc::SOL_UDP, libc::UDP_SEGMENT, &1200u16.to_ne_bytes()));
        assert!(enc.push(libc::IPPROTO_IP, libc::IP_TOS, &2i32.to_ne_bytes()));
        let len = enc.len();
        assert_eq!(len, libc_space(2) + libc_space(4));

        let mut first = libc::msghdr {
            msg_name: std::ptr::null_mut(),
            msg_namelen: 0,
            msg_iov: std::ptr::null_mut(),
            msg_iovlen: 0,
            msg_control: space.0.as_mut_ptr().cast(),
            msg_controllen: len,
            msg_flags: 0,
        };
        // SAFETY: the header points at `len` initialized control bytes in `space`, which
        // outlives these reads.
        unsafe {
            let c = libc::CMSG_FIRSTHDR(&raw mut first);
            assert!(!c.is_null());
            assert_eq!((*c).cmsg_level, libc::SOL_UDP);
            assert_eq!((*c).cmsg_type, libc::UDP_SEGMENT);
            assert_eq!((*c).cmsg_len as usize, libc_len(2));
            assert_eq!(libc::CMSG_DATA(c).cast::<u16>().read_unaligned(), 1200);
            let c = libc::CMSG_NXTHDR(&raw mut first, c);
            assert!(!c.is_null());
            assert_eq!((*c).cmsg_level, libc::IPPROTO_IP);
            assert_eq!((*c).cmsg_type, libc::IP_TOS);
            assert_eq!((*c).cmsg_len as usize, libc_len(4));
            assert_eq!(libc::CMSG_DATA(c).cast::<i32>().read_unaligned(), 2);
            assert!(libc::CMSG_NXTHDR(&raw mut first, c).is_null());
        }
    }

    #[test]
    fn a_header_word_holds_what_the_encoder_writes_in_front_of_a_message() {
        if !FIXED_HEADER {
            return;
        }
        for (len, level, ty) in [
            (4, libc::SOL_UDP, libc::UDP_GRO),
            (20, libc::IPPROTO_IPV6, libc::IPV6_PKTINFO),
            (12, libc::IPPROTO_IP, libc::IP_PKTINFO),
            (1, libc::IPPROTO_IP, libc::IP_TOS),
        ] {
            let mut space = CmsgSpace::default();
            assert!(Encoder::new(&mut space.0).push(level, ty, &vec![0xa5; len]));
            let written: [u8; 16] = space.0[..16].try_into().unwrap();
            assert_eq!(
                header(len, level, ty),
                u128::from_ne_bytes(written),
                "level {level}, type {ty}, {len} data bytes"
            );
        }
    }

    #[test]
    fn headers_at_matches_each_whole_header_and_nothing_else() {
        /// Checks that both versions agree before returning what they found.
        fn both<const N: usize>(control: &CmsgSpace, headers: [(usize, u128); N]) -> bool {
            let found = headers_at(control, headers);
            assert_eq!(found, headers_at_words(control, headers));
            found
        }

        if !FIXED_HEADER {
            return;
        }
        let mut control = CmsgSpace::default();
        let mut enc = Encoder::new(&mut control.0);
        assert!(enc.push(libc::SOL_UDP, libc::UDP_GRO, &1200i32.to_ne_bytes()));
        assert!(enc.push(libc::IPPROTO_IP, libc::IP_TOS, &[2]));
        let len = enc.len();
        let second = space(4);
        let headers = [
            (0, header(4, libc::SOL_UDP, libc::UDP_GRO)),
            (second, header(1, libc::IPPROTO_IP, libc::IP_TOS)),
        ];
        assert!(both(&control, headers));
        for byte in 0..len {
            for bit in 0..8 {
                let mut changed = control;
                changed.0[byte] ^= 1 << bit;
                let in_header = byte < HDR || (second..second + HDR).contains(&byte);
                assert_eq!(
                    both(&changed, headers),
                    !in_header,
                    "bit {bit} of byte {byte}"
                );
            }
        }
        assert!(
            !both(&control, [(SPACE - 8, headers[0].1)]),
            "a header running past the end is not there"
        );
    }

    #[test]
    fn decodes_messages_in_order() {
        let mut space = CmsgSpace::default();
        let mut enc = Encoder::new(&mut space.0);
        assert!(enc.push(libc::SOL_UDP, libc::UDP_GRO, &1452i32.to_ne_bytes()));
        assert!(enc.push(libc::IPPROTO_IP, libc::IP_TOS, &[3]));
        assert!(enc.push(libc::IPPROTO_IPV6, libc::IPV6_PKTINFO, &[7; 20]));
        let len = enc.len();
        let got: Vec<_> = Decoder::new(&space.0[..len])
            .map(|(level, ty, data)| (level, ty, data.to_vec()))
            .collect();
        assert_eq!(
            got,
            vec![
                (libc::SOL_UDP, libc::UDP_GRO, 1452i32.to_ne_bytes().to_vec()),
                (libc::IPPROTO_IP, libc::IP_TOS, vec![3]),
                (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO, vec![7; 20]),
            ]
        );
    }

    #[test]
    fn stops_at_a_malformed_header_without_panicking() {
        let mut buf = CmsgSpace::default();
        let mut enc = Encoder::new(&mut buf.0);
        assert!(enc.push(libc::SOL_UDP, libc::UDP_GRO, &1200i32.to_ne_bytes()));
        assert!(enc.push(libc::IPPROTO_IP, libc::IP_TOS, &[2]));
        let len = enc.len();
        let first = space(4);

        // A length running past the buffer ends the walk after the good message.
        let mut long = buf;
        long.0[first..first + size_of::<usize>()].copy_from_slice(&(SPACE * 2).to_ne_bytes());
        assert_eq!(Decoder::new(&long.0[..len]).count(), 1);

        // A length shorter than a header ends it too.
        let mut short = buf;
        short.0[first..first + size_of::<usize>()].copy_from_slice(&3usize.to_ne_bytes());
        assert_eq!(Decoder::new(&short.0[..len]).count(), 1);

        // So does a buffer cut inside the second message.
        assert_eq!(Decoder::new(&buf.0[..first + HDR - 1]).count(), 1);
        assert_eq!(Decoder::new(&buf.0[..first + HDR]).count(), 1);
    }
}
