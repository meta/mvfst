/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! The random number generator of the library that protects packets.

use std::fmt;

/// The library's random number generator failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RandomError;

impl fmt::Display for RandomError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the random number generator failed")
    }
}

impl std::error::Error for RandomError {}

/// The system random number generator of the library that protects packets: aws-lc-rs's, ring's,
/// or OpenSSL's.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemRandom;

impl SystemRandom {
    /// Fills `dest` with random bytes.
    pub fn fill(&self, dest: &mut [u8]) -> Result<(), RandomError> {
        crate::backend::fill_random(dest)
            .then_some(())
            .ok_or(RandomError)
    }
}

#[cfg(feature = "rustls")]
impl rustls::crypto::SecureRandom for SystemRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), rustls::crypto::GetRandomFailed> {
        SystemRandom::fill(self, buf).map_err(|RandomError| rustls::crypto::GetRandomFailed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_system_random_fills_buffers_with_fresh_bytes() {
        let (mut first, mut second) = ([0; 32], [0; 32]);
        SystemRandom.fill(&mut first).unwrap();
        SystemRandom.fill(&mut second).unwrap();
        assert_ne!(
            first, [0; 32],
            "32 random bytes are all zero with odds of 2^-256"
        );
        assert_ne!(
            first, second,
            "two fills give the same 32 bytes with odds of 2^-256"
        );
    }
}
