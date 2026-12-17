/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * This source code is licensed under the MIT license found in the
 * LICENSE file in the root directory of this source tree.
 */

//! Why a TLS handshake failed: TLS alerts, handshake message types, and the failures behind a
//! [`TlsError`](crate::TlsError).
//!
//! Their text is the text rustls gives the same alerts, types and failures, so an error reads the
//! same whichever arm of a session raised it.

use std::fmt;

/// A TLS alert description (RFC 8446), as the byte it travels as.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct AlertDescription(u8);

impl AlertDescription {
    /// unexpected_message.
    pub const UNEXPECTED_MESSAGE: AlertDescription = AlertDescription(10);
    /// decode_error.
    pub const DECODE_ERROR: AlertDescription = AlertDescription(50);
    /// missing_extension.
    pub const MISSING_EXTENSION: AlertDescription = AlertDescription(109);
    /// unsupported_extension.
    pub const UNSUPPORTED_EXTENSION: AlertDescription = AlertDescription(110);
    /// no_application_protocol.
    pub const NO_APPLICATION_PROTOCOL: AlertDescription = AlertDescription(120);
}

impl From<u8> for AlertDescription {
    fn from(code: u8) -> Self {
        AlertDescription(code)
    }
}

impl From<AlertDescription> for u8 {
    fn from(alert: AlertDescription) -> Self {
        alert.0
    }
}

#[cfg(feature = "rustls")]
impl From<rustls::AlertDescription> for AlertDescription {
    fn from(alert: rustls::AlertDescription) -> Self {
        AlertDescription(u8::from(alert))
    }
}

impl fmt::Debug for AlertDescription {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self.0 {
            0x00 => "CloseNotify",
            0x0a => "UnexpectedMessage",
            0x14 => "BadRecordMac",
            0x15 => "DecryptionFailed",
            0x16 => "RecordOverflow",
            0x1e => "DecompressionFailure",
            0x28 => "HandshakeFailure",
            0x29 => "NoCertificate",
            0x2a => "BadCertificate",
            0x2b => "UnsupportedCertificate",
            0x2c => "CertificateRevoked",
            0x2d => "CertificateExpired",
            0x2e => "CertificateUnknown",
            0x2f => "IllegalParameter",
            0x30 => "UnknownCA",
            0x31 => "AccessDenied",
            0x32 => "DecodeError",
            0x33 => "DecryptError",
            0x3c => "ExportRestriction",
            0x46 => "ProtocolVersion",
            0x47 => "InsufficientSecurity",
            0x50 => "InternalError",
            0x56 => "InappropriateFallback",
            0x5a => "UserCanceled",
            0x64 => "NoRenegotiation",
            0x6d => "MissingExtension",
            0x6e => "UnsupportedExtension",
            0x6f => "CertificateUnobtainable",
            0x70 => "UnrecognisedName",
            0x71 => "BadCertificateStatusResponse",
            0x72 => "BadCertificateHashValue",
            0x73 => "UnknownPSKIdentity",
            0x74 => "CertificateRequired",
            0x78 => "NoApplicationProtocol",
            0x79 => "EncryptedClientHelloRequired",
            code => return write!(f, "AlertDescription(0x{code:x})"),
        };
        f.write_str(name)
    }
}

/// A TLS handshake message type (RFC 8446), as the byte it travels as.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct HandshakeType(u8);

impl HandshakeType {
    /// new_session_ticket.
    pub const NEW_SESSION_TICKET: HandshakeType = HandshakeType(4);
    /// certificate_request.
    pub const CERTIFICATE_REQUEST: HandshakeType = HandshakeType(13);
    /// key_update.
    pub const KEY_UPDATE: HandshakeType = HandshakeType(24);
}

impl From<u8> for HandshakeType {
    fn from(code: u8) -> Self {
        HandshakeType(code)
    }
}

impl From<HandshakeType> for u8 {
    fn from(kind: HandshakeType) -> Self {
        kind.0
    }
}

impl fmt::Debug for HandshakeType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self.0 {
            0x00 => "HelloRequest",
            0x01 => "ClientHello",
            0x02 => "ServerHello",
            0x03 => "HelloVerifyRequest",
            0x04 => "NewSessionTicket",
            0x05 => "EndOfEarlyData",
            0x06 => "HelloRetryRequest",
            0x08 => "EncryptedExtensions",
            0x0b => "Certificate",
            0x0c => "ServerKeyExchange",
            0x0d => "CertificateRequest",
            0x0e => "ServerHelloDone",
            0x0f => "CertificateVerify",
            0x10 => "ClientKeyExchange",
            0x14 => "Finished",
            0x15 => "CertificateURL",
            0x16 => "CertificateStatus",
            0x18 => "KeyUpdate",
            0x19 => "CompressedCertificate",
            0xfe => "MessageHash",
            code => return write!(f, "HandshakeType(0x{code:x})"),
        };
        f.write_str(name)
    }
}

/// A rule the peer broke that the session checks itself, named as rustls names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerMisbehaved {
    /// Handshake bytes followed a ClientHello before its answer, which must end its flight
    /// (RFC 8446).
    KeyEpochWithPendingFragment,
    /// A ClientHello without the transport parameters extension of its QUIC version (RFC 9001).
    MissingQuicTransportParameters,
    /// A KeyUpdate message, which RFC 9001 forbids in QUIC.
    KeyUpdateReceivedInQuicConnection,
}

/// What went wrong in a TLS handshake that failed.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum TlsFailure {
    /// The peer broke a rule the session checks itself.
    PeerMisbehaved(PeerMisbehaved),
    /// A handshake message of a type the session does not take there.
    UnexpectedHandshakeMessage {
        /// The type of the message.
        got: HandshakeType,
        /// The type the session takes there, if any.
        expected: Option<HandshakeType>,
    },
    /// A failure told in words: the text of a [`TlsError`](crate::TlsError) that does not carry a
    /// failure of its own.
    General(String),
    /// A failure rustls reported.
    #[cfg(feature = "rustls")]
    Rustls(rustls::Error),
}

impl fmt::Display for TlsFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PeerMisbehaved(why) => write!(f, "peer misbehaved: {why:?}"),
            Self::UnexpectedHandshakeMessage { got, expected } => {
                let expected = expected.map(|kind| format!("{kind:?}")).unwrap_or_default();
                write!(
                    f,
                    "received unexpected handshake message: got {got:?} when expecting {expected}"
                )
            }
            Self::General(text) => write!(f, "unexpected error: {text}"),
            #[cfg(feature = "rustls")]
            Self::Rustls(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for TlsFailure {}

#[cfg(feature = "rustls")]
impl From<rustls::Error> for TlsFailure {
    fn from(error: rustls::Error) -> Self {
        Self::Rustls(error)
    }
}

#[cfg(all(test, feature = "rustls"))]
mod tests {
    use super::*;

    #[test]
    fn alert_descriptions_read_as_rustls_names_them() {
        for code in 0..=u8::MAX {
            assert_eq!(
                format!("{:?}", AlertDescription::from(code)),
                format!("{:?}", rustls::AlertDescription::from(code)),
            );
        }
    }

    #[test]
    fn handshake_types_read_as_rustls_names_them() {
        for code in 0..=u8::MAX {
            assert_eq!(
                format!("{:?}", HandshakeType::from(code)),
                format!("{:?}", rustls::HandshakeType::from(code)),
            );
        }
    }

    #[test]
    fn failures_read_as_rustls_errors_for_the_same_failures() {
        let misbehaved = [
            (
                PeerMisbehaved::KeyEpochWithPendingFragment,
                rustls::PeerMisbehaved::KeyEpochWithPendingFragment,
            ),
            (
                PeerMisbehaved::MissingQuicTransportParameters,
                rustls::PeerMisbehaved::MissingQuicTransportParameters,
            ),
            (
                PeerMisbehaved::KeyUpdateReceivedInQuicConnection,
                rustls::PeerMisbehaved::KeyUpdateReceivedInQuicConnection,
            ),
        ];
        let mut cases: Vec<(TlsFailure, rustls::Error)> = misbehaved
            .into_iter()
            .map(|(ours, theirs)| (TlsFailure::PeerMisbehaved(ours), theirs.into()))
            .collect();
        for (code, expected) in [(7, None), (20, Some(4)), (4, None), (0xfe, Some(24))] {
            let ours = TlsFailure::UnexpectedHandshakeMessage {
                got: HandshakeType::from(code),
                expected: expected.map(HandshakeType::from),
            };
            let theirs = rustls::Error::InappropriateHandshakeMessage {
                got_type: rustls::HandshakeType::from(code),
                expect_types: expected
                    .map(rustls::HandshakeType::from)
                    .into_iter()
                    .collect(),
            };
            cases.push((ours, theirs));
        }
        let text = "no TLS mapping for Version(0x0000002a)";
        cases.push((
            TlsFailure::General(text.into()),
            rustls::Error::General(text.into()),
        ));
        let decrypt = rustls::Error::DecryptError;
        cases.push((TlsFailure::Rustls(decrypt.clone()), decrypt));
        for (ours, theirs) in cases {
            assert_eq!(ours.to_string(), theirs.to_string(), "{ours:?}");
        }
    }
}
