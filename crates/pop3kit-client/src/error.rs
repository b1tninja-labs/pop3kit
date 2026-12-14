use std::fmt;

use pop3kit::{ProtocolError, Reply, SendError};

/// Why the server's certificate was not accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum CertificateError {
    /// A certificate of the chain cannot be read, or the chain is empty or too long.
    Unreadable,
    /// No valid certification path leads to a trust anchor. A self-signed server certificate is one such case, also
    /// when it is given as an anchor.
    Untrusted,
    /// A certificate on the path has expired.
    Expired,
    /// A certificate on the path is not yet valid.
    NotYetValid,
    /// The certificate is for another name. Its Common Name is never looked at.
    NameMismatch,
    /// The name the caller asked for is not a DNS name in A-label form, without a trailing period, or an IP address.
    InvalidName,
    /// The handshake was not signed with the certificate's key.
    BadSignature,
    /// The system clock is before 1970.
    Clock,
}

impl fmt::Display for CertificateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unreadable => "the certificate chain cannot be read",
            Self::Untrusted => "no valid path to a trust anchor",
            Self::Expired => "a certificate has expired",
            Self::NotYetValid => "a certificate is not yet valid",
            Self::NameMismatch => "the certificate is for another name",
            Self::InvalidName => "not a server name that can be checked",
            Self::BadSignature => "the handshake signature is not the certificate's",
            Self::Clock => "the system clock cannot be used",
        })
    }
}

impl std::error::Error for CertificateError {}

/// Why a [`Connection`](crate::Connection) could not be made or used.
///
/// Every variant but [`Send`](Self::Send) and [`NothingOutstanding`](Self::NothingOutstanding) ends the connection:
/// later calls answer [`Closed`](Self::Closed). No variant holds anything this side sent.
///
/// A `QUIT` that was answered is not an error: after it [`next_event`](crate::Connection::next_event) answers
/// [`Closed`](Self::Closed), and a call that would queue a command, [`quit`](crate::Connection::quit) included,
/// answers [`Send`](Self::Send) with [`SendError::WrongState`].
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The socket, or looking up the host, failed.
    Io(std::io::Error),
    /// The server took longer than the [`Options`](crate::Options) allow.
    Timeout,
    /// The server's certificate was refused. Nothing was sent inside the failed TLS session.
    Certificate(CertificateError),
    /// The TLS handshake or a record failed.
    Tls(tlskit::Error),
    /// The server sent a fatal TLS alert.
    Alert(tlskit::Alert),
    /// The connection ended without TLS `close_notify`, or before the `STLS` exchange was over.
    Truncated,
    /// The connection is over.
    Closed,
    /// The server broke the protocol.
    Protocol(ProtocolError),
    /// The greeting, or `QUIT`, was answered `-ERR`.
    Refused(Reply),
    /// `STLS` was answered `-ERR`. There is no going on in clear text. The text of the reply arrived in clear text.
    StlsRefused(Reply),
    /// A message was larger than [`Options::max_message`](crate::Options::max_message).
    MessageTooLarge,
    /// The command was not queued; the connection is unharmed.
    Send(SendError),
    /// [`next_event`](crate::Connection::next_event) was called while the server owes no answer.
    NothingOutstanding,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "socket error: {e}"),
            Self::Timeout => f.write_str("timed out"),
            Self::Certificate(e) => write!(f, "server certificate refused: {e}"),
            Self::Tls(e) => write!(f, "TLS error: {e:?}"),
            Self::Alert(a) => write!(f, "the server sent a TLS alert: {a:?}"),
            Self::Truncated => f.write_str("the connection was cut off"),
            Self::Closed => f.write_str("the connection is closed"),
            Self::Protocol(e) => e.fmt(f),
            Self::Refused(_) => f.write_str("the server answered -ERR"),
            Self::StlsRefused(_) => f.write_str("the server refused STLS"),
            Self::MessageTooLarge => f.write_str("message over the size limit"),
            Self::Send(e) => e.fmt(f),
            Self::NothingOutstanding => f.write_str("no answer is outstanding"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Certificate(e) => Some(e),
            Self::Protocol(e) => Some(e),
            Self::Send(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        // A socket timeout is reported as one or the other, depending on the system.
        match e.kind() {
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => Self::Timeout,
            _ => Self::Io(e),
        }
    }
}

impl From<ProtocolError> for Error {
    fn from(e: ProtocolError) -> Self {
        Self::Protocol(e)
    }
}

impl From<SendError> for Error {
    fn from(e: SendError) -> Self {
        Self::Send(e)
    }
}
