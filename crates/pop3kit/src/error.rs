use core::fmt;

use mxkit_core::LineError;

/// The peer broke the protocol. The session is over: every later call fails.
///
/// No variant carries received octets, which could hold a password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolError {
    /// A line over its limit, or a bare CR or LF.
    Line(LineError),
    /// A status line that is neither `+OK` nor `-ERR`, or holds a NUL.
    BadReply,
    /// A `STAT`, `LIST` or `UIDL` line that is not in the required form.
    BadListing,
    /// A `CAPA` line that is not a capability.
    BadCapability,
    /// The answer names another message than the one asked about.
    Mismatch,
    /// Something nobody asked for.
    Unsolicited,
    /// More listing entries, capabilities, challenges or refused commands than the limit.
    TooMany,
    /// Clear text followed the `STLS` command or its `+OK` reply.
    PlaintextAfterStls,
    /// The connection ended inside a response.
    Truncated,
    /// The server reported that `AUTH` succeeded and the mechanism does not accept that: for `SCRAM`, a server that
    /// has not proved it knows the password.
    Sasl(mxkit_sasl::Error),
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Line(e) => e.fmt(f),
            Self::BadReply => f.write_str("malformed status line"),
            Self::BadListing => f.write_str("malformed listing"),
            Self::BadCapability => f.write_str("malformed capability"),
            Self::Mismatch => f.write_str("answer for another message"),
            Self::Unsolicited => f.write_str("unsolicited data"),
            Self::TooMany => f.write_str("over a count limit"),
            Self::PlaintextAfterStls => f.write_str("clear text after STLS"),
            Self::Truncated => f.write_str("connection ended inside a response"),
            Self::Sasl(e) => write!(f, "authentication failed: {e}"),
        }
    }
}

impl core::error::Error for ProtocolError {}

impl From<LineError> for ProtocolError {
    fn from(e: LineError) -> Self {
        Self::Line(e)
    }
}
