//! Status lines, response codes and `AUTH` continuations (RFC 1939 section 3, RFC 2449 sections 3 and 8,
//! RFC 5034 section 4).

use alloc::vec::Vec;
use core::fmt;

use mailkit_core::base64;

use crate::command::Secret;

/// Longest first line of a response, in octets including CRLF (RFC 2449 section 4).
pub const REPLY_LIMIT: usize = 512;

/// A status line or continuation could not be parsed or written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyError {
    /// Not `+OK` or `-ERR`, or not a continuation.
    Syntax,
    /// Longer than its limit.
    TooLong,
    /// Status text holding CR, LF or NUL, or a continuation that is not base64.
    BadCharacter,
}

impl fmt::Display for ReplyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Syntax => "malformed status line",
            Self::TooLong => "status line too long",
            Self::BadCharacter => "character not allowed in a status line",
        })
    }
}

impl core::error::Error for ReplyError {}

fn forbidden(text: &[u8]) -> bool {
    text.iter().any(|&b| matches!(b, 0 | b'\r' | b'\n'))
}

/// A `+OK` or `-ERR` line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    /// `true` for `+OK`.
    pub ok: bool,
    /// What follows the indicator and its space, response code included.
    pub text: Vec<u8>,
}

impl Reply {
    /// A `+OK` reply.
    #[must_use]
    pub fn success(text: impl Into<Vec<u8>>) -> Self {
        Self {
            ok: true,
            text: text.into(),
        }
    }

    /// A `-ERR` reply.
    #[must_use]
    pub fn failure(text: impl Into<Vec<u8>>) -> Self {
        Self {
            ok: false,
            text: text.into(),
        }
    }

    /// Parse a line without its CRLF. The indicator must be in upper case; nothing need follow it, not even a
    /// space (RFC 1957).
    ///
    /// # Errors
    ///
    /// [`ReplyError`] for any other line.
    pub fn parse(line: &[u8]) -> Result<Self, ReplyError> {
        if line.len() > REPLY_LIMIT - 2 {
            return Err(ReplyError::TooLong);
        }
        if forbidden(line) {
            return Err(ReplyError::BadCharacter);
        }
        let (ok, rest) = if let Some(rest) = line.strip_prefix(b"+OK") {
            (true, rest)
        } else if let Some(rest) = line.strip_prefix(b"-ERR") {
            (false, rest)
        } else {
            return Err(ReplyError::Syntax);
        };
        let text = match rest {
            [] => rest,
            [b' ', text @ ..] => text,
            _ => return Err(ReplyError::Syntax),
        };
        Ok(Self {
            ok,
            text: text.to_vec(),
        })
    }

    /// Append the line, CRLF included, to `out`.
    ///
    /// # Errors
    ///
    /// [`ReplyError`] when the text holds CR, LF or NUL or the line would be over [`REPLY_LIMIT`]. `out` is then
    /// unchanged.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), ReplyError> {
        if forbidden(&self.text) {
            return Err(ReplyError::BadCharacter);
        }
        let status: &[u8] = if self.ok { b"+OK" } else { b"-ERR" };
        let space = usize::from(!self.text.is_empty());
        if status.len() + space + self.text.len() + 2 > REPLY_LIMIT {
            return Err(ReplyError::TooLong);
        }
        out.extend_from_slice(status);
        if space == 1 {
            out.push(b' ');
        }
        out.extend_from_slice(&self.text);
        out.extend_from_slice(b"\r\n");
        Ok(())
    }

    /// The extended response code at the start of the text, if there is a well-formed one (RFC 2449 section 8).
    /// A server that does not announce `RESP-CODES` may start ordinary text with `[`.
    #[must_use]
    pub fn code(&self) -> Option<ResponseCode<'_>> {
        let rest = self.text.strip_prefix(b"[")?;
        let end = rest.iter().position(|&b| b == b']')?;
        let code = core::str::from_utf8(&rest[..end]).ok()?;
        let level = |l: &str| !l.is_empty() && l.bytes().all(|b| b.is_ascii_graphic());
        code.split('/').all(level).then_some(ResponseCode(code))
    }
}

/// An extended response code without its brackets, such as `SYS/TEMP`.
#[derive(Debug, Clone, Copy)]
pub struct ResponseCode<'a>(&'a str);

impl<'a> ResponseCode<'a> {
    /// The code as received.
    #[must_use]
    pub fn as_str(&self) -> &'a str {
        self.0
    }

    /// Whether this is `code` or a refinement of it, without regard to case: `SYS/TEMP` is `SYS`. Unknown
    /// further levels are thereby ignored, as RFC 2449 section 8 requires.
    #[must_use]
    pub fn is(&self, code: &str) -> bool {
        let mut mine = self.0.split('/');
        code.split('/')
            .all(|want| mine.next().is_some_and(|l| l.eq_ignore_ascii_case(want)))
    }
}

/// A server challenge in an `AUTH` exchange: `+`, a space and base64 (RFC 5034 section 4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Continuation(pub Secret);

impl Continuation {
    /// Parse a line without its CRLF. The base64 is checked strictly and left encoded.
    ///
    /// # Errors
    ///
    /// [`ReplyError::Syntax`] without the `+ ` prefix, [`ReplyError::BadCharacter`] when the rest is not base64.
    pub fn parse(line: &[u8]) -> Result<Self, ReplyError> {
        let data = line.strip_prefix(b"+ ").ok_or(ReplyError::Syntax)?;
        base64::decode(data).map_err(|_| ReplyError::BadCharacter)?;
        Ok(Self(Secret::new(data)))
    }

    /// Append the line, CRLF included, to `out`.
    ///
    /// # Errors
    ///
    /// [`ReplyError::BadCharacter`] when the data is not base64. `out` is then unchanged.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), ReplyError> {
        base64::decode(self.0.expose()).map_err(|_| ReplyError::BadCharacter)?;
        out.extend_from_slice(b"+ ");
        out.extend_from_slice(self.0.expose());
        out.extend_from_slice(b"\r\n");
        Ok(())
    }
}

/// The `APOP` timestamp in a greeting's text, angle brackets included (RFC 1939 section 7).
#[must_use]
pub fn apop_timestamp(text: &[u8]) -> Option<&[u8]> {
    let start = text.iter().position(|&b| b == b'<')?;
    let tail = &text[start..];
    let end = tail.iter().position(|&b| b == b'>')?;
    let stamp = &tail[..=end];
    (stamp.len() > 2 && stamp.iter().all(u8::is_ascii_graphic)).then_some(stamp)
}
