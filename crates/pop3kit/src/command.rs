//! POP3 commands, parsed and written (RFC 1939, RFC 2449 sections 3 and 4, RFC 2595 section 4, RFC 5034
//! section 4, RFC 6856 sections 2 and 3).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use mxkit_core::base64;
use mxkit_sasl::saslprep_query;

/// Longest command line, in octets including CRLF (RFC 2449 section 4). It does not bound the response lines
/// of an `AUTH` exchange.
pub const COMMAND_LIMIT: usize = 255;

/// Whether the SASL mechanism of this name sends a password or a bearer token as it is, so that it may only run
/// under TLS (RFC 5034 section 4, RFC 7628 section 3).
pub(crate) fn sends_reusable_secret(mechanism: &str) -> bool {
    ["PLAIN", "LOGIN", "OAUTHBEARER", "XOAUTH2"]
        .iter()
        .any(|m| mechanism.eq_ignore_ascii_case(m))
}

/// Octets that must not appear in a log: a password or a SASL exchange line. `Debug` hides them.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(Vec<u8>);

impl Secret {
    /// Wrap the octets.
    #[must_use]
    pub fn new(octets: impl Into<Vec<u8>>) -> Self {
        Self(octets.into())
    }

    /// The octets themselves.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(..)")
    }
}

/// The 16-octet MD5 digest of `APOP` (RFC 1939 section 7). The caller computes it, or with the cargo feature `apop`
/// uses `ApopDigest::compute`. `Debug` hides it: it allows the shared secret to be guessed offline. `==` does not
/// run in constant time; a server compares with `ApopDigest::matches`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ApopDigest(pub [u8; 16]);

impl fmt::Debug for ApopDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ApopDigest(..)")
    }
}

/// The keyword of a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum Verb {
    Quit,
    Stat,
    List,
    Retr,
    Dele,
    Noop,
    Rset,
    Top,
    Uidl,
    User,
    Pass,
    Apop,
    Capa,
    Stls,
    Auth,
    Utf8,
    Lang,
}

const VERBS: [(Verb, &str); 17] = [
    (Verb::Quit, "QUIT"),
    (Verb::Stat, "STAT"),
    (Verb::List, "LIST"),
    (Verb::Retr, "RETR"),
    (Verb::Dele, "DELE"),
    (Verb::Noop, "NOOP"),
    (Verb::Rset, "RSET"),
    (Verb::Top, "TOP"),
    (Verb::Uidl, "UIDL"),
    (Verb::User, "USER"),
    (Verb::Pass, "PASS"),
    (Verb::Apop, "APOP"),
    (Verb::Capa, "CAPA"),
    (Verb::Stls, "STLS"),
    (Verb::Auth, "AUTH"),
    (Verb::Utf8, "UTF8"),
    (Verb::Lang, "LANG"),
];

impl Verb {
    /// The keyword in upper case.
    #[must_use]
    pub fn keyword(self) -> &'static str {
        VERBS
            .iter()
            .find(|(v, _)| *v == self)
            .map_or("", |(_, k)| k)
    }
}

/// A command with its arguments. Message numbers start at 1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// `QUIT`
    Quit,
    /// `STAT`
    Stat,
    /// `LIST [msg]`
    List(Option<u32>),
    /// `RETR msg`
    Retr(u32),
    /// `DELE msg`
    Dele(u32),
    /// `NOOP`
    Noop,
    /// `RSET`
    Rset,
    /// `TOP msg n`
    Top {
        /// The message.
        message: u32,
        /// How many body lines.
        lines: u32,
    },
    /// `UIDL [msg]`
    Uidl(Option<u32>),
    /// `USER name`
    User(String),
    /// `PASS string`: everything after the keyword, spaces included.
    Pass(Secret),
    /// `APOP name digest`
    Apop {
        /// The mailbox name.
        name: String,
        /// Written as lower-case hexadecimal.
        digest: ApopDigest,
    },
    /// `CAPA`
    Capa,
    /// `STLS`
    Stls,
    /// `AUTH mechanism [initial-response]`
    Auth {
        /// The SASL mechanism name.
        mechanism: String,
        /// The initial response as it goes on the wire: base64, or `=` for an empty one.
        initial: Option<Secret>,
    },
    /// `UTF8`
    Utf8,
    /// `LANG [range]`
    Lang(Option<String>),
}

/// Why a command could not be parsed or written. It carries no octets of the command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandError {
    /// The keyword is not a POP3 command known here.
    Unknown,
    /// Wrong arguments for the command.
    Syntax,
    /// Longer than [`COMMAND_LIMIT`].
    TooLong,
    /// An argument holds CR, LF, NUL, a space where none is allowed, or an octet outside printable ASCII
    /// (or outside UTF-8, when UTF-8 arguments are permitted).
    BadCharacter,
}

impl fmt::Display for CommandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unknown => "unknown command",
            Self::Syntax => "bad arguments",
            Self::TooLong => "command too long",
            Self::BadCharacter => "character not allowed in a command",
        })
    }
}

impl core::error::Error for CommandError {}

/// `SASLprep` of one argument as a query string; what prepares to nothing is no argument.
fn query(arg: &str) -> Result<String, CommandError> {
    let prepared = saslprep_query(arg).map_err(|e| match e {
        mxkit_sasl::Error::TooLong(_) => CommandError::TooLong,
        _ => CommandError::BadCharacter,
    })?;
    if prepared.as_bytes().is_empty() {
        return Err(CommandError::Syntax);
    }
    String::from_utf8(prepared.as_bytes().to_vec()).map_err(|_| CommandError::BadCharacter)
}

/// Whether `arg` may be written as one argument. `space` allows SP, `utf8` allows non-ASCII UTF-8.
fn check(arg: &[u8], space: bool, utf8: bool) -> Result<(), CommandError> {
    if arg.is_empty() {
        return Err(CommandError::Syntax);
    }
    let allowed = |&b: &u8| b.is_ascii_graphic() || (space && b == b' ') || (utf8 && b >= 0x80);
    if arg.iter().all(allowed) && core::str::from_utf8(arg).is_ok() {
        Ok(())
    } else {
        Err(CommandError::BadCharacter)
    }
}

fn text(arg: &[u8], utf8: bool) -> Result<String, CommandError> {
    check(arg, false, utf8)?;
    String::from_utf8(arg.to_vec()).map_err(|_| CommandError::BadCharacter)
}

/// A decimal number of digits only, or `None` when it does not fit.
pub(crate) fn number(arg: &[u8]) -> Option<u64> {
    if arg.is_empty() || !arg.iter().all(u8::is_ascii_digit) {
        return None;
    }
    arg.iter().try_fold(0u64, |n, &d| {
        n.checked_mul(10)?.checked_add(u64::from(d - b'0'))
    })
}

fn count(arg: &[u8]) -> Result<u32, CommandError> {
    number(arg)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or(CommandError::Syntax)
}

fn message(arg: &[u8]) -> Result<u32, CommandError> {
    match count(arg)? {
        0 => Err(CommandError::Syntax),
        n => Ok(n),
    }
}

fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

fn digest(arg: &[u8]) -> Result<ApopDigest, CommandError> {
    if arg.len() != 32 {
        return Err(CommandError::Syntax);
    }
    let mut out = [0; 16];
    for (o, pair) in out.iter_mut().zip(arg.chunks_exact(2)) {
        let hi = hex_value(pair[0]).ok_or(CommandError::Syntax)?;
        let lo = hex_value(pair[1]).ok_or(CommandError::Syntax)?;
        *o = hi << 4 | lo;
    }
    Ok(ApopDigest(out))
}

/// Check an initial response: strict base64, or `=` for an empty one (RFC 5034 section 4).
pub(crate) fn initial_response(arg: &[u8]) -> Result<Secret, CommandError> {
    if arg != b"=" && (arg.is_empty() || base64::decode(arg).is_err()) {
        return Err(CommandError::Syntax);
    }
    Ok(Secret::new(arg))
}

impl Command {
    /// The keyword of this command.
    #[must_use]
    pub fn verb(&self) -> Verb {
        match self {
            Self::Quit => Verb::Quit,
            Self::Stat => Verb::Stat,
            Self::List(_) => Verb::List,
            Self::Retr(_) => Verb::Retr,
            Self::Dele(_) => Verb::Dele,
            Self::Noop => Verb::Noop,
            Self::Rset => Verb::Rset,
            Self::Top { .. } => Verb::Top,
            Self::Uidl(_) => Verb::Uidl,
            Self::User(_) => Verb::User,
            Self::Pass(_) => Verb::Pass,
            Self::Apop { .. } => Verb::Apop,
            Self::Capa => Verb::Capa,
            Self::Stls => Verb::Stls,
            Self::Auth { .. } => Verb::Auth,
            Self::Utf8 => Verb::Utf8,
            Self::Lang(_) => Verb::Lang,
        }
    }

    /// The command with the name of `USER` and `APOP` and the string of `PASS` prepared with `SASLprep` as query
    /// strings (RFC 6856 section 2.2), for a session where UTF-8 is permitted in them. Others are unchanged.
    pub(crate) fn prepared(self) -> Result<Self, CommandError> {
        Ok(match self {
            Self::User(name) => Self::User(query(&name)?),
            Self::Pass(password) => {
                let password = core::str::from_utf8(password.expose())
                    .map_err(|_| CommandError::BadCharacter)?;
                Self::Pass(Secret::new(query(password)?))
            }
            Self::Apop { name, digest } => Self::Apop {
                name: query(&name)?,
                digest,
            },
            other => other,
        })
    }

    /// Parse a command line without its CRLF. `utf8` accepts non-ASCII UTF-8 in the arguments of `USER`, `PASS`
    /// and `APOP` (RFC 6856 section 2.2).
    ///
    /// # Errors
    ///
    /// [`CommandError`] for anything that is not one well-formed command.
    pub fn parse(line: &[u8], utf8: bool) -> Result<Self, CommandError> {
        if line.len() > COMMAND_LIMIT - 2 {
            return Err(CommandError::TooLong);
        }
        if line.iter().any(|&b| matches!(b, 0 | b'\r' | b'\n')) {
            return Err(CommandError::BadCharacter);
        }
        let space = line.iter().position(|&b| b == b' ');
        let (keyword, rest) = match space {
            Some(i) => (&line[..i], Some(&line[i + 1..])),
            None => (line, None),
        };
        let verb = VERBS
            .iter()
            .find(|(_, k)| keyword.eq_ignore_ascii_case(k.as_bytes()))
            .map(|(v, _)| *v)
            .ok_or(CommandError::Unknown)?;
        if verb == Verb::Pass {
            // RFC 1939 section 7: spaces may be part of the password.
            let password = rest.ok_or(CommandError::Syntax)?;
            check(password, true, utf8)?;
            return Ok(Self::Pass(Secret::new(password)));
        }
        let args: Vec<&[u8]> = rest.map_or_else(Vec::new, |r| r.split(|&b| b == b' ').collect());
        if args.iter().any(|a| a.is_empty()) {
            return Err(CommandError::Syntax);
        }
        Ok(match (verb, args.as_slice()) {
            (Verb::Quit, []) => Self::Quit,
            (Verb::Stat, []) => Self::Stat,
            (Verb::List, []) => Self::List(None),
            (Verb::List, [n]) => Self::List(Some(message(n)?)),
            (Verb::Retr, [n]) => Self::Retr(message(n)?),
            (Verb::Dele, [n]) => Self::Dele(message(n)?),
            (Verb::Noop, []) => Self::Noop,
            (Verb::Rset, []) => Self::Rset,
            (Verb::Top, [n, l]) => Self::Top {
                message: message(n)?,
                lines: count(l)?,
            },
            (Verb::Uidl, []) => Self::Uidl(None),
            (Verb::Uidl, [n]) => Self::Uidl(Some(message(n)?)),
            (Verb::User, [name]) => Self::User(text(name, utf8)?),
            (Verb::Apop, [name, d]) => Self::Apop {
                name: text(name, utf8)?,
                digest: digest(d)?,
            },
            (Verb::Capa, []) => Self::Capa,
            (Verb::Stls, []) => Self::Stls,
            (Verb::Auth, [mechanism]) => Self::Auth {
                mechanism: text(mechanism, false)?,
                initial: None,
            },
            (Verb::Auth, [mechanism, initial]) => Self::Auth {
                mechanism: text(mechanism, false)?,
                initial: Some(initial_response(initial)?),
            },
            (Verb::Utf8, []) => Self::Utf8,
            (Verb::Lang, []) => Self::Lang(None),
            (Verb::Lang, [range]) => Self::Lang(Some(text(range, false)?)),
            _ => return Err(CommandError::Syntax),
        })
    }

    /// Append the command line, CRLF included, to `out`. `utf8` is as for [`parse`](Self::parse).
    ///
    /// # Errors
    ///
    /// [`CommandError`] when an argument may not be sent or the line is over [`COMMAND_LIMIT`]. `out` is then
    /// unchanged.
    pub fn encode(&self, utf8: bool, out: &mut Vec<u8>) -> Result<(), CommandError> {
        let mut args: Vec<Vec<u8>> = Vec::new();
        let decimal = |n: u32| alloc::format!("{n}").into_bytes();
        let nonzero = |n: u32| {
            if n == 0 {
                Err(CommandError::Syntax)
            } else {
                Ok(decimal(n))
            }
        };
        match self {
            Self::List(Some(n)) | Self::Uidl(Some(n)) | Self::Retr(n) | Self::Dele(n) => {
                args.push(nonzero(*n)?);
            }
            Self::Top { message, lines } => {
                args.push(nonzero(*message)?);
                args.push(decimal(*lines));
            }
            Self::User(name) => {
                check(name.as_bytes(), false, utf8)?;
                args.push(name.as_bytes().to_vec());
            }
            Self::Pass(password) => {
                check(password.expose(), true, utf8)?;
                args.push(password.expose().to_vec());
            }
            Self::Apop { name, digest } => {
                check(name.as_bytes(), false, utf8)?;
                args.push(name.as_bytes().to_vec());
                let hex = |n: u8| b"0123456789abcdef"[usize::from(n)];
                args.push(
                    digest
                        .0
                        .iter()
                        .flat_map(|b| [hex(b >> 4), hex(b & 0xf)])
                        .collect(),
                );
            }
            Self::Auth { mechanism, initial } => {
                check(mechanism.as_bytes(), false, false)?;
                args.push(mechanism.as_bytes().to_vec());
                if let Some(initial) = initial {
                    initial_response(initial.expose())?;
                    args.push(initial.expose().to_vec());
                }
            }
            Self::Lang(Some(range)) => {
                check(range.as_bytes(), false, false)?;
                args.push(range.as_bytes().to_vec());
            }
            _ => {}
        }
        let mut line = self.verb().keyword().as_bytes().to_vec();
        for arg in args {
            line.push(b' ');
            line.extend_from_slice(&arg);
        }
        if line.len() > COMMAND_LIMIT - 2 {
            return Err(CommandError::TooLong);
        }
        out.extend_from_slice(&line);
        out.extend_from_slice(b"\r\n");
        Ok(())
    }
}
