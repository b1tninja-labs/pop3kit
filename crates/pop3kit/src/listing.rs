//! The data of `STAT`, `LIST`, `UIDL` and `CAPA` (RFC 1939 sections 5 and 7, RFC 2449 sections 5 and 6).

use alloc::string::String;
use alloc::vec::Vec;

use crate::command::number;
use crate::error::ProtocolError;
use crate::response::REPLY_LIMIT;

/// Two decimal fields, then anything after another space, which RFC 1939 section 5 allows and discourages.
fn pair(line: &[u8]) -> Option<(u64, u64)> {
    let mut fields = line.split(|&b| b == b' ');
    Some((number(fields.next()?)?, number(fields.next()?)?))
}

fn message_number(n: u64) -> Option<u32> {
    u32::try_from(n).ok().filter(|&n| n != 0)
}

/// The drop listing of `STAT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stat {
    /// Messages not marked deleted.
    pub messages: u64,
    /// Their size together, in octets.
    pub octets: u64,
}

impl Stat {
    /// Parse the text of the `+OK` reply.
    ///
    /// # Errors
    ///
    /// [`ProtocolError::BadListing`] unless it starts with two numbers.
    pub fn parse(text: &[u8]) -> Result<Self, ProtocolError> {
        let (messages, octets) = pair(text).ok_or(ProtocolError::BadListing)?;
        Ok(Self { messages, octets })
    }

    /// The text of the `+OK` reply.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        alloc::format!("{} {}", self.messages, self.octets).into_bytes()
    }
}

/// A scan listing: one message of `LIST`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScanListing {
    /// The message number.
    pub number: u32,
    /// Its size in octets.
    pub octets: u64,
}

impl ScanListing {
    /// Parse a listing line, or the text of the reply to `LIST msg`.
    ///
    /// # Errors
    ///
    /// [`ProtocolError::BadListing`] unless it starts with a message number and a size.
    pub fn parse(line: &[u8]) -> Result<Self, ProtocolError> {
        let (n, octets) = pair(line).ok_or(ProtocolError::BadListing)?;
        let number = message_number(n).ok_or(ProtocolError::BadListing)?;
        Ok(Self { number, octets })
    }

    /// The listing without its CRLF.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        alloc::format!("{} {}", self.number, self.octets).into_bytes()
    }
}

/// A unique-id listing: one message of `UIDL`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UidListing {
    /// The message number.
    pub number: u32,
    /// One to 70 printable ASCII characters.
    pub uid: String,
}

impl UidListing {
    pub(crate) fn valid_uid(uid: &[u8]) -> bool {
        (1..=70).contains(&uid.len()) && uid.iter().all(u8::is_ascii_graphic)
    }

    /// Parse a listing line, or the text of the reply to `UIDL msg`. Nothing may follow the unique-id.
    ///
    /// # Errors
    ///
    /// [`ProtocolError::BadListing`] for anything else.
    pub fn parse(line: &[u8]) -> Result<Self, ProtocolError> {
        let mut fields = line.split(|&b| b == b' ');
        let number = fields
            .next()
            .and_then(number)
            .and_then(message_number)
            .ok_or(ProtocolError::BadListing)?;
        let uid = fields
            .next()
            .filter(|u| Self::valid_uid(u))
            .ok_or(ProtocolError::BadListing)?;
        if fields.next().is_some() {
            return Err(ProtocolError::BadListing);
        }
        Ok(Self {
            number,
            uid: uid.iter().map(|&b| char::from(b)).collect(),
        })
    }

    /// The listing without its CRLF.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        alloc::format!("{} {}", self.number, self.uid).into_bytes()
    }
}

/// One line of a `CAPA` response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capability {
    /// The tag, as received. Tags are case-insensitive.
    pub tag: String,
    /// Its space-separated parameters.
    pub params: Vec<String>,
}

impl Capability {
    /// A capability from a tag and parameters.
    #[must_use]
    pub fn new(tag: &str, params: &[&str]) -> Self {
        Self {
            tag: tag.into(),
            params: params.iter().map(|&p| p.into()).collect(),
        }
    }

    /// Parse a line without its CRLF.
    ///
    /// # Errors
    ///
    /// [`ProtocolError::BadCapability`] for an empty tag, a `.` in the tag, an octet outside printable ASCII or a
    /// line over 512 octets.
    pub fn parse(line: &[u8]) -> Result<Self, ProtocolError> {
        let printable = |&b: &u8| b == b' ' || b.is_ascii_graphic();
        if line.len() > REPLY_LIMIT - 2 || !line.iter().all(printable) {
            return Err(ProtocolError::BadCapability);
        }
        let word = |w: &[u8]| w.iter().map(|&b| char::from(b)).collect::<String>();
        let mut fields = line.split(|&b| b == b' ');
        let tag = fields
            .next()
            .filter(|t| !t.is_empty() && !t.contains(&b'.'))
            .ok_or(ProtocolError::BadCapability)?;
        Ok(Self {
            tag: word(tag),
            params: fields.filter(|p| !p.is_empty()).map(word).collect(),
        })
    }

    /// The line without its CRLF.
    ///
    /// # Errors
    ///
    /// [`ProtocolError::BadCapability`] when the tag or a parameter cannot be written.
    pub fn encode(&self) -> Result<Vec<u8>, ProtocolError> {
        let mut line = self.tag.clone();
        for p in &self.params {
            if p.is_empty() || p.contains(' ') {
                return Err(ProtocolError::BadCapability);
            }
            line.push(' ');
            line.push_str(p);
        }
        if self.tag.contains(' ') || Self::parse(line.as_bytes()).is_err() {
            return Err(ProtocolError::BadCapability);
        }
        Ok(line.into_bytes())
    }
}

/// The `EXPIRE` policy (RFC 2449 section 6.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expire {
    /// The server does not delete messages.
    Never,
    /// The fewest days a message is kept; 0 means mail may not be left on the server.
    Days(u32),
}

/// The `LOGIN-DELAY` capability (RFC 2449 section 6.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoginDelay {
    /// Seconds between logins.
    pub seconds: u32,
    /// The value may differ per user; ask again after authentication.
    pub per_user: bool,
}

/// A `CAPA` response.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Capabilities(pub Vec<Capability>);

impl Capabilities {
    /// The capability with this tag, without regard to case.
    #[must_use]
    pub fn get(&self, tag: &str) -> Option<&Capability> {
        self.0.iter().find(|c| c.tag.eq_ignore_ascii_case(tag))
    }

    /// Whether the tag is announced.
    #[must_use]
    pub fn has(&self, tag: &str) -> bool {
        self.get(tag).is_some()
    }

    /// The SASL mechanisms announced.
    #[must_use]
    pub fn sasl_mechanisms(&self) -> &[String] {
        self.get("SASL").map_or(&[], |c| &c.params)
    }

    /// Whether non-ASCII user names and passwords are accepted (`UTF8 USER`, RFC 6856 section 2.2).
    #[must_use]
    pub fn utf8_user(&self) -> bool {
        self.get("UTF8")
            .is_some_and(|c| c.params.iter().any(|p| p.eq_ignore_ascii_case("USER")))
    }

    /// The expiry policy, when announced and well formed.
    #[must_use]
    pub fn expire(&self) -> Option<Expire> {
        let first = self.get("EXPIRE")?.params.first()?;
        if first.eq_ignore_ascii_case("NEVER") {
            return Some(Expire::Never);
        }
        let days = number(first.as_bytes())?;
        u32::try_from(days).ok().map(Expire::Days)
    }

    /// The login delay, when announced and well formed.
    #[must_use]
    pub fn login_delay(&self) -> Option<LoginDelay> {
        let params = &self.get("LOGIN-DELAY")?.params;
        let seconds = u32::try_from(number(params.first()?.as_bytes())?).ok()?;
        let per_user = params.iter().any(|p| p.eq_ignore_ascii_case("USER"));
        Some(LoginDelay { seconds, per_user })
    }
}
