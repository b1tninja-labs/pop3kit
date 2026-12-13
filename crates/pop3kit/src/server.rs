//! A small server engine over an in-memory maildrop, enough to be the peer of a client in a test. It answers the
//! transaction commands itself and leaves who may log in to the caller.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::mem;

use mxkit_core::LineBuffer;
use mxkit_core::base64;
use mxkit_core::dot;

use crate::command::{
    ApopDigest, COMMAND_LIMIT, Command, CommandError, Secret, Verb, sends_reusable_secret,
};
use crate::error::ProtocolError;
use crate::limits::Limits;
use crate::listing::{Capability, ScanListing, Stat, UidListing};
use crate::response::{Continuation, Reply, ReplyError, apop_timestamp};

/// A message of the maildrop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    data: Vec<u8>,
    uid: String,
}

/// A message or unique-id the server cannot serve.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MessageError;

impl fmt::Display for MessageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("message has a bare CR or LF, no final CRLF, or a bad unique-id")
    }
}

impl core::error::Error for MessageError {}

impl Message {
    /// A message whose lines all end in CRLF, with its unique-id.
    ///
    /// # Errors
    ///
    /// [`MessageError`] otherwise: the size `LIST` reports must be the size `RETR` sends.
    pub fn new(data: impl Into<Vec<u8>>, uid: &str) -> Result<Self, MessageError> {
        let data = data.into();
        let complete = data.is_empty() || data.ends_with(b"\r\n");
        if !complete
            || !UidListing::valid_uid(uid.as_bytes())
            || dot::stuff(&data, &mut Vec::new()).is_err()
        {
            return Err(MessageError);
        }
        Ok(Self {
            data,
            uid: uid.into(),
        })
    }

    /// The message.
    #[must_use]
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// Its unique-id.
    #[must_use]
    pub fn uid(&self) -> &str {
        &self.uid
    }

    fn octets(&self) -> u64 {
        self.data.len() as u64
    }

    /// The header, the blank line and `lines` lines of the body.
    fn top(&self, lines: u32) -> &[u8] {
        let mut end = 0;
        let mut body = None;
        for line in self.data.split_inclusive(|&b| b == b'\n') {
            match body {
                Some(n) if n >= lines => break,
                Some(n) => body = Some(n + 1),
                None if line == b"\r\n" => body = Some(0),
                None => {}
            }
            end += line.len();
        }
        &self.data[..end]
    }
}

/// How a [`Server`] is set up.
#[derive(Debug, Clone, Default)]
#[allow(clippy::struct_excessive_bools)] // Independent switches, not a state.
pub struct ServerConfig {
    /// The `<...>` timestamp of the greeting; setting it offers `APOP`. It must differ on every connection
    /// (RFC 1939 section 7), so the caller makes it.
    pub apop_timestamp: Option<String>,
    /// Offer `STLS`.
    pub stls: bool,
    /// TLS already protects the connection.
    pub tls_active: bool,
    /// Accept `USER`, `AUTH PLAIN`, `AUTH LOGIN` and `AUTH OAUTHBEARER` without TLS. Off by default (RFC 5034
    /// section 4, RFC 7628 section 3). Without it those mechanisms are not announced in clear text either.
    pub allow_cleartext_auth: bool,
    /// SASL mechanisms to announce and pass to the caller, which runs them: the server types of `mxkit_sasl` take the
    /// decoded octets, and [`Server::challenge`] the base64 of theirs. Data a mechanism sends with success goes as a
    /// challenge, which the client answers with an empty line (RFC 4422 section 3).
    pub sasl: Vec<String>,
    /// Announce `UTF8 USER` and accept the `UTF8` command (RFC 6856 section 2).
    pub utf8: bool,
    /// Bounds on what the client may send.
    pub limits: Limits,
}

/// Something only the caller can decide or do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// `USER` and `PASS`: answer with [`Server::accept`] or [`Server::reject`].
    Password {
        /// The mailbox name.
        name: String,
        /// The password.
        password: Secret,
    },
    /// `APOP`: compare the digest, then [`Server::accept`] or [`Server::reject`].
    Apop {
        /// The mailbox name.
        name: String,
        /// The digest the client computed.
        digest: ApopDigest,
    },
    /// `AUTH`: [`Server::challenge`], [`Server::accept`] or [`Server::reject`].
    Auth {
        /// The mechanism, one of [`ServerConfig::sasl`].
        mechanism: String,
        /// The initial response, base64 (empty when the client sent `=`), or `None` when it sent none.
        initial: Option<Secret>,
    },
    /// The client's answer to a challenge, base64: the same three choices.
    AuthResponse(Secret),
    /// `STLS` was answered `+OK`. Send the output, handshake, then call [`Server::tls_established`].
    StartTls,
    /// `QUIT` was answered; send the output and close.
    Quit {
        /// The numbers of the messages removed; empty unless the session was in the transaction state.
        removed: Vec<u32>,
    },
}

/// Why a [`Server`] call failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerError {
    /// The client broke the protocol; send any output and close.
    Protocol(ProtocolError),
    /// The call does not fit what the client asked for.
    NotAsked,
    /// The text or challenge given cannot be sent.
    Reply(ReplyError),
}

impl fmt::Display for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol(e) => e.fmt(f),
            Self::NotAsked => f.write_str("no request is waiting for this answer"),
            Self::Reply(e) => e.fmt(f),
        }
    }
}

impl core::error::Error for ServerError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Authorization,
    Transaction,
    Tls,
    Closed,
}

#[derive(Clone, Copy)]
enum Waiting {
    Command,
    /// The caller decides a login; inside `AUTH` the number counts the challenges so far.
    Decision(Option<usize>),
    ClientResponse(usize),
}

/// A POP3 server session without I/O, holding its maildrop in memory.
pub struct Server {
    config: ServerConfig,
    /// Each message and whether it is marked deleted.
    maildrop: Vec<(Message, bool)>,
    input: LineBuffer,
    output: Vec<u8>,
    phase: Phase,
    waiting: Waiting,
    user: Option<String>,
    utf8: bool,
    errors: usize,
    failed: Option<ProtocolError>,
}

impl fmt::Debug for Server {
    /// The buffers may hold a password, so they are left out.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Server")
            .field("messages", &self.maildrop.len())
            .field("failed", &self.failed)
            .finish_non_exhaustive()
    }
}

impl Server {
    /// A session with the greeting already queued. A timestamp that is not a well-formed `<...>` is left out.
    #[must_use]
    pub fn new(mut config: ServerConfig, maildrop: Vec<Message>) -> Self {
        let mut greeting = b"POP3 server ready".to_vec();
        config
            .apop_timestamp
            .take_if(|s| apop_timestamp(s.as_bytes()) != Some(s.as_bytes()) || s.len() > 400);
        if let Some(stamp) = &config.apop_timestamp {
            greeting.push(b' ');
            greeting.extend_from_slice(stamp.as_bytes());
        }
        let mut server = Self {
            config,
            maildrop: maildrop.into_iter().map(|m| (m, false)).collect(),
            input: LineBuffer::new(),
            output: Vec::new(),
            phase: Phase::Authorization,
            waiting: Waiting::Command,
            user: None,
            utf8: false,
            errors: 0,
            failed: None,
        };
        server.reply(&Reply::success(greeting));
        server
    }

    /// The messages in the maildrop. A `QUIT` in the transaction state removes those marked deleted.
    #[must_use]
    pub fn messages(&self) -> Vec<&Message> {
        self.maildrop.iter().map(|(m, _)| m).collect()
    }

    /// Give the session octets from the transport.
    pub fn receive(&mut self, data: &[u8]) {
        if self.failed.is_none() && self.phase != Phase::Closed {
            self.input.push(data);
        }
    }

    /// The octets to send. `RETR` puts a whole message here.
    #[must_use]
    pub fn take_output(&mut self) -> Vec<u8> {
        mem::take(&mut self.output)
    }

    /// Process commands until one needs the caller, or the input runs out.
    ///
    /// # Errors
    ///
    /// [`ServerError::Protocol`], permanently.
    pub fn poll(&mut self) -> Result<Option<Request>, ServerError> {
        if let Some(e) = self.failed {
            return Err(ServerError::Protocol(e));
        }
        loop {
            if self.errors > self.config.limits.errors {
                return Err(self.fail(ProtocolError::TooMany));
            }
            if self.phase == Phase::Closed || matches!(self.waiting, Waiting::Decision(_)) {
                return Ok(None);
            }
            if self.phase == Phase::Tls {
                if self.input.is_empty() {
                    return Ok(None);
                }
                return Err(self.fail(ProtocolError::PlaintextAfterStls));
            }
            let limit = match self.waiting {
                Waiting::ClientResponse(_) => self.config.limits.auth_line,
                _ => COMMAND_LIMIT,
            };
            let line = match self.input.next_line(limit) {
                Ok(Some(line)) => line,
                Ok(None) => return Ok(None),
                Err(e) => {
                    self.err("line refused");
                    return Err(self.fail(e.into()));
                }
            };
            let request = if let Waiting::ClientResponse(rounds) = self.waiting {
                self.client_response(rounds, &line)
            } else {
                self.command_line(&line)?
            };
            if request.is_some() {
                return Ok(request);
            }
        }
    }

    /// Accept the login: `+OK` and the transaction state.
    ///
    /// # Errors
    ///
    /// [`ServerError::NotAsked`] when no login is waiting.
    pub fn accept(&mut self) -> Result<(), ServerError> {
        if !matches!(self.waiting, Waiting::Decision(_)) {
            return Err(ServerError::NotAsked);
        }
        self.waiting = Waiting::Command;
        self.phase = Phase::Transaction;
        self.ok("maildrop locked and ready");
        Ok(())
    }

    /// Refuse the login with this text, which may begin with a response code such as `[AUTH]` or `[IN-USE]`.
    ///
    /// # Errors
    ///
    /// [`ServerError::NotAsked`] when no login is waiting, [`ServerError::Reply`] for text that cannot be sent.
    pub fn reject(&mut self, text: &str) -> Result<(), ServerError> {
        if !matches!(self.waiting, Waiting::Decision(_)) {
            return Err(ServerError::NotAsked);
        }
        Reply::failure(text)
            .encode(&mut self.output)
            .map_err(ServerError::Reply)?;
        self.errors += 1;
        self.waiting = Waiting::Command;
        Ok(())
    }

    /// Send a base64 challenge, empty for `+ `.
    ///
    /// # Errors
    ///
    /// [`ServerError::NotAsked`] outside an `AUTH` exchange or past the round limit, [`ServerError::Reply`] when
    /// the challenge is not base64.
    pub fn challenge(&mut self, base64: &str) -> Result<(), ServerError> {
        let Waiting::Decision(Some(rounds)) = self.waiting else {
            return Err(ServerError::NotAsked);
        };
        if rounds >= self.config.limits.auth_rounds {
            return Err(ServerError::NotAsked);
        }
        Continuation(Secret::new(base64))
            .encode(&mut self.output)
            .map_err(ServerError::Reply)?;
        self.waiting = Waiting::ClientResponse(rounds + 1);
        Ok(())
    }

    /// Report that the TLS handshake succeeded. Nothing said before it is remembered.
    ///
    /// # Errors
    ///
    /// [`ServerError::NotAsked`] without an accepted `STLS`; [`ServerError::Protocol`] when octets arrived in
    /// clear text after it.
    pub fn tls_established(&mut self) -> Result<(), ServerError> {
        if self.phase != Phase::Tls {
            return Err(ServerError::NotAsked);
        }
        if !self.input.is_empty() {
            return Err(self.fail(ProtocolError::PlaintextAfterStls));
        }
        self.phase = Phase::Authorization;
        self.config.tls_active = true;
        Ok(())
    }

    fn fail(&mut self, e: ProtocolError) -> ServerError {
        self.failed = Some(e);
        self.input = LineBuffer::new();
        ServerError::Protocol(e)
    }

    /// Write a reply this module composed, which always fits.
    fn reply(&mut self, reply: &Reply) {
        let written = reply.encode(&mut self.output);
        debug_assert!(written.is_ok());
    }

    fn ok(&mut self, text: &str) {
        self.reply(&Reply::success(text));
    }

    fn err(&mut self, text: &str) {
        self.errors += 1;
        self.reply(&Reply::failure(text));
    }

    /// Write lines ending in CRLF as a dot-stuffed block.
    fn block(&mut self, content: &[u8]) {
        let written = dot::stuff(content, &mut self.output);
        debug_assert!(written.is_ok());
    }

    fn listing(&mut self, heading: &str, lines: impl IntoIterator<Item = Vec<u8>>) {
        let mut content = Vec::new();
        for line in lines {
            content.extend_from_slice(&line);
            content.extend_from_slice(b"\r\n");
        }
        self.ok(heading);
        self.block(&content);
    }

    fn client_response(&mut self, rounds: usize, line: &[u8]) -> Option<Request> {
        self.waiting = Waiting::Command;
        if line == b"*" {
            self.err("authentication cancelled");
            None
        } else if base64::decode(line).is_err() {
            self.err("invalid base64");
            None
        } else {
            self.waiting = Waiting::Decision(Some(rounds));
            Some(Request::AuthResponse(Secret::new(line)))
        }
    }

    fn command_line(&mut self, line: &[u8]) -> Result<Option<Request>, ServerError> {
        // Whatever comes next ends the USER it may follow.
        let user = self.user.take();
        let command = match Command::parse(line, self.config.utf8) {
            Ok(command) => command,
            Err(e) => {
                self.err(match e {
                    CommandError::Unknown => "unknown command",
                    _ => "syntax error",
                });
                return Ok(None);
            }
        };
        let authorization = self.phase == Phase::Authorization;
        let allowed = match command.verb() {
            Verb::Quit | Verb::Capa => true,
            Verb::User | Verb::Pass | Verb::Apop | Verb::Auth | Verb::Stls | Verb::Utf8 => {
                authorization
            }
            Verb::Lang => false,
            _ => !authorization,
        };
        if !allowed {
            self.err("command not permitted");
            return Ok(None);
        }
        let cleartext_ok = self.config.tls_active || self.config.allow_cleartext_auth;
        match command {
            Command::Quit => return Ok(Some(self.quit())),
            Command::Capa => self.capa(),
            Command::User(name) if cleartext_ok => {
                // The same answer for every name (RFC 1939 section 13).
                self.user = Some(name);
                self.ok("send PASS");
            }
            Command::Pass(password) => match user {
                Some(name) => {
                    self.waiting = Waiting::Decision(None);
                    return Ok(Some(Request::Password { name, password }));
                }
                None => self.err("USER first"),
            },
            Command::Apop { name, digest } if self.config.apop_timestamp.is_some() => {
                self.waiting = Waiting::Decision(None);
                return Ok(Some(Request::Apop { name, digest }));
            }
            Command::Auth { mechanism, initial } => {
                return Ok(self.auth(mechanism, initial, cleartext_ok));
            }
            Command::Stls if self.config.stls && !self.config.tls_active && !self.utf8 => {
                // A client may send nothing more until TLS is up (RFC 2595 section 4).
                if !self.input.is_empty() {
                    return Err(self.fail(ProtocolError::PlaintextAfterStls));
                }
                self.ok("begin TLS negotiation");
                self.phase = Phase::Tls;
                return Ok(Some(Request::StartTls));
            }
            Command::Utf8 if self.config.utf8 => {
                self.utf8 = true;
                self.ok("UTF8 enabled");
            }
            Command::User(_) | Command::Apop { .. } | Command::Stls | Command::Utf8 => {
                self.err("command not available");
            }
            command => self.transaction(&command),
        }
        Ok(None)
    }

    fn auth(
        &mut self,
        mechanism: String,
        initial: Option<Secret>,
        cleartext_ok: bool,
    ) -> Option<Request> {
        let known = self
            .config
            .sasl
            .iter()
            .any(|m| m.eq_ignore_ascii_case(&mechanism));
        if !known || (sends_reusable_secret(&mechanism) && !cleartext_ok) {
            self.err("mechanism not available");
            return None;
        }
        let initial = initial.map(|i| {
            if i.expose() == b"=" {
                Secret::new(Vec::new())
            } else {
                i
            }
        });
        self.waiting = Waiting::Decision(Some(0));
        Some(Request::Auth { mechanism, initial })
    }

    fn quit(&mut self) -> Request {
        let mut removed = Vec::new();
        if self.phase == Phase::Transaction {
            let mut number = 0;
            self.maildrop.retain(|(_, deleted)| {
                number += 1;
                if *deleted {
                    removed.push(number);
                }
                !deleted
            });
        }
        self.phase = Phase::Closed;
        self.input = LineBuffer::new();
        self.ok("signing off");
        Request::Quit { removed }
    }

    fn capa(&mut self) {
        let mut list = alloc::vec![
            Capability::new("TOP", &[]),
            Capability::new("UIDL", &[]),
            Capability::new("RESP-CODES", &[]),
            Capability::new("AUTH-RESP-CODE", &[]),
            Capability::new("PIPELINING", &[]),
        ];
        let cleartext_ok = self.config.tls_active || self.config.allow_cleartext_auth;
        if cleartext_ok {
            list.push(Capability::new("USER", &[]));
        }
        let params: Vec<&str> = self
            .config
            .sasl
            .iter()
            .map(String::as_str)
            .filter(|m| cleartext_ok || !sends_reusable_secret(m))
            .collect();
        if !params.is_empty() {
            list.push(Capability::new("SASL", &params));
        }
        if self.config.stls && !self.config.tls_active && self.phase == Phase::Authorization {
            list.push(Capability::new("STLS", &[]));
        }
        if self.config.utf8 {
            list.push(Capability::new("UTF8", &["USER"]));
        }
        // A mechanism name that cannot be written drops its whole line.
        let lines: Vec<Vec<u8>> = list.iter().filter_map(|c| c.encode().ok()).collect();
        self.listing("capability list follows", lines);
    }

    /// The messages not marked deleted, with their numbers.
    fn live(&self) -> impl Iterator<Item = (u32, &Message)> {
        (1u32..)
            .zip(&self.maildrop)
            .filter(|(_, (_, deleted))| !deleted)
            .map(|(n, (m, _))| (n, m))
    }

    fn transaction(&mut self, command: &Command) {
        match *command {
            Command::Stat => {
                let stat = Stat {
                    messages: self.live().count() as u64,
                    octets: self.live().map(|(_, m)| m.octets()).sum(),
                };
                self.reply(&Reply::success(stat.encode()));
            }
            Command::Noop => self.ok(""),
            Command::Rset => {
                for (_, deleted) in &mut self.maildrop {
                    *deleted = false;
                }
                self.ok("");
            }
            Command::List(None) => {
                let lines: Vec<Vec<u8>> = self
                    .live()
                    .map(|(number, m)| {
                        ScanListing {
                            number,
                            octets: m.octets(),
                        }
                        .encode()
                    })
                    .collect();
                self.listing("scan listing follows", lines);
            }
            Command::Uidl(None) => {
                let lines: Vec<Vec<u8>> = self
                    .live()
                    .map(|(number, m)| {
                        UidListing {
                            number,
                            uid: m.uid.clone(),
                        }
                        .encode()
                    })
                    .collect();
                self.listing("unique-id listing follows", lines);
            }
            Command::List(Some(n))
            | Command::Uidl(Some(n))
            | Command::Retr(n)
            | Command::Dele(n)
            | Command::Top { message: n, .. } => self.one_message(n, command),
            _ => self.err("command not available"),
        }
    }

    fn one_message(&mut self, number: u32, command: &Command) {
        let Some((_, message)) = self.live().find(|(n, _)| *n == number) else {
            self.err("no such message");
            return;
        };
        match *command {
            Command::List(_) => {
                let listing = ScanListing {
                    number,
                    octets: message.octets(),
                };
                self.reply(&Reply::success(listing.encode()));
            }
            Command::Uidl(_) => {
                let listing = UidListing {
                    number,
                    uid: message.uid.clone(),
                };
                self.reply(&Reply::success(listing.encode()));
            }
            Command::Dele(_) => {
                if let Some(entry) = self.maildrop.get_mut(number as usize - 1) {
                    entry.1 = true;
                }
                self.ok("message deleted");
            }
            _ => {
                let data = match *command {
                    Command::Top { lines, .. } => message.top(lines),
                    _ => message.data(),
                }
                .to_vec();
                // RFC 6856 sections 2.1 and 5: non-ASCII content needs UTF-8 mode.
                if !self.utf8 && !data.is_ascii() {
                    self.err("[UTF8] message needs UTF-8 mode");
                } else {
                    self.ok("message follows");
                    self.block(&data);
                }
            }
        }
    }
}
