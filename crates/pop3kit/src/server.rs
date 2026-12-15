//! A small server engine over a maildrop of messages held in memory or streamed from the caller: the peer of a client
//! in a test, and the protocol of `pop3kit-server`. It answers the transaction commands itself and leaves who may
//! log in, what the maildrop holds and what is removed from it to the caller.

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
use crate::language::Language;
use crate::limits::Limits;
use crate::listing::{Capability, ScanListing, Stat, UidListing};
use crate::response::{Continuation, Reply, ReplyError, apop_timestamp};

/// How many octets of answers may wait to be taken before [`Server::poll`] stops taking up further commands.
///
/// An answer is never cut, so the output can reach this much and one more answer.
pub const OUTPUT_LIMIT: usize = 65_536;

/// A message of the maildrop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    data: Vec<u8>,
    uid: String,
    /// Set for a message whose content the caller holds.
    streamed: Option<Streamed>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Streamed {
    octets: u64,
    non_ascii: bool,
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
            streamed: None,
        })
    }

    /// A message the server does not hold: `RETR` and `TOP` of it are [`Request::Message`], and the caller then
    /// gives the lines. `octets` is its size, CRLFs included, which `STAT` and `LIST` report and the lines must add
    /// up to.
    ///
    /// # Errors
    ///
    /// [`MessageError`] for a bad unique-id.
    pub fn streamed(octets: u64, uid: &str) -> Result<Self, MessageError> {
        let mut message = Self::new(Vec::new(), uid)?;
        message.streamed = Some(Streamed {
            octets,
            non_ascii: false,
        });
        Ok(message)
    }

    /// Say that a streamed message holds non-ASCII octets, so that it is refused outside UTF-8 mode before any of it
    /// is sent (RFC 6856 section 2.1). A message held in memory is looked at instead.
    #[must_use]
    pub fn non_ascii(mut self) -> Self {
        if let Some(streamed) = &mut self.streamed {
            streamed.non_ascii = true;
        }
        self
    }

    /// The message; empty for a streamed one.
    #[must_use]
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// Its size in octets.
    #[must_use]
    pub fn octets(&self) -> u64 {
        self.streamed
            .map_or(self.data.len() as u64, |streamed| streamed.octets)
    }

    /// Its unique-id.
    #[must_use]
    pub fn uid(&self) -> &str {
        &self.uid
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
    /// The languages `LANG` offers (RFC 6856 section 3); with none it is neither announced nor accepted. Until a
    /// client chooses one, the server's texts are in English.
    pub languages: Vec<Language>,
    /// Bounds on what the client may send.
    pub limits: Limits,
    /// Send message content that is not ASCII, as it is, to a client that has not sent `UTF8`. It applies only
    /// when [`utf8`](Self::utf8) is off: a server that offers `UTF8` must not (RFC 6856 section 2.1), and one that
    /// does not offer it is a plain RFC 1939 server, whose user would otherwise never see such mail.
    pub send_8bit: bool,
    /// Leave the answer to a `QUIT` that removes messages to the caller: [`Request::Update`], answered with
    /// [`Server::updated`]. Without it the server answers `+OK` at once, which is right only for a maildrop that
    /// cannot fail to remove.
    pub confirm_update: bool,
}

/// Something only the caller can decide or do.
///
/// `Debug` never shows a mailbox name: clients type their password into that field as often as not, so the name is
/// as secret as the password. The other values are shown.
#[derive(Clone, PartialEq, Eq)]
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
    /// `RETR` or `TOP` of a [streamed](Message::streamed) message. Give its lines to [`Server::message_line`] and
    /// finish with [`Server::message_end`], taking the output as it grows; or refuse with
    /// [`Server::message_unavailable`]. Commands the client pipelined wait until then, so do not read more from the
    /// transport meanwhile.
    Message {
        /// The message number.
        number: u32,
        /// For `TOP`, how many body lines.
        top: Option<u32>,
    },
    /// `STLS` was answered `+OK`. Send the output, handshake, then call [`Server::tls_established`].
    StartTls,
    /// The update state of RFC 1939 section 6, with [`ServerConfig::confirm_update`]: remove these messages, then
    /// say how it went with [`Server::updated`], send the output and close. `QUIT` is not answered until then.
    Update {
        /// The numbers of the messages to remove.
        removed: Vec<u32>,
    },
    /// `QUIT` was answered; send the output and close.
    Quit {
        /// The numbers of the messages removed; empty unless the session was in the transaction state.
        removed: Vec<u32>,
    },
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Password { password, .. } => f
                .debug_struct("Password")
                .field("name", &format_args!(".."))
                .field("password", password)
                .finish(),
            Self::Apop { digest, .. } => f
                .debug_struct("Apop")
                .field("name", &format_args!(".."))
                .field("digest", digest)
                .finish(),
            Self::Auth { mechanism, initial } => f
                .debug_struct("Auth")
                .field("mechanism", mechanism)
                .field("initial", initial)
                .finish(),
            Self::AuthResponse(response) => f.debug_tuple("AuthResponse").field(response).finish(),
            Self::Message { number, top } => f
                .debug_struct("Message")
                .field("number", number)
                .field("top", top)
                .finish(),
            Self::StartTls => f.write_str("StartTls"),
            Self::Update { removed } => f.debug_struct("Update").field("removed", removed).finish(),
            Self::Quit { removed } => f.debug_struct("Quit").field("removed", removed).finish(),
        }
    }
}

/// The caller's source gave something that cannot be sent as the message it announced. The answer is left without
/// its final line, so that the client cannot take a damaged message for a whole one; close the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceError {
    /// Not one line ending in CRLF, with no other CR or LF.
    Line,
    /// Non-ASCII octets outside UTF-8 mode.
    NotAscii,
    /// More octets than the message's size, or fewer at the end of it.
    Size,
}

impl fmt::Display for SourceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Line => "message source gave something that is not one CRLF line",
            Self::NotAscii => "message source gave non-ASCII octets outside UTF-8 mode",
            Self::Size => "message source does not match the size of the message",
        })
    }
}

impl core::error::Error for SourceError {}

/// Why a [`Server`] call failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerError {
    /// The client broke the protocol; send any output and close.
    Protocol(ProtocolError),
    /// The call does not fit what the client asked for.
    NotAsked,
    /// The text or challenge given cannot be sent.
    Reply(ReplyError),
    /// The message source failed. The session is over.
    Source(SourceError),
}

impl fmt::Display for ServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol(e) => e.fmt(f),
            Self::NotAsked => f.write_str("no request is waiting for this answer"),
            Self::Reply(e) => e.fmt(f),
            Self::Source(e) => e.fmt(f),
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
    /// The caller sends a message.
    Source(Sending),
    /// The caller removes messages.
    Update,
}

/// How far a streamed message has got.
#[derive(Clone, Copy)]
struct Sending {
    /// The size of the whole message.
    size: u64,
    sent: u64,
    top: Option<u32>,
    /// Body lines sent, once the blank line has been.
    body: Option<u32>,
    /// The `+OK` has been written.
    started: bool,
}

impl Sending {
    /// Whether `TOP` has all it asked for.
    fn enough(&self) -> bool {
        matches!((self.top, self.body), (Some(want), Some(got)) if got >= want)
    }
}

/// A POP3 server session without I/O.
pub struct Server {
    config: ServerConfig,
    /// Each message and whether it is marked deleted.
    maildrop: Vec<(Message, bool)>,
    input: LineBuffer,
    output: Vec<u8>,
    /// The last [`poll`](Self::poll) left commands waiting for the output to be taken.
    paused: bool,
    phase: Phase,
    waiting: Waiting,
    user: Option<String>,
    utf8: bool,
    /// The language chosen, as an index into the configured ones.
    language: Option<usize>,
    errors: usize,
    /// What ended the session.
    failed: Option<ServerError>,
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
            paused: false,
            phase: Phase::Authorization,
            waiting: Waiting::Command,
            user: None,
            utf8: false,
            language: None,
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

    /// The tag of the language the client chose with `LANG`.
    #[must_use]
    pub fn language(&self) -> Option<&str> {
        self.chosen().map(Language::tag)
    }

    fn chosen(&self) -> Option<&Language> {
        self.language.and_then(|i| self.config.languages.get(i))
    }

    /// Give the session octets from the transport.
    pub fn receive(&mut self, data: &[u8]) {
        if self.failed.is_none() && self.phase != Phase::Closed {
            self.input.push(data);
        }
    }

    /// The octets to send. `RETR` of a message held in memory puts the whole of it here; a
    /// [streamed](Message::streamed) one arrives a line at a time. Pipelined answers gather up to about
    /// [`OUTPUT_LIMIT`].
    #[must_use]
    pub fn take_output(&mut self) -> Vec<u8> {
        mem::take(&mut self.output)
    }

    /// Whether the last [`poll`](Self::poll) stopped with input still waiting because [`OUTPUT_LIMIT`] octets or
    /// more of output had not been taken.
    #[must_use]
    pub fn paused(&self) -> bool {
        self.paused
    }

    /// Process commands until one needs the caller, the input runs out, or [`OUTPUT_LIMIT`] octets of output are
    /// waiting.
    ///
    /// `Ok(None)` with [`paused`](Self::paused) true is the last of these: send [`take_output`](Self::take_output),
    /// then call `poll` again, before reading more from the transport. A caller that reads instead leaves commands
    /// unanswered, and its input buffer grows.
    ///
    /// # Errors
    ///
    /// [`ServerError::Protocol`], permanently.
    pub fn poll(&mut self) -> Result<Option<Request>, ServerError> {
        self.paused = false;
        if let Some(e) = self.failed {
            return Err(e);
        }
        loop {
            if self.errors > self.config.limits.errors {
                return Err(self.fail(ProtocolError::TooMany));
            }
            if self.phase == Phase::Closed
                || matches!(self.waiting, Waiting::Decision(_) | Waiting::Source(_))
            {
                return Ok(None);
            }
            if self.phase == Phase::Tls {
                if self.input.is_empty() {
                    return Ok(None);
                }
                return Err(self.fail(ProtocolError::PlaintextAfterStls));
            }
            if self.output.len() >= OUTPUT_LIMIT && !self.input.is_empty() {
                self.paused = true;
                return Ok(None);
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

    /// Accept the login as [`accept`](Self::accept) does, with `maildrop` in place of the one the session was made
    /// with: a server learns whose messages to serve only now.
    ///
    /// # Errors
    ///
    /// [`ServerError::NotAsked`] when no login is waiting.
    pub fn accept_with(&mut self, maildrop: Vec<Message>) -> Result<(), ServerError> {
        if !matches!(self.waiting, Waiting::Decision(_)) {
            return Err(ServerError::NotAsked);
        }
        self.maildrop = maildrop.into_iter().map(|m| (m, false)).collect();
        self.accept()
    }

    /// Answer `QUIT` after [`Request::Update`]: `+OK` when every message was removed, else `-ERR` (RFC 1939
    /// section 6).
    ///
    /// # Errors
    ///
    /// [`ServerError::NotAsked`] without such a request.
    pub fn updated(&mut self, all_removed: bool) -> Result<(), ServerError> {
        if !matches!(self.waiting, Waiting::Update) {
            return Err(ServerError::NotAsked);
        }
        self.waiting = Waiting::Command;
        if all_removed {
            self.ok("signing off");
        } else {
            self.err("some deleted messages not removed");
        }
        Ok(())
    }

    /// Whether non-ASCII message content may be sent now: the client is in UTF-8 mode, or
    /// [`ServerConfig::send_8bit`] applies. A caller that streams a message can ask before it starts, and refuse
    /// with [`message_unavailable`](Self::message_unavailable) what [`message_line`](Self::message_line) would.
    #[must_use]
    pub fn sends_non_ascii(&self) -> bool {
        self.utf8 || (self.config.send_8bit && !self.config.utf8)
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

    /// Send one line of the message asked for by [`Request::Message`], with its CRLF, byte-stuffed. Returns whether
    /// more lines are wanted: `false` once `TOP` has what it asked for, after which further lines are ignored.
    ///
    /// # Errors
    ///
    /// [`ServerError::NotAsked`] without such a request, [`ServerError::Source`] for a line that cannot be part of
    /// the message.
    pub fn message_line(&mut self, line: &[u8]) -> Result<bool, ServerError> {
        let mut sending = self.sending()?;
        if sending.enough() {
            return Ok(false);
        }
        let Some(content) = line
            .strip_suffix(b"\r\n")
            .filter(|c| !c.iter().any(|&b| matches!(b, b'\r' | b'\n')))
        else {
            return Err(self.source_failed(SourceError::Line));
        };
        if !self.sends_non_ascii() && !line.is_ascii() {
            return Err(self.source_failed(SourceError::NotAscii));
        }
        sending.sent = sending.sent.saturating_add(line.len() as u64);
        if sending.sent > sending.size {
            return Err(self.source_failed(SourceError::Size));
        }
        self.start_message(&mut sending);
        if line.first() == Some(&b'.') {
            self.output.push(b'.');
        }
        self.output.extend_from_slice(line);
        sending.body = match sending.body {
            Some(lines) => Some(lines.saturating_add(1)),
            None => content.is_empty().then_some(0),
        };
        self.waiting = Waiting::Source(sending);
        Ok(!sending.enough())
    }

    /// End the message asked for by [`Request::Message`].
    ///
    /// # Errors
    ///
    /// [`ServerError::NotAsked`] without such a request, [`ServerError::Source`] with [`SourceError::Size`] when the
    /// lines were fewer than the message, unless they were all `TOP` asked for.
    pub fn message_end(&mut self) -> Result<(), ServerError> {
        let mut sending = self.sending()?;
        if !sending.enough() && sending.sent != sending.size {
            return Err(self.source_failed(SourceError::Size));
        }
        self.start_message(&mut sending);
        self.output.extend_from_slice(b".\r\n");
        self.waiting = Waiting::Command;
        Ok(())
    }

    /// Answer `-ERR` with this text in place of the message asked for, before any line of it has been sent.
    ///
    /// # Errors
    ///
    /// [`ServerError::NotAsked`] without such a request or after its first line, [`ServerError::Reply`] for text that
    /// cannot be sent.
    pub fn message_unavailable(&mut self, text: &str) -> Result<(), ServerError> {
        if self.sending()?.started {
            return Err(ServerError::NotAsked);
        }
        Reply::failure(text)
            .encode(&mut self.output)
            .map_err(ServerError::Reply)?;
        self.waiting = Waiting::Command;
        Ok(())
    }

    fn sending(&self) -> Result<Sending, ServerError> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        match self.waiting {
            Waiting::Source(sending) => Ok(sending),
            _ => Err(ServerError::NotAsked),
        }
    }

    fn start_message(&mut self, sending: &mut Sending) {
        if !sending.started {
            sending.started = true;
            self.ok("message follows");
        }
    }

    fn source_failed(&mut self, e: SourceError) -> ServerError {
        self.end(ServerError::Source(e));
        self.waiting = Waiting::Command;
        ServerError::Source(e)
    }

    fn end(&mut self, e: ServerError) {
        self.failed = Some(e);
        self.input = LineBuffer::new();
    }

    /// Report that the TLS handshake succeeded. Nothing said before it is remembered.
    ///
    /// # Errors
    ///
    /// [`ServerError::NotAsked`] without an accepted `STLS`; [`ServerError::Protocol`] when octets arrived in
    /// clear text after it, also once [`poll`](Self::poll) has reported that.
    pub fn tls_established(&mut self) -> Result<(), ServerError> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        if self.phase != Phase::Tls {
            return Err(ServerError::NotAsked);
        }
        if !self.input.is_empty() {
            return Err(self.fail(ProtocolError::PlaintextAfterStls));
        }
        self.phase = Phase::Authorization;
        self.config.tls_active = true;
        self.language = None;
        Ok(())
    }

    fn fail(&mut self, e: ProtocolError) -> ServerError {
        self.end(ServerError::Protocol(e));
        ServerError::Protocol(e)
    }

    /// Write a reply this module composed, which always fits.
    fn reply(&mut self, reply: &Reply) {
        let written = reply.encode(&mut self.output);
        debug_assert!(written.is_ok());
    }

    /// One of the server's own texts in the chosen language, behind its response code if it has one.
    fn localized(&self, text: &str) -> String {
        let at = match text.find("] ") {
            Some(end) if text.starts_with('[') => end + 2,
            _ => 0,
        };
        let (code, english) = text.split_at(at);
        let mut out = String::from(code);
        out.push_str(self.chosen().map_or(english, |l| l.text(english)));
        out
    }

    fn ok(&mut self, text: &str) {
        let text = self.localized(text);
        self.reply(&Reply::success(text));
    }

    fn err(&mut self, text: &str) {
        self.errors += 1;
        let text = self.localized(text);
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
            Verb::Quit | Verb::Capa | Verb::Lang => true,
            Verb::User | Verb::Pass | Verb::Apop | Verb::Auth | Verb::Stls | Verb::Utf8 => {
                authorization
            }
            _ => !authorization,
        };
        if !allowed {
            self.err("command not permitted");
            return Ok(None);
        }
        // RFC 6856 section 2.2: a server that announces UTF8 USER prepares the names and passwords it is sent.
        let command = if self.config.utf8 {
            let Ok(command) = command.prepared() else {
                self.err("syntax error");
                return Ok(None);
            };
            command
        } else {
            command
        };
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
                return Ok(self.auth(&mechanism, initial, cleartext_ok));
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
            Command::Lang(range) => self.lang(range.as_deref()),
            command => return Ok(self.transaction(&command)),
        }
        Ok(None)
    }

    fn lang(&mut self, range: Option<&str>) {
        if self.config.languages.is_empty() {
            self.err("command not available");
            return;
        }
        let Some(range) = range else {
            let lines: Vec<Vec<u8>> = self
                .config
                .languages
                .iter()
                .map(Language::listing)
                .collect();
            self.listing("language listing follows", lines);
            return;
        };
        let Some(found) = Language::matching(&self.config.languages, range) else {
            self.err("no such language");
            return;
        };
        self.language = Some(found);
        // The tag selected, then text in that language (RFC 6856 section 3.2).
        let mut text = String::from(self.config.languages[found].tag());
        text.push(' ');
        text.push_str(&self.localized("language selected"));
        self.reply(&Reply::success(text));
    }

    fn auth(
        &mut self,
        mechanism: &str,
        initial: Option<Secret>,
        cleartext_ok: bool,
    ) -> Option<Request> {
        // Passed on as the caller spelt it, so that it can be matched exactly.
        let configured = self
            .config
            .sasl
            .iter()
            .find(|m| m.eq_ignore_ascii_case(mechanism))
            .filter(|m| cleartext_ok || !sends_reusable_secret(m))
            .cloned();
        let Some(mechanism) = configured else {
            self.err("mechanism not available");
            return None;
        };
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
        if self.config.confirm_update && !removed.is_empty() {
            self.waiting = Waiting::Update;
            return Request::Update { removed };
        }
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
        // RFC 6856 section 2.1: not after UTF8.
        if self.config.stls
            && !self.config.tls_active
            && !self.utf8
            && self.phase == Phase::Authorization
        {
            list.push(Capability::new("STLS", &[]));
        }
        if self.config.utf8 {
            list.push(Capability::new("UTF8", &["USER"]));
        }
        if !self.config.languages.is_empty() {
            list.push(Capability::new("LANG", &[]));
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

    fn transaction(&mut self, command: &Command) -> Option<Request> {
        match *command {
            Command::Stat => {
                let stat = Stat {
                    messages: self.live().count() as u64,
                    octets: self
                        .live()
                        .fold(0, |sum, (_, m)| sum.saturating_add(m.octets())),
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
            | Command::Top { message: n, .. } => return self.one_message(n, command),
            _ => self.err("command not available"),
        }
        None
    }

    fn one_message(&mut self, number: u32, command: &Command) -> Option<Request> {
        let Some((_, message)) = self.live().find(|(n, _)| *n == number) else {
            self.err("no such message");
            return None;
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
                let top = match *command {
                    Command::Top { lines, .. } => Some(lines),
                    _ => None,
                };
                let streamed = message.streamed;
                let data = top
                    .map_or(message.data(), |lines| message.top(lines))
                    .to_vec();
                let non_ascii = streamed.map_or(!data.is_ascii(), |s| s.non_ascii);
                // RFC 6856 sections 2.1 and 5: non-ASCII content needs UTF-8 mode.
                if !self.sends_non_ascii() && non_ascii {
                    self.err("[UTF8] message needs UTF-8 mode");
                } else if let Some(streamed) = streamed {
                    self.waiting = Waiting::Source(Sending {
                        size: streamed.octets,
                        sent: 0,
                        top,
                        body: None,
                        started: false,
                    });
                    return Some(Request::Message { number, top });
                } else {
                    self.ok("message follows");
                    self.block(&data);
                }
            }
        }
        None
    }
}
