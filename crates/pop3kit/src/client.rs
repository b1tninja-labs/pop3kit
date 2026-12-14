//! The client session.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::mem;

use mxkit_core::LineBuffer;
use mxkit_core::base64;
use mxkit_core::dot::{self, DotLine};
use mxkit_sasl::ClientMechanism;

use crate::command::{COMMAND_LIMIT, Command, CommandError, Secret, Verb, sends_reusable_secret};
use crate::error::ProtocolError;
use crate::limits::Limits;
use crate::listing::{Capabilities, Capability, ScanListing, Stat, UidListing};
use crate::response::{Continuation, REPLY_LIMIT, Reply, ReplyError, apop_timestamp};

/// Where the session is (RFC 1939 section 3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// The greeting has not arrived.
    Greeting,
    /// Not yet authenticated.
    Authorization,
    /// `STLS` was accepted; the caller is performing the TLS handshake.
    TlsHandshake,
    /// Authenticated.
    Transaction,
    /// `QUIT` was sent in the transaction state and its reply is awaited.
    Update,
    /// `QUIT` was answered, the greeting was negative, or the stream ended.
    Closed,
    /// The peer broke the protocol.
    Failed,
}

/// How a [`Client`] is set up.
#[derive(Debug, Clone, Copy, Default)]
pub struct ClientConfig {
    /// TLS already protects the connection (Implicit TLS, RFC 8314 section 3.1).
    pub tls_active: bool,
    /// Permit `USER`, `PASS`, `AUTH PLAIN`, `AUTH LOGIN` and `AUTH OAUTHBEARER` without TLS. Off by default
    /// (RFC 2595 section 2.3, RFC 7628 section 3).
    pub allow_cleartext_auth: bool,
    /// Bounds on what the server may send.
    pub limits: Limits,
}

/// What [`Client::poll`] found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// The positive greeting.
    Greeting {
        /// The line.
        reply: Reply,
        /// The `APOP` timestamp, when the greeting holds one.
        apop_timestamp: Option<Vec<u8>>,
    },
    /// `+OK` to a command with no data: `USER`, `DELE`, `NOOP`, `RSET`, `QUIT`, `UTF8`, `LANG range`.
    Ok(Verb, Reply),
    /// `-ERR`, to a command or, with no verb, as the greeting.
    Refused(Option<Verb>, Reply),
    /// `PASS`, `APOP` or `AUTH` succeeded: the transaction state.
    Authenticated(Reply),
    /// The answer to `STAT`.
    Stat(Stat),
    /// The answer to `LIST msg`.
    ScanListing(ScanListing),
    /// The answer to `LIST`.
    ScanListings(Vec<ScanListing>),
    /// The answer to `UIDL msg`.
    UidListing(UidListing),
    /// The answer to `UIDL`.
    UidListings(Vec<UidListing>),
    /// The answer to `CAPA`.
    Capabilities(Capabilities),
    /// The answer to `LANG` without a range: one line per language, without CRLF.
    Languages(Vec<Vec<u8>>),
    /// `RETR` or `TOP` was accepted; the message follows.
    MessageStart(Reply),
    /// One line of the message, unstuffed, with its CRLF. Concatenated they are the message.
    MessageData(Vec<u8>),
    /// The message is complete.
    MessageEnd,
    /// An `AUTH` challenge, still base64. Answer with [`Client::auth_response`] or [`Client::auth_cancel`].
    Challenge(Secret),
    /// The server's challenge was not base64. The exchange has been cancelled; its `-ERR` follows.
    BadChallenge,
    /// The mechanism given to [`Client::authenticate`] refused the server's challenge. The exchange has been
    /// cancelled; the server's `-ERR` follows.
    SaslFailed(mxkit_sasl::Error),
    /// `STLS` was accepted. Perform the handshake, then call [`Client::tls_established`].
    StartTls,
}

/// Why a command was not queued.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendError {
    /// The command cannot be written.
    Command(CommandError),
    /// The command is not permitted now.
    WrongState,
    /// An answer is outstanding and this command may not be pipelined behind it (see [`Client::send`]), or received
    /// octets have not been polled.
    Busy,
    /// A password would cross the network in clear text.
    CleartextRefused,
    /// The mechanism could not start an exchange.
    Sasl(mxkit_sasl::Error),
}

impl fmt::Display for SendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Command(e) => e.fmt(f),
            Self::WrongState => f.write_str("command not permitted in this state"),
            Self::Busy => f.write_str("a response is outstanding"),
            Self::CleartextRefused => f.write_str("refusing to send a password without TLS"),
            Self::Sasl(e) => e.fmt(f),
        }
    }
}

impl core::error::Error for SendError {}

impl From<CommandError> for SendError {
    fn from(e: CommandError) -> Self {
        Self::Command(e)
    }
}

/// A multi-line response being collected.
enum Block {
    Scan(Vec<ScanListing>),
    Uid(Vec<UidListing>),
    Capa(Vec<Capability>),
    Lang(Vec<Vec<u8>>),
    Message,
}

/// A mechanism the session drives, kept `Send` and `Sync` so that [`Client`] stays both.
type Mechanism = Box<dyn ClientMechanism + Send + Sync>;

struct Auth {
    /// The mechanism of [`Client::authenticate`]; without one the caller answers the challenges.
    mechanism: Option<Mechanism>,
    /// An initial response held back until the server's empty challenge.
    deferred: Option<Secret>,
    rounds: usize,
    /// A challenge was delivered and the caller has not answered it.
    awaiting_caller: bool,
    cancelled: bool,
}

/// What the next line from the server answers.
enum Pending {
    Greeting,
    /// A command; the number is the message asked about, and for `LANG` marks that a range was given.
    Status(Verb, Option<u32>),
    Block(Block),
    Auth(Auth),
}

/// An answer the server owes.
struct Outstanding {
    pending: Pending,
    /// How many octets had arrived when this side last wrote for it. A line of the answer that began to arrive
    /// before that was not an answer to it.
    from: u64,
}

/// Whether nothing may be outstanding before this command, nor be queued behind it: the login commands, `UTF8` and
/// `STLS` change what may be sent next, and RFC 2595 section 4 forbids anything behind `STLS`.
fn goes_alone(verb: Verb) -> bool {
    matches!(
        verb,
        Verb::User | Verb::Pass | Verb::Apop | Verb::Auth | Verb::Utf8 | Verb::Stls
    )
}

/// A POP3 client session without I/O. One command is outstanding at a time, or several when the server announces
/// `PIPELINING` (RFC 2449 section 6.6).
pub struct Client {
    config: ClientConfig,
    input: LineBuffer,
    output: Vec<u8>,
    state: State,
    /// Oldest first; the server answers in order.
    queue: VecDeque<Outstanding>,
    /// Octets given to [`receive`](Self::receive) so far.
    received: u64,
    failed: Option<ProtocolError>,
    capabilities: Option<Capabilities>,
    timestamp: Option<Vec<u8>>,
    user_accepted: bool,
    utf8: bool,
}

impl fmt::Debug for Client {
    /// The buffers may hold a password, so they are left out.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("state", &self.state)
            .field("failed", &self.failed)
            .finish_non_exhaustive()
    }
}

impl Client {
    /// A session awaiting the greeting.
    #[must_use]
    pub fn new(config: ClientConfig) -> Self {
        Self {
            config,
            input: LineBuffer::new(),
            output: Vec::new(),
            state: State::Greeting,
            queue: VecDeque::from([Outstanding {
                pending: Pending::Greeting,
                from: 0,
            }]),
            received: 0,
            failed: None,
            capabilities: None,
            timestamp: None,
            user_accepted: false,
            utf8: false,
        }
    }

    /// Where the session is.
    #[must_use]
    pub fn state(&self) -> State {
        self.state
    }

    /// Whether TLS protects the connection.
    #[must_use]
    pub fn tls_active(&self) -> bool {
        self.config.tls_active
    }

    /// The last `CAPA` answer. Forgotten when TLS starts (RFC 2595 section 4).
    #[must_use]
    pub fn capabilities(&self) -> Option<&Capabilities> {
        self.capabilities.as_ref()
    }

    /// The `APOP` timestamp of the greeting.
    #[must_use]
    pub fn apop_timestamp(&self) -> Option<&[u8]> {
        self.timestamp.as_deref()
    }

    /// Give the session octets from the transport.
    pub fn receive(&mut self, data: &[u8]) {
        if self.failed.is_none() {
            self.received = self.received.saturating_add(data.len() as u64);
            self.input.push(data);
        }
    }

    /// How many answers the server owes, the greeting included.
    #[must_use]
    pub fn outstanding(&self) -> usize {
        self.queue.len()
    }

    /// The octets to send, which may hold a password.
    #[must_use]
    pub fn take_output(&mut self) -> Vec<u8> {
        mem::take(&mut self.output)
    }

    /// The next event, or `Ok(None)` when more octets or a command are needed.
    ///
    /// # Errors
    ///
    /// [`ProtocolError`], permanently.
    pub fn poll(&mut self) -> Result<Option<Event>, ProtocolError> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        self.step().map_err(|e| self.fail(e))
    }

    /// The transport reported the end of the stream. Without an answered `QUIT` the server keeps the messages
    /// marked deleted (RFC 1939 section 6).
    ///
    /// # Errors
    ///
    /// [`ProtocolError::Truncated`] when a response was outstanding or unfinished.
    pub fn eof(&mut self) -> Result<(), ProtocolError> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        if self.queue.is_empty() && self.input.is_empty() {
            self.state = State::Closed;
            Ok(())
        } else {
            Err(self.fail(ProtocolError::Truncated))
        }
    }

    /// Report that the TLS handshake after `STLS` succeeded. Cached capabilities are discarded.
    ///
    /// # Errors
    ///
    /// [`ProtocolError::PlaintextAfterStls`] when octets were given to [`receive`](Self::receive) since the
    /// `+OK`; [`ProtocolError::Unsolicited`] when `STLS` was not accepted.
    pub fn tls_established(&mut self) -> Result<(), ProtocolError> {
        if let Some(e) = self.failed {
            return Err(e);
        }
        if self.state != State::TlsHandshake {
            return Err(self.fail(ProtocolError::Unsolicited));
        }
        if !self.input.is_empty() {
            return Err(self.fail(ProtocolError::PlaintextAfterStls));
        }
        self.state = State::Authorization;
        self.config.tls_active = true;
        self.capabilities = None;
        Ok(())
    }

    /// Start `AUTH` with a mechanism of [`mxkit_sasl`], which the session then drives: the initial response is
    /// placed as for [`send`](Self::send), each challenge is answered without an event, and `+OK` counts only if the
    /// mechanism agrees that the exchange is complete (a `SCRAM` server has proved itself by then). The service name
    /// of the profile is [`SASL_SERVICE_NAME`](crate::SASL_SERVICE_NAME).
    ///
    /// A challenge the mechanism refuses is answered `*` and reported as [`Event::SaslFailed`]; a `+OK` it refuses
    /// ends the session with [`ProtocolError::Sasl`], since the server then believes the session is authenticated.
    /// No security layer is negotiated.
    ///
    /// ```
    /// use pop3kit::sasl::PlainClient;
    /// use pop3kit::{Client, ClientConfig};
    ///
    /// let mut client = Client::new(ClientConfig { tls_active: true, ..ClientConfig::default() });
    /// client.receive(b"+OK ready\r\n");
    /// client.poll()?;
    /// client.authenticate(PlainClient::new("", "test", "test").unwrap()).unwrap();
    /// assert_eq!(client.take_output(), b"AUTH PLAIN\r\n"); // no CAPA yet, so no initial response on the line
    /// client.receive(b"+ \r\n");
    /// assert_eq!(client.poll()?, None);
    /// assert_eq!(client.take_output(), b"AHRlc3QAdGVzdA==\r\n");
    /// # Ok::<(), pop3kit::ProtocolError>(())
    /// ```
    ///
    /// # Errors
    ///
    /// [`SendError`], [`SendError::Sasl`] for a mechanism that has already been used; nothing is queued.
    pub fn authenticate(
        &mut self,
        mechanism: impl ClientMechanism + Send + Sync + 'static,
    ) -> Result<(), SendError> {
        let mut mechanism: Mechanism = Box::new(mechanism);
        let initial = mechanism
            .initial_response()
            .map_err(SendError::Sasl)?
            .map(|response| match response.as_bytes() {
                [] => Secret::new("="),
                octets => Secret::new(base64::encode(octets)),
            });
        let command = Command::Auth {
            mechanism: mechanism.name().into(),
            initial,
        };
        self.queue(command, Some(mechanism))
    }

    /// Queue a command.
    ///
    /// While an answer is outstanding, another command is queued only if `CAPA` announced `PIPELINING` (RFC 2449
    /// section 6.6) and fewer than [`Limits::outstanding`] are waiting. `USER`, `PASS`, `APOP`, `AUTH`, `UTF8` and
    /// `STLS` go alone: nothing is queued behind them, and they are not queued behind anything. Nothing follows
    /// `QUIT`. Events come in the order of the commands. An answer that begins to arrive before its command was
    /// queued ends the session.
    ///
    /// The server's answers must be read while pipelined commands are being written: a caller whose writes block
    /// must not queue more than the transport can hold.
    ///
    /// An `AUTH` initial response is written on the command line only when `CAPA` announced `SASL` and the line
    /// fits [`COMMAND_LIMIT`]; otherwise it is sent after the server's empty challenge (RFC 5034 sections 3
    /// and 4).
    ///
    /// # Errors
    ///
    /// [`SendError`]; nothing is queued.
    pub fn send(&mut self, command: Command) -> Result<(), SendError> {
        self.queue(command, None)
    }

    fn queue(&mut self, command: Command, sasl: Option<Mechanism>) -> Result<(), SendError> {
        self.may_follow(command.verb())?;
        self.permitted(&command)?;
        let verb = command.verb();
        let asked = match &command {
            Command::List(n) | Command::Uidl(n) => *n,
            Command::Lang(range) => range.as_ref().map(|_| 0),
            _ => None,
        };
        let utf8 = self
            .capabilities
            .as_ref()
            .is_some_and(Capabilities::utf8_user);
        // RFC 6856 section 2.2: where UTF-8 is permitted, it is sent prepared.
        let command = if utf8 { command.prepared()? } else { command };
        let pending = if let Command::Auth { mechanism, initial } = command {
            let deferred = self.encode_auth(mechanism, initial)?;
            Pending::Auth(Auth {
                mechanism: sasl,
                deferred,
                rounds: 0,
                awaiting_caller: false,
                cancelled: false,
            })
        } else {
            command.encode(utf8, &mut self.output)?;
            Pending::Status(verb, asked)
        };
        // PASS is permitted only immediately after an accepted USER.
        self.user_accepted = false;
        if verb == Verb::Quit && self.state == State::Transaction {
            self.state = State::Update;
        }
        self.queue.push_back(Outstanding {
            pending,
            from: self.received,
        });
        Ok(())
    }

    /// Whether a command may be queued behind what is already waiting.
    fn may_follow(&self, verb: Verb) -> Result<(), SendError> {
        if self.queue.is_empty() {
            // Octets that nothing asked for must not become the answer to this command.
            return if self.input.is_empty() {
                Ok(())
            } else {
                Err(SendError::Busy)
            };
        }
        let pipelining = self
            .capabilities
            .as_ref()
            .is_some_and(|c| c.has("PIPELINING"));
        if !pipelining || goes_alone(verb) || self.queue.len() >= self.config.limits.outstanding {
            return Err(SendError::Busy);
        }
        for waiting in &self.queue {
            match waiting.pending {
                Pending::Status(Verb::Quit, _) => return Err(SendError::WrongState),
                Pending::Status(earlier, _) if !goes_alone(earlier) => {}
                Pending::Block(_) => {}
                Pending::Greeting | Pending::Status(..) | Pending::Auth(_) => {
                    return Err(SendError::Busy);
                }
            }
        }
        Ok(())
    }

    /// Answer a challenge with a base64 line, which may be empty.
    ///
    /// # Errors
    ///
    /// [`SendError::WrongState`] without an unanswered challenge, [`SendError::Command`] when the line is not
    /// base64 or is over the limit.
    pub fn auth_response(&mut self, line: &str) -> Result<(), SendError> {
        let limit = self.config.limits.auth_line;
        // `AUTH` goes alone, so it is at the front.
        let Some(Outstanding {
            pending: Pending::Auth(auth),
            from,
        }) = self.queue.front_mut()
        else {
            return Err(SendError::WrongState);
        };
        if !auth.awaiting_caller {
            return Err(SendError::WrongState);
        }
        base64::decode(line.as_bytes()).map_err(|_| CommandError::BadCharacter)?;
        if line.len() + 2 > limit {
            return Err(CommandError::TooLong.into());
        }
        auth.awaiting_caller = false;
        *from = self.received;
        self.output.extend_from_slice(line.as_bytes());
        self.output.extend_from_slice(b"\r\n");
        Ok(())
    }

    /// Cancel the exchange with `*`; the server answers `-ERR`.
    ///
    /// # Errors
    ///
    /// [`SendError::WrongState`] without an unanswered challenge.
    pub fn auth_cancel(&mut self) -> Result<(), SendError> {
        match self.queue.front_mut() {
            Some(Outstanding {
                pending: Pending::Auth(auth),
                from,
            }) if auth.awaiting_caller => {
                auth.awaiting_caller = false;
                auth.cancelled = true;
                *from = self.received;
                self.output.extend_from_slice(b"*\r\n");
                Ok(())
            }
            _ => Err(SendError::WrongState),
        }
    }

    fn permitted(&self, command: &Command) -> Result<(), SendError> {
        let authorization = self.state == State::Authorization;
        let transaction = self.state == State::Transaction;
        let ok = match command.verb() {
            Verb::Quit | Verb::Capa | Verb::Lang => authorization || transaction,
            Verb::User | Verb::Apop | Verb::Auth | Verb::Utf8 => authorization,
            Verb::Pass => authorization && self.user_accepted,
            // RFC 6856 section 2.1: not after UTF8.
            Verb::Stls => authorization && !self.config.tls_active && !self.utf8,
            _ => transaction,
        };
        if !ok {
            return Err(SendError::WrongState);
        }
        let cleartext = match command {
            Command::User(_) | Command::Pass(_) => true,
            Command::Auth { mechanism, .. } => sends_reusable_secret(mechanism),
            _ => false,
        };
        if cleartext && !self.config.tls_active && !self.config.allow_cleartext_auth {
            return Err(SendError::CleartextRefused);
        }
        Ok(())
    }

    /// Write the `AUTH` line and return the initial response to hold back, if any.
    fn encode_auth(
        &mut self,
        mechanism: String,
        initial: Option<Secret>,
    ) -> Result<Option<Secret>, SendError> {
        if let Some(initial) = &initial {
            crate::command::initial_response(initial.expose())?;
            if initial.expose().len() + 2 > self.config.limits.auth_line {
                return Err(CommandError::TooLong.into());
            }
        }
        let announced = self.capabilities.as_ref().is_some_and(|c| c.has("SASL"));
        let inline = initial.as_ref().is_some_and(|i| {
            announced && "AUTH ".len() + mechanism.len() + 1 + i.expose().len() + 2 <= COMMAND_LIMIT
        });
        let (on_line, held) = if inline {
            (initial, None)
        } else {
            (None, initial)
        };
        Command::Auth {
            mechanism,
            initial: on_line,
        }
        .encode(false, &mut self.output)?;
        Ok(held)
    }

    fn fail(&mut self, e: ProtocolError) -> ProtocolError {
        self.failed = Some(e);
        self.state = State::Failed;
        self.queue.clear();
        self.input = LineBuffer::new();
        self.output = Vec::new();
        e
    }

    fn step(&mut self) -> Result<Option<Event>, ProtocolError> {
        loop {
            if self.state == State::TlsHandshake {
                return if self.input.is_empty() {
                    Ok(None)
                } else {
                    Err(ProtocolError::PlaintextAfterStls)
                };
            }
            let limit = match self.queue.front().map(|o| &o.pending) {
                Some(Pending::Block(Block::Message)) => self.config.limits.data_line,
                Some(Pending::Auth(_)) => self.config.limits.auth_line.max(REPLY_LIMIT),
                _ => REPLY_LIMIT,
            };
            let start = self.received.saturating_sub(self.input.len() as u64);
            let Some(line) = self.input.next_line(limit)? else {
                return Ok(None);
            };
            let Some(Outstanding { pending, from }) = self.queue.pop_front() else {
                return Err(ProtocolError::Unsolicited);
            };
            if start < from {
                return Err(ProtocolError::Unsolicited);
            }
            let event = match pending {
                Pending::Greeting => Some(self.greeting(&line)?),
                Pending::Status(verb, asked) => self.status(verb, asked, &line)?,
                Pending::Block(block) => self.block(block, &line)?,
                Pending::Auth(auth) => self.auth(auth, &line)?,
            };
            if event.is_some() {
                return Ok(event);
            }
        }
    }

    fn greeting(&mut self, line: &[u8]) -> Result<Event, ProtocolError> {
        let reply = Reply::parse(line).map_err(|_| ProtocolError::BadReply)?;
        if !reply.ok {
            self.state = State::Closed;
            return Ok(Event::Refused(None, reply));
        }
        self.state = State::Authorization;
        self.timestamp = apop_timestamp(&reply.text).map(<[u8]>::to_vec);
        Ok(Event::Greeting {
            reply,
            apop_timestamp: self.timestamp.clone(),
        })
    }

    fn status(
        &mut self,
        verb: Verb,
        asked: Option<u32>,
        line: &[u8],
    ) -> Result<Option<Event>, ProtocolError> {
        let reply = Reply::parse(line).map_err(|_| ProtocolError::BadReply)?;
        if verb == Verb::Quit {
            self.state = State::Closed;
        }
        if !reply.ok {
            return Ok(Some(Event::Refused(Some(verb), reply)));
        }
        let event = match (verb, asked) {
            (Verb::List, None) => return Ok(self.collect(Block::Scan(Vec::new()))),
            (Verb::Uidl, None) => return Ok(self.collect(Block::Uid(Vec::new()))),
            (Verb::Capa, _) => return Ok(self.collect(Block::Capa(Vec::new()))),
            (Verb::Lang, None) => return Ok(self.collect(Block::Lang(Vec::new()))),
            (Verb::Retr | Verb::Top, _) => {
                self.resume(Pending::Block(Block::Message));
                Event::MessageStart(reply)
            }
            (Verb::Stat, _) => Event::Stat(Stat::parse(&reply.text)?),
            (Verb::List, Some(n)) => {
                let listing = ScanListing::parse(&reply.text)?;
                if listing.number != n {
                    return Err(ProtocolError::Mismatch);
                }
                Event::ScanListing(listing)
            }
            (Verb::Uidl, Some(n)) => {
                let listing = UidListing::parse(&reply.text)?;
                if listing.number != n {
                    return Err(ProtocolError::Mismatch);
                }
                Event::UidListing(listing)
            }
            (Verb::Stls, _) => {
                // Anything already here was sent in clear text behind the reply.
                if !self.input.is_empty() {
                    return Err(ProtocolError::PlaintextAfterStls);
                }
                self.state = State::TlsHandshake;
                Event::StartTls
            }
            (Verb::Pass | Verb::Apop, _) => {
                self.state = State::Transaction;
                Event::Authenticated(reply)
            }
            _ => {
                self.user_accepted = verb == Verb::User;
                self.utf8 |= verb == Verb::Utf8;
                Event::Ok(verb, reply)
            }
        };
        Ok(Some(event))
    }

    /// The answer at the front goes on.
    fn resume(&mut self, pending: Pending) {
        self.queue.push_front(Outstanding { pending, from: 0 });
    }

    fn collect(&mut self, block: Block) -> Option<Event> {
        self.resume(Pending::Block(block));
        None
    }

    fn block(&mut self, mut block: Block, line: &[u8]) -> Result<Option<Event>, ProtocolError> {
        let limits = self.config.limits;
        let DotLine::Data(data) = dot::unstuff(line) else {
            return Ok(Some(match block {
                Block::Scan(v) => Event::ScanListings(v),
                Block::Uid(v) => Event::UidListings(v),
                Block::Capa(v) => {
                    let capabilities = Capabilities(v);
                    self.capabilities = Some(capabilities.clone());
                    Event::Capabilities(capabilities)
                }
                Block::Lang(v) => Event::Languages(v),
                Block::Message => Event::MessageEnd,
            }));
        };
        let room = |len: usize, max: usize| {
            if len < max {
                Ok(())
            } else {
                Err(ProtocolError::TooMany)
            }
        };
        let event = match &mut block {
            Block::Scan(v) => {
                room(v.len(), limits.entries)?;
                v.push(ScanListing::parse(data)?);
                None
            }
            Block::Uid(v) => {
                room(v.len(), limits.entries)?;
                v.push(UidListing::parse(data)?);
                None
            }
            Block::Capa(v) => {
                room(v.len(), limits.capabilities)?;
                v.push(Capability::parse(data)?);
                None
            }
            Block::Lang(v) => {
                room(v.len(), limits.entries)?;
                v.push(data.to_vec());
                None
            }
            Block::Message => {
                let mut data = data.to_vec();
                data.extend_from_slice(b"\r\n");
                Some(Event::MessageData(data))
            }
        };
        self.resume(Pending::Block(block));
        Ok(event)
    }

    fn auth(&mut self, mut auth: Auth, line: &[u8]) -> Result<Option<Event>, ProtocolError> {
        if auth.awaiting_caller {
            return Err(ProtocolError::Unsolicited);
        }
        if !line.starts_with(b"+ ") {
            let reply = Reply::parse(line).map_err(|_| ProtocolError::BadReply)?;
            if !reply.ok {
                return Ok(Some(Event::Refused(Some(Verb::Auth), reply)));
            }
            // Success after `*`, or before a held initial response was sent, is not an authentication.
            if auth.cancelled || auth.deferred.is_some() {
                return Err(ProtocolError::Unsolicited);
            }
            if let Some(mechanism) = &mut auth.mechanism {
                mechanism.success(None).map_err(ProtocolError::Sasl)?;
            }
            self.state = State::Transaction;
            return Ok(Some(Event::Authenticated(reply)));
        }
        if auth.cancelled {
            return Err(ProtocolError::Unsolicited);
        }
        auth.rounds += 1;
        if auth.rounds > self.config.limits.auth_rounds {
            return Err(ProtocolError::TooMany);
        }
        let event = match Continuation::parse(line) {
            Ok(Continuation(challenge)) => {
                if let Some(held) = auth.deferred.take() {
                    // The server asks for a held initial response with an empty challenge.
                    if !challenge.expose().is_empty() {
                        return Err(ProtocolError::Unsolicited);
                    }
                    if held.expose() != b"=" {
                        self.output.extend_from_slice(held.expose());
                    }
                    self.output.extend_from_slice(b"\r\n");
                    None
                } else if let Some(mechanism) = &mut auth.mechanism {
                    let limit = self.config.limits.auth_line;
                    match answer(mechanism.as_mut(), &challenge, limit) {
                        Ok(response) => {
                            self.output.extend_from_slice(response.expose());
                            self.output.extend_from_slice(b"\r\n");
                            None
                        }
                        Err(e) => {
                            auth.cancelled = true;
                            self.output.extend_from_slice(b"*\r\n");
                            Some(Event::SaslFailed(e))
                        }
                    }
                } else {
                    auth.awaiting_caller = true;
                    Some(Event::Challenge(challenge))
                }
            }
            Err(ReplyError::BadCharacter) => {
                auth.cancelled = true;
                auth.deferred = None;
                self.output.extend_from_slice(b"*\r\n");
                Some(Event::BadChallenge)
            }
            Err(_) => return Err(ProtocolError::BadReply),
        };
        // What this side just wrote cannot have been answered yet.
        let from = if auth.awaiting_caller {
            0
        } else {
            self.received
        };
        self.queue.push_front(Outstanding {
            pending: Pending::Auth(auth),
            from,
        });
        Ok(event)
    }
}

/// The base64 line with which `mechanism` answers a challenge that [`Continuation::parse`] accepted.
fn answer(
    mechanism: &mut dyn ClientMechanism,
    challenge: &Secret,
    limit: usize,
) -> Result<Secret, mxkit_sasl::Error> {
    let challenge = base64::decode(challenge.expose())
        .map_err(|_| mxkit_sasl::Error::Syntax("challenge is not base64"))?;
    let response = mechanism.respond(&challenge)?;
    let line = base64::encode(response.as_bytes());
    if line.len() + 2 > limit {
        return Err(mxkit_sasl::Error::TooLong("response"));
    }
    Ok(Secret::new(line))
}
