//! The driver: the socket, the TLS engine and the POP3 session.

use std::fmt;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use pop3kit::sasl::ClientMechanism;
use pop3kit::{
    Capabilities, Client, ClientConfig, Command, Event, Limits, ProtocolError, Reply, SendError,
    State, Verb,
};
use tlskit::tls::{ConfigBuilder, ConfigError};
use tlskit_io::clock::MonotonicClock;
use tlskit_io::tcp::TcpDriver;
use tlskit_io::{DriveError, random};

use crate::error::{CertificateError, Error};
use crate::trust::{TrustAnchors, Verifier};

/// The port of POP3 over Implicit TLS (RFC 8314 section 3.1).
pub const IMPLICIT_TLS_PORT: u16 = 995;
/// The port of POP3 that offers `STLS`.
pub const STLS_PORT: u16 = 110;

/// The most time spent on records that arrived while nothing was owed and carry no application data.
const IDLE_READ: Duration = Duration::from_secs(1);

/// How TLS is started. There is no way without it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Security {
    /// The handshake begins at once (RFC 8314 section 3.1, which recommends this).
    Implicit,
    /// The greeting comes in clear text, then `STLS` (RFC 2595 section 4). Nothing else is sent in clear, and a
    /// server that does not agree is given up on.
    Stls,
}

/// How a [`Connection`] is made and bounded. TLS 1.2 is the lowest version spoken (RFC 8997).
#[derive(Debug, Clone)]
pub struct Options {
    /// Who may have issued the server's certificate.
    pub anchors: TrustAnchors,
    /// The time for all that comes before the connection is usable: the TCP connection, the greeting, `STLS` and the
    /// handshake. Looking up the host is the system's and is not timed.
    pub handshake_timeout: Duration,
    /// The longest wait for the next [`Event`], and the socket's write timeout.
    pub reply_timeout: Duration,
    /// The longest wait in all for one answer, however many events it takes, so that a server that sends a line at a
    /// time cannot hold the caller for ever. The caller's time between events does not count.
    pub response_timeout: Duration,
    /// The largest message `RETR` or `TOP` may deliver, in octets.
    pub max_message: u64,
    /// The bounds of the protocol session.
    pub limits: Limits,
}

impl Options {
    /// Trust `anchors`; 30 seconds to connect, 60 for an event, 10 minutes for an answer, messages of 100 MiB.
    #[must_use]
    pub fn new(anchors: TrustAnchors) -> Self {
        Self {
            anchors,
            handshake_timeout: Duration::from_secs(30),
            reply_timeout: Duration::from_secs(60),
            response_timeout: Duration::from_secs(600),
            max_message: 100 << 20,
            limits: Limits::default(),
        }
    }
}

/// A POP3 session inside TLS with a server whose identity has been checked.
///
/// Commands are queued with [`send`](Self::send) or [`authenticate`](Self::authenticate) and their answers read one
/// [`Event`] at a time with [`next_event`](Self::next_event), as with [`pop3kit::Client`].
pub struct Connection {
    client: Client,
    tls: TcpDriver<tlskit::tls::Client<Verifier>>,
    greeting: Reply,
    reply_timeout: Duration,
    response_timeout: Duration,
    max_message: u64,
    /// Time spent waiting for the answer at the front.
    waited: Duration,
    /// Octets of the message being delivered.
    message: u64,
    dead: bool,
}

impl fmt::Debug for Connection {
    /// The buffers may hold a password, so they are left out.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connection")
            .field("state", &self.state())
            .finish_non_exhaustive()
    }
}

impl Connection {
    /// Connect to `host`, which is both looked up and required of the certificate, and read the greeting. The
    /// addresses of the host are tried in turn, each with a share of [`Options::handshake_timeout`], until one accepts
    /// the TCP connection; a failure after that is not retried with another.
    ///
    /// `host` must be the name the user or the configuration gave: never one learned from the network, such as a
    /// `CNAME` or a name the server sent (RFC 7817 section 3).
    ///
    /// # Errors
    ///
    /// [`Error`]; no connection is left open.
    pub fn connect(
        host: &str,
        port: u16,
        security: Security,
        options: &Options,
    ) -> Result<Self, Error> {
        let deadline = after(options.handshake_timeout);
        let addresses = (host, port).to_socket_addrs().map_err(Error::Io)?.collect();
        let stream = first_reachable(addresses, deadline, TcpStream::connect_timeout)?;
        Self::establish(stream, host, security, options, deadline)
    }

    /// Start the session on a stream already connected, for a proxy, or when the name to require is not the one that
    /// was looked up (RFC 7817 section 3 also allows the domain of the user's address).
    ///
    /// `server_name` is what the certificate must be for. The warning of [`connect`](Self::connect) applies.
    ///
    /// # Errors
    ///
    /// [`Error`]; the stream is dropped.
    pub fn over(
        stream: TcpStream,
        server_name: &str,
        security: Security,
        options: &Options,
    ) -> Result<Self, Error> {
        let deadline = after(options.handshake_timeout);
        Self::establish(stream, server_name, security, options, deadline)
    }

    fn establish(
        mut stream: TcpStream,
        name: &str,
        security: Security,
        options: &Options,
        deadline: Instant,
    ) -> Result<Self, Error> {
        // Built first, so that a name that cannot be checked is refused before anything is sent.
        let config = ConfigBuilder {
            server_name: Some(name.to_owned()),
            ..ConfigBuilder::default()
        }
        .build()
        .map_err(|e| match e {
            ConfigError::InvalidServerName => Error::Certificate(CertificateError::InvalidName),
            other => Error::Tls(other.into()),
        })?;
        stream.set_nonblocking(false)?;
        // Cleartext authentication stays refused: it is never set here.
        let mut client = Client::new(ClientConfig {
            tls_active: security == Security::Implicit,
            limits: options.limits,
            ..ClientConfig::default()
        });
        let greeting = match security {
            Security::Implicit => None,
            Security::Stls => Some(starttls(&mut stream, &mut client, deadline)?),
        };

        let failure = Arc::new(OnceLock::new());
        let verifier = Verifier::new(options.anchors.clone(), name, Arc::clone(&failure));
        let engine =
            tlskit::tls::Client::new(config, random::boxed(), verifier).map_err(Error::Tls)?;
        let mut tls = TcpDriver::new(engine, stream, MonotonicClock::new())?;
        tls.stream()
            .set_write_timeout(Some(options.reply_timeout))?;
        tls.handshake(left(deadline)?)
            .map_err(|e| drive_error(e, failure.get().copied()))?;
        if security == Security::Stls {
            client.tls_established()?;
        }

        let mut connection = Self {
            client,
            tls,
            greeting: Reply {
                ok: true,
                text: Vec::new(),
            },
            reply_timeout: options.reply_timeout,
            response_timeout: options.response_timeout,
            max_message: options.max_message,
            waited: Duration::ZERO,
            message: 0,
            dead: false,
        };
        connection.greeting = match greeting {
            Some(reply) => reply,
            None => match connection.event_before(Some(deadline))? {
                Event::Greeting { reply, .. } => reply,
                Event::Refused(_, reply) => return Err(Error::Refused(reply)),
                _ => return Err(Error::Protocol(ProtocolError::Unsolicited)),
            },
        };
        Ok(connection)
    }

    /// The greeting. After [`Security::Stls`] it, and the `APOP` timestamp in it, arrived in clear text.
    #[must_use]
    pub fn greeting(&self) -> &Reply {
        &self.greeting
    }

    /// The `APOP` timestamp of the greeting.
    #[must_use]
    pub fn apop_timestamp(&self) -> Option<&[u8]> {
        self.client.apop_timestamp()
    }

    /// Where the session is; [`State::Failed`] once an error has ended the connection.
    #[must_use]
    pub fn state(&self) -> State {
        if self.dead {
            State::Failed
        } else {
            self.client.state()
        }
    }

    /// The last `CAPA` answer, which was read inside TLS.
    #[must_use]
    pub fn capabilities(&self) -> Option<&Capabilities> {
        self.client.capabilities()
    }

    /// How many answers the server owes.
    #[must_use]
    pub fn outstanding(&self) -> usize {
        self.client.outstanding()
    }

    /// Queue a command and write it, as [`pop3kit::Client::send`].
    ///
    /// When no answer is owed, whatever the server has sent since the last one, such as the `-ERR` of an idle timeout,
    /// is an error ([`ProtocolError::Unsolicited`]), and is never taken as the answer to this command. A line still on
    /// its way when the command is written cannot be told from an answer.
    ///
    /// # Errors
    ///
    /// [`Error::Send`] leaves the connection as it was; any other ends it.
    pub fn send(&mut self, command: Command) -> Result<(), Error> {
        self.queue(|client| client.send(command))
    }

    /// Start `AUTH` with a mechanism, which the session then drives, as [`pop3kit::Client::authenticate`].
    ///
    /// # Errors
    ///
    /// As [`send`](Self::send).
    pub fn authenticate(
        &mut self,
        mechanism: impl ClientMechanism + Send + Sync + 'static,
    ) -> Result<(), Error> {
        self.queue(|client| client.authenticate(mechanism))
    }

    /// Answer an [`Event::Challenge`], as [`pop3kit::Client::auth_response`].
    ///
    /// # Errors
    ///
    /// As [`send`](Self::send).
    pub fn auth_response(&mut self, line: &str) -> Result<(), Error> {
        self.queue(|client| client.auth_response(line))
    }

    /// Cancel an exchange, as [`pop3kit::Client::auth_cancel`].
    ///
    /// # Errors
    ///
    /// As [`send`](Self::send).
    pub fn auth_cancel(&mut self) -> Result<(), Error> {
        self.queue(Client::auth_cancel)
    }

    /// Wait for the next event.
    ///
    /// # Errors
    ///
    /// [`Error::NothingOutstanding`] when there is nothing to wait for; any other ends the connection.
    pub fn next_event(&mut self) -> Result<Event, Error> {
        self.event_before(None)
    }

    /// Send `QUIT`, wait for its answer and close. After the transaction state this is what makes the server remove
    /// the messages marked deleted (RFC 1939 section 6).
    ///
    /// # Errors
    ///
    /// [`Error::Send`] with [`SendError::Busy`] while answers are outstanding, [`Error::Refused`] when the server
    /// answers `-ERR` (some messages may not have been removed), and as [`next_event`](Self::next_event).
    pub fn quit(&mut self) -> Result<(), Error> {
        if self.dead {
            return Err(Error::Closed);
        }
        if self.client.outstanding() > 0 {
            return Err(Error::Send(SendError::Busy));
        }
        self.send(Command::Quit)?;
        match self.next_event()? {
            Event::Ok(Verb::Quit, _) => Ok(()),
            Event::Refused(_, reply) => Err(Error::Refused(reply)),
            _ => Err(self.end(Error::Protocol(ProtocolError::Unsolicited))),
        }
    }

    fn queue(
        &mut self,
        write: impl FnOnce(&mut Client) -> Result<(), SendError>,
    ) -> Result<(), Error> {
        if self.dead {
            return Err(Error::Closed);
        }
        let idle = self.client.outstanding() == 0 && self.client.state() != State::Closed;
        if self.client.outstanding() == 0 {
            self.waited = Duration::ZERO;
        }
        if idle {
            self.expect_silence()?;
        }
        match write(&mut self.client) {
            // Nothing is owed, so what makes the session busy is the start of a line nobody asked for.
            Err(SendError::Busy) if idle => Err(self.end(ProtocolError::Unsolicited.into())),
            written => {
                written?;
                self.flush()
            }
        }
    }

    /// With no answer owed the server has nothing to say: what it said all the same must not become the answer to the
    /// next command. Looks at what has arrived, without waiting for more.
    fn expect_silence(&mut self) -> Result<(), Error> {
        // Lines that came with the last answer.
        self.client.poll().map_err(|e| self.end(e.into()))?;
        // A read that would block is left at once, and the socket is as good as before, which it need not be after a
        // read that timed out.
        self.tls.stream().set_nonblocking(true)?;
        let heard = self.tls.recv(IDLE_READ);
        self.tls.stream().set_nonblocking(false)?;
        match heard {
            Err(DriveError::Timeout) => Ok(()),
            Ok(Some(data)) if data.is_empty() => Ok(()),
            Ok(Some(_)) => Err(self.end(ProtocolError::Unsolicited.into())),
            Ok(None) => Err(self.end(Error::Closed)),
            Err(e) => Err(self.end(drive_error(e, None))),
        }
    }

    fn flush(&mut self) -> Result<(), Error> {
        let output = self.client.take_output();
        if output.is_empty() {
            return Ok(());
        }
        self.tls
            .send(&output)
            .map_err(|e| self.end(drive_error(e, None)))
    }

    /// Nothing more is read or written.
    fn end(&mut self, why: Error) -> Error {
        self.dead = true;
        let _ = self.tls.stream().shutdown(std::net::Shutdown::Both);
        why
    }

    fn event_before(&mut self, limit: Option<Instant>) -> Result<Event, Error> {
        if self.dead {
            return Err(Error::Closed);
        }
        let mut deadline = after(self.reply_timeout);
        if let Some(limit) = limit {
            deadline = deadline.min(limit);
        }
        loop {
            let owed = self.client.outstanding();
            let polled = self.client.poll().map_err(|e| self.end(e.into()))?;
            // A mechanism's answers are written as the session reads the challenges.
            self.flush()?;
            if let Some(event) = polled {
                return self.deliver(event, owed);
            }
            if self.client.outstanding() == 0 {
                return Err(if self.client.state() == State::Closed {
                    Error::Closed
                } else {
                    Error::NothingOutstanding
                });
            }
            let now = Instant::now();
            let wait = deadline
                .saturating_duration_since(now)
                .min(self.response_timeout.saturating_sub(self.waited));
            if wait.is_zero() {
                return Err(self.end(Error::Timeout));
            }
            let read = self.tls.recv(wait);
            self.waited += now.elapsed();
            match read {
                Ok(Some(data)) => self.client.receive(&data),
                // `close_notify` while an answer is owed.
                Ok(None) => {
                    let why = self
                        .client
                        .eof()
                        .map_or_else(Error::from, |()| Error::Closed);
                    return Err(self.end(why));
                }
                Err(e) => return Err(self.end(drive_error(e, None))),
            }
        }
    }

    /// Account for an event before it is handed out.
    fn deliver(&mut self, event: Event, owed: usize) -> Result<Event, Error> {
        match &event {
            Event::MessageStart(_) => self.message = 0,
            Event::MessageData(line) => {
                self.message = self.message.saturating_add(line.len() as u64);
                if self.message > self.max_message {
                    return Err(self.end(Error::MessageTooLarge));
                }
            }
            _ => {}
        }
        if self.client.outstanding() < owed {
            self.waited = Duration::ZERO;
        }
        if self.client.state() == State::Closed {
            // RFC 8314 section 3.4: close TLS before the connection.
            if self.tls.close().is_err() {
                let _ = self.tls.stream().shutdown(std::net::Shutdown::Both);
            }
        }
        Ok(event)
    }
}

/// The instant `timeout` from now. A timeout too long for the clock, such as [`Duration::MAX`] given for none, is cut
/// to what it can hold.
fn after(timeout: Duration) -> Instant {
    Instant::now() + timeout.min(Duration::from_secs(u64::from(u32::MAX)))
}

/// What is left of the time until `deadline`, an error when none is.
fn left(deadline: Instant) -> Result<Duration, Error> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left.is_zero() {
        Err(Error::Timeout)
    } else {
        Ok(left)
    }
}

/// The connection to the first of `addresses` that `connect` reaches by `deadline`, or why the last one was not. Each
/// attempt has an equal share of the time left among the addresses not yet tried, so that one that does not answer
/// leaves time for those behind it.
fn first_reachable<T>(
    addresses: Vec<SocketAddr>,
    deadline: Instant,
    mut connect: impl FnMut(&SocketAddr, Duration) -> std::io::Result<T>,
) -> Result<T, Error> {
    let mut last = Error::Io(ErrorKind::NotFound.into());
    let mut untried = u32::try_from(addresses.len()).unwrap_or(u32::MAX);
    for address in addresses {
        // A wait of zero is refused by the socket, and `left` is never zero.
        let share = (left(deadline)? / untried.max(1)).max(Duration::from_millis(1));
        untried = untried.saturating_sub(1);
        match connect(&address, share) {
            Ok(stream) => return Ok(stream),
            Err(e) => last = e.into(),
        }
    }
    Err(last)
}

/// The clear-text part of `STLS`: the greeting, the command and its `+OK`. Returns the greeting.
///
/// Everything read is given to the session, which refuses the whole if anything came with the `+OK`. What arrives
/// after it goes to the TLS engine, where clear text fails the handshake.
fn starttls(
    stream: &mut TcpStream,
    client: &mut Client,
    deadline: Instant,
) -> Result<Reply, Error> {
    let greeting = match clear_event(stream, client, deadline)? {
        Event::Greeting { reply, .. } => reply,
        Event::Refused(_, reply) => return Err(Error::Refused(reply)),
        _ => return Err(Error::Protocol(ProtocolError::Unsolicited)),
    };
    // Refused as busy when something followed the greeting unasked.
    client
        .send(Command::Stls)
        .map_err(|_| Error::Protocol(ProtocolError::Unsolicited))?;
    stream.set_write_timeout(Some(left(deadline)?))?;
    stream.write_all(&client.take_output())?;
    match clear_event(stream, client, deadline)? {
        Event::StartTls => Ok(greeting),
        Event::Refused(_, reply) => Err(Error::StlsRefused(reply)),
        _ => Err(Error::Protocol(ProtocolError::Unsolicited)),
    }
}

fn clear_event(
    stream: &mut TcpStream,
    client: &mut Client,
    deadline: Instant,
) -> Result<Event, Error> {
    let mut buffer = [0u8; 1024];
    loop {
        if let Some(event) = client.poll()? {
            return Ok(event);
        }
        stream.set_read_timeout(Some(left(deadline)?))?;
        match stream.read(&mut buffer) {
            Ok(0) => return Err(Error::Truncated),
            Ok(n) => client.receive(&buffer[..n]),
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
}

fn drive_error(error: DriveError, refused: Option<CertificateError>) -> Error {
    if let Some(why) = refused {
        return Error::Certificate(why);
    }
    match error {
        DriveError::Io(e) => e.into(),
        DriveError::Tls(e) => Error::Tls(e),
        DriveError::Timeout => Error::Timeout,
        DriveError::AlertReceived(a) => Error::Alert(a),
        DriveError::Truncated => Error::Truncated,
        DriveError::Closed => Error::Closed,
        // The verifier never defers.
        DriveError::AuthenticationNeeded => {
            Error::Tls(tlskit::Error::Invalid("authentication was deferred"))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::thread;

    use super::*;

    #[test]
    fn an_address_that_does_not_answer_leaves_time_for_the_next() {
        // No socket: the connector answers for the addresses, taking all it is given for one that is silent.
        let addresses: Vec<SocketAddr> = (1..=3)
            .map(|port| SocketAddr::from(([127, 0, 0, 1], port)))
            .collect();
        let silent = |wait: Duration| {
            thread::sleep(wait);
            Err(ErrorKind::TimedOut.into())
        };
        let timeout = Duration::from_millis(900);

        let mut waits = Vec::new();
        let reached = first_reachable(addresses.clone(), after(timeout), |address, wait| {
            waits.push(wait);
            if address.port() < 3 {
                silent(wait)
            } else {
                Ok(address.port())
            }
        });
        assert!(matches!(reached, Ok(3)), "{reached:?} after {waits:?}");
        // Time is left for the handshake with the one that answered.
        assert!(waits[2] > timeout / 6, "{waits:?}");

        // One address has all of it, and none takes more than there is.
        for count in [1, 3] {
            let mut all = Duration::ZERO;
            let started = Instant::now();
            let none = first_reachable(addresses[..count].to_vec(), after(timeout), |_, wait| {
                all += wait;
                silent(wait)
            });
            assert!(matches!(none, Err(Error::Timeout)), "{none:?}");
            assert!(all <= timeout + Duration::from_millis(50), "{all:?}");
            assert!(all > timeout / 2, "{all:?}");
            assert!(started.elapsed() < timeout * 4);
        }
    }
}
