//! One connection: the socket, TLS, the protocol engine, and what it asks of the host.
//!
//! Nothing a client sends is logged: a password is often typed where a name belongs.

use std::io::{self, BufReader, ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use mxkit_core::base64;
use mxkit_host::{Account, Folder, Maildrop, MessageId, StoreError, Verdict};
use pop3kit::sasl::PlainRequest;
use pop3kit::{Message, Request, Server, ServerConfig};

use crate::config::is_loopback;
use crate::guard::Permit;
use crate::host::Shared;
use crate::log;
use crate::message::{self, Content};
use crate::tls;

/// How often a waiting connection looks at the clock and the stop flag.
const TICK: Duration = Duration::from_millis(200);
/// How long a write that cannot go on waits before it tries again, to begin with, and at the most. A client that
/// reads nothing is looked at this often for a stop and the deadline, and no longer.
const WRITE_POLL: Duration = Duration::from_millis(2);
const WRITE_POLL_MAX: Duration = Duration::from_millis(25);
/// The longest a TLS handshake may take, when the sign-in time is not shorter.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
/// How much of a message is gathered before it is written.
const BATCH: usize = 32 * 1024;

/// What the signed-in session holds. Dropping it releases the maildrop.
struct Held {
    account: Account,
    lock: Box<dyn Maildrop>,
    /// The identifiers of the messages, by message number less one.
    ids: Vec<MessageId>,
}

/// Whether the connection goes on.
#[derive(PartialEq, Eq)]
enum Next {
    Continue,
    Close,
}

struct Connection<'a> {
    shared: &'a Shared,
    permit: Permit,
    peer: SocketAddr,
    stream: TcpStream,
    tls: Option<tls::Session>,
    server: Server,
    held: Option<Held>,
    /// A sign-in has succeeded: the login timeout no longer applies.
    signed_in: bool,
    /// Failed sign-ins on this connection.
    failures: u32,
    /// How long the server has made this connection wait before a password, which the login time does not
    /// count: a client that is made to wait is not a slow one.
    waited: Duration,
    /// An `STLS` handshake is under way.
    upgrading: bool,
    connected: Instant,
    handshake_began: Instant,
    /// When the last reply went out: every command gets one.
    answered: Instant,
}

/// One connection, from greeting to close.
pub(crate) fn serve(
    shared: &Shared,
    permit: Permit,
    stream: TcpStream,
    peer: SocketAddr,
    implicit_tls: bool,
) -> io::Result<()> {
    // Windows hands the listener's non-blocking mode on to the accepted socket.
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(TICK))?;
    stream.set_nodelay(true)?;
    let settings = &shared.settings;
    let config = ServerConfig {
        stls: !implicit_tls,
        tls_active: implicit_tls,
        allow_cleartext_auth: settings.allow_cleartext_auth && is_loopback(peer.ip()),
        sasl: vec!["PLAIN".into()],
        utf8: settings.utf8,
        send_8bit: true,
        confirm_update: true,
        ..ServerConfig::default()
    };
    let tls = if implicit_tls {
        Some(shared.certificate.session().map_err(io::Error::other)?)
    } else {
        None
    };
    let now = Instant::now();
    Connection {
        shared,
        permit,
        peer,
        stream,
        tls,
        server: Server::new(config, Vec::new()),
        held: None,
        signed_in: false,
        failures: 0,
        waited: Duration::ZERO,
        upgrading: false,
        connected: now,
        handshake_began: now,
        answered: now,
    }
    .run()
}

impl Connection<'_> {
    fn run(mut self) -> io::Result<()> {
        let mut buffer = vec![0; 16 * 1024];
        loop {
            if self.shared.stop.load(Ordering::SeqCst) {
                return self.close();
            }
            match self.server.poll() {
                Ok(Some(request)) => {
                    if self.answer(request)? == Next::Close {
                        return self.close();
                    }
                    continue;
                }
                Ok(None) if self.server.paused() => {
                    self.flush()?;
                    continue;
                }
                Ok(None) => {}
                // What the client did has been answered where it can be.
                Err(_) => return self.close(),
            }
            self.flush()?;
            if self.expired() {
                // No response, and nothing is removed (RFC 1939 section 3).
                return Ok(());
            }
            let n = match self.stream.read(&mut buffer) {
                Ok(0) => return Ok(()),
                Ok(n) => n,
                Err(e)
                    if matches!(
                        e.kind(),
                        ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(e) => return Err(e),
            };
            if self.receive(&buffer[..n])? == Next::Close {
                return Ok(());
            }
        }
    }

    /// Pass arriving octets through TLS, if any, to the protocol.
    fn receive(&mut self, data: &[u8]) -> io::Result<Next> {
        let Some(session) = &mut self.tls else {
            self.server.receive(data);
            return Ok(Next::Continue);
        };
        let received = session.receive(data);
        // Handshake flights, and the alert of a failure.
        let flights = session.take_output();
        self.write(&flights)?;
        if received.established {
            self.answered = Instant::now();
            // Before the protocol sees anything that came inside TLS.
            if self.upgrading && self.server.tls_established().is_err() {
                return Ok(Next::Close);
            }
            self.upgrading = false;
        }
        self.server.receive(&received.plaintext);
        Ok(if received.closed {
            Next::Close
        } else {
            Next::Continue
        })
    }

    /// The instant after which the connection is given up, whatever it is doing: reading, waiting, or writing to a
    /// client that does not read.
    fn deadline(&self) -> Instant {
        let settings = &self.shared.settings;
        let mut at = self.answered + settings.idle_timeout;
        if !self.signed_in {
            at = at.min(self.connected + settings.login_timeout + self.waited);
        }
        if self.tls.as_ref().is_some_and(|t| !t.is_established()) {
            at = at.min(self.handshake_began + HANDSHAKE_TIMEOUT.min(settings.login_timeout));
        }
        at
    }

    fn expired(&self) -> bool {
        Instant::now() > self.deadline()
    }

    /// Write octets to the socket, which are TLS records when the connection has TLS, and give up at the deadline.
    fn write(&mut self, data: &[u8]) -> io::Result<()> {
        let deadline = self.deadline();
        write_by(&mut self.stream, data, deadline, &self.shared.stop)
    }

    /// Write protocol octets, through TLS when the connection has it.
    fn send(&mut self, data: &[u8]) -> io::Result<()> {
        match &mut self.tls {
            None => self.write(data)?,
            Some(session) => {
                if !session.send(data) {
                    return Err(io::Error::other("TLS can no longer send"));
                }
                let records = session.take_output();
                self.write(&records)?;
            }
        }
        self.answered = Instant::now();
        Ok(())
    }

    fn flush(&mut self) -> io::Result<()> {
        // While the handshake of a TLS port runs, the greeting waits in the server.
        if self.tls.as_ref().is_some_and(|t| !t.is_established()) {
            return Ok(());
        }
        let output = self.server.take_output();
        if output.is_empty() {
            return Ok(());
        }
        self.send(&output)
    }

    fn close(mut self) -> io::Result<()> {
        // Released first, so that a client that reconnects at once finds it free.
        self.held = None;
        self.flush()?;
        if let Some(session) = &mut self.tls {
            session.close();
            let alert = session.take_output();
            self.write(&alert)?;
        }
        // A connection that is gone already is closed.
        let _ = self.stream.shutdown(Shutdown::Write);
        Ok(())
    }

    fn answer(&mut self, request: Request) -> io::Result<Next> {
        // A command is activity, and the time the answer takes to leave is not the client's idleness.
        self.answered = Instant::now();
        Ok(match request {
            Request::Password { name, password } => self.sign_in(&name, password.expose(), None),
            Request::Auth { initial: None, .. } => {
                // An empty challenge asks for the response (RFC 5034 section 4).
                if self.server.challenge("").is_err() {
                    return Ok(Next::Close);
                }
                Next::Continue
            }
            Request::Auth {
                initial: Some(response),
                ..
            }
            | Request::AuthResponse(response) => self.plain(response.expose()),
            Request::Message { number, top } => {
                self.send_message(number, top)?;
                Next::Continue
            }
            Request::StartTls => {
                self.flush()?;
                self.tls = Some(
                    self.shared
                        .certificate
                        .session()
                        .map_err(io::Error::other)?,
                );
                self.upgrading = true;
                self.handshake_began = Instant::now();
                Next::Continue
            }
            Request::Update { removed } => {
                self.update(&removed);
                Next::Close
            }
            // `Request::Quit`, and anything a later engine asks that is not known here.
            _ => Next::Close,
        })
    }

    /// Decide the one message of `AUTH PLAIN` (RFC 4616 section 2).
    fn plain(&mut self, response: &[u8]) -> Next {
        let request = base64::decode(response)
            .ok()
            .and_then(|octets| PlainRequest::parse(&octets).ok());
        match request {
            Some(request) => self.sign_in(
                &request.authcid,
                request.password.as_bytes(),
                request.authzid.as_deref(),
            ),
            None => self.refuse("[AUTH] invalid response"),
        }
    }

    fn refuse(&mut self, text: &str) -> Next {
        match self.server.reject(text) {
            Ok(()) => Next::Continue,
            Err(_) => Next::Close,
        }
    }

    /// Wait out `wait` (see the guard), watching the clock and the stop flag. `false` when the connection is to be
    /// given up instead.
    fn pause(&mut self, wait: Duration) -> bool {
        let until = Instant::now() + wait;
        loop {
            // A wait the server imposed is not the client's idleness.
            self.answered = Instant::now();
            if self.shared.stop.load(Ordering::SeqCst) || self.expired() {
                return false;
            }
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return true;
            }
            std::thread::sleep(left.min(TICK));
        }
    }

    fn sign_in(&mut self, name: &str, password: &[u8], authzid: Option<&str>) -> Next {
        // Nobody is refused for the failures of others, or for their own: an address that fails often is made to
        // wait, and then the password is looked at. The wait is not taken out of the time to sign in, so that a
        // correct password is not lost to the login timeout for the throttle's sake. What that adds up to is
        // bounded: each wait is at most the guard's bound, and a connection that keeps failing is closed after
        // `auth_failures`.
        let attempt = self.permit.attempt(name, password, Instant::now());
        self.waited += attempt.wait;
        if !self.pause(attempt.wait) {
            return Next::Close;
        }
        let account = match self.shared.identity.check_password(name, password) {
            // Acting as anyone but oneself is refused.
            Verdict::Accepted(account)
                if authzid.is_none_or(|z| account_of(z).as_ref() == Some(&account)) =>
            {
                account
            }
            Verdict::Accepted(_) | Verdict::Refused => {
                log::limited(
                    log::Kind::SignInRefused,
                    format_args!("sign-in refused from {}", self.peer.ip()),
                );
                self.failures += 1;
                let next = self.refuse("[AUTH] invalid user name or password");
                return if self.failures >= self.shared.settings.auth_failures {
                    Next::Close
                } else {
                    next
                };
            }
            Verdict::Unavailable => {
                self.permit.unchecked(&attempt);
                return self.refuse("[SYS/TEMP] cannot check now, try again later");
            }
        };
        self.permit.succeeded(&attempt);
        self.open_maildrop(account)
    }

    /// Lock the inbox and take its listing (RFC 1939 section 4).
    fn open_maildrop(&mut self, account: Account) -> Next {
        let store = &self.shared.store;
        let opened = store.lock_maildrop(&account).and_then(|lock| {
            let listing = store.list(&account, &Folder::inbox())?;
            Ok((lock, listing))
        });
        let (lock, listing) = match opened {
            Ok(opened) => opened,
            Err(StoreError::Locked) => return self.refuse("[IN-USE] maildrop already locked"),
            Err(e) => {
                log::limited(
                    log::Kind::Maildrop,
                    format_args!("cannot open the maildrop of {account}: {e}"),
                );
                return self.refuse(if e == StoreError::CorruptState {
                    "[SYS/PERM] cannot open the maildrop"
                } else {
                    "[SYS/TEMP] cannot open the maildrop"
                });
            }
        };
        let mut ids = Vec::with_capacity(listing.messages.len());
        let mut messages = Vec::with_capacity(listing.messages.len());
        for found in &listing.messages {
            // The text form of an identifier is a unique-id.
            let Ok(message) = Message::streamed(found.size, &found.id.to_string()) else {
                return self.refuse("[SYS/PERM] cannot open the maildrop");
            };
            ids.push(found.id);
            messages.push(message);
        }
        if self.server.accept_with(messages).is_err() {
            return Next::Close;
        }
        log::limited(
            log::Kind::SignedIn,
            format_args!("{account} signed in from {}", self.peer.ip()),
        );
        self.held = Some(Held { account, lock, ids });
        self.signed_in = true;
        Next::Continue
    }

    /// Stream message `number`. An error ends the connection with the answer unfinished, so that the client cannot
    /// take part of a message for the whole.
    fn send_message(&mut self, number: u32, top: Option<u32>) -> io::Result<()> {
        let wrong = || io::Error::other("the protocol asked for a message that is not there");
        let held = self.held.as_ref().ok_or_else(wrong)?;
        let id = *(number as usize)
            .checked_sub(1)
            .and_then(|i| held.ids.get(i))
            .ok_or_else(wrong)?;
        let account = held.account.clone();
        let store = &self.shared.store;
        // Read once to see that it can be sent, and once to send it. A delivered message is never changed. `TOP` reads
        // no more than what it sends (and one read of the store beyond), however large the message.
        let found = store.open(&account, id).and_then(|reader| {
            Ok(match top {
                Some(lines) => message::inspect_top(reader, lines)?,
                None => message::inspect(reader)?,
            })
        });
        let refusal = match found {
            Ok(Content::Unsendable) => Some("[SYS/PERM] message cannot be sent over POP3"),
            Ok(Content::Text { ascii, .. }) if !ascii && !self.server.sends_non_ascii() => {
                Some("[UTF8] message needs UTF-8 mode")
            }
            Ok(Content::Text { .. }) => None,
            Err(StoreError::NoSuchMessage) => Some("no such message"),
            Err(e) => {
                log::limited(
                    log::Kind::Read,
                    format_args!("cannot read a message of {account}: {e}"),
                );
                Some("[SYS/TEMP] cannot read the message")
            }
        };
        // What the look found is what is sent: `TOP` takes no more octets than that from the store, and the reader
        // is dropped when the answer is done, so a connection holds one message at a time and one line of it.
        let sent = match found {
            Ok(Content::Text { octets, .. }) if top.is_some() => octets,
            _ => u64::MAX,
        };
        let reader = match refusal {
            None => store
                .open(&account, id)
                .ok()
                .map(|r| Box::new(r.take(sent)) as Box<dyn Read + Send>),
            Some(_) => None,
        };
        let Some(reader) = reader else {
            return self
                .server
                .message_unavailable(refusal.unwrap_or("no such message"))
                .map_err(io::Error::other);
        };
        let mut reader = BufReader::with_capacity(
            if top.is_some() {
                message::TOP_READ
            } else {
                BATCH
            },
            reader,
        );
        let mut line = Vec::new();
        let mut batch = Vec::new();
        while message::next_line(&mut reader, &mut line)? {
            let more = self.server.message_line(&line).map_err(io::Error::other)?;
            batch.append(&mut self.server.take_output());
            if batch.len() >= BATCH {
                if self.shared.stop.load(Ordering::SeqCst) {
                    return Err(io::Error::other("the server is stopping"));
                }
                self.send(&batch)?;
                batch.clear();
            }
            if top.is_some() && !more {
                break;
            }
        }
        self.server.message_end().map_err(io::Error::other)?;
        batch.append(&mut self.server.take_output());
        self.send(&batch)
    }

    /// The update state (RFC 1939 section 6): remove what was marked, release the lock, and only then answer.
    fn update(&mut self, removed: &[u32]) {
        let Some(mut held) = self.held.take() else {
            return;
        };
        let mut all = true;
        let mut ids = Vec::with_capacity(removed.len());
        for &number in removed {
            match (number as usize)
                .checked_sub(1)
                .and_then(|i| held.ids.get(i))
            {
                Some(&id) => ids.push(id),
                None => all = false,
            }
        }
        // One call, so the store saves its state once however many messages were marked. It tries every id and
        // reports the first failure; a message that is gone already is removed.
        match held.lock.remove_many(&ids) {
            Ok(()) | Err(StoreError::NoSuchMessage) => {}
            Err(e) => {
                log::limited(
                    log::Kind::Remove,
                    format_args!("cannot remove a message of {}: {e}", held.account),
                );
                all = false;
            }
        }
        drop(held);
        // The request was for this; a refusal would leave the answer unsaid and the connection closing.
        let _ = self.server.updated(all);
    }
}

/// Write all of `data` to a socket by `deadline`. A client that reads nothing, or one octet at a time, cannot keep the
/// connection past it, and a stop is noticed within [`WRITE_POLL_MAX`] of the client's refusing to read, whatever the
/// deadline: the socket is put in non-blocking mode for the write, and a write that cannot go on waits a few
/// milliseconds, looks at the stop flag and the clock, and tries again. A write with a time limit would not do: after
/// one times out the state of a Windows socket is not defined, so it cannot be told how much was sent. Failing the
/// write ends the connection, as does the deadline or a stop after any write that leaves something unsent.
fn write_by(
    stream: &mut TcpStream,
    data: &[u8],
    deadline: Instant,
    stop: &AtomicBool,
) -> io::Result<()> {
    stream.set_nonblocking(true)?;
    let written = write_nonblocking(stream, data, deadline, stop);
    // Reads rely on the read timeout of a blocking socket.
    let restored = stream.set_nonblocking(false);
    written.and(restored)
}

fn write_nonblocking(
    stream: &mut TcpStream,
    mut data: &[u8],
    deadline: Instant,
    stop: &AtomicBool,
) -> io::Result<()> {
    let mut poll = WRITE_POLL;
    while !data.is_empty() {
        let blocked = match stream.write(data) {
            Ok(0) => return Err(ErrorKind::WriteZero.into()),
            Ok(n) => {
                data = &data[n..];
                poll = WRITE_POLL;
                false
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::WouldBlock => true,
            Err(e) => return Err(e),
        };
        if !data.is_empty() {
            if stop.load(Ordering::SeqCst) {
                return Err(io::Error::other("the server is stopping"));
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(ErrorKind::TimedOut.into());
            }
            // Only a write that could not go on waits: one that made headway goes on at once.
            if blocked {
                std::thread::sleep(poll.min(left));
                poll = (poll * 2).min(WRITE_POLL_MAX);
            }
        }
    }
    Ok(())
}

/// `local@domain` as an account.
fn account_of(name: &str) -> Option<Account> {
    let (local, domain) = name.split_once('@')?;
    Account::new(local, domain).ok()
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::thread;

    use super::*;

    /// A connected pair, the first end being the server's. The second end is returned to be kept open and unread.
    fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        (listener.accept().unwrap().0, client)
    }

    /// Write until a write fails, which it must once the buffers of both ends are full, and say how. Some systems
    /// take a very large write into their buffers at once, so it is written in pieces.
    fn write_until_error(
        stream: &mut TcpStream,
        deadline: Instant,
        stop: &AtomicBool,
    ) -> io::Error {
        let piece = vec![0_u8; 8 << 20];
        for _ in 0..512 {
            if let Err(e) = write_by(stream, &piece, deadline, stop) {
                return e;
            }
        }
        panic!("4 GiB were written to a client that reads nothing");
    }

    #[test]
    fn a_stop_is_noticed_while_a_client_reads_nothing() {
        let (mut server, _client) = pair();
        let stop = Arc::new(AtomicBool::new(false));
        let setter = {
            let stop = Arc::clone(&stop);
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(300));
                stop.store(true, Ordering::SeqCst);
            })
        };
        // A deadline far off.
        let start = Instant::now();
        let e = write_until_error(&mut server, start + Duration::from_secs(60), &stop);
        setter.join().unwrap();
        assert!(e.to_string().contains("stopping"), "{e}");
        assert!(start.elapsed() < Duration::from_secs(20));
        // The socket is blocking again, for the reads that follow.
        let mut again = server.try_clone().unwrap();
        again
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let mut one = [0_u8];
        let e = again.read(&mut one).unwrap_err();
        assert!(matches!(
            e.kind(),
            ErrorKind::WouldBlock | ErrorKind::TimedOut
        ));
    }

    #[test]
    fn the_deadline_ends_a_write_to_a_client_that_reads_nothing() {
        let (mut server, _client) = pair();
        let stop = AtomicBool::new(false);
        let start = Instant::now();
        let e = write_until_error(&mut server, start + Duration::from_millis(300), &stop);
        assert_eq!(e.kind(), ErrorKind::TimedOut);
        assert!(start.elapsed() < Duration::from_secs(20));
    }

    #[test]
    fn a_reading_client_gets_everything() {
        let (mut server, mut client) = pair();
        let stop = AtomicBool::new(false);
        let reader = thread::spawn(move || {
            let mut all = Vec::new();
            client.read_to_end(&mut all).unwrap();
            all.len()
        });
        let data = vec![7_u8; 8 << 20];
        write_by(
            &mut server,
            &data,
            Instant::now() + Duration::from_secs(60),
            &stop,
        )
        .unwrap();
        server.shutdown(Shutdown::Write).unwrap();
        assert_eq!(reader.join().unwrap(), data.len());
    }
}
