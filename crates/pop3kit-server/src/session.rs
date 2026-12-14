//! One connection: the socket, TLS, the protocol engine, and what it asks of the host.
//!
//! Nothing a client sends is logged: a password is often typed where a name belongs.

use std::io::{self, BufReader, ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use mxkit_core::base64;
use mxkit_host::{Account, Folder, Maildrop, MessageId, StoreError, Verdict};
use pop3kit::sasl::PlainRequest;
use pop3kit::{Message, Request, Server, ServerConfig};

use crate::config::is_loopback;
use crate::guard::Permit;
use crate::host::Shared;
use crate::message::{self, Content};
use crate::tls;

/// How often a waiting connection looks at the clock and the stop flag.
const TICK: Duration = Duration::from_millis(200);
/// The longest a write may make no progress.
const WRITE_TIMEOUT: Duration = Duration::from_secs(60);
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
    /// Failed sign-ins on this connection.
    failures: u32,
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
    stream.set_write_timeout(Some(WRITE_TIMEOUT))?;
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
        failures: 0,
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
        self.stream.write_all(&session.take_output())?;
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

    fn expired(&self) -> bool {
        let settings = &self.shared.settings;
        if self.tls.as_ref().is_some_and(|t| !t.is_established())
            && self.handshake_began.elapsed() > HANDSHAKE_TIMEOUT.min(settings.login_timeout)
        {
            return true;
        }
        if self.held.is_none() && self.connected.elapsed() > settings.login_timeout {
            return true;
        }
        self.answered.elapsed() > settings.idle_timeout
    }

    /// Write protocol octets, through TLS when the connection has it.
    fn send(&mut self, data: &[u8]) -> io::Result<()> {
        match &mut self.tls {
            None => self.stream.write_all(data)?,
            Some(session) => {
                if !session.send(data) {
                    return Err(io::Error::other("TLS can no longer send"));
                }
                self.stream.write_all(&session.take_output())?;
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
            self.stream.write_all(&session.take_output())?;
        }
        // A connection that is gone already is closed.
        let _ = self.stream.shutdown(Shutdown::Write);
        Ok(())
    }

    fn answer(&mut self, request: Request) -> io::Result<Next> {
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
                self.send_message(number, top.is_some())?;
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

    fn sign_in(&mut self, name: &str, password: &[u8], authzid: Option<&str>) -> Next {
        if !self.permit.attempt(Instant::now()) {
            return self.refuse("[SYS/TEMP] too many failed sign-ins, try again later");
        }
        let account = match self.shared.identity.check_password(name, password) {
            // Acting as anyone but oneself is refused.
            Verdict::Accepted(account)
                if authzid.is_none_or(|z| account_of(z).as_ref() == Some(&account)) =>
            {
                account
            }
            Verdict::Accepted(_) | Verdict::Refused => {
                eprintln!("sign-in refused from {}", self.peer.ip());
                self.failures += 1;
                let next = self.refuse("[AUTH] invalid user name or password");
                return if self.failures >= self.shared.settings.auth_failures {
                    Next::Close
                } else {
                    next
                };
            }
            Verdict::Unavailable => {
                self.permit.succeeded();
                return self.refuse("[SYS/TEMP] cannot check now, try again later");
            }
        };
        self.permit.succeeded();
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
                eprintln!("cannot open the maildrop of {account}: {e}");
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
        eprintln!("{account} signed in from {}", self.peer.ip());
        self.held = Some(Held { account, lock, ids });
        Next::Continue
    }

    /// Stream message `number`. An error ends the connection with the answer unfinished, so that the client cannot
    /// take part of a message for the whole.
    fn send_message(&mut self, number: u32, top: bool) -> io::Result<()> {
        let wrong = || io::Error::other("the protocol asked for a message that is not there");
        let held = self.held.as_ref().ok_or_else(wrong)?;
        let id = *(number as usize)
            .checked_sub(1)
            .and_then(|i| held.ids.get(i))
            .ok_or_else(wrong)?;
        let account = held.account.clone();
        let store = &self.shared.store;
        // Read once to see that it can be sent, and once to send it. A delivered message is never changed.
        let found = store
            .open(&account, id)
            .and_then(|reader| Ok(message::inspect(reader)?));
        let refusal = match found {
            Ok(Content::Unsendable) => Some("[SYS/PERM] message cannot be sent over POP3"),
            Ok(Content::Text { ascii, .. }) if !ascii && !self.server.sends_non_ascii() => {
                Some("[UTF8] message needs UTF-8 mode")
            }
            Ok(Content::Text { .. }) => None,
            Err(StoreError::NoSuchMessage) => Some("no such message"),
            Err(e) => {
                eprintln!("cannot read a message of {account}: {e}");
                Some("[SYS/TEMP] cannot read the message")
            }
        };
        let reader = match refusal {
            None => store.open(&account, id).ok(),
            Some(_) => None,
        };
        let Some(reader) = reader else {
            return self
                .server
                .message_unavailable(refusal.unwrap_or("no such message"))
                .map_err(io::Error::other);
        };
        let mut reader = BufReader::with_capacity(BATCH, reader);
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
            if top && !more {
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
        for &number in removed {
            let Some(&id) = (number as usize)
                .checked_sub(1)
                .and_then(|i| held.ids.get(i))
            else {
                all = false;
                continue;
            };
            match held.lock.remove(id) {
                // Gone already is removed.
                Ok(()) | Err(StoreError::NoSuchMessage) => {}
                Err(e) => {
                    eprintln!("cannot remove a message of {}: {e}", held.account);
                    all = false;
                }
            }
        }
        drop(held);
        // The request was for this; a refusal would leave the answer unsaid and the connection closing.
        let _ = self.server.updated(all);
    }
}

/// `local@domain` as an account.
fn account_of(name: &str) -> Option<Account> {
    let (local, domain) = name.split_once('@')?;
    Account::new(local, domain).ok()
}
