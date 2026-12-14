//! The driver against a peer on loopback: `tlskit`'s server with the protocol server of `pop3kit`, or a script where
//! the peer has to misbehave. The certificates in `data/` are throwaway ones.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::mpsc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use pop3kit_client::pop3kit::sasl::PlainClient;
use pop3kit_client::pop3kit::{
    Command, Event, LineError, Message, ProtocolError, Request, SendError, Server, ServerConfig,
    State,
};
use pop3kit_client::{
    AnchorError, CertificateError, Connection, Error, Options, Security, TrustAnchors,
};
use tlskit::signer::EcdsaSigner;
use tlskit::tls::{Event as TlsEvent, Server as TlsServer, ServerTls13};
use tlskit::{tls12_server, tls13_server};
use tlskit_io::random;
use tlskit_pki::key::{self, PrivateKey};
use tlskit_pki::pem;

const NAME: &str = "pop.example.test";
const PASSWORD: &str = "tan staaf";
const BOTH: [Security; 2] = [Security::Implicit, Security::Stls];

fn data(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/data")
        .join(name)
}

fn read(name: &str) -> String {
    std::fs::read_to_string(data(name)).unwrap()
}

fn options() -> Options {
    let mut options = Options::new(TrustAnchors::from_pem_file(&data("ca.pem")).unwrap());
    options.handshake_timeout = Duration::from_secs(20);
    options.reply_timeout = Duration::from_secs(20);
    options
}

/// What the peer presents.
#[derive(Clone, Copy)]
struct Identity {
    certificate: &'static str,
    key: &'static str,
    tls12: bool,
}

const GOOD: Identity = Identity {
    certificate: "leaf.pem",
    key: "leaf.key",
    tls12: false,
};

fn with(certificate: &'static str) -> Identity {
    Identity {
        certificate,
        ..GOOD
    }
}

fn signer(identity: Identity) -> EcdsaSigner {
    match key::from_pem(&read(identity.key)).unwrap() {
        PrivateKey::P256(k) => EcdsaSigner::p256(k),
        _ => panic!("the test keys are P-256"),
    }
}

fn tls_server(identity: Identity) -> TlsServer<EcdsaSigner> {
    let chain: Vec<Vec<u8>> = pem::parse_all(&read(identity.certificate))
        .unwrap()
        .iter()
        .map(|b| b.data.clone())
        .collect();
    let tls13 = (!identity.tls12).then(|| {
        ServerTls13::new(
            tls13_server::ServerConfig {
                certificate_chain: chain.clone(),
                ..tls13_server::ServerConfig::default()
            },
            signer(identity),
        )
    });
    let tls12 = tls12_server::ServerConfig::new(vec![tls12_server::Credential::ecdhe(
        chain,
        Box::new(signer(identity)),
    )]);
    TlsServer::new(tls13, Some(tls12), random::boxed()).unwrap()
}

/// The server's side of one TLS connection.
struct Peer {
    stream: TcpStream,
    tls: TlsServer<EcdsaSigner>,
    inbox: Vec<u8>,
    /// Every octet of application data received, to say what the client gave away.
    heard: Vec<u8>,
}

impl Peer {
    /// Read once and feed the engine. `false` at the end of the connection or a TLS failure.
    fn pump(&mut self) -> bool {
        let mut buffer = [0u8; 4096];
        let n = match self.stream.read(&mut buffer) {
            Ok(0) | Err(_) => return false,
            Ok(n) => n,
        };
        let handled = self.tls.handle_input(&buffer[..n]);
        let _ = self.stream.write_all(&self.tls.take_output());
        let mut open = handled.is_ok();
        while let Some(event) = self.tls.poll_event() {
            match event {
                TlsEvent::ApplicationData(d) => {
                    self.inbox.extend_from_slice(&d);
                    self.heard.extend_from_slice(&d);
                }
                TlsEvent::PeerClosed => open = false,
                _ => {}
            }
        }
        open
    }

    /// The handshake; `Err` with what was heard anyway when it fails.
    fn accept(stream: TcpStream, identity: Identity) -> Result<Self, Vec<u8>> {
        let mut peer = Self {
            stream,
            tls: tls_server(identity),
            inbox: Vec::new(),
            heard: Vec::new(),
        };
        while !peer.tls.is_established() {
            if !peer.pump() {
                return Err(peer.heard);
            }
        }
        Ok(peer)
    }

    /// The next command line, or `None` when the connection has ended.
    fn line(&mut self) -> Option<String> {
        loop {
            if let Some(end) = self.inbox.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = self.inbox.drain(..=end).collect();
                return Some(String::from_utf8(line).unwrap());
            }
            if !self.pump() {
                return None;
            }
        }
    }

    /// `false` when it could not be sent.
    fn say(&mut self, data: &[u8]) -> bool {
        data.is_empty()
            || (self.tls.send_application_data(data).is_ok()
                && self.stream.write_all(&self.tls.take_output()).is_ok())
    }

    fn close_notify(&mut self) {
        let _ = self.tls.close();
        let _ = self.stream.write_all(&self.tls.take_output());
    }

    /// Wait for the client to go.
    fn drain(&mut self) {
        while self.pump() {}
    }
}

fn listen<T: Send + 'static>(
    script: impl FnOnce(TcpStream) -> T + Send + 'static,
) -> (SocketAddr, JoinHandle<T>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let thread = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        script(stream)
    });
    (address, thread)
}

/// A clear-text line, octet by octet so that nothing behind it is taken.
fn clear_line(stream: &mut TcpStream) -> String {
    let mut line = Vec::new();
    let mut byte = [0u8];
    while !line.ends_with(b"\n") && stream.read(&mut byte).is_ok_and(|n| n == 1) {
        line.push(byte[0]);
    }
    String::from_utf8(line).unwrap()
}

/// Everything the client still sends.
fn rest(stream: &mut TcpStream) -> Vec<u8> {
    let mut rest = Vec::new();
    let _ = stream.read_to_end(&mut rest);
    rest
}

/// Greet and answer `STLS`.
fn offer_stls(stream: &mut TcpStream) {
    stream.write_all(b"+OK ready\r\n").unwrap();
    assert_eq!(clear_line(stream), "STLS\r\n");
    stream.write_all(b"+OK go\r\n").unwrap();
}

/// A peer that gets as far as TLS and then runs `script`; `None` when the handshake fails.
fn tls_peer<T: Send + 'static>(
    security: Security,
    identity: Identity,
    script: impl FnOnce(&mut Peer) -> T + Send + 'static,
) -> (SocketAddr, JoinHandle<Result<T, Vec<u8>>>) {
    listen(move |mut stream| {
        if security == Security::Stls {
            offer_stls(&mut stream);
        }
        let mut peer = Peer::accept(stream, identity)?;
        if security == Security::Implicit {
            peer.say(b"+OK ready\r\n");
        }
        Ok(script(&mut peer))
    })
}

fn over(address: SocketAddr, security: Security, options: &Options) -> Result<Connection, Error> {
    named(address, NAME, security, options)
}

fn named(
    address: SocketAddr,
    name: &str,
    security: Security,
    options: &Options,
) -> Result<Connection, Error> {
    Connection::over(
        TcpStream::connect(address).unwrap(),
        name,
        security,
        options,
    )
}

/// Run the protocol server of `pop3kit` inside TLS until the client goes, and give what it was sent.
fn pop3(peer: &mut Peer) -> Vec<u8> {
    let message = Message::new("Subject: one\r\n\r\n.dot\r\nlast\r\n", "uid-1").unwrap();
    let mut server = Server::new(
        ServerConfig {
            tls_active: true,
            ..ServerConfig::default()
        },
        vec![message],
    );
    let _ = server.take_output(); // the greeting has been sent
    loop {
        while let Some(request) = server.poll().unwrap() {
            match request {
                Request::Password { .. } | Request::Auth { .. } => server.accept().unwrap(),
                Request::Quit { .. } => {}
                other => panic!("{other:?}"),
            }
        }
        peer.say(&server.take_output());
        if server.paused() {
            continue; // commands are still waiting; nothing more is read until they are answered
        }
        if !peer.pump() {
            return std::mem::take(&mut peer.heard);
        }
        server.receive(&std::mem::take(&mut peer.inbox));
    }
}

fn session(connection: &mut Connection) {
    connection.send(Command::User("mrose".into())).unwrap();
    assert!(matches!(connection.next_event().unwrap(), Event::Ok(..)));
    connection
        .send(Command::Pass(pop3kit_client::pop3kit::Secret::new(
            PASSWORD,
        )))
        .unwrap();
    assert!(matches!(
        connection.next_event().unwrap(),
        Event::Authenticated(_)
    ));
    connection.send(Command::Retr(1)).unwrap();
    let mut message = Vec::new();
    loop {
        match connection.next_event().unwrap() {
            Event::MessageStart(_) => {}
            Event::MessageData(line) => message.extend(line),
            Event::MessageEnd => break,
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(message, b"Subject: one\r\n\r\n.dot\r\nlast\r\n");
    connection.quit().unwrap();
    assert_eq!(connection.state(), State::Closed);
    assert!(matches!(connection.next_event(), Err(Error::Closed)));
    for after in [connection.send(Command::Capa), connection.quit()] {
        assert!(
            matches!(after, Err(Error::Send(SendError::WrongState))),
            "{after:?}"
        );
    }
}

/// The refusal, and that the peer was told nothing.
fn refused(identity: Identity, name: &str, security: Security, options: &Options) -> Error {
    let (address, server) = tls_peer(security, identity, |peer| {
        peer.drain();
        std::mem::take(&mut peer.heard)
    });
    let error = named(address, name, security, options).unwrap_err();
    let heard = server.join().unwrap().unwrap_or_else(|heard| heard);
    assert_eq!(heard, b"", "{name} {}", identity.certificate);
    error
}

fn certificate_error(identity: Identity, name: &str) -> CertificateError {
    let [implicit, stls] =
        BOTH.map(
            |security| match refused(identity, name, security, &options()) {
                Error::Certificate(why) => why,
                other => panic!("{other:?}"),
            },
        );
    assert_eq!(implicit, stls);
    implicit
}

#[test]
fn tls_driver() {
    for security in BOTH {
        let (address, server) = tls_peer(security, GOOD, pop3);
        let mut connection = over(address, security, &options()).unwrap();
        assert_eq!(connection.greeting().text, b"ready");
        session(&mut connection);
        let heard = server.join().unwrap().unwrap();
        assert!(heard.starts_with(b"USER mrose\r\nPASS tan staaf\r\n"));
        // The same server is not another one.
        let error = refused(GOOD, "mail.example.test", security, &options());
        assert!(
            matches!(error, Error::Certificate(CertificateError::NameMismatch)),
            "{error:?}"
        );
    }
}

#[test]
fn a_certificate_that_should_not_be_trusted_is_refused_with_nothing_sent() {
    use CertificateError::{
        BadSignature, Expired, InvalidName, NameMismatch, NotYetValid, Untrusted,
    };
    assert_eq!(certificate_error(GOOD, "other.test"), NameMismatch);
    assert_eq!(certificate_error(GOOD, "192.0.2.1"), NameMismatch);
    assert_eq!(certificate_error(with("expired.pem"), NAME), Expired);
    assert_eq!(
        certificate_error(with("not-yet-valid.pem"), NAME),
        NotYetValid
    );
    // RFC 9525: the Common Name names nothing.
    assert!(matches!(
        certificate_error(with("cn-only.pem"), NAME),
        NameMismatch
    ));
    assert_eq!(certificate_error(with("client-only.pem"), NAME), Untrusted);
    // An underscore gets as far as the certificate; the rest are refused before a word is read or sent.
    assert_eq!(certificate_error(GOOD, "pop_3.example.test"), InvalidName);
    for name in ["pop.example.test.", "", "pop example.test"] {
        let (address, server) = listen(|mut stream| rest(&mut stream));
        let error = named(address, name, Security::Stls, &options());
        assert!(
            matches!(error, Err(Error::Certificate(InvalidName))),
            "{name}: {error:?}"
        );
        assert_eq!(server.join().unwrap(), b"");
    }
    assert_eq!(
        certificate_error(
            Identity {
                key: "other.key",
                ..GOOD
            },
            NAME
        ),
        BadSignature
    );

    // An authority the caller did not name, and the server's own certificate given as one.
    for anchor in ["other-ca.pem", "leaf.pem"] {
        let mut options = options();
        options.anchors = TrustAnchors::from_pem_file(&data(anchor)).unwrap();
        for security in BOTH {
            let error = refused(GOOD, NAME, security, &options);
            assert!(
                matches!(error, Error::Certificate(Untrusted)),
                "{anchor}: {error:?}"
            );
        }
    }
}

#[test]
fn a_key_usage_without_digital_signature_is_refused() {
    let mut options = options();
    options.anchors = TrustAnchors::from_pem_file(&data("ku-ca.pem")).unwrap();
    for tls12 in [false, true] {
        for security in BOTH {
            // RFC 9846 section 4.5.1.2 asks for the bit only when the extension is present.
            let identity = Identity {
                tls12,
                ..with("no-key-usage.pem")
            };
            let (address, server) = tls_peer(security, identity, Peer::drain);
            drop(over(address, security, &options).unwrap());
            server.join().unwrap().unwrap();

            let identity = Identity {
                tls12,
                ..with("no-signature.pem")
            };
            let error = refused(identity, NAME, security, &options);
            assert!(
                matches!(error, Error::Certificate(CertificateError::Untrusted)),
                "{tls12} {security:?}: {error:?}"
            );
        }
    }
}

#[test]
fn wildcards_are_one_left_most_label() {
    for (name, matches) in [
        (NAME, true),
        ("example.test", false),
        ("a.pop.example.test", false),
    ] {
        let identity = with("wildcard.pem");
        if matches {
            let (address, server) = tls_peer(Security::Implicit, identity, Peer::drain);
            drop(named(address, name, Security::Implicit, &options()).unwrap());
            server.join().unwrap().unwrap();
        } else {
            assert_eq!(
                certificate_error(identity, name),
                CertificateError::NameMismatch
            );
        }
    }
}

#[test]
fn an_address_is_matched_against_the_addresses_of_the_certificate() {
    let (address, server) = tls_peer(Security::Implicit, GOOD, pop3);
    let mut connection =
        Connection::connect("127.0.0.1", address.port(), Security::Implicit, &options()).unwrap();
    session(&mut connection);
    server.join().unwrap().unwrap();
}

#[test]
fn tls_1_2_is_checked_the_same_way() {
    let identity = Identity {
        tls12: true,
        ..GOOD
    };
    for security in BOTH {
        let (address, server) = tls_peer(security, identity, pop3);
        session(&mut over(address, security, &options()).unwrap());
        server.join().unwrap().unwrap();
    }
    assert_eq!(
        certificate_error(identity, "other.test"),
        CertificateError::NameMismatch
    );
    assert_eq!(
        certificate_error(
            Identity {
                key: "other.key",
                ..identity
            },
            NAME
        ),
        CertificateError::BadSignature
    );
}

#[test]
fn a_server_that_will_not_start_tls_gets_nothing_more() {
    for answer in ["-ERR no such command\r\n", "-ERR\r\n"] {
        let (address, server) = listen(move |mut stream| {
            stream.write_all(b"+OK ready <1.2@x>\r\n").unwrap();
            assert_eq!(clear_line(&mut stream), "STLS\r\n");
            stream.write_all(answer.as_bytes()).unwrap();
            rest(&mut stream)
        });
        let error = over(address, Security::Stls, &options()).unwrap_err();
        assert!(matches!(error, Error::StlsRefused(_)), "{error:?}");
        assert_eq!(server.join().unwrap(), b"");
    }
    // A negative greeting is the end too.
    let (address, server) = listen(|mut stream| {
        stream.write_all(b"-ERR busy\r\n").unwrap();
        rest(&mut stream)
    });
    let error = over(address, Security::Stls, &options()).unwrap_err();
    assert!(matches!(error, Error::Refused(_)), "{error:?}");
    assert_eq!(server.join().unwrap(), b"");
}

#[test]
fn clear_text_slipped_in_around_stls_is_fatal() {
    // Behind the reply to STLS, and behind the greeting.
    for (greeting, reply, expected) in [
        (
            "+OK ready\r\n",
            Some("+OK go\r\n+OK injected\r\n"),
            ProtocolError::PlaintextAfterStls,
        ),
        ("+OK ready\r\n+OK go\r\n", None, ProtocolError::Unsolicited),
    ] {
        let (address, server) = listen(move |mut stream| {
            stream.write_all(greeting.as_bytes()).unwrap();
            if let Some(reply) = reply {
                assert_eq!(clear_line(&mut stream), "STLS\r\n");
                stream.write_all(reply.as_bytes()).unwrap();
            }
            rest(&mut stream)
        });
        let error = over(address, Security::Stls, &options()).unwrap_err();
        assert!(
            matches!(error, Error::Protocol(e) if e == expected),
            "{error:?}"
        );
        assert_eq!(server.join().unwrap(), b"", "no handshake was begun");
    }

    // Sent on its own once the handshake has begun, it is not TLS.
    let (address, server) = listen(|mut stream| {
        offer_stls(&mut stream);
        let mut hello = [0u8; 5];
        stream.read_exact(&mut hello).unwrap();
        stream.write_all(b"+OK injected\r\n").unwrap();
        rest(&mut stream)
    });
    let error = over(address, Security::Stls, &options()).unwrap_err();
    assert!(matches!(error, Error::Tls(_)), "{error:?}");
    server.join().unwrap();
}

#[test]
fn a_server_in_clear_text_is_not_an_implicit_tls_server() {
    let (address, server) = listen(|mut stream| {
        stream.write_all(b"+OK ready\r\n").unwrap();
        rest(&mut stream)
    });
    let error = over(address, Security::Implicit, &options()).unwrap_err();
    assert!(matches!(error, Error::Tls(_)), "{error:?}");
    server.join().unwrap();
}

#[test]
fn a_silent_server_is_given_up_on_before_the_session() {
    let mut options = options();
    options.handshake_timeout = Duration::from_millis(300);
    for (security, greeting) in [
        (Security::Implicit, ""),
        (Security::Stls, ""),
        // Greets, answers STLS, and never handshakes.
        (Security::Stls, "+OK ready\r\n"),
    ] {
        let (address, server) = listen(move |mut stream| {
            if !greeting.is_empty() {
                offer_stls(&mut stream);
            }
            rest(&mut stream)
        });
        let started = Instant::now();
        let error = over(address, security, &options).unwrap_err();
        assert!(matches!(error, Error::Timeout), "{error:?}");
        assert!(started.elapsed() < Duration::from_secs(10));
        server.join().unwrap();
    }

    // No greeting inside TLS either.
    let (address, server) =
        listen(|stream| Peer::accept(stream, GOOD).map(|mut peer| peer.drain()));
    let mut bounded = self::options();
    bounded.handshake_timeout = Duration::from_secs(2);
    let error = over(address, Security::Implicit, &bounded).unwrap_err();
    assert!(matches!(error, Error::Timeout), "{error:?}");
    server.join().unwrap().unwrap();
}

/// A connection to a peer that answers the first command with `script`.
fn answering(
    options: &Options,
    script: impl FnOnce(&mut Peer) + Send + 'static,
) -> (Connection, JoinHandle<Result<(), Vec<u8>>>) {
    let (address, server) = tls_peer(Security::Implicit, GOOD, |peer| {
        peer.line().unwrap();
        script(peer);
    });
    (over(address, Security::Implicit, options).unwrap(), server)
}

/// Read events until one is an error.
fn failure(connection: &mut Connection) -> Error {
    loop {
        match connection.next_event() {
            Ok(_) => {}
            Err(e) => return e,
        }
    }
}

/// Send `CAPA`, which is allowed before login, and give what goes wrong.
fn capa_failure(options: &Options, script: impl FnOnce(&mut Peer) + Send + 'static) -> Error {
    let (mut connection, server) = answering(options, script);
    connection.send(Command::Capa).unwrap();
    let error = failure(&mut connection);
    // The connection is over.
    assert_eq!(connection.state(), State::Failed);
    assert!(matches!(connection.next_event(), Err(Error::Closed)));
    assert!(matches!(connection.send(Command::Capa), Err(Error::Closed)));
    assert!(matches!(connection.quit(), Err(Error::Closed)));
    server.join().unwrap().unwrap();
    error
}

/// What the server does while the client owes it a command.
#[derive(Debug, Clone, Copy)]
enum Idle {
    /// A line in the same record as the answer before it, or later on its own.
    WithTheAnswer(&'static str),
    Later(&'static str),
    CloseNotify,
    Close,
}

/// Answer `CAPA`, then misbehave while idle. Gives the connection once that has happened, and what the server heard
/// after it.
fn idled(idle: Idle) -> (Connection, JoinHandle<Result<Vec<u8>, Vec<u8>>>) {
    let (done, wait) = mpsc::channel();
    let (mut connection, server) = {
        let (address, server) = tls_peer(Security::Implicit, GOOD, move |peer| {
            peer.line().unwrap();
            peer.heard.clear();
            match idle {
                Idle::WithTheAnswer(line) => {
                    peer.say(format!("+OK\r\n.\r\n{line}").as_bytes());
                }
                _ => {
                    peer.say(b"+OK\r\n.\r\n");
                }
            }
            // Not before the client has read the answer, so that what follows is not read with it.
            wait.recv().unwrap();
            match idle {
                Idle::Later(line) => {
                    peer.say(line.as_bytes());
                }
                Idle::CloseNotify => peer.close_notify(),
                Idle::Close => peer.stream.shutdown(std::net::Shutdown::Write).unwrap(),
                Idle::WithTheAnswer(_) => {}
            }
            done_marker(peer)
        });
        (
            over(address, Security::Implicit, &options()).unwrap(),
            server,
        )
    };
    connection.send(Command::Capa).unwrap();
    assert!(matches!(
        connection.next_event().unwrap(),
        Event::Capabilities(_)
    ));
    done.send(()).unwrap();
    // Time for the loopback to deliver it.
    thread::sleep(Duration::from_millis(300));
    (connection, server)
}

fn done_marker(peer: &mut Peer) -> Vec<u8> {
    peer.drain();
    std::mem::take(&mut peer.heard)
}

#[test]
fn what_a_server_says_while_idle_answers_nothing() {
    let unsolicited = |error: &Error| matches!(error, Error::Protocol(ProtocolError::Unsolicited));
    for idle in [
        Idle::Later("-ERR idle too long\r\n"),
        Idle::Later("+OK\r\n"),
        Idle::Later("+O"),
        Idle::WithTheAnswer("-ERR idle too long\r\n"),
        Idle::WithTheAnswer("+O"),
    ] {
        for quit in [false, true] {
            let (mut connection, server) = idled(idle);
            let result = if quit {
                connection.quit()
            } else {
                connection.send(Command::Capa)
            };
            let error = result.expect_err("an answer nobody asked for");
            assert!(unsolicited(&error), "{idle:?} {quit}: {error:?}");
            assert_eq!(connection.state(), State::Failed);
            assert!(matches!(connection.next_event(), Err(Error::Closed)));
            assert_eq!(server.join().unwrap().unwrap(), b"", "{idle:?}: sent");
        }
    }
    // A server that has gone is found out before the command is written.
    let (mut connection, server) = idled(Idle::CloseNotify);
    let error = connection.send(Command::Capa).unwrap_err();
    assert!(matches!(error, Error::Closed), "{error:?}");
    assert_eq!(server.join().unwrap().unwrap(), b"");
    let (mut connection, server) = idled(Idle::Close);
    let error = connection.send(Command::Capa).unwrap_err();
    assert!(matches!(error, Error::Truncated), "{error:?}");
    assert_eq!(server.join().unwrap().unwrap(), b"");
}

#[test]
fn a_hostile_answer_is_bounded_in_time_and_size() {
    let mut options = options();
    options.reply_timeout = Duration::from_millis(500);
    let silent = capa_failure(&options, Peer::drain);
    assert!(matches!(silent, Error::Timeout), "{silent:?}");

    // A line at a time, each well inside the wait for an event: the wait for the answer ends it.
    options.reply_timeout = Duration::from_secs(10);
    options.response_timeout = Duration::from_millis(600);
    let started = Instant::now();
    let slow = capa_failure(&options, |peer| {
        peer.say(b"+OK\r\n");
        for n in 0..200 {
            if !peer.say(format!("X{n}\r\n").as_bytes()) {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
    });
    assert!(matches!(slow, Error::Timeout), "{slow:?}");
    assert!(started.elapsed() < Duration::from_secs(5));

    let long = capa_failure(&self::options(), |peer| {
        peer.say(&[b'x'; 600]);
        peer.drain();
    });
    assert!(
        matches!(
            long,
            Error::Protocol(ProtocolError::Line(LineError::TooLong { .. }))
        ),
        "{long:?}"
    );

    let mut few = self::options();
    few.limits.capabilities = 2;
    let many = capa_failure(&few, |peer| {
        peer.say(b"+OK\r\nA\r\nB\r\nC\r\n.\r\n");
        peer.drain();
    });
    assert!(
        matches!(many, Error::Protocol(ProtocolError::TooMany)),
        "{many:?}"
    );
}

#[test]
fn a_message_over_the_limit_ends_the_connection() {
    let mut options = options();
    options.max_message = 64;
    let (address, server) = tls_peer(Security::Implicit, GOOD, |peer| {
        peer.line().unwrap();
        peer.say(b"+OK\r\n");
        peer.line().unwrap();
        peer.say(b"+OK\r\n");
        peer.line().unwrap();
        peer.say(b"+OK\r\n");
        for _ in 0..10 {
            peer.say(b"0123456789012345\r\n");
        }
        peer.say(b".\r\n");
        peer.drain();
    });
    let mut connection = over(address, Security::Implicit, &options).unwrap();
    connection.send(Command::User("mrose".into())).unwrap();
    connection.next_event().unwrap();
    connection
        .send(Command::Pass(pop3kit_client::pop3kit::Secret::new(
            PASSWORD,
        )))
        .unwrap();
    connection.next_event().unwrap();
    connection.send(Command::Retr(1)).unwrap();
    let mut got = 0;
    let error = loop {
        match connection.next_event() {
            Ok(Event::MessageData(line)) => got += line.len(),
            Ok(_) => {}
            Err(e) => break e,
        }
    };
    assert!(matches!(error, Error::MessageTooLarge), "{error:?}");
    assert!(got <= 64, "{got}");
    server.join().unwrap().unwrap();
}

#[test]
fn an_answer_cut_off_is_an_error() {
    // With the TCP connection, and with a close_notify.
    let cut = capa_failure(&options(), |peer| {
        peer.say(b"+OK\r\nTOP\r\n");
    });
    assert!(matches!(cut, Error::Truncated), "{cut:?}");
    let closed = capa_failure(&options(), |peer| {
        peer.say(b"+OK\r\nTOP\r\n");
        peer.close_notify();
        peer.drain();
    });
    assert!(
        matches!(closed, Error::Protocol(ProtocolError::Truncated)),
        "{closed:?}"
    );
}

#[test]
fn sasl_runs_inside_tls_and_no_secret_is_shown() {
    let (address, server) = tls_peer(Security::Stls, GOOD, |peer| {
        assert_eq!(peer.line().unwrap(), "AUTH PLAIN\r\n");
        peer.say(b"+ \r\n");
        let response = peer.line().unwrap();
        peer.say(b"+OK in\r\n");
        response
    });
    let mut connection = over(address, Security::Stls, &options()).unwrap();
    assert!(matches!(
        connection.next_event(),
        Err(Error::NothingOutstanding)
    ));
    connection
        .authenticate(PlainClient::new("", "mrose", PASSWORD).unwrap())
        .unwrap();
    let shown = format!("{connection:?} {:?}", options());
    assert!(!shown.contains(PASSWORD), "{shown}");
    assert!(matches!(
        connection.next_event().unwrap(),
        Event::Authenticated(_)
    ));
    assert_eq!(
        server.join().unwrap().unwrap(),
        "AG1yb3NlAHRhbiBzdGFhZg==\r\n"
    );
}

#[test]
fn trust_anchors_are_never_empty() {
    for text in ["", "not PEM at all", &read("other.key")] {
        assert!(TrustAnchors::from_pem(text).is_err(), "{text}");
    }
    assert!(matches!(
        TrustAnchors::from_der([vec![0x30, 0x00]]),
        Err(AnchorError::Empty)
    ));
    let both = format!("{}{}", read("ca.pem"), read("other-ca.pem"));
    let anchors = TrustAnchors::from_pem(&both).unwrap();
    assert_eq!((anchors.len(), anchors.skipped()), (2, 0));
}

#[test]
fn explanatory_text_between_anchors_is_passed_over() {
    // As the bundles that systems ship are written: a name above each certificate (RFC 7468 section 5.2).
    let bundle = format!(
        "# one\n{}\n# another\n{}",
        read("ca.pem"),
        read("other-ca.pem")
    );
    assert_eq!(TrustAnchors::from_pem(&bundle).unwrap().len(), 2);
}

#[test]
fn the_longest_duration_is_no_limit_rather_than_a_panic() {
    let mut options = options();
    options.handshake_timeout = Duration::MAX;
    options.reply_timeout = Duration::MAX;
    options.response_timeout = Duration::MAX;
    for security in BOTH {
        let (address, server) = tls_peer(security, GOOD, pop3);
        session(&mut over(address, security, &options).unwrap());
        server.join().unwrap().unwrap();
    }
}
