//! The server on loopback, over the delivery store's layout, tried by `pop3kit-client` and, for what a client would
//! never send, by hand. The certificates are those of `pop3kit-client`'s tests.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mxkit_core::base64;
use mxkit_host::{
    Account, DirMailStore, Flags, Folder, Identity, Listing, MailStore, Maildrop, Mechanisms,
    MessageId, ScramCredentials, ScramHash, StoreError, UsersFile, Verdict,
};
use pop3kit_client::pop3kit::{Command, Event, Secret, sasl::PlainClient};
use pop3kit_client::{Connection, Options, Security, TrustAnchors};
use pop3kit_server::{Host, Settings, StartError, StopHandle};

const PASSWORD: &str = "test-only-password";
const ALICE: &str = "alice@example.org";

static NUMBER: AtomicU64 = AtomicU64::new(0);

fn data(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../pop3kit-client/tests/data")
        .join(name)
}

/// A delivery store, a state directory and a users file of two accounts.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!(
            "pop3kit-server-{}-{}-{nanos}",
            std::process::id(),
            NUMBER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(base.join("mail")).unwrap();
        let line = |account: &str| {
            let c = ScramCredentials::derive(ScramHash::Sha256, PASSWORD, &[5; 16], 4096).unwrap();
            format!(
                "{account} SCRAM-SHA-256 4096 {} {} {}\n",
                base64::encode(c.salt()),
                base64::encode(c.stored_key()),
                base64::encode(c.server_key())
            )
        };
        fs::write(base.join("users"), line(ALICE) + &line("bob@example.org")).unwrap();
        Self(base)
    }

    fn settings(&self, extra: &str) -> Settings {
        let base = self.0.display();
        Settings::parse(&format!(
            "listen-tls 127.0.0.1:0\nlisten 127.0.0.1:0\ntls-certificate {}\ntls-key {}\n\
             users {base}/users\nstore {base}/mail\nstate {base}/state\n{extra}",
            data("leaf.pem").display(),
            data("leaf.key").display(),
        ))
        .unwrap()
    }

    fn mailbox(&self) -> PathBuf {
        self.0
            .join("mail")
            .join("example.org")
            .join("alice")
            .join("new")
    }

    /// A message as the writer of the store names it.
    fn deliver(&self, seconds: u64, content: &[u8]) -> PathBuf {
        fs::create_dir_all(self.mailbox()).unwrap();
        let path = self.mailbox().join(format!("{seconds:012}.000000000.7.0"));
        fs::write(&path, content).unwrap();
        path
    }

    fn users(&self) -> Arc<UsersFile> {
        Arc::new(UsersFile::open(self.0.join("users")).unwrap())
    }

    fn store(&self) -> DirMailStore {
        DirMailStore::open(self.0.join("mail"), self.0.join("state")).unwrap()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// A running server, stopped when dropped.
struct Running {
    tls: SocketAddr,
    stls: SocketAddr,
    stop: StopHandle,
    thread: Option<JoinHandle<()>>,
}

impl Running {
    fn start(scratch: &Scratch, extra: &str) -> Self {
        Self::with(
            scratch.settings(extra),
            scratch.users(),
            Arc::new(scratch.store()),
        )
    }

    fn with(settings: Settings, identity: Arc<dyn Identity>, store: Arc<dyn MailStore>) -> Self {
        let host = Host::bind(settings, identity, store).unwrap();
        let addresses = host.local_addrs().unwrap();
        assert!(addresses[0].1 && !addresses[1].1);
        let stop = host.stop_handle();
        Self {
            tls: addresses[0].0,
            stls: addresses[1].0,
            stop,
            thread: Some(thread::spawn(move || host.run())),
        }
    }

    fn connect(&self, security: Security) -> Connection {
        let anchors = TrustAnchors::from_pem_file(&data("ca.pem")).unwrap();
        let mut options = Options::new(anchors);
        options.handshake_timeout = Duration::from_secs(30);
        options.reply_timeout = Duration::from_secs(30);
        let port = match security {
            Security::Implicit => self.tls.port(),
            Security::Stls => self.stls.port(),
        };
        Connection::connect("127.0.0.1", port, security, &options).unwrap()
    }

    fn signed_in(&self) -> Connection {
        let mut pop = self.connect(Security::Implicit);
        assert!(matches!(
            sign_in(&mut pop, ALICE, PASSWORD),
            Event::Authenticated(_)
        ));
        pop
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.stop.stop();
        self.thread.take().unwrap().join().unwrap();
    }
}

fn ask(pop: &mut Connection, command: Command) -> Event {
    pop.send(command).unwrap();
    pop.next_event().unwrap()
}

fn sign_in(pop: &mut Connection, name: &str, password: &str) -> Event {
    assert!(matches!(
        ask(pop, Command::User(name.into())),
        Event::Ok(..)
    ));
    ask(pop, Command::Pass(Secret::new(password)))
}

fn refused(event: Event) -> String {
    match event {
        Event::Refused(_, reply) => String::from_utf8(reply.text).unwrap(),
        other => panic!("{other:?}"),
    }
}

fn uids(pop: &mut Connection) -> Vec<String> {
    match ask(pop, Command::Uidl(None)) {
        Event::UidListings(list) => list.into_iter().map(|l| l.uid).collect(),
        other => panic!("{other:?}"),
    }
}

fn count(pop: &mut Connection) -> u64 {
    match ask(pop, Command::Stat) {
        Event::Stat(stat) => stat.messages,
        other => panic!("{other:?}"),
    }
}

/// The message of an answer to `RETR` or `TOP` already sent.
fn message(pop: &mut Connection) -> Result<Vec<u8>, String> {
    let mut content = Vec::new();
    loop {
        match pop.next_event().unwrap() {
            Event::MessageStart(_) => {}
            Event::MessageData(line) => content.extend(line),
            Event::MessageEnd => return Ok(content),
            other => return Err(refused(other)),
        }
    }
}

fn retr(pop: &mut Connection, number: u32) -> Result<Vec<u8>, String> {
    pop.send(Command::Retr(number)).unwrap();
    message(pop)
}

/// A clear-text connection, by hand.
struct Raw(BufReader<TcpStream>);

impl Raw {
    fn connect(address: SocketAddr) -> Self {
        let stream = TcpStream::connect(address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        Self(BufReader::new(stream))
    }

    fn line(&mut self) -> String {
        let mut line = String::new();
        self.0.read_line(&mut line).unwrap();
        line
    }

    fn send(&mut self, data: &[u8]) {
        self.0.get_mut().write_all(data).unwrap();
    }

    fn say(&mut self, command: &str) -> String {
        self.send(format!("{command}\r\n").as_bytes());
        self.line()
    }

    /// Everything until the server closes. A reset is a close too.
    fn rest(&mut self) -> String {
        let mut out = Vec::new();
        if let Err(e) = self.0.read_to_end(&mut out) {
            assert_eq!(e.kind(), std::io::ErrorKind::ConnectionReset, "{e}");
        }
        String::from_utf8(out).unwrap()
    }

    fn sign_in(&mut self) {
        assert!(self.line().starts_with("+OK"));
        assert!(self.say(&format!("USER {ALICE}")).starts_with("+OK"));
        assert!(self.say(&format!("PASS {PASSWORD}")).starts_with("+OK"));
    }
}

const ONE: &[u8] = b"Subject: one\r\n\r\n.dot\r\n..two dots\r\nlast\r\n";
const TWO: &[u8] = b"Subject: two\r\n\r\nbody\r\n";

#[test]
fn delivered_mail_is_read_and_deleted() {
    let scratch = Scratch::new();
    let first = scratch.deliver(1, ONE);
    let second = scratch.deliver(2, TWO);
    let server = Running::start(&scratch, "");
    let mut pop = server.signed_in();
    match ask(&mut pop, Command::Stat) {
        Event::Stat(stat) => {
            assert_eq!(stat.messages, 2);
            assert_eq!(stat.octets, (ONE.len() + TWO.len()) as u64);
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(retr(&mut pop, 1).unwrap(), ONE);
    assert_eq!(retr(&mut pop, 2).unwrap(), TWO);
    pop.send(Command::Top {
        message: 1,
        lines: 1,
    })
    .unwrap();
    assert_eq!(message(&mut pop).unwrap(), b"Subject: one\r\n\r\n.dot\r\n");
    assert!(matches!(ask(&mut pop, Command::Dele(1)), Event::Ok(..)));
    // Nothing is removed before the update state.
    assert!(first.exists());
    pop.quit().unwrap();
    assert!(!first.exists());
    assert_eq!(fs::read(&second).unwrap(), TWO);
    let mut pop = server.signed_in();
    assert_eq!(count(&mut pop), 1);
}

#[test]
fn stls_protects_the_sign_in() {
    let scratch = Scratch::new();
    scratch.deliver(1, TWO);
    let server = Running::start(&scratch, "");
    let mut pop = server.connect(Security::Stls);
    assert!(matches!(
        sign_in(&mut pop, ALICE, PASSWORD),
        Event::Authenticated(_)
    ));
    assert_eq!(retr(&mut pop, 1).unwrap(), TWO);
    pop.quit().unwrap();

    let mut raw = Raw::connect(server.stls);
    raw.line();
    assert!(raw.say(&format!("USER {ALICE}")).starts_with("-ERR"));
    assert!(raw.say("AUTH PLAIN").starts_with("-ERR"));
}

#[test]
fn what_is_piped_behind_stls_is_never_run() {
    let scratch = Scratch::new();
    let server = Running::start(&scratch, "allow-cleartext-auth on\n");
    let mut raw = Raw::connect(server.stls);
    raw.line();
    raw.send(format!("STLS\r\nUSER {ALICE}\r\nPASS {PASSWORD}\r\n").as_bytes());
    // Neither the handshake nor the sign-in is begun.
    assert_eq!(raw.rest(), "");
}

/// `STLS` is not answered while anything is buffered behind it (RFC 2595 section 4): the command is refused by ending the
/// connection, and nothing after it is read as a command or as TLS.
#[test]
fn a_command_in_the_same_write_as_stls_ends_the_session() {
    let scratch = Scratch::new();
    let server = Running::start(&scratch, "");
    let mut raw = Raw::connect(server.stls);
    raw.line();
    raw.send(b"STLS\r\nCAPA\r\n");
    // Neither the `+OK` of STLS nor the capability list is sent.
    assert_eq!(raw.rest(), "");
}

#[test]
fn a_password_outside_tls_needs_the_setting() {
    let scratch = Scratch::new();
    scratch.deliver(1, TWO);
    {
        let server = Running::start(&scratch, "");
        let mut raw = Raw::connect(server.stls);
        raw.line();
        assert!(raw.say(&format!("USER {ALICE}")).starts_with("-ERR"));
    }
    let server = Running::start(&scratch, "allow-cleartext-auth on\n");
    let mut raw = Raw::connect(server.stls);
    raw.sign_in();
    assert!(raw.say("STAT").starts_with("+OK 1 "));
}

/// The setting is taken only when every clear-text listener is loopback, by the configuration and again at bind.
#[test]
fn cleartext_passwords_are_only_for_loopback() {
    let base = "tls-certificate c\ntls-key k\nusers u\nstore s\nstate t\n";
    for listen in ["0.0.0.0:110", "[::]:110", "192.0.2.1:110"] {
        let text = format!("{base}allow-cleartext-auth on\nlisten {listen}\n");
        assert_eq!(Settings::parse(&text).unwrap_err().line, 0, "{listen}");
        assert!(Settings::parse(&format!("{base}listen {listen}\n")).is_ok());
    }
    for listen in ["127.0.0.1:110", "[::1]:110", "[::ffff:127.0.0.1]:110"] {
        let text = format!("{base}allow-cleartext-auth on\nlisten {listen}\n");
        assert!(Settings::parse(&text).is_ok(), "{listen}");
    }
    let scratch = Scratch::new();
    let mut settings = scratch.settings("allow-cleartext-auth on\n");
    settings.listen = vec!["0.0.0.0:0".parse().unwrap()];
    assert!(matches!(
        Host::bind(settings, scratch.users(), Arc::new(scratch.store())),
        Err(StartError::Cleartext)
    ));
}

#[test]
fn the_settings_are_read_strictly_and_listen_on_loopback_by_default() {
    let base = "tls-certificate c d\ntls-key k\nusers u\nstore s\nstate t\n";
    let settings = Settings::parse(&format!("# comment\n\n{base}")).unwrap();
    assert_eq!(settings.listen_tls, ["127.0.0.1:995".parse().unwrap()]);
    assert_eq!(settings.listen, []);
    assert!(!settings.allow_cleartext_auth && !settings.utf8);
    assert_eq!(settings.idle_timeout, Duration::from_secs(600));
    assert_eq!(settings.tls_certificate, Path::new("c d"));
    for bad in [
        "unknown 1",
        "users other",
        "listen nowhere",
        "max-connections 0",
        "idle-timeout forever",
        "utf8 yes",
        "max-messages 200001",
        "store",
    ] {
        let error = Settings::parse(&format!("{base}{bad}\n")).unwrap_err();
        assert_eq!(error.line, 6, "{bad}: {error}");
        assert!(!error.to_string().contains("nowhere"));
    }
    let twice = "listen 127.0.0.1:110\nlisten 127.0.0.1:110\n";
    assert_eq!(
        Settings::parse(&format!("{base}{twice}")).unwrap_err().line,
        7
    );
    for key in ["tls-certificate", "tls-key", "users", "store", "state"] {
        let without = base
            .lines()
            .filter(|l| !l.starts_with(&format!("{key} ")))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(Settings::parse(&without).is_err(), "{key}");
    }
}

#[test]
fn one_session_at_a_time_holds_the_maildrop_and_only_quit_removes() {
    let scratch = Scratch::new();
    let file = scratch.deliver(1, TWO);
    let server = Running::start(&scratch, "");
    let mut first = server.signed_in();
    assert!(matches!(ask(&mut first, Command::Dele(1)), Event::Ok(..)));
    let mut second = server.connect(Security::Implicit);
    assert!(refused(sign_in(&mut second, ALICE, PASSWORD)).starts_with("[IN-USE]"));
    // Gone without QUIT: the lock is given up and the message is still there.
    drop(first);
    let start = Instant::now();
    loop {
        match sign_in(&mut second, ALICE, PASSWORD) {
            Event::Authenticated(_) => break,
            other => assert!(refused(other).starts_with("[IN-USE]")),
        }
        assert!(start.elapsed() < Duration::from_secs(20));
        thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(count(&mut second), 1);
    assert!(file.exists());
}

#[test]
fn unique_ids_last_across_restarts_and_are_not_reused() {
    let scratch = Scratch::new();
    scratch.deliver(1, ONE);
    scratch.deliver(2, TWO);
    let before = {
        let server = Running::start(&scratch, "");
        let mut pop = server.signed_in();
        uids(&mut pop)
    };
    assert_eq!(before.len(), 2);
    assert_ne!(before[0], before[1]);
    {
        let server = Running::start(&scratch, "");
        let mut pop = server.signed_in();
        assert_eq!(uids(&mut pop), before);
        assert!(matches!(ask(&mut pop, Command::Dele(2)), Event::Ok(..)));
        pop.quit().unwrap();
    }
    // A new message, even under the name of the one removed, gets an identifier of its own.
    scratch.deliver(2, TWO);
    let server = Running::start(&scratch, "");
    let mut pop = server.signed_in();
    let after = uids(&mut pop);
    assert_eq!(after[0], before[0]);
    assert!(!before.contains(&after[1]), "{before:?} {after:?}");
}

#[test]
fn what_cannot_be_sent_is_refused_and_can_be_deleted() {
    let scratch = Scratch::new();
    let bare = scratch.deliver(1, b"Subject: x\r\n\r\na\nb\r\n");
    scratch.deliver(2, b"Subject: x\r\n\r\nno end");
    scratch.deliver(3, TWO);
    let server = Running::start(&scratch, "");
    let mut pop = server.signed_in();
    for number in [1, 2] {
        assert!(
            retr(&mut pop, number)
                .unwrap_err()
                .starts_with("[SYS/PERM]")
        );
    }
    assert_eq!(retr(&mut pop, 3).unwrap(), TWO);
    // Gone from the store behind the server's back.
    fs::remove_file(scratch.mailbox().join("000000000003.000000000.7.0")).unwrap();
    assert_eq!(retr(&mut pop, 3).unwrap_err(), "no such message");
    assert!(matches!(ask(&mut pop, Command::Dele(1)), Event::Ok(..)));
    pop.quit().unwrap();
    assert!(!bare.exists());
}

#[test]
fn eight_bit_mail_is_sent_as_it_is_unless_utf8_is_offered() {
    let scratch = Scratch::new();
    let text = "Subject: x\r\n\r\ncaf\u{e9}\r\n".as_bytes();
    scratch.deliver(1, text);
    {
        let server = Running::start(&scratch, "");
        let mut pop = server.signed_in();
        assert_eq!(retr(&mut pop, 1).unwrap(), text);
    }
    let server = Running::start(&scratch, "utf8 on\n");
    let mut pop = server.signed_in();
    assert!(retr(&mut pop, 1).unwrap_err().starts_with("[UTF8]"));
    pop.quit().unwrap();
    let mut pop = server.connect(Security::Implicit);
    assert!(matches!(ask(&mut pop, Command::Utf8), Event::Ok(..)));
    assert!(matches!(
        sign_in(&mut pop, ALICE, PASSWORD),
        Event::Authenticated(_)
    ));
    assert_eq!(retr(&mut pop, 1).unwrap(), text);
}

#[test]
fn auth_plain_signs_in_as_oneself_only() {
    let scratch = Scratch::new();
    let server = Running::start(&scratch, "allow-cleartext-auth on\n");
    let mut pop = server.connect(Security::Implicit);
    pop.authenticate(PlainClient::new("", ALICE, PASSWORD).unwrap())
        .unwrap();
    assert!(matches!(pop.next_event().unwrap(), Event::Authenticated(_)));
    pop.quit().unwrap();

    let plain = |text: &str| base64::encode(text.as_bytes());
    let mut raw = Raw::connect(server.stls);
    raw.line();
    let other = plain(&format!("bob@example.org\0{ALICE}\0{PASSWORD}"));
    assert!(
        raw.say(&format!("AUTH PLAIN {other}"))
            .starts_with("-ERR [AUTH]")
    );
    assert!(raw.say("AUTH PLAIN =").starts_with("-ERR [AUTH]"));
    // Without an initial response an empty challenge asks for it.
    assert_eq!(raw.say("AUTH PLAIN"), "+ \r\n");
    let own = plain(&format!("Alice@Example.org\0{ALICE}\0{PASSWORD}"));
    assert!(raw.say(&own).starts_with("+OK"));
}

/// An identity source that says how often it was asked.
struct Counted(Arc<UsersFile>, AtomicUsize);

impl Identity for Counted {
    fn mechanisms(&self) -> Mechanisms {
        self.0.mechanisms()
    }

    fn check_password(&self, username: &str, password: &[u8]) -> Verdict {
        self.1.fetch_add(1, Ordering::SeqCst);
        self.0.check_password(username, password)
    }
}

/// Failures close a connection, and slow an account at an address; they refuse no password, and the failures of one
/// account are no hindrance to another at the same address.
#[test]
fn failed_sign_ins_slow_an_account_and_close_a_connection_but_refuse_nobody() {
    let scratch = Scratch::new();
    let identity = Arc::new(Counted(scratch.users(), AtomicUsize::new(0)));
    let settings =
        scratch.settings("auth-failures 2\nauth-failures-per-window 1\nallow-cleartext-auth on\n");
    let server = Running::with(settings, identity.clone(), Arc::new(scratch.store()));
    let user = |raw: &mut Raw, name: &str, password: &str| {
        assert!(raw.say(&format!("USER {name}")).starts_with("+OK"));
        raw.say(&format!("PASS {password}"))
    };
    let mut raw = Raw::connect(server.stls);
    raw.line();
    assert!(user(&mut raw, ALICE, "wrong").starts_with("-ERR [AUTH]"));
    assert!(user(&mut raw, "nobody@example.org", "wrong").starts_with("-ERR [AUTH]"));
    // The connection is closed after the second.
    assert_eq!(raw.rest(), "");

    // Alice has failed once, which is her limit. Bob, at the same address, signs in with his password.
    let mut bob = Raw::connect(server.stls);
    bob.line();
    assert!(user(&mut bob, "bob@example.org", PASSWORD).starts_with("+OK"));
    assert!(bob.say("QUIT").starts_with("+OK"));

    let mut raw = Raw::connect(server.stls);
    raw.line();
    // Another wrong password: the same one again would be a repeat, which is not counted.
    assert!(user(&mut raw, ALICE, "wrong-again").starts_with("-ERR [AUTH]"));
    // Now alice is made to wait, and the right password is looked at all the same.
    let start = Instant::now();
    assert!(user(&mut raw, ALICE, PASSWORD).starts_with("+OK"));
    assert!(start.elapsed() >= Duration::from_millis(900));
    assert_eq!(identity.1.load(Ordering::SeqCst), 5);
}

/// The wait the server imposes is not taken out of the time to sign in: four wrong passwords make the fifth wait,
/// and the right one is looked at though the whole takes longer than the login timeout.
#[test]
fn a_correct_password_is_not_lost_to_the_login_timeout_for_a_throttle() {
    let scratch = Scratch::new();
    // The greatest wait is half the login timeout, 2 s. Waits of 0, 0, 1, 2 and 2 s add up to 5 s.
    let server = Running::start(
        &scratch,
        "login-timeout 4\nauth-failures 5\nauth-failures-per-window 1\nallow-cleartext-auth on\n",
    );
    let mut raw = Raw::connect(server.stls);
    raw.line();
    let start = Instant::now();
    for n in 0..4 {
        assert!(raw.say(&format!("USER {ALICE}")).starts_with("+OK"));
        // Each is another guess: the same one over again would not be slowed.
        assert!(
            raw.say(&format!("PASS wrong{n}"))
                .starts_with("-ERR [AUTH]")
        );
    }
    assert!(raw.say(&format!("USER {ALICE}")).starts_with("+OK"));
    assert!(raw.say(&format!("PASS {PASSWORD}")).starts_with("+OK"));
    assert!(start.elapsed() > Duration::from_secs(4));
}

/// Many connections guessing at one account from one address are queued behind each other, not turned away: every
/// guess is answered by looking at the password, and the right one is accepted after the wait, which is within the
/// cap.
#[test]
fn many_connections_guessing_one_account_are_never_turned_away() {
    let scratch = Scratch::new();
    let identity = Arc::new(Counted(scratch.users(), AtomicUsize::new(0)));
    // The greatest wait is half the login timeout, 2 s.
    let settings = scratch.settings(
        "login-timeout 4\nauth-failures 5\nauth-failures-per-window 1\nallow-cleartext-auth on\n",
    );
    let server = Running::with(settings, identity.clone(), Arc::new(scratch.store()));
    let mut all: Vec<Raw> = (0..6)
        .map(|_| {
            let mut raw = Raw::connect(server.stls);
            raw.line();
            raw
        })
        .collect();
    // All at once, before any wait is over: the spacing of the sixth is long past the cap.
    for (n, raw) in all.iter_mut().enumerate() {
        raw.send(format!("USER {ALICE}\r\nPASS wrong{n}\r\n").as_bytes());
    }
    for raw in &mut all {
        assert!(raw.line().starts_with("+OK"));
        let answer = raw.line();
        assert!(answer.starts_with("-ERR [AUTH]"), "{answer}");
    }
    // Every password was looked at.
    assert_eq!(identity.1.load(Ordering::SeqCst), 6);
    // The right one, from a connection of its own, is looked at after a wait within the cap and is accepted.
    let mut right = Raw::connect(server.stls);
    right.line();
    let start = Instant::now();
    assert!(right.say(&format!("USER {ALICE}")).starts_with("+OK"));
    assert!(right.say(&format!("PASS {PASSWORD}")).starts_with("+OK"));
    assert!(start.elapsed() < Duration::from_secs(2) + Duration::from_secs(3));
    // Another account at the address is not held to that queue.
    let mut bob = Raw::connect(server.stls);
    bob.line();
    assert!(bob.say("USER bob@example.org").starts_with("+OK"));
    assert!(bob.say(&format!("PASS {PASSWORD}")).starts_with("+OK"));
}

/// A wrong password typed again is not a new guess: it is not slowed, and does not slow the next, while different
/// wrong passwords are.
#[test]
fn a_repeated_wrong_password_is_not_slowed_and_different_ones_are() {
    let scratch = Scratch::new();
    let server = Running::start(
        &scratch,
        "auth-failures 100\nauth-failures-per-window 1\nallow-cleartext-auth on\n",
    );
    let mut raw = Raw::connect(server.stls);
    raw.line();
    let wrong = |raw: &mut Raw, name: &str, password: &str| {
        assert!(raw.say(&format!("USER {name}")).starts_with("+OK"));
        assert!(
            raw.say(&format!("PASS {password}"))
                .starts_with("-ERR [AUTH]")
        );
    };
    let start = Instant::now();
    for _ in 0..5 {
        wrong(&mut raw, ALICE, "mistyped");
    }
    // Counted, five would have waited 0, 0, 1, 2 and 4 s: the bound is generous for a slow machine.
    assert!(start.elapsed() < Duration::from_millis(2500));
    // Different passwords at the same limit: 0, 0, 1 and 2 seconds.
    let start = Instant::now();
    for n in 0..4 {
        wrong(&mut raw, "bob@example.org", &format!("guess{n}"));
    }
    assert!(start.elapsed() >= Duration::from_millis(2500));
    // The queue of that account is now seconds long, and a repeat of one of its wrong passwords does not join it:
    // it is not a new guess, and waits for nothing.
    let start = Instant::now();
    for _ in 0..3 {
        wrong(&mut raw, "bob@example.org", "guess0");
    }
    assert!(start.elapsed() < Duration::from_millis(1000));
    // The mistyping user is let in at once with the right password, the failures having been one.
    let mut again = Raw::connect(server.stls);
    again.line();
    let start = Instant::now();
    assert!(again.say(&format!("USER {ALICE}")).starts_with("+OK"));
    assert!(again.say(&format!("PASS {PASSWORD}")).starts_with("+OK"));
    assert!(start.elapsed() < Duration::from_millis(2500));
}

/// A trusted network is never slowed, and the setting is read strictly.
#[test]
fn trusted_networks_are_not_slowed_and_the_setting_is_read_strictly() {
    let scratch = Scratch::new();
    let server = Running::start(
        &scratch,
        "auth-failures 10\nauth-failures-per-window 1\nallow-cleartext-auth on\n\
         trusted-networks 10.0.0.0/8, 127.0.0.0/8 ::1\n",
    );
    let mut raw = Raw::connect(server.stls);
    raw.line();
    let start = Instant::now();
    for n in 0..8 {
        assert!(raw.say(&format!("USER {ALICE}")).starts_with("+OK"));
        assert!(
            raw.say(&format!("PASS guess{n}"))
                .starts_with("-ERR [AUTH]")
        );
    }
    assert!(raw.say(&format!("USER {ALICE}")).starts_with("+OK"));
    assert!(raw.say(&format!("PASS {PASSWORD}")).starts_with("+OK"));
    // Slowed, the nine would have waited 0, 0, 1, 2, 4, 8 ... s: the bound is generous for a slow machine.
    assert!(start.elapsed() < Duration::from_secs(6));

    let base = "tls-certificate c\ntls-key k\nusers u\nstore s\nstate t\n";
    let settings = Settings::parse(&format!(
        "{base}trusted-networks 10.0.0.0/8 2001:db8::/32,::1\n"
    ))
    .unwrap();
    assert_eq!(settings.trusted_networks.len(), 3);
    assert_eq!(Settings::parse(base).unwrap().trusted_networks.len(), 0);
    for bad in [
        "trusted-networks nowhere",
        "trusted-networks 10.0.0.0/33",
        "trusted-networks 10.0.0.1/8",
        "trusted-networks 10.0.0.0/+8",
        "trusted-networks ::ffff:10.0.0.0/95",
        "trusted-networks 0.0.0.0/0",
        "trusted-networks ::/0",
        "trusted-networks 10.0.0.0/8 junk",
        "trusted-networks 2001:db8::/129",
        "trusted-networks ,",
    ] {
        let error = Settings::parse(&format!("{base}{bad}\n")).unwrap_err();
        assert_eq!(error.line, 6, "{bad}: {error}");
        assert!(!error.to_string().contains("nowhere") && !error.to_string().contains("junk"));
    }
    assert!(
        Settings::parse(&format!(
            "{base}trusted-networks 10.0.0.0/8\ntrusted-networks ::1\n"
        ))
        .is_err()
    );
}

#[test]
fn connections_are_bounded() {
    let scratch = Scratch::new();
    let server = Running::start(&scratch, "max-per-peer 2\n");
    let mut first = Raw::connect(server.stls);
    let mut second = Raw::connect(server.stls);
    assert!(first.line().starts_with("+OK"));
    assert!(second.line().starts_with("+OK"));
    let mut third = Raw::connect(server.stls);
    assert!(third.rest().starts_with("-ERR [SYS/TEMP]"));
    assert!(first.say("QUIT").starts_with("+OK"));
    assert_eq!(first.rest(), "");
    let start = Instant::now();
    while !Raw::connect(server.stls).line().starts_with("+OK") {
        assert!(start.elapsed() < Duration::from_secs(20));
        thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn an_idle_session_is_closed_without_a_word_and_removes_nothing() {
    let scratch = Scratch::new();
    let file = scratch.deliver(1, TWO);
    let server = Running::start(&scratch, "idle-timeout 1\nallow-cleartext-auth on\n");
    let mut raw = Raw::connect(server.stls);
    raw.sign_in();
    assert!(raw.say("DELE 1").starts_with("+OK"));
    let start = Instant::now();
    assert_eq!(raw.rest(), "");
    assert!(start.elapsed() >= Duration::from_millis(900));
    assert!(file.exists());
}

#[test]
fn a_client_that_does_not_sign_in_is_closed_however_busy() {
    let scratch = Scratch::new();
    let server = Running::start(&scratch, "login-timeout 1\n");
    let mut raw = Raw::connect(server.stls);
    raw.line();
    let start = Instant::now();
    // A command every 100 ms keeps the idle timer from running out.
    loop {
        thread::sleep(Duration::from_millis(100));
        if raw.0.get_mut().write_all(b"CAPA\r\n").is_err() {
            break;
        }
        let mut line = String::new();
        loop {
            line.clear();
            if raw.0.read_line(&mut line).unwrap_or(0) == 0 || line == ".\r\n" {
                break;
            }
        }
        if line.is_empty() {
            break;
        }
        assert!(start.elapsed() < Duration::from_secs(20), "still open");
    }
    // The handshake of a TLS port is under the same bound.
    let mut silent = Raw::connect(server.tls);
    assert_eq!(silent.rest(), "");
}

#[test]
fn an_over_long_line_ends_the_connection() {
    let scratch = Scratch::new();
    let server = Running::start(&scratch, "");
    let mut raw = Raw::connect(server.stls);
    raw.line();
    raw.send(&[b'a'; 300]);
    assert!(raw.line().starts_with("-ERR"));
    assert_eq!(raw.rest(), "");
}

#[test]
fn pipelined_answers_past_the_output_bound_all_arrive() {
    let scratch = Scratch::new();
    let big = [
        &b"Subject: big\r\n\r\n"[..],
        &b".0123456789\r\n".repeat(1000),
    ]
    .concat();
    scratch.deliver(1, &big);
    let server = Running::start(&scratch, "");
    let mut pop = server.signed_in();
    assert!(matches!(
        ask(&mut pop, Command::Capa),
        Event::Capabilities(_)
    ));
    for _ in 0..30 {
        pop.send(Command::Retr(1)).unwrap();
        pop.send(Command::Noop).unwrap();
    }
    for _ in 0..30 {
        assert_eq!(message(&mut pop).unwrap(), big);
        assert!(matches!(pop.next_event().unwrap(), Event::Ok(..)));
    }
}

/// A store that says how much of its messages has been read.
struct Metered(DirMailStore, Arc<AtomicUsize>);

struct Meter(Box<dyn Read + Send>, Arc<AtomicUsize>);

impl Read for Meter {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let n = self.0.read(buffer)?;
        self.1.fetch_add(n, Ordering::SeqCst);
        Ok(n)
    }
}

impl MailStore for Metered {
    fn folders(&self, a: &Account) -> Result<Vec<Folder>, StoreError> {
        self.0.folders(a)
    }
    fn create_folder(&self, a: &Account, f: &Folder) -> Result<(), StoreError> {
        self.0.create_folder(a, f)
    }
    fn remove_folder(&self, a: &Account, f: &Folder) -> Result<(), StoreError> {
        self.0.remove_folder(a, f)
    }
    fn list(&self, a: &Account, f: &Folder) -> Result<Listing, StoreError> {
        self.0.list(a, f)
    }
    fn open(&self, a: &Account, id: MessageId) -> Result<Box<dyn Read + Send>, StoreError> {
        Ok(Box::new(Meter(self.0.open(a, id)?, Arc::clone(&self.1))))
    }
    fn update_flags(
        &self,
        a: &Account,
        id: MessageId,
        add: Flags,
        remove: Flags,
    ) -> Result<Flags, StoreError> {
        self.0.update_flags(a, id, add, remove)
    }
    fn move_to(&self, a: &Account, id: MessageId, f: &Folder) -> Result<u32, StoreError> {
        self.0.move_to(a, id, f)
    }
    fn remove(&self, a: &Account, id: MessageId) -> Result<(), StoreError> {
        self.0.remove(a, id)
    }
    fn lock_maildrop(&self, a: &Account) -> Result<Box<dyn Maildrop>, StoreError> {
        self.0.lock_maildrop(a)
    }
}

/// A store whose maildrop counts how it is asked to remove: (calls of `remove`, calls of `remove_many`, ids in them).
struct Batched(DirMailStore, Arc<[AtomicUsize; 3]>);

struct BatchedDrop(Box<dyn Maildrop>, Arc<[AtomicUsize; 3]>);

impl Maildrop for BatchedDrop {
    fn remove(&mut self, id: MessageId) -> Result<(), StoreError> {
        self.1[0].fetch_add(1, Ordering::SeqCst);
        self.0.remove(id)
    }
    fn remove_many(&mut self, ids: &[MessageId]) -> Result<(), StoreError> {
        self.1[1].fetch_add(1, Ordering::SeqCst);
        self.1[2].fetch_add(ids.len(), Ordering::SeqCst);
        self.0.remove_many(ids)
    }
}

impl MailStore for Batched {
    fn folders(&self, a: &Account) -> Result<Vec<Folder>, StoreError> {
        self.0.folders(a)
    }
    fn create_folder(&self, a: &Account, f: &Folder) -> Result<(), StoreError> {
        self.0.create_folder(a, f)
    }
    fn remove_folder(&self, a: &Account, f: &Folder) -> Result<(), StoreError> {
        self.0.remove_folder(a, f)
    }
    fn list(&self, a: &Account, f: &Folder) -> Result<Listing, StoreError> {
        self.0.list(a, f)
    }
    fn open(&self, a: &Account, id: MessageId) -> Result<Box<dyn Read + Send>, StoreError> {
        self.0.open(a, id)
    }
    fn update_flags(
        &self,
        a: &Account,
        id: MessageId,
        add: Flags,
        remove: Flags,
    ) -> Result<Flags, StoreError> {
        self.0.update_flags(a, id, add, remove)
    }
    fn move_to(&self, a: &Account, id: MessageId, f: &Folder) -> Result<u32, StoreError> {
        self.0.move_to(a, id, f)
    }
    fn remove(&self, a: &Account, id: MessageId) -> Result<(), StoreError> {
        self.0.remove(a, id)
    }
    fn lock_maildrop(&self, a: &Account) -> Result<Box<dyn Maildrop>, StoreError> {
        Ok(Box::new(BatchedDrop(
            self.0.lock_maildrop(a)?,
            Arc::clone(&self.1),
        )))
    }
}

/// QUIT hands every deleted message to the store in one call, so that the store pays for its records once.
#[test]
fn quit_removes_all_the_deleted_messages_in_one_call() {
    let scratch = Scratch::new();
    let files: Vec<PathBuf> = (1..=12)
        .map(|n| scratch.deliver(n, format!("Subject: {n}\r\n\r\nbody\r\n").as_bytes()))
        .collect();
    let counts = Arc::new([const { AtomicUsize::new(0) }; 3]);
    let store = Arc::new(Batched(scratch.store(), Arc::clone(&counts)));
    let settings = scratch.settings("allow-cleartext-auth on\n");
    let server = Running::with(settings, scratch.users(), store);
    let mut pop = server.signed_in();
    for number in 1..=10 {
        assert!(matches!(
            ask(&mut pop, Command::Dele(number)),
            Event::Ok(..)
        ));
    }
    pop.quit().unwrap();
    assert!(files[..10].iter().all(|file| !file.exists()));
    assert!(files[10..].iter().all(|file| file.exists()));
    assert_eq!(counts[0].load(Ordering::SeqCst), 0, "remove was called");
    assert_eq!(counts[1].load(Ordering::SeqCst), 1);
    assert_eq!(counts[2].load(Ordering::SeqCst), 10);
}

/// A client that stops reading stops the message being read from the store.
#[test]
fn a_large_message_is_read_as_it_is_sent() {
    let scratch = Scratch::new();
    let line = [&[b'x'; 998][..], b"\r\n"].concat();
    let large = line.repeat(48 * 1024);
    scratch.deliver(1, &large);
    let read = Arc::new(AtomicUsize::new(0));
    let store = Arc::new(Metered(scratch.store(), Arc::clone(&read)));
    let settings = scratch.settings("allow-cleartext-auth on\n");
    let server = Running::with(settings, scratch.users(), store);
    let mut raw = Raw::connect(server.stls);
    raw.sign_in();
    assert!(raw.say("RETR 1").starts_with("+OK"));
    // Time for a server that did not wait for its client to have read it all.
    thread::sleep(Duration::from_secs(3));
    // Once through to see that it can be sent, then what the socket has room for.
    let so_far = read.load(Ordering::SeqCst);
    assert!(so_far >= large.len(), "{so_far}");
    assert!(so_far < large.len() + large.len() / 2, "{so_far}");
    let mut rest = vec![0; large.len() + 3];
    raw.0.read_exact(&mut rest).unwrap();
    assert_eq!(&rest[..large.len()], &large[..]);
    assert_eq!(&rest[large.len()..], b".\r\n");
}

/// The lines of a multi-line answer as sent, up to the line that is only a dot, which is included.
fn multiline(raw: &mut Raw) -> String {
    let mut all = String::new();
    loop {
        let line = raw.line();
        assert!(!line.is_empty(), "the connection ended: {all:?}");
        all.push_str(&line);
        if line == ".\r\n" {
            return all;
        }
    }
}

/// `TOP` of `message` with `lines`: the whole answer, or the `-ERR` line.
fn top(raw: &mut Raw, lines: u32) -> String {
    let first = raw.say(&format!("TOP 1 {lines}"));
    if !first.starts_with("+OK") {
        return first;
    }
    multiline(raw)
}

/// A message and what `TOP 1 n` answers for each `n`.
type Case<'a> = (&'a [u8], &'a [(u32, &'a str)]);

/// Each case is a message and what `TOP 1 n` must answer for it, byte for byte, dot-stuffed.
#[test]
fn top_is_cut_and_stuffed_exactly() {
    let refused = "-ERR [SYS/PERM] message cannot be sent over POP3\r\n";
    let cases: [Case; 6] = [
        // A body line that is only a dot, one that starts with one, and a longer body than is asked for.
        (
            b"S: x\r\n\r\n.\r\n..\r\n.a\r\nlast\r\n",
            &[
                (0, "S: x\r\n\r\n.\r\n"),
                (1, "S: x\r\n\r\n..\r\n.\r\n"),
                (2, "S: x\r\n\r\n..\r\n...\r\n.\r\n"),
                (3, "S: x\r\n\r\n..\r\n...\r\n..a\r\n.\r\n"),
                (4, "S: x\r\n\r\n..\r\n...\r\n..a\r\nlast\r\n.\r\n"),
                (400, "S: x\r\n\r\n..\r\n...\r\n..a\r\nlast\r\n.\r\n"),
                (u32::MAX, "S: x\r\n\r\n..\r\n...\r\n..a\r\nlast\r\n.\r\n"),
            ],
        ),
        // A header line that is only a dot is stuffed too.
        (b".\r\n\r\nb\r\n", &[(0, "..\r\n\r\n.\r\n")]),
        // No final CRLF: what is cut before it is sent, and what reaches it is not sent.
        (
            b"S: x\r\n\r\na\r\nb",
            &[(0, "S: x\r\n\r\n.\r\n"), (1, "S: x\r\n\r\na\r\n.\r\n")],
        ),
        (b"S: x\r\n\r\na\r\nb", &[(2, refused), (50, refused)]),
        // A bare LF in the body, and in the header.
        (
            b"S: x\r\n\r\na\r\nb\nc\r\n",
            &[(1, "S: x\r\n\r\na\r\n.\r\n"), (2, refused)],
        ),
        (b"S: x\nT: y\r\n\r\na\r\n", &[(0, refused), (1, refused)]),
    ];
    let scratch = Scratch::new();
    let server = Running::start(&scratch, "allow-cleartext-auth on\n");
    for (n, (message, answers)) in cases.iter().enumerate() {
        fs::remove_dir_all(scratch.mailbox()).ok();
        scratch.deliver(n as u64 + 1, message);
        let mut raw = Raw::connect(server.stls);
        raw.sign_in();
        for (lines, answer) in *answers {
            assert_eq!(top(&mut raw, *lines), *answer, "{message:?} TOP 1 {lines}");
        }
        assert!(raw.say("QUIT").starts_with("+OK"));
        raw.rest();
    }
}

/// A header-only message, with no blank line, is all header: `TOP` sends it whole, and an empty one sends nothing.
#[test]
fn top_of_a_message_with_no_blank_line_is_all_header() {
    let scratch = Scratch::new();
    scratch.deliver(1, b"A: b\r\nC: d\r\n");
    scratch.deliver(2, b"");
    let server = Running::start(&scratch, "allow-cleartext-auth on\n");
    let mut raw = Raw::connect(server.stls);
    raw.sign_in();
    assert_eq!(top(&mut raw, 5), "A: b\r\nC: d\r\n.\r\n");
    raw.send(b"TOP 2 5\r\n");
    assert!(raw.line().starts_with("+OK"));
    assert_eq!(multiline(&mut raw), ".\r\n");
}

/// `TOP` takes from the store what it sends and no more, however large the message and however it is asked.
#[test]
fn top_reads_from_the_store_only_what_it_sends() {
    let scratch = Scratch::new();
    let header = b"Subject: big\r\nFrom: a@example.org\r\n\r\n";
    let line = [&[b'x'; 998][..], b"\r\n"].concat();
    let mut large = header.to_vec();
    large.extend(line.repeat(4 * 1024));
    assert!(large.len() > 4_000_000);
    scratch.deliver(1, &large);
    let read = Arc::new(AtomicUsize::new(0));
    let store = Arc::new(Metered(scratch.store(), Arc::clone(&read)));
    let settings = scratch.settings("allow-cleartext-auth on\n");
    let server = Running::with(settings, scratch.users(), store);
    let mut raw = Raw::connect(server.stls);
    raw.sign_in();
    // The message is looked through to the end of what is to be sent, in reads of 8 KiB, and then sent.
    let spent = |raw: &mut Raw, command: &str, answer: &[u8], bound: usize| {
        let before = read.load(Ordering::SeqCst);
        assert!(raw.say(command).starts_with("+OK"));
        let got = multiline(raw);
        assert_eq!(got.as_bytes(), answer);
        let used = read.load(Ordering::SeqCst) - before;
        assert!(
            used <= bound,
            "{command}: {used} octets read, at most {bound}"
        );
        used
    };
    let hdr = |extra: &[u8]| [header, extra, b".\r\n"].concat();
    let slack = 8 * 1024;
    let zero = spent(&mut raw, "TOP 1 0", &hdr(b""), 2 * header.len() + slack);
    assert!(zero >= header.len(), "{zero}");
    spent(
        &mut raw,
        "TOP 1 1",
        &hdr(&line),
        2 * (header.len() + line.len()) + slack,
    );
    let ten = line.repeat(10);
    spent(
        &mut raw,
        "TOP 1 10",
        &hdr(&ten),
        2 * (header.len() + ten.len()) + slack,
    );
    // Fifty of them in one write: still the cost of fifty small ones.
    let before = read.load(Ordering::SeqCst);
    raw.send("TOP 1 0\r\n".repeat(50).as_bytes());
    for _ in 0..50 {
        assert!(raw.line().starts_with("+OK"));
        assert_eq!(multiline(&mut raw).as_bytes(), hdr(b""));
    }
    let used = read.load(Ordering::SeqCst) - before;
    assert!(used <= 50 * (2 * header.len() + slack), "{used}");
    assert!(used < large.len() / 4, "{used}");
    // RETR is not changed: all of it, once to look and once to send.
    let before = read.load(Ordering::SeqCst);
    assert!(raw.say("RETR 1").starts_with("+OK"));
    let mut everything = vec![0; large.len() + 3];
    raw.0.read_exact(&mut everything).unwrap();
    assert!(read.load(Ordering::SeqCst) - before >= large.len());
}

/// Pipeline `CAPA` and read nothing, until the server can take no more.
fn flood_without_reading(raw: &mut Raw) {
    let stream = raw.0.get_mut();
    stream
        .set_write_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let chunk = "CAPA\r\n".repeat(10_000);
    let start = Instant::now();
    // The buffers of both ends fill, or the server has given up on the client; either ends the writes.
    while stream.write(chunk.as_bytes()).is_ok() {
        assert!(start.elapsed() < Duration::from_secs(60), "never filled");
    }
}

/// A new connection that is greeted, once the one slot of an address is free.
fn wait_for_slot(address: SocketAddr) -> Raw {
    let start = Instant::now();
    loop {
        let mut raw = Raw::connect(address);
        let mut line = String::new();
        if raw.0.read_line(&mut line).is_ok() && line.starts_with("+OK") {
            return raw;
        }
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "the slot is still held"
        );
        thread::sleep(Duration::from_millis(100));
    }
}

/// The timeouts hold for a client that stops reading, which blocks the server in a write.
#[test]
fn a_client_that_reads_nothing_does_not_hold_its_slot_past_the_login_timeout() {
    let scratch = Scratch::new();
    let server = Running::start(&scratch, "login-timeout 2\nmax-per-peer 1\n");
    let mut stalled = Raw::connect(server.stls);
    flood_without_reading(&mut stalled);
    // `stalled` is still open: it is the server that let go.
    let free = wait_for_slot(server.stls);
    drop((free, stalled));
}

#[test]
fn a_signed_in_client_that_reads_nothing_does_not_hold_the_maildrop_past_the_idle_timeout() {
    let scratch = Scratch::new();
    let server = Running::start(
        &scratch,
        "idle-timeout 2\nmax-per-peer 1\nallow-cleartext-auth on\n",
    );
    let mut stalled = Raw::connect(server.stls);
    stalled.sign_in();
    flood_without_reading(&mut stalled);
    let mut free = wait_for_slot(server.stls);
    // The maildrop is free as well.
    assert!(free.say(&format!("USER {ALICE}")).starts_with("+OK"));
    assert!(free.say(&format!("PASS {PASSWORD}")).starts_with("+OK"));
    drop(stalled);
}
