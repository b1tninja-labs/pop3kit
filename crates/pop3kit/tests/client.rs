//! The client session against scripted server octets.

use mxkit_core::base64;
use pop3kit::sasl::{
    self, ClientMechanism, ExternalClient, OAuthBearerClient, PlainClient, ScramClient, ScramHash,
};
use pop3kit::{
    ApopDigest, Client, ClientConfig, Command, CommandError, Event, Limits, LineError,
    ProtocolError, SASL_SERVICE_NAME, ScanListing, Secret, SendError, State, Verb,
};

fn tls() -> ClientConfig {
    ClientConfig {
        tls_active: true,
        ..ClientConfig::default()
    }
}

fn event(client: &mut Client) -> Event {
    client.poll().unwrap().expect("an event")
}

fn feed(client: &mut Client, data: &str) -> Event {
    client.receive(data.as_bytes());
    event(client)
}

fn sent(client: &mut Client) -> String {
    String::from_utf8(client.take_output()).unwrap()
}

fn greeted(config: ClientConfig) -> Client {
    let mut client = Client::new(config);
    feed(
        &mut client,
        "+OK POP3 server ready <1896.697170952@dbc.mtview.ca.us>\r\n",
    );
    client
}

fn logged_in(config: ClientConfig) -> Client {
    let mut client = greeted(config);
    client
        .send(Command::Apop {
            name: "mrose".into(),
            digest: ApopDigest([0; 16]),
        })
        .unwrap();
    feed(
        &mut client,
        "+OK mrose's maildrop has 2 messages (320 octets)\r\n",
    );
    client.take_output().clear();
    client
}

fn capa(client: &mut Client, lines: &str) {
    client.send(Command::Capa).unwrap();
    client.take_output().clear();
    let event = feed(client, &format!("+OK\r\n{lines}.\r\n"));
    assert!(matches!(event, Event::Capabilities(_)), "{event:?}");
}

#[test]
fn rfc1939_example_session() {
    let mut client = Client::new(ClientConfig::default());
    assert_eq!(client.state(), State::Greeting);
    let greeting = feed(
        &mut client,
        "+OK POP3 server ready <1896.697170952@dbc.mtview.ca.us>\r\n",
    );
    let Event::Greeting { apop_timestamp, .. } = greeting else {
        panic!("{greeting:?}");
    };
    assert_eq!(
        apop_timestamp.as_deref(),
        Some(&b"<1896.697170952@dbc.mtview.ca.us>"[..])
    );
    assert_eq!(client.apop_timestamp(), apop_timestamp.as_deref());

    client
        .send(Command::Apop {
            name: "mrose".into(),
            digest: ApopDigest([0xc4; 16]),
        })
        .unwrap();
    assert_eq!(
        sent(&mut client),
        format!("APOP mrose {}\r\n", "c4".repeat(16))
    );
    assert!(matches!(
        feed(
            &mut client,
            "+OK mrose's maildrop has 2 messages (320 octets)\r\n"
        ),
        Event::Authenticated(_)
    ));
    assert_eq!(client.state(), State::Transaction);

    client.send(Command::Stat).unwrap();
    let Event::Stat(stat) = feed(&mut client, "+OK 2 320\r\n") else {
        panic!("not STAT");
    };
    assert_eq!((stat.messages, stat.octets), (2, 320));

    client.send(Command::List(None)).unwrap();
    assert_eq!(
        feed(
            &mut client,
            "+OK 2 messages (320 octets)\r\n1 120\r\n2 200\r\n.\r\n"
        ),
        Event::ScanListings(vec![
            ScanListing {
                number: 1,
                octets: 120
            },
            ScanListing {
                number: 2,
                octets: 200
            },
        ])
    );

    client.send(Command::List(Some(2))).unwrap();
    assert!(matches!(
        feed(&mut client, "+OK 2 200\r\n"),
        Event::ScanListing(ScanListing { octets: 200, .. })
    ));

    client.send(Command::List(Some(3))).unwrap();
    assert!(matches!(
        feed(
            &mut client,
            "-ERR no such message, only 2 messages in maildrop\r\n"
        ),
        Event::Refused(Some(Verb::List), _)
    ));

    client.send(Command::Uidl(None)).unwrap();
    let Event::UidListings(uids) = feed(
        &mut client,
        "+OK\r\n1 whqtswO00WBw418f9t5JxYwZ\r\n2 QhdPYR:00WBw1Ph7x7\r\n.\r\n",
    ) else {
        panic!("not UIDL");
    };
    assert_eq!(uids[1].uid, "QhdPYR:00WBw1Ph7x7");

    client.send(Command::Uidl(Some(2))).unwrap();
    assert!(matches!(
        feed(&mut client, "+OK 2 QhdPYR:00WBw1Ph7x7\r\n"),
        Event::UidListing(_)
    ));

    client.send(Command::Dele(1)).unwrap();
    assert!(matches!(
        feed(&mut client, "+OK message 1 deleted\r\n"),
        Event::Ok(Verb::Dele, _)
    ));

    client.send(Command::Quit).unwrap();
    assert_eq!(client.state(), State::Update);
    assert!(matches!(
        feed(
            &mut client,
            "+OK dewey POP3 server signing off (maildrop empty)\r\n"
        ),
        Event::Ok(Verb::Quit, _)
    ));
    assert_eq!(client.state(), State::Closed);
    assert_eq!(client.eof(), Ok(()));
}

/// Collect the message a RETR or TOP returns when `wire` arrives in the pieces `chunks` yields.
fn message_from<'a>(chunks: impl Iterator<Item = &'a [u8]>) -> Vec<u8> {
    let mut client = logged_in(ClientConfig::default());
    client.send(Command::Retr(1)).unwrap();
    let (mut body, mut started, mut ended) = (Vec::new(), false, false);
    for chunk in chunks {
        client.receive(chunk);
        while let Some(event) = client.poll().unwrap() {
            match event {
                Event::MessageStart(_) => started = true,
                Event::MessageData(line) => body.extend_from_slice(&line),
                Event::MessageEnd => ended = true,
                other => panic!("{other:?}"),
            }
        }
    }
    assert!(started && ended);
    body
}

const WIRE: &[u8] =
    b"+OK 120 octets\r\nSubject: dots\r\n\r\n..\r\n...two\r\n.x\r\n\r\nend\r\n.\r\n";
const BODY: &[u8] = b"Subject: dots\r\n\r\n.\r\n..two\r\nx\r\n\r\nend\r\n";

#[test]
fn retr_is_unstuffed_at_every_split() {
    for at in 0..=WIRE.len() {
        let (a, b) = WIRE.split_at(at);
        assert_eq!(message_from([a, b].into_iter()), BODY, "split at {at}");
    }
    assert_eq!(message_from(WIRE.chunks(1)), BODY);
}

#[test]
fn retr_streams_one_line_at_a_time() {
    let mut client = logged_in(ClientConfig::default());
    client.send(Command::Retr(1)).unwrap();
    assert!(matches!(
        feed(&mut client, "+OK\r\n"),
        Event::MessageStart(_)
    ));
    // Each line is handed over as soon as it is complete, long before the end.
    assert_eq!(
        feed(&mut client, "first\r\nsec"),
        Event::MessageData(b"first\r\n".to_vec())
    );
    assert_eq!(client.poll(), Ok(None));
    assert_eq!(client.send(Command::Noop), Err(SendError::Busy));
    assert_eq!(client.eof(), Err(ProtocolError::Truncated));
}

#[test]
fn top_and_data_line_limit() {
    let config = ClientConfig {
        limits: Limits {
            data_line: 16,
            ..Limits::default()
        },
        ..ClientConfig::default()
    };
    let mut client = logged_in(config);
    client
        .send(Command::Top {
            message: 1,
            lines: 10,
        })
        .unwrap();
    assert_eq!(sent(&mut client), "TOP 1 10\r\n");
    feed(&mut client, "+OK top of message follows\r\n");
    assert!(matches!(
        feed(&mut client, "12345678901234\r\n"),
        Event::MessageData(_)
    ));
    client.receive(b"123456789012345\r\n");
    assert!(matches!(client.poll(), Err(ProtocolError::Line(_))));
    assert_eq!(client.state(), State::Failed);
    assert!(client.poll().is_err());
}

#[test]
fn listing_count_is_bounded() {
    let config = ClientConfig {
        limits: Limits {
            entries: 2,
            capabilities: 1,
            ..Limits::default()
        },
        ..ClientConfig::default()
    };
    let mut client = logged_in(config);
    client.send(Command::Uidl(None)).unwrap();
    client.receive(b"+OK\r\n1 a\r\n2 b\r\n3 c\r\n.\r\n");
    assert_eq!(client.poll(), Err(ProtocolError::TooMany));

    let mut client = greeted(config);
    client.send(Command::Capa).unwrap();
    client.receive(b"+OK\r\nTOP\r\nUIDL\r\n.\r\n");
    assert_eq!(client.poll(), Err(ProtocolError::TooMany));
}

#[test]
fn commands_follow_the_state() {
    let mut client = Client::new(tls());
    assert_eq!(client.send(Command::Capa), Err(SendError::Busy));
    let mut client = greeted(tls());
    for command in [Command::Stat, Command::Retr(1), Command::Rset] {
        assert_eq!(client.send(command), Err(SendError::WrongState));
    }
    // PASS only immediately after a USER that was accepted.
    let pass = Command::Pass(Secret::new("secret"));
    assert_eq!(client.send(pass.clone()), Err(SendError::WrongState));
    client.send(Command::User("mrose".into())).unwrap();
    feed(&mut client, "-ERR sorry\r\n");
    assert_eq!(client.send(pass.clone()), Err(SendError::WrongState));
    client.send(Command::User("mrose".into())).unwrap();
    feed(&mut client, "+OK\r\n");
    client.send(Command::Capa).unwrap();
    feed(&mut client, "-ERR\r\n");
    assert_eq!(client.send(pass.clone()), Err(SendError::WrongState));
    client.send(Command::User("mrose".into())).unwrap();
    feed(&mut client, "+OK\r\n");
    client.send(pass.clone()).unwrap();
    feed(&mut client, "-ERR maildrop already locked\r\n");
    assert_eq!(client.state(), State::Authorization);
    assert_eq!(client.send(pass), Err(SendError::WrongState));
    let mut client = logged_in(tls());
    assert_eq!(client.send(Command::Stls), Err(SendError::WrongState));
    assert_eq!(
        client.send(Command::User("x".into())),
        Err(SendError::WrongState)
    );
}

#[test]
fn cleartext_passwords_are_refused_by_default() {
    let mut client = greeted(ClientConfig::default());
    for command in [
        Command::User("mrose".into()),
        Command::Auth {
            mechanism: "plain".into(),
            initial: None,
        },
        Command::Auth {
            mechanism: "LOGIN".into(),
            initial: None,
        },
        Command::Auth {
            mechanism: "xoauth2".into(),
            initial: None,
        },
    ] {
        assert_eq!(client.send(command), Err(SendError::CleartextRefused));
    }
    let token = sasl::XOAuth2Client::new("mrose", "abc").unwrap();
    assert_eq!(client.authenticate(token), Err(SendError::CleartextRefused));
    assert_eq!(client.take_output(), b"");
    let mut client = greeted(ClientConfig {
        allow_cleartext_auth: true,
        ..ClientConfig::default()
    });
    client.send(Command::User("mrose".into())).unwrap();
}

#[test]
fn stls_hands_off_and_forgets_capabilities() {
    let mut client = greeted(ClientConfig::default());
    capa(&mut client, "STLS\r\nSASL DIGEST-MD5\r\n");
    client.send(Command::Stls).unwrap();
    assert_eq!(sent(&mut client), "STLS\r\n");
    assert_eq!(
        feed(&mut client, "+OK Begin TLS negotiation\r\n"),
        Event::StartTls
    );
    assert_eq!(client.state(), State::TlsHandshake);
    assert_eq!(client.send(Command::Capa), Err(SendError::WrongState));
    client.tls_established().unwrap();
    assert!(client.tls_active());
    assert_eq!(client.capabilities(), None);
    assert_eq!(client.state(), State::Authorization);
    assert_eq!(client.send(Command::Stls), Err(SendError::WrongState));
    client.send(Command::User("mrose".into())).unwrap();
}

#[test]
fn clear_text_after_stls_is_fatal() {
    // In the same packet as the reply.
    let mut client = greeted(ClientConfig::default());
    client.send(Command::Stls).unwrap();
    client.receive(b"+OK\r\n+OK injected\r\n");
    assert_eq!(client.poll(), Err(ProtocolError::PlaintextAfterStls));
    assert_eq!(
        client.tls_established(),
        Err(ProtocolError::PlaintextAfterStls)
    );
    assert_eq!(client.state(), State::Failed);

    // A partial line later, before the handshake is reported.
    let mut client = greeted(ClientConfig::default());
    client.send(Command::Stls).unwrap();
    assert_eq!(feed(&mut client, "+OK\r\n"), Event::StartTls);
    client.receive(b"+");
    assert_eq!(
        client.tls_established(),
        Err(ProtocolError::PlaintextAfterStls)
    );

    let mut client = greeted(ClientConfig::default());
    client.send(Command::Stls).unwrap();
    assert_eq!(feed(&mut client, "+OK\r\n"), Event::StartTls);
    client.receive(b"+OK\r\n");
    assert_eq!(client.poll(), Err(ProtocolError::PlaintextAfterStls));
}

#[test]
fn utf8_is_not_followed_by_stls_and_gates_names() {
    let mut client = greeted(tls());
    let name = Command::User("jos\u{e9}".into());
    assert_eq!(
        client.send(name.clone()),
        Err(SendError::Command(CommandError::BadCharacter))
    );
    capa(&mut client, "UTF8 USER\r\n");
    client.send(name).unwrap();
    feed(&mut client, "+OK\r\n");

    let mut client = greeted(ClientConfig::default());
    client.send(Command::Utf8).unwrap();
    assert!(matches!(
        feed(&mut client, "+OK\r\n"),
        Event::Ok(Verb::Utf8, _)
    ));
    assert_eq!(client.send(Command::Stls), Err(SendError::WrongState));
}

#[test]
fn lang_listing_and_choice() {
    let mut client = greeted(tls());
    client.send(Command::Lang(None)).unwrap();
    assert_eq!(
        feed(
            &mut client,
            "+OK Language listing follows:\r\nen English\r\nde Deutsch\r\n.\r\n"
        ),
        Event::Languages(vec![b"en English".to_vec(), b"de Deutsch".to_vec()])
    );
    client.send(Command::Lang(Some("es".into()))).unwrap();
    assert!(matches!(
        feed(&mut client, "+OK es Idioma cambiado\r\n"),
        Event::Ok(Verb::Lang, _)
    ));
}

fn auth(mechanism: &str, initial: Option<&str>) -> Command {
    Command::Auth {
        mechanism: mechanism.into(),
        initial: initial.map(Secret::new),
    }
}

#[test]
fn auth_sends_the_initial_response_inline_when_sasl_is_announced() {
    let mut client = greeted(tls());
    capa(&mut client, "SASL PLAIN\r\n");
    client
        .send(auth("PLAIN", Some("dGVzdAB0ZXN0AHRlc3Q=")))
        .unwrap();
    assert_eq!(sent(&mut client), "AUTH PLAIN dGVzdAB0ZXN0AHRlc3Q=\r\n");
    assert!(matches!(
        feed(&mut client, "+OK Maildrop locked and ready\r\n"),
        Event::Authenticated(_)
    ));
    assert_eq!(client.state(), State::Transaction);
}

#[test]
fn auth_holds_the_initial_response_for_an_empty_challenge() {
    // No CAPA: RFC 5034 forbids the argument.
    let mut client = greeted(tls());
    client.send(auth("PLAIN", Some("dGVzdA=="))).unwrap();
    assert_eq!(sent(&mut client), "AUTH PLAIN\r\n");
    client.receive(b"+ \r\n");
    assert_eq!(client.poll(), Ok(None));
    assert_eq!(sent(&mut client), "dGVzdA==\r\n");
    assert!(matches!(
        feed(&mut client, "+OK\r\n"),
        Event::Authenticated(_)
    ));

    // Over 255 octets: the same, although SASL is announced. An empty response is an empty line.
    for (initial, line) in [
        ("AAAA".repeat(70), "AAAA".repeat(70)),
        ("=".into(), String::new()),
    ] {
        let mut client = greeted(tls());
        if initial != "=" {
            capa(&mut client, "SASL PLAIN\r\n");
        }
        client.send(auth("PLAIN", Some(&initial))).unwrap();
        assert_eq!(sent(&mut client), "AUTH PLAIN\r\n");
        client.receive(b"+ \r\n");
        assert_eq!(client.poll(), Ok(None));
        assert_eq!(sent(&mut client), format!("{line}\r\n"));
    }

    // Success or a non-empty challenge before the response was sent is a broken server.
    for answer in ["+OK\r\n", "+ AAAA\r\n"] {
        let mut client = greeted(tls());
        client.send(auth("PLAIN", Some("dGVzdA=="))).unwrap();
        client.receive(answer.as_bytes());
        assert_eq!(client.poll(), Err(ProtocolError::Unsolicited), "{answer}");
    }
}

#[test]
fn auth_challenges_are_carried_as_base64() {
    let mut client = greeted(tls());
    client.send(auth("DIGEST-MD5", None)).unwrap();
    let Event::Challenge(challenge) = feed(&mut client, "+ cmVhbG0=\r\n") else {
        panic!("no challenge");
    };
    assert_eq!(challenge.expose(), b"cmVhbG0=");
    assert_eq!(
        client.auth_response("a\r\nQUIT"),
        Err(SendError::Command(CommandError::BadCharacter))
    );
    client.take_output().clear();
    client.auth_response("Y2hhcnNldA==").unwrap();
    assert_eq!(sent(&mut client), "Y2hhcnNldA==\r\n");
    assert_eq!(client.auth_response(""), Err(SendError::WrongState));
    let Event::Challenge(_) = feed(&mut client, "+ \r\n") else {
        panic!("no challenge");
    };
    client.auth_cancel().unwrap();
    assert_eq!(sent(&mut client), "*\r\n");
    assert!(matches!(
        feed(&mut client, "-ERR cancelled\r\n"),
        Event::Refused(Some(Verb::Auth), _)
    ));
    assert_eq!(client.state(), State::Authorization);
}

#[test]
fn auth_cancels_a_challenge_that_is_not_base64() {
    let mut client = greeted(tls());
    client.send(auth("X", None)).unwrap();
    client.take_output().clear();
    assert_eq!(feed(&mut client, "+ !!!!\r\n"), Event::BadChallenge);
    assert_eq!(sent(&mut client), "*\r\n");
    client.receive(b"+OK\r\n");
    assert_eq!(client.poll(), Err(ProtocolError::Unsolicited));
}

#[test]
fn auth_rounds_and_lines_are_bounded() {
    let config = ClientConfig {
        limits: Limits {
            auth_rounds: 2,
            auth_line: 600,
            ..Limits::default()
        },
        ..tls()
    };
    let mut client = greeted(config);
    client.send(auth("X", None)).unwrap();
    for _ in 0..2 {
        assert!(matches!(feed(&mut client, "+ \r\n"), Event::Challenge(_)));
        client.auth_response("").unwrap();
    }
    client.receive(b"+ \r\n");
    assert_eq!(client.poll(), Err(ProtocolError::TooMany));

    // A challenge may be longer than a status line, up to the caller's limit.
    let mut client = greeted(config);
    client.send(auth("X", None)).unwrap();
    let long = "AAAA".repeat(140);
    assert!(matches!(
        feed(&mut client, &format!("+ {long}\r\n")),
        Event::Challenge(_)
    ));
    assert_eq!(
        client.auth_response(&"AAAA".repeat(150)),
        Err(SendError::Command(CommandError::TooLong))
    );
    let mut client = greeted(config);
    client.send(auth("X", None)).unwrap();
    client.receive(format!("+ {}\r\n", "AAAA".repeat(150)).as_bytes());
    assert!(matches!(client.poll(), Err(ProtocolError::Line(_))));
}

#[test]
fn hostile_replies_are_errors() {
    let cases: [(Command, &str, ProtocolError); 7] = [
        (Command::Noop, "HELLO\r\n", ProtocolError::BadReply),
        (Command::Stat, "+OK many\r\n", ProtocolError::BadListing),
        (
            Command::List(Some(2)),
            "+OK 1 5\r\n",
            ProtocolError::Mismatch,
        ),
        (
            Command::Uidl(Some(2)),
            "+OK 1 a\r\n",
            ProtocolError::Mismatch,
        ),
        (
            Command::List(None),
            "+OK\r\nx\r\n.\r\n",
            ProtocolError::BadListing,
        ),
        (
            Command::Capa,
            "+OK\r\nA.B\r\n.\r\n",
            ProtocolError::BadCapability,
        ),
        (
            Command::Noop,
            "+OK\nQUIT\r\n",
            ProtocolError::Line(LineError::BareLf),
        ),
    ];
    for (command, wire, error) in cases {
        let mut client = logged_in(ClientConfig::default());
        client.send(command).unwrap();
        client.receive(wire.as_bytes());
        assert_eq!(client.poll(), Err(error), "{wire:?}");
        assert_eq!(client.send(Command::Noop), Err(SendError::WrongState));
    }
}

#[test]
fn unsolicited_and_oversize_lines_are_errors() {
    let mut client = logged_in(ClientConfig::default());
    client.receive(b"+OK surprise\r\n");
    assert_eq!(client.send(Command::Noop), Err(SendError::Busy));
    assert_eq!(client.poll(), Err(ProtocolError::Unsolicited));

    // A second reply behind the first is not taken for the next command's.
    let mut client = logged_in(ClientConfig::default());
    client.send(Command::Noop).unwrap();
    assert!(matches!(feed(&mut client, "+OK\r\n+OK\r\n"), Event::Ok(..)));
    assert_eq!(client.send(Command::Noop), Err(SendError::Busy));
    assert_eq!(client.poll(), Err(ProtocolError::Unsolicited));

    let mut client = Client::new(ClientConfig::default());
    client.receive(&[b'+'; 600]);
    assert!(matches!(client.poll(), Err(ProtocolError::Line(_))));

    let mut client = Client::new(ClientConfig::default());
    assert!(matches!(
        feed(&mut client, "-ERR go away\r\n"),
        Event::Refused(None, _)
    ));
    assert_eq!(client.state(), State::Closed);
}

#[test]
fn debug_of_the_client_shows_no_secret() {
    let mut client = greeted(tls());
    client.send(Command::User("mrose".into())).unwrap();
    feed(&mut client, "+OK\r\n");
    client.send(Command::Pass(Secret::new("tanstaaf"))).unwrap();
    let shown = format!("{client:?}");
    assert!(!shown.contains("tanstaaf"), "{shown}");
    assert!(!shown.contains("116, 97, 110"), "{shown}");
}

/// A small deterministic generator for the garbage sweep.
struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

#[test]
fn garbage_never_panics() {
    let words: [&[u8]; 16] = [
        b"+OK", b"-ERR", b"+ ", b" ", b"1", b"2", b"\r\n", b"\r", b"\n", b".", b".\r\n", b"[SYS]",
        b"AAAA", b"=", b"<a@b>", b"\0\xff",
    ];
    let commands = [
        Command::Noop,
        Command::Stat,
        Command::List(None),
        Command::List(Some(1)),
        Command::Uidl(None),
        Command::Retr(1),
        Command::Capa,
        Command::Quit,
        Command::Stls,
        auth("X", Some("AAAA")),
    ];
    let mut rng = XorShift(0x9e37_79b9_7f4a_7c15);
    for round in 0..4000 {
        let mut client = Client::new(ClientConfig::default());
        if round % 4 != 0 {
            client.receive(b"+OK\r\n");
        }
        if round % 4 == 1 {
            let _ = client.poll();
            let _ = client.send(Command::Apop {
                name: "a".into(),
                digest: ApopDigest([0; 16]),
            });
            client.receive(b"+OK\r\n");
        }
        for _ in 0..60 {
            let pick = rng.next();
            let word = words[usize::try_from(pick % words.len() as u64).unwrap()];
            client.receive(word);
            if pick & 0x100 != 0 {
                while let Ok(Some(_)) = client.poll() {}
                let command = usize::try_from((pick >> 16) % commands.len() as u64).unwrap();
                let _ = client.send(commands[command].clone());
                let _ = client.auth_response("AAAA");
                let _ = client.tls_established();
            }
        }
        while let Ok(Some(_)) = client.poll() {}
        let _ = client.eof();
    }
}

// The exchange of RFC 7677 section 3, whose password is in the specification.
const NONCE: &str = "rOprNGfwEbeRWgbNEkqO";
const CLIENT_FIRST: &str = "n,,n=user,r=rOprNGfwEbeRWgbNEkqO";
const SERVER_FIRST: &str =
    "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
const CLIENT_FINAL: &str = "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=";
const SERVER_FINAL: &str = "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=";

fn scram() -> ScramClient {
    ScramClient::new(ScramHash::Sha256, "user", "pencil", NONCE).unwrap()
}

fn line(message: &str) -> String {
    format!("{}\r\n", base64::encode(message.as_bytes()))
}

fn challenge(message: &str) -> String {
    format!("+ {}", line(message))
}

/// A SCRAM client that has sent its final message.
fn scram_waiting() -> Client {
    let mut client = greeted(ClientConfig::default());
    capa(&mut client, "SASL SCRAM-SHA-256\r\n");
    client.authenticate(scram()).unwrap();
    assert_eq!(
        sent(&mut client),
        format!("AUTH SCRAM-SHA-256 {}", line(CLIENT_FIRST))
    );
    client.receive(challenge(SERVER_FIRST).as_bytes());
    assert_eq!(client.poll(), Ok(None));
    assert_eq!(sent(&mut client), line(CLIENT_FINAL));
    client
}

#[test]
fn auth_sasl_mechanisms() {
    assert_eq!(SASL_SERVICE_NAME, "pop");

    // SCRAM does not show the password, so it runs without TLS. The server's final message is a challenge with an
    // empty answer, since POP3 sends no data with success.
    let mut client = scram_waiting();
    client.receive(challenge(SERVER_FINAL).as_bytes());
    assert_eq!(client.poll(), Ok(None));
    assert_eq!(sent(&mut client), "\r\n");
    assert!(matches!(
        feed(&mut client, "+OK\r\n"),
        Event::Authenticated(_)
    ));
    assert_eq!(client.state(), State::Transaction);

    // PLAIN, with the initial response on the line and after an empty challenge.
    let mut client = greeted(tls());
    capa(&mut client, "SASL PLAIN\r\n");
    client
        .authenticate(PlainClient::new("", "test", "test").unwrap())
        .unwrap();
    assert_eq!(sent(&mut client), "AUTH PLAIN AHRlc3QAdGVzdA==\r\n");
    assert!(matches!(
        feed(&mut client, "+OK\r\n"),
        Event::Authenticated(_)
    ));
    let mut client = greeted(tls());
    client
        .authenticate(PlainClient::new("", "test", "test").unwrap())
        .unwrap();
    assert_eq!(sent(&mut client), "AUTH PLAIN\r\n");
    client.receive(b"+ \r\n");
    assert_eq!(client.poll(), Ok(None));
    assert_eq!(sent(&mut client), "AHRlc3QAdGVzdA==\r\n");

    // EXTERNAL with no identity is an empty response, written `=`.
    let mut client = greeted(tls());
    capa(&mut client, "SASL EXTERNAL\r\n");
    client
        .authenticate(ExternalClient::new("").unwrap())
        .unwrap();
    assert_eq!(sent(&mut client), "AUTH EXTERNAL =\r\n");
}

#[test]
fn sasl_passwords_and_tokens_are_refused_without_tls() {
    let mut client = greeted(ClientConfig::default());
    assert_eq!(
        client.authenticate(PlainClient::new("", "test", "test").unwrap()),
        Err(SendError::CleartextRefused)
    );
    let oauth = OAuthBearerClient::new("token", "", None).unwrap();
    assert_eq!(client.authenticate(oauth), Err(SendError::CleartextRefused));
    assert_eq!(
        client.send(auth("oauthbearer", None)),
        Err(SendError::CleartextRefused)
    );
    assert_eq!(client.take_output(), b"");

    let mut used = PlainClient::new("", "test", "test").unwrap();
    used.initial_response().unwrap();
    assert!(matches!(
        greeted(tls()).authenticate(used),
        Err(SendError::Sasl(_))
    ));
}

#[test]
fn sasl_server_that_does_not_prove_itself_is_refused() {
    // Success without the server's signature: the server believes in a session the client must not use.
    let mut client = scram_waiting();
    client.receive(b"+OK\r\n");
    assert_eq!(
        client.poll(),
        Err(ProtocolError::Sasl(sasl::Error::ServerSignature))
    );
    assert_eq!(client.state(), State::Failed);

    // A wrong signature cancels the exchange, and a `+OK` to the cancellation is not believed either.
    let wrong = challenge("v=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
    let mut client = scram_waiting();
    assert_eq!(
        feed(&mut client, &wrong),
        Event::SaslFailed(sasl::Error::ServerSignature)
    );
    assert_eq!(sent(&mut client), "*\r\n");
    client.receive(b"+OK\r\n");
    assert_eq!(client.poll(), Err(ProtocolError::Unsolicited));

    let mut client = scram_waiting();
    feed(&mut client, &wrong);
    assert!(matches!(
        feed(&mut client, "-ERR cancelled\r\n"),
        Event::Refused(Some(Verb::Auth), _)
    ));
    assert_eq!(client.state(), State::Authorization);

    // An iteration count that would keep the client computing.
    let mut client = greeted(tls());
    client.authenticate(scram()).unwrap();
    client.receive(b"+ \r\n");
    assert_eq!(client.poll(), Ok(None));
    client.take_output().clear();
    let slow = SERVER_FIRST.replace("i=4096", "i=4000000000");
    assert_eq!(
        feed(&mut client, &challenge(&slow)),
        Event::SaslFailed(sasl::Error::Iterations)
    );
    assert_eq!(sent(&mut client), "*\r\n");
}

#[test]
fn sasl_oauth_error_result_is_acknowledged_and_never_a_success() {
    let oauth = || OAuthBearerClient::new("token", "", None).unwrap();
    let mut client = greeted(tls());
    client.authenticate(oauth()).unwrap();
    client.receive(b"+ \r\n");
    assert_eq!(client.poll(), Ok(None));
    client.take_output().clear();
    client.receive(challenge("{\"status\":\"invalid_token\"}").as_bytes());
    assert_eq!(client.poll(), Ok(None));
    assert_eq!(sent(&mut client), "AQ==\r\n");
    client.receive(b"+OK\r\n");
    assert_eq!(
        client.poll(),
        Err(ProtocolError::Sasl(sasl::Error::Rejected))
    );
}

/// A mechanism that never stops answering.
struct Chatty(usize);

impl ClientMechanism for Chatty {
    fn name(&self) -> &'static str {
        "X-CHATTY"
    }

    fn initial_response(&mut self) -> Result<Option<sasl::Secret>, sasl::Error> {
        Ok(None)
    }

    fn respond(&mut self, _: &[u8]) -> Result<sasl::Secret, sasl::Error> {
        let mut source = PlainClient::new("", "u", &"p".repeat(self.0))?;
        source.initial_response().map(Option::unwrap)
    }

    fn success(&mut self, _: Option<&[u8]>) -> Result<(), sasl::Error> {
        Ok(())
    }
}

#[test]
fn sasl_challenges_and_responses_are_bounded() {
    let config = ClientConfig {
        limits: Limits {
            auth_rounds: 3,
            auth_line: 600,
            ..Limits::default()
        },
        ..tls()
    };
    // Challenges without end.
    let mut client = greeted(config);
    client.authenticate(Chatty(1)).unwrap();
    client.receive(b"+ \r\n");
    for _ in 0..3 {
        assert_eq!(client.poll(), Ok(None));
        client.take_output().clear();
        client.receive(b"+ \r\n");
    }
    assert_eq!(client.poll(), Err(ProtocolError::TooMany));

    // One challenge without end.
    let mut client = greeted(config);
    client.authenticate(Chatty(1)).unwrap();
    client.receive(b"+ ");
    client.receive(&[b'A'; 600]);
    assert!(matches!(client.poll(), Err(ProtocolError::Line(_))));

    // A response over the limit is not sent.
    let mut client = greeted(config);
    client.authenticate(Chatty(600)).unwrap();
    client.take_output().clear();
    assert_eq!(
        feed(&mut client, "+ \r\n"),
        Event::SaslFailed(sasl::Error::TooLong("response"))
    );
    assert_eq!(sent(&mut client), "*\r\n");
}

#[test]
fn sasl_secrets_are_not_shown() {
    let mut client = greeted(tls());
    client
        .authenticate(PlainClient::new("", "test", "hunter2hunter2").unwrap())
        .unwrap();
    client.receive(b"+ aHVudGVyMmh1bnRlcjI=\r\n");
    let error = client.poll().unwrap_err();
    let shown = format!("{client:?} {error:?} {error}");
    assert!(!shown.contains("hunter2"), "{shown}");
    assert!(!shown.contains("aHVudGVy"), "{shown}");
}

/// A logged-in client that knows the server pipelines.
fn pipelining(config: ClientConfig) -> Client {
    let mut client = logged_in(config);
    capa(&mut client, "PIPELINING\r\n");
    client
}

fn events(client: &mut Client, data: &str) -> Vec<Event> {
    client.receive(data.as_bytes());
    let mut events = Vec::new();
    while let Some(event) = client.poll().unwrap() {
        events.push(event);
    }
    events
}

#[test]
fn client_pipelining() {
    // Without the capability, one command at a time.
    let mut client = logged_in(ClientConfig::default());
    client.send(Command::Noop).unwrap();
    assert_eq!(client.send(Command::Noop), Err(SendError::Busy));

    let mut client = pipelining(ClientConfig::default());
    for command in [
        Command::Stat,
        Command::List(None),
        Command::Retr(1),
        Command::Dele(1),
        Command::Retr(9),
        Command::Uidl(Some(2)),
        Command::Quit,
    ] {
        client.send(command).unwrap();
    }
    assert_eq!(client.outstanding(), 7);
    assert_eq!(client.state(), State::Update);
    assert_eq!(client.send(Command::Capa), Err(SendError::WrongState));
    assert_eq!(
        sent(&mut client),
        "STAT\r\nLIST\r\nRETR 1\r\nDELE 1\r\nRETR 9\r\nUIDL 2\r\nQUIT\r\n"
    );
    // One octet at a time, and each answer goes to its command.
    let wire =
        "+OK 1 3\r\n+OK\r\n1 3\r\n.\r\n+OK\r\nx\r\n.\r\n+OK\r\n-ERR no\r\n+OK 2 b\r\n+OK bye\r\n";
    let mut got = Vec::new();
    for octet in wire.as_bytes().chunks(1) {
        client.receive(octet);
        while let Some(event) = client.poll().unwrap() {
            got.push(event);
        }
    }
    assert!(
        matches!(
            got.as_slice(),
            [
                Event::Stat(_),
                Event::ScanListings(_),
                Event::MessageStart(_),
                Event::MessageData(_),
                Event::MessageEnd,
                Event::Ok(Verb::Dele, _),
                Event::Refused(Some(Verb::Retr), _),
                Event::UidListing(_),
                Event::Ok(Verb::Quit, _),
            ]
        ),
        "{got:?}"
    );
    assert_eq!(client.outstanding(), 0);
    assert_eq!(client.state(), State::Closed);
    assert_eq!(client.eof(), Ok(()));

    // A command may be queued while an earlier answer is still arriving (RFC 2449 section 6.6).
    let mut client = pipelining(ClientConfig::default());
    client.send(Command::Uidl(None)).unwrap();
    client.receive(b"+OK\r\n1 a\r\n");
    assert_eq!(client.poll(), Ok(None));
    client.send(Command::Dele(1)).unwrap();
    assert!(matches!(
        events(&mut client, ".\r\n+OK\r\n")[..],
        [Event::UidListings(_), Event::Ok(Verb::Dele, _)]
    ));
}

#[test]
fn login_and_stls_are_never_pipelined() {
    let mut client = greeted(tls());
    capa(&mut client, "PIPELINING\r\nSASL PLAIN\r\n");
    let alone = [
        Command::User("mrose".into()),
        Command::Apop {
            name: "mrose".into(),
            digest: ApopDigest([0; 16]),
        },
        auth("PLAIN", None),
        Command::Utf8,
    ];
    // Not behind another command.
    client.send(Command::Capa).unwrap();
    for command in &alone {
        assert_eq!(client.send(command.clone()), Err(SendError::Busy));
    }
    feed(&mut client, "-ERR\r\n");
    // And nothing behind them.
    for command in alone {
        let mut client = greeted(tls());
        capa(&mut client, "PIPELINING\r\n");
        client.send(command).unwrap();
        assert_eq!(client.send(Command::Capa), Err(SendError::Busy));
    }

    let mut client = greeted(ClientConfig::default());
    capa(&mut client, "PIPELINING\r\nSTLS\r\n");
    client.send(Command::Capa).unwrap();
    assert_eq!(client.send(Command::Stls), Err(SendError::Busy));
    feed(&mut client, "-ERR\r\n");
    client.send(Command::Stls).unwrap();
    assert_eq!(client.send(Command::Capa), Err(SendError::Busy));
    assert_eq!(client.send(Command::Quit), Err(SendError::Busy));

    // Nothing follows QUIT, in either state.
    client = greeted(tls());
    capa(&mut client, "PIPELINING\r\n");
    client.send(Command::Quit).unwrap();
    assert_eq!(client.send(Command::Capa), Err(SendError::WrongState));
}

#[test]
fn outstanding_commands_are_bounded() {
    let mut client = pipelining(ClientConfig {
        limits: Limits {
            outstanding: 3,
            ..Limits::default()
        },
        ..ClientConfig::default()
    });
    for _ in 0..3 {
        client.send(Command::Noop).unwrap();
    }
    assert_eq!(client.send(Command::Noop), Err(SendError::Busy));
    client.receive(b"+OK\r\n");
    client.poll().unwrap();
    client.send(Command::Noop).unwrap();
}

#[test]
fn pipelined_answers_out_of_step_are_errors() {
    let pipelined = |commands: &[Command]| {
        let mut client = pipelining(ClientConfig::default());
        for command in commands {
            client.send(command.clone()).unwrap();
        }
        client
    };
    let fails = |mut client: Client, wire: &str| {
        client.receive(wire.as_bytes());
        loop {
            match client.poll() {
                Ok(Some(_)) => {}
                Ok(None) => panic!("accepted {wire:?}"),
                Err(e) => return e,
            }
        }
    };
    let two = [Command::List(Some(1)), Command::List(Some(2))];
    // Answered in the wrong order.
    assert_eq!(
        fails(pipelined(&two), "+OK 2 5\r\n+OK 1 5\r\n"),
        ProtocolError::Mismatch
    );
    // One answer too many.
    assert_eq!(
        fails(pipelined(&two), "+OK 1 5\r\n+OK 2 5\r\n+OK\r\n"),
        ProtocolError::Unsolicited
    );
    // A block where a line was due.
    assert_eq!(
        fails(pipelined(&two), "+OK 1 5\r\n1 5\r\n.\r\n"),
        ProtocolError::BadReply
    );
    // A refusal followed by the block it refused.
    assert_eq!(
        fails(
            pipelined(&[Command::Retr(1), Command::Noop]),
            "-ERR no\r\ntext\r\n.\r\n"
        ),
        ProtocolError::BadReply
    );

    // Too few, and then the end of the stream.
    let mut client = pipelined(&two);
    assert_eq!(events(&mut client, "+OK 1 5\r\n").len(), 1);
    assert_eq!(client.eof(), Err(ProtocolError::Truncated));

    // A third answer, whole or in part, that was already here when the third command was queued.
    for (early, rest) in [
        ("+OK\r\n+OK\r\n+OK 2 5\r\n", ""),
        ("+OK\r\n+OK\r\n+OK 2", " 5\r\n"),
    ] {
        let mut client = pipelined(&[Command::Noop, Command::Noop]);
        client.receive(early.as_bytes());
        assert!(matches!(client.poll(), Ok(Some(Event::Ok(Verb::Noop, _)))));
        client.send(Command::List(Some(2))).unwrap();
        assert!(matches!(client.poll(), Ok(Some(Event::Ok(Verb::Noop, _)))));
        client.receive(rest.as_bytes());
        assert_eq!(client.poll(), Err(ProtocolError::Unsolicited), "{early:?}");
    }
}

#[test]
fn an_auth_answer_sent_before_the_response_is_refused() {
    // The success is here before the client has answered the challenge.
    let mut client = greeted(tls());
    client.send(auth("PLAIN", Some("dGVzdA=="))).unwrap();
    client.receive(b"+ \r\n+OK\r\n");
    assert_eq!(client.poll(), Err(ProtocolError::Unsolicited));

    let mut client = greeted(tls());
    client.send(auth("X", None)).unwrap();
    client.receive(b"+ \r\n+OK\r\n");
    assert!(matches!(client.poll(), Ok(Some(Event::Challenge(_)))));
    client.auth_response("").unwrap();
    assert_eq!(client.poll(), Err(ProtocolError::Unsolicited));
}
