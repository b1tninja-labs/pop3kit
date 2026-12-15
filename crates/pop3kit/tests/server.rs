//! The server engine alone, and a client talking to it.

use mxkit_core::base64;
use pop3kit::sasl::{
    PlainClient, PlainRequest, ScramClient, ScramCredentials, ScramHash, ScramMechanism,
    ScramServer,
};
use pop3kit::{
    ApopDigest, Client, ClientConfig, Command, Event, Language, LanguageError, Limits, Message,
    OUTPUT_LIMIT, ProtocolError, Request, Secret, Server, ServerConfig, ServerError, SourceError,
    State,
};

const FIRST: &str = "Subject: one\r\n\r\n.dot\r\nline two\r\nline three\r\n";
const SECOND: &str = "Subject: two\r\n\r\nbody\r\n";

fn maildrop() -> Vec<Message> {
    vec![
        Message::new(FIRST, "uid-1").unwrap(),
        Message::new(SECOND, "uid-2").unwrap(),
    ]
}

fn server(config: ServerConfig) -> Server {
    let mut server = Server::new(config, maildrop());
    let _ = server.take_output();
    server
}

fn send(server: &mut Server, data: &str) -> Result<Option<Request>, ServerError> {
    server.receive(data.as_bytes());
    server.poll()
}

fn output(server: &mut Server) -> String {
    String::from_utf8(server.take_output()).unwrap()
}

fn cleartext() -> ServerConfig {
    ServerConfig {
        allow_cleartext_auth: true,
        ..ServerConfig::default()
    }
}

fn logged_in(config: ServerConfig) -> Server {
    let mut server = server(config);
    let request = send(&mut server, "USER mrose\r\nPASS tan staaf\r\n").unwrap();
    assert_eq!(
        request,
        Some(Request::Password {
            name: "mrose".into(),
            password: Secret::new("tan staaf"),
        })
    );
    server.accept().unwrap();
    let _ = server.take_output();
    server
}

#[test]
fn transaction_commands() {
    let mut server = logged_in(cleartext());
    let size = FIRST.len() + SECOND.len();
    send(&mut server, "STAT\r\nLIST\r\nUIDL 2\r\n").unwrap();
    assert_eq!(
        output(&mut server),
        format!(
            "+OK 2 {size}\r\n+OK scan listing follows\r\n1 {}\r\n2 {}\r\n.\r\n+OK 2 uid-2\r\n",
            FIRST.len(),
            SECOND.len()
        )
    );
    send(&mut server, "RETR 1\r\nTOP 1 1\r\nTOP 2 9\r\n").unwrap();
    let top = "Subject: one\r\n\r\n..dot\r\n";
    assert_eq!(
        output(&mut server),
        format!(
            "+OK message follows\r\nSubject: one\r\n\r\n..dot\r\nline two\r\nline three\r\n.\r\n\
             +OK message follows\r\n{top}.\r\n+OK message follows\r\n{SECOND}.\r\n"
        )
    );
}

#[test]
fn quit_removes_only_what_was_marked() {
    let mut server = logged_in(cleartext());
    send(&mut server, "DELE 1\r\nDELE 1\r\nRETR 1\r\nSTAT\r\n").unwrap();
    assert_eq!(
        output(&mut server),
        format!(
            "+OK message deleted\r\n-ERR no such message\r\n-ERR no such message\r\n+OK 1 {}\r\n",
            SECOND.len()
        )
    );
    send(&mut server, "RSET\r\nSTAT\r\n").unwrap();
    assert!(output(&mut server).contains("+OK 2 "));
    assert_eq!(server.messages().len(), 2);

    let quit = send(&mut server, "DELE 2\r\nQUIT\r\n").unwrap();
    assert_eq!(quit, Some(Request::Quit { removed: vec![2] }));
    assert_eq!(server.messages().len(), 1);
    assert_eq!(server.messages()[0].uid(), "uid-1");

    // Without QUIT nothing is removed.
    let mut server = logged_in(cleartext());
    send(&mut server, "DELE 1\r\n").unwrap();
    assert_eq!(server.messages().len(), 2);
}

#[test]
fn state_and_syntax_errors_are_answered() {
    let mut server = server(ServerConfig::default());
    for line in [
        "STAT",
        "PASS x",
        "USER mrose",
        "APOP a 00000000000000000000000000000000",
        "STLS",
        "UTF8",
        "LANG",
        "XYZZY",
        "LIST 0",
        "AUTH PLAIN",
    ] {
        assert_eq!(send(&mut server, &format!("{line}\r\n")), Ok(None));
        assert!(output(&mut server).starts_with("-ERR "), "{line}");
    }
    let mut server = logged_in(cleartext());
    send(&mut server, "USER x\r\n").unwrap();
    assert!(output(&mut server).starts_with("-ERR "));
}

#[test]
fn refused_commands_are_bounded() {
    let limits = Limits {
        errors: 2,
        ..Limits::default()
    };
    let mut bounded = server(ServerConfig {
        limits,
        ..cleartext()
    });
    assert_eq!(
        send(&mut bounded, "x\r\nx\r\nx\r\nx\r\n"),
        Err(ServerError::Protocol(ProtocolError::TooMany))
    );
    assert_eq!(output(&mut bounded).lines().count(), 3);

    let mut guessing = server(ServerConfig {
        limits,
        ..cleartext()
    });
    for _ in 0..3 {
        send(&mut guessing, "USER a\r\nPASS b\r\n").unwrap();
        guessing.reject("[AUTH] no").unwrap();
    }
    assert!(guessing.poll().is_err());

    let mut long = server(cleartext());
    long.receive(&[b'a'; 300]);
    assert!(matches!(
        long.poll(),
        Err(ServerError::Protocol(ProtocolError::Line(_)))
    ));
}

#[test]
fn stls_refuses_pipelined_clear_text() {
    let config = ServerConfig {
        stls: true,
        ..ServerConfig::default()
    };
    let mut injected = server(config.clone());
    assert_eq!(
        send(&mut injected, "STLS\r\nUSER mallory\r\n"),
        Err(ServerError::Protocol(ProtocolError::PlaintextAfterStls))
    );
    assert_eq!(output(&mut injected), "");

    let mut late = server(config.clone());
    assert_eq!(send(&mut late, "STLS\r\n"), Ok(Some(Request::StartTls)));
    late.receive(b"NOOP\r\n");
    assert_eq!(
        late.tls_established(),
        Err(ServerError::Protocol(ProtocolError::PlaintextAfterStls))
    );

    let mut clean = server(config);
    assert_eq!(send(&mut clean, "STLS\r\n"), Ok(Some(Request::StartTls)));
    clean.tls_established().unwrap();
    let _ = clean.take_output();
    send(&mut clean, "STLS\r\nUSER mrose\r\n").unwrap();
    let lines = output(&mut clean);
    assert!(
        lines.starts_with("-ERR ") && lines.contains("+OK send PASS"),
        "{lines}"
    );
}

#[test]
fn auth_exchange_and_its_failures() {
    let config = ServerConfig {
        tls_active: true,
        sasl: vec!["PLAIN".into()],
        ..ServerConfig::default()
    };
    let mut server = server(config.clone());
    assert_eq!(
        send(&mut server, "AUTH PLAIN\r\n"),
        Ok(Some(Request::Auth {
            mechanism: "PLAIN".into(),
            initial: None
        }))
    );
    server.challenge("").unwrap();
    assert_eq!(output(&mut server), "+ \r\n");
    assert_eq!(
        send(&mut server, "dGVzdA==\r\n"),
        Ok(Some(Request::AuthResponse(Secret::new("dGVzdA=="))))
    );
    server.reject("[AUTH] no").unwrap();
    assert_eq!(server.accept(), Err(ServerError::NotAsked));
    let _ = server.take_output();

    for answer in ["*", "=AAA", "AAA=BBB="] {
        send(&mut server, "AUTH PLAIN\r\n").unwrap();
        server.challenge("AAAA").unwrap();
        let _ = server.take_output();
        assert_eq!(send(&mut server, &format!("{answer}\r\n")), Ok(None));
        assert!(output(&mut server).starts_with("-ERR "), "{answer}");
    }

    let request = send(&mut server, "AUTH PLAIN =\r\n").unwrap();
    assert_eq!(
        request,
        Some(Request::Auth {
            mechanism: "PLAIN".into(),
            initial: Some(Secret::new(""))
        })
    );
    server.accept().unwrap();
    send(&mut server, "AUTH PLAIN\r\n").unwrap();
    assert!(output(&mut server).ends_with("-ERR command not permitted\r\n"));
}

#[test]
fn non_ascii_messages_need_utf8_mode() {
    let message = Message::new("Subject: \u{e9}\r\n\r\n", "u").unwrap();
    let mut server = Server::new(
        ServerConfig {
            utf8: true,
            ..cleartext()
        },
        vec![message],
    );
    send(&mut server, "USER a\r\nPASS b\r\n").unwrap();
    server.accept().unwrap();
    let _ = server.take_output();
    send(&mut server, "RETR 1\r\n").unwrap();
    assert!(output(&mut server).starts_with("-ERR [UTF8]"));
}

#[test]
fn a_maildrop_holds_only_complete_crlf_lines() {
    for bad in ["no newline", "bare\nlf\r\n", "bare\rcr\r\n"] {
        assert!(Message::new(bad, "u").is_err(), "{bad:?}");
    }
    assert!(Message::new("", "").is_err());
    assert!(Message::new("", "has space").is_err());
}

/// Move octets both ways, `chunk` at a time, until the client has something to say.
fn exchange(client: &mut Client, server: &mut Server, chunk: usize) -> Vec<Event> {
    let mut events = Vec::new();
    for piece in client.take_output().chunks(chunk) {
        server.receive(piece);
    }
    loop {
        while let Some(request) = server.poll().unwrap() {
            match request {
                Request::Auth { .. } => server.challenge("").unwrap(),
                Request::Password { .. } | Request::Apop { .. } | Request::AuthResponse(_) => {
                    server.accept().unwrap();
                }
                Request::Message { .. } => panic!("no message of this maildrop is streamed"),
                Request::StartTls | Request::Quit { .. } | Request::Update { .. } => break,
            }
        }
        for piece in server.take_output().chunks(chunk) {
            client.receive(piece);
            while let Some(event) = client.poll().unwrap() {
                events.push(event);
            }
        }
        if !server.paused() {
            return events;
        }
    }
}

#[test]
fn client_and_server_agree() {
    for chunk in [1, 7, 4096] {
        let mut server = Server::new(
            ServerConfig {
                stls: true,
                sasl: vec!["PLAIN".into()],
                ..ServerConfig::default()
            },
            maildrop(),
        );
        let mut client = Client::new(ClientConfig::default());
        exchange(&mut client, &mut server, chunk);
        client.send(Command::Capa).unwrap();
        exchange(&mut client, &mut server, chunk);
        assert!(client.capabilities().unwrap().has("STLS"));

        client.send(Command::Stls).unwrap();
        assert_eq!(exchange(&mut client, &mut server, chunk), [Event::StartTls]);
        client.tls_established().unwrap();
        server.tls_established().unwrap();
        client.send(Command::Capa).unwrap();
        exchange(&mut client, &mut server, chunk);
        assert_eq!(client.capabilities().unwrap().sasl_mechanisms(), ["PLAIN"]);

        client
            .send(Command::Auth {
                mechanism: "PLAIN".into(),
                initial: None,
            })
            .unwrap();
        let events = exchange(&mut client, &mut server, chunk);
        assert!(matches!(events[..], [Event::Challenge(_)]), "{events:?}");
        client.auth_response("dGVzdA==").unwrap();
        exchange(&mut client, &mut server, chunk);
        assert_eq!(client.state(), State::Transaction);

        client.send(Command::Retr(1)).unwrap();
        let body: Vec<u8> = exchange(&mut client, &mut server, chunk)
            .into_iter()
            .filter_map(|e| match e {
                Event::MessageData(line) => Some(line),
                _ => None,
            })
            .flatten()
            .collect();
        assert_eq!(body, FIRST.as_bytes());

        client.send(Command::Dele(1)).unwrap();
        exchange(&mut client, &mut server, chunk);
        client.send(Command::Quit).unwrap();
        exchange(&mut client, &mut server, chunk);
        assert_eq!(client.state(), State::Closed);
        assert_eq!(server.messages().len(), 1);
    }
}

#[test]
fn garbage_never_panics_the_server() {
    let words = [
        "USER ",
        "PASS ",
        "a",
        " ",
        "1",
        "0",
        "\r\n",
        "\r",
        "\n",
        "AUTH X",
        "STLS",
        "RETR ",
        "TOP ",
        "DELE ",
        "QUIT",
        "CAPA",
        "=",
        "*",
        "UTF8",
        "LANG ",
        "es",
        "99999999999",
    ];
    let mut x: u64 = 0x2545_f491_4f6c_dd1d;
    for _ in 0..3000 {
        let mut server = Server::new(
            ServerConfig {
                stls: true,
                utf8: true,
                sasl: vec!["X".into()],
                apop_timestamp: Some("<1@h>".into()),
                languages: languages(),
                ..cleartext()
            },
            vec![Message::streamed(12, "s").unwrap()],
        );
        for _ in 0..60 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            server.receive(words[usize::try_from(x % words.len() as u64).unwrap()].as_bytes());
            if x & 0x100 != 0 {
                let _ = server.poll();
                let _ = match (x >> 16) % 7 {
                    0 => server.accept(),
                    1 => server.challenge("AAAA"),
                    2 => server.tls_established(),
                    3 => server.message_line(b".x\r\n").map(drop),
                    4 => server.message_line(b"\r\n").map(drop),
                    5 => server.message_end(),
                    _ => Ok(()),
                };
            }
        }
    }
}

/// Run a client's mechanism against the server peer, which runs `serve` for each request of the exchange.
fn authenticated(
    client: &mut Client,
    server: &mut Server,
    mut serve: impl FnMut(&mut Server, Request),
) {
    for _ in 0..8 {
        server.receive(&client.take_output());
        if let Some(request) = server.poll().unwrap() {
            serve(server, request);
        }
        client.receive(&server.take_output());
        while let Some(event) = client.poll().unwrap() {
            if matches!(event, Event::Authenticated(_)) {
                return;
            }
            assert!(matches!(event, Event::Greeting { .. }), "{event:?}");
        }
    }
    panic!("not authenticated");
}

fn greeted_pair(mechanism: &str) -> (Client, Server) {
    let mut server = Server::new(
        ServerConfig {
            tls_active: true,
            sasl: vec![mechanism.into()],
            ..ServerConfig::default()
        },
        maildrop(),
    );
    let mut client = Client::new(ClientConfig {
        tls_active: true,
        ..ClientConfig::default()
    });
    client.receive(&server.take_output());
    client.poll().unwrap();
    (client, server)
}

#[test]
fn sasl_mechanisms_run_between_the_peers() {
    let decoded = |line: &Secret| base64::decode(line.expose()).unwrap();

    let (mut client, mut server) = greeted_pair("PLAIN");
    client
        .authenticate(PlainClient::new("", "test", "test").unwrap())
        .unwrap();
    authenticated(&mut client, &mut server, |server, request| match request {
        Request::Auth { initial: None, .. } => server.challenge("").unwrap(),
        Request::AuthResponse(response) => {
            let plain = PlainRequest::parse(&decoded(&response)).unwrap();
            assert_eq!(
                (plain.authcid.as_str(), plain.password.as_bytes()),
                ("test", &b"test"[..])
            );
            server.accept().unwrap();
        }
        other => panic!("{other:?}"),
    });

    let (mut client, mut server) = greeted_pair("SCRAM-SHA-256");
    let nonce = "clientnonce-for-a-test";
    client
        .authenticate(ScramClient::new(ScramHash::Sha256, "test", "test", nonce).unwrap())
        .unwrap();
    let credentials =
        ScramCredentials::derive(ScramHash::Sha256, "test", b"test salt", 4096).unwrap();
    let mechanism = ScramMechanism {
        hash: ScramHash::Sha256,
        plus: false,
    };
    let mut scram = ScramServer::new(mechanism, "servernonce-for-a-test").unwrap();
    let mut step = 0;
    authenticated(&mut client, &mut server, |server, request| {
        step += 1;
        match (step, request) {
            (1, Request::Auth { initial: None, .. }) => server.challenge("").unwrap(),
            (2, Request::AuthResponse(first)) => {
                assert_eq!(
                    scram.client_first(&decoded(&first)).unwrap().username,
                    "test"
                );
                let message = scram.server_first(&credentials).unwrap();
                server.challenge(&base64::encode(&message)).unwrap();
            }
            (3, Request::AuthResponse(last)) => {
                let message = scram.client_final(&decoded(&last)).unwrap();
                server.challenge(&base64::encode(&message)).unwrap();
            }
            (4, Request::AuthResponse(empty)) => {
                assert_eq!(empty.expose(), b"");
                server.accept().unwrap();
            }
            (step, other) => panic!("step {step}: {other:?}"),
        }
    });
    assert_eq!(client.state(), State::Transaction);
}

#[test]
fn password_mechanisms_are_not_offered_in_clear_text() {
    let config = ServerConfig {
        sasl: vec!["PLAIN".into(), "OAUTHBEARER".into(), "SCRAM-SHA-256".into()],
        ..ServerConfig::default()
    };
    let mut server = server(config);
    send(&mut server, "CAPA\r\n").unwrap();
    assert!(output(&mut server).contains("\r\nSASL SCRAM-SHA-256\r\n"));
    for line in ["AUTH PLAIN", "AUTH OAUTHBEARER"] {
        assert_eq!(send(&mut server, &format!("{line}\r\n")), Ok(None));
        assert!(output(&mut server).starts_with("-ERR "), "{line}");
    }
}

/// A server in the transaction state whose first message is streamed.
fn streaming(utf8: bool, first: Message) -> Server {
    let mut server = Server::new(
        ServerConfig {
            utf8,
            ..cleartext()
        },
        vec![first, Message::new(SECOND, "uid-2").unwrap()],
    );
    send(&mut server, "USER a\r\nPASS b\r\n").unwrap();
    server.accept().unwrap();
    let _ = server.take_output();
    server
}

fn first_streamed() -> Message {
    Message::streamed(FIRST.len() as u64, "uid-1").unwrap()
}

#[test]
fn server_streams_a_message() {
    let mut server = streaming(false, first_streamed());
    send(&mut server, "LIST 1\r\n").unwrap();
    assert_eq!(output(&mut server), format!("+OK 1 {}\r\n", FIRST.len()));

    // The pipelined STAT waits for the message.
    assert_eq!(
        send(&mut server, "RETR 1\r\nSTAT\r\n"),
        Ok(Some(Request::Message {
            number: 1,
            top: None
        }))
    );
    assert_eq!(output(&mut server), "");
    assert_eq!(server.poll(), Ok(None));
    let mut wire = String::new();
    for line in FIRST.split_inclusive('\n') {
        assert_eq!(server.message_line(line.as_bytes()), Ok(true));
        // Each line can be sent before the next one is asked of the source.
        let out = output(&mut server);
        assert!(out.ends_with(line), "{out:?}");
        wire.push_str(&out);
    }
    server.message_end().unwrap();
    wire.push_str(&output(&mut server));
    assert_eq!(
        wire,
        "+OK message follows\r\nSubject: one\r\n\r\n..dot\r\nline two\r\nline three\r\n.\r\n"
    );
    assert_eq!(server.message_end(), Err(ServerError::NotAsked));
    assert_eq!(server.poll(), Ok(None));
    assert!(output(&mut server).starts_with("+OK 2 "));

    // TOP stops the source at the line it asked for.
    assert_eq!(
        send(&mut server, "TOP 1 1\r\n"),
        Ok(Some(Request::Message {
            number: 1,
            top: Some(1)
        }))
    );
    let wanted: Vec<bool> = FIRST
        .split_inclusive('\n')
        .map(|line| server.message_line(line.as_bytes()).unwrap())
        .collect();
    assert_eq!(wanted, [true, true, false, false, false]);
    server.message_end().unwrap();
    assert_eq!(
        output(&mut server),
        "+OK message follows\r\nSubject: one\r\n\r\n..dot\r\n.\r\n"
    );

    // A message the source no longer has.
    send(&mut server, "RETR 1\r\n").unwrap();
    server.message_unavailable("[SYS/TEMP] try later").unwrap();
    assert_eq!(output(&mut server), "-ERR [SYS/TEMP] try later\r\n");
    send(&mut server, "DELE 1\r\nRETR 1\r\n").unwrap();
    assert!(output(&mut server).ends_with("-ERR no such message\r\n"));
}

#[test]
fn a_client_reads_a_streamed_message() {
    let mut server = streaming(false, first_streamed());
    let mut client = Client::new(ClientConfig {
        allow_cleartext_auth: true,
        ..ClientConfig::default()
    });
    client.receive(b"+OK\r\n");
    client.poll().unwrap();
    client.send(Command::User("a".into())).unwrap();
    client.receive(b"+OK\r\n");
    client.poll().unwrap();
    client.send(Command::Pass(Secret::new("b"))).unwrap();
    client.receive(b"+OK\r\n");
    client.poll().unwrap();
    let _ = client.take_output();

    client.send(Command::Retr(1)).unwrap();
    server.receive(&client.take_output());
    server.poll().unwrap();
    let mut body = Vec::new();
    let mut lines = FIRST.split_inclusive('\n');
    let mut ended = false;
    while !ended {
        match lines.next() {
            Some(line) => drop(server.message_line(line.as_bytes()).unwrap()),
            None => server.message_end().unwrap(),
        }
        client.receive(&server.take_output());
        while let Some(event) = client.poll().unwrap() {
            match event {
                Event::MessageData(line) => body.extend_from_slice(&line),
                Event::MessageEnd => ended = true,
                Event::MessageStart(_) => {}
                other => panic!("{other:?}"),
            }
        }
    }
    assert_eq!(body, FIRST.as_bytes());
}

#[test]
fn pipelined_retrievals_of_streamed_messages_are_served_one_at_a_time() {
    let mut server = streaming(false, first_streamed());
    let request = send(&mut server, &"RETR 1\r\n".repeat(1000)).unwrap();
    for _ in 0..3 {
        assert!(matches!(request, Some(Request::Message { .. })));
        assert_eq!(server.poll(), Ok(None));
        assert_eq!(output(&mut server), "");
        for line in FIRST.split_inclusive('\n') {
            server.message_line(line.as_bytes()).unwrap();
        }
        server.message_end().unwrap();
        // One message, however many are asked for.
        assert!(output(&mut server).len() < 2 * FIRST.len());
        assert!(matches!(server.poll(), Ok(Some(Request::Message { .. }))));
        server.message_unavailable("enough").unwrap();
        let _ = output(&mut server);
        assert!(server.poll().unwrap().is_some());
    }
}

#[test]
fn a_faulty_message_source_never_completes_an_answer() {
    let too_long = "x".repeat(FIRST.len()) + "\r\n";
    let cases: [(&[&str], SourceError); 8] = [
        (&["no end"], SourceError::Line),
        (&["bare\n"], SourceError::Line),
        (&["a\rb\r\n"], SourceError::Line),
        // Two lines at once, the second of which would end the block.
        (&["a\r\n.\r\n"], SourceError::Line),
        (&["\u{e9}\r\n"], SourceError::NotAscii),
        (&[too_long.as_str()], SourceError::Size),
        // Ended short of the size.
        (&["Subject: one\r\n"], SourceError::Size),
        (&[], SourceError::Size),
    ];
    for (lines, error) in cases {
        let mut server = streaming(false, first_streamed());
        send(&mut server, "RETR 1\r\nDELE 1\r\n").unwrap();
        let result = lines
            .iter()
            .try_for_each(|line| server.message_line(line.as_bytes()).map(drop))
            .and_then(|()| server.message_end());
        assert_eq!(result, Err(ServerError::Source(error)), "{lines:?}");
        assert!(!output(&mut server).ends_with(".\r\n"), "{lines:?}");
        assert_eq!(server.poll(), Err(ServerError::Source(error)));
        assert_eq!(server.message_end(), Err(ServerError::Source(error)));
        assert_eq!(output(&mut server), "");
    }

    let mut server = streaming(false, first_streamed());
    send(&mut server, "RETR 1\r\n").unwrap();
    server.message_line(b"Subject: one\r\n").unwrap();
    assert_eq!(
        server.message_unavailable("late"),
        Err(ServerError::NotAsked)
    );
    assert_eq!(server.accept(), Err(ServerError::NotAsked));
}

#[test]
fn a_streamed_non_ascii_message_needs_utf8_mode() {
    let line = "Subject: \u{e9}\r\n";
    let message = || {
        Message::streamed(line.len() as u64, "u")
            .unwrap()
            .non_ascii()
    };
    let mut server = streaming(true, message());
    assert_eq!(send(&mut server, "RETR 1\r\n"), Ok(None));
    assert!(output(&mut server).starts_with("-ERR [UTF8]"));

    let mut server = Server::new(
        ServerConfig {
            utf8: true,
            ..cleartext()
        },
        vec![message()],
    );
    send(&mut server, "UTF8\r\nUSER a\r\nPASS b\r\n").unwrap();
    server.accept().unwrap();
    let _ = server.take_output();
    assert!(send(&mut server, "RETR 1\r\n").unwrap().is_some());
    server.message_line(line.as_bytes()).unwrap();
    server.message_end().unwrap();
    assert!(output(&mut server).ends_with(&format!("{line}.\r\n")));
}

fn languages() -> Vec<Language> {
    let spanish = Language::new("es", "Espa\u{f1}ol")
        .unwrap()
        .translate("language selected", "Idioma cambiado")
        .unwrap()
        .translate("no such message", "no existe el mensaje")
        .unwrap()
        .translate("no such language", "idioma desconocido")
        .unwrap()
        .translate("message needs UTF-8 mode", "el mensaje necesita UTF-8")
        .unwrap()
        .translate("signing off", "adi\u{f3}s")
        .unwrap();
    vec![
        spanish,
        Language::new("en", "English").unwrap(),
        Language::new("en-boont", "English Boontling dialect").unwrap(),
        Language::new("de-DE", "").unwrap(),
    ]
}

#[test]
fn server_lang() {
    let message = Message::new("Subject: \u{e9}\r\n\r\n", "u").unwrap();
    let mut server = Server::new(
        ServerConfig {
            languages: languages(),
            ..cleartext()
        },
        vec![message],
    );
    let _ = server.take_output();
    let mut say = |line: &str| {
        send(&mut server, &format!("{line}\r\n")).unwrap();
        (output(&mut server), server.language().map(String::from))
    };
    let selected = |tag: &str| Some(String::from(tag));

    assert!(say("CAPA").0.contains("\r\nLANG\r\n"));
    assert_eq!(
        say("LANG").0,
        "+OK language listing follows\r\nes Espa\u{f1}ol\r\nen English\r\n\
         en-boont English Boontling dialect\r\nde-DE\r\n.\r\n"
    );
    // Before and after logging in.
    assert_eq!(
        say("LANG ES"),
        ("+OK es Idioma cambiado\r\n".into(), selected("es"))
    );
    // A refusal keeps the language, and does not repeat what was asked for.
    assert_eq!(
        say("LANG uga"),
        ("-ERR idioma desconocido\r\n".into(), selected("es"))
    );
    say("USER a");
    send(&mut server, "PASS b\r\n").unwrap();
    server.accept().unwrap();
    let _ = server.take_output();
    let mut say = |line: &str| {
        send(&mut server, &format!("{line}\r\n")).unwrap();
        (output(&mut server), server.language().map(String::from))
    };
    assert_eq!(say("DELE 7").0, "-ERR no existe el mensaje\r\n");
    // A response code stays in front of the translation.
    assert_eq!(say("RETR 1").0, "-ERR [UTF8] el mensaje necesita UTF-8\r\n");
    // No translation: English.
    assert_eq!(say("NOOP x").0, "-ERR syntax error\r\n");

    // Basic filtering: the equal tag, else the first it is a prefix of, up to a `-`.
    assert_eq!(say("LANG en").1, selected("en"));
    assert_eq!(say("LANG en-Boont").1, selected("en-boont"));
    assert_eq!(
        say("LANG de"),
        ("+OK de-DE language selected\r\n".into(), selected("de-DE"))
    );
    for range in ["d", "de-D", "de-DE-1996", "en-", "-"] {
        assert!(
            say(&format!("LANG {range}")).0.starts_with("-ERR "),
            "{range}"
        );
    }
    assert_eq!(say("LANG *").1, selected("es"));
    assert_eq!(say("QUIT").0, "+OK adi\u{f3}s\r\n");
}

#[test]
fn lang_needs_languages_and_is_forgotten_at_stls() {
    let mut none = server(cleartext());
    send(&mut none, "CAPA\r\n").unwrap();
    assert!(!output(&mut none).contains("LANG"));
    send(&mut none, "LANG\r\n").unwrap();
    assert!(output(&mut none).starts_with("-ERR "));

    let mut secured = server(ServerConfig {
        stls: true,
        languages: languages(),
        ..ServerConfig::default()
    });
    send(&mut secured, "LANG es\r\n").unwrap();
    assert_eq!(send(&mut secured, "STLS\r\n"), Ok(Some(Request::StartTls)));
    secured.tls_established().unwrap();
    assert_eq!(secured.language(), None);
}

#[test]
fn hostile_lang_commands_are_bounded() {
    let config = ServerConfig {
        languages: languages(),
        limits: Limits {
            errors: 3,
            ..Limits::default()
        },
        ..ServerConfig::default()
    };
    let mut guessing = server(config.clone());
    assert_eq!(
        send(&mut guessing, &"LANG xx\r\n".repeat(100)),
        Err(ServerError::Protocol(ProtocolError::TooMany))
    );
    assert_eq!(output(&mut guessing).lines().count(), 4);

    let mut long = server(config);
    assert!(matches!(
        send(&mut long, &format!("LANG {}\r\n", "a".repeat(300))),
        Err(ServerError::Protocol(ProtocolError::Line(_)))
    ));
}

#[test]
fn a_language_that_cannot_be_sent_is_refused() {
    for tag in ["", "e n", "en-", "1a", "abcdefghi", "*", "en\r\n"] {
        assert_eq!(Language::new(tag, ""), Err(LanguageError::Tag), "{tag:?}");
    }
    assert_eq!(Language::new("en", "a\r\n.\r\n"), Err(LanguageError::Text));
    let english = Language::new("en", "").unwrap();
    for bad in ["a\nb", "[AUTH] a", &"x".repeat(401)] {
        assert_eq!(
            english.clone().translate("send PASS", bad),
            Err(LanguageError::Text)
        );
    }
    assert_eq!(
        english.translate("no such text", "x"),
        Err(LanguageError::UnknownText)
    );
}

#[test]
fn a_client_lists_and_chooses_a_language() {
    let mut server = Server::new(
        ServerConfig {
            languages: languages(),
            ..ServerConfig::default()
        },
        maildrop(),
    );
    let mut client = Client::new(ClientConfig::default());
    exchange(&mut client, &mut server, 1);
    client.send(Command::Lang(None)).unwrap();
    let events = exchange(&mut client, &mut server, 1);
    assert!(
        matches!(&events[..], [Event::Languages(lines)] if lines[0] == "es Espa\u{f1}ol".as_bytes()),
        "{events:?}"
    );
    client.send(Command::Lang(Some("es".into()))).unwrap();
    assert!(matches!(
        exchange(&mut client, &mut server, 1)[..],
        [Event::Ok(..)]
    ));
}

#[test]
fn utf8_saslprep() {
    let utf8 = || ServerConfig {
        utf8: true,
        apop_timestamp: Some("<1@h>".into()),
        ..cleartext()
    };
    let password = |name: &str, password: &str| {
        Some(Request::Password {
            name: name.into(),
            password: Secret::new(password),
        })
    };

    // The server prepares what it is sent (RFC 6856 section 2.2), as query strings.
    let mut peer = server(utf8());
    let request = send(
        &mut peer,
        "USER Jose\u{301}\r\nPASS \u{2168}\u{3000}I\u{ad}X \u{221}\r\n",
    );
    assert_eq!(request.unwrap(), password("Jos\u{e9}", "IX IX \u{221}"));
    let mut peer = server(utf8());
    let request = send(
        &mut peer,
        "APOP \u{aa} 00000000000000000000000000000000\r\n",
    )
    .unwrap();
    assert!(matches!(request, Some(Request::Apop { name, .. }) if name == "a"));

    // Prohibited output, mixed directions and what prepares to nothing are refused.
    for line in [
        "USER a\u{202e}",
        "USER \u{627}1",
        "USER \u{ad}",
        "APOP \u{e000} 00000000000000000000000000000000",
    ] {
        let mut peer = server(utf8());
        assert_eq!(send(&mut peer, &format!("{line}\r\n")), Ok(None));
        assert!(output(&mut peer).starts_with("-ERR "), "{line:?}");
    }
    let mut peer = server(utf8());
    assert_eq!(send(&mut peer, "USER u\r\nPASS a\u{7f}b\r\n"), Ok(None));
    assert!(output(&mut peer).ends_with("-ERR syntax error\r\n"));
    peer.receive(b"USER u\r\nPASS \xff\r\n");
    assert_eq!(peer.poll(), Ok(None));
    assert!(output(&mut peer).ends_with("-ERR syntax error\r\n"));

    // The client sends the prepared form, once the server has announced UTF8 USER.
    let mut client = Client::new(ClientConfig {
        tls_active: true,
        ..ClientConfig::default()
    });
    client.receive(b"+OK hi\r\n");
    client.poll().unwrap();
    client.send(Command::Capa).unwrap();
    client.receive(b"+OK\r\nUTF8 USER\r\n.\r\n");
    client.poll().unwrap();
    let _ = client.take_output();
    for refused in [
        "a\u{202e}",
        "\u{627}1",
        "a\u{3000}b",
        "a\r\nDELE 1",
        "a\u{2028}b",
    ] {
        assert!(
            client.send(Command::User(refused.into())).is_err(),
            "{refused:?}"
        );
    }
    assert!(client.send(Command::User("\u{ad}".into())).is_err());
    assert_eq!(client.take_output(), b"");
    client.send(Command::User("Jose\u{301}".into())).unwrap();
    assert_eq!(client.take_output(), "USER Jos\u{e9}\r\n".as_bytes());
    client.receive(b"+OK\r\n");
    client.poll().unwrap();
    client
        .send(Command::Pass(Secret::new("\u{2168}\u{a0}x")))
        .unwrap();
    assert_eq!(client.take_output(), b"PASS IX x\r\n");
    client.receive(b"-ERR no\r\n");
    client.poll().unwrap();
    client
        .send(Command::Apop {
            name: "\u{ff41}".into(),
            digest: ApopDigest([0; 16]),
        })
        .unwrap();
    assert_eq!(
        client.take_output(),
        format!("APOP a {}\r\n", "0".repeat(32)).as_bytes()
    );
}

#[test]
fn a_failed_stls_session_cannot_be_reported_as_established() {
    let mut server = server(ServerConfig {
        stls: true,
        ..ServerConfig::default()
    });
    assert_eq!(send(&mut server, "STLS\r\n"), Ok(Some(Request::StartTls)));
    let failed = Err(ServerError::Protocol(ProtocolError::PlaintextAfterStls));
    assert_eq!(send(&mut server, "USER mallory\r\n"), failed);
    assert_eq!(server.tls_established().map(|()| None), failed);
}

#[test]
fn stls_is_not_announced_after_utf8() {
    let mut server = server(ServerConfig {
        stls: true,
        utf8: true,
        ..ServerConfig::default()
    });
    send(&mut server, "CAPA\r\n").unwrap();
    assert!(output(&mut server).contains("\r\nSTLS\r\n"));
    send(&mut server, "UTF8\r\n").unwrap();
    let _ = server.take_output();
    send(&mut server, "CAPA\r\n").unwrap();
    assert!(!output(&mut server).contains("\r\nSTLS\r\n"));
}

#[test]
fn a_mechanism_is_named_as_configured() {
    let mut server = server(ServerConfig {
        tls_active: true,
        sasl: vec!["PLAIN".into()],
        ..ServerConfig::default()
    });
    assert_eq!(
        send(&mut server, "AUTH plain\r\n"),
        Ok(Some(Request::Auth {
            mechanism: "PLAIN".into(),
            initial: None
        }))
    );
}

/// A server in the transaction state over `maildrop`.
fn logged_in_over(maildrop: Vec<Message>) -> Server {
    let mut server = Server::new(cleartext(), maildrop);
    send(&mut server, "USER a\r\nPASS b\r\n").unwrap();
    server.accept().unwrap();
    let _ = server.take_output();
    server
}

#[test]
fn pipelined_answers_wait_for_the_output_to_be_taken() {
    let text = ("x".repeat(998) + "\r\n").repeat(100);
    let many: Vec<Message> = (0..5000)
        .map(|n| Message::new(SECOND, &format!("uid-{n}")).unwrap())
        .collect();
    for (command, maildrop) in [
        ("RETR 1", vec![Message::new(text.clone(), "u").unwrap()]),
        ("TOP 1 1000", vec![Message::new(text.clone(), "u").unwrap()]),
        ("LIST", many.clone()),
        ("UIDL", many.clone()),
    ] {
        // One answer alone, to measure it.
        let mut server = logged_in_over(maildrop.clone());
        send(&mut server, &format!("{command}\r\n")).unwrap();
        let one = server.take_output();

        let mut server = logged_in_over(maildrop);
        let batch = format!("{command}\r\n").repeat(200) + "NOOP\r\nQUIT\r\n";
        server.receive(batch.as_bytes());
        let mut answers = Vec::new();
        let quit = loop {
            let request = server.poll().unwrap();
            // A pause is told apart from input that ran out.
            let paused = server.paused();
            assert!(!paused || request.is_none(), "{command}");
            // Polling again without taking the output adds nothing.
            let again = if request.is_none() {
                server.poll().unwrap()
            } else {
                None
            };
            assert_eq!(again, None, "{command}");
            let output = server.take_output();
            assert!(output.len() < 200_000, "{command}: {}", output.len());
            assert!(!output.is_empty(), "{command}: no progress");
            assert!(!paused || output.len() >= OUTPUT_LIMIT, "{command}");
            answers.extend(output);
            if let Some(request) = request {
                break request;
            }
        };
        assert_eq!(quit, Request::Quit { removed: vec![] });
        // Every answer, whole and in order.
        let mut wanted = one.repeat(200);
        wanted.extend_from_slice(b"+OK\r\n+OK signing off\r\n");
        assert!(answers == wanted, "{command}");
        assert!(!server.paused(), "{command}");
    }
}

#[test]
fn a_maildrop_is_given_at_sign_in() {
    let mut server = Server::new(cleartext(), Vec::new());
    let _ = server.take_output();
    assert_eq!(
        server.accept_with(maildrop()),
        Err(ServerError::NotAsked),
        "no sign-in is waiting"
    );
    send(&mut server, "USER a\r\nPASS b\r\n").unwrap();
    server.accept_with(maildrop()).unwrap();
    let _ = server.take_output();
    send(&mut server, "STAT\r\n").unwrap();
    let size = FIRST.len() + SECOND.len();
    assert_eq!(output(&mut server), format!("+OK 2 {size}\r\n"));
}

#[test]
fn quit_is_answered_after_the_removal() {
    let config = || ServerConfig {
        confirm_update: true,
        ..cleartext()
    };
    for (all_removed, answer) in [
        (true, "+OK signing off\r\n"),
        (false, "-ERR some deleted messages not removed\r\n"),
    ] {
        let mut server = logged_in(config());
        assert_eq!(server.updated(true), Err(ServerError::NotAsked));
        let request = send(&mut server, "DELE 2\r\nQUIT\r\nSTAT\r\n").unwrap();
        assert_eq!(request, Some(Request::Update { removed: vec![2] }));
        // Nothing says it went well before the caller has.
        assert_eq!(output(&mut server), "+OK message deleted\r\n");
        assert_eq!(server.poll(), Ok(None));
        server.updated(all_removed).unwrap();
        assert_eq!(output(&mut server), answer);
        assert_eq!(server.updated(true), Err(ServerError::NotAsked));
    }
    // With nothing to remove there is nothing to wait for.
    let mut server = logged_in(config());
    let request = send(&mut server, "QUIT\r\n").unwrap();
    assert_eq!(request, Some(Request::Quit { removed: vec![] }));
    assert_eq!(output(&mut server), "+OK signing off\r\n");
}

#[test]
fn eight_bit_content_is_sent_only_where_utf8_is_not_offered() {
    let text = "Subject: x\r\n\r\ncaf\u{e9}\r\n";
    let retr = |utf8, send_8bit, streamed: bool| {
        let message = if streamed {
            Message::streamed(text.len() as u64, "u").unwrap()
        } else {
            Message::new(text, "u").unwrap()
        };
        let config = ServerConfig {
            utf8,
            send_8bit,
            ..cleartext()
        };
        let mut server = Server::new(config, vec![message]);
        send(&mut server, "USER a\r\nPASS b\r\n").unwrap();
        server.accept().unwrap();
        let _ = server.take_output();
        if send(&mut server, "RETR 1\r\n").unwrap().is_some() {
            for line in text.split_inclusive('\n') {
                if server.message_line(line.as_bytes()).is_err() {
                    return (server.sends_non_ascii(), output(&mut server));
                }
            }
            server.message_end().unwrap();
        }
        (server.sends_non_ascii(), output(&mut server))
    };
    for streamed in [false, true] {
        let (sends, answer) = retr(false, true, streamed);
        assert!(sends);
        assert_eq!(answer, format!("+OK message follows\r\n{text}.\r\n"));
        // RFC 6856 section 2.1 holds for a server that offers UTF8, whatever else it is told.
        for (utf8, send_8bit) in [(true, true), (true, false), (false, false)] {
            let (sends, answer) = retr(utf8, send_8bit, streamed);
            assert!(!sends);
            assert!(!answer.contains('\u{e9}'), "{answer}");
        }
    }
}

/// A password is often typed where the name belongs, so no `Debug` output of a request shows the name.
#[test]
fn a_request_never_shows_the_name_in_debug_output() {
    let mut server = server(cleartext());
    let typed = "hunter2-typed-as-a-name";
    let request = send(&mut server, &format!("USER {typed}\r\nPASS other\r\n"))
        .unwrap()
        .unwrap();
    for shown in [format!("{request:?}"), format!("{request:#?}")] {
        assert!(!shown.contains(typed), "{shown}");
        assert!(!shown.contains("other"), "{shown}");
        assert!(shown.contains("Password"), "{shown}");
    }
    let mut server = Server::new(
        ServerConfig {
            apop_timestamp: Some("<1@h>".into()),
            ..ServerConfig::default()
        },
        Vec::new(),
    );
    let _ = server.take_output();
    let request = send(
        &mut server,
        &format!("APOP {typed} 00000000000000000000000000000000\r\n"),
    )
    .unwrap()
    .unwrap();
    let shown = format!("{request:?}");
    assert!(!shown.contains(typed), "{shown}");
    assert!(shown.contains("Apop"), "{shown}");
}
