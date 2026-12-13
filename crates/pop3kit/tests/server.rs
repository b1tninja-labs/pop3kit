//! The server engine alone, and a client talking to it.

use mxkit_core::base64;
use pop3kit::sasl::{
    PlainClient, PlainRequest, ScramClient, ScramCredentials, ScramHash, ScramMechanism,
    ScramServer,
};
use pop3kit::{
    Client, ClientConfig, Command, Event, Limits, Message, ProtocolError, Request, Secret, Server,
    ServerConfig, ServerError, State,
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
    while let Some(request) = server.poll().unwrap() {
        match request {
            Request::Auth { .. } => server.challenge("").unwrap(),
            Request::Password { .. } | Request::Apop { .. } | Request::AuthResponse(_) => {
                server.accept().unwrap();
            }
            Request::StartTls | Request::Quit { .. } => break,
        }
    }
    for piece in server.take_output().chunks(chunk) {
        client.receive(piece);
        while let Some(event) = client.poll().unwrap() {
            events.push(event);
        }
    }
    events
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
        "99999999999",
    ];
    let mut x: u64 = 0x2545_f491_4f6c_dd1d;
    for _ in 0..3000 {
        let mut server = server(ServerConfig {
            stls: true,
            utf8: true,
            sasl: vec!["X".into()],
            apop_timestamp: Some("<1@h>".into()),
            ..cleartext()
        });
        for _ in 0..60 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            server.receive(words[usize::try_from(x % words.len() as u64).unwrap()].as_bytes());
            if x & 0x100 != 0 {
                let _ = server.poll();
                let _ = match (x >> 16) % 4 {
                    0 => server.accept(),
                    1 => server.challenge("AAAA"),
                    2 => server.tls_established(),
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
