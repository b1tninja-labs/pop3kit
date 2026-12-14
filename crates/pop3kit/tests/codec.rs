//! Commands, status lines and listings, without a session.

use pop3kit::{
    ApopDigest, COMMAND_LIMIT, Capabilities, Capability, Command, CommandError, Continuation,
    Expire, ProtocolError, REPLY_LIMIT, Reply, ReplyError, ScanListing, Secret, Stat, UidListing,
    apop_timestamp,
};

fn encode(command: &Command) -> Result<Vec<u8>, CommandError> {
    let mut out = Vec::new();
    command.encode(false, &mut out)?;
    Ok(out)
}

/// The APOP digest of the RFC 1939 section 7 example.
const DIGEST: ApopDigest = ApopDigest([
    0xc4, 0xc9, 0x33, 0x4b, 0xac, 0x56, 0x0e, 0xcc, 0x97, 0x9e, 0x58, 0x00, 0x1b, 0x3e, 0x22, 0xfb,
]);

fn every_command() -> Vec<(&'static str, Command)> {
    vec![
        ("QUIT", Command::Quit),
        ("STAT", Command::Stat),
        ("LIST", Command::List(None)),
        ("LIST 2", Command::List(Some(2))),
        ("RETR 1", Command::Retr(1)),
        ("DELE 1", Command::Dele(1)),
        ("NOOP", Command::Noop),
        ("RSET", Command::Rset),
        (
            "TOP 1 0",
            Command::Top {
                message: 1,
                lines: 0,
            },
        ),
        ("UIDL", Command::Uidl(None)),
        ("UIDL 3", Command::Uidl(Some(3))),
        ("USER mrose", Command::User("mrose".into())),
        (
            "PASS two  words ",
            Command::Pass(Secret::new("two  words ")),
        ),
        (
            "APOP mrose c4c9334bac560ecc979e58001b3e22fb",
            Command::Apop {
                name: "mrose".into(),
                digest: DIGEST,
            },
        ),
        ("CAPA", Command::Capa),
        ("STLS", Command::Stls),
        (
            "AUTH PLAIN",
            Command::Auth {
                mechanism: "PLAIN".into(),
                initial: None,
            },
        ),
        (
            "AUTH PLAIN dGVzdAB0ZXN0AHRlc3Q=",
            Command::Auth {
                mechanism: "PLAIN".into(),
                initial: Some(Secret::new("dGVzdAB0ZXN0AHRlc3Q=")),
            },
        ),
        (
            "AUTH EXTERNAL =",
            Command::Auth {
                mechanism: "EXTERNAL".into(),
                initial: Some(Secret::new("=")),
            },
        ),
        ("UTF8", Command::Utf8),
        ("LANG", Command::Lang(None)),
        ("LANG es", Command::Lang(Some("es".into()))),
    ]
}

#[test]
fn every_command_round_trips() {
    for (line, command) in every_command() {
        assert_eq!(
            Command::parse(line.as_bytes(), false).as_ref(),
            Ok(&command),
            "{line}"
        );
        assert_eq!(encode(&command).unwrap(), format!("{line}\r\n").as_bytes());
    }
    assert_eq!(Command::parse(b"retr 1", false), Ok(Command::Retr(1)));
}

#[test]
fn command_line_limit_is_255_octets() {
    // "USER " and CRLF are 7 octets.
    let fits = Command::User("a".repeat(COMMAND_LIMIT - 7));
    let line = encode(&fits).unwrap();
    assert_eq!(line.len(), 255);
    assert_eq!(Command::parse(&line[..253], false), Ok(fits));

    let over = Command::User("a".repeat(COMMAND_LIMIT - 6));
    assert_eq!(encode(&over), Err(CommandError::TooLong));
    let mut long = line[..253].to_vec();
    long.push(b'a');
    assert_eq!(Command::parse(&long, false), Err(CommandError::TooLong));
}

#[test]
fn malformed_commands_are_refused() {
    let syntax: [&[u8]; 14] = [
        b"STAT ",
        b"STAT 1",
        b"LIST  1",
        b"LIST 0",
        b"LIST -1",
        b"LIST +1",
        b"RETR",
        b"RETR 4294967296",
        b"TOP 1",
        b"APOP mrose C4C9334BAC560ECC979E58001B3E22FB",
        b"APOP mrose c4c9",
        b"AUTH",
        b"AUTH PLAIN not!base64",
        b"PASS",
    ];
    for line in syntax {
        assert_eq!(
            Command::parse(line, false),
            Err(CommandError::Syntax),
            "{}",
            String::from_utf8_lossy(line)
        );
    }
    for line in [&b""[..], b"HELO x", b"STATS", b" STAT"] {
        assert_eq!(Command::parse(line, false), Err(CommandError::Unknown));
    }
    for line in [&b"USER a\0"[..], b"USER a\rDELE", b"USER a\tb"] {
        assert_eq!(Command::parse(line, false), Err(CommandError::BadCharacter));
    }
}

#[test]
fn injection_in_caller_values_is_refused() {
    let commands = [
        Command::User("mrose\r\nDELE 1".into()),
        Command::User("two words".into()),
        Command::User("nul\0".into()),
        Command::Pass(Secret::new("x\r\nQUIT")),
        Command::Pass(Secret::new("x\ny")),
        Command::Apop {
            name: "a\rb".into(),
            digest: DIGEST,
        },
        Command::Auth {
            mechanism: "PLAIN\r\n".into(),
            initial: None,
        },
        Command::Auth {
            mechanism: "PLAIN".into(),
            initial: Some(Secret::new("AAAA\r\nQUIT")),
        },
        Command::Lang(Some("en\r\n".into())),
        Command::Retr(0),
    ];
    for command in commands {
        let mut out = b"kept".to_vec();
        assert!(command.encode(true, &mut out).is_err(), "{command:?}");
        assert_eq!(out, b"kept");
    }
}

#[test]
fn utf8_arguments_need_permission() {
    let user = Command::User("jos\u{e9}".into());
    assert_eq!(encode(&user), Err(CommandError::BadCharacter));
    let mut out = Vec::new();
    user.encode(true, &mut out).unwrap();
    assert_eq!(Command::parse(&out[..out.len() - 2], true), Ok(user));
    assert_eq!(
        Command::parse(b"USER \xff\xfe", true),
        Err(CommandError::BadCharacter)
    );
}

#[test]
fn secrets_are_not_shown_by_debug() {
    let shown = format!("{:?}", Command::Pass(Secret::new("tanstaaf")));
    assert!(!shown.contains("tanstaaf"), "{shown}");
    let auth = Command::Auth {
        mechanism: "PLAIN".into(),
        initial: Some(Secret::new("dGVzdA==")),
    };
    assert!(!format!("{auth:?}").contains("dGVzdA"));
    let apop = Command::Apop {
        name: "mrose".into(),
        digest: DIGEST,
    };
    assert!(!format!("{apop:?}").contains("196, 201"));
}

#[test]
fn status_lines_round_trip() {
    for (line, ok, text) in [
        (&b"+OK"[..], true, &b""[..]),
        (b"+OK 2 320", true, b"2 320"),
        (b"-ERR no such message", false, b"no such message"),
    ] {
        let reply = Reply::parse(line).unwrap();
        assert_eq!((reply.ok, reply.text.as_slice()), (ok, text));
        let mut out = Vec::new();
        reply.encode(&mut out).unwrap();
        assert_eq!(&out[..out.len() - 2], line);
    }
    for line in [&b"+ok"[..], b"-err", b"+OKAY", b"OK", b"+ AAAA", b""] {
        assert_eq!(Reply::parse(line), Err(ReplyError::Syntax));
    }
    assert_eq!(Reply::parse(b"+OK a\0"), Err(ReplyError::BadCharacter));
}

#[test]
fn status_line_limit_is_512_octets() {
    // "+OK " and CRLF are 6 octets.
    let fits = Reply::success(vec![b'a'; REPLY_LIMIT - 6]);
    let mut out = Vec::new();
    fits.encode(&mut out).unwrap();
    assert_eq!(out.len(), 512);
    assert_eq!(Reply::parse(&out[..510]), Ok(fits));
    let mut over = out[..510].to_vec();
    over.push(b'a');
    assert_eq!(Reply::parse(&over), Err(ReplyError::TooLong));
    let mut none = Vec::new();
    assert_eq!(
        Reply::success(vec![b'a'; REPLY_LIMIT - 5]).encode(&mut none),
        Err(ReplyError::TooLong)
    );
    assert_eq!(
        Reply::failure("a\r\n+OK").encode(&mut none),
        Err(ReplyError::BadCharacter)
    );
    assert_eq!(none, [] as [u8; 0]);
}

#[test]
fn response_codes_are_hierarchical_and_case_insensitive() {
    let reply = Reply::parse(b"-ERR [sys/Temp/disk] try later").unwrap();
    let code = reply.code().unwrap();
    assert_eq!(code.as_str(), "sys/Temp/disk");
    assert!(code.is("SYS"));
    assert!(code.is("SYS/TEMP"));
    assert!(!code.is("SYS/PERM"));
    assert!(!code.is("AUTH"));
    assert!(
        Reply::parse(b"-ERR [IN-USE] Do you have another POP session running?")
            .unwrap()
            .code()
            .unwrap()
            .is("in-use")
    );
    for text in ["no code", "[unclosed", "[]", "[a//b]", "[a b] x", " [AUTH]"] {
        assert!(Reply::failure(text).code().is_none(), "{text}");
    }
}

#[test]
fn continuation_is_plus_space_base64() {
    let c = Continuation::parse(b"+ dGVzdA==").unwrap();
    assert_eq!(c.0.expose(), b"dGVzdA==");
    let mut out = Vec::new();
    c.encode(&mut out).unwrap();
    assert_eq!(out, b"+ dGVzdA==\r\n");
    assert_eq!(Continuation::parse(b"+ ").unwrap().0.expose(), b"");
    assert_eq!(Continuation::parse(b"+"), Err(ReplyError::Syntax));
    for bad in [&b"+ =AAA"[..], b"+ AAA=BBB=", b"+ A A=", b"+ hello"] {
        assert_eq!(Continuation::parse(bad), Err(ReplyError::BadCharacter));
    }
}

#[test]
fn apop_timestamp_is_taken_from_the_greeting() {
    let stamp = &b"<1896.697170952@dbc.mtview.ca.us>"[..];
    assert_eq!(
        apop_timestamp(b"POP3 server ready <1896.697170952@dbc.mtview.ca.us>"),
        Some(stamp)
    );
    assert_eq!(apop_timestamp(b"ready"), None);
    assert_eq!(apop_timestamp(b"a < b > c"), None);
    assert_eq!(apop_timestamp(b"<>"), None);
}

#[test]
fn listings_parse_strictly() {
    assert_eq!(
        Stat::parse(b"2 320"),
        Ok(Stat {
            messages: 2,
            octets: 320
        })
    );
    assert_eq!(Stat::parse(b"2 320 extra"), Stat::parse(b"2 320"));
    assert_eq!(
        ScanListing::parse(b"1 120"),
        Ok(ScanListing {
            number: 1,
            octets: 120
        })
    );
    let uid = UidListing::parse(b"2 QhdPYR:00WBw1Ph7x7").unwrap();
    assert_eq!((uid.number, uid.uid.as_str()), (2, "QhdPYR:00WBw1Ph7x7"));
    assert_eq!(uid.encode(), b"2 QhdPYR:00WBw1Ph7x7");

    for bad in ["", "1", "a 1", "1  2", "1 99999999999999999999"] {
        assert_eq!(
            Stat::parse(bad.as_bytes()),
            Err(ProtocolError::BadListing),
            "{bad}"
        );
    }
    assert!(ScanListing::parse(b"0 1").is_err());
    let longest = format!("1 {}", "x".repeat(70));
    assert!(UidListing::parse(longest.as_bytes()).is_ok());
    assert!(UidListing::parse(format!("{longest}x").as_bytes()).is_err());
    for bad in [&b"1 "[..], b"1 a b", b"1 a ", b"1 \x7f", b"1 \xc3\xa9"] {
        assert!(UidListing::parse(bad).is_err());
    }
}

#[test]
fn capabilities_are_typed() {
    let lines = [
        "TOP",
        "USER",
        "SASL CRAM-MD5 KERBEROS_V4",
        "RESP-CODES",
        "LOGIN-DELAY 900",
        "PIPELINING",
        "EXPIRE 60",
        "UIDL",
        "IMPLEMENTATION Shlemazle-Plotz-v302",
    ];
    let capa = Capabilities(
        lines
            .iter()
            .map(|l| Capability::parse(l.as_bytes()).unwrap())
            .collect(),
    );
    assert!(capa.has("uidl") && !capa.has("STLS"));
    assert_eq!(capa.sasl_mechanisms(), ["CRAM-MD5", "KERBEROS_V4"]);
    assert_eq!(capa.expire(), Some(Expire::Days(60)));
    let delay = capa.login_delay().unwrap();
    assert_eq!((delay.seconds, delay.per_user), (900, false));
    assert!(!capa.utf8_user());
    for (line, capability) in lines.iter().zip(&capa.0) {
        assert_eq!(capability.encode().unwrap(), line.as_bytes());
    }
    let never = Capabilities(vec![
        Capability::new("Expire", &["never"]),
        Capability::new("UTF8", &["USER"]),
    ]);
    assert_eq!(never.expire(), Some(Expire::Never));
    assert!(never.utf8_user());
    for bad in [&b""[..], b".", b"A.B", b" TOP", b"X \x01"] {
        assert!(Capability::parse(bad).is_err());
    }
    assert!(Capability::new("SASL", &["a b"]).encode().is_err());
    assert!(Capability::new("A\r\n.", &[]).encode().is_err());
}

#[test]
fn apop_digest() {
    // RFC 1939 section 7.
    let stamp = b"<1896.697170952@dbc.mtview.ca.us>";
    assert_eq!(ApopDigest::compute(stamp, "tanstaaf"), Ok(DIGEST));
    assert!(DIGEST.matches(stamp, "tanstaaf"));
    assert!(!DIGEST.matches(stamp, "tanstaag"));
    assert!(!DIGEST.matches(b"<1896.697170953@dbc.mtview.ca.us>", "tanstaaf"));
    for at in 0..16 {
        let mut other = DIGEST;
        other.0[at] ^= 1;
        assert!(!other.matches(stamp, "tanstaaf"));
    }

    // RFC 6856 section 2.2: the secret is prepared, as a stored string, so spellings agree.
    let composed = ApopDigest::compute(stamp, "caf\u{e9} IX").unwrap();
    assert!(composed.matches(stamp, "cafe\u{301}\u{a0}\u{2168}"));
    assert!(!composed.matches(stamp, "cafe IX"));

    for bad in [
        &b""[..],
        b"<>",
        b"1896@h",
        b"<a b@h>",
        b"<a@h>\r\n",
        b"x <a@h>",
        b"<a@h> ",
        b"<a\0@h>",
    ] {
        assert_eq!(
            ApopDigest::compute(bad, "s"),
            Err(CommandError::Syntax),
            "{bad:?}"
        );
    }
    let long = format!("<{}@h>", "a".repeat(600));
    assert_eq!(
        ApopDigest::compute(long.as_bytes(), "s"),
        Err(CommandError::TooLong)
    );
    assert_eq!(ApopDigest::compute(stamp, ""), Err(CommandError::Syntax));
    assert_eq!(
        ApopDigest::compute(stamp, "\u{ad}"),
        Err(CommandError::Syntax)
    );
    for secret in ["a\r\n", "a\0", "\u{627}1", "a\u{1f600}"] {
        assert_eq!(
            ApopDigest::compute(stamp, secret),
            Err(CommandError::BadCharacter),
            "{secret:?}"
        );
        assert!(!DIGEST.matches(stamp, secret));
    }
    assert_eq!(
        ApopDigest::compute(stamp, &"a".repeat(1025)),
        Err(CommandError::TooLong)
    );
}
