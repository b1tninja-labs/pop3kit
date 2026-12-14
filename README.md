# pop3kit

A sans-I/O POP3 client and server protocol library in Rust. No sockets, no `unsafe`, no third-party dependency,
`no_std` with `alloc`.

```rust
use pop3kit::{Client, ClientConfig, Command, Event};

let mut client = Client::new(ClientConfig { tls_active: true, ..ClientConfig::default() });
client.receive(b"+OK ready\r\n"); // octets from your transport
assert!(matches!(client.poll()?, Some(Event::Greeting { .. })));
client.send(Command::Capa).unwrap();
let to_send = client.take_output(); // octets for your transport
assert_eq!(to_send, b"CAPA\r\n");
```

- `Client`: the session, with typed results for `STAT`, `LIST`, `UIDL`, `CAPA`, and `RETR`/`TOP` streamed a line at a
  time. `STLS` hands the handshake to the caller and treats early clear text as an attack. When `CAPA` announces
  `PIPELINING`, several commands may be outstanding (`Limits::outstanding`) and are answered in order; the login
  commands, `UTF8` and `STLS` still go alone.
- `Server`: a small engine meant as the peer in tests. A message is held in memory, or streamed: `RETR` and `TOP` of a
  `Message::streamed` ask the caller for the lines, and pipelined commands wait. A source that gives a bad line or does
  not add up to the message's size ends the session without the final line. With `ServerConfig::languages` it answers
  `LANG` and writes its own texts in the chosen `Language`, using the translations given.
- `Command`, `Reply`, the listing types: the codec, usable alone.
- `Client::authenticate` drives `AUTH` with a mechanism of `mxkit-sasl`, re-exported as `pop3kit::sasl` (PLAIN,
  EXTERNAL, OAUTHBEARER, SCRAM, and LOGIN, XOAUTH2 and CRAM-MD5 for old servers). A success the mechanism does not accept, such as a `SCRAM` server that has not proved
  itself, ends the session. `Client::send` with `Command::Auth` still hands you the base64 challenges. The server peer
  passes the exchange to the caller. No security layer is negotiated.
- `APOP` takes a digest you computed, or with the cargo feature `apop` (MD5 from `cryptokit`) one from
  `ApopDigest::compute`; a server checks it with `ApopDigest::matches`.
- With `UTF8 USER`, user names and passwords are prepared with SASLprep (RFC 6856 section 2.2), by the client before
  it sends them and by a server that announces it before it hands them to you. Unicode 3.2 is the repertoire.

Password commands, and the `AUTH` mechanisms that send a password or token as it is, are refused without TLS unless
you allow them.

The crate is not published. It depends by path on `../mxkit/crates/mxkit-core` and `../mxkit/crates/mxkit-sasl`, which
depends on `../cryptokit` (used here too, for `apop`), so check out `mxkit` and `cryptokit` beside it.
`PLAN.md` holds the design, `ROADMAP.md` what is built and what is not, `docs/rfc-map.md` the specifications.

Licensed under Apache-2.0.
