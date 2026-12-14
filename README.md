# pop3kit

A sans-I/O POP3 client and server protocol library in Rust, `pop3kit`: no sockets, no `unsafe`, no third-party
dependency, `no_std` with `alloc`. A second crate, `pop3kit-client`, adds a blocking client over TLS.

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
  `LANG` and writes its own texts in the chosen `Language`, using the translations given. Once `OUTPUT_LIMIT` octets
  of pipelined answers are waiting it stops taking up commands: while `Server::paused` is true, send the output and
  `poll` again before reading more.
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

## `pop3kit-client`

```rust,no_run
use pop3kit_client::pop3kit::{Command, sasl::PlainClient};
use pop3kit_client::{Connection, IMPLICIT_TLS_PORT, Options, Security, TrustAnchors};

let anchors = TrustAnchors::from_pem_file("roots.pem".as_ref())?;
let options = Options::new(anchors);
let mut pop = Connection::connect("pop.example.org", IMPLICIT_TLS_PORT, Security::Implicit, &options)?;
pop.authenticate(PlainClient::new("", "user", "password")?)?;
pop.next_event()?; // Event::Authenticated, or Event::Refused
pop.quit()?;
```

- Implicit TLS (port 995) or `STLS` (port 110). A `Connection` exists only inside TLS 1.2 or newer, so nothing but
  `STLS` is ever sent in clear, and a server that refuses it is given up on.
- The server is always checked: a path to a trust anchor you name, the host name (or IP address) you asked for in the
  certificate's `subjectAltName`, and the handshake signature (RFC 7817). A certificate whose extended key usage
  leaves out `serverAuth`, or whose key usage leaves out `digitalSignature`, is refused. No setting skips this. Give the name your
  user or configuration gave, never one learned from the network.
- **Revocation is not checked**, no system certificate store is read, and a self-signed server certificate is refused.
- What the server sends while it owes nothing, such as the `-ERR` of an idle timeout, ends the connection at the next
  command; it is never read as that command's answer.
- Time is bounded before TLS, for each event and for each whole answer, and a message by size (`Options`). Looking up
  the host is the system's and is not timed.
- It has been tried against its own loopback peers only, not against a real POP3 server. `tlskit` has had no external
  audit.

The crates are not published. They depend by path on sibling checkouts beside this one: `mxkit` and `cryptokit`, and
for the client `tlskit`, `certpath`, `x509kit`, `berkit` and `pemkit`.
`PLAN.md` holds the design, `ROADMAP.md` what is built and what is not, `docs/rfc-map.md` the specifications.

Licensed under Apache-2.0.
