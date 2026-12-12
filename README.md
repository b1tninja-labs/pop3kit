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
  time. `STLS` hands the handshake to the caller and treats early clear text as an attack.
- `Server`: a small engine over an in-memory maildrop, meant as the peer in tests.
- `Command`, `Reply`, the listing types: the codec, usable alone.
- `AUTH` is carried as base64 lines; SASL mechanisms are not wired in yet. `APOP` takes a digest you computed.

Password commands are refused without TLS unless you allow them.

The crate is not published. It depends by path on `../mailkit/crates/mailkit-core`, so check out `mailkit` beside it.
`PLAN.md` holds the design, `ROADMAP.md` what is built and what is not, `docs/rfc-map.md` the specifications.

Licensed under Apache-2.0.
