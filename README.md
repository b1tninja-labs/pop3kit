# pop3kit

A sans-I/O POP3 client and server protocol library in Rust, `pop3kit`: no sockets, no `unsafe`, no third-party
dependency, `no_std` with `alloc`. Two more crates do I/O: `pop3kit-client`, a blocking client over TLS, and
`pop3kit-server`, a small server for the mail `smtpkit-server` delivered.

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
- `Server`: a small engine, the peer in tests and the protocol of `pop3kit-server`. The maildrop can be given at
  sign-in (`accept_with`), and with `confirm_update` the answer to `QUIT` waits until the caller has removed the
  messages. A message is held in memory, or streamed: `RETR` and `TOP` of a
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

## `pop3kit-server`

A POP3 server over Implicit TLS and `STLS` for the delivery store of `smtpkit-server`, signing users in from the same
users file. One thread a connection.

    cargo build --release -p pop3kit-server
    pop3kit-server pop3.conf [--stop-on-stdin-eof]

One setting a line; empty lines and lines starting with `#` are ignored. `crates/pop3kit-server/src/config.rs` holds
the reader, `Settings::parse` the table of keys.

```text
# Loopback only. Write another address to be reached from elsewhere.
listen-tls 127.0.0.1:995
# STLS; a password is refused until TLS is up.
listen 127.0.0.1:110

# An ECDSA P-256 key is the better choice: tlskit's RSA signing has no blinding.
tls-certificate /etc/pop3kit/cert.pem
tls-key /etc/pop3kit/key.pem

# The files smtpkit-server is configured with.
users /etc/smtpkit/users
store /var/spool/smtpkit
# This server's own, outside the store.
state /var/lib/pop3kit

# The defaults.
max-connections 100
max-per-peer 10
idle-timeout 600
login-timeout 60
auth-failures 3
auth-failures-per-window 10
window 3600
max-messages 20000
utf8 off
allow-cleartext-auth off

# Not set by default. Networks whose failed sign-ins are never slowed or counted, for a webmail or
# proxy you control; see below.
# trusted-networks 10.0.0.0/8, 2001:db8::/32
```

A relative path is taken from the directory the server is started in.

- Failed sign-ins slow, and refuse nothing: after `auth-failures-per-window` failures of one account from one address,
  that account's attempts from there wait 1 s, 2 s, 4 s ... up to 15 s each (or half the `login-timeout`, if less),
  and ten times as many across accounts slow every attempt from the address (an IPv6 /64 counts as one). A correct
  password waits like a wrong one and is then checked, however many have failed, so nobody behind a shared address is
  locked out by another's guesses (a limit that turns the right password away can be turned against its user, NIST
  SP 800-63B-4 section 3.2.2). The wait is not counted in the login time. The connections that can be waiting for one
  account at one address are no more than `max-per-peer`; those past the spacing are released together at the cap.
  Memory is bounded by the window and 50000 remembered (address, account) pairs of fixed size. A connection is closed
  after `auth-failures` failures.
- Typing the same wrong password again is not guessing: among the last 10 wrong passwords of an account from an
  address, a repeat is not a new guess: it waits not at all, even behind a queue, and does not count, so a mail client
  that retries its mistyped password is not slowed further. Each is
  remembered only as a 64-bit hash keyed with a random key of the process, never logged or printed. Safe Rust cannot
  wipe memory, so the hashes stay in it until overwritten, and a right password clears the pair.
- `trusted-networks` (CIDRs, IPv4 and IPv6, separated by spaces or commas, at most 64; empty by default; bits past the
  prefix must be zero and a prefix of 0 is refused) are never delayed or
  counted by those rules, for a webmail or proxy you control; their connections stay limited. **Behind a reverse proxy,
  a Docker port forward or `ssh -R` every client appears as the proxy**: listing the proxy trusts every client behind
  it, and not listing it makes all of its users one address that slows together. Neither is right where clients are
  not the proxy's own; the server cannot see through it.
- `allow-cleartext-auth on` takes the address of the socket peer for the client's. Behind a reverse proxy, a Docker
  port forward, `ssh -R` or a sidecar on the same host every client looks like loopback, so passwords would be
  accepted in clear text from anywhere that proxy serves; leave it `off` there. A client that stops reading is
  dropped at the login or idle timeout, whichever applies.
- A user signs in as the full address, with `USER` and `PASS` or `AUTH PLAIN`. The users file and the certificate are
  read once, at start.
- One session at a time holds a maildrop. Messages marked deleted are removed at `QUIT` and at no other end.
- A message is sent octet for octet. One that has a bare CR or LF, does not end in CRLF or has a line over 1 MiB, which
  `smtpkit-server` stores only with `binarymime on`, is refused with `-ERR [SYS/PERM]`; it can still be deleted.
- Content that is not ASCII is sent as delivered unless `utf8 on` (ROADMAP D5).
- A session lists the oldest `max-messages` of a maildrop; the newer ones appear as those are deleted.
- One process owns a state directory. On Unix a server that was killed leaves the file `lock` in it, to be removed by
  hand before the next start.
- The server account needs read access to the store and write access to each `new`, to delete.
- Each `RETR` reads the message twice: once to see that it can be sent. Deleting many messages rewrites the state
  file for each.
- **It has had no security review**, has been tried only on loopback (by its tests, `pop3kit-client` and Python's
  `poplib`), and `tlskit` documents its server roles as test peers and has had no external audit.

The crates are not published. They depend by path on sibling checkouts beside this one: `mxkit` and `cryptokit`, and
for the client `tlskit`, `certpath`, `x509kit`, `berkit` and `pemkit`; the server takes `mxkit-host` and `tlskit`.
`PLAN.md` holds the design, `ROADMAP.md` what is built and what is not, `docs/rfc-map.md` the specifications.

Licensed under Apache-2.0.
