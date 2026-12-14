# pop3kit plan

Written 2026-12-12.

## The problem

The portfolio's mail libraries need POP3, both to read a maildrop and to stand in for a server in tests, without a
third-party stack.

## Shape

The protocol crate, `pop3kit`: `no_std` + `alloc`, `unsafe` forbidden, no third-party dependency, no I/O. The caller
moves octets and supplies TLS, timestamps and the decision who may log in. Line framing, dot-stuffing and base64
come from `mxkit-core`, the SASL mechanisms from `mxkit-sasl`.

The driver crate, `pop3kit-client`, is for a caller that wants the sockets and TLS done: a blocking client over
`tlskit`, with `certpath` judging the certificate. All the I/O is here.

| Module | Holds |
|---|---|
| `command` | `Command`, parsed and written, 255 octets |
| `response` | status lines (512 octets), response codes, `AUTH` continuations, the APOP timestamp |
| `listing` | `Stat`, scan and unique-id listings, capabilities |
| `client` | the client session: commands in, events out, in order |
| `server` | a small server: the test peer and the protocol of `pop3kit-server`; messages in memory or streamed |

A second driver crate, `pop3kit-server`, is the other end: sockets, TLS over `tlskit`, limits and a configuration
file around `Server`, with who may sign in and where mail lives supplied by the `Identity` and `MailStore` traits of
`mxkit-host`. The users file and the delivery store of `smtpkit-server` are its first implementations of them.

| `pop3kit-server` module | Holds |
|---|---|
| `config` | the settings file, strict and bounded; loopback unless told otherwise |
| `host` | the listeners and a thread a connection |
| `session` | one connection: TLS, `STLS`, sign-in, streaming, the update state |
| `message` | whether a stored message can be sent, and its lines, one bounded line at a time |
| `guard` | connections and failed sign-ins counted by address, in bounded memory |
| `tls` | the certificate and the TLS server engine |

| `pop3kit-client` module | Holds |
|---|---|
| `connection` | `Connection`: Implicit TLS or `STLS`, commands and events, time and size limits |
| `trust` | `TrustAnchors` and the judgement of the server's certificate and handshake signature |
| `error` | why a connection failed |

## Design

- **States.** AUTHORIZATION, TRANSACTION and UPDATE are those of RFC 1939; the client adds the greeting wait, the TLS
  handshake, closed and failed. A protocol error is permanent: there is no safe place to resume.
- **Streaming.** `RETR` and `TOP` yield one unstuffed line per event, so a message is never held whole by the client.
  Listings are collected, under a count limit.
- **Pipelining.** Only when announced, and up to a caller's count. `USER`, `PASS`, `APOP`, `AUTH`, `UTF8` and `STLS`
  change what may be sent next, so nothing is queued with them, though RFC 2449 would allow `USER` and `PASS`
  together; nothing follows `QUIT`. A line that began to arrive before its command was queued, or before the last line
  of an `AUTH` exchange was written, is unsolicited. An extra answer that arrives after that cannot be told from the
  right one, except where the answer names its message.
- **STLS.** The `+OK` must be the last octets received. Anything behind it, or given to the session before the caller
  reports the handshake, is fatal. After the handshake the capabilities are dropped. The server does the same for
  commands behind `STLS`. The APOP timestamp is kept, since no second greeting is sent; it crossed the network in
  clear text.
- **AUTH.** On the wire the exchange is opaque base64 lines. `Client::authenticate` hands them to a mechanism of
  `mxkit-sasl` and asks it again at `+OK`; `Client::send` leaves them to the caller. POP3 sends no data with success, so
  a mechanism's last message is a challenge answered with an empty line. The server peer leaves the mechanism to its
  caller. A SASL security layer is not implemented, so a caller must not negotiate one.
- **APOP and UTF-8.** The digest (cargo feature `apop`) is MD5 from `cryptokit` over the timestamp and the secret
  prepared as a stored string. Where `UTF8 USER` is announced, `USER`, `PASS` and the `APOP` name are prepared as query
  strings on both sides, with `mxkit-sasl`'s SASLprep.
- **Clear text.** Password commands, and `AUTH` with PLAIN, LOGIN, OAUTHBEARER or XOAUTH2, are refused without TLS unless the
  caller allows them, and the server does not announce those mechanisms in clear text.
- **Secrets.** Passwords and exchange lines are `Secret`, hidden from `Debug`; the sessions' `Debug` leaves the
  buffers out; errors carry no input. Nothing is wiped from memory.
- **Languages.** The server holds no catalogue: each `Language` comes with the caller's translations of the server's
  fixed texts, the rest stay English, and ranges are matched by basic filtering.
- **TLS driver.** A `Connection` exists only once the handshake has succeeded, so it has no clear-text login and no
  setting that skips a check. The certificate needs a path to an anchor of the caller, the server name in its
  `subjectAltName` (never the Common Name; a wildcard only as the whole left-most label) and the handshake signature
  under its key. With `STLS` only that command goes in clear, without asking `CAPA` first, since that answer could be
  forged; a refusal is final. Every wait is bounded: all before TLS by one deadline, each event, each whole answer, and
  the size of a message. Revocation is not checked. A self-signed server certificate is refused even when it is given
  as an anchor. TLS 1.2 is the lowest version.
- **Server.** It answers the transaction commands itself and asks the caller about logins, TLS, streamed messages and,
  with `confirm_update`, removals.
  A message held in memory is written whole into the output buffer, once for each pipelined `RETR`, which is enough for
  a test peer. A streamed one is written as its lines are given, and nothing else is read meanwhile. Its size is
  declared beforehand, so a short or faulty source is detected and the answer is left unfinished rather than passed
  off as the message.

## Not in scope

- POP2, and the obsolete `AUTH` forms of RFC 1734.
- POP URLs (RFC 2384) and SRV discovery (RFC 6186): the caller chooses the server.
- Storing a maildrop, locking it, expiry policy: `mxkit-host`'s, which `pop3kit-server` calls.
- Parsing message contents (`mxkit-message`).

## Ladder

`ROADMAP.md` has the milestones M1 to M4; M1 to M3 are built. Interoperation is open.
