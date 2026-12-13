# pop3kit plan

Written 2026-12-12.

## The problem

The portfolio's mail libraries need POP3, both to read a maildrop and to stand in for a server in tests, without a
third-party stack.

## Shape

One crate, `pop3kit`: `no_std` + `alloc`, `unsafe` forbidden, no third-party dependency, no I/O. The caller moves
octets and supplies TLS, digests, timestamps and the decision who may log in. Line framing, dot-stuffing and base64
come from `mxkit-core`, the SASL mechanisms from `mxkit-sasl`.

| Module | Holds |
|---|---|
| `command` | `Command`, parsed and written, 255 octets |
| `response` | status lines (512 octets), response codes, `AUTH` continuations, the APOP timestamp |
| `listing` | `Stat`, scan and unique-id listings, capabilities |
| `client` | the client session: one command outstanding, events out |
| `server` | a small server over an in-memory maildrop, the test peer |

## Design

- **States.** AUTHORIZATION, TRANSACTION and UPDATE are those of RFC 1939; the client adds the greeting wait, the TLS
  handshake, closed and failed. A protocol error is permanent: there is no safe place to resume.
- **Streaming.** `RETR` and `TOP` yield one unstuffed line per event, so a message is never held whole by the client.
  Listings are collected, under a count limit.
- **STLS.** The `+OK` must be the last octets received. Anything behind it, or given to the session before the caller
  reports the handshake, is fatal. After the handshake the capabilities are dropped. The server does the same for
  commands behind `STLS`. The APOP timestamp is kept, since no second greeting is sent; it crossed the network in
  clear text.
- **AUTH.** On the wire the exchange is opaque base64 lines. `Client::authenticate` hands them to a mechanism of
  `mxkit-sasl` and asks it again at `+OK`; `Client::send` leaves them to the caller. POP3 sends no data with success, so
  a mechanism's last message is a challenge answered with an empty line. The server peer leaves the mechanism to its
  caller. A SASL security layer is not implemented, so a caller must not negotiate one.
- **Clear text.** Password commands, and `AUTH` with PLAIN, LOGIN or OAUTHBEARER, are refused without TLS unless the
  caller allows them, and the server does not announce those mechanisms in clear text.
- **Secrets.** Passwords and exchange lines are `Secret`, hidden from `Debug`; the sessions' `Debug` leaves the
  buffers out; errors carry no input. Nothing is wiped from memory.
- **Server.** It answers the transaction commands itself and asks the caller only about logins and TLS. It writes a
  whole message into its output buffer, which is enough for a test peer.

## Not in scope

- POP2, and the obsolete `AUTH` forms of RFC 1734.
- POP URLs (RFC 2384) and SRV discovery (RFC 6186): the caller chooses the server.
- Storing a maildrop, locking it, expiry policy.
- Parsing message contents (`mxkit-message`).

## Ladder

`ROADMAP.md` has the milestones M1 to M4; M1 is built.
