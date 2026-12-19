# RFC spine

Read from the `primarysource` RFC collection on 2026-12-12 with `rfc_info`, `rfc_read`, `rfc_grep` and `rfc_errata`.

## Spine

| RFC | Title | Status | Obsoletes / updated by | Errata checked (which matter) | What we take from it | Milestone |
|---|---|---|---|---|---|---|
| 1939 | Post Office Protocol - Version 3 (STD 53) | Internet Standard | obsoletes 1725; updated by 1957, 2449, 6186, 8314 | 4 on file: 529 verified (§7, a unique-id is not reused while the maildrop exists; a server's duty, ours takes ids from the caller); 8627 verified (wording); 1088 held; 4852 rejected. §1 to §2 not read | commands, replies, states, byte-stuffing, listings, APOP, USER and PASS; §7 TOP (headers, the blank line, then n body lines, the whole message if n is more than there are) read again for the bounded read in `docs/top.md` | M1 |
| 2449 | POP3 Extension Mechanism | Proposed Standard | updates 1939; updated by 5034 | none. §3 to §8, §10 read | CAPA, initial capabilities, 255 and 512 octet limits, response codes IN-USE and LOGIN-DELAY, PIPELINING | M1, M3 |
| 5034 | POP3 SASL Authentication Mechanism | Proposed Standard | obsoletes 1734; updates 2449 §6.3 | none. §1 to §8 read | AUTH, the `+ ` continuation, `=` and cancel, strict base64, no success data, service name `pop`, no plaintext mechanism announced or permitted without TLS | M1, M2 |
| 2595 | Using TLS with IMAP, POP3 and ACAP | Proposed Standard | updated by 4616, 7817, 8314 | 0 verified, 2 held (§2.4 wildcards, replaced by 7817; a §2.2 wording). §2, §4 read; §9 searched only | STLS, discarding capabilities, refusing clear-text login | M1, M3 |
| 8314 | Cleartext Considered Obsolete | Proposed Standard | updates 1939, 2595 and others; updated by 8997 | 1 reported (§7.3, SMTP port history; does not matter). §3.1, §3.2, §3.4, §4, §4.1, §4.2, §5 to §5.4 read | Implicit TLS for POP on port 995; cleartext being retired; a client must not count an unvalidated certificate | M1, M3 |
| 3206 | The SYS and AUTH POP Response Codes | Proposed Standard | none | none. §1 to §8 read | SYS/TEMP, SYS/PERM, AUTH, AUTH-RESP-CODE | M1 |
| 6856 | POP3 Support for UTF-8 | Proposed Standard | obsoletes 5721 | none. §1 to §7 read | UTF8 and LANG commands and capabilities, the UTF8 response code, no STLS after UTF8, SASLprep | M1, M2, M3 |
| 4647 | Matching of Language Tags (BCP 47) | Best Current Practice | none | 1 verified (a section number). §2.1, §3.3.1 read | the syntax of a language range and basic filtering | M3 |
| 1957 | Some Observations on Implementations of POP3 | Informational | updates 1939 | none. Read | a status indicator may have no space after it | M1 |
| 6186 | SRV Records for Locating Email Services | Proposed Standard | updates 1939; updated by 8314, 8553 | searched only | out of scope | |
| 7817 | TLS Server Identity Check for Email Protocols | Proposed Standard | updates 2595 | none. All read | the driver's check: path first, then the host name used to open the connection; DNS-ID required, CN-ID optional and not taken, URI-ID never; wildcard as the left-most label | M3 |
| 9525 | Service Identity in TLS | Proposed Standard | obsoletes 6125, which 7817 cites | 0 verified, 1 held (an example). §6 read in part (6.1.1, 6.4 to 6.6) | how names and addresses match, as `certpath` does it | M3 |
| 8997 | Deprecation of TLS 1.1 for Email | Proposed Standard | updates 8314 | none. §3 read | TLS 1.2 is the lowest version the driver speaks | M3 |
| 4616 | The PLAIN SASL Mechanism | Proposed Standard | updates 2595; updated by 8996 | 1 verified (wording). §4 read | named as cleartext; built in `mxkit-sasl` | M2 |
| 4422 | Simple Authentication and Security Layer | Proposed Standard | obsoletes 2222 | none. §3 read | the exchange `Client::authenticate` drives: empty challenge, additional data sent as a challenge, abort | M2 |
| 5802 | SCRAM | Proposed Standard | updated by 7677, 9266 | 3 verified; 2640 on §5 (who may act as whom, a server's duty). §5 read | a client must treat a wrong or missing server signature as failure; built in `mxkit-sasl` | M2 |
| 7628 | SASL Mechanisms for OAuth | Proposed Standard | none | 0 verified, 2 reported. §3.2.3 read, the TLS requirement of §3 and §4 searched | OAUTHBEARER needs TLS; the `%x01` reply to an error result; built in `mxkit-sasl` | M2 |

Read 2026-12-14 for the driver's check of the server's certificate:

| RFC | Title | Status | Errata checked | What we take from it | Milestone |
|---|---|---|---|---|---|
| 9846 | TLS 1.3 | Proposed Standard, obsoletes 8446 and 5246 | 1 verified (E.2, version negotiation; does not matter here), 5 reported. §4.5.1.2 read | the server's certificate must assert digitalSignature when it has a Key Usage extension | M3 |
| 5246 | TLS 1.2 | obsoleted by 8446 and 9846 | lines of §7.4.2 read for this one rule | the same for ECDHE_RSA, the rule a TLS 1.2 handshake had | M3 |

Read 2026-12-14 for the server host: RFC 1939 §3 to §8 and §11 (errata 529 and 8627 verified, 1088 held, 4852
rejected), RFC 6856 §2.1 and §5, RFC 2449 §8.1.1 and §8.1.2, RFC 3206 §4 and §5, RFC 4616 §2, RFC 5034 §4,
RFC 8314 §3 and §3.1, RFC 2595 §4. Taken from them: the lock at sign-in and removal only in the update state with
`-ERR` when it fails; an inactivity timer closes without a response and removes nothing; `[IN-USE]`, `[AUTH]` and
`[SYS/TEMP]`, `[SYS/PERM]`; unique-ids that persist and are not reused; no non-ASCII content outside UTF-8 mode from a
server that offers `UTF8`. RFC 1939 §11 assumes messages of the Internet text format, so sending 8-bit content from a
server without `UTF8` rests on no rule of these documents (ROADMAP D5).

Read 2026-12-16 for the failed-sign-in policy: RFC 9051 §11.7 (no errata on the section). POP3 has no text of its own
on failed logins; the IMAP document says a server "SHOULD have mechanisms in place to limit or delay failed
AUTHENTICATE/LOGIN attempts" (¶6), which the host takes by analogy: a delay, never a refusal, since a limit that turns
the right password away can be used to lock a user out (NIST SP 800-63B-4 §3.2.2, not an RFC).

## Status of USER/PASS and APOP

- **USER and PASS** are optional commands of the current Internet Standard (RFC 1939 §7) and have a capability
  (RFC 2449 §6.2). No document read removes them. They send the password as it is, so RFC 2595 §2.3 and RFC 8314
  require or urge TLS around them.
- **APOP** is also an optional command of RFC 1939 §7, announced by the greeting timestamp and deliberately without a
  capability (RFC 2449 §6). No document found here obsoletes it. It rests on MD5; RFC 6151 updates MD5's security
  considerations (info only, text not read). We carry it, and compute it only with the `apop` feature, with
  `cryptokit`'s MD5.
- **AUTH** (RFC 5034) is the extensible path, and it requires implementations to support PLAIN over TLS. The client
  does through `Client::authenticate`. The TLS itself, and the certificate check, are the caller's, or those of
  `pop3kit-client` (row `pop3.tls.driver`).

## Out of scope

| RFC | Why |
|---|---|
| 1734 (old AUTH), 5721 (experimental UTF-8), 1725 (old POP3) | obsoleted |
| 2384 (POP URL), 6186 (SRV) | locating a server is the caller's business |
| 2195 (CRAM-MD5) | mechanisms belong to `mxkit-sasl` |
| 3454, 4013 (stringprep, SASLprep) | built in `mxkit-sasl`, which this crate calls |
| 5322, 6532 | message contents belong to `mxkit-message` |

## Not verified

The IANA POP3 capability and response-code registries are not imported in `primarysource`, so capabilities or codes
registered by RFCs not listed here may have been missed. `AUTH`'s mechanism name syntax (RFC 4422) was not read; the
codec accepts any printable word.
