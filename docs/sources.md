# Sources

Read 2026-12-12 through the `primarysource` tools (`rfc_info`, `rfc_read`, `rfc_grep`, `rfc_errata`, `iana_search`).
No specification text is held in this repository. [rfc-map.md](rfc-map.md) lists each document, the sections read and
the errata.

- IANA `service-names-port-numbers`: `pop3` TCP 110, `pop3s` TCP 995 (RFC 8314).
- IANA POP3 extension registries: not imported, not read.
- Read 2026-12-13 for the M2 and M3 rows: RFC 5034 §4 and §6, RFC 4422 §3, RFC 4616 §4, RFC 5802 §5, RFC 7628 §3.2.3,
  RFC 2449 §4 and §6.6, RFC 1939 §3, RFC 2595 §4, RFC 6856 §2, §3 and §6, RFC 4647 §2.1 and §3.3.1.
- Read 2026-12-13 for the APOP and SASLprep rows: RFC 1939 §7 (APOP) and its errata, RFC 6856 §2.
- Read 2026-12-13 for the TLS driver, with `python -m primarysource.rfc` (the MCP server did not connect): RFC 7817,
  all; RFC 8314 §3, §4 to §4.2 and §5 to §5.4; RFC 8997 §3; RFC 2595 §2 and §4; RFC 9525 §6 in part. Errata of each looked up.
- Read 2026-12-14 for the server host, listed in [rfc-map.md](rfc-map.md).
- No other protocol source. Test transcripts follow the examples of RFC 1939, RFC 2449, RFC 5034 and RFC 6856.
