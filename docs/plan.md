# Portfolio position

Written by hand in the shape `projecthub shells generate` gives generated projects. `D:\code\PORTFOLIO.md` is the
authority on sequencing; `../ROADMAP.md` governs the work itself.

**Tier: not assigned. Wave: not assigned.** Registered 2026-12-12.

## Depends on

- `mxkit-core` and `mxkit-sasl` (path), the latter for AUTH and SASLprep.
- `cryptokit` (path), only with the `apop` feature, for MD5.
- `pop3kit-client` only: `tlskit`, `tlskit-io`, `tlskit-pki`, `certpath` and `certpath-tlskit` (path), which bring
  `x509kit`, `pemkit`, `berkit` and, from crates.io, the first-party `cryptokit`.
- `pop3kit-server` only: `mxkit-host` (path), `tlskit`, `tlskit-io` and `tlskit-pki`; `pop3kit-client` in its tests.

## Consumed by

Nothing yet. `pop3kit-server` serves the delivery store and users file of `smtpkit-server` without depending on it.

## Before a first push

The path dependencies need sibling checkouts in CI. `.github/workflows/ci.yml` is the template's and checks out this
repository only.
