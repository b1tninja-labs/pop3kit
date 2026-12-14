//! A blocking POP3 client over TLS: Implicit TLS (RFC 8314 section 3.1) or `STLS` (RFC 2595 section 4), over the
//! sans-I/O session of [`pop3kit`] and the TLS engine of `tlskit`.
//!
//! The server's identity is always checked (RFC 7817 section 3): a certification path to an anchor the caller names
//! (RFC 5280 section 6), then the name the caller asked for against the certificate's `subjectAltName`, then the
//! handshake signature under its key. There is no setting that turns a check off, and a [`Connection`] exists only
//! once TLS does, so no command can be given to one in clear text.
//!
//! **Revocation is not checked.** No CRL or OCSP answer is fetched or asked for, so a certificate that was revoked
//! and has not expired is accepted. No system certificate store is read: the caller supplies the [`TrustAnchors`].
//!
//! ```no_run
//! use pop3kit_client::pop3kit::{Command, Event, sasl::PlainClient};
//! use pop3kit_client::{Connection, IMPLICIT_TLS_PORT, Options, Security, TrustAnchors};
//!
//! let anchors = TrustAnchors::from_pem_file("roots.pem".as_ref())?;
//! let mut pop = Connection::connect("pop.example.org", IMPLICIT_TLS_PORT, Security::Implicit, &Options::new(anchors))?;
//! pop.authenticate(PlainClient::new("", "user", "password")?)?;
//! if let Event::Authenticated(_) = pop.next_event()? {
//!     pop.send(Command::Stat)?;
//!     println!("{:?}", pop.next_event()?);
//! }
//! pop.quit()?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

mod connection;
mod error;
mod trust;

pub use connection::{Connection, IMPLICIT_TLS_PORT, Options, STLS_PORT, Security};
pub use error::{CertificateError, Error};
pub use trust::{AnchorError, TrustAnchors};

/// The protocol crate: [`Command`](pop3kit::Command), [`Event`](pop3kit::Event) and the rest.
pub use pop3kit;
