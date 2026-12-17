//! A POP3 server for mail that `smtpkit-server` delivered: sockets, TLS, limits and configuration around the
//! `pop3kit` protocol engine, with identity and mail store supplied through the traits of `mxkit-host`.
//!
//! * [`Settings`]: the configuration file.
//! * [`Host`]: the listeners and their connections.
//! * [`tls`]: the certificate the server presents.
//!
//! The maildrop is locked for a session, messages are removed only when `QUIT` ends the transaction state
//! (RFC 1939 sections 4 and 6), and a message is read from the store in pieces as it is sent.

mod config;
mod guard;
mod host;
mod log;
mod message;
mod network;
mod session;
pub mod tls;

pub use config::{ConfigError, MAX_SETTINGS, Settings};
pub use host::{Host, StartError, StopHandle};
pub use message::MAX_LINE;
pub use network::Network;
