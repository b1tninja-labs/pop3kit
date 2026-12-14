//! Sans-I/O POP3 client and server protocol library in Rust.
//!
//! The caller moves octets: nothing here opens a socket, reads a clock or draws randomness. The peer is assumed
//! hostile, so every line, list and count has a bound, and a line that does not end in CRLF is an error.
//!
//! [`Client`] is the client session, [`Server`] a small server engine usable as an in-memory peer. [`Command`],
//! [`Reply`] and the listing types are the codec both are built on.
//!
//! Octets received are held until they are polled, so a caller that polls until `Ok(None)` between reads holds
//! at most one line limit plus one read. While a [`Request`] of the server waits for the caller nothing is polled, so
//! the caller should answer it before reading again. The server also stops taking up pipelined commands once
//! [`OUTPUT_LIMIT`] octets of answers are waiting: while [`Server::paused`] says so, send the output and poll again
//! before reading.
//!
//! ```
//! use pop3kit::{Client, ClientConfig, Command, Event};
//!
//! let mut client = Client::new(ClientConfig { tls_active: true, ..ClientConfig::default() });
//! client.receive(b"+OK ready\r\n");
//! assert!(matches!(client.poll()?, Some(Event::Greeting { .. })));
//! client.send(Command::Stat).unwrap_err(); // not yet authenticated
//! client.send(Command::Capa).unwrap();
//! assert_eq!(client.take_output(), b"CAPA\r\n");
//! # Ok::<(), pop3kit::ProtocolError>(())
//! ```

#![no_std]

extern crate alloc;

#[cfg(feature = "apop")]
mod apop;
mod client;
mod command;
mod error;
mod language;
mod limits;
mod listing;
mod response;
mod server;

/// The service name of POP3's SASL profile (RFC 5034 section 4), for a mechanism that takes one. None of the
/// mechanisms in `mxkit_sasl` puts it on the wire.
pub const SASL_SERVICE_NAME: &str = "pop";

pub use mxkit_core::LineError;
/// The SASL mechanisms [`Client::authenticate`] drives.
pub use mxkit_sasl as sasl;

pub use client::{Client, ClientConfig, Event, SendError, State};
pub use command::{ApopDigest, COMMAND_LIMIT, Command, CommandError, Secret, Verb};
pub use error::ProtocolError;
pub use language::{Language, LanguageError};
pub use limits::Limits;
pub use listing::{Capabilities, Capability, Expire, LoginDelay, ScanListing, Stat, UidListing};
pub use response::{Continuation, REPLY_LIMIT, Reply, ReplyError, ResponseCode, apop_timestamp};
pub use server::{
    Message, MessageError, OUTPUT_LIMIT, Request, Server, ServerConfig, ServerError, SourceError,
};
