/// Bounds the caller may tune. The command limit ([`COMMAND_LIMIT`](crate::COMMAND_LIMIT)) and the status line
/// limit ([`REPLY_LIMIT`](crate::REPLY_LIMIT)) are fixed by RFC 2449 section 4 and are not here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Longest line of a message sent by `RETR` or `TOP`, in octets including CRLF. RFC 1939 sets none.
    pub data_line: usize,
    /// Longest `AUTH` challenge or response line, including CRLF. RFC 5034 section 4 sets none.
    pub auth_line: usize,
    /// Most entries a `LIST`, `UIDL` or `LANG` listing may hold.
    pub entries: usize,
    /// Most lines a `CAPA` response may hold.
    pub capabilities: usize,
    /// Most challenges one `AUTH` exchange may hold.
    pub auth_rounds: usize,
    /// How many refused commands and logins a [`Server`](crate::Server) tolerates before it ends the session.
    pub errors: usize,
    /// Most commands a [`Client`](crate::Client) keeps outstanding when it pipelines.
    pub outstanding: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            data_line: 65_536,
            auth_line: 65_536,
            entries: 100_000,
            capabilities: 128,
            auth_rounds: 16,
            errors: 16,
            outstanding: 64,
        }
    }
}
