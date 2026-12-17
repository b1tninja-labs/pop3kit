//! The configuration file: one setting a line, a key, white space, its value, as `smtpkit-server` writes its own.

use std::collections::HashSet;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::ops::RangeInclusive;
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use mxkit_host::MAX_MESSAGES_CEILING;

/// Longest configuration file.
pub const MAX_SETTINGS: u64 = 1 << 20;
/// Most addresses of one kind.
const MAX_LISTENERS: usize = 16;
/// Most networks in `trusted-networks`.
const MAX_TRUSTED: usize = 64;
/// The port of POP3 over Implicit TLS (RFC 8314 section 3.1).
const IMPLICIT_TLS_PORT: u16 = 995;

/// How a server is set up. [`Settings::parse`] documents the keys.
#[derive(Debug, Clone)]
pub struct Settings {
    /// Addresses that speak TLS from the first octet.
    pub listen_tls: Vec<SocketAddr>,
    /// Addresses that offer `STLS`.
    pub listen: Vec<SocketAddr>,
    /// PEM certificate chain, leaf first.
    pub tls_certificate: PathBuf,
    /// Its PEM private key.
    pub tls_key: PathBuf,
    /// The users file of `smtpkit-server`.
    pub users: PathBuf,
    /// The delivery store.
    pub store: PathBuf,
    /// This server's own state directory, outside the store.
    pub state: PathBuf,
    /// Accept passwords outside TLS, from and on loopback addresses only.
    pub allow_cleartext_auth: bool,
    /// Offer `UTF8` (RFC 6856). Off, message content is sent as it was delivered.
    pub utf8: bool,
    /// Connections open at once.
    pub max_connections: usize,
    /// Connections open at once from one address.
    pub max_per_peer: usize,
    /// How long a signed-in client may send no command.
    pub idle_timeout: Duration,
    /// How long a client has, from connecting, to sign in.
    pub login_timeout: Duration,
    /// Failed sign-ins after which a connection is closed.
    pub auth_failures: u32,
    /// Failed sign-ins of one account from one address within `window`, after which that account's attempts from
    /// it wait. Ten times as many from one address, across accounts, slow all of its attempts. No password is
    /// refused for the failures of others.
    pub auth_failures_per_window: u32,
    /// The span of the above.
    pub window: Duration,
    /// Most messages of a maildrop served in one session.
    pub max_messages: usize,
    /// Networks whose connections failed sign-ins never slow, and the guard does not count: a webmail or proxy
    /// that the operator controls. Empty by default. See [`Network`].
    pub trusted_networks: Vec<Network>,
}

/// A network of IP addresses, as `trusted-networks` names them: an address, a slash and a prefix length, or an
/// address alone for that one host.
///
/// An IPv4 peer, and an IPv6 peer that holds one (`::ffff:a.b.c.d`), is matched against IPv4 networks; any other
/// IPv6 peer against IPv6 networks. Bits of the address past the prefix must be zero, so that a typo such as
/// `192.168.1.5/16` is an error and not a wider network than was meant. A prefix of 0, which would be every address,
/// is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Network {
    address: IpAddr,
    prefix: u8,
}

impl Network {
    /// Whether `peer` is in the network.
    #[must_use]
    pub fn contains(&self, peer: IpAddr) -> bool {
        match (self.address, peer.to_canonical()) {
            (IpAddr::V4(network), IpAddr::V4(peer)) => {
                mask32(self.prefix) & peer.to_bits() == network.to_bits()
            }
            (IpAddr::V6(network), IpAddr::V6(peer)) => {
                mask128(self.prefix) & peer.to_bits() == network.to_bits()
            }
            _ => false,
        }
    }
}

/// The top `prefix` bits of 32.
fn mask32(prefix: u8) -> u32 {
    u32::MAX
        .checked_shl(32 - u32::from(prefix.min(32)))
        .unwrap_or(0)
}

/// The top `prefix` bits of 128.
fn mask128(prefix: u8) -> u128 {
    u128::MAX
        .checked_shl(128 - u32::from(prefix.min(128)))
        .unwrap_or(0)
}

impl FromStr for Network {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (address, prefix) = match text.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (text, None),
        };
        let address: IpAddr = address
            .parse()
            .map_err(|_| "trusted-networks: not an address or an address/prefix")?;
        let width = if address.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            None => width,
            Some(prefix) => number(prefix, &(0..=width))
                .map_err(|_| "trusted-networks: a prefix length out of range, or not a number")?,
        };
        // `::ffff:a.b.c.d/n`, n of 96 or more, is the IPv4 network, which is what a peer of it is matched as.
        let (address, prefix) = match address {
            IpAddr::V6(v6) if prefix >= 96 && v6.to_ipv4_mapped().is_some() => {
                (v6.to_canonical(), prefix - 96)
            }
            _ => (address, prefix),
        };
        if prefix == 0 {
            return Err("trusted-networks: a prefix of 0 would trust every address");
        }
        let host_bits_are_zero = match address {
            IpAddr::V4(a) => a.to_bits() & !mask32(prefix) == 0,
            IpAddr::V6(a) => a.to_bits() & !mask128(prefix) == 0,
        };
        if !host_bits_are_zero {
            return Err("trusted-networks: bits set past the prefix length");
        }
        Ok(Self { address, prefix })
    }
}

/// The value of `trusted-networks`: networks separated by white space or commas.
fn networks(value: &str, list: &mut Vec<Network>) -> Result<(), &'static str> {
    let mut any = false;
    for item in value
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|item| !item.is_empty())
    {
        any = true;
        if list.len() >= MAX_TRUSTED {
            return Err("trusted-networks: too many networks");
        }
        list.push(item.parse()?);
    }
    if any {
        Ok(())
    } else {
        Err("trusted-networks: no network given")
    }
}

/// A configuration that was not taken. No value of the file is quoted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigError {
    /// The line at fault, counted from 1; 0 for the file as a whole.
    pub line: usize,
    /// What is wrong with it.
    pub reason: &'static str,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.line == 0 {
            write!(f, "settings: {}", self.reason)
        } else {
            write!(f, "settings, line {}: {}", self.line, self.reason)
        }
    }
}

impl std::error::Error for ConfigError {}

fn number<T: FromStr + PartialOrd>(
    value: &str,
    range: &RangeInclusive<T>,
) -> Result<T, &'static str> {
    value
        .parse()
        .ok()
        .filter(|n| range.contains(n))
        .ok_or("a number out of range, or not a number")
}

fn switch(value: &str) -> Result<bool, &'static str> {
    match value {
        "on" => Ok(true),
        "off" => Ok(false),
        _ => Err("neither on nor off"),
    }
}

fn address(value: &str, list: &mut Vec<SocketAddr>) -> Result<(), &'static str> {
    let address = value.parse().map_err(|_| "not an address and port")?;
    if list.len() >= MAX_LISTENERS {
        return Err("too many addresses");
    }
    if address_is_repeated(address, list) {
        return Err("a repeated address");
    }
    list.push(address);
    Ok(())
}

/// Port 0 is a fresh port each time.
fn address_is_repeated(address: SocketAddr, list: &[SocketAddr]) -> bool {
    address.port() != 0 && list.contains(&address)
}

/// Whether `address` is reachable from this host alone.
pub(crate) fn is_loopback(address: IpAddr) -> bool {
    address.to_canonical().is_loopback()
}

impl Settings {
    /// Read a configuration. Empty lines and lines whose first character is `#` are ignored; there are no comments
    /// after a value. An unknown key, a second use of a key that may occur once and a bad value are errors.
    ///
    /// | Key | Value | Default |
    /// |---|---|---|
    /// | `listen-tls` | address and port that speaks TLS at once, up to 16 lines | `127.0.0.1:995` when no address is given |
    /// | `listen` | address and port that offers `STLS`, up to 16 lines | none |
    /// | `tls-certificate`, `tls-key` | PEM files, the rest of the line | required |
    /// | `users` | the users file of `smtpkit-server`, the rest of the line | required |
    /// | `store` | the delivery store, the rest of the line | required |
    /// | `state` | this server's state directory, outside the store | required |
    /// | `allow-cleartext-auth` | `on` or `off`; `on` needs every `listen` address to be loopback, and takes the address of the socket peer for the client's: behind a local proxy, `ssh -R` or a port forward every client looks like loopback and may send passwords in clear text | `off` |
    /// | `utf8` | `on` or `off` | `off` |
    /// | `max-connections` | 1 to 10000 | 100 |
    /// | `max-per-peer` | 1 to 10000 | 10 |
    /// | `idle-timeout` | seconds, 1 to 86400; RFC 1939 section 3 asks for at least 600 | 600 |
    /// | `login-timeout` | seconds from connecting to signing in, 1 to 3600 | 60 |
    /// | `auth-failures` | failed sign-ins on one connection, 1 to 100 | 3 |
    /// | `auth-failures-per-window` | failed sign-ins of one account from one address before its attempts wait 1, 2, 4 ... at most 15 seconds each (or half the login timeout, if less); ten times as many from one address slow all of its attempts, by the same at most. Nothing is ever refused: a correct password is checked after its wait, however many have failed, and the connections waiting for one account at one address are no more than `max-per-peer`. Repeating one wrong password, among the last 10 failures of that account from that address, does not count again. 1 to 100000 | 10 |
    /// | `window` | seconds, 1 to 2592000 | 3600 |
    /// | `max-messages` | 1 to 200000 | 20000 |
    /// | `trusted-networks` | CIDR networks, IPv4 or IPv6, separated by spaces or commas, on one line, up to 64 (`10.0.0.0/8, 2001:db8::/32`; a bare address is that one host; bits past the prefix must be zero; `/0` is refused). Connections from them get no delay from failed sign-ins and are not counted by it; they are still limited in number and by `auth-failures`. For a webmail or proxy you control. **Behind a reverse proxy, a Docker port forward or `ssh -R` every client appears as the proxy**: trusting the proxy then trusts every client behind it, and leaving it out makes the proxy's address, and all its users, one address that the delays count together | none |
    ///
    /// # Errors
    ///
    /// [`ConfigError`].
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let whole = |reason| ConfigError { line: 0, reason };
        if text.len() as u64 > MAX_SETTINGS {
            return Err(whole("the file is too large"));
        }
        let mut draft = Draft::default();
        let mut seen = HashSet::new();
        for (index, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let at = |reason| ConfigError {
                line: index + 1,
                reason,
            };
            let (key, value) = line
                .split_once(char::is_whitespace)
                .ok_or_else(|| at("a key without a value"))?;
            if !matches!(key, "listen" | "listen-tls") && !seen.insert(key.to_owned()) {
                return Err(at("a key given twice"));
            }
            draft.set(key, value.trim_start()).map_err(at)?;
        }
        draft.finish().map_err(whole)
    }
}

/// The settings as far as they have been read.
struct Draft {
    settings: Settings,
}

impl Default for Draft {
    fn default() -> Self {
        Self {
            settings: Settings {
                listen_tls: Vec::new(),
                listen: Vec::new(),
                tls_certificate: PathBuf::new(),
                tls_key: PathBuf::new(),
                users: PathBuf::new(),
                store: PathBuf::new(),
                state: PathBuf::new(),
                allow_cleartext_auth: false,
                utf8: false,
                max_connections: 100,
                max_per_peer: 10,
                idle_timeout: Duration::from_secs(600),
                login_timeout: Duration::from_secs(60),
                auth_failures: 3,
                auth_failures_per_window: 10,
                window: Duration::from_secs(3600),
                max_messages: 20_000,
                trusted_networks: Vec::new(),
            },
        }
    }
}

impl Draft {
    fn set(&mut self, key: &str, value: &str) -> Result<(), &'static str> {
        let s = &mut self.settings;
        match key {
            "listen-tls" => address(value, &mut s.listen_tls)?,
            "listen" => address(value, &mut s.listen)?,
            "tls-certificate" => s.tls_certificate = value.into(),
            "tls-key" => s.tls_key = value.into(),
            "users" => s.users = value.into(),
            "store" => s.store = value.into(),
            "state" => s.state = value.into(),
            "allow-cleartext-auth" => s.allow_cleartext_auth = switch(value)?,
            "utf8" => s.utf8 = switch(value)?,
            "max-connections" => s.max_connections = number(value, &(1..=10_000))?,
            "max-per-peer" => s.max_per_peer = number(value, &(1..=10_000))?,
            "idle-timeout" => s.idle_timeout = Duration::from_secs(number(value, &(1..=86_400))?),
            "login-timeout" => s.login_timeout = Duration::from_secs(number(value, &(1..=3600))?),
            "auth-failures" => s.auth_failures = number(value, &(1..=100))?,
            "auth-failures-per-window" => {
                s.auth_failures_per_window = number(value, &(1..=100_000))?;
            }
            "window" => s.window = Duration::from_secs(number(value, &(1..=2_592_000))?),
            "max-messages" => s.max_messages = number(value, &(1..=MAX_MESSAGES_CEILING))?,
            "trusted-networks" => networks(value, &mut s.trusted_networks)?,
            _ => return Err("an unknown key"),
        }
        Ok(())
    }

    fn finish(self) -> Result<Settings, &'static str> {
        let mut settings = self.settings;
        for (path, missing) in [
            (&settings.tls_certificate, "no tls-certificate"),
            (&settings.tls_key, "no tls-key"),
            (&settings.users, "no users"),
            (&settings.store, "no store"),
            (&settings.state, "no state"),
        ] {
            if path.as_os_str().is_empty() {
                return Err(missing);
            }
        }
        if settings.listen.is_empty() && settings.listen_tls.is_empty() {
            settings
                .listen_tls
                .push((Ipv4Addr::LOCALHOST, IMPLICIT_TLS_PORT).into());
        }
        if settings.allow_cleartext_auth && !settings.listen.iter().all(|a| is_loopback(a.ip())) {
            return Err("allow-cleartext-auth needs every listen address to be loopback");
        }
        Ok(settings)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn net(text: &str) -> Network {
        text.parse().unwrap()
    }

    #[test]
    fn a_network_holds_the_addresses_of_its_prefix_and_of_its_family() {
        let v4 = net("10.1.0.0/16");
        assert!(v4.contains(ip("10.1.0.0")) && v4.contains(ip("10.1.255.255")));
        assert!(!v4.contains(ip("10.2.0.0")) && !v4.contains(ip("10.0.255.255")));
        // An IPv4 peer that arrives as IPv6 is the IPv4 peer.
        assert!(v4.contains(ip("::ffff:10.1.2.3")));
        assert!(!v4.contains(ip("::ffff:10.2.2.3")));
        let host = net("192.0.2.7");
        assert!(host.contains(ip("192.0.2.7")) && !host.contains(ip("192.0.2.8")));
        let v6 = net("2001:db8:1::/48");
        assert!(v6.contains(ip("2001:db8:1:ffff::1")) && !v6.contains(ip("2001:db8:2::1")));
        assert!(!v6.contains(ip("10.1.0.1")));
        assert!(net("::1").contains(ip("::1")) && !net("::1").contains(ip("::2")));
        // The mapped form of a network is the IPv4 network.
        let mapped = net("::ffff:10.0.0.0/104");
        assert!(mapped.contains(ip("10.9.9.9")) && !mapped.contains(ip("11.0.0.1")));
        assert_eq!(mapped, net("10.0.0.0/8"));
        assert!(
            net("0.0.0.0/1").contains(ip("127.0.0.1"))
                && !net("0.0.0.0/1").contains(ip("128.0.0.1"))
        );
    }

    #[test]
    fn a_network_is_read_strictly() {
        for bad in [
            "",
            "/8",
            "10.0.0.0/",
            "10.0.0.0/-1",
            "10.0.0.0/33",
            "10.0.0.0/0",
            "::/0",
            "::/129",
            "10.0.0.1/8",
            "2001:db8::1/32",
            "10.0.0/8",
            "fe80::1%eth0",
            "10.0.0.0/8/8",
            "a.b.c.d",
            "::ffff:0.0.0.0/96",
        ] {
            assert!(bad.parse::<Network>().is_err(), "{bad:?}");
        }
        let mut list = Vec::new();
        networks("10.0.0.0/8,\t192.0.2.1  ,::1", &mut list).unwrap();
        assert_eq!(list.len(), 3);
        assert!(networks(" , ", &mut Vec::new()).is_err());
        let many = vec!["192.0.2.1"; MAX_TRUSTED + 1].join(" ");
        assert!(networks(&many, &mut Vec::new()).is_err());
    }
}
