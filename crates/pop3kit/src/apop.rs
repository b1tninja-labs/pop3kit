//! The `APOP` digest (RFC 1939 section 7), with the preparation of RFC 6856 section 2.2.

use cryptokit::ct;
use cryptokit::hash::Hash;
use cryptokit::md5::Md5;
use mxkit_sasl::saslprep_stored;

use crate::command::{ApopDigest, CommandError};
use crate::response::{REPLY_LIMIT, apop_timestamp};

impl ApopDigest {
    /// MD5 of the greeting's `timestamp`, angle brackets included, followed by the shared `secret`.
    ///
    /// The secret is prepared with `SASLprep` as a stored string first, as RFC 6856 section 2.2 requires where
    /// UTF-8 secrets are permitted; printable US-ASCII is not changed by it. A client uses a secret outside US-ASCII
    /// only when the server announces `UTF8 USER`, which this function cannot see.
    ///
    /// ```
    /// use pop3kit::ApopDigest;
    ///
    /// let digest = ApopDigest::compute(b"<1896.697170952@dbc.mtview.ca.us>", "tanstaaf").unwrap();
    /// assert_eq!(digest.0[..4], [0xc4, 0xc9, 0x33, 0x4b]);
    /// ```
    ///
    /// # Errors
    ///
    /// [`CommandError::Syntax`] for a `timestamp` that is not one `<...>` of visible US-ASCII, or a secret that is
    /// empty once prepared; [`CommandError::BadCharacter`] for a secret `SASLprep` refuses;
    /// [`CommandError::TooLong`] for a timestamp no greeting line could hold, or a secret over
    /// [`MAX_FIELD`](mxkit_sasl::MAX_FIELD) octets.
    pub fn compute(timestamp: &[u8], secret: &str) -> Result<Self, CommandError> {
        if timestamp.len() > REPLY_LIMIT {
            return Err(CommandError::TooLong);
        }
        if apop_timestamp(timestamp) != Some(timestamp) {
            return Err(CommandError::Syntax);
        }
        let secret = saslprep_stored(secret).map_err(|e| match e {
            mxkit_sasl::Error::TooLong(_) => CommandError::TooLong,
            _ => CommandError::BadCharacter,
        })?;
        if secret.as_bytes().is_empty() {
            return Err(CommandError::Syntax);
        }
        let mut md5 = Md5::new();
        md5.update(timestamp);
        md5.update(secret.as_bytes());
        let mut digest = [0; 16];
        digest.copy_from_slice(md5.finalize().as_bytes());
        Ok(Self(digest))
    }

    /// Whether this is the digest of `timestamp` and `secret`, compared in constant time: what a server asks of the
    /// digest a client sent. `false` also when no digest can be computed from them.
    #[must_use]
    pub fn matches(&self, timestamp: &[u8], secret: &str) -> bool {
        Self::compute(timestamp, secret).is_ok_and(|expected| ct::eq(&expected.0, &self.0))
    }
}
