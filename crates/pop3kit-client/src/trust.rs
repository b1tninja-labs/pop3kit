//! Whether the server a connection reached is the one the caller meant: a certification path to a trust anchor
//! (RFC 5280 section 6, by `certpath`) to a certificate that may sign for a TLS server, the name in the certificate (RFC 7817 section 3, by the rules of RFC 9525),
//! and the handshake signature under its key. All three, or the handshake fails.

use std::fmt;
use std::io::Read;
use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use certpath::hostname::{self, Options, Reference};
use certpath::path_build::{self, Limits};
use certpath::result::Reason;
use certpath::revocation::AssumeNotRevoked;
use certpath::{CertView, Inputs, Purpose, TrustAnchor, validate};
use certpath_tlskit::TlskitVerifier;
use tlskit::Alert;
use tlskit::auth::{Authenticator, ServerAuth, Verdict};
use tlskit::sigverify;
use tlskit_pki::{pem, spki};
use x509kit::extvals::KeyUsageBit;

use crate::error::CertificateError;

/// `id-kp-serverAuth`.
const SERVER_AUTH: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 3, 1];
/// Most certificates of a server's chain looked at.
const MAX_CHAIN: usize = 10;
/// Most trust anchors, and the largest text of them.
const MAX_ANCHORS: usize = 500;
const MAX_ANCHOR_TEXT: u64 = 4 << 20;

/// Why [`TrustAnchors`] could not be made. It names no content.
#[derive(Debug)]
pub enum AnchorError {
    /// The file could not be read.
    Io(std::io::Error),
    /// The text is not PEM, or is over 4 MiB.
    NotPem,
    /// No certificate that can be read.
    Empty,
    /// More than 500 certificates.
    TooMany,
}

impl fmt::Display for AnchorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "cannot read the trust anchors: {e}"),
            Self::NotPem => f.write_str("the trust anchors are not PEM"),
            Self::Empty => f.write_str("no usable trust anchor"),
            Self::TooMany => f.write_str("too many trust anchors"),
        }
    }
}

impl std::error::Error for AnchorError {}

/// The certificates trusted to have issued a server's: at least one.
#[derive(Clone)]
pub struct TrustAnchors {
    certificates: Arc<Vec<Vec<u8>>>,
    skipped: usize,
}

impl fmt::Debug for TrustAnchors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TrustAnchors({})", self.certificates.len())
    }
}

impl TrustAnchors {
    /// Take DER certificates. One that cannot be read is left out and counted in [`skipped`](Self::skipped), so that
    /// a system's whole list can be given.
    ///
    /// # Errors
    ///
    /// [`AnchorError::Empty`] or [`AnchorError::TooMany`].
    pub fn from_der(certificates: impl IntoIterator<Item = Vec<u8>>) -> Result<Self, AnchorError> {
        let policy = Inputs::new(0).read_policy;
        let mut kept = Vec::new();
        let mut skipped = 0;
        for der in certificates {
            if CertView::read(&der, &policy).is_err() {
                skipped += 1;
            } else if kept.len() == MAX_ANCHORS {
                return Err(AnchorError::TooMany);
            } else {
                kept.push(der);
            }
        }
        if kept.is_empty() {
            return Err(AnchorError::Empty);
        }
        Ok(Self {
            certificates: Arc::new(kept),
            skipped,
        })
    }

    /// Take the `CERTIFICATE` blocks of a PEM text, as [`from_der`](Self::from_der). Text outside the blocks, such as
    /// the names in a system's bundle, is passed over (RFC 7468 section 5.2).
    ///
    /// # Errors
    ///
    /// [`AnchorError`].
    pub fn from_pem(text: &str) -> Result<Self, AnchorError> {
        if text.len() as u64 > MAX_ANCHOR_TEXT {
            return Err(AnchorError::NotPem);
        }
        let blocks =
            pem::parse_all_with(text, pem::Mode::Lenient).map_err(|_| AnchorError::NotPem)?;
        Self::from_der(
            blocks
                .iter()
                .filter(|b| b.label == "CERTIFICATE")
                .map(|b| b.data.clone()),
        )
    }

    /// Read a PEM file, as [`from_pem`](Self::from_pem).
    ///
    /// # Errors
    ///
    /// [`AnchorError`].
    pub fn from_pem_file(file: &Path) -> Result<Self, AnchorError> {
        let mut text = String::new();
        std::fs::File::open(file)
            .and_then(|f| f.take(MAX_ANCHOR_TEXT + 1).read_to_string(&mut text))
            .map_err(AnchorError::Io)?;
        Self::from_pem(&text)
    }

    /// How many certificates are trusted.
    #[must_use]
    #[allow(clippy::len_without_is_empty)] // It is never empty.
    pub fn len(&self) -> usize {
        self.certificates.len()
    }

    /// How many certificates were given and could not be read, so are not trusted.
    #[must_use]
    pub fn skipped(&self) -> usize {
        self.skipped
    }
}

/// The judgement of one handshake with the server `name`.
pub(crate) struct Verifier {
    anchors: TrustAnchors,
    name: String,
    /// Why the server was refused, for the caller: the engine only carries an alert.
    failure: Arc<OnceLock<CertificateError>>,
}

impl Verifier {
    pub(crate) fn new(
        anchors: TrustAnchors,
        name: &str,
        failure: Arc<OnceLock<CertificateError>>,
    ) -> Self {
        Self {
            anchors,
            name: name.to_owned(),
            failure,
        }
    }

    fn judge(&self, auth: &ServerAuth<'_>, now: SystemTime) -> Result<(), CertificateError> {
        let time = now
            .duration_since(UNIX_EPOCH)
            .ok()
            .and_then(|d| i64::try_from(d.as_secs()).ok())
            .ok_or(CertificateError::Clock)?;
        let mut inputs = Inputs::new(time);
        // RFC 9846 section 4.5.1.2: the server signs the handshake with this key, so a keyUsage extension, when there
        // is one, must assert digitalSignature. TLS 1.2 asks the same of the ECDHE suites (RFC 5246 section 7.4.2).
        inputs.purpose = Purpose {
            key_usage: Some(KeyUsageBit::DigitalSignature),
            extended_key_usage: Some(SERVER_AUTH),
            allow_any_extended_key_usage: false,
        };
        let read = |der| {
            CertView::read(der, &inputs.read_policy).map_err(|_| CertificateError::Unreadable)
        };
        if auth.certificates.len() > MAX_CHAIN {
            return Err(CertificateError::Unreadable);
        }
        let chain = auth
            .certificates
            .iter()
            .map(|der| read(der))
            .collect::<Result<Vec<_>, _>>()?;
        let leaf = chain.first().ok_or(CertificateError::Unreadable)?;
        let anchors = self
            .anchors
            .certificates
            .iter()
            .map(|der| read(der).map(|c| TrustAnchor::from_certificate(&c)))
            .collect::<Result<Vec<_>, _>>()?;

        path_build::find(
            leaf,
            &chain[1..],
            &anchors,
            &inputs,
            &Limits::default(),
            |candidate| {
                let path = candidate.path();
                let verified = validate(
                    &path,
                    &anchors[candidate.anchor],
                    &inputs,
                    &TlskitVerifier::default(),
                    &AssumeNotRevoked,
                );
                (verified.map(|_| ()), ())
            },
        )
        .map_err(|not_found| match not_found.best.map(|b| b.error.reason) {
            Some(Reason::Expired) => CertificateError::Expired,
            Some(Reason::NotYetValid) => CertificateError::NotYetValid,
            _ => CertificateError::Untrusted,
        })?;

        let address: Option<Vec<u8>> = self.name.parse::<IpAddr>().ok().map(|a| match a {
            IpAddr::V4(a) => a.octets().to_vec(),
            IpAddr::V6(a) => a.octets().to_vec(),
        });
        let reference = match &address {
            Some(octets) => Reference::Ip(octets),
            None => Reference::Dns(&self.name),
        };
        // RFC 7817 section 3, rule 5: a wildcard may be the left-most label.
        hostname::verify(leaf, &[reference], Options { wildcards: true }).map_err(|e| match e {
            hostname::Error::InvalidReference(_) => CertificateError::InvalidName,
            _ => CertificateError::NameMismatch,
        })?;

        let key = spki::public_key_of_certificate(auth.certificates[0])
            .map_err(|_| CertificateError::Unreadable)?;
        if !key.admits_scheme(auth.scheme) {
            return Err(CertificateError::BadSignature);
        }
        sigverify::verify(
            auth.scheme,
            &key.material(),
            auth.signed_content,
            auth.signature,
            auth.version,
        )
        .map_err(|_| CertificateError::BadSignature)
    }
}

impl Authenticator for Verifier {
    fn authenticate_server(&mut self, auth: &ServerAuth<'_>) -> Verdict {
        match self.judge(auth, SystemTime::now()) {
            Ok(()) => Verdict::Accept,
            Err(why) => {
                let _ = self.failure.set(why);
                Verdict::Reject(match why {
                    CertificateError::Untrusted => Alert::UnknownCa,
                    CertificateError::Expired => Alert::CertificateExpired,
                    CertificateError::BadSignature => Alert::DecryptError,
                    CertificateError::Clock | CertificateError::InvalidName => Alert::InternalError,
                    _ => Alert::BadCertificate,
                })
            }
        }
    }
}
