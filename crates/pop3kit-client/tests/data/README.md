Throwaway certificates and keys, made with openssl for the loopback tests of this crate. The keys are public: never
use them for anything else. The private keys of the two authorities were deleted.

- `ca.pem` issued every certificate below but the two of `ku-ca.pem`; `other-ca.pem` issued none of them.
- `leaf.pem`: `pop.example.test` and `127.0.0.1`, valid to 2120.
- `expired.pem`, `not-yet-valid.pem`, `wildcard.pem` (`*.example.test`), `cn-only.pem` (no `subjectAltName`),
  `client-only.pem` (extended key usage `clientAuth` only): what their names say.
- `ku-ca.pem` issued `no-signature.pem` (key usage without `digitalSignature`) and `no-key-usage.pem` (no key usage
  extension). Its private key was deleted too.
- `leaf.key` is the key of all of them; `other.key` is the key of none, for a handshake signed wrongly.
