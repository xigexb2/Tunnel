//! Audit log encryption: parts of an entry written so that only the
//! holder of a private key can read them (`SecAuditLogEncryptionKey`,
//! `SecAuditLogEncryptedParts`, `SecAuditLogEncryptionCipher`).
//!
//! The entry as it would be written without encryption is sealed whole to
//! the public key, with HPKE (RFC 9180, base mode). The entry that is
//! written leaves out the encrypted parts (part H keeps its messages, with
//! the request data in them masked), and carries the sealed entry in
//! `transaction.encrypted`. Opening it gives back the entry byte for byte
//! (`modsec-audit-decrypt`).
//!
//! The suite: the key exchange of the key's curve, DHKEM(X25519,
//! HKDF-SHA256) or DHKEM(P-256, HKDF-SHA256); HKDF-SHA256; and the cipher
//! of `SecAuditLogEncryptionCipher`. The info string names this use and its
//! version. The associated data is the entry's unique id and the letters of
//! the encrypted parts, so that a sealed entry does not open in the place
//! of another one.
//!
//! The keys are PEM files as `openssl genpkey` writes them: a
//! SubjectPublicKeyInfo (`PUBLIC KEY`) for ModSecurity, and a PKCS #8
//! private key (`PRIVATE KEY`) for whoever reads the log. The id of a key
//! is the start of the SHA-256 of its SubjectPublicKeyInfo, which
//! `openssl pkey -pubin -outform DER | sha256sum` shows.
//!
//! Without the `audit-log-encryption` feature there is no key to encrypt to.

#[cfg(not(feature = "audit-log-encryption"))]
mod disabled;
#[cfg(feature = "audit-log-encryption")]
mod hpke;

#[cfg(not(feature = "audit-log-encryption"))]
pub use self::disabled::PublicKey;
#[cfg(not(feature = "audit-log-encryption"))]
pub(crate) use self::disabled::write_sealed_entry;
#[cfg(feature = "audit-log-encryption")]
pub(crate) use self::hpke::write_sealed_entry;
#[cfg(feature = "audit-log-encryption")]
pub use self::hpke::{Curve, PrivateKey, PublicKey, Sealed, decrypt_entry, open, seal};

/// Why this build has no `SecAuditLogEncryptionKey`, when it has none.
pub(crate) const UNAVAILABLE: Option<&str> = if cfg!(feature = "audit-log-encryption") {
    None
} else {
    Some("This version of ModSecurity was not compiled with audit log encryption support.")
};

/// `SecAuditLogEncryptionCipher`: the AEAD of the HPKE suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Cipher {
    /// AES-128-GCM, the default (TLS 1.3's mandatory cipher).
    #[default]
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl Cipher {
    /// Every cipher, with its name in the directive and in the entry.
    pub const ALL: [(&'static str, Cipher); 3] = [
        ("AES-128-GCM", Cipher::Aes128Gcm),
        ("AES-256-GCM", Cipher::Aes256Gcm),
        ("ChaCha20-Poly1305", Cipher::ChaCha20Poly1305),
    ];
}
