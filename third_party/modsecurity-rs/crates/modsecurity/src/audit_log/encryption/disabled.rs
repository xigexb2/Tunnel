//! The encryption of a build without the `audit-log-encryption` feature:
//! there is no key, so nothing is sealed.

use super::Cipher;
use crate::audit_log::Parts;
use crate::utils::json_writer::JsonGen;

/// A public key of `SecAuditLogEncryptionKey`: there is none in this build.
#[derive(Debug)]
pub enum PublicKey {}

impl PublicKey {
    /// Fails: there is no support for encryption.
    pub fn from_pem(_pem: &[u8]) -> Result<Self, String> {
        Err(super::UNAVAILABLE.unwrap_or_default().to_string())
    }
}

pub(crate) fn write_sealed_entry(
    _g: &mut JsonGen,
    key: &PublicKey,
    _cipher: Cipher,
    _parts: Parts,
    _unique_id: &[u8],
    _entry: &[u8],
) -> Result<(), String> {
    match *key {}
}
