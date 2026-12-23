//! The keys, sealing an entry to a public key, and opening it with the
//! private one.

use std::fmt;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use hpke::aead::{Aead, AesGcm128, AesGcm256, ChaCha20Poly1305};
use hpke::kdf::HkdfSha256;
use hpke::kem::{DhP256HkdfSha256, X25519HkdfSha256};
use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
use modsecurity_body::json::reader::{JsonValue, parse_tree};
use pkcs8::der::Decode;
use pkcs8::der::asn1::OctetStringRef;
use pkcs8::{ObjectIdentifier, PrivateKeyInfoRef, SubjectPublicKeyInfoRef};
use sha2::{Digest, Sha256};

use super::Cipher;
use crate::audit_log::Parts;
use crate::utils::json_writer::JsonGen;

/// The HPKE info string: what the keys are used for, and the version of
/// the format.
const INFO: &[u8] = b"ModSecurity audit log entry, version 1";

/// The version of the format, in `transaction.encrypted.version`.
const VERSION: i64 = 1;

/// The bytes of a key id (written in hex).
const ID_LEN: usize = 8;

const X25519_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.110");
const EC_PUBLIC_KEY_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const P256_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");

/// The DER of the SubjectPublicKeyInfo of a key without the key: an X25519
/// key, and a P-256 key (uncompressed point).
const X25519_SPKI_PREFIX: &[u8] = &[0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00];
const P256_SPKI_PREFIX: &[u8] = &[
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce,
    0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

impl Cipher {
    pub fn name(self) -> &'static str {
        Self::ALL.iter().find(|(_, c)| *c == self).map_or("", |(name, _)| name)
    }

    /// The cipher named `name`, in any case.
    pub fn from_name(name: &str) -> Option<Cipher> {
        Self::ALL.iter().find(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, c)| *c)
    }
}

/// The curve of a key, which gives the HPKE key exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Curve {
    X25519,
    P256,
}

impl Curve {
    pub fn name(self) -> &'static str {
        match self {
            Curve::X25519 => "X25519",
            Curve::P256 => "P-256",
        }
    }

    fn from_name(name: &[u8]) -> Option<Curve> {
        [Curve::X25519, Curve::P256].into_iter().find(|c| c.name().as_bytes() == name)
    }
}

#[derive(Clone)]
enum PublicKeyKind {
    X25519(<X25519HkdfSha256 as Kem>::PublicKey),
    P256(<DhP256HkdfSha256 as Kem>::PublicKey),
}

/// A public key of `SecAuditLogEncryptionKey`.
#[derive(Clone)]
pub struct PublicKey {
    key: PublicKeyKind,
    id: String,
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({} {})", self.curve().name(), self.id)
    }
}

/// The id of the key whose SubjectPublicKeyInfo is `spki`.
fn key_id(spki: &[u8]) -> String {
    Sha256::digest(spki)[..ID_LEN].iter().map(|b| format!("{b:02x}")).collect()
}

/// The DER of the PEM document `pem`, which must have the label `label`.
fn pem_der(pem: &[u8], label: &str) -> Result<Vec<u8>, String> {
    let (found, der) = pkcs8::der::pem::decode_vec(pem.trim_ascii()).map_err(|e| format!("not a PEM file: {e}"))?;
    if found != label {
        return Err(format!("a PEM \"{found}\", not a \"{label}\""));
    }
    Ok(der)
}

fn unsupported(oid: ObjectIdentifier) -> String {
    format!("the key is neither an X25519 nor a P-256 key (algorithm {oid})")
}

impl PublicKey {
    /// The key of a PEM `PUBLIC KEY` file (SubjectPublicKeyInfo) of an
    /// X25519 or P-256 key.
    pub fn from_pem(pem: &[u8]) -> Result<PublicKey, String> {
        let der = pem_der(pem, "PUBLIC KEY")?;
        let spki = SubjectPublicKeyInfoRef::from_der(&der).map_err(|e| format!("not a public key: {e}"))?;
        let bytes = spki.subject_public_key.as_bytes().ok_or("not a public key: unused bits in the key")?;
        let invalid = |_| "the key is not a valid point of its curve".to_string();
        let key = match spki.algorithm.oids().map_err(|e| e.to_string())? {
            (X25519_OID, None) => {
                PublicKeyKind::X25519(<X25519HkdfSha256 as Kem>::PublicKey::from_bytes(bytes).map_err(invalid)?)
            }
            (EC_PUBLIC_KEY_OID, Some(P256_OID)) => {
                PublicKeyKind::P256(<DhP256HkdfSha256 as Kem>::PublicKey::from_bytes(bytes).map_err(invalid)?)
            }
            (oid, params) => return Err(unsupported(params.unwrap_or(oid))),
        };
        Ok(PublicKey { key, id: key_id(&der) })
    }

    /// The key's id: the first bytes of the SHA-256 of its
    /// SubjectPublicKeyInfo, in hex.
    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn curve(&self) -> Curve {
        match self.key {
            PublicKeyKind::X25519(_) => Curve::X25519,
            PublicKeyKind::P256(_) => Curve::P256,
        }
    }
}

enum PrivateKeyKind {
    X25519(<X25519HkdfSha256 as Kem>::PrivateKey),
    P256(<DhP256HkdfSha256 as Kem>::PrivateKey),
}

/// A private key, to open what was sealed to its public key.
pub struct PrivateKey {
    key: PrivateKeyKind,
    id: String,
}

impl PrivateKey {
    /// The key of a PEM `PRIVATE KEY` file (PKCS #8) of an X25519 or P-256
    /// key.
    pub fn from_pem(pem: &[u8]) -> Result<PrivateKey, String> {
        let der = pem_der(pem, "PRIVATE KEY")?;
        let info = PrivateKeyInfoRef::from_der(&der).map_err(|e| format!("not a private key: {e}"))?;
        let invalid = |_| "the key is not a valid key of its curve".to_string();
        let (key, public) = match info.algorithm.oids().map_err(|e| e.to_string())? {
            (X25519_OID, None) => {
                // CurvePrivateKey ::= OCTET STRING (RFC 8410).
                let inner = <&OctetStringRef>::from_der(info.private_key.as_bytes()).map_err(|e| e.to_string())?;
                let key = <X25519HkdfSha256 as Kem>::PrivateKey::from_bytes(inner.as_bytes()).map_err(invalid)?;
                let public = X25519HkdfSha256::sk_to_pk(&key).to_bytes();
                (PrivateKeyKind::X25519(key), [X25519_SPKI_PREFIX, &public].concat())
            }
            (EC_PUBLIC_KEY_OID, Some(P256_OID)) => {
                let ec = sec1::EcPrivateKey::try_from(info.private_key.as_bytes()).map_err(|e| e.to_string())?;
                let key = <DhP256HkdfSha256 as Kem>::PrivateKey::from_bytes(ec.private_key).map_err(invalid)?;
                let public = DhP256HkdfSha256::sk_to_pk(&key).to_bytes();
                (PrivateKeyKind::P256(key), [P256_SPKI_PREFIX, &public].concat())
            }
            (oid, params) => return Err(unsupported(params.unwrap_or(oid))),
        };
        Ok(PrivateKey { key, id: key_id(&public) })
    }

    /// The id of the key's public key (see [`PublicKey::id`]).
    pub fn id(&self) -> &str {
        &self.id
    }

    pub fn curve(&self) -> Curve {
        match self.key {
            PrivateKeyKind::X25519(_) => Curve::X25519,
            PrivateKeyKind::P256(_) => Curve::P256,
        }
    }
}

/// What sealing gives: the encapsulated key and the ciphertext (with its
/// tag).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed {
    pub enc: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

fn seal_with<A: Aead, K: Kem>(key: &K::PublicKey, plaintext: &[u8], aad: &[u8]) -> Result<Sealed, String> {
    let (enc, ciphertext) = hpke::single_shot_seal::<A, HkdfSha256, K>(&OpModeS::Base, key, INFO, plaintext, aad)
        .map_err(|e| e.to_string())?;
    Ok(Sealed { enc: enc.to_bytes().to_vec(), ciphertext })
}

fn open_with<A: Aead, K: Kem>(key: &K::PrivateKey, sealed: &Sealed, aad: &[u8]) -> Result<Vec<u8>, String> {
    let enc = K::EncappedKey::from_bytes(&sealed.enc).map_err(|_| "the encapsulated key is not valid".to_string())?;
    hpke::single_shot_open::<A, HkdfSha256, K>(&OpModeR::Base, key, &enc, INFO, &sealed.ciphertext, aad)
        .map_err(|_| "the data does not open with this key".to_string())
}

/// Calls `$f::<cipher, kem>($args)` for the cipher `$cipher` and the kem
/// `$kem`.
macro_rules! with_cipher {
    ($cipher:expr, $f:ident, $kem:ty, $($arg:expr),*) => {
        match $cipher {
            Cipher::Aes128Gcm => $f::<AesGcm128, $kem>($($arg),*),
            Cipher::Aes256Gcm => $f::<AesGcm256, $kem>($($arg),*),
            Cipher::ChaCha20Poly1305 => $f::<ChaCha20Poly1305, $kem>($($arg),*),
        }
    };
}

/// Seals `plaintext` to `key` with `cipher`; `aad` is authenticated, not
/// encrypted.
pub fn seal(key: &PublicKey, cipher: Cipher, plaintext: &[u8], aad: &[u8]) -> Result<Sealed, String> {
    match &key.key {
        PublicKeyKind::X25519(k) => with_cipher!(cipher, seal_with, X25519HkdfSha256, k, plaintext, aad),
        PublicKeyKind::P256(k) => with_cipher!(cipher, seal_with, DhP256HkdfSha256, k, plaintext, aad),
    }
}

/// Opens what [`seal`] sealed to the public key of `key` with `cipher` and
/// `aad`.
pub fn open(key: &PrivateKey, cipher: Cipher, sealed: &Sealed, aad: &[u8]) -> Result<Vec<u8>, String> {
    match &key.key {
        PrivateKeyKind::X25519(k) => with_cipher!(cipher, open_with, X25519HkdfSha256, k, sealed, aad),
        PrivateKeyKind::P256(k) => with_cipher!(cipher, open_with, DhP256HkdfSha256, k, sealed, aad),
    }
}

/// The associated data of an entry: its unique id and the letters of its
/// encrypted parts.
fn entry_aad(unique_id: &[u8], parts: &str) -> Vec<u8> {
    [unique_id, b"\0", parts.as_bytes()].concat()
}

/// Seals the JSON entry `entry` (without its line feed), whose unique id is
/// `unique_id`, and writes the value of `transaction.encrypted` to `g`.
pub(crate) fn write_sealed_entry(
    g: &mut JsonGen,
    key: &PublicKey,
    cipher: Cipher,
    parts: Parts,
    unique_id: &[u8],
    entry: &[u8],
) -> Result<(), String> {
    let letters = parts.letters();
    let sealed = seal(key, cipher, entry, &entry_aad(unique_id, &letters))?;
    g.map_open();
    g.add_num("version", VERSION);
    g.add("key", key.id().as_bytes());
    g.add("kem", key.curve().name().as_bytes());
    g.add("cipher", cipher.name().as_bytes());
    g.add("parts", letters.as_bytes());
    g.add("enc", BASE64.encode(&sealed.enc).as_bytes());
    g.add("data", BASE64.encode(&sealed.ciphertext).as_bytes());
    g.map_close();
    Ok(())
}

/// The entry sealed in the JSON audit log entry `line` (a line of a serial
/// log, or the content of an entry file): `None` when nothing in it is
/// encrypted.
pub fn decrypt_entry(line: &[u8], key: &PrivateKey) -> Result<Option<Vec<u8>>, String> {
    let entry = parse_tree(line.trim_ascii_end()).map_err(|e| format!("not a JSON audit log entry: {e}"))?;
    let transaction = entry.get("transaction").ok_or("not a JSON audit log entry: no transaction")?;
    let Some(encrypted) = transaction.get("encrypted") else {
        return Ok(None);
    };
    let field = |name: &str| -> Result<&[u8], String> {
        encrypted.get(name).and_then(JsonValue::as_str).ok_or(format!("no \"{name}\" in transaction.encrypted"))
    };
    let version = encrypted.get("version").and_then(JsonValue::as_i64);
    if version != Some(VERSION) {
        return Err(format!("version {version:?} of the encrypted entry is not supported"));
    }
    let id = field("key")?;
    if id != key.id().as_bytes() {
        return Err(format!(
            "the entry was encrypted to the key {}, not to this one ({})",
            String::from_utf8_lossy(id),
            key.id()
        ));
    }
    let kem = field("kem")?;
    if Curve::from_name(kem) != Some(key.curve()) {
        return Err(format!("the entry's key exchange is {}", String::from_utf8_lossy(kem)));
    }
    let cipher_name = String::from_utf8_lossy(field("cipher")?).into_owned();
    let cipher = Cipher::from_name(&cipher_name).ok_or(format!("unknown cipher {cipher_name}"))?;
    let decode = |name: &str| BASE64.decode(field(name)?).map_err(|e| format!("\"{name}\" is not base64: {e}"));
    let sealed = Sealed { enc: decode("enc")?, ciphertext: decode("data")? };
    let unique_id = transaction.get("unique_id").and_then(JsonValue::as_str).ok_or("no transaction.unique_id")?;
    let parts = String::from_utf8_lossy(field("parts")?).into_owned();
    open(key, cipher, &sealed, &entry_aad(unique_id, &parts)).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DATA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/audit-log-encryption/");

    fn read(name: &str) -> Vec<u8> {
        std::fs::read(format!("{DATA}{name}")).unwrap()
    }

    fn keys(curve: &str) -> (PublicKey, PrivateKey) {
        let public = PublicKey::from_pem(&read(&format!("{curve}-public.pem"))).unwrap();
        let private = PrivateKey::from_pem(&read(&format!("{curve}-private.pem"))).unwrap();
        (public, private)
    }

    /// Every curve with every cipher: what is sealed opens with the private
    /// key, and only with the same associated data.
    #[test]
    fn seal_and_open() {
        for curve in ["x25519", "p256"] {
            let (public, private) = keys(curve);
            for (name, cipher) in Cipher::ALL {
                let sealed = seal(&public, cipher, b"the entry", b"id\0BC").unwrap();
                assert_eq!(open(&private, cipher, &sealed, b"id\0BC").unwrap(), b"the entry", "{curve} {name}");
                assert!(open(&private, cipher, &sealed, b"other\0BC").is_err(), "{curve} {name}");
                let mut tampered = sealed.clone();
                tampered.ciphertext[0] ^= 1;
                assert!(open(&private, cipher, &tampered, b"id\0BC").is_err(), "{curve} {name}");
            }
            // Each seal has its own encapsulated key.
            let a = seal(&public, Cipher::Aes128Gcm, b"x", b"").unwrap();
            let b = seal(&public, Cipher::Aes128Gcm, b"x", b"").unwrap();
            assert_ne!(a.enc, b.enc);
        }
    }

    /// The id of a key is what `openssl pkey -pubin -outform DER | sha256sum`
    /// starts with, for the public key and for the private key.
    #[test]
    fn key_ids_are_openssl_fingerprints() {
        for (curve, id, name) in [("x25519", "08765df7d7df1821", "X25519"), ("p256", "bdd86cb02950ce00", "P-256")] {
            let (public, private) = keys(curve);
            assert_eq!((public.id(), private.id()), (id, id));
            assert_eq!((public.curve().name(), private.curve().name()), (name, name));
        }
    }

    #[test]
    fn keys_that_are_refused() {
        let error = |pem: &[u8]| PublicKey::from_pem(pem).unwrap_err();
        assert!(error(b"not a key").starts_with("not a PEM file"));
        assert_eq!(error(&read("x25519-private.pem")), "a PEM \"PRIVATE KEY\", not a \"PUBLIC KEY\"");
        assert_eq!(
            error(&read("ed25519-public.pem")),
            "the key is neither an X25519 nor a P-256 key (algorithm 1.3.101.112)"
        );
        assert!(PrivateKey::from_pem(&read("x25519-public.pem")).is_err());
    }

    #[test]
    fn cipher_names() {
        for (name, cipher) in Cipher::ALL {
            assert_eq!(cipher.name(), name);
            assert_eq!(Cipher::from_name(&name.to_ascii_lowercase()), Some(cipher));
        }
        assert_eq!(Cipher::from_name("AES-192-GCM"), None);
        assert_eq!(Cipher::default(), Cipher::Aes128Gcm);
    }

    /// An entry is sealed into `transaction.encrypted` and opens back, with
    /// the right key and in its own entry only.
    #[test]
    fn sealed_entry() {
        let (public, private) = keys("x25519");
        let original = br#"{"transaction":{"unique_id":"tx-1","request":{"body":"password=hunter2"}}}"#;
        let parts = Parts::C | Parts::H;
        let mut g = JsonGen::new();
        write_sealed_entry(&mut g, &public, Cipher::ChaCha20Poly1305, parts, b"tx-1", original).unwrap();
        let encrypted = String::from_utf8(g.into_buf()).unwrap();
        assert!(encrypted.starts_with(
            r#"{"version":1,"key":"08765df7d7df1821","kem":"X25519","cipher":"ChaCha20-Poly1305","parts":"CH","enc":""#
        ));
        assert!(!encrypted.contains("hunter2"));
        let entry = |id: &str| format!(r#"{{"transaction":{{"unique_id":"{id}","encrypted":{encrypted}}}}}"#);

        assert_eq!(decrypt_entry(entry("tx-1").as_bytes(), &private).unwrap().unwrap(), original);
        // Moved to another entry.
        assert_eq!(
            decrypt_entry(entry("tx-2").as_bytes(), &private).unwrap_err(),
            "the data does not open with this key"
        );
        // Another key.
        let (_, other) = keys("p256");
        assert!(decrypt_entry(entry("tx-1").as_bytes(), &other).unwrap_err().contains("not to this one"));
        // Nothing encrypted.
        assert_eq!(decrypt_entry(br#"{"transaction":{"unique_id":"tx-1"}}"#, &private).unwrap(), None);
    }
}
