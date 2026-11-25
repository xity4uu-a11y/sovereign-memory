use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use argon2::{Algorithm, Argon2, Params, Version};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{compiler_fence, Ordering};
use thiserror::Error;
use zeroize::Zeroize;

/// Magic header identifying an authenticated `.smem` encrypted vault file.
pub const VAULT_MAGIC: [u8; 4] = *b"SMEM";
pub const VAULT_FORMAT_VERSION: u16 = 1;
pub const AAD_DOMAIN_SEPARATOR: &[u8] = b"sovereign-memory:v1";
pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 12;
pub const KEY_LEN: usize = 32;
/// 4 (magic) + 2 (version) + 2 (flags) + 4 (m_cost) + 4 (t_cost) + 4 (p_cost) + 16 (salt) + 12 (nonce)
pub const HEADER_LEN: usize = 48;

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("invalid passphrase: passphrase must not be empty")]
    EmptyPassphrase,
    #[error("invalid vault envelope: truncated header (expected at least {HEADER_LEN} bytes)")]
    TruncatedEnvelope,
    #[error("invalid vault envelope: unrecognized magic header")]
    InvalidMagic,
    #[error("unsupported vault format version: {0}")]
    UnsupportedVersion(u16),
    #[error("invalid Argon2id KDF parameters: {0}")]
    InvalidKdfParams(String),
    #[error("key derivation failed: {0}")]
    KeyDerivationFailed(String),
    #[error("encryption failed")]
    EncryptionFailed,
    #[error("decryption failed: wrong passphrase or tampered vault payload/header")]
    AuthenticationFailed,
}

/// Argon2id key derivation parameters persisted in the authenticated header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    /// Memory cost in KiB (OWASP minimum: 19_456 KiB = 19 MiB).
    pub m_cost_kib: u32,
    /// Iterations / time cost.
    pub t_cost: u32,
    /// Parallelism lanes.
    pub p_cost: u32,
}

impl KdfParams {
    /// OWASP 2023+ recommended baseline for interactive Argon2id decryption.
    pub const fn owasp_default() -> Self {
        Self {
            m_cost_kib: 19_456,
            t_cost: 2,
            p_cost: 1,
        }
    }

    /// Lightweight Argon2id parameters strictly for fast automated test suites.
    pub const fn fast_for_test() -> Self {
        Self {
            m_cost_kib: 4_096,
            t_cost: 1,
            p_cost: 1,
        }
    }

    pub fn validate(&self) -> Result<(), CryptoError> {
        if self.m_cost_kib < 1_024 || self.t_cost == 0 || self.p_cost == 0 {
            return Err(CryptoError::InvalidKdfParams(format!(
                "m_cost_kib={}, t_cost={}, p_cost={}",
                self.m_cost_kib, self.t_cost, self.p_cost
            )));
        }
        Ok(())
    }
}

impl Default for KdfParams {
    fn default() -> Self {
        Self::owasp_default()
    }
}

/// Parsed unencrypted header metadata (authenticated via AES-256-GCM AAD).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnvelopeHeader {
    pub version: u16,
    pub flags: u16,
    pub kdf_params: KdfParams,
    pub salt: [u8; SALT_LEN],
    pub nonce: [u8; NONCE_LEN],
}

impl EnvelopeHeader {
    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[0..4].copy_from_slice(&VAULT_MAGIC);
        out[4..6].copy_from_slice(&self.version.to_be_bytes());
        out[6..8].copy_from_slice(&self.flags.to_be_bytes());
        out[8..12].copy_from_slice(&self.kdf_params.m_cost_kib.to_be_bytes());
        out[12..16].copy_from_slice(&self.kdf_params.t_cost.to_be_bytes());
        out[16..20].copy_from_slice(&self.kdf_params.p_cost.to_be_bytes());
        out[20..36].copy_from_slice(&self.salt);
        out[36..48].copy_from_slice(&self.nonce);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CryptoError> {
        if bytes.len() < HEADER_LEN {
            return Err(CryptoError::TruncatedEnvelope);
        }
        if bytes[0..4] != VAULT_MAGIC {
            return Err(CryptoError::InvalidMagic);
        }
        let version = u16::from_be_bytes([bytes[4], bytes[5]]);
        if version != VAULT_FORMAT_VERSION {
            return Err(CryptoError::UnsupportedVersion(version));
        }
        let flags = u16::from_be_bytes([bytes[6], bytes[7]]);
        let m_cost_kib = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let t_cost = u32::from_be_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        let p_cost = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
        let kdf_params = KdfParams {
            m_cost_kib,
            t_cost,
            p_cost,
        };
        kdf_params.validate()?;

        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&bytes[20..36]);
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&bytes[36..48]);

        Ok(Self {
            version,
            flags,
            kdf_params,
            salt,
            nonce,
        })
    }
}

/// 256-bit symmetric vault key held in RAM and wiped immediately on drop.
pub struct SecretKey([u8; KEY_LEN]);

impl SecretKey {
    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

impl Drop for SecretKey {
    fn drop(&mut self) {
        zero_bytes(&mut self.0);
    }
}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretKey([REDACTED])")
    }
}

/// Overwrites sensitive memory buffers with zeroes using volatile writes and a compiler fence
/// so dead-store elimination cannot remove the wipe.
pub fn zero_bytes(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        // SAFETY: `byte` is a valid, aligned mutable reference to a u8 within `buf`.
        unsafe {
            std::ptr::write_volatile(byte, 0u8);
        }
    }
    buf.zeroize();
    compiler_fence(Ordering::SeqCst);
}

fn build_aad(header_bytes: &[u8; HEADER_LEN]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(AAD_DOMAIN_SEPARATOR.len() + HEADER_LEN);
    aad.extend_from_slice(AAD_DOMAIN_SEPARATOR);
    aad.extend_from_slice(header_bytes);
    aad
}

/// Derives a 256-bit symmetric key using Argon2id (version 0x13).
pub fn derive_key(
    passphrase: &[u8],
    salt: &[u8; SALT_LEN],
    params: KdfParams,
) -> Result<SecretKey, CryptoError> {
    if passphrase.is_empty() {
        return Err(CryptoError::EmptyPassphrase);
    }
    params.validate()?;

    let argon_params = Params::new(
        params.m_cost_kib,
        params.t_cost,
        params.p_cost,
        Some(KEY_LEN),
    )
    .map_err(|e| CryptoError::InvalidKdfParams(e.to_string()))?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut key_buf = [0u8; KEY_LEN];
    argon2
        .hash_password_into(passphrase, salt, &mut key_buf)
        .map_err(|e| CryptoError::KeyDerivationFailed(e.to_string()))?;

    Ok(SecretKey(key_buf))
}

/// Encrypts `plaintext` into an authenticated `.smem` envelope using a newly generated random salt
/// and 12-byte AES-256-GCM nonce with domain-separated header AAD binding.
pub fn seal(
    plaintext: &[u8],
    passphrase: &[u8],
    params: KdfParams,
) -> Result<Vec<u8>, CryptoError> {
    let mut salt = [0u8; SALT_LEN];
    OsRng.fill_bytes(&mut salt);
    let key = derive_key(passphrase, &salt, params)?;
    seal_with_key(plaintext, &key, salt, params)
}

/// Encrypts `plaintext` using an already-derived key and salt, always generating a fresh
/// cryptographically random 12-byte nonce so no nonce is ever reused across saves.
pub fn seal_with_key(
    plaintext: &[u8],
    key: &SecretKey,
    salt: [u8; SALT_LEN],
    params: KdfParams,
) -> Result<Vec<u8>, CryptoError> {
    params.validate()?;
    let mut nonce_bytes = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);

    let header = EnvelopeHeader {
        version: VAULT_FORMAT_VERSION,
        flags: 0,
        kdf_params: params,
        salt,
        nonce: nonce_bytes,
    };
    let header_bytes = header.to_bytes();
    let aad = build_aad(&header_bytes);

    let cipher = Aes256Gcm::new_from_slice(key.as_bytes())
        .map_err(|_| CryptoError::EncryptionFailed)?;
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::EncryptionFailed)?;

    let mut out = Vec::with_capacity(HEADER_LEN + ciphertext.len());
    out.extend_from_slice(&header_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Opens and authenticates an encrypted `.smem` envelope, returning plaintext, derived RAM key,
/// salt, and KDF parameters.
pub fn open(
    envelope: &[u8],
    passphrase: &[u8],
) -> Result<(Vec<u8>, SecretKey, EnvelopeHeader), CryptoError> {
    if passphrase.is_empty() {
        return Err(CryptoError::EmptyPassphrase);
    }
    let header = EnvelopeHeader::from_bytes(envelope)?;
    let key = derive_key(passphrase, &header.salt, header.kdf_params)?;
    let plaintext = open_with_key(envelope, &key)?;
    Ok((plaintext, key, header))
}

/// Opens and authenticates an encrypted `.smem` envelope using a derived `SecretKey`.
pub fn open_with_key(envelope: &[u8], key: &SecretKey) -> Result<Vec<u8>, CryptoError> {
    let header = EnvelopeHeader::from_bytes(envelope)?;
    let header_bytes = header.to_bytes();
    let aad = build_aad(&header_bytes);
    let ciphertext = &envelope[HEADER_LEN..];

    let cipher = Aes256Gcm::new_from_slice(key.as_bytes())
        .map_err(|_| CryptoError::AuthenticationFailed)?;
    let nonce = Nonce::from_slice(&header.nonce);

    cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::AuthenticationFailed)
}

/// Reads the unencrypted header metadata without decrypting the payload.
pub fn inspect_header(envelope: &[u8]) -> Result<EnvelopeHeader, CryptoError> {
    EnvelopeHeader::from_bytes(envelope)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_with_owasp_argon2id_defaults() {
        let message = b"Sovereign Memory encrypted vault payload";
        let passphrase = b"correct-horse-battery-staple-local-vault";
        let sealed = seal(message, passphrase, KdfParams::owasp_default()).expect("seal succeeds");

        assert!(sealed.len() > HEADER_LEN + message.len());
        assert_eq!(&sealed[0..4], &VAULT_MAGIC);

        let (opened, _key, header) = open(&sealed, passphrase).expect("open succeeds");
        assert_eq!(opened, message);
        assert_eq!(header.version, VAULT_FORMAT_VERSION);
        assert_eq!(header.kdf_params, KdfParams::owasp_default());
    }

    #[test]
    fn wrong_passphrase_is_rejected() {
        let sealed = seal(b"private note", b"right-pass", KdfParams::fast_for_test())
            .expect("seal succeeds");
        let err = open(&sealed, b"wrong-pass").expect_err("wrong passphrase must fail");
        assert!(matches!(err, CryptoError::AuthenticationFailed));
    }

    #[test]
    fn ciphertext_bit_flip_is_rejected() {
        let mut sealed = seal(b"tamper sensitive data", b"vault-pass", KdfParams::fast_for_test())
            .expect("seal succeeds");
        let last = sealed.len() - 1;
        sealed[last] ^= 0x01;

        let err = open(&sealed, b"vault-pass").expect_err("bit flip must fail auth");
        assert!(matches!(err, CryptoError::AuthenticationFailed));
    }

    #[test]
    fn header_aad_tamper_is_rejected() {
        let mut sealed =
            seal(b"aad protected", b"vault-pass", KdfParams::fast_for_test()).expect("seal ok");
        // Flip a bit in the header flags field (bytes 6..8) which is bound into AAD.
        sealed[7] ^= 0x01;

        let err = open(&sealed, b"vault-pass").expect_err("header tamper must fail AAD check");
        assert!(matches!(err, CryptoError::AuthenticationFailed));
    }

    #[test]
    fn seal_generates_distinct_nonces_every_time() {
        let key = derive_key(b"pass", &[7u8; SALT_LEN], KdfParams::fast_for_test()).unwrap();
        let a = seal_with_key(b"same", &key, [7u8; SALT_LEN], KdfParams::fast_for_test()).unwrap();
        let b = seal_with_key(b"same", &key, [7u8; SALT_LEN], KdfParams::fast_for_test()).unwrap();
        let ha = inspect_header(&a).unwrap();
        let hb = inspect_header(&b).unwrap();
        assert_ne!(ha.nonce, hb.nonce);
        assert_ne!(&a[HEADER_LEN..], &b[HEADER_LEN..]);
    }

    #[test]
    fn zero_bytes_wipes_sensitive_buffer() {
        let mut secret = [0xA5u8; 32];
        zero_bytes(&mut secret);
        assert!(secret.iter().all(|&b| b == 0));
    }

    #[test]
    fn truncated_and_bad_magic_rejected() {
        assert!(matches!(
            inspect_header(b"short"),
            Err(CryptoError::TruncatedEnvelope)
        ));
        let mut fake = vec![0u8; 64];
        fake[0..4].copy_from_slice(b"NOPE");
        assert!(matches!(
            inspect_header(&fake),
            Err(CryptoError::InvalidMagic)
        ));
    }
}
