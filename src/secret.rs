//! At-rest obfuscation for sensitive config fields.
//!
//! Secrets (IAAA password, ttshitu password, bark token) are stored in
//! `cfg.toml` as `enc:<base64(iv || aes-256-cbc ciphertext)>` instead of
//! plaintext. The 32-byte key lives in a separate `0600` file in the data dir
//! (`secret.key`), so leaking `cfg.toml` alone — a backup, a screenshare, an
//! accidental commit — does not expose the secrets.
//!
//! This is obfuscation against casual exposure, not protection against an
//! attacker who already has both `cfg.toml` and `secret.key`. For real secrecy
//! you would need a master password prompt or the OS keyring.

use aes::cipher::{
    BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::Pkcs7, generic_array::GenericArray,
};
use anyhow::Context as _;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use rand::RngCore as _;

/// Marker distinguishing an encrypted value from a legacy plaintext one.
const PREFIX: &str = "enc:";
const KEY_LEN: usize = 32;
const IV_LEN: usize = 16;

fn key_path() -> std::path::PathBuf {
    crate::utils::projectdir().data_dir().join("secret.key")
}

/// Read the per-install key, generating it on first use.
fn load_or_create_key() -> anyhow::Result<[u8; KEY_LEN]> {
    let path = key_path();
    if let Ok(bytes) = std::fs::read(&path)
        && bytes.len() == KEY_LEN
    {
        let mut key = [0u8; KEY_LEN];
        key.copy_from_slice(&bytes);
        return Ok(key);
    }

    let mut key = [0u8; KEY_LEN];
    rand::rng().fill_bytes(&mut key);

    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    write_key_file(&path, &key).context("failed to write secret key file")?;
    Ok(key)
}

#[cfg(unix)]
fn write_key_file(path: &std::path::Path, key: &[u8]) -> anyhow::Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(key)?;
    Ok(())
}

#[cfg(not(unix))]
fn write_key_file(path: &std::path::Path, key: &[u8]) -> anyhow::Result<()> {
    std::fs::write(path, key)?;
    Ok(())
}

/// Encrypt a secret into `enc:<base64>`. An empty string stays empty.
pub fn encrypt(plain: &str) -> anyhow::Result<String> {
    if plain.is_empty() {
        return Ok(String::new());
    }
    Ok(encrypt_with(&load_or_create_key()?, plain))
}

/// Decrypt a stored value. Values without the `enc:` prefix are treated as
/// legacy plaintext and returned unchanged, so old configs keep working and
/// auto-upgrade to encrypted form on the next write.
pub fn decrypt(stored: &str) -> anyhow::Result<String> {
    let Some(b64) = stored.strip_prefix(PREFIX) else {
        return Ok(stored.to_string());
    };
    if b64.is_empty() {
        return Ok(String::new());
    }
    decrypt_with(&load_or_create_key()?, b64)
}

fn encrypt_with(key: &[u8; KEY_LEN], plain: &str) -> String {
    let mut iv = [0u8; IV_LEN];
    rand::rng().fill_bytes(&mut iv);

    let ct = cbc::Encryptor::<aes::Aes256>::new(&GenericArray::from(*key), &GenericArray::from(iv))
        .encrypt_padded_vec_mut::<Pkcs7>(plain.as_bytes());

    let mut blob = Vec::with_capacity(IV_LEN + ct.len());
    blob.extend_from_slice(&iv);
    blob.extend_from_slice(&ct);
    format!("{PREFIX}{}", STANDARD.encode(blob))
}

/// Decrypt the base64 body of an `enc:` value (prefix already stripped).
fn decrypt_with(key: &[u8; KEY_LEN], b64: &str) -> anyhow::Result<String> {
    let blob = STANDARD.decode(b64).context("invalid secret encoding")?;
    anyhow::ensure!(blob.len() > IV_LEN, "secret ciphertext too short");
    let (iv, ct) = blob.split_at(IV_LEN);
    let iv: [u8; IV_LEN] = iv.try_into().unwrap();

    let pt = cbc::Decryptor::<aes::Aes256>::new(&GenericArray::from(*key), &GenericArray::from(iv))
        .decrypt_padded_vec_mut::<Pkcs7>(ct)
        .map_err(|e| anyhow::anyhow!("failed to decrypt secret ({e}); was secret.key lost?"))?;
    String::from_utf8(pt).context("decrypted secret is not valid UTF-8")
}

/// `#[serde(with = "crate::secret::serde_enc")]` adapter: transparently
/// encrypts on serialize and decrypts on deserialize, so the in-memory value
/// stays plaintext while the on-disk form is `enc:...`.
pub mod serde_enc {
    use serde::{Deserialize as _, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(value: &str, s: S) -> Result<S::Ok, S::Error> {
        let enc = super::encrypt(value).map_err(serde::ser::Error::custom)?;
        s.serialize_str(&enc)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
        let raw = String::deserialize(d)?;
        super::decrypt(&raw).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    // Tests use a fixed key via the `*_with` helpers so they don't touch (or
    // race on) the shared on-disk `secret.key`.
    use super::*;

    const KEY: [u8; KEY_LEN] = [7u8; KEY_LEN];

    #[test]
    fn roundtrip_recovers_plaintext() {
        let secret = "p@ssw0rd-学号-123";
        let enc = encrypt_with(&KEY, secret);
        assert!(enc.starts_with(PREFIX));
        assert_ne!(enc, secret);
        let b64 = enc.strip_prefix(PREFIX).unwrap();
        assert_eq!(decrypt_with(&KEY, b64).unwrap(), secret);
    }

    #[test]
    fn empty_stays_empty() {
        assert_eq!(encrypt("").unwrap(), "");
        assert_eq!(decrypt("").unwrap(), "");
    }

    #[test]
    fn legacy_plaintext_passes_through() {
        assert_eq!(decrypt("plaintext-legacy").unwrap(), "plaintext-legacy");
    }

    #[test]
    fn distinct_iv_per_call() {
        // random IV => same plaintext encrypts to different ciphertext
        assert_ne!(encrypt_with(&KEY, "same"), encrypt_with(&KEY, "same"));
    }

    #[test]
    fn wrong_key_fails() {
        let enc = encrypt_with(&KEY, "secret");
        let b64 = enc.strip_prefix(PREFIX).unwrap();
        assert!(decrypt_with(&[9u8; KEY_LEN], b64).is_err());
    }
}
