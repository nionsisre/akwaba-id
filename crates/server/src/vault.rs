//! Secrets at rest: a vault seals the signing keys.
//!
//! Envelope encryption. A random 256-bit master key seals every secret file with
//! XChaCha20-Poly1305; the master key itself is stored only sealed, once per key slot,
//! under a key derived from that slot's passphrase with Argon2id. Several slots let
//! several operators unseal, and a passphrase changes without touching the sealed files.
//!
//! Every ciphertext is bound by its associated data to the vault's identifier and to its
//! purpose (a slot, or the kind of secret), so a file cannot be moved to another vault or
//! passed off as another kind of secret. A wrong passphrase and a tampered file give the
//! same error. Keys and opened secrets live in buffers that are wiped when dropped.
//! Only standard primitives from audited crates are used (RustCrypto).

use argon2::{Algorithm, Argon2, Params, Version};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

const VAULT_FORMAT: &str = "akwaba-id-vault";
const SEALED_FORMAT: &str = "akwaba-id-sealed";
const VERSION: u32 = 1;
/// Purpose of a sealed signing key.
pub const SIGNING_KEY: &str = "signing-key";
/// Shortest passphrase accepted for a new slot.
pub const MIN_PASSPHRASE_CHARS: usize = 12;
const MAX_SLOTS: usize = 8;

/// Argon2id cost of a slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Kdf {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl Kdf {
    /// Cost of new slots: 64 MiB, 3 passes (above the OWASP recommendation for Argon2id).
    pub const STRONG: Kdf = Kdf {
        m_kib: 64 * 1024,
        t: 3,
        p: 1,
    };
    /// Lowest cost that a new slot may have.
    pub const MIN: Kdf = Kdf {
        m_kib: 19 * 1024,
        t: 2,
        p: 1,
    };

    pub fn at_least(self, min: Kdf) -> bool {
        self.m_kib >= min.m_kib && self.t >= min.t && self.p >= 1
    }

    fn derive(self, passphrase: &str, salt: &[u8]) -> Result<Zeroizing<[u8; 32]>, String> {
        let params =
            Params::new(self.m_kib, self.t, self.p, Some(32)).map_err(|e| e.to_string())?;
        let mut out = Zeroizing::new([0u8; 32]);
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(passphrase.as_bytes(), salt, out.as_mut())
            .map_err(|e| e.to_string())?;
        Ok(out)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Slot {
    id: u32,
    kdf: Kdf,
    salt: String,
    nonce: String,
    sealed: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct VaultFile {
    format: String,
    version: u32,
    id: String,
    slots: Vec<Slot>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SealedFile {
    format: String,
    version: u32,
    vault: String,
    purpose: String,
    nonce: String,
    sealed: String,
}

/// An unsealed vault: holds the master key until dropped.
pub struct Vault {
    file: VaultFile,
    id: [u8; 16],
    master: Zeroizing<[u8; 32]>,
}

const OPAQUE: &str = "wrong passphrase, or the vault file was altered";

fn random<const N: usize>() -> Result<[u8; N], String> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|e| e.to_string())?;
    Ok(b)
}

fn b64(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

fn unb64<const N: usize>(s: &str) -> Result<[u8; N], String> {
    URL_SAFE_NO_PAD
        .decode(s)
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| "malformed vault data".to_owned())
}

fn slot_aad(vault: &[u8; 16], slot: u32) -> Vec<u8> {
    [
        b"akwaba-id vault slot v1\0".as_slice(),
        vault,
        &slot.to_be_bytes(),
    ]
    .concat()
}

fn sealed_aad(vault: &[u8; 16], purpose: &str) -> Vec<u8> {
    [
        b"akwaba-id sealed v1\0".as_slice(),
        vault,
        purpose.as_bytes(),
    ]
    .concat()
}

fn seal_with(key: &[u8; 32], aad: &[u8], msg: &[u8]) -> Result<([u8; 24], Vec<u8>), String> {
    let nonce = random::<24>()?;
    let ct = XChaCha20Poly1305::new(&Key::from(*key))
        .encrypt(&XNonce::from(nonce), Payload { msg, aad })
        .map_err(|_| "encryption failed".to_owned())?;
    Ok((nonce, ct))
}

fn open_with(
    key: &[u8; 32],
    aad: &[u8],
    nonce: &[u8; 24],
    ct: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    XChaCha20Poly1305::new(&Key::from(*key))
        .decrypt(&XNonce::from(*nonce), Payload { msg: ct, aad })
        .ok()
        .map(Zeroizing::new)
}

fn check_passphrase(p: &str) -> Result<(), String> {
    if p.chars().count() < MIN_PASSPHRASE_CHARS {
        return Err(format!(
            "a passphrase has at least {MIN_PASSPHRASE_CHARS} characters"
        ));
    }
    Ok(())
}

impl Vault {
    /// A new vault with one slot. `kdf` must be at least `Kdf::MIN` outside tests.
    pub fn create(passphrase: &str, kdf: Kdf) -> Result<Vault, String> {
        check_passphrase(passphrase)?;
        let id = random::<16>()?;
        let mut v = Vault {
            file: VaultFile {
                format: VAULT_FORMAT.into(),
                version: VERSION,
                id: b64(&id),
                slots: Vec::new(),
            },
            id,
            master: Zeroizing::new(random::<32>()?),
        };
        v.add_slot(passphrase, kdf)?;
        Ok(v)
    }

    /// Unseal a vault file with the passphrase of any of its slots.
    pub fn unlock(json: &str, passphrase: &str) -> Result<Vault, String> {
        let file: VaultFile = serde_json::from_str(json).map_err(|e| format!("vault file: {e}"))?;
        if file.format != VAULT_FORMAT || file.version != VERSION {
            return Err("not a vault file of this version".into());
        }
        let id = unb64::<16>(&file.id)?;
        for s in &file.slots {
            let (salt, nonce) = (unb64::<16>(&s.salt)?, unb64::<24>(&s.nonce)?);
            let ct = URL_SAFE_NO_PAD
                .decode(&s.sealed)
                .map_err(|_| "malformed vault data")?;
            let kek = s.kdf.derive(passphrase, &salt)?;
            if let Some(m) = open_with(&kek, &slot_aad(&id, s.id), &nonce, &ct) {
                let master: [u8; 32] = m.as_slice().try_into().map_err(|_| OPAQUE)?;
                return Ok(Vault {
                    file,
                    id,
                    master: Zeroizing::new(master),
                });
            }
        }
        Err(OPAQUE.into())
    }

    /// The vault file, to be written back after a change of slots.
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(&self.file).expect("serializable")
    }

    pub fn slots(&self) -> Vec<(u32, Kdf)> {
        self.file.slots.iter().map(|s| (s.id, s.kdf)).collect()
    }

    /// Add a slot for another passphrase; returns its identifier.
    pub fn add_slot(&mut self, passphrase: &str, kdf: Kdf) -> Result<u32, String> {
        check_passphrase(passphrase)?;
        if self.file.slots.len() >= MAX_SLOTS {
            return Err(format!("a vault has at most {MAX_SLOTS} slots"));
        }
        let id = self.file.slots.iter().map(|s| s.id + 1).max().unwrap_or(0);
        let salt = random::<16>()?;
        let kek = kdf.derive(passphrase, &salt)?;
        let (nonce, ct) = seal_with(&kek, &slot_aad(&self.id, id), self.master.as_slice())?;
        self.file.slots.push(Slot {
            id,
            kdf,
            salt: b64(&salt),
            nonce: b64(&nonce),
            sealed: b64(&ct),
        });
        Ok(id)
    }

    /// Remove a slot; the last one cannot be removed.
    pub fn remove_slot(&mut self, id: u32) -> Result<(), String> {
        let before = self.file.slots.len();
        if before == 1 && self.file.slots[0].id == id {
            return Err("the last slot of a vault cannot be removed".into());
        }
        self.file.slots.retain(|s| s.id != id);
        if self.file.slots.len() == before {
            return Err(format!("no slot {id}"));
        }
        Ok(())
    }

    /// Seal a secret for `purpose`; returns the content of the sealed file.
    pub fn seal(&self, purpose: &str, secret: &[u8]) -> Result<String, String> {
        let (nonce, ct) = seal_with(&self.master, &sealed_aad(&self.id, purpose), secret)?;
        let f = SealedFile {
            format: SEALED_FORMAT.into(),
            version: VERSION,
            vault: self.file.id.clone(),
            purpose: purpose.into(),
            nonce: b64(&nonce),
            sealed: b64(&ct),
        };
        Ok(serde_json::to_string_pretty(&f).expect("serializable"))
    }

    /// Open a sealed file, which must have been sealed by this vault for `purpose`.
    pub fn open(&self, purpose: &str, sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
        let f: SealedFile =
            serde_json::from_slice(sealed).map_err(|e| format!("sealed file: {e}"))?;
        if f.format != SEALED_FORMAT || f.version != VERSION {
            return Err("not a sealed file of this version".into());
        }
        if f.vault != self.file.id {
            return Err("this file was sealed by another vault".into());
        }
        if f.purpose != purpose {
            return Err(format!("this file holds a {}, not a {purpose}", f.purpose));
        }
        let ct = URL_SAFE_NO_PAD
            .decode(&f.sealed)
            .map_err(|_| "malformed sealed file")?;
        open_with(
            &self.master,
            &sealed_aad(&self.id, purpose),
            &unb64::<24>(&f.nonce)?,
            &ct,
        )
        .ok_or_else(|| "the sealed file was altered".to_owned())
    }
}

/// Whether file content is a sealed file (as opposed to a raw key).
pub fn is_sealed(content: &[u8]) -> bool {
    content.first() == Some(&b'{')
}

#[cfg(test)]
mod tests {
    use super::*;

    // Small cost: the tests check the construction, not the cost.
    const FAST: Kdf = Kdf {
        m_kib: 64,
        t: 1,
        p: 1,
    };
    const PW: &str = "correct horse battery";

    #[test]
    fn seal_open_and_change_of_passphrase() {
        let mut v = Vault::create(PW, FAST).unwrap();
        let sealed = v.seal(SIGNING_KEY, b"secret key bytes").unwrap();
        assert!(is_sealed(sealed.as_bytes()) && !sealed.contains("secret"));
        let id2 = v.add_slot("another long passphrase", FAST).unwrap();
        v.remove_slot(0).unwrap();
        let json = v.to_json();
        assert!(Vault::unlock(&json, PW).is_err());
        let w = Vault::unlock(&json, "another long passphrase").unwrap();
        assert_eq!(w.slots(), vec![(id2, FAST)]);
        // Sealed files are untouched by a change of passphrase.
        assert_eq!(
            w.open(SIGNING_KEY, sealed.as_bytes()).unwrap().as_slice(),
            b"secret key bytes"
        );
        let mut w = w;
        assert!(w.remove_slot(id2).is_err(), "the last slot stays");
    }

    #[test]
    fn refusals() {
        assert!(Vault::create("short", FAST).is_err());
        let v = Vault::create(PW, FAST).unwrap();
        let json = v.to_json();
        assert_eq!(
            Vault::unlock(&json, "wrong passphrase!!").err().unwrap(),
            OPAQUE
        );
        let sealed = v.seal(SIGNING_KEY, b"k").unwrap();
        // Another purpose, another vault, a flipped byte: all refused.
        assert!(v.open("client-secret", sealed.as_bytes()).is_err());
        let other = Vault::create(PW, FAST).unwrap();
        assert!(other.open(SIGNING_KEY, sealed.as_bytes()).is_err());
        let mut f: serde_json::Value = serde_json::from_str(&sealed).unwrap();
        let mut ct = URL_SAFE_NO_PAD
            .decode(f["sealed"].as_str().unwrap())
            .unwrap();
        ct[0] ^= 1;
        f["sealed"] = b64(&ct).into();
        assert!(v.open(SIGNING_KEY, f.to_string().as_bytes()).is_err());
        // Relabelling the purpose does not help either: it is authenticated.
        let mut f: serde_json::Value = serde_json::from_str(&sealed).unwrap();
        f["purpose"] = "client-secret".into();
        assert!(v.open("client-secret", f.to_string().as_bytes()).is_err());
        // A slot moved to another vault does not open it.
        let mut a: serde_json::Value = serde_json::from_str(&json).unwrap();
        let b: serde_json::Value = serde_json::from_str(&other.to_json()).unwrap();
        a["slots"] = b["slots"].clone();
        assert_eq!(Vault::unlock(&a.to_string(), PW).err().unwrap(), OPAQUE);
        assert!(Vault::unlock("{}", PW).is_err());
    }

    #[test]
    fn strong_cost_is_above_the_minimum() {
        assert!(Kdf::STRONG.at_least(Kdf::MIN) && !FAST.at_least(Kdf::MIN));
    }
}
