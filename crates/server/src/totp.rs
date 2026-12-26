//! Time-based one-time passwords (RFC 6238), the codes of authenticator apps, as a
//! second factor after the password.
//!
//! Unlike a passkey, a TOTP secret must be kept by the server: it is stored encrypted
//! (XChaCha20-Poly1305) under a key that is itself sealed in the vault, bound to the
//! account, so that a copy of the database alone yields no secret. A code is accepted
//! once: the time step it belongs to must be later than the last one used.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// Seconds per code.
pub const STEP: u64 = 30;
/// Digits per code.
pub const DIGITS: u32 = 6;
/// Codes one step before or after are accepted (clocks drift).
pub const WINDOW: u64 = 1;
/// Bytes of a secret (160 bits, as RFC 4226 recommends).
pub const SECRET_LEN: usize = 20;
/// Purpose of the key in the vault.
pub const VAULT_PURPOSE: &str = "totp-key";

/// The code of `secret` at time step `step` (RFC 4226 truncation).
pub fn code(secret: &[u8], step: u64) -> u32 {
    let mut mac = <Hmac<Sha1>>::new_from_slice(secret).expect("any key length");
    mac.update(&step.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let o = (h[h.len() - 1] & 0x0f) as usize;
    let bin = u32::from_be_bytes([h[o] & 0x7f, h[o + 1], h[o + 2], h[o + 3]]);
    bin % 10u32.pow(DIGITS)
}

/// The time step a valid `input` belongs to, later than `after`, within the window
/// around `now`; `None` if it is not a current code. Comparison in constant time.
pub fn check(secret: &[u8], input: &str, now: u64, after: Option<u64>) -> Option<u64> {
    let input: String = input.chars().filter(|c| !c.is_whitespace()).collect();
    if input.len() != DIGITS as usize || !input.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let cur = now / STEP;
    let mut found = None;
    for step in cur.saturating_sub(WINDOW)..=cur + WINDOW {
        let want = format!("{:0width$}", code(secret, step), width = DIGITS as usize);
        if bool::from(want.as_bytes().ct_eq(input.as_bytes())) && after.is_none_or(|a| step > a) {
            found = Some(step);
        }
    }
    found
}

/// RFC 4648 base32 without padding, as authenticator apps read secrets.
pub fn base32(bytes: &[u8]) -> String {
    const A: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    let (mut buf, mut bits) = (0u32, 0u32);
    for b in bytes {
        buf = (buf << 8) | u32::from(*b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(A[((buf >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(A[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// The enrollment URI (`otpauth://`), and its QR code as rows of `0` and `1`.
pub fn enrollment(secret: &[u8], issuer: &str, account: &str) -> (String, Vec<String>) {
    let enc = |s: &str| {
        form_urlencoded::byte_serialize(s.as_bytes())
            .collect::<String>()
            .replace('+', "%20")
    };
    let uri = format!(
        "otpauth://totp/{}:{}?secret={}&issuer={}&algorithm=SHA1&digits={DIGITS}&period={STEP}",
        enc(issuer),
        enc(account),
        base32(secret),
        enc(issuer)
    );
    let rows = match qrcode::QrCode::with_error_correction_level(uri.as_bytes(), qrcode::EcLevel::M)
    {
        Ok(q) => {
            let w = q.width();
            let colors = q.to_colors();
            colors
                .chunks(w)
                .map(|r| {
                    r.iter()
                        .map(|c| if *c == qrcode::Color::Dark { '1' } else { '0' })
                        .collect()
                })
                .collect()
        }
        Err(_) => Vec::new(),
    };
    (uri, rows)
}

/// The key that encrypts TOTP secrets.
pub struct SecretKey(Zeroizing<[u8; 32]>);

impl SecretKey {
    pub fn new(k: &[u8]) -> Result<SecretKey, String> {
        let k: [u8; 32] = k.try_into().map_err(|_| "a TOTP key is 32 bytes")?;
        Ok(SecretKey(Zeroizing::new(k)))
    }

    fn aad(user_id: u64) -> Vec<u8> {
        format!("akwaba-id totp secret\nuser {user_id}").into_bytes()
    }

    /// Encrypt `secret` for the account: nonce then ciphertext.
    pub fn seal(&self, user_id: u64, secret: &[u8]) -> Result<Vec<u8>, String> {
        let mut nonce = [0u8; 24];
        getrandom::fill(&mut nonce).map_err(|e| e.to_string())?;
        let c = XChaCha20Poly1305::new(&Key::from(*self.0));
        let aad = Self::aad(user_id);
        let ct = c
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: secret,
                    aad: &aad,
                },
            )
            .map_err(|_| "encryption failed")?;
        Ok([nonce.as_slice(), &ct].concat())
    }

    /// Decrypt a secret sealed for this account (another account's does not open).
    pub fn open(&self, user_id: u64, sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        if sealed.len() < 24 {
            return None;
        }
        let (nonce, ct) = sealed.split_at(24);
        let nonce: [u8; 24] = nonce.try_into().ok()?;
        let c = XChaCha20Poly1305::new(&Key::from(*self.0));
        let aad = Self::aad(user_id);
        c.decrypt(&XNonce::from(nonce), Payload { msg: ct, aad: &aad })
            .ok()
            .map(Zeroizing::new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 6238, appendix B, SHA-1 (8 digits there; the last 6 here).
    #[test]
    fn rfc6238_vectors() {
        let s = b"12345678901234567890";
        for (t, want) in [
            (59u64, 94287082u32),
            (1111111109, 7081804),
            (1111111111, 14050471),
            (1234567890, 89005924),
            (2000000000, 69279037),
        ] {
            assert_eq!(code(s, t / STEP), want % 1_000_000, "t = {t}");
        }
    }

    #[test]
    fn a_code_is_used_once_and_only_near_its_time() {
        let s = b"12345678901234567890";
        let now = 1_900_000_000;
        let c = format!("{:06}", code(s, now / STEP));
        let step = check(s, &c, now, None).unwrap();
        assert_eq!(check(s, &c, now, Some(step)), None, "replay");
        assert!(
            check(s, &c, now + STEP, None).is_some(),
            "one step of drift"
        );
        assert_eq!(check(s, &c, now + 3 * STEP, None), None);
        assert_eq!(check(s, "12345", now, None), None);
        assert_eq!(check(s, "12a456", now, None), None);
    }

    #[test]
    fn base32_and_uri() {
        assert_eq!(base32(b"foobar"), "MZXW6YTBOI");
        let (uri, rows) = enrollment(b"12345678901234567890", "Akwaba ID", "alice");
        assert!(uri.starts_with(
            "otpauth://totp/Akwaba%20ID:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&"
        ));
        assert!(!rows.is_empty() && rows.iter().all(|r| r.len() == rows.len()));
    }

    #[test]
    fn secrets_open_only_for_their_account() {
        let k = SecretKey::new(&[7u8; 32]).unwrap();
        let sealed = k.seal(4, b"secret").unwrap();
        assert_eq!(k.open(4, &sealed).unwrap().as_slice(), b"secret");
        assert!(k.open(5, &sealed).is_none());
        let mut bad = sealed.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(k.open(4, &bad).is_none());
    }
}
