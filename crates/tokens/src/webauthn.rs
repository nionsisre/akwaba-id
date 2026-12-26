//! WebAuthn relying party checks (Web Authentication Level 3, sections 7.1 and 7.2):
//! registration of a passkey and authentication with it.
//!
//! The server stores only the credential's public key, never a secret. Attestation
//! statements are not verified (the server asks for attestation `none`): who may enroll
//! a passkey is decided by the account that is signed in, not by the authenticator's
//! maker. Keys are Ed25519 (COSE `-8`) or P-256 (COSE `-7`), read into the same
//! [`ClientKey`] as client keys, so they pass the same checks (valid curve point,
//! RFC 7638 identifier).
//!
//! The CBOR decoder accepts only what WebAuthn uses: definite lengths, integers, byte
//! and text strings, arrays, maps with distinct keys, booleans, and a bounded depth.

use crate::ClientKey;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// A decoded CBOR item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Cbor {
    Int(i128),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Cbor>),
    Map(Vec<(Cbor, Cbor)>),
    Bool(bool),
    Null,
}

const MAX_DEPTH: usize = 8;

/// Decode one CBOR item at the start of `input`; returns it and the rest.
pub fn cbor(input: &[u8]) -> Result<(Cbor, &[u8]), String> {
    item(input, 0)
}

fn take(input: &[u8], n: usize) -> Result<(&[u8], &[u8]), String> {
    if input.len() < n {
        return Err("CBOR: truncated".into());
    }
    Ok(input.split_at(n))
}

fn argument(info: u8, rest: &[u8]) -> Result<(u64, &[u8]), String> {
    let (n, rest) = match info {
        0..=23 => return Ok((u64::from(info), rest)),
        24 => take(rest, 1)?,
        25 => take(rest, 2)?,
        26 => take(rest, 4)?,
        27 => take(rest, 8)?,
        _ => return Err("CBOR: indefinite or reserved length".into()),
    };
    Ok((n.iter().fold(0u64, |a, b| (a << 8) | u64::from(*b)), rest))
}

fn item(input: &[u8], depth: usize) -> Result<(Cbor, &[u8]), String> {
    if depth > MAX_DEPTH {
        return Err("CBOR: too deep".into());
    }
    let (&head, rest) = input.split_first().ok_or("CBOR: empty")?;
    let (major, info) = (head >> 5, head & 31);
    if major == 7 {
        return match info {
            20 => Ok((Cbor::Bool(false), rest)),
            21 => Ok((Cbor::Bool(true), rest)),
            22 => Ok((Cbor::Null, rest)),
            _ => Err("CBOR: unsupported simple value or float".into()),
        };
    }
    let (n, rest) = argument(info, rest)?;
    // A count can never exceed the bytes left: this bounds every allocation.
    let len = |n: u64| -> Result<usize, String> {
        usize::try_from(n)
            .ok()
            .filter(|n| *n <= rest.len())
            .ok_or_else(|| "CBOR: length beyond input".to_owned())
    };
    match major {
        0 => Ok((Cbor::Int(i128::from(n)), rest)),
        1 => Ok((Cbor::Int(-1 - i128::from(n)), rest)),
        2 => {
            let (b, rest) = take(rest, len(n)?)?;
            Ok((Cbor::Bytes(b.to_vec()), rest))
        }
        3 => {
            let (b, rest) = take(rest, len(n)?)?;
            let s = std::str::from_utf8(b).map_err(|_| "CBOR: invalid UTF-8")?;
            Ok((Cbor::Text(s.to_owned()), rest))
        }
        4 => {
            let mut v = Vec::with_capacity(len(n)?);
            let mut rest = rest;
            for _ in 0..n {
                let (x, r) = item(rest, depth + 1)?;
                v.push(x);
                rest = r;
            }
            Ok((Cbor::Array(v), rest))
        }
        5 => {
            let mut v: Vec<(Cbor, Cbor)> = Vec::with_capacity(len(n)?);
            let mut rest = rest;
            for _ in 0..n {
                let (k, r) = item(rest, depth + 1)?;
                let (x, r) = item(r, depth + 1)?;
                if v.iter().any(|(k2, _)| *k2 == k) {
                    return Err("CBOR: duplicate map key".into());
                }
                v.push((k, x));
                rest = r;
            }
            Ok((Cbor::Map(v), rest))
        }
        _ => Err("CBOR: tags are not accepted".into()),
    }
}

impl Cbor {
    fn get(&self, key: &Cbor) -> Option<&Cbor> {
        match self {
            Cbor::Map(m) => m.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
    fn int(&self) -> Option<i128> {
        match self {
            Cbor::Int(i) => Some(*i),
            _ => None,
        }
    }
    fn bytes(&self) -> Option<&[u8]> {
        match self {
            Cbor::Bytes(b) => Some(b),
            _ => None,
        }
    }
}

/// What a ceremony must match: the relying party identifier (a registrable domain of
/// the issuer's host), the issuer's origin, the challenge the server issued, and whether
/// the person must have been verified by the authenticator (PIN, biometrics).
pub struct Expect<'a> {
    pub rp_id: &'a str,
    pub origin: &'a str,
    pub challenge: &'a [u8],
    pub user_verification: bool,
}

/// Flags of the authenticator data.
const UP: u8 = 0x01;
const UV: u8 = 0x04;
const BE: u8 = 0x08;
const BS: u8 = 0x10;
const AT: u8 = 0x40;
const ED: u8 = 0x80;

/// A passkey just registered.
#[derive(Clone, Debug)]
pub struct NewPasskey {
    pub credential_id: Vec<u8>,
    pub key: ClientKey,
    pub sign_count: u32,
    pub user_verified: bool,
    /// May be synchronized between devices, and is (WebAuthn backup flags).
    pub backup_eligible: bool,
    pub backed_up: bool,
}

/// A successful authentication.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Authenticated {
    pub sign_count: u32,
    pub user_verified: bool,
    pub backed_up: bool,
}

fn client_data(e: &Expect<'_>, json: &[u8], kind: &str) -> Result<(), String> {
    let v: Value = serde_json::from_slice(json).map_err(|_| "client data: not JSON")?;
    if v.get("type").and_then(Value::as_str) != Some(kind) {
        return Err("client data: wrong ceremony type".into());
    }
    let ch = v
        .get("challenge")
        .and_then(Value::as_str)
        .and_then(|c| URL_SAFE_NO_PAD.decode(c).ok())
        .ok_or("client data: no challenge")?;
    if ch.len() != e.challenge.len() || !bool::from(ch.ct_eq(e.challenge)) {
        return Err("client data: challenge mismatch".into());
    }
    if v.get("origin").and_then(Value::as_str) != Some(e.origin) {
        return Err("client data: origin mismatch".into());
    }
    // Only a top-level page of the issuer may run a ceremony.
    if v.get("crossOrigin").and_then(Value::as_bool) == Some(true) || v.get("topOrigin").is_some() {
        return Err("client data: cross-origin ceremony".into());
    }
    Ok(())
}

/// Authenticator data: relying party hash, flags, counter; the rest after them.
fn auth_data<'a>(e: &Expect<'_>, d: &'a [u8]) -> Result<(u8, u32, &'a [u8]), String> {
    if d.len() < 37 {
        return Err("authenticator data: too short".into());
    }
    let rp_hash = Sha256::digest(e.rp_id.as_bytes());
    if !bool::from(d[..32].ct_eq(rp_hash.as_slice())) {
        return Err("authenticator data: relying party mismatch".into());
    }
    let flags = d[32];
    if flags & UP == 0 {
        return Err("authenticator data: user not present".into());
    }
    if e.user_verification && flags & UV == 0 {
        return Err("authenticator data: user not verified".into());
    }
    if flags & BS != 0 && flags & BE == 0 {
        return Err("authenticator data: backed up but not backup eligible".into());
    }
    let count = u32::from_be_bytes([d[33], d[34], d[35], d[36]]);
    Ok((flags, count, &d[37..]))
}

/// The public key of a COSE key map, as a JWK, then as a checked [`ClientKey`].
fn cose_key(k: &Cbor) -> Result<ClientKey, String> {
    let i = |n: i128| Cbor::Int(n);
    let kty = k.get(&i(1)).and_then(Cbor::int);
    let alg = k.get(&i(3)).and_then(Cbor::int);
    let crv = k.get(&i(-1)).and_then(Cbor::int);
    let b64 = |n: i128| {
        k.get(&i(n))
            .and_then(Cbor::bytes)
            .map(|b| URL_SAFE_NO_PAD.encode(b))
            .ok_or_else(|| "COSE key: missing coordinate".to_owned())
    };
    let jwk = match (kty, alg, crv) {
        (Some(2), Some(-7), Some(1)) => {
            json!({ "kty": "EC", "crv": "P-256", "x": b64(-2)?, "y": b64(-3)?, "alg": "ES256" })
        }
        (Some(1), Some(-8), Some(6)) => {
            json!({ "kty": "OKP", "crv": "Ed25519", "x": b64(-2)?, "alg": "EdDSA" })
        }
        _ => return Err("COSE key: only ES256 (P-256) and EdDSA (Ed25519) are accepted".into()),
    };
    ClientKey::from_jwk(&jwk)
}

/// Registration (WebAuthn 7.1): `client_data_json` and `attestation_object` as sent by
/// the browser for `navigator.credentials.create`.
pub fn verify_registration(
    e: &Expect<'_>,
    client_data_json: &[u8],
    attestation_object: &[u8],
) -> Result<NewPasskey, String> {
    client_data(e, client_data_json, "webauthn.create")?;
    let (att, rest) = cbor(attestation_object)?;
    if !rest.is_empty() {
        return Err("attestation object: trailing bytes".into());
    }
    let text = |s: &str| Cbor::Text(s.into());
    if !matches!(att.get(&text("fmt")), Some(Cbor::Text(_)))
        || !matches!(att.get(&text("attStmt")), Some(Cbor::Map(_)))
    {
        return Err("attestation object: malformed".into());
    }
    let d = att
        .get(&text("authData"))
        .and_then(Cbor::bytes)
        .ok_or("attestation object: no authenticator data")?;
    let (flags, sign_count, rest) = auth_data(e, d)?;
    if flags & AT == 0 {
        return Err("authenticator data: no attested credential".into());
    }
    // aaguid (16), credential id length (2), credential id, COSE key, extensions.
    let (_, rest) = take(rest, 16)?;
    let (l, rest) = take(rest, 2)?;
    let l = usize::from(u16::from_be_bytes([l[0], l[1]]));
    if l == 0 || l > 1023 {
        return Err("authenticator data: credential identifier length".into());
    }
    let (id, rest) = take(rest, l)?;
    let (key, rest) = cbor(rest)?;
    if flags & ED != 0 {
        let (_, r) = cbor(rest)?;
        if !r.is_empty() {
            return Err("authenticator data: trailing bytes".into());
        }
    } else if !rest.is_empty() {
        return Err("authenticator data: trailing bytes".into());
    }
    Ok(NewPasskey {
        credential_id: id.to_vec(),
        key: cose_key(&key)?,
        sign_count,
        user_verified: flags & UV != 0,
        backup_eligible: flags & BE != 0,
        backed_up: flags & BS != 0,
    })
}

/// Authentication (WebAuthn 7.2) with the stored `key` whose last counter was
/// `stored_count`. A counter that does not grow, when either is not zero, is refused:
/// the authenticator may have been cloned.
pub fn verify_authentication(
    e: &Expect<'_>,
    key: &ClientKey,
    stored_count: u32,
    client_data_json: &[u8],
    authenticator_data: &[u8],
    signature: &[u8],
) -> Result<Authenticated, String> {
    client_data(e, client_data_json, "webauthn.get")?;
    let (flags, sign_count, rest) = auth_data(e, authenticator_data)?;
    if flags & AT != 0 {
        return Err("authenticator data: unexpected attested credential".into());
    }
    if flags & ED != 0 {
        let (_, r) = cbor(rest)?;
        if !r.is_empty() {
            return Err("authenticator data: trailing bytes".into());
        }
    } else if !rest.is_empty() {
        return Err("authenticator data: trailing bytes".into());
    }
    let mut msg = authenticator_data.to_vec();
    msg.extend_from_slice(&Sha256::digest(client_data_json));
    if !key.verify_webauthn(&msg, signature) {
        return Err("signature does not verify".into());
    }
    if (sign_count != 0 || stored_count != 0) && sign_count <= stored_count {
        return Err("signature counter did not grow: possible cloned authenticator".into());
    }
    Ok(Authenticated {
        sign_count,
        user_verified: flags & UV != 0,
        backed_up: flags & BS != 0,
    })
}

#[cfg(any(test, feature = "soft-authenticator"))]
pub mod soft {
    //! A software authenticator, for tests only (feature `soft-authenticator`, never in
    //! a release build): what a browser and a security key produce.
    use super::*;

    pub fn enc_head(major: u8, n: u64, out: &mut Vec<u8>) {
        let m = major << 5;
        match n {
            0..=23 => out.push(m | n as u8),
            24..=0xff => out.extend([m | 24, n as u8]),
            0x100..=0xffff => {
                out.push(m | 25);
                out.extend((n as u16).to_be_bytes())
            }
            _ => {
                out.push(m | 26);
                out.extend((n as u32).to_be_bytes())
            }
        }
    }
    pub fn enc_int(i: i64, out: &mut Vec<u8>) {
        if i >= 0 {
            enc_head(0, i as u64, out)
        } else {
            enc_head(1, (-1 - i) as u64, out)
        }
    }
    pub fn enc_bytes(b: &[u8], out: &mut Vec<u8>) {
        enc_head(2, b.len() as u64, out);
        out.extend(b);
    }
    pub fn enc_text(s: &str, out: &mut Vec<u8>) {
        enc_head(3, s.len() as u64, out);
        out.extend(s.as_bytes());
    }

    pub struct Soft {
        pub sk: p256::ecdsa::SigningKey,
        pub id: Vec<u8>,
        pub count: u32,
    }

    impl Soft {
        pub fn new(seed: u8) -> Self {
            let sk = p256::ecdsa::SigningKey::from_slice(&[seed; 32]).unwrap();
            Soft {
                sk,
                id: vec![seed; 16],
                count: 0,
            }
        }
        pub fn cose(&self) -> Vec<u8> {
            let p = self.sk.verifying_key().to_sec1_point(false);
            let b = p.as_bytes();
            let mut o = Vec::new();
            enc_head(5, 5, &mut o);
            enc_int(1, &mut o);
            enc_int(2, &mut o);
            enc_int(3, &mut o);
            enc_int(-7, &mut o);
            enc_int(-1, &mut o);
            enc_int(1, &mut o);
            enc_int(-2, &mut o);
            enc_bytes(&b[1..33], &mut o);
            enc_int(-3, &mut o);
            enc_bytes(&b[33..65], &mut o);
            o
        }
        pub fn client_data(kind: &str, challenge: &[u8], origin: &str) -> Vec<u8> {
            serde_json::to_vec(&json!({
                "type": kind,
                "challenge": URL_SAFE_NO_PAD.encode(challenge),
                "origin": origin,
                "crossOrigin": false,
            }))
            .unwrap()
        }
        pub fn auth_data(&self, rp_id: &str, flags: u8, attested: bool) -> Vec<u8> {
            let mut d = Sha256::digest(rp_id.as_bytes()).to_vec();
            d.push(flags | if attested { AT } else { 0 });
            d.extend(self.count.to_be_bytes());
            if attested {
                d.extend([0u8; 16]);
                d.extend((self.id.len() as u16).to_be_bytes());
                d.extend(&self.id);
                d.extend(self.cose());
            }
            d
        }
        /// `(clientDataJSON, attestationObject)` for registration.
        pub fn create(&self, rp_id: &str, origin: &str, challenge: &[u8]) -> (Vec<u8>, Vec<u8>) {
            let cd = Self::client_data("webauthn.create", challenge, origin);
            let mut a = Vec::new();
            enc_head(5, 3, &mut a);
            enc_text("fmt", &mut a);
            enc_text("none", &mut a);
            enc_text("attStmt", &mut a);
            enc_head(5, 0, &mut a);
            enc_text("authData", &mut a);
            enc_bytes(&self.auth_data(rp_id, UP | UV | BE, true), &mut a);
            (cd, a)
        }
        /// `(clientDataJSON, authenticatorData, signature)` for authentication.
        pub fn get(
            &mut self,
            rp_id: &str,
            origin: &str,
            challenge: &[u8],
        ) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
            use p256::ecdsa::signature::Signer;
            self.count += 1;
            let cd = Self::client_data("webauthn.get", challenge, origin);
            let d = self.auth_data(rp_id, UP | UV, false);
            let mut msg = d.clone();
            msg.extend(Sha256::digest(&cd));
            let sig: p256::ecdsa::Signature = self.sk.sign(&msg);
            (cd, d, sig.to_der().as_bytes().to_vec())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::soft::*;
    use super::*;

    const RP: &str = "id.example";
    const ORIGIN: &str = "https://id.example";

    fn expect(ch: &[u8]) -> Expect<'_> {
        Expect {
            rp_id: RP,
            origin: ORIGIN,
            challenge: ch,
            user_verification: true,
        }
    }

    #[test]
    fn cbor_is_strict() {
        assert_eq!(cbor(&[0x18, 100]).unwrap().0, Cbor::Int(100));
        assert_eq!(cbor(&[0x20]).unwrap().0, Cbor::Int(-1));
        assert!(cbor(&[0x5f]).is_err(), "indefinite length");
        assert!(
            cbor(&[0x5a, 0xff, 0xff, 0xff, 0xff]).is_err(),
            "length beyond input"
        );
        assert!(
            cbor(&[0x9a, 0xff, 0xff, 0xff, 0xff]).is_err(),
            "count beyond input"
        );
        assert!(
            cbor(&[0xa2, 0x01, 0x01, 0x01, 0x02]).is_err(),
            "duplicate key"
        );
        assert!(cbor(&[0xc0, 0x00]).is_err(), "tag");
        assert!(cbor(&[0xfb, 0, 0, 0, 0, 0, 0, 0, 0]).is_err(), "float");
        assert!(cbor(&[0x81; 20]).is_err(), "too deep");
        assert!(cbor(&[0x62, 0xff, 0xfe]).is_err(), "invalid UTF-8");
    }

    #[test]
    fn registration_and_authentication() {
        let mut a = Soft::new(3);
        let ch = [9u8; 32];
        let (cd, att) = a.create(RP, ORIGIN, &ch);
        let p = verify_registration(&expect(&ch), &cd, &att).unwrap();
        assert_eq!(p.credential_id, a.id);
        assert!(p.user_verified && p.backup_eligible && !p.backed_up);
        // Wrong challenge, origin, relying party, ceremony type.
        assert!(verify_registration(&expect(&[8u8; 32]), &cd, &att).is_err());
        let (cd2, att2) = a.create(RP, "https://evil.example", &ch);
        assert!(verify_registration(&expect(&ch), &cd2, &att2).is_err());
        let (cd3, att3) = a.create("evil.example", ORIGIN, &ch);
        assert!(verify_registration(&expect(&ch), &cd3, &att3).is_err());
        let mut long = att.clone();
        long.push(0);
        assert!(verify_registration(&expect(&ch), &cd, &long).is_err());

        let ch2 = [7u8; 32];
        let (cd, d, sig) = a.get(RP, ORIGIN, &ch2);
        let ok = verify_authentication(&expect(&ch2), &p.key, 0, &cd, &d, &sig).unwrap();
        assert_eq!(ok.sign_count, 1);
        // A replayed or cloned counter, a create ceremony, a tampered signature.
        assert!(verify_authentication(&expect(&ch2), &p.key, 1, &cd, &d, &sig).is_err());
        let (cdc, _) = a.create(RP, ORIGIN, &ch2);
        assert!(verify_authentication(&expect(&ch2), &p.key, 0, &cdc, &d, &sig).is_err());
        let mut bad = sig.clone();
        let n = bad.len() - 1;
        bad[n] ^= 1;
        assert!(verify_authentication(&expect(&ch2), &p.key, 0, &cd, &d, &bad).is_err());
        // Another authenticator's key does not verify.
        let other = Soft::new(4);
        let (cdo, atto) = other.create(RP, ORIGIN, &ch);
        let po = verify_registration(&expect(&ch), &cdo, &atto).unwrap();
        assert!(verify_authentication(&expect(&ch2), &po.key, 0, &cd, &d, &sig).is_err());
    }

    #[test]
    fn user_verification_when_required() {
        let a = Soft::new(5);
        let ch = [1u8; 32];
        let cd = Soft::client_data("webauthn.get", &ch, ORIGIN);
        let d = a.auth_data(RP, UP, false);
        let e = expect(&ch);
        assert!(auth_data(&e, &d).is_err());
        let e = Expect {
            user_verification: false,
            ..expect(&ch)
        };
        assert!(auth_data(&e, &d).is_ok());
        let _ = cd;
    }
}
