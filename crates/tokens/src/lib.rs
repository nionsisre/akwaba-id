//! Signed tokens, signing keys and published metadata.
//!
//! * Signing: EdDSA over Ed25519 (RFC 8037) or ES256, ECDSA over P-256 (RFC 7518, 3.4),
//!   through `ed25519-dalek`, `p256` and `jsonwebtoken` (RustCrypto backend).
//!   No home-made cryptography: this crate only arranges keys, claims and documents.
//! * Key identifiers: JWK thumbprints (RFC 7638).
//! * Rotation: one active key signs; retired keys stay published for verification until
//!   removed, so tokens issued just before a rotation remain valid until they expire. The
//!   retired keys may use another algorithm, which is how a deployment changes algorithm.
//! * Verification pins the algorithm to the one of the key named by `kid`, and checks
//!   issuer, audience and `exp`.

#![forbid(unsafe_code)]

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// Signature algorithms this crate issues and accepts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Alg {
    /// EdDSA over Ed25519 (RFC 8037).
    EdDSA,
    /// ECDSA over P-256 with SHA-256 (RFC 7518, 3.4).
    ES256,
}

impl Alg {
    /// The JOSE name, as in `alg` headers and the discovery document.
    pub fn name(self) -> &'static str {
        match self {
            Alg::EdDSA => "EdDSA",
            Alg::ES256 => "ES256",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "EdDSA" => Some(Alg::EdDSA),
            "ES256" => Some(Alg::ES256),
            _ => None,
        }
    }

    fn jwt(self) -> Algorithm {
        match self {
            Alg::EdDSA => Algorithm::EdDSA,
            Alg::ES256 => Algorithm::ES256,
        }
    }
}

/// RFC 7638 thumbprint of an Ed25519 public key: SHA-256 of the canonical JWK
/// `{"crv":"Ed25519","kty":"OKP","x":...}` (members in lexicographic order, no spaces).
pub fn okp_thumbprint(x_b64: &str) -> String {
    thumbprint(&format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x_b64}"}}"#))
}

/// RFC 7638 thumbprint of a P-256 public key: SHA-256 of the canonical JWK
/// `{"crv":"P-256","kty":"EC","x":...,"y":...}`.
pub fn ec_thumbprint(x_b64: &str, y_b64: &str) -> String {
    thumbprint(&format!(
        r#"{{"crv":"P-256","kty":"EC","x":"{x_b64}","y":"{y_b64}"}}"#
    ))
}

fn thumbprint(canonical: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()))
}

/// Public coordinates of a signing key, as published in the JWK Set.
enum Public {
    Okp { x: String },
    Ec { x: String, y: String },
}

pub struct SignKey {
    alg: Alg,
    kid: String,
    public: Public,
    encoding: EncodingKey,
}

impl SignKey {
    /// Ed25519 key from its 32-byte secret seed.
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self, String> {
        use ed25519_dalek::pkcs8::EncodePrivateKey;
        let sk = ed25519_dalek::SigningKey::from_bytes(seed);
        let x = URL_SAFE_NO_PAD.encode(sk.verifying_key().as_bytes());
        let der = sk.to_pkcs8_der().map_err(|e| e.to_string())?;
        Ok(Self {
            alg: Alg::EdDSA,
            kid: okp_thumbprint(&x),
            public: Public::Okp { x },
            encoding: EncodingKey::from_ed_der(der.as_bytes()),
        })
    }

    /// P-256 key from its 32-byte secret scalar (big-endian, in `1..n`).
    pub fn from_p256_scalar(d: &[u8; 32]) -> Result<Self, String> {
        let sk = p256::ecdsa::SigningKey::from_slice(d)
            .map_err(|_| "invalid P-256 secret".to_owned())?;
        Self::from_p256(&sk)
    }

    /// P-256 key from a PKCS#8 DER document (the format written by `p256_pkcs8`).
    pub fn from_p256_pkcs8(der: &[u8]) -> Result<Self, String> {
        use p256::pkcs8::DecodePrivateKey;
        let sk = p256::ecdsa::SigningKey::from_pkcs8_der(der)
            .map_err(|_| "invalid P-256 PKCS#8 key".to_owned())?;
        Self::from_p256(&sk)
    }

    fn from_p256(sk: &p256::ecdsa::SigningKey) -> Result<Self, String> {
        use p256::pkcs8::EncodePrivateKey;
        let point = sk.verifying_key().to_sec1_point(false);
        let (Some(x), Some(y)) = (point.x(), point.y()) else {
            return Err("invalid P-256 public key".into());
        };
        let (x, y) = (URL_SAFE_NO_PAD.encode(x), URL_SAFE_NO_PAD.encode(y));
        let der = sk.to_pkcs8_der().map_err(|e| e.to_string())?;
        Ok(Self {
            alg: Alg::ES256,
            kid: ec_thumbprint(&x, &y),
            public: Public::Ec { x, y },
            encoding: EncodingKey::from_ec_der(der.as_bytes()),
        })
    }

    /// A fresh key from the operating system's randomness.
    pub fn generate(alg: Alg) -> Result<Self, String> {
        match alg {
            Alg::EdDSA => Self::from_seed(&random32()?),
            Alg::ES256 => Self::from_p256_scalar(&p256_scalar()?),
        }
    }

    pub fn alg(&self) -> Alg {
        self.alg
    }

    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// The public JWK (RFC 7517) of this key.
    pub fn jwk(&self) -> Value {
        match &self.public {
            Public::Okp { x } => {
                json!({"kty": "OKP", "crv": "Ed25519", "x": x, "kid": self.kid, "use": "sig", "alg": "EdDSA"})
            }
            Public::Ec { x, y } => {
                json!({"kty": "EC", "crv": "P-256", "x": x, "y": y, "kid": self.kid, "use": "sig", "alg": "ES256"})
            }
        }
    }

    fn decoding(&self) -> Result<DecodingKey, String> {
        match &self.public {
            Public::Okp { x } => DecodingKey::from_ed_components(x),
            Public::Ec { x, y } => DecodingKey::from_ec_components(x, y),
        }
        .map_err(|e| e.to_string())
    }
}

fn random32() -> Result<[u8; 32], String> {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).map_err(|e| e.to_string())?;
    Ok(b)
}

/// A uniformly random valid P-256 secret scalar, by rejection sampling: a draw is
/// out of range (zero or at least the group order) with probability below 2^-32.
pub fn p256_scalar() -> Result<[u8; 32], String> {
    loop {
        let d = random32()?;
        if p256::ecdsa::SigningKey::from_slice(&d).is_ok() {
            return Ok(d);
        }
    }
}

/// PKCS#8 DER document of the P-256 key with secret scalar `d`.
pub fn p256_pkcs8(d: &[u8; 32]) -> Result<Vec<u8>, String> {
    use p256::pkcs8::EncodePrivateKey;
    let sk =
        p256::ecdsa::SigningKey::from_slice(d).map_err(|_| "invalid P-256 secret".to_owned())?;
    Ok(sk
        .to_pkcs8_der()
        .map_err(|e| e.to_string())?
        .as_bytes()
        .to_vec())
}

/// Active signing key plus retired keys still accepted for verification.
pub struct KeySet {
    active: SignKey,
    retired: Vec<SignKey>,
}

impl KeySet {
    pub fn new(active: SignKey) -> Self {
        Self {
            active,
            retired: Vec::new(),
        }
    }

    /// Make `next` the signing key; the previous one is kept for verification.
    pub fn rotate(&mut self, next: SignKey) {
        let old = std::mem::replace(&mut self.active, next);
        self.retired.insert(0, old);
    }

    /// Accept `key` for verification only, after the keys already retired.
    pub fn retire(&mut self, key: SignKey) {
        self.retired.push(key);
    }

    /// Stop accepting a retired key (after its last token has expired).
    pub fn drop_retired(&mut self, kid: &str) {
        self.retired.retain(|k| k.kid != kid);
    }

    fn all(&self) -> impl Iterator<Item = &SignKey> {
        std::iter::once(&self.active).chain(self.retired.iter())
    }

    /// The public JWK Set served at `jwks_uri`.
    pub fn jwks(&self) -> Value {
        let keys: Vec<Value> = self.all().map(SignKey::jwk).collect();
        json!({ "keys": keys })
    }

    pub fn sign<C: Serialize>(&self, claims: &C) -> Result<String, String> {
        let mut h = Header::new(self.active.alg.jwt());
        h.kid = Some(self.active.kid.clone());
        h.typ = Some("JWT".into());
        jsonwebtoken::encode(&h, claims, &self.active.encoding).map_err(|e| e.to_string())
    }

    /// Algorithm of the active key, the only one used for new tokens.
    pub fn signing_alg(&self) -> Alg {
        self.active.alg
    }

    /// Verify signature (key chosen by `kid` among published keys, algorithm pinned to
    /// that key's), issuer, audience and expiry.
    pub fn verify<C: for<'de> Deserialize<'de>>(
        &self,
        token: &str,
        issuer: &str,
        audience: &str,
    ) -> Result<C, String> {
        self.verify_for(token, issuer, &[audience])
    }

    /// As `verify`, accepting any of the given audiences (a resource shared by several clients).
    pub fn verify_for<C: for<'de> Deserialize<'de>>(
        &self,
        token: &str,
        issuer: &str,
        audiences: &[&str],
    ) -> Result<C, String> {
        if audiences.is_empty() {
            return Err("no audience".into());
        }
        let header = jsonwebtoken::decode_header(token).map_err(|e| e.to_string())?;
        let kid = header.kid.ok_or("missing kid")?;
        let key = self.all().find(|k| k.kid == kid).ok_or("unknown kid")?;
        if header.alg != key.alg.jwt() {
            return Err("unexpected algorithm".into());
        }
        let dk = key.decoding()?;
        let mut v = Validation::new(key.alg.jwt());
        v.set_issuer(&[issuer]);
        v.set_audience(audiences);
        v.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        v.leeway = 0;
        jsonwebtoken::decode::<C>(token, &dk, &v)
            .map(|d| d.claims)
            .map_err(|e| e.to_string())
    }
}

/// Claims of an ID token (OpenID Connect Core, 2).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdClaims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub exp: u64,
    pub iat: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub nonce: Option<String>,
}

/// Claims of an access token: the application ranks come from the authorization
/// model (`authz::claims`), whose soundness is proved.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessClaims {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub exp: u64,
    pub iat: u64,
    pub jti: String,
    pub ranks: Vec<u64>,
}

/// OpenID Provider metadata (OpenID Connect Discovery 1.0, 3), restricted to what is
/// implemented: code flow with PKCE S256, ID tokens signed with `alg` (the active key's).
pub fn discovery(issuer: &str, alg: Alg) -> Value {
    let i = issuer.trim_end_matches('/');
    json!({
        "issuer": i,
        "authorization_endpoint": format!("{i}/authorize"),
        "token_endpoint": format!("{i}/token"),
        "userinfo_endpoint": format!("{i}/userinfo"),
        "jwks_uri": format!("{i}/jwks"),
        "revocation_endpoint": format!("{i}/revoke"),
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": [alg.name()],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "none"],
        "scopes_supported": ["openid", "profile", "email"],
        "claims_supported": ["iss", "sub", "aud", "exp", "iat", "nonce", "email"],
        "authorization_response_iss_parameter_supported": true
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ISS: &str = "https://id.example";

    // RFC 8037, appendix A.1 and A.3.
    const D: &str = "nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A";
    const X: &str = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";
    const THUMB: &str = "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k";

    fn rfc_key() -> SignKey {
        let seed: [u8; 32] = URL_SAFE_NO_PAD.decode(D).unwrap().try_into().unwrap();
        SignKey::from_seed(&seed).unwrap()
    }

    fn now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn access(aud: &str, exp: u64) -> AccessClaims {
        AccessClaims {
            iss: ISS.into(),
            sub: "4".into(),
            aud: aud.into(),
            exp,
            iat: now(),
            jti: "t1".into(),
            ranks: vec![1],
        }
    }

    #[test]
    fn rfc8037_vectors() {
        let k = rfc_key();
        assert_eq!(k.jwk()["x"], X);
        assert_eq!(okp_thumbprint(X), THUMB);
        assert_eq!(k.kid(), THUMB);
    }

    #[test]
    fn round_trip() {
        let ks = KeySet::new(SignKey::generate(Alg::EdDSA).unwrap());
        let t = ks.sign(&access("app-100", now() + 300)).unwrap();
        let c: AccessClaims = ks.verify(&t, ISS, "app-100").unwrap();
        assert_eq!(c.ranks, vec![1]);
    }

    #[test]
    fn wrong_audience_issuer_or_expired() {
        let ks = KeySet::new(SignKey::generate(Alg::EdDSA).unwrap());
        let t = ks.sign(&access("app-100", now() + 300)).unwrap();
        assert!(ks.verify::<AccessClaims>(&t, ISS, "app-101").is_err());
        assert!(
            ks.verify::<AccessClaims>(&t, "https://evil.example", "app-100")
                .is_err()
        );
        let old = ks.sign(&access("app-100", now() - 1)).unwrap();
        assert!(ks.verify::<AccessClaims>(&old, ISS, "app-100").is_err());
    }

    #[test]
    fn tampering_and_alg_none() {
        let ks = KeySet::new(SignKey::generate(Alg::EdDSA).unwrap());
        let t = ks.sign(&access("app-100", now() + 300)).unwrap();
        let parts: Vec<&str> = t.split('.').collect();
        let forged_payload = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&AccessClaims {
                ranks: vec![3],
                ..access("app-100", now() + 300)
            })
            .unwrap(),
        );
        let forged = format!("{}.{}.{}", parts[0], forged_payload, parts[2]);
        assert!(ks.verify::<AccessClaims>(&forged, ISS, "app-100").is_err());
        let none_header = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#);
        let unsigned = format!("{}.{}.", none_header, parts[1]);
        assert!(
            ks.verify::<AccessClaims>(&unsigned, ISS, "app-100")
                .is_err()
        );
    }

    #[test]
    fn foreign_key_refused() {
        let ks = KeySet::new(SignKey::generate(Alg::EdDSA).unwrap());
        let other = KeySet::new(SignKey::generate(Alg::EdDSA).unwrap());
        let t = other.sign(&access("app-100", now() + 300)).unwrap();
        assert!(ks.verify::<AccessClaims>(&t, ISS, "app-100").is_err());
    }

    #[test]
    fn rotation() {
        let mut ks = KeySet::new(SignKey::generate(Alg::EdDSA).unwrap());
        let before = ks.sign(&access("app-100", now() + 300)).unwrap();
        let old_kid = jsonwebtoken::decode_header(&before).unwrap().kid.unwrap();
        ks.rotate(SignKey::generate(Alg::EdDSA).unwrap());
        let after = ks.sign(&access("app-100", now() + 300)).unwrap();
        assert_ne!(
            jsonwebtoken::decode_header(&after).unwrap().kid.unwrap(),
            old_kid
        );
        assert!(ks.verify::<AccessClaims>(&before, ISS, "app-100").is_ok());
        assert_eq!(ks.jwks()["keys"].as_array().unwrap().len(), 2);
        ks.drop_retired(&old_kid);
        assert!(ks.verify::<AccessClaims>(&before, ISS, "app-100").is_err());
        assert!(ks.verify::<AccessClaims>(&after, ISS, "app-100").is_ok());
    }

    #[test]
    fn id_token_nonce() {
        let ks = KeySet::new(rfc_key());
        let c = IdClaims {
            iss: ISS.into(),
            sub: "4".into(),
            aud: "app-100".into(),
            exp: now() + 300,
            iat: now(),
            nonce: Some("n-0S6_WzA2Mj".into()),
        };
        let t = ks.sign(&c).unwrap();
        let back: IdClaims = ks.verify(&t, ISS, "app-100").unwrap();
        assert_eq!(back, c);
    }

    #[test]
    fn discovery_document() {
        let d = discovery("https://id.example/", Alg::EdDSA);
        assert_eq!(d["issuer"], "https://id.example");
        assert_eq!(d["jwks_uri"], "https://id.example/jwks");
        assert_eq!(d["code_challenge_methods_supported"], json!(["S256"]));
        assert_eq!(d["id_token_signing_alg_values_supported"], json!(["EdDSA"]));
        let d = discovery("https://id.example", Alg::ES256);
        assert_eq!(d["id_token_signing_alg_values_supported"], json!(["ES256"]));
    }

    // RFC 7515, appendix A.3: the P-256 key and the ES256 signature computed with it.
    const EC_D: &str = "jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI";
    const EC_X: &str = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU";
    const EC_Y: &str = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0";
    const EC_JWS: &str = "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q";

    fn rfc_ec_key() -> SignKey {
        let d: [u8; 32] = URL_SAFE_NO_PAD.decode(EC_D).unwrap().try_into().unwrap();
        SignKey::from_p256_scalar(&d).unwrap()
    }

    #[test]
    fn rfc7515_es256_vectors() {
        let k = rfc_ec_key();
        assert_eq!(k.alg(), Alg::ES256);
        assert_eq!(k.jwk()["x"], EC_X);
        assert_eq!(k.jwk()["y"], EC_Y);
        let (signing_input, sig) = EC_JWS.rsplit_once('.').unwrap();
        let dk = k.decoding().unwrap();
        assert!(
            jsonwebtoken::crypto::verify(sig, signing_input.as_bytes(), &dk, Algorithm::ES256)
                .unwrap()
        );
        assert!(
            !jsonwebtoken::crypto::verify(sig, b"eyJhbGciOiJFUzI1NiJ9.e30", &dk, Algorithm::ES256)
                .unwrap_or(false)
        );
    }

    /// Our thumbprints agree with an independent implementation (jsonwebtoken's).
    #[test]
    fn thumbprints_match_jsonwebtoken() {
        use jsonwebtoken::jwk::{Jwk, ThumbprintHash};
        for k in [
            rfc_key(),
            rfc_ec_key(),
            SignKey::generate(Alg::ES256).unwrap(),
        ] {
            let jwk: Jwk = serde_json::from_value(k.jwk()).unwrap();
            assert_eq!(jwk.thumbprint(ThumbprintHash::SHA256).unwrap(), k.kid());
        }
    }

    #[test]
    fn es256_round_trip_and_pkcs8() {
        let d = p256_scalar().unwrap();
        let k = SignKey::from_p256_scalar(&d).unwrap();
        let again = SignKey::from_p256_pkcs8(&p256_pkcs8(&d).unwrap()).unwrap();
        assert_eq!(again.kid(), k.kid());
        let ks = KeySet::new(k);
        assert_eq!(ks.signing_alg(), Alg::ES256);
        let t = ks.sign(&access("app-100", now() + 300)).unwrap();
        assert_eq!(
            jsonwebtoken::decode_header(&t).unwrap().alg,
            Algorithm::ES256
        );
        let c: AccessClaims = ks.verify(&t, ISS, "app-100").unwrap();
        assert_eq!(c.ranks, vec![1]);
        assert!(ks.verify::<AccessClaims>(&t, ISS, "app-101").is_err());
        let other = KeySet::new(SignKey::generate(Alg::ES256).unwrap());
        assert!(other.verify::<AccessClaims>(&t, ISS, "app-100").is_err());
    }

    #[test]
    fn invalid_p256_secrets_are_refused() {
        assert!(SignKey::from_p256_scalar(&[0u8; 32]).is_err());
        assert!(SignKey::from_p256_scalar(&[0xff; 32]).is_err());
        assert!(SignKey::from_p256_pkcs8(&[0x30, 0x00]).is_err());
    }

    /// The `alg` header must be the algorithm of the key named by `kid`.
    #[test]
    fn algorithm_is_pinned_to_the_key() {
        let mut ks = KeySet::new(SignKey::generate(Alg::EdDSA).unwrap());
        ks.rotate(SignKey::generate(Alg::ES256).unwrap());
        let t = ks.sign(&access("app-100", now() + 300)).unwrap();
        let (h, rest) = t.split_once('.').unwrap();
        let mut header: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(h).unwrap()).unwrap();
        header["alg"] = json!("EdDSA");
        let relabelled = format!("{}.{rest}", URL_SAFE_NO_PAD.encode(header.to_string()));
        assert_eq!(
            ks.verify::<AccessClaims>(&relabelled, ISS, "app-100")
                .unwrap_err(),
            "unexpected algorithm"
        );
        for alg in ["HS256", "RS256", "ES384"] {
            header["alg"] = json!(alg);
            let relabelled = format!("{}.{rest}", URL_SAFE_NO_PAD.encode(header.to_string()));
            assert!(
                ks.verify::<AccessClaims>(&relabelled, ISS, "app-100")
                    .is_err()
            );
        }
    }

    /// Changing algorithm is a rotation: tokens of the retired key stay valid until it is dropped.
    #[test]
    fn rotation_across_algorithms() {
        let mut ks = KeySet::new(SignKey::generate(Alg::EdDSA).unwrap());
        let before = ks.sign(&access("app-100", now() + 300)).unwrap();
        ks.rotate(SignKey::generate(Alg::ES256).unwrap());
        assert_eq!(ks.signing_alg(), Alg::ES256);
        let after = ks.sign(&access("app-100", now() + 300)).unwrap();
        assert!(ks.verify::<AccessClaims>(&before, ISS, "app-100").is_ok());
        assert!(ks.verify::<AccessClaims>(&after, ISS, "app-100").is_ok());
        let kty: Vec<Value> = ks.jwks()["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| k["kty"].clone())
            .collect();
        assert_eq!(kty, vec![json!("EC"), json!("OKP")]);
    }
}
