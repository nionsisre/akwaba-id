//! Signed tokens, signing keys and published metadata.
//!
//! * Signing: EdDSA over Ed25519 (RFC 8037), through `ed25519-dalek` and `jsonwebtoken`.
//!   No home-made cryptography: this crate only arranges keys, claims and documents.
//! * Key identifiers: JWK thumbprints (RFC 7638).
//! * Rotation: one active key signs; retired keys stay published for verification until
//!   removed, so tokens issued just before a rotation remain valid until they expire.
//! * Verification pins the algorithm, issuer and audience, and requires `exp`.

#![forbid(unsafe_code)]

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::SigningKey;
use ed25519_dalek::pkcs8::EncodePrivateKey;
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// RFC 7638 thumbprint of an Ed25519 public key: SHA-256 of the canonical JWK
/// `{"crv":"Ed25519","kty":"OKP","x":...}` (members in lexicographic order, no spaces).
pub fn okp_thumbprint(x_b64: &str) -> String {
    let canonical = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x_b64}"}}"#);
    URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()))
}

pub struct SignKey {
    kid: String,
    x: String,
    encoding: EncodingKey,
}

impl SignKey {
    /// Build from the 32-byte Ed25519 secret seed.
    pub fn from_seed(seed: &[u8; 32]) -> Result<Self, String> {
        let sk = SigningKey::from_bytes(seed);
        let x = URL_SAFE_NO_PAD.encode(sk.verifying_key().as_bytes());
        let der = sk.to_pkcs8_der().map_err(|e| e.to_string())?;
        Ok(Self { kid: okp_thumbprint(&x), x, encoding: EncodingKey::from_ed_der(der.as_bytes()) })
    }

    /// A fresh key from the operating system's randomness.
    pub fn generate() -> Result<Self, String> {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).map_err(|e| e.to_string())?;
        Self::from_seed(&seed)
    }

    pub fn kid(&self) -> &str {
        &self.kid
    }

    pub fn x(&self) -> &str {
        &self.x
    }
}

/// Active signing key plus retired keys still accepted for verification.
pub struct KeySet {
    active: SignKey,
    retired: Vec<SignKey>,
}

impl KeySet {
    pub fn new(active: SignKey) -> Self {
        Self { active, retired: Vec::new() }
    }

    /// Make `next` the signing key; the previous one is kept for verification.
    pub fn rotate(&mut self, next: SignKey) {
        let old = std::mem::replace(&mut self.active, next);
        self.retired.insert(0, old);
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
        let keys: Vec<Value> = self
            .all()
            .map(|k| json!({"kty": "OKP", "crv": "Ed25519", "x": k.x, "kid": k.kid, "use": "sig", "alg": "EdDSA"}))
            .collect();
        json!({ "keys": keys })
    }

    pub fn sign<C: Serialize>(&self, claims: &C) -> Result<String, String> {
        let mut h = Header::new(Algorithm::EdDSA);
        h.kid = Some(self.active.kid.clone());
        h.typ = Some("JWT".into());
        jsonwebtoken::encode(&h, claims, &self.active.encoding).map_err(|e| e.to_string())
    }

    /// Verify signature (EdDSA only, key chosen by `kid` among published keys), issuer,
    /// audience and expiry.
    pub fn verify<C: for<'de> Deserialize<'de>>(&self, token: &str, issuer: &str, audience: &str) -> Result<C, String> {
        self.verify_for(token, issuer, &[audience])
    }

    /// As `verify`, accepting any of the given audiences (a resource shared by several clients).
    pub fn verify_for<C: for<'de> Deserialize<'de>>(&self, token: &str, issuer: &str, audiences: &[&str]) -> Result<C, String> {
        if audiences.is_empty() {
            return Err("no audience".into());
        }
        let header = jsonwebtoken::decode_header(token).map_err(|e| e.to_string())?;
        if header.alg != Algorithm::EdDSA {
            return Err("unexpected algorithm".into());
        }
        let kid = header.kid.ok_or("missing kid")?;
        let key = self.all().find(|k| k.kid == kid).ok_or("unknown kid")?;
        let dk = DecodingKey::from_ed_components(&key.x).map_err(|e| e.to_string())?;
        let mut v = Validation::new(Algorithm::EdDSA);
        v.set_issuer(&[issuer]);
        v.set_audience(audiences);
        v.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        v.leeway = 0;
        jsonwebtoken::decode::<C>(token, &dk, &v).map(|d| d.claims).map_err(|e| e.to_string())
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
/// implemented: code flow with PKCE S256, EdDSA signatures.
pub fn discovery(issuer: &str) -> Value {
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
        "id_token_signing_alg_values_supported": ["EdDSA"],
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
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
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
        assert_eq!(k.x(), X);
        assert_eq!(okp_thumbprint(X), THUMB);
        assert_eq!(k.kid(), THUMB);
    }

    #[test]
    fn round_trip() {
        let ks = KeySet::new(SignKey::generate().unwrap());
        let t = ks.sign(&access("app-100", now() + 300)).unwrap();
        let c: AccessClaims = ks.verify(&t, ISS, "app-100").unwrap();
        assert_eq!(c.ranks, vec![1]);
    }

    #[test]
    fn wrong_audience_issuer_or_expired() {
        let ks = KeySet::new(SignKey::generate().unwrap());
        let t = ks.sign(&access("app-100", now() + 300)).unwrap();
        assert!(ks.verify::<AccessClaims>(&t, ISS, "app-101").is_err());
        assert!(ks.verify::<AccessClaims>(&t, "https://evil.example", "app-100").is_err());
        let old = ks.sign(&access("app-100", now() - 1)).unwrap();
        assert!(ks.verify::<AccessClaims>(&old, ISS, "app-100").is_err());
    }

    #[test]
    fn tampering_and_alg_none() {
        let ks = KeySet::new(SignKey::generate().unwrap());
        let t = ks.sign(&access("app-100", now() + 300)).unwrap();
        let parts: Vec<&str> = t.split('.').collect();
        let forged_payload = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&AccessClaims { ranks: vec![3], ..access("app-100", now() + 300) }).unwrap(),
        );
        let forged = format!("{}.{}.{}", parts[0], forged_payload, parts[2]);
        assert!(ks.verify::<AccessClaims>(&forged, ISS, "app-100").is_err());
        let none_header = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#);
        let unsigned = format!("{}.{}.", none_header, parts[1]);
        assert!(ks.verify::<AccessClaims>(&unsigned, ISS, "app-100").is_err());
    }

    #[test]
    fn foreign_key_refused() {
        let ks = KeySet::new(SignKey::generate().unwrap());
        let other = KeySet::new(SignKey::generate().unwrap());
        let t = other.sign(&access("app-100", now() + 300)).unwrap();
        assert!(ks.verify::<AccessClaims>(&t, ISS, "app-100").is_err());
    }

    #[test]
    fn rotation() {
        let mut ks = KeySet::new(SignKey::generate().unwrap());
        let before = ks.sign(&access("app-100", now() + 300)).unwrap();
        let old_kid = jsonwebtoken::decode_header(&before).unwrap().kid.unwrap();
        ks.rotate(SignKey::generate().unwrap());
        let after = ks.sign(&access("app-100", now() + 300)).unwrap();
        assert_ne!(jsonwebtoken::decode_header(&after).unwrap().kid.unwrap(), old_kid);
        assert!(ks.verify::<AccessClaims>(&before, ISS, "app-100").is_ok());
        assert_eq!(ks.jwks()["keys"].as_array().unwrap().len(), 2);
        ks.drop_retired(&old_kid);
        assert!(ks.verify::<AccessClaims>(&before, ISS, "app-100").is_err());
        assert!(ks.verify::<AccessClaims>(&after, ISS, "app-100").is_ok());
    }

    #[test]
    fn id_token_nonce() {
        let ks = KeySet::new(rfc_key());
        let c = IdClaims { iss: ISS.into(), sub: "4".into(), aud: "app-100".into(), exp: now() + 300, iat: now(), nonce: Some("n-0S6_WzA2Mj".into()) };
        let t = ks.sign(&c).unwrap();
        let back: IdClaims = ks.verify(&t, ISS, "app-100").unwrap();
        assert_eq!(back, c);
    }

    #[test]
    fn discovery_document() {
        let d = discovery("https://id.example/");
        assert_eq!(d["issuer"], "https://id.example");
        assert_eq!(d["jwks_uri"], "https://id.example/jwks");
        assert_eq!(d["code_challenge_methods_supported"], json!(["S256"]));
        assert_eq!(d["id_token_signing_alg_values_supported"], json!(["EdDSA"]));
    }
}
