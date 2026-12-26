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

pub mod webauthn;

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
#[derive(Clone, Debug)]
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

    /// Client side of RFC 9449: a DPoP proof by this key for the request `htm` `htu`,
    /// with `ath` when an access token is presented.
    pub fn dpop_proof(
        &self,
        htm: &str,
        htu: &str,
        access_token: Option<&str>,
        iat: u64,
        jti: &str,
    ) -> Result<String, String> {
        let mut jwk = self.jwk();
        if let Some(o) = jwk.as_object_mut() {
            o.remove("kid");
        }
        let header = json!({"typ": "dpop+jwt", "alg": self.alg.name(), "jwk": jwk});
        let mut claims = json!({"jti": jti, "htm": htm, "htu": htu, "iat": iat});
        if let Some(t) = access_token {
            claims["ath"] = json!(URL_SAFE_NO_PAD.encode(Sha256::digest(t.as_bytes())));
        }
        self.compact(&header, &claims)
    }

    /// Client side of RFC 7523: an assertion of `client_id` for the server `issuer`,
    /// valid `ttl` seconds from `iat`.
    pub fn client_assertion(
        &self,
        client_id: &str,
        issuer: &str,
        iat: u64,
        ttl: u64,
        jti: &str,
    ) -> Result<String, String> {
        let header = json!({"typ": "JWT", "alg": self.alg.name(), "kid": self.kid});
        let claims = json!({"iss": client_id, "sub": client_id, "aud": issuer, "iat": iat, "exp": iat + ttl, "jti": jti});
        self.compact(&header, &claims)
    }

    fn compact(&self, header: &Value, claims: &Value) -> Result<String, String> {
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let sig = jsonwebtoken::crypto::sign(input.as_bytes(), &self.encoding, self.alg.jwt())
            .map_err(|e| e.to_string())?;
        Ok(format!("{input}.{sig}"))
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

    /// Signature and issuer only, expired or not: an `id_token_hint` names a past sign-in.
    pub fn verify_hint<C: for<'de> Deserialize<'de>>(
        &self,
        token: &str,
        issuer: &str,
    ) -> Result<C, String> {
        let header = jsonwebtoken::decode_header(token).map_err(|e| e.to_string())?;
        let kid = header.kid.ok_or("missing kid")?;
        let key = self.all().find(|k| k.kid == kid).ok_or("unknown kid")?;
        if header.alg != key.alg.jwt() {
            return Err("unexpected algorithm".into());
        }
        let mut v = Validation::new(key.alg.jwt());
        v.set_issuer(&[issuer]);
        v.validate_exp = false;
        v.validate_aud = false;
        v.set_required_spec_claims(&["iss", "aud", "sub"]);
        jsonwebtoken::decode::<C>(token, &key.decoding()?, &v)
            .map(|d| d.claims)
            .map_err(|e| e.to_string())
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

/// Public key of a client that authenticates with `private_key_jwt` (RFC 7523, OpenID
/// Connect Core 9): Ed25519 or P-256, read from its JWK. A JWK carrying private members
/// is refused, so a configuration cannot hold a client's secret by mistake.
#[derive(Clone, Debug)]
pub struct ClientKey {
    alg: Alg,
    kid: String,
    public: Public,
}

impl ClientKey {
    pub fn from_jwk(jwk: &Value) -> Result<Self, String> {
        let field = |k: &str| jwk.get(k).and_then(Value::as_str);
        if jwk.get("d").is_some() {
            return Err("the JWK holds a private key; give the public key only".into());
        }
        if let Some(u) = field("use")
            && u != "sig"
        {
            return Err("the JWK is not a signature key".into());
        }
        let b64 = |k: &str| -> Result<Vec<u8>, String> {
            URL_SAFE_NO_PAD
                .decode(field(k).ok_or(format!("JWK member {k} missing"))?)
                .map_err(|_| format!("JWK member {k} is not base64url"))
        };
        let (alg, public) = match (field("kty"), field("crv")) {
            (Some("OKP"), Some("Ed25519")) => {
                let x: [u8; 32] = b64("x")?
                    .try_into()
                    .map_err(|_| "Ed25519 key of wrong length")?;
                ed25519_dalek::VerifyingKey::from_bytes(&x).map_err(|_| "invalid Ed25519 key")?;
                (
                    Alg::EdDSA,
                    Public::Okp {
                        x: URL_SAFE_NO_PAD.encode(x),
                    },
                )
            }
            (Some("EC"), Some("P-256")) => {
                let (x, y) = (b64("x")?, b64("y")?);
                if x.len() != 32 || y.len() != 32 {
                    return Err("P-256 key of wrong length".into());
                }
                let sec1 = [&[4u8][..], &x, &y].concat();
                p256::PublicKey::from_sec1_bytes(&sec1).map_err(|_| "invalid P-256 key")?;
                let (x, y) = (URL_SAFE_NO_PAD.encode(x), URL_SAFE_NO_PAD.encode(y));
                (Alg::ES256, Public::Ec { x, y })
            }
            _ => return Err("only Ed25519 (OKP) and P-256 (EC) keys are accepted".into()),
        };
        if let Some(a) = field("alg")
            && a != alg.name()
        {
            return Err("the JWK's alg does not match its key".into());
        }
        let kid = match &public {
            Public::Okp { x } => okp_thumbprint(x),
            Public::Ec { x, y } => ec_thumbprint(x, y),
        };
        Ok(Self { alg, kid, public })
    }

    /// A WebAuthn signature over `msg`: DER-encoded ECDSA for P-256 (WebAuthn 6.5.6),
    /// raw 64 bytes for Ed25519, checked strictly.
    pub(crate) fn verify_webauthn(&self, msg: &[u8], sig: &[u8]) -> bool {
        let raw = |s: &str| URL_SAFE_NO_PAD.decode(s).ok();
        match &self.public {
            Public::Okp { x } => {
                let (Some(x), Ok(sig)) = (raw(x), ed25519_dalek::Signature::from_slice(sig)) else {
                    return false;
                };
                let Ok(x) = <[u8; 32]>::try_from(x.as_slice()) else {
                    return false;
                };
                ed25519_dalek::VerifyingKey::from_bytes(&x)
                    .is_ok_and(|k| k.verify_strict(msg, &sig).is_ok())
            }
            Public::Ec { x, y } => {
                use p256::ecdsa::signature::Verifier;
                let (Some(x), Some(y)) = (raw(x), raw(y)) else {
                    return false;
                };
                let sec1 = [&[4u8][..], &x, &y].concat();
                let (Ok(k), Ok(sig)) = (
                    p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1),
                    p256::ecdsa::Signature::from_der(sig),
                ) else {
                    return false;
                };
                k.verify(msg, &sig).is_ok()
            }
        }
    }

    /// RFC 7638 thumbprint, whatever `kid` the JWK itself carried.
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// The public JWK, in canonical form (`from_jwk` of it gives the same key).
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

/// Claims of a client assertion. `aud` is a single string: RFC 7523bis requires the
/// issuer identifier alone, which closes the audience confusion found in 2025 where an
/// assertion made for one server was replayed at another.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Assertion {
    pub iss: String,
    pub sub: String,
    pub aud: String,
    pub exp: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iat: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nbf: Option<u64>,
    pub jti: String,
}

/// Longest accepted lifetime of an assertion, which bounds how long its `jti` must be
/// remembered to refuse a replay.
pub const ASSERTION_MAX_LIFETIME: u64 = 300;
/// Tolerated clock difference with the client.
pub const ASSERTION_SKEW: u64 = 30;

/// Verify a client assertion of `client_id` for the server `issuer` at time `now`:
/// signature by one of the client's keys (chosen by `kid`, or the only key of the
/// header's algorithm), algorithm pinned to that key, `iss` = `sub` = `client_id`,
/// `aud` = `issuer`, unexpired, not valid for longer than `ASSERTION_MAX_LIFETIME`, and a
/// `jti`. The caller refuses a `jti` seen before.
pub fn verify_client_assertion(
    jwt: &str,
    keys: &[ClientKey],
    client_id: &str,
    issuer: &str,
    now: u64,
) -> Result<Assertion, String> {
    let header = jsonwebtoken::decode_header(jwt).map_err(|e| e.to_string())?;
    // An assertion is not another kind of token presented in its place.
    if let Some(t) = header.typ.as_deref()
        && !t.eq_ignore_ascii_case("JWT")
        && !t.eq_ignore_ascii_case("client-authentication+jwt")
    {
        return Err("unexpected token type".into());
    }
    let key = match header.kid.as_deref() {
        Some(kid) => keys.iter().find(|k| k.kid == kid),
        None => {
            let mut same = keys.iter().filter(|k| k.alg.jwt() == header.alg);
            match (same.next(), same.next()) {
                (Some(k), None) => Some(k),
                _ => None,
            }
        }
    }
    .ok_or("no key of the client matches the assertion")?;
    if header.alg != key.alg.jwt() {
        return Err("unexpected algorithm".into());
    }
    let mut v = Validation::new(key.alg.jwt());
    v.set_issuer(&[client_id]);
    v.set_audience(&[issuer]);
    v.sub = Some(client_id.to_owned());
    v.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    v.validate_exp = false; // checked below against `now`
    v.validate_nbf = false;
    let a = jsonwebtoken::decode::<Assertion>(jwt, &key.decoding()?, &v)
        .map_err(|e| e.to_string())?
        .claims;
    if a.exp + ASSERTION_SKEW <= now {
        return Err("expired assertion".into());
    }
    if a.exp > now + ASSERTION_MAX_LIFETIME + ASSERTION_SKEW {
        return Err("assertion valid for too long".into());
    }
    if a.iat.is_some_and(|t| t > now + ASSERTION_SKEW)
        || a.nbf.is_some_and(|t| t > now + ASSERTION_SKEW)
    {
        return Err("assertion not yet valid".into());
    }
    if a.jti.is_empty() || a.jti.len() > 256 {
        return Err("assertion without a usable jti".into());
    }
    Ok(a)
}

/// How long after its `iat` a DPoP proof is accepted; its `jti` is remembered as long.
pub const DPOP_WINDOW: u64 = 60;

#[derive(Deserialize)]
struct DpopClaims {
    jti: String,
    htm: String,
    htu: String,
    iat: u64,
    #[serde(default)]
    ath: Option<String>,
}

/// A verified DPoP proof: the thumbprint of the key that signed it, and what the caller
/// records to refuse a replay.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DpopProof {
    pub jkt: String,
    pub jti: String,
    pub iat: u64,
}

/// Verify a DPoP proof (RFC 9449, 4.3) for the request `htm` `htu` at time `now`: type
/// `dpop+jwt`, signed by the public key in its own header (Ed25519 or P-256, never a
/// private key), algorithm pinned to that key, method and URI of this request (query and
/// fragment ignored), recent `iat`, a `jti`, and with an access token, `ath` its hash.
pub fn verify_dpop_proof(
    proof: &str,
    htm: &str,
    htu: &str,
    access_token: Option<&str>,
    now: u64,
) -> Result<DpopProof, String> {
    let h64 = proof.split('.').next().ok_or("malformed proof")?;
    let header: Value = URL_SAFE_NO_PAD
        .decode(h64)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or("malformed proof header")?;
    if header.get("typ").and_then(Value::as_str) != Some("dpop+jwt") {
        return Err("not a DPoP proof".into());
    }
    let key = ClientKey::from_jwk(header.get("jwk").ok_or("proof without jwk")?)?;
    let alg = header
        .get("alg")
        .and_then(Value::as_str)
        .and_then(Alg::parse)
        .ok_or("unsupported algorithm")?;
    if alg != key.alg {
        return Err("unexpected algorithm".into());
    }
    let mut v = Validation::new(key.alg.jwt());
    v.set_required_spec_claims::<&str>(&[]);
    v.validate_exp = false;
    v.validate_nbf = false;
    v.validate_aud = false;
    let c = jsonwebtoken::decode::<DpopClaims>(proof, &key.decoding()?, &v)
        .map_err(|e| e.to_string())?
        .claims;
    if c.htm != htm || c.htu.split(['?', '#']).next() != Some(htu) {
        return Err("proof made for another request".into());
    }
    if c.iat + DPOP_WINDOW < now || c.iat > now + ASSERTION_SKEW {
        return Err("proof too old or from the future".into());
    }
    if c.jti.is_empty() || c.jti.len() > 256 {
        return Err("proof without a usable jti".into());
    }
    if let Some(t) = access_token
        && c.ath.as_deref()
            != Some(
                URL_SAFE_NO_PAD
                    .encode(Sha256::digest(t.as_bytes()))
                    .as_str(),
            )
    {
        return Err("proof made for another access token".into());
    }
    Ok(DpopProof {
        jkt: key.kid,
        jti: c.jti,
        iat: c.iat,
    })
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
    /// When the person authenticated (OpenID Connect Core 2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_time: Option<u64>,
    /// Session identifier (OpenID Connect Front-Channel and Back-Channel Logout).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    /// Authentication methods (RFC 8176).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub amr: Vec<String>,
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
    /// Scopes granted, space separated (RFC 9068, 2.2.3); `userinfo` releases claims by them.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub scope: String,
    /// Key the token is bound to (RFC 9449, 6): only its holder can present it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cnf: Option<Cnf>,
    /// Delegation chain of an exchanged token (RFC 8693, 4.1): the client that obtained
    /// it, then, nested, the clients before it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub act: Option<Act>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Act {
    pub sub: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub act: Option<Box<Act>>,
}

/// Confirmation claim: the RFC 7638 thumbprint of the DPoP key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cnf {
    pub jkt: String,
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
        "end_session_endpoint": format!("{i}/logout"),
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": ["authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:token-exchange"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": [alg.name()],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "private_key_jwt", "none"],
        "token_endpoint_auth_signing_alg_values_supported": ["EdDSA", "ES256"],
        "revocation_endpoint_auth_methods_supported": ["client_secret_basic", "private_key_jwt", "none"],
        "revocation_endpoint_auth_signing_alg_values_supported": ["EdDSA", "ES256"],
        "dpop_signing_alg_values_supported": ["EdDSA", "ES256"],
        "scopes_supported": ["openid", "profile", "email"],
        "claims_supported": ["iss", "sub", "aud", "exp", "iat", "nonce", "auth_time", "sid", "amr", "email", "email_verified"],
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
            scope: "openid".into(),
            cnf: None,
            act: None,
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
            auth_time: None,
            sid: None,
            amr: vec![],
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

    fn assertion(k: &SignKey, kid: bool, typ: Option<&str>, claims: Value) -> String {
        let mut h = Header::new(k.alg.jwt());
        h.kid = kid.then(|| k.kid.clone());
        h.typ = typ.map(str::to_owned);
        jsonwebtoken::encode(&h, &claims, &k.encoding).unwrap()
    }

    fn claims(t: u64) -> Value {
        json!({"iss": "billing", "sub": "billing", "aud": ISS, "exp": t + 60, "iat": t, "jti": "a1"})
    }

    #[test]
    fn client_assertions() {
        let t = 1_800_000_000;
        let ed = SignKey::generate(Alg::EdDSA).unwrap();
        let ec = SignKey::generate(Alg::ES256).unwrap();
        let keys = vec![
            ClientKey::from_jwk(&ed.jwk()).unwrap(),
            ClientKey::from_jwk(&ec.jwk()).unwrap(),
        ];
        let ok = |jwt: &str| verify_client_assertion(jwt, &keys, "billing", ISS, t);
        for k in [&ed, &ec] {
            for kid in [true, false] {
                for typ in [None, Some("JWT"), Some("client-authentication+jwt")] {
                    assert_eq!(ok(&assertion(k, kid, typ, claims(t))).unwrap().jti, "a1");
                }
            }
        }
        let with = |f: &dyn Fn(&mut Value)| {
            let mut c = claims(t);
            f(&mut c);
            assertion(&ed, true, None, c)
        };
        // Audience: the issuer alone, as a string.
        assert!(ok(&with(&|c| c["aud"] = json!(format!("{ISS}/token")))).is_err());
        assert!(ok(&with(&|c| c["aud"] = json!([ISS]))).is_err());
        assert!(ok(&with(&|c| c["aud"] = json!("https://other.example"))).is_err());
        // Issuer and subject: the client itself.
        assert!(ok(&with(&|c| c["sub"] = json!("other"))).is_err());
        assert!(ok(&with(&|c| c["iss"] = json!("other"))).is_err());
        assert!(
            verify_client_assertion(
                &assertion(&ed, true, None, claims(t)),
                &keys,
                "other",
                ISS,
                t
            )
            .is_err()
        );
        // Time: expired, too long, from the future; skew tolerated.
        assert!(ok(&with(&|c| c["exp"] = json!(t - 31))).is_err());
        assert!(ok(&with(&|c| c["exp"] = json!(t - 29))).is_ok());
        assert!(ok(&with(&|c| c["exp"] = json!(t + 331))).is_err());
        assert!(ok(&with(&|c| c["iat"] = json!(t + 31))).is_err());
        assert!(ok(&with(&|c| c["nbf"] = json!(t + 31))).is_err());
        assert!(
            ok(&with(&|c| c
                .as_object_mut()
                .unwrap()
                .remove("exp")
                .map(drop)
                .unwrap()))
            .is_err()
        );
        // jti required.
        assert!(
            ok(&with(&|c| c
                .as_object_mut()
                .unwrap()
                .remove("jti")
                .map(drop)
                .unwrap()))
            .is_err()
        );
        assert!(ok(&with(&|c| c["jti"] = json!(""))).is_err());
        // Another kind of token, another key, a relabelled algorithm.
        assert!(ok(&assertion(&ed, true, Some("at+jwt"), claims(t))).is_err());
        let stranger = SignKey::generate(Alg::EdDSA).unwrap();
        assert!(ok(&assertion(&stranger, true, None, claims(t))).is_err());
        assert!(ok(&assertion(&stranger, false, None, claims(t))).is_err());
        let jwt = assertion(&ed, true, None, claims(t));
        let (h, rest) = jwt.split_once('.').unwrap();
        let mut header: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(h).unwrap()).unwrap();
        for alg in ["ES256", "HS256", "none"] {
            header["alg"] = json!(alg);
            assert!(
                ok(&format!(
                    "{}.{rest}",
                    URL_SAFE_NO_PAD.encode(header.to_string())
                ))
                .is_err()
            );
        }
        // Two keys of one algorithm: without kid, the assertion names no key.
        let two = vec![
            ClientKey::from_jwk(&ed.jwk()).unwrap(),
            ClientKey::from_jwk(&stranger.jwk()).unwrap(),
        ];
        assert!(
            verify_client_assertion(
                &assertion(&ed, false, None, claims(t)),
                &two,
                "billing",
                ISS,
                t
            )
            .is_err()
        );
        assert!(
            verify_client_assertion(
                &assertion(&ed, true, None, claims(t)),
                &two,
                "billing",
                ISS,
                t
            )
            .is_ok()
        );
    }

    #[test]
    fn client_keys_are_public_signature_keys() {
        let ed = SignKey::generate(Alg::EdDSA).unwrap();
        let mut j = ed.jwk();
        assert_eq!(ClientKey::from_jwk(&j).unwrap().kid(), ed.kid());
        j["kid"] = json!("chosen-by-the-client");
        assert_eq!(ClientKey::from_jwk(&j).unwrap().kid(), ed.kid());
        let refused = |f: &dyn Fn(&mut Value)| {
            let mut j = ed.jwk();
            f(&mut j);
            ClientKey::from_jwk(&j).is_err()
        };
        assert!(refused(&|j| j["d"] = json!(D)));
        assert!(refused(&|j| j["use"] = json!("enc")));
        assert!(refused(&|j| j["alg"] = json!("ES256")));
        assert!(refused(&|j| j["x"] = json!("AAAA")));
        assert!(refused(&|j| j["kty"] = json!("RSA")));
        assert!(refused(&|j| j["crv"] = json!("X25519")));
        let ec = SignKey::generate(Alg::ES256).unwrap();
        let mut j = ec.jwk();
        j["y"] = j["x"].clone(); // not a point of the curve
        assert!(ClientKey::from_jwk(&j).is_err());
    }

    fn dpop(k: &SignKey, typ: &str, jwk: Value, claims: Value) -> String {
        let h = json!({"typ": typ, "alg": k.alg.name(), "jwk": jwk});
        let p = URL_SAFE_NO_PAD.encode(claims.to_string());
        let input = format!("{}.{p}", URL_SAFE_NO_PAD.encode(h.to_string()));
        let sig = jsonwebtoken::crypto::sign(input.as_bytes(), &k.encoding, k.alg.jwt()).unwrap();
        format!("{input}.{sig}")
    }

    #[test]
    fn dpop_proofs() {
        let t = 1_800_000_000;
        const URI: &str = "https://id.example/userinfo";
        let at = "the-access-token";
        let ath = URL_SAFE_NO_PAD.encode(Sha256::digest(at.as_bytes()));
        let base = json!({"jti": "p1", "htm": "GET", "htu": URI, "iat": t, "ath": ath});
        for k in [
            SignKey::generate(Alg::EdDSA).unwrap(),
            SignKey::generate(Alg::ES256).unwrap(),
        ] {
            let mut public = k.jwk();
            public.as_object_mut().unwrap().remove("kid");
            let ok = |c: Value| {
                verify_dpop_proof(
                    &dpop(&k, "dpop+jwt", public.clone(), c),
                    "GET",
                    URI,
                    Some(at),
                    t,
                )
            };
            let p = ok(base.clone()).unwrap();
            assert_eq!((p.jkt.as_str(), p.jti.as_str(), p.iat), (k.kid(), "p1", t));
            let with = |f: &dyn Fn(&mut Value)| {
                let mut c = base.clone();
                f(&mut c);
                ok(c)
            };
            // Query and fragment of htu are ignored; everything else must match.
            assert!(with(&|c| c["htu"] = json!(format!("{URI}?x=1#y"))).is_ok());
            assert!(with(&|c| c["htu"] = json!("https://id.example/token")).is_err());
            assert!(with(&|c| c["htm"] = json!("POST")).is_err());
            assert!(with(&|c| c["ath"] = json!("AAAA")).is_err());
            assert!(
                with(&|c| c.as_object_mut().unwrap().remove("ath").map(drop).unwrap()).is_err()
            );
            assert!(with(&|c| c["iat"] = json!(t - DPOP_WINDOW - 1)).is_err());
            assert!(with(&|c| c["iat"] = json!(t - DPOP_WINDOW)).is_ok());
            assert!(with(&|c| c["iat"] = json!(t + ASSERTION_SKEW + 1)).is_err());
            assert!(with(&|c| c["jti"] = json!("")).is_err());
            // Without an access token (the token endpoint), ath is not needed.
            let mut no_ath = base.clone();
            no_ath.as_object_mut().unwrap().remove("ath");
            assert!(
                verify_dpop_proof(
                    &dpop(&k, "dpop+jwt", public.clone(), no_ath),
                    "GET",
                    URI,
                    None,
                    t
                )
                .is_ok()
            );
            // Another type, a private key in the header, a header key that did not sign.
            assert!(
                verify_dpop_proof(
                    &dpop(&k, "JWT", public.clone(), base.clone()),
                    "GET",
                    URI,
                    Some(at),
                    t
                )
                .is_err()
            );
            let mut private = public.clone();
            private["d"] = json!(D);
            assert!(
                verify_dpop_proof(
                    &dpop(&k, "dpop+jwt", private, base.clone()),
                    "GET",
                    URI,
                    Some(at),
                    t
                )
                .is_err()
            );
            let other = SignKey::generate(k.alg).unwrap().jwk();
            assert!(
                verify_dpop_proof(
                    &dpop(&k, "dpop+jwt", other, base.clone()),
                    "GET",
                    URI,
                    Some(at),
                    t
                )
                .is_err()
            );
        }
    }
}
