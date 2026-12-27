//! Signed tokens, signing keys and published metadata.
//!
//! * Signing: EdDSA over Ed25519 (RFC 8037) or ES256, ECDSA over P-256 (RFC 7518, 3.4),
//!   through `ed25519-dalek`, `p256` and `jsonwebtoken` (RustCrypto backend); or, resistant
//!   to quantum computers, ML-DSA-44, ML-DSA-65 and ML-DSA-87 (FIPS 204), through
//!   `aws-lc-rs`, with the JOSE names and the `AKP` key type of the IETF JOSE draft for
//!   ML-DSA. No home-made cryptography: this crate only arranges keys, claims and documents.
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
    /// ML-DSA (FIPS 204), parameter sets 44, 65 and 87: lattice signatures that a quantum
    /// computer does not break.
    MlDsa44,
    MlDsa65,
    MlDsa87,
    /// RSASSA-PKCS1-v1_5 with SHA-256 (RFC 7518, 3.3), which OpenID Connect requires of
    /// every provider for ID tokens. Signed through `aws-lc-rs`.
    RS256,
}

impl Alg {
    /// The JOSE name, as in `alg` headers and the discovery document.
    pub fn name(self) -> &'static str {
        match self {
            Alg::EdDSA => "EdDSA",
            Alg::ES256 => "ES256",
            Alg::MlDsa44 => "ML-DSA-44",
            Alg::MlDsa65 => "ML-DSA-65",
            Alg::MlDsa87 => "ML-DSA-87",
            Alg::RS256 => "RS256",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "EdDSA" => Some(Alg::EdDSA),
            "ES256" => Some(Alg::ES256),
            "ML-DSA-44" => Some(Alg::MlDsa44),
            "ML-DSA-65" => Some(Alg::MlDsa65),
            "ML-DSA-87" => Some(Alg::MlDsa87),
            "RS256" => Some(Alg::RS256),
            _ => None,
        }
    }

    /// Whether this is one of the ML-DSA parameter sets.
    pub fn post_quantum(self) -> bool {
        matches!(self, Alg::MlDsa44 | Alg::MlDsa65 | Alg::MlDsa87)
    }

    /// The `jsonwebtoken` algorithm; ML-DSA keys sign and verify through `aws-lc-rs` only.
    fn jwt(self) -> Algorithm {
        match self {
            Alg::EdDSA => Algorithm::EdDSA,
            Alg::ES256 => Algorithm::ES256,
            Alg::RS256 => Algorithm::RS256,
            // Never reached: every path checks `post_quantum` first.
            Alg::MlDsa44 | Alg::MlDsa65 | Alg::MlDsa87 => Algorithm::EdDSA,
        }
    }

    fn ml_dsa(
        self,
    ) -> Option<(
        &'static aws_lc_rs::signature::PqdsaSigningAlgorithm,
        &'static aws_lc_rs::signature::PqdsaVerificationAlgorithm,
    )> {
        use aws_lc_rs::signature as s;
        match self {
            Alg::MlDsa44 => Some((&s::ML_DSA_44_SIGNING, &s::ML_DSA_44)),
            Alg::MlDsa65 => Some((&s::ML_DSA_65_SIGNING, &s::ML_DSA_65)),
            Alg::MlDsa87 => Some((&s::ML_DSA_87_SIGNING, &s::ML_DSA_87)),
            Alg::EdDSA | Alg::ES256 | Alg::RS256 => None,
        }
    }
}

/// RFC 7638 thumbprint of an ML-DSA public key (`AKP` key type): SHA-256 of the canonical
/// JWK with its required members `alg`, `kty` and `pub`, in this order.
pub fn akp_thumbprint(alg: Alg, pub_b64: &str) -> String {
    let canonical = format!(
        r#"{{"alg":"{}","kty":"AKP","pub":"{pub_b64}"}}"#,
        alg.name()
    );
    URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()))
}

/// The decoded JOSE header of a compact token, whatever its algorithm.
fn header_of(token: &str) -> Result<Value, String> {
    let h = token.split('.').next().ok_or("malformed token")?;
    URL_SAFE_NO_PAD
        .decode(h)
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .filter(Value::is_object)
        .ok_or_else(|| "malformed header".to_owned())
}

/// The claims of a compact token signed by the ML-DSA key `public` (base64url) of
/// parameter set `alg`, after checking that signature; no claim is checked here.
fn ml_dsa_payload(alg: Alg, public: &str, token: &str) -> Result<Value, String> {
    let (_, verification) = alg.ml_dsa().ok_or("not an ML-DSA algorithm")?;
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("malformed token".into());
    };
    let pk = URL_SAFE_NO_PAD
        .decode(public)
        .map_err(|_| "invalid key".to_owned())?;
    let sig = URL_SAFE_NO_PAD
        .decode(sig)
        .map_err(|_| "invalid signature encoding".to_owned())?;
    aws_lc_rs::signature::UnparsedPublicKey::new(verification, &pk)
        .verify(format!("{h}.{p}").as_bytes(), &sig)
        .map_err(|_| "invalid signature".to_owned())?;
    URL_SAFE_NO_PAD
        .decode(p)
        .ok()
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .filter(Value::is_object)
        .ok_or_else(|| "malformed claims".to_owned())
}

/// RFC 7638 thumbprint of an RSA public key: SHA-256 of `{"e":...,"kty":"RSA","n":...}`.
pub fn rsa_thumbprint(n_b64: &str, e_b64: &str) -> String {
    let canonical = format!(r#"{{"e":"{e_b64}","kty":"RSA","n":"{n_b64}"}}"#);
    URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.as_bytes()))
}

/// Size of the RSA keys `generate` makes, in bits.
pub const RSA_BITS: usize = 3072;

/// Prefix of a key file holding an ML-DSA seed: the parameter set, then the 32-byte seed.
pub const ML_DSA_FILE_PREFIX: &[u8] = b"akwaba-id ML-DSA-";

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
    Akp { public: String },
    Rsa { n: String, e: String },
}

enum Signer {
    Jwt(EncodingKey),
    MlDsa(Box<aws_lc_rs::signature::PqdsaKeyPair>),
    Rsa(Box<aws_lc_rs::rsa::KeyPair>),
}

pub struct SignKey {
    alg: Alg,
    kid: String,
    public: Public,
    signer: Signer,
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
            signer: Signer::Jwt(EncodingKey::from_ed_der(der.as_bytes())),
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
            signer: Signer::Jwt(EncodingKey::from_ec_der(der.as_bytes())),
        })
    }

    /// ML-DSA key of parameter set `alg` from its 32-byte seed (FIPS 204, the `xi` of
    /// ML-DSA.KeyGen).
    pub fn from_ml_dsa_seed(alg: Alg, seed: &[u8; 32]) -> Result<Self, String> {
        use aws_lc_rs::signature::KeyPair;
        let (signing, _) = alg.ml_dsa().ok_or("not an ML-DSA algorithm")?;
        let kp = aws_lc_rs::signature::PqdsaKeyPair::from_seed(signing, seed)
            .map_err(|_| "invalid ML-DSA seed".to_owned())?;
        let public = URL_SAFE_NO_PAD.encode(kp.public_key().as_ref());
        Ok(Self {
            alg,
            kid: akp_thumbprint(alg, &public),
            public: Public::Akp { public },
            signer: Signer::MlDsa(Box::new(kp)),
        })
    }

    /// RSA key from a PKCS#8 DER document (the format `generate` and `gen-key` write);
    /// at least 2048 bits.
    pub fn from_rsa_pkcs8(der: &[u8]) -> Result<Self, String> {
        use aws_lc_rs::signature::KeyPair;
        let kp = aws_lc_rs::rsa::KeyPair::from_pkcs8(der)
            .map_err(|_| "invalid RSA PKCS#8 key".to_owned())?;
        if kp.public_modulus_len() < 256 {
            return Err("RSA keys must have at least 2048 bits".into());
        }
        let pk = kp.public_key();
        let n = URL_SAFE_NO_PAD.encode(pk.modulus().big_endian_without_leading_zero());
        let e = URL_SAFE_NO_PAD.encode(pk.exponent().big_endian_without_leading_zero());
        Ok(Self {
            alg: Alg::RS256,
            kid: rsa_thumbprint(&n, &e),
            public: Public::Rsa { n, e },
            signer: Signer::Rsa(Box::new(kp)),
        })
    }

    /// Key from the bytes of a key file: a 32-byte Ed25519 seed, an ML-DSA seed after
    /// `ML_DSA_FILE_PREFIX` and the parameter set (`akwaba-id ML-DSA-65` then 32 bytes),
    /// or a P-256 or RSA key in PKCS#8 DER.
    pub fn from_file_bytes(bytes: &[u8]) -> Result<Self, String> {
        if let Ok(seed) = <&[u8; 32]>::try_from(bytes) {
            return Self::from_seed(seed);
        }
        if let Some(rest) = bytes.strip_prefix(ML_DSA_FILE_PREFIX) {
            let alg = match rest.get(..2) {
                Some(b"44") => Alg::MlDsa44,
                Some(b"65") => Alg::MlDsa65,
                Some(b"87") => Alg::MlDsa87,
                _ => return Err("unknown ML-DSA parameter set".into()),
            };
            let seed = <&[u8; 32]>::try_from(&rest[2..])
                .map_err(|_| "ML-DSA seed must be 32 bytes".to_owned())?;
            return Self::from_ml_dsa_seed(alg, seed);
        }
        Self::from_p256_pkcs8(bytes).or_else(|_| {
            Self::from_rsa_pkcs8(bytes).map_err(|_| "unrecognized key file".to_owned())
        })
    }

    /// A fresh key from the operating system's randomness.
    pub fn generate(alg: Alg) -> Result<Self, String> {
        match alg {
            Alg::EdDSA => Self::from_seed(&random32()?),
            Alg::ES256 => Self::from_p256_scalar(&p256_scalar()?),
            Alg::MlDsa44 | Alg::MlDsa65 | Alg::MlDsa87 => Self::from_ml_dsa_seed(alg, &random32()?),
            Alg::RS256 => Self::from_rsa_pkcs8(&rsa_pkcs8()?),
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
            Public::Akp { public } => {
                json!({"kty": "AKP", "alg": self.alg.name(), "pub": public, "kid": self.kid, "use": "sig"})
            }
            Public::Rsa { n, e } => {
                json!({"kty": "RSA", "n": n, "e": e, "kid": self.kid, "use": "sig", "alg": "RS256"})
            }
        }
    }

    fn decoding(&self) -> Result<DecodingKey, String> {
        match &self.public {
            Public::Okp { x } => DecodingKey::from_ed_components(x),
            Public::Ec { x, y } => DecodingKey::from_ec_components(x, y),
            Public::Akp { .. } => return Err("ML-DSA keys verify through aws-lc-rs".into()),
            Public::Rsa { n, e } => DecodingKey::from_rsa_components(n, e),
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
        let sig = match &self.signer {
            Signer::Jwt(k) => jsonwebtoken::crypto::sign(input.as_bytes(), k, self.alg.jwt())
                .map_err(|e| e.to_string())?,
            Signer::MlDsa(kp) => {
                let (signing, _) = self.alg.ml_dsa().ok_or("not an ML-DSA algorithm")?;
                let mut sig = vec![0u8; signing.signature_len()];
                let n = kp
                    .sign(input.as_bytes(), &mut sig)
                    .map_err(|_| "ML-DSA signing failed".to_owned())?;
                sig.truncate(n);
                URL_SAFE_NO_PAD.encode(sig)
            }
            Signer::Rsa(kp) => {
                let mut sig = vec![0u8; kp.public_modulus_len()];
                kp.sign(
                    &aws_lc_rs::signature::RSA_PKCS1_SHA256,
                    &aws_lc_rs::rand::SystemRandom::new(),
                    input.as_bytes(),
                    &mut sig,
                )
                .map_err(|_| "RSA signing failed".to_owned())?;
                URL_SAFE_NO_PAD.encode(sig)
            }
        };
        Ok(format!("{input}.{sig}"))
    }
}

/// A fresh RSA key of `RSA_BITS` bits, as PKCS#8 DER (the key file format).
pub fn rsa_pkcs8() -> Result<Vec<u8>, String> {
    use aws_lc_rs::encoding::AsDer;
    let kp = aws_lc_rs::rsa::KeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa3072)
        .map_err(|_| "RSA key generation failed".to_owned())?;
    let der = kp
        .as_der()
        .map_err(|_| "RSA key encoding failed".to_owned())?;
    Ok(der.as_ref().to_vec())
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

/// Active signing key plus retired keys still accepted for verification, and keys of
/// other algorithms that sign the ID tokens of the applications asking for them
/// (`RS256`, which OpenID Connect requires every provider to offer).
pub struct KeySet {
    active: SignKey,
    retired: Vec<SignKey>,
    id_token_keys: Vec<SignKey>,
}

impl KeySet {
    pub fn new(active: SignKey) -> Self {
        Self {
            active,
            retired: Vec::new(),
            id_token_keys: Vec::new(),
        }
    }

    /// Offer `key` for ID tokens, besides the active key; one key per algorithm, other
    /// than the active key's.
    pub fn add_id_token_key(&mut self, key: SignKey) -> Result<(), String> {
        if key.alg == self.active.alg || self.id_token_keys.iter().any(|k| k.alg == key.alg) {
            return Err(format!("a {} key is already configured", key.alg.name()));
        }
        self.id_token_keys.push(key);
        Ok(())
    }

    /// Algorithms ID tokens may be signed with: the active key's first.
    pub fn id_token_algs(&self) -> Vec<Alg> {
        std::iter::once(self.active.alg)
            .chain(self.id_token_keys.iter().map(|k| k.alg))
            .collect()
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
        std::iter::once(&self.active)
            .chain(self.retired.iter())
            .chain(self.id_token_keys.iter())
    }

    /// The public JWK Set served at `jwks_uri`.
    pub fn jwks(&self) -> Value {
        let keys: Vec<Value> = self.all().map(SignKey::jwk).collect();
        json!({ "keys": keys })
    }

    pub fn sign<C: Serialize>(&self, claims: &C) -> Result<String, String> {
        Self::sign_by(&self.active, claims)
    }

    /// Sign with the key of algorithm `alg`: the active key, or one added for ID tokens.
    /// RSASSA-PKCS1-v1_5 with SHA-256 over `msg` by the RS256 key (`rsa-sha256` of XML
    /// Signature, for SAML assertions).
    pub fn rsa_sha256_sign(&self, msg: &[u8]) -> Result<Vec<u8>, String> {
        let k = self.rsa_key().ok_or("no RS256 key is configured")?;
        let Signer::Rsa(kp) = &k.signer else {
            return Err("no RS256 key is configured".into());
        };
        let mut sig = vec![0u8; kp.public_modulus_len()];
        kp.sign(
            &aws_lc_rs::signature::RSA_PKCS1_SHA256,
            &aws_lc_rs::rand::SystemRandom::new(),
            msg,
            &mut sig,
        )
        .map_err(|_| "RSA signing failed".to_owned())?;
        Ok(sig)
    }

    /// The RS256 key's modulus (big endian, without leading zero), to match a certificate.
    pub fn rsa_modulus(&self) -> Option<Vec<u8>> {
        match &self.rsa_key()?.public {
            Public::Rsa { n, .. } => URL_SAFE_NO_PAD.decode(n).ok(),
            _ => None,
        }
    }

    fn rsa_key(&self) -> Option<&SignKey> {
        std::iter::once(&self.active)
            .chain(self.id_token_keys.iter())
            .find(|k| k.alg == Alg::RS256)
    }

    pub fn sign_with<C: Serialize>(&self, alg: Alg, claims: &C) -> Result<String, String> {
        let k = std::iter::once(&self.active)
            .chain(self.id_token_keys.iter())
            .find(|k| k.alg == alg)
            .ok_or_else(|| format!("no {} key is configured", alg.name()))?;
        Self::sign_by(k, claims)
    }

    fn sign_by<C: Serialize>(k: &SignKey, claims: &C) -> Result<String, String> {
        match &k.signer {
            Signer::Jwt(enc) => {
                let mut h = Header::new(k.alg.jwt());
                h.kid = Some(k.kid.clone());
                h.typ = Some("JWT".into());
                jsonwebtoken::encode(&h, claims, enc).map_err(|e| e.to_string())
            }
            Signer::MlDsa(_) | Signer::Rsa(_) => {
                let header = json!({"typ": "JWT", "alg": k.alg.name(), "kid": k.kid});
                let claims = serde_json::to_value(claims).map_err(|e| e.to_string())?;
                k.compact(&header, &claims)
            }
        }
    }

    /// The published key a token names by `kid`, with the token's algorithm pinned to it.
    fn key_of(&self, token: &str) -> Result<&SignKey, String> {
        let h = header_of(token)?;
        let kid = h.get("kid").and_then(Value::as_str).ok_or("missing kid")?;
        let key = self.all().find(|k| k.kid == kid).ok_or("unknown kid")?;
        if h.get("alg").and_then(Value::as_str) != Some(key.alg.name()) {
            return Err("unexpected algorithm".into());
        }
        Ok(key)
    }

    /// Signature by an ML-DSA key, then the claim checks `jsonwebtoken` applies to the
    /// other algorithms: the `required` claims, issuer, audience (one of `audiences`,
    /// unless `None`), and `exp` without leeway when `check_exp`.
    fn ml_dsa_claims<C: for<'de> Deserialize<'de>>(
        key: &SignKey,
        token: &str,
        issuer: &str,
        audiences: Option<&[&str]>,
        required: &[&str],
        check_exp: bool,
    ) -> Result<C, String> {
        let Public::Akp { public } = &key.public else {
            return Err("not an ML-DSA key".into());
        };
        let claims = ml_dsa_payload(key.alg, public, token)?;
        for c in required {
            if claims.get(c).is_none() {
                return Err(format!("missing required claim {c}"));
            }
        }
        if claims.get("iss").and_then(Value::as_str) != Some(issuer) {
            return Err("invalid issuer".into());
        }
        if let Some(auds) = audiences {
            let ok = match claims.get("aud") {
                Some(Value::String(a)) => auds.contains(&a.as_str()),
                Some(Value::Array(v)) => v
                    .iter()
                    .filter_map(Value::as_str)
                    .any(|a| auds.contains(&a)),
                _ => false,
            };
            if !ok {
                return Err("invalid audience".into());
            }
        }
        if check_exp {
            let exp = claims
                .get("exp")
                .and_then(Value::as_u64)
                .ok_or("invalid exp")?;
            if exp < jsonwebtoken::get_current_timestamp() {
                return Err("token expired".into());
            }
        }
        serde_json::from_value(claims).map_err(|e| e.to_string())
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
        let key = self.key_of(token)?;
        if key.alg.post_quantum() {
            return Self::ml_dsa_claims(key, token, issuer, None, &["iss", "aud", "sub"], false);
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
        let key = self.key_of(token)?;
        if key.alg.post_quantum() {
            let required = ["exp", "iss", "aud", "sub"];
            return Self::ml_dsa_claims(key, token, issuer, Some(audiences), &required, true);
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
/// Connect Core 9) or binds its tokens with DPoP: Ed25519, P-256 or ML-DSA, read from
/// its JWK. A JWK carrying private members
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
            (Some("AKP"), None) => {
                let alg = field("alg")
                    .and_then(Alg::parse)
                    .filter(|a| a.post_quantum())
                    .ok_or("an AKP key needs alg ML-DSA-44, ML-DSA-65 or ML-DSA-87")?;
                if jwk.get("priv").is_some() {
                    return Err("the JWK holds a private key; give the public key only".into());
                }
                let pk = b64("pub")?;
                let (_, verification) = alg.ml_dsa().ok_or("not an ML-DSA algorithm")?;
                aws_lc_rs::signature::ParsedPublicKey::new(verification, &pk)
                    .map_err(|_| "invalid ML-DSA key")?;
                (
                    alg,
                    Public::Akp {
                        public: URL_SAFE_NO_PAD.encode(pk),
                    },
                )
            }
            _ => {
                return Err(
                    "only Ed25519 (OKP), P-256 (EC) and ML-DSA (AKP) keys are accepted".into(),
                );
            }
        };
        if let Some(a) = field("alg")
            && a != alg.name()
        {
            return Err("the JWK's alg does not match its key".into());
        }
        let kid = match &public {
            Public::Okp { x } => okp_thumbprint(x),
            Public::Ec { x, y } => ec_thumbprint(x, y),
            Public::Akp { public } => akp_thumbprint(alg, public),
            Public::Rsa { n, e } => rsa_thumbprint(n, e),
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
            // WebAuthn authenticators do not offer ML-DSA keys yet; RSA is not accepted.
            Public::Akp { .. } | Public::Rsa { .. } => false,
        }
    }

    /// Signature by this key over `token`, then its claims: through `jsonwebtoken` with
    /// the checks of `v` for Ed25519 and P-256; for ML-DSA, the signature only, the
    /// caller checking the claims itself (`ml_dsa` true).
    fn decode<C: for<'de> Deserialize<'de>>(
        &self,
        token: &str,
        v: &Validation,
    ) -> Result<(C, bool), String> {
        if let Public::Akp { public } = &self.public {
            let c = ml_dsa_payload(self.alg, public, token)?;
            return serde_json::from_value(c)
                .map(|c| (c, true))
                .map_err(|e| e.to_string());
        }
        jsonwebtoken::decode::<C>(token, &self.decoding()?, v)
            .map(|d| (d.claims, false))
            .map_err(|e| e.to_string())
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
            Public::Akp { public } => {
                json!({"kty": "AKP", "alg": self.alg.name(), "pub": public, "kid": self.kid, "use": "sig"})
            }
            Public::Rsa { n, e } => {
                json!({"kty": "RSA", "n": n, "e": e, "kid": self.kid, "use": "sig", "alg": "RS256"})
            }
        }
    }

    fn decoding(&self) -> Result<DecodingKey, String> {
        match &self.public {
            Public::Okp { x } => DecodingKey::from_ed_components(x),
            Public::Ec { x, y } => DecodingKey::from_ec_components(x, y),
            Public::Akp { .. } => return Err("ML-DSA keys verify through aws-lc-rs".into()),
            Public::Rsa { n, e } => DecodingKey::from_rsa_components(n, e),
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
    let header = header_of(jwt)?;
    let text = |k: &str| header.get(k).and_then(Value::as_str);
    // An assertion is not another kind of token presented in its place.
    if let Some(t) = text("typ")
        && !t.eq_ignore_ascii_case("JWT")
        && !t.eq_ignore_ascii_case("client-authentication+jwt")
    {
        return Err("unexpected token type".into());
    }
    let alg = text("alg")
        .and_then(Alg::parse)
        .ok_or("unsupported algorithm")?;
    let key = match text("kid") {
        Some(kid) => keys.iter().find(|k| k.kid == kid),
        None => {
            let mut same = keys.iter().filter(|k| k.alg == alg);
            match (same.next(), same.next()) {
                (Some(k), None) => Some(k),
                _ => None,
            }
        }
    }
    .ok_or("no key of the client matches the assertion")?;
    if alg != key.alg {
        return Err("unexpected algorithm".into());
    }
    let mut v = Validation::new(key.alg.jwt());
    v.set_issuer(&[client_id]);
    v.set_audience(&[issuer]);
    v.sub = Some(client_id.to_owned());
    v.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    v.validate_exp = false; // checked below against `now`
    v.validate_nbf = false;
    let (a, ml_dsa) = key.decode::<Assertion>(jwt, &v)?;
    if ml_dsa && (a.iss != client_id || a.sub != client_id || a.aud != issuer) {
        return Err("assertion of another client or for another server".into());
    }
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

/// A signature key of an upstream identity provider, from its JWKS. Its own `kid` is
/// kept: providers name their keys as they wish, not by thumbprint.
pub struct UpstreamKey {
    kid: Option<String>,
    key: ClientKey,
}

/// Smallest and largest accepted RSA modulus of an upstream key, in bytes.
const UPSTREAM_RSA_MIN: usize = 256;
const UPSTREAM_RSA_MAX: usize = 1024;

impl UpstreamKey {
    /// An Ed25519, P-256, ML-DSA or RSA (2048 to 8192 bits, for RS256) public key.
    pub fn from_jwk(jwk: &Value) -> Result<Self, String> {
        let field = |k: &str| jwk.get(k).and_then(Value::as_str);
        let kid = field("kid").map(str::to_owned);
        if field("kty") != Some("RSA") {
            return Ok(Self {
                kid,
                key: ClientKey::from_jwk(jwk)?,
            });
        }
        if jwk.get("d").is_some() {
            return Err("the JWK holds a private key".into());
        }
        if field("use").is_some_and(|u| u != "sig") {
            return Err("the JWK is not a signature key".into());
        }
        if field("alg").is_some_and(|a| a != "RS256") {
            return Err("only RS256 is accepted for an RSA key".into());
        }
        let b64 = |k: &str| -> Result<Vec<u8>, String> {
            URL_SAFE_NO_PAD
                .decode(field(k).ok_or(format!("JWK member {k} missing"))?)
                .map_err(|_| format!("JWK member {k} is not base64url"))
        };
        let (n, e) = (b64("n")?, b64("e")?);
        let n_len = n.len() - n.iter().take_while(|b| **b == 0).count();
        if !(UPSTREAM_RSA_MIN..=UPSTREAM_RSA_MAX).contains(&n_len) {
            return Err("RSA key of unaccepted size".into());
        }
        if e.is_empty() || e.len() > 8 || e.iter().all(|b| *b == 0) {
            return Err("invalid RSA exponent".into());
        }
        let (n, e) = (URL_SAFE_NO_PAD.encode(n), URL_SAFE_NO_PAD.encode(e));
        Ok(Self {
            kid,
            key: ClientKey {
                alg: Alg::RS256,
                kid: rsa_thumbprint(&n, &e),
                public: Public::Rsa { n, e },
            },
        })
    }

    pub fn kid(&self) -> Option<&str> {
        self.kid.as_deref()
    }
}

/// The keys of a JWKS document (`{"keys": [...]}`) this server can verify with; the
/// others (encryption keys, unsupported algorithms) are skipped.
pub fn upstream_keys(jwks: &Value) -> Vec<UpstreamKey> {
    jwks.get("keys")
        .and_then(Value::as_array)
        .map(|ks| {
            ks.iter()
                .filter_map(|k| UpstreamKey::from_jwk(k).ok())
                .collect()
        })
        .unwrap_or_default()
}

/// Tolerated clock difference with an upstream provider.
pub const UPSTREAM_SKEW: u64 = 60;
/// Oldest accepted `iat` of an upstream ID token: it was issued for this sign-in.
pub const UPSTREAM_MAX_AGE: u64 = 600;

/// The account of a person at an upstream provider, from a verified ID token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpstreamIdentity {
    pub sub: String,
    /// The address, only if the provider says it verified it; for display.
    pub email: Option<String>,
}

/// Why an upstream ID token was refused: no key of the JWKS matches its header (the
/// caller may fetch the JWKS again, the provider having rotated), or anything else.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpstreamError {
    UnknownKey,
    Invalid(String),
}

/// Verify an ID token of the upstream provider `issuer`, for this server registered there
/// as `client_id`, at time `now` (OpenID Connect Core 3.1.3.7): signature by one of
/// `keys` (chosen by `kid`, or the only key of the header's algorithm), algorithm pinned
/// to that key, `iss` = `issuer`, `client_id` among `aud` and equal to `azp` when present
/// (required with several audiences), unexpired, issued recently, `nonce` = `nonce`,
/// and a `sub` of at most 255 characters.
pub fn verify_upstream_id_token(
    jwt: &str,
    keys: &[UpstreamKey],
    issuer: &str,
    client_id: &str,
    nonce: &str,
    now: u64,
) -> Result<UpstreamIdentity, UpstreamError> {
    use UpstreamError::{Invalid, UnknownKey};
    let bad = |m: &str| Invalid(m.to_owned());
    let header = header_of(jwt).map_err(Invalid)?;
    let text = |k: &str| header.get(k).and_then(Value::as_str);
    if text("typ").is_some_and(|t| !t.eq_ignore_ascii_case("JWT")) {
        return Err(bad("unexpected token type"));
    }
    let alg = text("alg")
        .and_then(Alg::parse)
        .ok_or_else(|| bad("unsupported algorithm"))?;
    let key = match text("kid") {
        Some(kid) => keys.iter().find(|k| k.kid.as_deref() == Some(kid)),
        None => {
            let mut same = keys.iter().filter(|k| k.key.alg == alg);
            match (same.next(), same.next()) {
                (Some(k), None) => Some(k),
                _ => None,
            }
        }
    }
    .ok_or(UnknownKey)?;
    if alg != key.key.alg {
        return Err(bad("unexpected algorithm"));
    }
    let mut v = Validation::new(key.key.alg.jwt());
    v.set_issuer(&[issuer]);
    v.set_audience(&[client_id]);
    v.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    v.validate_exp = false; // checked below against `now`
    v.validate_nbf = false;
    let (c, _) = key.key.decode::<Value>(jwt, &v).map_err(Invalid)?;
    // Checked here for every algorithm (`jsonwebtoken` does not see ML-DSA tokens).
    let s = |k: &str| c.get(k).and_then(Value::as_str);
    let n = |k: &str| c.get(k).and_then(Value::as_u64);
    if s("iss") != Some(issuer) {
        return Err(bad("token of another issuer"));
    }
    let aud: Vec<&str> = match c.get("aud") {
        Some(Value::String(a)) => vec![a.as_str()],
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect(),
        _ => vec![],
    };
    if !aud.contains(&client_id) {
        return Err(bad("token for another client"));
    }
    match s("azp") {
        Some(azp) if azp != client_id => return Err(bad("token authorized for another client")),
        None if aud.len() > 1 => return Err(bad("several audiences without azp")),
        _ => {}
    }
    let exp = n("exp").ok_or_else(|| bad("no exp"))?;
    if exp + UPSTREAM_SKEW <= now {
        return Err(bad("expired token"));
    }
    let iat = n("iat").ok_or_else(|| bad("no iat"))?;
    if iat > now + UPSTREAM_SKEW || iat + UPSTREAM_MAX_AGE < now {
        return Err(bad("token not issued for this sign-in"));
    }
    if n("nbf").is_some_and(|t| t > now + UPSTREAM_SKEW) {
        return Err(bad("token not yet valid"));
    }
    if s("nonce") != Some(nonce) {
        return Err(bad("nonce mismatch"));
    }
    let sub = s("sub").filter(|x| !x.is_empty() && x.len() <= 255);
    let sub = sub.ok_or_else(|| bad("no usable sub"))?.to_owned();
    let verified = match c.get("email_verified") {
        Some(Value::Bool(b)) => *b,
        // Some providers send it as a string.
        Some(Value::String(x)) => x == "true",
        _ => false,
    };
    let email = s("email")
        .filter(|e| verified && e.len() <= 254)
        .map(str::to_owned);
    Ok(UpstreamIdentity { sub, email })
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
/// `dpop+jwt`, signed by the public key in its own header (Ed25519, P-256 or ML-DSA, never a
/// private key), algorithm pinned to that key, method and URI of this request (query and
/// fragment ignored), recent `iat`, a `jti`, and with an access token, `ath` its hash.
pub fn verify_dpop_proof(
    proof: &str,
    htm: &str,
    htu: &str,
    access_token: Option<&str>,
    now: u64,
) -> Result<DpopProof, String> {
    let header = header_of(proof)?;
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
    let (c, _) = key.decode::<DpopClaims>(proof, &v)?;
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
/// implemented: code flow with PKCE S256, ID tokens signed with one of `algs` (the
/// active key's first).
pub fn discovery(issuer: &str, algs: &[Alg]) -> Value {
    let algs: Vec<&str> = algs.iter().map(|a| a.name()).collect();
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
        "id_token_signing_alg_values_supported": algs,
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "private_key_jwt", "none"],
        "token_endpoint_auth_signing_alg_values_supported": ["EdDSA", "ES256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"],
        "revocation_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "private_key_jwt", "none"],
        "revocation_endpoint_auth_signing_alg_values_supported": ["EdDSA", "ES256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"],
        "dpop_signing_alg_values_supported": ["EdDSA", "ES256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"],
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
        let d = discovery("https://id.example/", &[Alg::EdDSA]);
        assert_eq!(d["issuer"], "https://id.example");
        assert_eq!(d["jwks_uri"], "https://id.example/jwks");
        assert_eq!(d["code_challenge_methods_supported"], json!(["S256"]));
        assert_eq!(d["id_token_signing_alg_values_supported"], json!(["EdDSA"]));
        let d = discovery("https://id.example", &[Alg::ES256]);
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

    impl SignKey {
        fn jwt_key(&self) -> &EncodingKey {
            match &self.signer {
                Signer::Jwt(k) => k,
                Signer::MlDsa(_) | Signer::Rsa(_) => panic!("not a jsonwebtoken key"),
            }
        }
    }

    #[test]
    fn rs256_id_tokens_beside_the_active_key() {
        #[derive(Serialize, Deserialize)]
        struct C {
            iss: String,
            sub: String,
            aud: String,
            exp: u64,
        }
        let c = C {
            iss: ISS.into(),
            sub: "1".into(),
            aud: "web".into(),
            exp: jsonwebtoken::get_current_timestamp() + 300,
        };
        // A key file round trip: PKCS#8 DER, recognised among the other formats.
        let der = rsa_pkcs8().unwrap();
        let rsa = SignKey::from_file_bytes(&der).unwrap();
        assert_eq!(rsa.alg(), Alg::RS256);
        let jwk = rsa.jwk();
        assert_eq!(jwk["kty"], "RSA");
        assert_eq!(jwk["alg"], "RS256");
        assert_eq!(
            URL_SAFE_NO_PAD
                .decode(jwk["n"].as_str().unwrap())
                .unwrap()
                .len()
                * 8,
            RSA_BITS
        );
        assert_eq!(jwk["e"], "AQAB");
        assert_eq!(
            rsa.kid(),
            rsa_thumbprint(jwk["n"].as_str().unwrap(), jwk["e"].as_str().unwrap())
        );
        let mut ks = KeySet::new(rfc_key());
        ks.add_id_token_key(rsa).unwrap();
        // One key per algorithm, never the active key's.
        assert!(
            ks.add_id_token_key(SignKey::from_rsa_pkcs8(&der).unwrap())
                .is_err()
        );
        assert!(
            ks.add_id_token_key(SignKey::generate(Alg::EdDSA).unwrap())
                .is_err()
        );
        assert_eq!(ks.id_token_algs(), vec![Alg::EdDSA, Alg::RS256]);
        assert_eq!(
            discovery(ISS, &ks.id_token_algs())["id_token_signing_alg_values_supported"],
            json!(["EdDSA", "RS256"])
        );
        let t = ks.sign_with(Alg::RS256, &c).unwrap();
        assert_eq!(header_of(&t).unwrap()["alg"], "RS256");
        let back: C = ks.verify(&t, ISS, "web").unwrap();
        assert_eq!(back.sub, "1");
        // Verified as standard RS256 by a third party, from the published JWK alone.
        let dk = DecodingKey::from_rsa_components(
            jwk["n"].as_str().unwrap(),
            jwk["e"].as_str().unwrap(),
        )
        .unwrap();
        let mut v = Validation::new(Algorithm::RS256);
        v.set_audience(&["web"]);
        assert!(jsonwebtoken::decode::<C>(&t, &dk, &v).is_ok());
        // A tampered payload fails; the default signer is still the active key.
        let mut parts: Vec<&str> = t.split('.').collect();
        let forged = URL_SAFE_NO_PAD
            .encode(br#"{"iss":"https://id.example","sub":"2","aud":"web","exp":9999999999}"#);
        parts[1] = &forged;
        assert!(ks.verify::<C>(&parts.join("."), ISS, "web").is_err());
        assert_eq!(header_of(&ks.sign(&c).unwrap()).unwrap()["alg"], "EdDSA");
        assert!(KeySet::new(rfc_key()).sign_with(Alg::RS256, &c).is_err());
        assert_eq!(ks.jwks()["keys"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn ml_dsa_tokens_sign_and_verify() {
        #[derive(Serialize, Deserialize)]
        struct C {
            iss: String,
            sub: String,
            aud: String,
            exp: u64,
        }
        let now = jsonwebtoken::get_current_timestamp();
        let c = |aud: &str, exp: u64| C {
            iss: "https://id.example".into(),
            sub: "1".into(),
            aud: aud.into(),
            exp,
        };
        for alg in [Alg::MlDsa44, Alg::MlDsa65, Alg::MlDsa87] {
            let k = SignKey::generate(alg).unwrap();
            assert_eq!(
                k.kid(),
                akp_thumbprint(alg, k.jwk()["pub"].as_str().unwrap())
            );
            assert_eq!(k.jwk()["kty"], "AKP");
            let ks = KeySet::new(k);
            assert_eq!(ks.signing_alg(), alg);
            let t = ks.sign(&c("app", now + 60)).unwrap();
            let got: C = ks.verify(&t, "https://id.example", "app").unwrap();
            assert_eq!(got.sub, "1");
            assert!(ks.verify::<C>(&t, "https://id.example", "other").is_err());
            assert!(ks.verify::<C>(&t, "https://evil.example", "app").is_err());
            // A changed claim breaks the signature.
            let mut parts: Vec<&str> = t.split('.').collect();
            let forged = URL_SAFE_NO_PAD
                .encode(r#"{"iss":"https://id.example","sub":"2","aud":"app","exp":99999999999}"#);
            parts[1] = &forged;
            assert!(
                ks.verify::<C>(&parts.join("."), "https://id.example", "app")
                    .is_err()
            );
            // Expired: refused by verify, accepted as a hint.
            let old = ks.sign(&c("app", now - 1)).unwrap();
            assert!(ks.verify::<C>(&old, "https://id.example", "app").is_err());
            assert!(ks.verify_hint::<C>(&old, "https://id.example").is_ok());
        }
    }

    #[test]
    fn ml_dsa_client_keys_assert_and_prove_possession() {
        let now = 1_900_000_000;
        let k = SignKey::generate(Alg::MlDsa65).unwrap();
        let ck = ClientKey::from_jwk(&k.jwk()).unwrap();
        assert_eq!(ck.kid(), k.kid());
        assert_eq!(ClientKey::from_jwk(&ck.jwk()).unwrap().kid(), k.kid());
        let a = k
            .client_assertion("app", "https://id.example", now, 60, "j1")
            .unwrap();
        let ok = verify_client_assertion(
            &a,
            std::slice::from_ref(&ck),
            "app",
            "https://id.example",
            now,
        );
        assert_eq!(ok.unwrap().jti, "j1");
        assert!(
            verify_client_assertion(
                &a,
                std::slice::from_ref(&ck),
                "other",
                "https://id.example",
                now
            )
            .is_err()
        );
        assert!(
            verify_client_assertion(
                &a,
                std::slice::from_ref(&ck),
                "app",
                "https://evil.example",
                now
            )
            .is_err()
        );
        assert!(
            verify_client_assertion(
                &a,
                std::slice::from_ref(&ck),
                "app",
                "https://id.example",
                now + 600
            )
            .is_err()
        );
        // Another client's ML-DSA key does not verify it.
        let other = ClientKey::from_jwk(&SignKey::generate(Alg::MlDsa65).unwrap().jwk()).unwrap();
        assert!(verify_client_assertion(&a, &[other], "app", "https://id.example", now).is_err());
        let p = k
            .dpop_proof("POST", "https://id.example/token", None, now, "d1")
            .unwrap();
        let d = verify_dpop_proof(&p, "POST", "https://id.example/token", None, now).unwrap();
        assert_eq!(d.jkt, k.kid());
        assert!(verify_dpop_proof(&p, "GET", "https://id.example/token", None, now).is_err());
        // A JWK with the private member, a wrong length or a mismatched alg is refused.
        let mut j = k.jwk();
        j["priv"] = json!("AAAA");
        assert!(ClientKey::from_jwk(&j).is_err());
        let mut j = k.jwk();
        j["alg"] = json!("ML-DSA-44");
        assert!(ClientKey::from_jwk(&j).is_err());
        let mut j = k.jwk();
        j["pub"] = json!(URL_SAFE_NO_PAD.encode([1u8; 100]));
        assert!(ClientKey::from_jwk(&j).is_err());
    }

    #[test]
    fn ml_dsa_key_files_and_algorithm_pinning() {
        let seed = [7u8; 32];
        let mut file = ML_DSA_FILE_PREFIX.to_vec();
        file.extend_from_slice(b"65");
        file.extend_from_slice(&seed);
        let a = SignKey::from_file_bytes(&file).unwrap();
        let b = SignKey::from_ml_dsa_seed(Alg::MlDsa65, &seed).unwrap();
        assert_eq!(a.alg(), Alg::MlDsa65);
        assert_eq!(a.kid(), b.kid());
        file[ML_DSA_FILE_PREFIX.len()] = b'9';
        assert!(SignKey::from_file_bytes(&file).is_err());
        assert_eq!(
            SignKey::from_file_bytes(&[1u8; 32]).unwrap().alg(),
            Alg::EdDSA
        );
        // A token claiming another algorithm for an ML-DSA key is refused.
        let ks = KeySet::new(a);
        let t = ks
            .sign(&json!({"iss": "i", "sub": "s", "aud": "a", "exp": u64::MAX / 2}))
            .unwrap();
        let mut parts: Vec<String> = t.split('.').map(str::to_owned).collect();
        parts[0] = URL_SAFE_NO_PAD.encode(format!(r#"{{"alg":"EdDSA","kid":"{}"}}"#, b.kid()));
        assert!(ks.verify::<Value>(&parts.join("."), "i", "a").is_err());
        // Rotation from ML-DSA back to EdDSA keeps the old tokens valid.
        let mut ks = ks;
        ks.rotate(SignKey::generate(Alg::EdDSA).unwrap());
        assert!(ks.verify::<Value>(&t, "i", "a").is_ok());
        assert_eq!(ks.jwks()["keys"].as_array().unwrap().len(), 2);
    }

    fn assertion(k: &SignKey, kid: bool, typ: Option<&str>, claims: Value) -> String {
        let mut h = Header::new(k.alg.jwt());
        h.kid = kid.then(|| k.kid.clone());
        h.typ = typ.map(str::to_owned);
        jsonwebtoken::encode(&h, &claims, k.jwt_key()).unwrap()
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
        let sig = jsonwebtoken::crypto::sign(input.as_bytes(), k.jwt_key(), k.alg.jwt()).unwrap();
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

    /// An ID token of an upstream provider, verified from its published JWKS alone.
    #[test]
    fn upstream_id_tokens() {
        const UP: &str = "https://upstream.example";
        let rsa = SignKey::from_rsa_pkcs8(&rsa_pkcs8().unwrap()).unwrap();
        let mut ks = KeySet::new(SignKey::generate(Alg::ES256).unwrap());
        ks.add_id_token_key(rsa).unwrap();
        // Providers name keys as they wish: the JWKS's own kid is what tokens carry.
        let keys = upstream_keys(&ks.jwks());
        assert_eq!(keys.len(), 2);
        let t = now();
        let base = json!({"iss": UP, "sub": "248289761001", "aud": "akwaba", "exp": t + 300,
            "iat": t, "nonce": "n-0S6", "email": "jane@example.com", "email_verified": true});
        let sign = |c: &Value, alg| ks.sign_with(alg, c).unwrap();
        let check = |tok: &str| verify_upstream_id_token(tok, &keys, UP, "akwaba", "n-0S6", t);
        for alg in [Alg::RS256, Alg::ES256] {
            assert_eq!(
                check(&sign(&base, alg)),
                Ok(UpstreamIdentity {
                    sub: "248289761001".into(),
                    email: Some("jane@example.com".into())
                })
            );
        }
        let with = |k: &str, v: Value| {
            let mut c = base.clone();
            c[k] = v;
            sign(&c, Alg::RS256)
        };
        // An address the provider did not verify is not kept.
        assert_eq!(
            check(&with("email_verified", json!(false))).unwrap().email,
            None
        );
        assert_eq!(
            check(&with("email_verified", json!("true")))
                .unwrap()
                .email
                .as_deref(),
            Some("jane@example.com")
        );
        assert!(check(&with("aud", json!(["akwaba", "other"]))).is_err());
        let mut c = base.clone();
        c["aud"] = json!(["akwaba", "other"]);
        c["azp"] = json!("akwaba");
        assert!(check(&sign(&c, Alg::RS256)).is_ok());
        for (k, v) in [
            ("nonce", json!("other")),
            ("aud", json!("other")),
            ("azp", json!("other")),
            ("iss", json!("https://evil.example")),
            ("exp", json!(t - 120)),
            ("iat", json!(t - 3600)),
            ("iat", json!(t + 3600)),
            ("nbf", json!(t + 3600)),
            ("sub", json!("")),
            ("sub", json!("x".repeat(256))),
        ] {
            assert!(
                matches!(check(&with(k, v.clone())), Err(UpstreamError::Invalid(_))),
                "{k} {v}"
            );
        }
        let mut c = base.clone();
        c.as_object_mut().unwrap().remove("nonce");
        assert!(check(&sign(&c, Alg::RS256)).is_err());
        // A key the JWKS does not hold (rotated): the caller may fetch the JWKS again.
        let other = KeySet::new(SignKey::generate(Alg::ES256).unwrap());
        assert_eq!(
            check(&other.sign(&base).unwrap()),
            Err(UpstreamError::UnknownKey)
        );
        // The algorithm is the key's: an RS256 key named by an ES256 header fails.
        let tok = sign(&base, Alg::RS256);
        let mut parts: Vec<String> = tok.split('.').map(str::to_owned).collect();
        let mut h = header_of(&tok).unwrap();
        h["alg"] = json!("ES256");
        parts[0] = URL_SAFE_NO_PAD.encode(h.to_string());
        assert!(matches!(
            check(&parts.join(".")),
            Err(UpstreamError::Invalid(_))
        ));
        // Private, undersized and non-signature keys are refused.
        let jwk = ks.jwks()["keys"]
            .as_array()
            .unwrap()
            .iter()
            .find(|k| k["kty"] == "RSA")
            .unwrap()
            .clone();
        let mut bad = jwk.clone();
        bad["d"] = json!("AQAB");
        assert!(UpstreamKey::from_jwk(&bad).is_err());
        let mut bad = jwk.clone();
        bad["use"] = json!("enc");
        assert!(UpstreamKey::from_jwk(&bad).is_err());
        let mut bad = jwk.clone();
        bad["n"] = json!(URL_SAFE_NO_PAD.encode([0xC5u8; 128]));
        assert!(UpstreamKey::from_jwk(&bad).is_err());
        assert_eq!(
            UpstreamKey::from_jwk(&jwk).unwrap().kid(),
            jwk["kid"].as_str()
        );
    }
}
