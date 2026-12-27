//! Protocol core of the authorization code flow, independent of any web framework.
//!
//! * PKCE (RFC 7636), method `S256` only; `plain` is refused.
//! * Redirect URIs compared by exact string equality with a registered value (RFC 9700).
//! * Authorization codes: random, short lived, bound to client, account, redirect URI
//!   and PKCE challenge, redeemable once. A second redemption is reported as a replay
//!   so that the caller revokes what the first one issued (RFC 9700, 4.5).
//! * A code without a PKCE challenge exists only for the confidential OpenID Connect
//!   clients the caller allows it (RFC 9700, 2.1.1: their `nonce` protects them); it is
//!   redeemed without a verifier, and a verifier sent for it is refused (downgrade).

#![forbid(unsafe_code)]

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use subtle::ConstantTimeEq;

/// RFC 7636, 4.1: 43 to 128 characters from the unreserved set.
pub fn verifier_is_well_formed(v: &str) -> bool {
    (43..=128).contains(&v.len())
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

/// `BASE64URL(SHA256(verifier))` without padding.
pub fn s256_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// Check a PKCE verifier against the stored `S256` challenge, in constant time.
pub fn verify_pkce_s256(verifier: &str, challenge: &str) -> bool {
    if !verifier_is_well_formed(verifier) {
        return false;
    }
    let expected = s256_challenge(verifier);
    expected.len() == challenge.len() && bool::from(expected.as_bytes().ct_eq(challenge.as_bytes()))
}

/// Exact match against the registered redirect URIs: no prefix, no wildcard, no normalisation.
pub fn redirect_uri_allowed(registered: &[String], given: &str) -> bool {
    registered.iter().any(|r| r == given)
}

/// 32 random bytes from the operating system, base64url encoded (256 bits of entropy).
pub fn random_code() -> Result<String, getrandom::Error> {
    let mut b = [0u8; 32];
    getrandom::fill(&mut b)?;
    Ok(URL_SAFE_NO_PAD.encode(b))
}

/// What a code stands for. Stored under the SHA-256 of the code, never the code itself.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Grant {
    pub client_id: String,
    pub user_id: u64,
    pub redirect_uri: String,
    /// `None`: a code issued without PKCE (see the module notes).
    #[serde(default)]
    pub code_challenge: Option<String>,
    pub expires_at: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RedeemError {
    UnknownCode,
    /// The code was already redeemed: revoke everything issued from it.
    Replay {
        user_id: u64,
        client_id: String,
    },
    Expired,
    ClientMismatch,
    RedirectMismatch,
    PkceFailed,
}

/// Storage key of a code: `base64url(sha256(code))`. A copy of the store (memory dump,
/// database file, backup) gives no usable code.
pub fn code_key(code: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(code.as_bytes()))
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeStore {
    live: HashMap<String, Grant>,
    spent: HashMap<String, Grant>,
}

/// Default code lifetime, in seconds (RFC 6749 recommends at most 10 minutes).
pub const CODE_TTL: u64 = 60;

/// Check the request and draw a fresh code, without storing it. `pkce` is the challenge
/// and its method; only `S256` is accepted, and `None` (no PKCE) is for the caller to
/// allow. Returns the code (for the client), its storage key and its grant.
pub fn prepare(
    client_id: &str,
    user_id: u64,
    redirect_uri: &str,
    pkce: Option<(&str, &str)>,
    now: u64,
) -> Result<(String, String, Grant), &'static str> {
    if let Some((code_challenge, method)) = pkce {
        if method != "S256" {
            return Err("code_challenge_method must be S256");
        }
        if code_challenge.len() != 43 {
            return Err("malformed code_challenge");
        }
    }
    let code = random_code().map_err(|_| "no randomness available")?;
    let grant = Grant {
        client_id: client_id.to_owned(),
        user_id,
        redirect_uri: redirect_uri.to_owned(),
        code_challenge: pkce.map(|(c, _)| c.to_owned()),
        expires_at: now + CODE_TTL,
    };
    Ok((code.clone(), code_key(&code), grant))
}

impl CodeStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Issue a code for an authenticated account: `prepare`, then `insert`.
    pub fn issue(
        &mut self,
        client_id: &str,
        user_id: u64,
        redirect_uri: &str,
        code_challenge: &str,
        method: &str,
        now: u64,
    ) -> Result<String, &'static str> {
        let (code, key, grant) = prepare(
            client_id,
            user_id,
            redirect_uri,
            Some((code_challenge, method)),
            now,
        )?;
        self.insert(key, grant);
        Ok(code)
    }

    /// Store a prepared grant under its key.
    pub fn insert(&mut self, key: String, grant: Grant) {
        self.live.insert(key, grant);
    }

    /// Move a live code to the spent set (no effect on an unknown or spent key). This is
    /// exactly the change `redeem` makes to the store, whatever its outcome.
    pub fn spend(&mut self, key: &str) {
        if let Some(g) = self.live.remove(key) {
            self.spent.insert(key.to_owned(), g);
        }
    }

    /// Redeem a code at the token endpoint. Whatever the outcome, a live code is spent:
    /// a failed attempt cannot be retried with another verifier. A code with a challenge
    /// needs its verifier; a code without one refuses any verifier.
    pub fn redeem(
        &mut self,
        code: &str,
        client_id: &str,
        redirect_uri: &str,
        verifier: Option<&str>,
        now: u64,
    ) -> Result<Grant, RedeemError> {
        let key = code_key(code);
        if let Some(g) = self.spent.get(&key) {
            return Err(RedeemError::Replay {
                user_id: g.user_id,
                client_id: g.client_id.clone(),
            });
        }
        let g = self
            .live
            .get(&key)
            .cloned()
            .ok_or(RedeemError::UnknownCode)?;
        self.spend(&key);
        if now >= g.expires_at {
            return Err(RedeemError::Expired);
        }
        if g.client_id != client_id {
            return Err(RedeemError::ClientMismatch);
        }
        if g.redirect_uri != redirect_uri {
            return Err(RedeemError::RedirectMismatch);
        }
        let pkce_ok = match (&g.code_challenge, verifier) {
            (Some(c), Some(v)) => verify_pkce_s256(v, c),
            (None, None) => true,
            _ => false,
        };
        if !pkce_ok {
            return Err(RedeemError::PkceFailed);
        }
        Ok(g)
    }

    /// Forget spent codes older than their expiry plus `keep` seconds, and expired live codes.
    pub fn purge(&mut self, now: u64, keep: u64) {
        self.spent.retain(|_, g| g.expires_at + keep > now);
        self.live.retain(|_, g| g.expires_at > now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 7636, appendix B.
    const V: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const C: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    const RU: &str = "https://app.example/callback";

    #[test]
    fn rfc7636_vector() {
        assert_eq!(s256_challenge(V), C);
        assert!(verify_pkce_s256(V, C));
        assert!(!verify_pkce_s256(
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXj",
            C
        ));
    }

    #[test]
    fn malformed_verifiers() {
        assert!(!verify_pkce_s256("short", &s256_challenge("short")));
        let bad = "a".repeat(42) + " ";
        assert!(!verify_pkce_s256(&bad, &s256_challenge(&bad)));
        assert!(!verify_pkce_s256(
            &"a".repeat(129),
            &s256_challenge(&"a".repeat(129))
        ));
    }

    #[test]
    fn redirect_exact_match_only() {
        let reg = vec![RU.to_owned()];
        assert!(redirect_uri_allowed(&reg, RU));
        assert!(!redirect_uri_allowed(&reg, "https://app.example/callback/"));
        assert!(!redirect_uri_allowed(
            &reg,
            "https://app.example/callback?x=1"
        ));
        assert!(!redirect_uri_allowed(
            &reg,
            "https://app.example.evil/callback"
        ));
        assert!(!redirect_uri_allowed(&reg, "HTTPS://app.example/callback"));
    }

    #[test]
    fn plain_method_refused() {
        let mut s = CodeStore::new();
        assert!(s.issue("c1", 4, RU, C, "plain", 0).is_err());
    }

    #[test]
    fn happy_path_then_replay() {
        let mut s = CodeStore::new();
        let code = s.issue("c1", 4, RU, C, "S256", 1000).unwrap();
        let g = s.redeem(&code, "c1", RU, Some(V), 1010).unwrap();
        assert_eq!(g.user_id, 4);
        assert_eq!(
            s.redeem(&code, "c1", RU, Some(V), 1011),
            Err(RedeemError::Replay {
                user_id: 4,
                client_id: "c1".into()
            })
        );
    }

    #[test]
    fn every_mismatch_spends_the_code() {
        for (client, ru, v, now, err) in [
            ("c2", RU, Some(V), 1010, RedeemError::ClientMismatch),
            (
                "c1",
                "https://app.example/other",
                Some(V),
                1010,
                RedeemError::RedirectMismatch,
            ),
            (
                "c1",
                RU,
                Some("x".repeat(43).as_str()),
                1010,
                RedeemError::PkceFailed,
            ),
            ("c1", RU, Some(V), 1000 + CODE_TTL, RedeemError::Expired),
        ] {
            let mut s = CodeStore::new();
            let code = s.issue("c1", 4, RU, C, "S256", 1000).unwrap();
            assert_eq!(s.redeem(&code, client, ru, v, now), Err(err));
            assert!(matches!(
                s.redeem(&code, "c1", RU, Some(V), 1010),
                Err(RedeemError::Replay { .. })
            ));
        }
    }

    #[test]
    fn store_never_holds_the_code() {
        let mut s = CodeStore::new();
        let code = s.issue("c1", 4, RU, C, "S256", 1000).unwrap();
        let dump = format!("{s:?}");
        assert!(!dump.contains(&code));
        assert!(dump.contains(&code_key(&code)));
    }

    #[test]
    fn spend_is_what_redeem_does_to_the_store() {
        let mut a = CodeStore::new();
        let code = a.issue("c1", 4, RU, C, "S256", 1000).unwrap();
        let mut b = a.clone();
        let _ = a.redeem(&code, "c2", RU, Some(V), 1010);
        b.spend(&code_key(&code));
        assert_eq!(a, b);
    }

    #[test]
    fn unknown_code() {
        let mut s = CodeStore::new();
        assert_eq!(
            s.redeem("nope", "c1", RU, Some(V), 0),
            Err(RedeemError::UnknownCode)
        );
    }

    #[test]
    fn codes_are_distinct() {
        let a = random_code().unwrap();
        let b = random_code().unwrap();
        assert_ne!(a, b);
        assert_eq!(a.len(), 43);
    }

    #[test]
    fn a_code_without_pkce_refuses_any_verifier() {
        let mut s = CodeStore::new();
        let (code, key, g) = prepare("c1", 4, RU, None, 1000).unwrap();
        assert_eq!(g.code_challenge, None);
        s.insert(key, g);
        // Downgrade (RFC 9700, 2.1.1): a verifier for a code issued without a challenge.
        assert_eq!(
            s.redeem(&code, "c1", RU, Some(V), 1010),
            Err(RedeemError::PkceFailed)
        );
        let (code, key, g) = prepare("c1", 4, RU, None, 1000).unwrap();
        s.insert(key, g);
        assert_eq!(s.redeem(&code, "c1", RU, None, 1010).unwrap().user_id, 4);
        // And a code with a challenge still needs its verifier.
        let code = s.issue("c1", 4, RU, C, "S256", 1000).unwrap();
        assert_eq!(
            s.redeem(&code, "c1", RU, None, 1010),
            Err(RedeemError::PkceFailed)
        );
    }

    #[test]
    fn grants_stored_before_optional_pkce_still_read() {
        let old = r#"{"client_id":"c1","user_id":4,"redirect_uri":"https://a/cb","code_challenge":"x","expires_at":9}"#;
        let g: Grant = serde_json::from_str(old).unwrap();
        assert_eq!(g.code_challenge.as_deref(), Some("x"));
    }
}
