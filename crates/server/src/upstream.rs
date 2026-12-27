//! Sign-in through an external OpenID Connect provider (Google, Microsoft Entra ID,
//! GitLab, Okta, Keycloak, another Akwaba ID).
//!
//! The server is then a client of that provider: authorization code flow with PKCE
//! (`S256`) and a `nonce`, the code exchanged at the provider's token endpoint, the ID
//! token verified against the provider's published keys (`tokens::verify_upstream_id_token`).
//! An external identity only opens an account it was linked to by its holder, signed in
//! (see `proofs/Authz/Links.lean`): no account is created, and no account is found by
//! its address.
//!
//! GitHub (and GitHub Enterprise Server) is no OpenID Connect provider: no discovery, no
//! ID token. For `Kind::Github` the code (PKCE `S256` too) is exchanged for an access
//! token, used once to read the account (`GET /user`) and dropped; the subject is the
//! account's number, which never changes, not its login, which may.
//!
//! Calls to the provider go through `Upstream`, so that tests answer them without a
//! network; `Http` is the real one (HTTPS with rustls and AWS-LC).

use serde_json::Value;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokens::{UpstreamError, UpstreamIdentity, UpstreamKey};
use zeroize::Zeroizing;

/// What a provider speaks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// OpenID Connect: discovery, ID token.
    #[default]
    Oidc,
    /// GitHub's OAuth: the account read from its API.
    Github,
}

/// GitHub's own address, the default issuer of a `Kind::Github` provider.
pub const GITHUB: &str = "https://github.com";

/// An external provider of the configuration.
#[derive(Clone)]
pub struct Provider {
    pub kind: Kind,
    /// Identifier of the provider in the authorization model.
    pub num: u64,
    /// Short name, in addresses and forms (`google`).
    pub name: String,
    /// What the sign-in button says (`Google`).
    pub label: String,
    /// The provider's issuer, exactly as its discovery document gives it; for GitHub,
    /// its address (`https://github.com`, or a GitHub Enterprise Server's).
    pub issuer: String,
    /// This server's client identifier at the provider.
    pub client_id: String,
    /// This server's secret at the provider, sent with HTTP Basic; absent for a public
    /// client (PKCE alone).
    pub client_secret: Option<Zeroizing<String>>,
    /// Scopes asked: `openid` included for OpenID Connect (`openid email` by default);
    /// none by default for GitHub, whose public account data needs none.
    pub scope: String,
}

impl std::fmt::Debug for Provider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Provider")
            .field("num", &self.num)
            .field("name", &self.name)
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

/// A short name is lowercase letters, digits and dashes, 1 to 32 of them.
pub fn name_acceptable(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 32
        && n.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// HTTP calls to providers. Both must be blocking (they run on the blocking pool) and
/// answer the JSON body of a 200 answer, or an error.
pub trait Upstream: Send + Sync {
    fn get_json(&self, url: &str) -> Result<Value, String>;
    /// A form post; `basic`: HTTP Basic credentials, already form-encoded (RFC 6749, 2.3.1).
    fn post_form(
        &self,
        url: &str,
        form: &[(&str, &str)],
        basic: Option<(&str, &str)>,
    ) -> Result<Value, String>;
    /// A GET with an access token (`Authorization: Bearer`), for GitHub's API.
    fn get_json_bearer(&self, url: &str, token: &str) -> Result<Value, String> {
        let _ = (url, token);
        Err("not supported".into())
    }
}

/// Largest accepted answer of a provider.
const MAX_ANSWER: u64 = 1 << 20;

/// The real `Upstream`: HTTPS (rustls, AWS-LC, the hybrid post-quantum key exchange
/// first), no redirects followed, 10 seconds at most per call.
pub struct Http {
    agent: ureq::Agent,
}

impl Http {
    pub fn new() -> Self {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let agent = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .timeout_global(Some(std::time::Duration::from_secs(10)))
            .build()
            .into();
        Self { agent }
    }

    fn json(r: Result<ureq::http::Response<ureq::Body>, ureq::Error>) -> Result<Value, String> {
        let mut r = r.map_err(|e| e.to_string())?;
        if r.status() != 200 {
            return Err(format!("status {}", r.status()));
        }
        r.body_mut()
            .with_config()
            .limit(MAX_ANSWER)
            .read_json::<Value>()
            .map_err(|e| e.to_string())
    }
}

impl Default for Http {
    fn default() -> Self {
        Self::new()
    }
}

impl Upstream for Http {
    fn get_json(&self, url: &str) -> Result<Value, String> {
        Self::json(
            self.agent
                .get(url)
                .header("Accept", "application/json")
                .call(),
        )
    }

    fn post_form(
        &self,
        url: &str,
        form: &[(&str, &str)],
        basic: Option<(&str, &str)>,
    ) -> Result<Value, String> {
        use base64::Engine;
        let mut req = self.agent.post(url).header("Accept", "application/json");
        let auth;
        if let Some((id, secret)) = basic {
            auth = Zeroizing::new(format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(format!("{id}:{secret}"))
            ));
            req = req.header("Authorization", auth.as_str());
        }
        Self::json(req.send_form(form.iter().copied()))
    }

    fn get_json_bearer(&self, url: &str, token: &str) -> Result<Value, String> {
        let auth = Zeroizing::new(format!("Bearer {token}"));
        Self::json(
            self.agent
                .get(url)
                .header("Accept", "application/vnd.github+json")
                .header("Authorization", auth.as_str())
                .header("User-Agent", "akwaba-id")
                .call(),
        )
    }
}

/// GitHub's API, for `/user`: `api.github.com`, or `/api/v3` on a GitHub Enterprise
/// Server.
fn github_api(p: &Provider) -> String {
    let base = p.issuer.trim_end_matches('/');
    if base == GITHUB {
        "https://api.github.com".into()
    } else {
        format!("{base}/api/v3")
    }
}

/// What the server needs of a provider: two endpoints of its discovery document, and its
/// keys.
pub struct Meta {
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub keys: Vec<UpstreamKey>,
    fetched: u64,
}

/// How long a provider's discovery document and keys are kept before being fetched again
/// (keys are fetched again at once when a token names one the server does not hold).
pub const META_TTL: u64 = 3600;

/// Discovery documents and keys of the providers, by provider number.
#[derive(Default)]
pub struct Cache(Mutex<HashMap<u64, Arc<Meta>>>);

/// An endpoint of `p` is HTTPS, or HTTP when the issuer itself is (a provider on the
/// same machine, in a test setup).
fn endpoint_acceptable(p: &Provider, u: &str) -> bool {
    u.starts_with("https://") || (p.issuer.starts_with("http://") && u.starts_with("http://"))
}

impl Cache {
    /// `p`'s metadata, from the cache unless older than `META_TTL` or `fresh_keys`.
    /// Blocking.
    pub fn meta(
        &self,
        up: &dyn Upstream,
        p: &Provider,
        now: u64,
        fresh_keys: bool,
    ) -> Result<Arc<Meta>, String> {
        if p.kind == Kind::Github {
            // Fixed addresses, no keys: nothing to fetch.
            let base = p.issuer.trim_end_matches('/');
            let m = Arc::new(Meta {
                authorization_endpoint: format!("{base}/login/oauth/authorize"),
                token_endpoint: format!("{base}/login/oauth/access_token"),
                keys: Vec::new(),
                fetched: now,
            });
            self.lock().insert(p.num, m.clone());
            return Ok(m);
        }
        let cached = self.lock().get(&p.num).cloned();
        if let Some(m) = &cached
            && !fresh_keys
            && m.fetched + META_TTL > now
        {
            return Ok(m.clone());
        }
        let issuer = p.issuer.trim_end_matches('/');
        let doc = up.get_json(&format!("{issuer}/.well-known/openid-configuration"))?;
        let s = |k: &str| doc.get(k).and_then(Value::as_str).map(str::to_owned);
        // OpenID Connect Discovery 1.0, 4.3: the document is the issuer's own.
        if s("issuer").as_deref() != Some(p.issuer.as_str()) {
            return Err("the discovery document names another issuer".into());
        }
        let (Some(authorization_endpoint), Some(token_endpoint), Some(jwks_uri)) = (
            s("authorization_endpoint"),
            s("token_endpoint"),
            s("jwks_uri"),
        ) else {
            return Err("the discovery document lacks an endpoint".into());
        };
        if ![&authorization_endpoint, &token_endpoint, &jwks_uri]
            .iter()
            .all(|u| endpoint_acceptable(p, u))
        {
            return Err("an endpoint of the provider is not HTTPS".into());
        }
        let keys = tokens::upstream_keys(&up.get_json(&jwks_uri)?);
        if keys.is_empty() {
            return Err("the provider publishes no usable key".into());
        }
        let m = Arc::new(Meta {
            authorization_endpoint,
            token_endpoint,
            keys,
            fetched: now,
        });
        self.lock().insert(p.num, m.clone());
        Ok(m)
    }

    /// The authorization endpoint of a provider, if its metadata was fetched.
    pub fn authorization_endpoint(&self, provider: u64) -> Option<String> {
        self.lock()
            .get(&provider)
            .map(|m| m.authorization_endpoint.clone())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<u64, Arc<Meta>>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// The PKCE verifier's challenge (`S256`).
pub fn challenge(verifier: &str) -> String {
    use base64::Engine;
    use sha2::{Digest, Sha256};
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// The `nonce` of a flow, derived from its verifier: nothing more to store.
pub fn nonce(verifier: &str) -> String {
    challenge(&format!("akwaba-id upstream nonce\n{verifier}"))
}

/// Where the person is sent at the provider.
pub fn authorization_url(
    p: &Provider,
    m: &Meta,
    redirect_uri: &str,
    state: &str,
    verifier: &str,
) -> String {
    let mut ser = form_urlencoded::Serializer::new(String::new());
    let nonce = nonce(verifier);
    for (k, v) in [
        ("response_type", "code"),
        ("client_id", p.client_id.as_str()),
        ("redirect_uri", redirect_uri),
        ("scope", p.scope.as_str()),
        ("state", state),
        ("nonce", nonce.as_str()),
        ("code_challenge", challenge(verifier).as_str()),
        ("code_challenge_method", "S256"),
    ] {
        // No ID token at GitHub, so no nonce; no scope when none is asked.
        let skip = (k == "nonce" && p.kind == Kind::Github) || (k == "scope" && v.is_empty());
        if !skip {
            ser.append_pair(k, v);
        }
    }
    let e = &m.authorization_endpoint;
    let sep = if e.contains('?') { '&' } else { '?' };
    format!("{e}{sep}{}", ser.finish())
}

/// The code exchanged at the provider, then its ID token verified. Blocking.
pub fn finish(
    up: &dyn Upstream,
    cache: &Cache,
    p: &Provider,
    code: &str,
    verifier: &str,
    redirect_uri: &str,
    now: u64,
) -> Result<UpstreamIdentity, String> {
    let m = cache.meta(up, p, now, false)?;
    if p.kind == Kind::Github {
        return github_finish(up, &m, p, code, verifier, redirect_uri);
    }
    let mut form = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", redirect_uri),
        ("code_verifier", verifier),
    ];
    let enc = |s: &str| form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
    let (id, secret);
    let basic = match &p.client_secret {
        Some(s) => {
            id = enc(&p.client_id);
            secret = Zeroizing::new(enc(s));
            Some((id.as_str(), secret.as_str()))
        }
        None => {
            form.push(("client_id", p.client_id.as_str()));
            None
        }
    };
    let answer = up.post_form(&m.token_endpoint, &form, basic)?;
    let tok = answer
        .get("id_token")
        .and_then(Value::as_str)
        .ok_or("the provider answered no ID token")?;
    let nonce = nonce(verifier);
    let check = |keys: &[UpstreamKey]| {
        tokens::verify_upstream_id_token(tok, keys, &p.issuer, &p.client_id, &nonce, now)
    };
    match check(&m.keys) {
        Ok(id) => Ok(id),
        // The provider may have rotated its keys since they were fetched.
        Err(UpstreamError::UnknownKey) => {
            let m = cache.meta(up, p, now, true)?;
            check(&m.keys).map_err(|e| format!("{e:?}"))
        }
        Err(e) => Err(format!("{e:?}")),
    }
}

/// GitHub: the code exchanged for an access token (the secret in the form, as GitHub
/// asks), the account read with it, the token then dropped. Blocking.
fn github_finish(
    up: &dyn Upstream,
    m: &Meta,
    p: &Provider,
    code: &str,
    verifier: &str,
    redirect_uri: &str,
) -> Result<UpstreamIdentity, String> {
    let secret = p
        .client_secret
        .as_ref()
        .ok_or("GitHub needs the client secret")?;
    let answer = up.post_form(
        &m.token_endpoint,
        &[
            ("client_id", p.client_id.as_str()),
            ("client_secret", secret.as_str()),
            ("code", code),
            ("redirect_uri", redirect_uri),
            ("code_verifier", verifier),
        ],
        None,
    )?;
    // GitHub answers a refused code with 200 and an `error`.
    if let Some(e) = answer.get("error").and_then(Value::as_str) {
        return Err(format!("the provider refused the code: {e}"));
    }
    let token = Zeroizing::new(
        answer
            .get("access_token")
            .and_then(Value::as_str)
            .ok_or("the provider answered no access token")?
            .to_owned(),
    );
    let user = up.get_json_bearer(&format!("{}/user", github_api(p)), &token)?;
    let id = user
        .get("id")
        .and_then(Value::as_u64)
        .ok_or("the provider answered no account number")?;
    Ok(UpstreamIdentity {
        sub: id.to_string(),
        email: None,
    })
}

/// The key of an external identity in the server's state.
pub fn identity_key(provider: u64, sub: &str) -> String {
    format!("{provider}\n{sub}")
}
