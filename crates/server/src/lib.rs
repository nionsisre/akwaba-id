//! HTTP server of the OpenID Connect provider.
//!
//! Endpoints: `/authorize` (sign-in form, then a code bound to PKCE `S256`), `/token`
//! (code exchange, refresh with rotation), `/userinfo`, `/revoke` (RFC 7009), `/jwks`
//! and `/.well-known/openid-configuration`; with an administration client configured,
//! `/admin/state`, `/admin/actions` and `/admin/credentials` (see `admin_state`);
//! `/account/password` for an account to change its own password.
//!
//! Every sign-in goes through the proved authorization model: a token is issued only
//! when `authz::authorize` accepts `Action::Login`, and its ranks are the ones
//! `authz::step` records, whose soundness is proved in `proofs/`. Revocation and
//! expiry only remove tokens from the model's state, never add or change one.
//!
//! Security choices (RFC 9700): exact redirect URI match; errors about the client or
//! the redirect URI are shown to the user, never redirected; `iss` in every
//! authorization response (RFC 9207); single-use codes, replay revokes what the code
//! issued; refresh tokens rotate, reuse of a spent one revokes its whole family;
//! duplicated parameters are refused; passwords checked with Argon2id, with the same
//! work for unknown accounts; `no-store` and anti-framing headers on every response.
//!
//! State: every change is an event of `journal`, applied by one function live and on
//! replay; with a database (`store`), a request is answered only once its events are
//! on disk, and a restart resumes exactly where the server stopped.

#![forbid(unsafe_code)]

pub mod branding;
pub mod directory;
pub mod i18n;
pub mod journal;
pub mod limits;
pub mod mail;
pub mod provision;
pub mod saml;
pub mod store;
pub mod totp;
mod ui;
pub mod upstream;
pub mod vault;

use argon2::Argon2;
use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use authz::{Action, ClientId, User};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, RawQuery, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::get;
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use branding::Branding;
use i18n::{Lang, Msg};
use journal::{
    AppRec, Challenge, CodeMeta, Cred, Event, Issued, LinkTicket, MailToken, Mem, Pending, Purpose,
    Refresh, Session, SubjectInfo, UpstreamPending, UpstreamPurpose,
};
use oidc_core::RedeemError;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use store::Store;
use subtle::ConstantTimeEq;
use tokens::{AccessClaims, IdClaims, KeySet};

/// A registered application.
#[derive(Clone, Debug, Default)]
pub struct Client {
    pub client_id: String,
    /// Identifier of the application in the authorization model.
    pub num: ClientId,
    pub redirect_uris: Vec<String>,
    /// SHA-256 of the client secret for confidential clients, `None` for public clients
    /// (which authenticate by PKCE alone).
    pub secret_sha256: Option<[u8; 32]>,
    /// Public keys of a client that authenticates with `private_key_jwt`: it holds its
    /// private key and the server stores no secret for it. Exclusive with a secret.
    pub keys: Vec<tokens::ClientKey>,
    /// Clients this one may exchange its users' access tokens for (RFC 8693), to call
    /// them on the user's behalf. Empty: no exchange.
    pub exchange_to: Vec<String>,
    /// Where the person may be sent back after logout (RP-Initiated Logout), exact match.
    pub post_logout_redirect_uris: Vec<String>,
    /// A third-party application: the person is asked to allow the scopes it requests
    /// before its first sign-in, and may withdraw that consent later.
    pub consent: bool,
    /// A confidential OpenID Connect client that may leave out PKCE, its `nonce` then
    /// being its protection (RFC 9700, 2.1.1); off by default, refused for a public client.
    pub pkce_optional: bool,
    /// A client with a secret that may send it in the form (`client_secret_post`) rather
    /// than in the `Authorization` header; off by default.
    pub secret_post: bool,
    /// Algorithm of its ID tokens (`id_token_signed_response_alg`, for instance `RS256`);
    /// `None`: the active signing key's.
    pub id_token_alg: Option<tokens::Alg>,
}

/// A sign-in identity tied to an account of the authorization model. Accounts of the
/// configuration are stored on first start; afterwards credentials are managed through
/// `/admin/credentials` and `/account/password`.
#[derive(Clone, Debug)]
pub struct Account {
    pub login: String,
    /// Argon2 hash in PHC format; empty for an account of a directory.
    pub password_hash: String,
    pub user: User,
    pub email: Option<String>,
    /// The directory that checks its password, by name.
    pub directory: Option<String>,
}

#[derive(Default)]
pub struct Config {
    pub issuer: String,
    pub clients: Vec<Client>,
    pub accounts: Vec<Account>,
    pub access_ttl: u64,
    pub id_ttl: u64,
    pub refresh_ttl: u64,
    /// Lifetime of a browser session (single sign-on), from the sign-in, never extended.
    pub session_ttl: u64,
    /// Reverse proxies whose `X-Forwarded-For` is believed for rate limiting.
    pub trusted_proxies: Vec<std::net::IpAddr>,
    /// Bearer token of `/metrics`; absent, `/metrics` is not served.
    pub metrics_token: Option<String>,
    /// One JSON line per request on standard error (see `access_log`).
    pub access_log: bool,
    /// Where password reset and address verification messages go; without it, neither
    /// is offered (an administrator sets passwords).
    pub outbox: Option<std::sync::Arc<dyn mail::Outbox>>,
    /// Key of authenticator app secrets; without it, TOTP is not offered.
    pub totp_key: Option<std::sync::Arc<totp::SecretKey>>,
    /// Administration API; `None` leaves `/admin` unrouted.
    pub admin: Option<AdminConfig>,
    /// External OpenID Connect providers, offered on the sign-in page to the accounts that
    /// linked an identity there.
    pub providers: Vec<upstream::Provider>,
    /// How the server calls them (`upstream::Http`); needed when `providers` is not empty.
    pub upstream: Option<Arc<dyn upstream::Upstream>>,
    /// LDAP directories that check the passwords of the accounts naming them.
    pub directories: Vec<Arc<dyn directory::Directory>>,
    /// Accounts and roles created from the groups of those directories.
    pub provision: Vec<provision::Provision>,
    /// SAML 2.0 identity provider, for the service providers it lists.
    pub saml: Option<saml::Idp>,
    /// A deployment's own look, replacing Akwaba ID's on every page; absent, nothing
    /// changes.
    pub branding: Branding,
}

/// The administration API accepts access tokens issued to one registered client, the
/// administration console. Who may sign in to it is decided by the model like for any
/// application; what each account may change is decided by `authz::authorize` under
/// `policy`.
#[derive(Clone, Debug)]
pub struct AdminConfig {
    pub client_id: String,
    pub policy: LevelPolicy,
}

/// A permission is held by every account whose level is at most the threshold (smaller
/// levels are more powerful). The model's properties are proved for every policy, so
/// for this one too.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LevelPolicy {
    pub manage_users: u64,
    pub manage_org_apps: u64,
    pub manage_app_roles: u64,
    /// Registering and retiring applications (operator accounts only, whatever the level).
    pub manage_apps: u64,
}

impl authz::Policy for LevelPolicy {
    fn allows(&self, level: u64, perm: authz::Perm) -> bool {
        level
            <= match perm {
                authz::Perm::ManageUsers => self.manage_users,
                authz::Perm::ManageOrgApps => self.manage_org_apps,
                authz::Perm::ManageAppRoles => self.manage_app_roles,
                authz::Perm::ManageApps => self.manage_apps,
            }
    }
}

/// Seconds since the Unix epoch; replaceable in tests.
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

pub fn system_clock() -> Clock {
    Arc::new(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    })
}

/// Lifetime of a pending sign-in form, in seconds.
pub const PENDING_TTL: u64 = 600;
/// Wrong passwords allowed on one sign-in form before it is dropped.
pub const MAX_ATTEMPTS: u32 = 5;

struct Inner {
    mem: Mem,
    store: Option<Store>,
}

struct Shared {
    cfg: Config,
    keys: KeySet,
    clock: Clock,
    dummy_hash: String,
    limits: limits::Limits,
    counters: Counters,
    upstream_meta: upstream::Cache,
    inner: Mutex<Inner>,
}

/// Counters exposed at `/metrics`, since the start of the process.
#[derive(Default)]
struct Counters {
    sign_in_ok: std::sync::atomic::AtomicU64,
    sign_in_failed: std::sync::atomic::AtomicU64,
    sign_in_throttled: std::sync::atomic::AtomicU64,
    passkey_ok: std::sync::atomic::AtomicU64,
    passkey_failed: std::sync::atomic::AtomicU64,
    rate_limited: std::sync::atomic::AtomicU64,
    responses_5xx: std::sync::atomic::AtomicU64,
}

fn bump(c: &std::sync::atomic::AtomicU64) {
    c.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

#[derive(Clone)]
pub struct App(Arc<Shared>);

/// The state, locked for one request, with the events applied so far. `commit` writes
/// them to the store; if writing fails the state is reloaded from the store, so memory
/// never runs ahead of the disk. A transaction dropped without `commit` (early return,
/// panic) is committed on drop: every event is a valid change on its own.
struct Tx<'a> {
    g: MutexGuard<'a, Inner>,
    events: Vec<Event>,
}

impl Tx<'_> {
    fn apply(&mut self, ev: Event) {
        journal::apply(&mut self.g.mem, &ev);
        self.events.push(ev);
    }

    fn mem(&self) -> &Mem {
        &self.g.mem
    }

    fn flush(&mut self) -> Result<(), String> {
        let events = std::mem::take(&mut self.events);
        let inner = &mut *self.g;
        let Some(store) = inner.store.as_mut() else {
            return Ok(());
        };
        if events.is_empty() {
            return Ok(());
        }
        if let Err(e) = store.append(&events) {
            if let Ok((mem, _)) = store.load() {
                inner.mem = mem;
            }
            return Err(e);
        }
        if store.needs_compaction() {
            // A failed compaction loses nothing: the journal is still complete.
            let _ = store.compact(&inner.mem);
        }
        Ok(())
    }

    /// Commit, then remove every superseded event from storage (see
    /// `Store::erase_history`), then answer `r`. Used when credentials change or an
    /// account is deleted. If erasing fails the change is still stored and the answer
    /// is 500, so the caller knows the history may remain.
    fn finish_erasing(mut self, r: Response) -> Response {
        let fail = || oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error");
        if self.flush().is_err() {
            return fail();
        }
        let inner = &mut *self.g;
        let erased = inner
            .store
            .as_mut()
            .is_none_or(|store| store.erase_history(&inner.mem).is_ok());
        if erased { r } else { fail() }
    }

    /// Commit, then answer `r`, or 500 if the events could not be stored.
    fn finish(mut self, r: Response) -> Response {
        match self.flush() {
            Ok(()) => r,
            Err(_) => oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error"),
        }
    }
}

impl Drop for Tx<'_> {
    fn drop(&mut self) {
        let _ = self.flush();
    }
}

impl App {
    /// In-memory server: `model` is the initial state of the authorization model
    /// (accounts, enabled applications, roles).
    pub fn new(
        cfg: Config,
        keys: KeySet,
        model: authz::State,
        clock: Clock,
    ) -> Result<Self, String> {
        let mut mem = Mem::default();
        for ev in seed_events(&cfg, model) {
            journal::apply(&mut mem, &ev);
        }
        Self::build(cfg, keys, clock, mem, None)
    }

    /// Server backed by the SQLite database at `path`. On first start the database is
    /// seeded with `model`; afterwards the stored state wins and `model` is ignored.
    pub fn open(
        cfg: Config,
        keys: KeySet,
        model: authz::State,
        clock: Clock,
        path: &str,
    ) -> Result<Self, String> {
        let (mut store, mut mem, empty) = Store::open(path)?;
        if empty {
            let evs = seed_events(&cfg, model);
            store.append(&evs)?;
            for ev in &evs {
                journal::apply(&mut mem, ev);
            }
        }
        Self::build(cfg, keys, clock, mem, Some(store))
    }

    fn build(
        cfg: Config,
        keys: KeySet,
        clock: Clock,
        mem: Mem,
        store: Option<Store>,
    ) -> Result<Self, String> {
        let dummy_hash = hash_password("not a password")?;
        let mut mem = mem;
        let mut store = store;
        let mut saml_new: Vec<u64> = Vec::new();
        if let Some(idp) = &cfg.saml {
            idp.check(&keys)?;
            for sp in &idp.sps {
                if mem.apps.values().any(|r| r.num == sp.num)
                    || cfg.clients.iter().any(|c| c.num == sp.num)
                {
                    return Err(format!(
                        "SAML provider {}: application {} is an OpenID Connect client",
                        sp.entity_id, sp.num
                    ));
                }
                // Registered in the model at each start, like external providers.
                if !mem.model.apps.contains(&sp.num) {
                    saml_new.push(sp.num);
                }
            }
        }
        if !cfg.providers.is_empty() && cfg.upstream.is_none() {
            return Err("external providers need an upstream client".into());
        }
        for (i, p) in cfg.providers.iter().enumerate() {
            if !upstream::name_acceptable(&p.name) {
                return Err(format!("provider name {:?} is not acceptable", p.name));
            }
            if cfg.providers[..i]
                .iter()
                .any(|q| q.name == p.name || q.num == p.num)
            {
                return Err(format!("provider {} is configured twice", p.name));
            }
            match p.kind {
                upstream::Kind::Oidc if !p.scope.split(' ').any(|s| s == "openid") => {
                    return Err(format!("provider {}: the scope lacks openid", p.name));
                }
                upstream::Kind::Github if p.client_secret.is_none() => {
                    return Err(format!(
                        "provider {}: GitHub needs the client secret",
                        p.name
                    ));
                }
                _ => {}
            }
        }
        // Providers of the configuration not yet in the model are registered at each
        // start (the configuration is the operator's own setup, like `Seed`).
        let new: Vec<u64> = cfg
            .providers
            .iter()
            .map(|p| p.num)
            .filter(|n| !mem.model.providers.contains(n))
            .collect();
        if !new.is_empty() {
            let ev = Event::ProvidersConfigured(new);
            if let Some(s) = store.as_mut() {
                s.append(std::slice::from_ref(&ev))?;
            }
            journal::apply(&mut mem, &ev);
        }
        if !saml_new.is_empty() {
            let ev = Event::AppsConfigured(saml_new);
            if let Some(s) = store.as_mut() {
                s.append(std::slice::from_ref(&ev))?;
            }
            journal::apply(&mut mem, &ev);
        }
        Ok(App(Arc::new(Shared {
            cfg,
            keys,
            clock,
            dummy_hash,
            limits: limits::Limits::default(),
            counters: Counters::default(),
            upstream_meta: upstream::Cache::default(),
            inner: Mutex::new(Inner { mem, store }),
        })))
    }

    /// Apply a change to the authorization model, through its own decision procedure.
    /// Returns whether the action was authorized and stored.
    pub fn admin(&self, policy: &impl authz::Policy, actor: &User, act: &Action) -> bool {
        let mut tx = self.tx();
        if !authz::authorize(policy, &tx.mem().model, actor, act) {
            return false;
        }
        tx.apply(Event::Model {
            actor: *actor,
            act: *act,
        });
        tx.flush().is_ok()
    }

    /// Accounts of the configuration that differ from the stored ones: after the first
    /// start the stored credentials and model win, so these entries are ignored.
    pub fn ignored_accounts(&self) -> Vec<String> {
        let g = self.lock();
        self.0
            .cfg
            .accounts
            .iter()
            .filter(|a| {
                g.mem.accounts.get(&a.login) != Some(&cred_of(a))
                    || !g.mem.model.users.contains(&a.user)
            })
            .map(|a| a.login.clone())
            .collect()
    }

    #[doc(hidden)]
    /// Test hook: the two servers hold the same state.
    /// The authorization model as it is now.
    pub fn model(&self) -> authz::State {
        self.lock().mem.model.clone()
    }

    pub fn same_state(&self, other: &App) -> bool {
        let a = self.lock().mem.clone();
        a == other.lock().mem
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        // A panic while holding the lock leaves only whole events behind (see `Tx`).
        self.0.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn tx(&self) -> Tx<'_> {
        Tx {
            g: self.lock(),
            events: Vec::new(),
        }
    }

    fn now(&self) -> u64 {
        (self.0.clock)()
    }

    fn issuer(&self) -> &str {
        self.0.cfg.issuer.trim_end_matches('/')
    }

    /// A registered application. Takes the lock: inside a transaction use `client_in`.
    fn client(&self, id: &str) -> Option<Client> {
        client_in(&self.lock().mem, id)
    }
}

fn cred_of(a: &Account) -> Cred {
    Cred {
        user_id: a.user.id,
        password_hash: a.password_hash.clone(),
        email: a.email.clone(),
        // Until the person follows the link mailed to it.
        email_verified: false,
        directory: a.directory.clone(),
    }
}

/// A registered application of the stored state.
fn client_in(m: &Mem, id: &str) -> Option<Client> {
    m.apps.get(id).and_then(|r| client_of(id, r).ok())
}

/// The application `rec` describes, checked: a secret or keys, not both; keys public
/// signature keys; redirect addresses acceptable.
pub fn client_of(id: &str, rec: &AppRec) -> Result<Client, String> {
    if rec.secret_sha256.is_some() && !rec.jwks.is_empty() {
        return Err(format!("{id}: a client has a secret or keys, not both"));
    }
    if rec.pkce_optional && rec.secret_sha256.is_none() && rec.jwks.is_empty() {
        return Err(format!("{id}: a public client always uses PKCE"));
    }
    if rec.secret_post && rec.secret_sha256.is_none() {
        return Err(format!("{id}: secret_post needs a client secret"));
    }
    let id_token_alg = match &rec.id_token_alg {
        None => None,
        Some(a) => {
            Some(tokens::Alg::parse(a).ok_or_else(|| format!("{id}: unknown id_token_alg {a}"))?)
        }
    };
    if id.is_empty() || id.len() > 128 || !id.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("a client identifier is 1 to 128 visible ASCII characters".into());
    }
    for u in rec
        .redirect_uris
        .iter()
        .chain(&rec.post_logout_redirect_uris)
    {
        if !redirect_uri_acceptable(u) {
            return Err(format!("{id}: unacceptable address {u}"));
        }
    }
    let keys = rec
        .jwks
        .iter()
        .map(tokens::ClientKey::from_jwk)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{id}: {e}"))?;
    Ok(Client {
        client_id: id.to_owned(),
        num: rec.num,
        redirect_uris: rec.redirect_uris.clone(),
        secret_sha256: rec.secret_sha256,
        keys,
        exchange_to: rec.exchange_to.clone(),
        post_logout_redirect_uris: rec.post_logout_redirect_uris.clone(),
        consent: rec.consent,
        pkce_optional: rec.pkce_optional,
        secret_post: rec.secret_post,
        id_token_alg,
    })
}

/// The record of an application, as stored.
pub fn rec_of(c: &Client) -> AppRec {
    AppRec {
        num: c.num,
        redirect_uris: c.redirect_uris.clone(),
        secret_sha256: c.secret_sha256,
        jwks: c.keys.iter().map(tokens::ClientKey::jwk).collect(),
        exchange_to: c.exchange_to.clone(),
        post_logout_redirect_uris: c.post_logout_redirect_uris.clone(),
        consent: c.consent,
        pkce_optional: c.pkce_optional,
        secret_post: c.secret_post,
        id_token_alg: c.id_token_alg.map(|a| a.name().to_owned()),
    }
}

/// A redirect address may be registered (RFC 9700, RFC 8252): absolute, without
/// fragment or user information, `https`, `http` on a loopback address only, or a
/// private-use scheme of a native application (`com.example.app:/callback`).
pub fn redirect_uri_acceptable(u: &str) -> bool {
    if u.len() > 2000 || u.contains('#') || u.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return false;
    }
    let Some((scheme, rest)) = u.split_once(':') else {
        return false;
    };
    let authority = |r: &str| -> Option<String> {
        let r = r.strip_prefix("//")?;
        let end = r.find(['/', '?']).unwrap_or(r.len());
        Some(r[..end].to_owned())
    };
    match scheme {
        "https" => authority(rest).is_some_and(|a| !a.is_empty() && !a.contains('@')),
        "http" => authority(rest).is_some_and(|a| {
            let host = a.rsplit_once(':').map_or(a.as_str(), |(h, p)| {
                if p.bytes().all(|b| b.is_ascii_digit()) {
                    h
                } else {
                    ""
                }
            });
            matches!(host, "127.0.0.1" | "[::1]" | "localhost")
        }),
        s => {
            // A private-use scheme: reverse domain name, at least one dot.
            s.contains('.')
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"+-.".contains(&b))
                && s.as_bytes()[0].is_ascii_lowercase()
                && !rest.is_empty()
        }
    }
}

fn seed_events(cfg: &Config, model: authz::State) -> Vec<Event> {
    let mut v = vec![Event::Seed(model)];
    v.extend(configured_apps(cfg, &Mem::default()));
    v.extend(cfg.accounts.iter().map(|a| Event::AccountSet {
        login: a.login.clone(),
        cred: cred_of(a),
    }));
    v
}

/// The applications of the configuration, stored on first start. Afterwards they are
/// managed through the administration API and the stored state wins, like for accounts:
/// a retired application does not come back with the next start.
fn configured_apps(cfg: &Config, m: &Mem) -> Vec<Event> {
    let new: Vec<&Client> = cfg
        .clients
        .iter()
        .filter(|c| !m.apps.contains_key(&c.client_id))
        .collect();
    let mut v: Vec<Event> = new
        .iter()
        .map(|c| Event::AppSet {
            client_id: c.client_id.clone(),
            rec: rec_of(c),
        })
        .collect();
    if !new.is_empty() {
        v.push(Event::AppsConfigured(new.iter().map(|c| c.num).collect()));
    }
    v
}

/// The account of the model carrying identifier `uid`, if exactly one does.
fn model_user(m: &Mem, uid: u64) -> Option<User> {
    let mut it = m.model.users.iter().filter(|u| u.id == uid);
    match (it.next(), it.next()) {
        (Some(u), None) => Some(*u),
        _ => None,
    }
}

/// The login and best display identity (email, falling back to login) of the
/// account carrying `uid`, used to show who is signing a consent request.
fn account_identity(m: &Mem, uid: u64) -> (String, String) {
    let found = m.accounts.iter().find(|(_, c)| c.user_id == uid);
    let login = found.map(|(l, _)| l.clone()).unwrap_or_default();
    let identity = found
        .and_then(|(_, c)| c.email.clone())
        .unwrap_or_else(|| login.clone());
    (login, identity)
}

/// Storage key of a secret handle: `base64url(sha256(value))`.
fn key_of(s: &str) -> String {
    URL_SAFE_NO_PAD.encode(sha256(s))
}

pub fn hash_password(pw: &str) -> Result<String, String> {
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).map_err(|e| e.to_string())?;
    hasher()
        .hash_password_with_salt(pw.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| e.to_string())
}

/// Argon2id with the crate's recommended parameters. Fuzzing builds (`cfg(fuzzing)`, set
/// only by cargo-fuzz) use the smallest parameters so that millions of sign-ins can run;
/// verification always takes the parameters written in the stored hash.
fn hasher() -> Argon2<'static> {
    #[cfg(fuzzing)]
    {
        let params = argon2::Params::new(8, 1, 1, None).expect("valid parameters");
        Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
    }
    #[cfg(not(fuzzing))]
    Argon2::default()
}

fn verify_password(hash: &str, pw: &str) -> bool {
    PasswordHash::new(hash)
        .is_ok_and(|h| Argon2::default().verify_password(pw.as_bytes(), &h).is_ok())
}

/// Whether `given` is the password of `cred` (stored under `login`): Argon2id here, off
/// the async threads, or a bind to its directory. `None`: the directory could not tell.
async fn password_matches(app: &App, login: &str, cred: &Cred, given: &str) -> Option<bool> {
    match &cred.directory {
        Some(name) => {
            let d = app.0.cfg.directories.iter().find(|d| d.name() == name)?;
            d.check(login, given).await.ok()
        }
        None => {
            let (h, g) = (cred.password_hash.clone(), given.to_owned());
            Some(
                tokio::task::spawn_blocking(move || verify_password(&h, &g))
                    .await
                    .unwrap_or(false),
            )
        }
    }
}

/// The credentials of account `uid` if `given` is its current password. A wrong one burns
/// the token `tid`; a directory that cannot tell answers 503 and burns nothing.
async fn current_password(
    app: &App,
    uid: u64,
    tid: u64,
    given: &str,
) -> Result<(String, Cred), Response> {
    let found = app
        .lock()
        .mem
        .accounts
        .iter()
        .find(|(_, c)| c.user_id == uid)
        .map(|(l, c)| (l.clone(), c.clone()));
    let Some((login, cred)) = found else {
        return Err(admin_error(StatusCode::FORBIDDEN, "forbidden"));
    };
    match password_matches(app, &login, &cred, given).await {
        Some(true) => Ok((login, cred)),
        Some(false) => {
            let mut tx = app.tx();
            tx.apply(Event::RevokeToken { id: tid });
            Err(tx.finish(admin_error(StatusCode::FORBIDDEN, "invalid_password")))
        }
        None => Err(admin_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "directory_unavailable",
        )),
    }
}

fn random_token() -> Result<String, String> {
    oidc_core::random_code().map_err(|e| e.to_string())
}

fn random_u64() -> Result<u64, String> {
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).map_err(|e| e.to_string())?;
    Ok(u64::from_le_bytes(b) >> 11) // 53 bits: exact in JSON numbers everywhere
}

fn sha256(s: &str) -> [u8; 32] {
    Sha256::digest(s.as_bytes()).into()
}

/// Parse `application/x-www-form-urlencoded` data; a repeated parameter is an error
/// (RFC 6749, 3.1 and 3.2).
fn params(raw: &[u8]) -> Result<HashMap<String, String>, ()> {
    let mut m = HashMap::new();
    for (k, v) in form_urlencoded::parse(raw) {
        if m.insert(k.into_owned(), v.into_owned()).is_some() {
            return Err(());
        }
    }
    Ok(m)
}

fn html_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            _ => o.push(ch),
        }
    }
    o
}

fn with_query(base: &str, pairs: &[(&str, &str)]) -> String {
    let mut ser = form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
        ser.append_pair(k, v);
    }
    let sep = if base.contains('?') { '&' } else { '?' };
    format!("{base}{sep}{}", ser.finish())
}

pub fn router(app: App) -> Router {
    let mut r = Router::new();
    if app.0.cfg.admin.is_some() {
        r = r
            .route("/admin/state", get(admin_state))
            .route("/admin/actions", axum::routing::post(admin_action))
            .route("/admin/credentials", axum::routing::post(admin_credentials))
            .route(
                "/admin/factors/reset",
                axum::routing::post(admin_factors_reset),
            )
            .route("/admin/apps", axum::routing::post(admin_app_register))
            .route(
                "/admin/apps/{client_id}",
                axum::routing::put(admin_app_update).delete(admin_app_retire),
            )
            .route(
                "/console",
                get(|| async { Redirect::permanent("console/") }),
            )
            .route(
                "/console/",
                get(|| async { console_file("text/html; charset=utf-8", ui::CONSOLE_HTML) }),
            )
            .route(
                "/console/app.js",
                get(|| async { console_file("text/javascript; charset=utf-8", ui::CONSOLE_JS) }),
            )
            .route(
                "/console/app.css",
                get(|| async { console_file("text/css; charset=utf-8", ui::CONSOLE_CSS) }),
            )
            .route("/console/config.json", get(console_config));
    }
    r.route("/account/password", axum::routing::post(account_password))
        .route(
            "/account/passkeys/options",
            axum::routing::post(passkey_options),
        )
        .route(
            "/account/passkeys",
            get(passkey_list).post(passkey_register),
        )
        .route(
            "/account/passkeys/{id}",
            axum::routing::delete(passkey_remove),
        )
        .route("/account/consents", get(consent_list))
        .route(
            "/account/email/verification",
            axum::routing::post(email_verification),
        )
        .route(
            "/account/totp",
            get(totp_state).post(totp_confirm).delete(totp_remove),
        )
        .route("/account/totp/options", axum::routing::post(totp_options))
        .route("/account/links", get(links_list))
        .route("/account/links/options", axum::routing::post(link_options))
        .route(
            "/account/links/{subject}",
            axum::routing::delete(link_remove),
        )
        .route("/upstream/link", get(upstream_link))
        .route("/upstream/callback", get(upstream_callback))
        .route("/saml/metadata", get(saml_metadata))
        .route("/saml/sso", get(saml_sso_get).post(saml_sso_post))
        .route("/reset", get(reset_get).post(reset_post))
        .route("/reset/new", get(reset_new_get).post(reset_new_post))
        .route("/verify-email", get(verify_get).post(verify_post))
        .route(
            "/account/consents/{client_id}",
            axum::routing::delete(consent_withdraw),
        )
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/jwks", get(jwks))
        .route("/health", get(health))
        .route("/metrics", get(metrics))
        .route("/authorize", get(authorize_get).post(authorize_post))
        .route("/token", axum::routing::post(token))
        .route("/userinfo", get(userinfo).post(userinfo))
        .route("/revoke", axum::routing::post(revoke))
        .route("/logout", get(logout_get).post(logout_post))
        .route(
            "/favicon.ico",
            get(|State(app): State<App>| async move {
                match &app.0.cfg.branding.favicon_ico {
                    Some(a) => asset_owned(a.content_type, a.bytes.as_ref()),
                    None => asset("image/x-icon", ui::FAVICON_ICO),
                }
            }),
        )
        .route(
            "/icon.svg",
            get(|State(app): State<App>| async move {
                match &app.0.cfg.branding.icon_svg {
                    Some(svg) => asset_owned("image/svg+xml", svg.as_bytes()),
                    None => asset("image/svg+xml", ui::ICON_SVG.as_bytes()),
                }
            }),
        )
        .route(
            "/branding/panel",
            get(|State(app): State<App>| async move {
                match &app.0.cfg.branding.side_panel {
                    Some(a) => asset_owned(a.content_type, a.bytes.as_ref()),
                    None => StatusCode::NOT_FOUND.into_response(),
                }
            }),
        )
        .route(
            "/branding/background",
            get(|State(app): State<App>| async move {
                match &app.0.cfg.branding.background {
                    Some(a) => asset_owned(a.content_type, a.bytes.as_ref()),
                    None => StatusCode::NOT_FOUND.into_response(),
                }
            }),
        )
        .route(
            "/branding/fonts/{name}",
            get(
                |State(app): State<App>,
                 axum::extract::Path(name): axum::extract::Path<String>| async move {
                    match app.0.cfg.branding.fonts.get(&name) {
                        Some(a) => asset_owned(a.content_type, a.bytes.as_ref()),
                        None => StatusCode::NOT_FOUND.into_response(),
                    }
                },
            ),
        )
        .route(
            "/particles.js",
            get(|| async {
                let mut r = include_bytes!("../assets/particles.js")
                    .as_slice()
                    .into_response();
                let h = r.headers_mut();
                h.insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("text/javascript; charset=utf-8"),
                );
                h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
                r
            }),
        )
        .route(
            "/lang-select.js",
            get(|| async {
                let mut r = include_bytes!("../assets/lang-select.js")
                    .as_slice()
                    .into_response();
                let h = r.headers_mut();
                h.insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("text/javascript; charset=utf-8"),
                );
                h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
                r
            }),
        )
        .route(
            "/branding/logo-light",
            get(|State(app): State<App>| async move {
                match &app.0.cfg.branding.logo_light {
                    Some(a) => asset_owned(a.content_type, a.bytes.as_ref()),
                    None => StatusCode::NOT_FOUND.into_response(),
                }
            }),
        )
        .route(
            "/branding/logo-dark",
            get(|State(app): State<App>| async move {
                match &app.0.cfg.branding.logo_dark {
                    Some(a) => asset_owned(a.content_type, a.bytes.as_ref()),
                    None => StatusCode::NOT_FOUND.into_response(),
                }
            }),
        )
        .route(
            "/branding/apps/{client_id}",
            get(
                |State(app): State<App>,
                 axum::extract::Path(client_id): axum::extract::Path<String>| async move {
                    match app.0.cfg.branding.client_icons.get(&client_id) {
                        Some(a) => asset_owned(a.content_type, a.bytes.as_ref()),
                        None => StatusCode::NOT_FOUND.into_response(),
                    }
                },
            ),
        )
        .route(
            "/passkey.js",
            get(|| async {
                let mut r = include_bytes!("../assets/passkey.js")
                    .as_slice()
                    .into_response();
                let h = r.headers_mut();
                h.insert(
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("text/javascript; charset=utf-8"),
                );
                h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
                r
            }),
        )
        .route(
            "/apple-touch-icon.png",
            get(|State(app): State<App>| async move {
                match &app.0.cfg.branding.apple_touch_icon {
                    Some(a) => asset_owned(a.content_type, a.bytes.as_ref()),
                    None => asset("image/png", ui::APPLE_TOUCH_ICON),
                }
            }),
        )
        .layer(DefaultBodyLimit::max(16 * 1024))
        .layer(axum::middleware::from_fn_with_state(
            app.clone(),
            rate_limit,
        ))
        .layer(axum::middleware::from_fn_with_state(
            app.clone(),
            access_log,
        ))
        .layer(axum::middleware::map_response(security_headers))
        .with_state(app)
}

/// One JSON line per request: time, client address, method, path (never the query,
/// which carries codes and states), status and duration. Nothing else: no headers, no
/// bodies, no identifiers of accounts. Server errors are counted for `/metrics`.
async fn access_log(
    State(app): State<App>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let start = std::time::Instant::now();
    let method = req.method().clone();
    let path: String = req.uri().path().chars().take(200).collect();
    let peer = req
        .extensions()
        .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|c| c.0.ip());
    let fwd = req
        .headers()
        .get("x-forwarded-for")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let r = next.run(req).await;
    if r.status().is_server_error() {
        bump(&app.0.counters.responses_5xx);
    }
    if app.0.cfg.access_log {
        let ip = limits::client_ip(peer, fwd.as_deref(), &app.0.cfg.trusted_proxies);
        let line = json!({
            "t": app.now(),
            "ip": ip.map(|i| i.to_string()),
            "method": method.as_str(),
            "path": path,
            "status": r.status().as_u16(),
            "ms": start.elapsed().as_millis() as u64,
        });
        eprintln!("{line}");
    }
    r
}

/// Requests that change state are limited per client address (see `limits`). The
/// address comes from the connection (`ConnectInfo`), or from `X-Forwarded-For` when
/// the connection is from a trusted proxy.
async fn rate_limit(
    State(app): State<App>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    if matches!(*req.method(), Method::POST | Method::PUT | Method::DELETE) {
        let peer = req
            .extensions()
            .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
            .map(|c| c.0.ip());
        let fwd = req
            .headers()
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok());
        if let Some(ip) = limits::client_ip(peer, fwd, &app.0.cfg.trusted_proxies)
            && !app.0.limits.ip_allows(ip, app.now())
        {
            bump(&app.0.counters.rate_limited);
            let mut r = (
                StatusCode::TOO_MANY_REQUESTS,
                Json(json!({ "error": "slow_down" })),
            )
                .into_response();
            r.headers_mut()
                .insert(header::RETRY_AFTER, HeaderValue::from_static("1"));
            return r;
        }
    }
    next.run(req).await
}

/// `GET /health`: 200 when the state is reachable and the database answers, 503 otherwise.
/// For load balancers and orchestrators; tells nothing about the accounts.
async fn health(State(app): State<App>) -> Response {
    let g = app.lock();
    let ok = g.store.as_ref().is_none_or(|s| s.ping().is_ok());
    drop(g);
    let (code, status) = if ok {
        (StatusCode::OK, "ok")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "unavailable")
    };
    let mut r = (code, Json(json!({ "status": status }))).into_response();
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

/// `GET /metrics`: Prometheus text format. Off unless `metrics_token` is configured;
/// then it needs `Authorization: Bearer <metrics_token>`. Counts only, no identifiers.
async fn metrics(State(app): State<App>, headers: HeaderMap) -> Response {
    let Some(want) = app.0.cfg.metrics_token.as_deref() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let given = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("");
    let a = Sha256::digest(given.as_bytes());
    let b = Sha256::digest(want.as_bytes());
    if !bool::from(a.ct_eq(&b)) {
        return bearer_error("invalid_token");
    }
    let now = app.now();
    let (users, sessions, apps, passkeys, refresh) = {
        let g = app.lock();
        (
            g.mem.model.users.len(),
            g.mem
                .sessions
                .values()
                .filter(|s| s.expires_at > now)
                .count(),
            g.mem.apps.len(),
            g.mem.passkeys.len(),
            g.mem.refresh.len(),
        )
    };
    let c = &app.0.counters;
    let ld = |x: &std::sync::atomic::AtomicU64| x.load(std::sync::atomic::Ordering::Relaxed);
    let mut out = String::new();
    let mut g = |name: &str, kind: &str, help: &str, v: u64| {
        out.push_str(&format!(
            "# HELP akwaba_{name} {help}\n# TYPE akwaba_{name} {kind}\nakwaba_{name} {v}\n"
        ));
    };
    g("users", "gauge", "Accounts in the model.", users as u64);
    g(
        "sessions",
        "gauge",
        "Browser sessions not expired.",
        sessions as u64,
    );
    g(
        "applications",
        "gauge",
        "Registered applications.",
        apps as u64,
    );
    g("passkeys", "gauge", "Registered passkeys.", passkeys as u64);
    g(
        "refresh_tokens",
        "gauge",
        "Refresh tokens held.",
        refresh as u64,
    );
    g(
        "sign_in_ok_total",
        "counter",
        "Password sign-ins that succeeded.",
        ld(&c.sign_in_ok),
    );
    g(
        "sign_in_failed_total",
        "counter",
        "Password sign-ins that failed.",
        ld(&c.sign_in_failed),
    );
    g(
        "sign_in_throttled_total",
        "counter",
        "Password sign-ins refused while a login waits.",
        ld(&c.sign_in_throttled),
    );
    g(
        "passkey_ok_total",
        "counter",
        "Passkey sign-ins that succeeded.",
        ld(&c.passkey_ok),
    );
    g(
        "passkey_failed_total",
        "counter",
        "Passkey sign-ins that failed.",
        ld(&c.passkey_failed),
    );
    g(
        "rate_limited_total",
        "counter",
        "Requests refused by the per-address limit.",
        ld(&c.rate_limited),
    );
    g(
        "responses_5xx_total",
        "counter",
        "Server errors returned.",
        ld(&c.responses_5xx),
    );
    let mut r = out.into_response();
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; version=0.0.4; charset=utf-8"),
    );
    r
}

async fn security_headers(mut r: Response) -> Response {
    let h = r.headers_mut();
    let set = |h: &mut HeaderMap, k: header::HeaderName, v: &'static str| {
        h.entry(k).or_insert(HeaderValue::from_static(v));
    };
    set(h, header::CACHE_CONTROL, "no-store");
    set(h, header::PRAGMA, "no-cache");
    set(h, header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    set(h, header::REFERRER_POLICY, "no-referrer");
    set(h, header::X_FRAME_OPTIONS, "DENY");
    set(
        h,
        header::CONTENT_SECURITY_POLICY,
        "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; img-src 'self'; font-src 'self'; \
         frame-ancestors 'none'; base-uri 'none'",
    );
    r
}

/// The administration console (`console/`, built into the binary): its own script and
/// style only, requests only to this server, never framed.
fn console_file(ctype: &'static str, bytes: &'static [u8]) -> Response {
    let mut r = bytes.into_response();
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(ctype));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; \
             frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        ),
    );
    r
}

/// The console's client identifier, so that the same build serves any deployment.
async fn console_config(State(app): State<App>) -> Response {
    match app.0.cfg.admin.as_ref() {
        Some(a) => {
            let dirs: Vec<&str> = app.0.cfg.directories.iter().map(|d| d.name()).collect();
            Json(json!({ "client_id": a.client_id, "directories": dirs })).into_response()
        }
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

fn asset(ctype: &'static str, bytes: &'static [u8]) -> Response {
    let mut r = bytes.into_response();
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(ctype));
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=86400"),
    );
    r
}

/// Like `asset`, for a deployment's own bytes (`branding`), read at startup rather
/// than built into the binary.
fn asset_owned(ctype: &'static str, bytes: &[u8]) -> Response {
    let mut r = Bytes::copy_from_slice(bytes).into_response();
    let h = r.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(ctype));
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=86400"),
    );
    r
}

fn public_json(v: Value) -> Response {
    let mut r = Json(v).into_response();
    let h = r.headers_mut();
    h.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=300"),
    );
    r
}

async fn discovery(State(app): State<App>) -> Response {
    public_json(tokens::discovery(app.issuer(), &app.0.keys.id_token_algs()))
}

async fn jwks(State(app): State<App>) -> Response {
    public_json(app.0.keys.jwks())
}

// ---------------------------------------------------------------- /authorize

fn error_page(app: &App, status: StatusCode, lang: Lang, m: Msg) -> Response {
    (status, Html(ui::error(lang, m, &app.0.cfg.branding))).into_response()
}

/// The sign-in page: its own script (the passkey button) and nothing else. It works
/// without the script; the passkey button only appears when the browser has WebAuthn
/// and the issuer has a domain name a passkey can be bound to.
fn login_form(
    app: &App,
    lang: Lang,
    pend: &Pending,
    request: &str,
    failed: Option<ui::Failed<'_>>,
) -> Response {
    let pk = rp(app)
        .zip(pend.passkey_challenge.as_deref())
        .map(|((rp_id, _), ch)| (ch.to_owned(), rp_id));
    let pk = pk.as_ref().map(|(c, r)| (c.as_str(), r.as_str()));
    let reset = app.0.cfg.outbox.is_some();
    let providers = offered_providers(app);
    let r = Html(ui::login(
        lang,
        request,
        &pend.client_id,
        failed,
        pk,
        reset,
        &providers,
        &app.0.cfg.branding,
    ))
    .into_response();
    let targets = provider_form_targets(app);
    let mut target = form_target(&pend.redirect_uri);
    if !targets.is_empty() {
        target = format!("{target} {targets}");
    }
    with_form_csp_targets(r, "script-src 'self'; ", &target)
}

/// The page's own policy: its forms post to this server only, and the answer may then
/// redirect to the application's registered address (browsers apply `form-action` to
/// the redirect after a form too).
fn with_form_csp(r: Response, script: &str, redirect_uri: &str) -> Response {
    with_form_csp_targets(r, script, &form_target(redirect_uri))
}

/// `with_form_csp` with the `form-action` sources given (space separated).
fn with_form_csp_targets(mut r: Response, script: &str, target: &str) -> Response {
    let csp = format!(
        "default-src 'none'; {script}style-src 'unsafe-inline'; img-src 'self'; font-src 'self'; \
         form-action 'self' {target}; frame-ancestors 'none'; base-uri 'none'"
    );
    if let Ok(v) = HeaderValue::from_str(&csp) {
        r.headers_mut().insert(header::CONTENT_SECURITY_POLICY, v);
    }
    r
}

/// The CSP source of a registered redirect address: its origin (`https://app.example`),
/// or its scheme for a native application (`com.example.app:`). Registered addresses
/// have no whitespace, quote or semicolon (see `redirect_uri_acceptable`).
fn form_target(u: &str) -> String {
    let Some((scheme, rest)) = u.split_once(':') else {
        return String::new();
    };
    match rest.strip_prefix("//") {
        Some(r) if scheme == "https" || scheme == "http" => {
            let auth = r.split(['/', '?']).next().unwrap_or("");
            format!("{scheme}://{auth}")
        }
        _ => format!("{scheme}:"),
    }
}

/// The consent page, as a response.
fn consent_page(
    app: &App,
    lang: Lang,
    request: &str,
    pend: &Pending,
    login: &str,
    identity: &str,
) -> Response {
    let scopes: Vec<&str> = requested_scopes(&pend.scope);
    let r = Html(ui::consent(
        lang,
        request,
        &pend.client_id,
        &scopes,
        login,
        identity,
        &app.0.cfg.branding,
    ))
    .into_response();
    with_form_csp(r, "script-src 'self'; ", &pend.redirect_uri)
}

/// The distinct scopes of a request, in order, `openid` first.
fn requested_scopes(scope: &str) -> Vec<&str> {
    let mut v: Vec<&str> = vec!["openid"];
    for s in scope.split(' ').filter(|s| !s.is_empty()) {
        if !v.contains(&s) {
            v.push(s);
        }
    }
    v
}

/// The WebAuthn relying party: identifier (the issuer's host name) and origin. `None`
/// when the issuer is an IP address, to which browsers bind no passkey.
fn rp(app: &App) -> Option<(String, String)> {
    let i = app.issuer();
    let (scheme, rest) = i.split_once("://")?;
    let hostport = rest.split('/').next()?;
    let host = if hostport.starts_with('[') {
        return None;
    } else {
        hostport.split(':').next()?
    };
    if host.is_empty() || host.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    if scheme != "https" && host != "localhost" {
        return None;
    }
    Some((host.to_owned(), format!("{scheme}://{hostport}")))
}

/// The user handle of an account in its passkeys: opaque, stable, no personal data.
fn user_handle(app: &App, uid: u64) -> Vec<u8> {
    let mut h = Sha256::new();
    h.update(b"akwaba-id passkey user handle\n");
    h.update(app.issuer().as_bytes());
    h.update(b"\n");
    h.update(uid.to_be_bytes());
    h.finalize()[..16].to_vec()
}

/// How a person signed in, as `amr` values (RFC 8176).
fn amr_password() -> Vec<String> {
    vec!["pwd".into()]
}

fn amr_passkey(p: &journal::Passkey) -> Vec<String> {
    let kind = if p.backup_eligible { "swk" } else { "hwk" };
    vec![kind.into(), "mfa".into()]
}

fn accept_language(h: &HeaderMap) -> Option<&str> {
    h.get(header::ACCEPT_LANGUAGE).and_then(|v| v.to_str().ok())
}

fn redirect_error(app: &App, redirect_uri: &str, state: Option<&str>, error: &str) -> Response {
    let mut p = vec![("error", error), ("iss", app.issuer())];
    if let Some(s) = state {
        p.push(("state", s));
    }
    Redirect::to(&with_query(redirect_uri, &p)).into_response()
}

async fn authorize_get(
    State(app): State<App>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    let Ok(p) = params(q.unwrap_or_default().as_bytes()) else {
        return error_page(
            &app,
            StatusCode::BAD_REQUEST,
            Lang::negotiate(None, accept_language(&headers)),
            Msg::Repeated,
        );
    };
    authorization_request(&app, &headers, p)
}

/// An authorization request, from the query (`GET`) or a form (`POST`, OpenID Connect
/// Core 3.1.2.1): the same parameters, the same checks.
fn authorization_request(app: &App, headers: &HeaderMap, p: HashMap<String, String>) -> Response {
    let app = app.clone();
    let headers = headers.clone();
    let lang = Lang::negotiate(
        p.get("ui_locales").map(String::as_str),
        accept_language(&headers),
    );
    // Client and redirect URI first: until both are verified, never redirect.
    let Some(client) = p.get("client_id").and_then(|c| app.client(c)) else {
        return error_page(&app, StatusCode::BAD_REQUEST, lang, Msg::UnknownApp);
    };
    let Some(ru) = p
        .get("redirect_uri")
        .filter(|r| oidc_core::redirect_uri_allowed(&client.redirect_uris, r))
    else {
        return error_page(&app, StatusCode::BAD_REQUEST, lang, Msg::BadRedirect);
    };
    let state = p.get("state").map(String::as_str);
    if p.get("response_type").map(String::as_str) != Some("code") {
        return redirect_error(&app, ru, state, "unsupported_response_type");
    }
    let scope = p.get("scope").cloned().unwrap_or_default();
    if !scope.split(' ').any(|s| s == "openid") {
        return redirect_error(&app, ru, state, "invalid_scope");
    }
    if p.contains_key("request") || p.contains_key("request_uri") {
        return redirect_error(&app, ru, state, "request_not_supported");
    }
    let prompt: Vec<&str> = p
        .get("prompt")
        .map(|v| v.split(' ').filter(|x| !x.is_empty()).collect())
        .unwrap_or_default();
    let (none, force) = (prompt.contains(&"none"), prompt.contains(&"login"));
    if none && prompt.len() > 1 {
        return redirect_error(&app, ru, state, "invalid_request");
    }
    let max_age = match p.get("max_age").map(|m| m.parse::<u64>()) {
        None => None,
        Some(Ok(m)) => Some(m),
        Some(Err(_)) => return redirect_error(&app, ru, state, "invalid_request"),
    };
    let challenge = match (
        p.get("code_challenge"),
        p.get("code_challenge_method").map(String::as_str),
    ) {
        (Some(c), Some("S256")) if c.len() == 43 => Some(c.clone()),
        // Without PKCE: only a confidential application allowed it, whose `nonce` (optional
        // in OpenID Connect Core) is then its protection against code injection (RFC 9700,
        // 2.1.1).
        (None, None) if client.pkce_optional => None,
        _ => return redirect_error(&app, ru, state, "invalid_request"),
    };
    let Ok(id) = random_token() else {
        return error_page(
            &app,
            StatusCode::INTERNAL_SERVER_ERROR,
            lang,
            Msg::Unavailable,
        );
    };
    let now = app.now();
    let mut tx = app.tx();
    tx.apply(Event::Purge { now });
    let mut pk = [0u8; 32];
    if getrandom::fill(&mut pk).is_err() {
        return error_page(
            &app,
            StatusCode::INTERNAL_SERVER_ERROR,
            lang,
            Msg::Unavailable,
        );
    }
    let pend = Pending {
        client_id: client.client_id.clone(),
        redirect_uri: ru.clone(),
        state: p.get("state").cloned(),
        nonce: p.get("nonce").cloned(),
        challenge,
        scope,
        expires_at: now + PENDING_TTL,
        attempts: 0,
        passkey_challenge: Some(URL_SAFE_NO_PAD.encode(pk)),
        force_consent: prompt.contains(&"consent"),
        consent_sid: None,
        second_factor_for: None,
        first_factor_external: false,
        saml: None,
    };
    // Single sign-on: a live session of an account the model still holds, recent
    // enough for `max_age`, signs in without the form unless `prompt=login`.
    let live = session_of(tx.mem(), &headers)
        .filter(|(_, s)| max_age.is_none_or(|m| now.saturating_sub(s.auth_time) <= m))
        .and_then(|(_, s)| model_user(tx.mem(), s.user_id).map(|u| (u, s)));
    if let Some((user, s)) = live.filter(|_| !force) {
        let ask = if none { Ask::NoPage } else { Ask::Page };
        let r = code_response(&app, &mut tx, lang, &pend, user, &s, now, ask);
        return tx.finish(r);
    }
    if none {
        return tx.finish(redirect_error(&app, ru, state, "login_required"));
    }
    let page = login_form(&app, lang, &pend, &id, None);
    tx.apply(Event::PendingNew {
        key: key_of(&id),
        p: pend,
    });
    tx.finish(page)
}

async fn authorize_post(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(p) = params(&body) else {
        return error_page(
            &app,
            StatusCode::BAD_REQUEST,
            Lang::negotiate(None, accept_language(&headers)),
            Msg::InvalidRequest,
        );
    };
    // Without `request` (the sign-in pages' own field), an authorization request sent
    // by form post.
    if !p.contains_key("request") && p.contains_key("response_type") {
        return authorization_request(&app, &headers, p);
    }
    // The form carries the language chosen on the first page or with the switch.
    let lang = p
        .get("lang")
        .and_then(|l| Lang::from_code(l))
        .unwrap_or_else(|| Lang::negotiate(None, accept_language(&headers)));
    let Some(req) = p.get("request") else {
        return error_page(&app, StatusCode::BAD_REQUEST, lang, Msg::InvalidRequest);
    };
    let key = key_of(req);
    let now = app.now();
    let pend = match app.lock().mem.pending.get(&key) {
        Some(x) if x.expires_at > now => x.clone(),
        _ => return error_page(&app, StatusCode::BAD_REQUEST, lang, Msg::Expired),
    };
    // A request awaiting consent takes only the consent answer (or a language change).
    if pend.consent_sid.is_some() {
        return match p.get("consent").map(String::as_str) {
            Some(a @ ("allow" | "deny")) => {
                consent_answer(&app, &headers, lang, &key, &pend, a == "allow", now)
            }
            None if p.len() <= 2 && p.contains_key("lang") => {
                let g = app.lock();
                let user = session_of(&g.mem, &headers)
                    .filter(|(_, s)| pend.consent_sid.as_deref() == Some(s.sid.as_str()))
                    .and_then(|(_, s)| model_user(&g.mem, s.user_id));
                let identity = user.map(|u| account_identity(&g.mem, u.id));
                drop(g);
                match identity {
                    Some((login, identity)) => {
                        consent_page(&app, lang, req, &pend, &login, &identity)
                    }
                    None => error_page(&app, StatusCode::BAD_REQUEST, lang, Msg::Expired),
                }
            }
            _ => error_page(&app, StatusCode::BAD_REQUEST, lang, Msg::InvalidRequest),
        };
    }
    if p.contains_key("consent") {
        return error_page(&app, StatusCode::BAD_REQUEST, lang, Msg::InvalidRequest);
    }
    // After the password, only the second step (or a language change).
    if let Some(uid) = pend.second_factor_for {
        return match p.get("otp") {
            Some(code) => second_factor(&app, &headers, lang, req, &key, uid, code, now),
            None if p.len() <= 2 && p.contains_key("lang") => {
                Html(ui::second_factor(lang, req, false, &app.0.cfg.branding)).into_response()
            }
            None => error_page(&app, StatusCode::BAD_REQUEST, lang, Msg::InvalidRequest),
        };
    }
    if p.contains_key("credential") {
        return passkey_sign_in(&app, &headers, lang, req, &key, &pend, &p, now);
    }
    if let Some(name) = p.get("provider") {
        if p.len() > 3 {
            return error_page(&app, StatusCode::BAD_REQUEST, lang, Msg::InvalidRequest);
        }
        let Some(prov) = provider_named(&app, name) else {
            return error_page(&app, StatusCode::BAD_REQUEST, lang, Msg::InvalidRequest);
        };
        let purpose = UpstreamPurpose::SignIn {
            request_key: key,
            lang: lang.code().to_owned(),
        };
        return upstream_start(&app, prov, purpose, req, lang).await;
    }
    let (Some(login), Some(pw)) = (p.get("login"), p.get("password")) else {
        // The language switch: the same form again, in the chosen language; nothing else changes.
        if p.contains_key("lang") && !p.contains_key("login") && !p.contains_key("password") {
            return login_form(&app, lang, &pend, req, None);
        }
        return error_page(&app, StatusCode::BAD_REQUEST, lang, Msg::InvalidRequest);
    };

    // Too many failures for this login: no hashing, the person is told to wait.
    if app.0.limits.login_wait(login, now) > 0 {
        bump(&app.0.counters.sign_in_throttled);
        let mut page = login_form(&app, lang, &pend, req, Some(ui::Failed::Throttled(login)));
        *page.status_mut() = StatusCode::TOO_MANY_REQUESTS;
        return page;
    }
    // The slow hash (or the directory) runs without holding the lock; an unknown login
    // costs the same hash.
    let found = app.lock().mem.accounts.get(login.as_str()).cloned();
    // Directories that provision: the account's own, or for an unknown login all of them,
    // in order, the first that knows the password deciding.
    let provs: Vec<&provision::Provision> = match &found {
        Some(c) => app
            .0
            .cfg
            .provision
            .iter()
            .filter(|p| c.directory.as_deref() == Some(p.directory.as_str()))
            .collect(),
        None => app.0.cfg.provision.iter().collect(),
    };
    let mut provisioned = None;
    let ok = if provs.is_empty() {
        let dummy = Cred {
            user_id: 0,
            password_hash: app.0.dummy_hash.clone(),
            email: None,
            email_verified: false,
            directory: None,
        };
        let Some(ok) = password_matches(&app, login, found.as_ref().unwrap_or(&dummy), pw).await
        else {
            // The directory could not tell: not a failed attempt.
            return error_page(
                &app,
                StatusCode::SERVICE_UNAVAILABLE,
                lang,
                Msg::Unavailable,
            );
        };
        ok
    } else {
        let mut unreachable = false;
        for p in provs {
            let Some(d) = app
                .0
                .cfg
                .directories
                .iter()
                .find(|d| d.name() == p.directory)
            else {
                continue;
            };
            match d.verify(login, pw).await {
                Ok(Some(groups)) => {
                    provisioned = Some((p, groups));
                    break;
                }
                Ok(None) => {}
                Err(_) => unreachable = true,
            }
        }
        if provisioned.is_none() && unreachable {
            return error_page(
                &app,
                StatusCode::SERVICE_UNAVAILABLE,
                lang,
                Msg::Unavailable,
            );
        }
        provisioned.is_some()
    };

    let mut tx = app.tx();
    let mut failed = ui::Failed::Password(login);
    let user = match &provisioned {
        // The directory knows the person: its groups decide the account and its roles.
        Some((p, groups)) => match provision::apply(&app, &mut tx, p, login, groups) {
            Ok(uid) => model_user(tx.mem(), uid),
            Err(_) => {
                failed = ui::Failed::NotAllowed;
                None
            }
        },
        // The credentials checked must still be the stored ones (no change in between).
        None => found
            .filter(|c| ok && tx.mem().accounts.get(login.as_str()) == Some(c))
            .and_then(|c| model_user(tx.mem(), c.user_id)),
    };
    if user.is_some() {
        bump(&app.0.counters.sign_in_ok);
        app.0.limits.login_succeeded(login);
    } else if !ok {
        bump(&app.0.counters.sign_in_failed);
        app.0.limits.login_failed(login, now);
    }
    // An account with an authenticator app: its code is the second step.
    if let Some(u) = &user
        && app.0.cfg.totp_key.is_some()
        && tx.mem().totp.contains_key(&u.id)
    {
        tx.apply(Event::PendingSecondFactor {
            key: key.clone(),
            user_id: u.id,
            external: false,
        });
        return tx.finish(
            Html(ui::second_factor(lang, req, false, &app.0.cfg.branding)).into_response(),
        );
    }
    let previous = session_of(tx.mem(), &headers).map(|(k, _)| k);
    let r = authorize_decide(
        &app,
        &mut tx,
        lang,
        Form {
            req,
            key: &key,
            failed,
            previous,
            amr: amr_password(),
        },
        user,
        now,
    );
    tx.finish(r)
}

/// The answer of the consent page. Only the browser session that signed in may give
/// it: the request names that session, and the cookie must be the same.
fn consent_answer(
    app: &App,
    headers: &HeaderMap,
    lang: Lang,
    key: &str,
    pend: &Pending,
    allow: bool,
    now: u64,
) -> Response {
    let mut tx = app.tx();
    // Used once, whatever the answer.
    tx.apply(Event::PendingDrop {
        key: key.to_owned(),
    });
    let live = session_of(tx.mem(), headers)
        .filter(|(_, s)| pend.consent_sid.as_deref() == Some(s.sid.as_str()))
        .and_then(|(_, s)| model_user(tx.mem(), s.user_id).map(|u| (u, s)));
    let Some((user, s)) = live else {
        return tx.finish(error_page(app, StatusCode::BAD_REQUEST, lang, Msg::Expired));
    };
    if !allow {
        let r = redirect_error(
            app,
            &pend.redirect_uri,
            pend.state.as_deref(),
            "access_denied",
        );
        return tx.finish(r);
    }
    tx.apply(Event::GrantSet {
        user_id: user.id,
        client_id: pend.client_id.clone(),
        scopes: requested_scopes(&pend.scope)
            .into_iter()
            .map(str::to_owned)
            .collect(),
        at: now,
    });
    let r = code_response(app, &mut tx, lang, pend, user, &s, now, Ask::Given);
    tx.finish(r)
}

/// Key of the per-account limit on second-factor codes (not a login string: a NUL
/// cannot be typed in a login).
fn otp_limit_key(uid: u64) -> String {
    format!("\0totp {uid}")
}

/// The digest a recovery code is stored as: case, spaces and dashes do not matter.
fn recovery_digest(code: &str) -> String {
    let n: String = code
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    key_of(&n)
}

/// The second step: a current code of the account's authenticator app (each time step
/// once), or one of its recovery codes (each once). Failures count against the request
/// and against the account, whatever request they come from.
#[allow(clippy::too_many_arguments)]
fn second_factor(
    app: &App,
    headers: &HeaderMap,
    lang: Lang,
    req: &str,
    key: &str,
    uid: u64,
    code: &str,
    now: u64,
) -> Response {
    let limit = otp_limit_key(uid);
    let mut tx = app.tx();
    let (Some(k), Some(t)) = (
        app.0.cfg.totp_key.as_ref(),
        tx.mem().totp.get(&uid).cloned(),
    ) else {
        return error_page(app, StatusCode::BAD_REQUEST, lang, Msg::Expired);
    };
    let mut amr = None;
    // After an external provider, the password was not the first factor.
    let first: Vec<String> = match tx.mem().pending.get(key) {
        Some(p) if p.first_factor_external => vec![],
        _ => vec!["pwd".into()],
    };
    if app.0.limits.login_wait(&limit, now) == 0 {
        let secret = URL_SAFE_NO_PAD
            .decode(&t.sealed)
            .ok()
            .and_then(|s| k.open(uid, &s));
        if let Some(step) = secret.and_then(|s| totp::check(&s, code, now, Some(t.last_step))) {
            tx.apply(Event::TotpUsed { user_id: uid, step });
            amr = Some([&first[..], &["otp".into(), "mfa".into()]].concat());
        } else {
            let d = recovery_digest(code);
            if code.len() >= 10 && t.recovery.contains(&d) {
                tx.apply(Event::TotpRecoveryUsed {
                    user_id: uid,
                    digest: d,
                });
                amr = Some([&first[..], &["mfa".into()]].concat());
            }
        }
    }
    let Some(amr) = amr else {
        app.0.limits.login_failed(&limit, now);
        let attempts = tx
            .mem()
            .pending
            .get(key)
            .map_or(MAX_ATTEMPTS, |p| p.attempts);
        if attempts + 1 >= MAX_ATTEMPTS {
            tx.apply(Event::PendingDrop {
                key: key.to_owned(),
            });
            return tx.finish(error_page(app, StatusCode::BAD_REQUEST, lang, Msg::TooMany));
        }
        tx.apply(Event::PendingAttempt {
            key: key.to_owned(),
        });
        let page = (
            StatusCode::UNAUTHORIZED,
            Html(ui::second_factor(lang, req, true, &app.0.cfg.branding)),
        )
            .into_response();
        return tx.finish(page);
    };
    app.0.limits.login_succeeded(&limit);
    let user = model_user(tx.mem(), uid);
    let previous = session_of(tx.mem(), headers).map(|(k, _)| k);
    let r = authorize_decide(
        app,
        &mut tx,
        lang,
        Form {
            req,
            key,
            failed: ui::Failed::Passkey,
            previous,
            amr,
        },
        user,
        now,
    );
    tx.finish(r)
}

/// Sign-in with a passkey (WebAuthn 7.2): the assertion answers the page's challenge,
/// names a registered credential, and its signature verifies with that credential's
/// public key; the counter must grow. A failure counts as a failed attempt.
#[allow(clippy::too_many_arguments)]
fn passkey_sign_in(
    app: &App,
    headers: &HeaderMap,
    lang: Lang,
    req: &str,
    key: &str,
    pend: &Pending,
    p: &HashMap<String, String>,
    now: u64,
) -> Response {
    let field = |k: &str| p.get(k).and_then(|v| URL_SAFE_NO_PAD.decode(v).ok());
    let mut tx = app.tx();
    let verified = (|| {
        let (rp_id, origin) = rp(app)?;
        let challenge = URL_SAFE_NO_PAD
            .decode(pend.passkey_challenge.as_deref()?)
            .ok()?;
        let id = p.get("credential")?;
        let pk = tx.mem().passkeys.get(id)?.clone();
        // The authenticator names the account too; it must be the passkey's.
        if let Some(h) = p.get("user_handle").filter(|h| !h.is_empty())
            && URL_SAFE_NO_PAD.decode(h).ok()? != user_handle(app, pk.user_id)
        {
            return None;
        }
        let k = tokens::ClientKey::from_jwk(&pk.jwk).ok()?;
        let e = tokens::webauthn::Expect {
            rp_id: &rp_id,
            origin: &origin,
            challenge: &challenge,
            user_verification: true,
        };
        let ok = tokens::webauthn::verify_authentication(
            &e,
            &k,
            pk.sign_count,
            &field("client_data")?,
            &field("authenticator_data")?,
            &field("signature")?,
        )
        .ok()?;
        Some((id.clone(), pk, ok.sign_count))
    })();
    let (user, amr) = match verified {
        Some((id, pk, sign_count)) => {
            tx.apply(Event::PasskeyUsed {
                id,
                sign_count,
                at: now,
            });
            (model_user(tx.mem(), pk.user_id), amr_passkey(&pk))
        }
        None => (None, Vec::new()),
    };
    bump(if user.is_some() {
        &app.0.counters.passkey_ok
    } else {
        &app.0.counters.passkey_failed
    });
    let previous = session_of(tx.mem(), headers).map(|(k, _)| k);
    let r = authorize_decide(
        app,
        &mut tx,
        lang,
        Form {
            req,
            key,
            failed: ui::Failed::Passkey,
            previous,
            amr,
        },
        user,
        now,
    );
    tx.finish(r)
}

/// The submitted sign-in form.
struct Form<'a> {
    req: &'a str,
    key: &'a str,
    /// What to show if the attempt fails.
    failed: ui::Failed<'a>,
    /// The browser's current session, replaced by the new one (no session fixation).
    previous: Option<String>,
    /// How the person authenticated, if the attempt succeeds.
    amr: Vec<String>,
}

fn authorize_decide(
    app: &App,
    tx: &mut Tx,
    lang: Lang,
    f: Form<'_>,
    user: Option<User>,
    now: u64,
) -> Response {
    let Form {
        req,
        key,
        failed,
        previous,
        amr,
    } = f;
    let Some(pend) = tx
        .mem()
        .pending
        .get(key)
        .filter(|x| x.expires_at > now)
        .cloned()
    else {
        return error_page(app, StatusCode::BAD_REQUEST, lang, Msg::Expired);
    };
    let Some(user) = user else {
        if pend.attempts + 1 >= MAX_ATTEMPTS {
            tx.apply(Event::PendingDrop {
                key: key.to_owned(),
            });
            return error_page(app, StatusCode::BAD_REQUEST, lang, Msg::TooMany);
        }
        tx.apply(Event::PendingAttempt {
            key: key.to_owned(),
        });
        let mut page = login_form(app, lang, &pend, req, Some(failed));
        *page.status_mut() = StatusCode::UNAUTHORIZED;
        return page;
    };
    tx.apply(Event::PendingDrop {
        key: key.to_owned(),
    });
    let Some(num) = pending_num(app, tx.mem(), &pend) else {
        return error_page(app, StatusCode::BAD_REQUEST, lang, Msg::UnknownApp);
    };
    // The model decides: deleted account, application not enabled for the organization.
    if !login_allowed(&tx.mem().model, &user, num) {
        if pend.saml.is_some() {
            return error_page(app, StatusCode::FORBIDDEN, lang, Msg::Denied);
        }
        return redirect_error(
            app,
            &pend.redirect_uri,
            pend.state.as_deref(),
            "access_denied",
        );
    }
    // A new session for this browser.
    let (Ok(cookie), Ok(sid)) = (random_token(), random_token()) else {
        return error_page(
            app,
            StatusCode::INTERNAL_SERVER_ERROR,
            lang,
            Msg::Unavailable,
        );
    };
    if let Some(old) = previous {
        tx.apply(Event::SessionEnd { key: old });
    }
    let s = Session {
        user_id: user.id,
        sid,
        auth_time: now,
        expires_at: now + app.0.cfg.session_ttl,
        amr,
    };
    tx.apply(Event::SessionNew {
        key: key_of(&cookie),
        s: s.clone(),
    });
    let mut r = code_response(app, tx, lang, &pend, user, &s, now, Ask::Page);
    set_session_cookie(&mut r, &cookie, app.0.cfg.session_ttl);
    r
}

/// Whether the consent page may be shown.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ask {
    /// It may (an interactive request).
    Page,
    /// It may not (`prompt=none`): `consent_required` instead.
    NoPage,
    /// The person just allowed the request.
    Given,
}

/// Redirect to the application with a new code for `user`, whose session is `s`.
#[allow(clippy::too_many_arguments)]
fn code_response(
    app: &App,
    tx: &mut Tx,
    lang: Lang,
    pend: &Pending,
    user: User,
    s: &Session,
    now: u64,
    consent: Ask,
) -> Response {
    if let Some(sp) = &pend.saml {
        return saml_respond(app, tx, lang, pend, sp, user, s, now);
    }
    let Some(client) = client_in(tx.mem(), &pend.client_id) else {
        return error_page(app, StatusCode::BAD_REQUEST, lang, Msg::UnknownApp);
    };
    if !login_allowed(&tx.mem().model, &user, client.num) {
        return redirect_error(
            app,
            &pend.redirect_uri,
            pend.state.as_deref(),
            "access_denied",
        );
    }
    // A third-party application needs the person's consent to the scopes it asks.
    if client.consent && consent != Ask::Given {
        let granted = tx
            .mem()
            .grants
            .get(&journal::grant_key(user.id, &client.client_id))
            .is_some_and(|g| {
                requested_scopes(&pend.scope)
                    .iter()
                    .all(|w| g.scopes.iter().any(|h| h == w))
            });
        if pend.force_consent || !granted {
            if consent == Ask::NoPage {
                return redirect_error(
                    app,
                    &pend.redirect_uri,
                    pend.state.as_deref(),
                    "consent_required",
                );
            }
            let Ok(id) = random_token() else {
                return error_page(
                    app,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    lang,
                    Msg::Unavailable,
                );
            };
            let p = Pending {
                consent_sid: Some(s.sid.clone()),
                expires_at: now + PENDING_TTL,
                attempts: 0,
                passkey_challenge: None,
                ..pend.clone()
            };
            let (login, identity) = account_identity(tx.mem(), user.id);
            let page = consent_page(app, lang, &id, &p, &login, &identity);
            tx.apply(Event::PendingNew {
                key: key_of(&id),
                p,
            });
            return page;
        }
    }
    let Ok((code, ckey, grant)) = oidc_core::prepare(
        &client.client_id,
        user.id,
        &pend.redirect_uri,
        pend.challenge.as_deref().map(|c| (c, "S256")),
        now,
    ) else {
        return error_page(
            app,
            StatusCode::INTERNAL_SERVER_ERROR,
            lang,
            Msg::Unavailable,
        );
    };
    tx.apply(Event::CodeIssued {
        key: ckey,
        grant,
        meta: CodeMeta {
            nonce: pend.nonce.clone(),
            scope: pend.scope.clone(),
            auth_time: Some(s.auth_time),
            sid: Some(s.sid.clone()),
            amr: s.amr.clone(),
        },
    });
    let mut q = vec![("code", code.as_str()), ("iss", app.issuer())];
    if let Some(s) = pend.state.as_deref() {
        q.push(("state", s));
    }
    Redirect::to(&with_query(&pend.redirect_uri, &q)).into_response()
}

// ---------------------------------------------------------------- sessions, /logout

/// The session cookie: `__Host-` (secure, whole site, no domain), out of reach of
/// scripts, not sent on cross-site requests other than top-level navigation.
const SESSION_COOKIE: &str = "__Host-akwaba-session";

/// The live session named by the request's cookie, with its key.
fn session_of(m: &Mem, headers: &HeaderMap) -> Option<(String, Session)> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|h| h.to_str().ok())
        .flat_map(|h| h.split(';'))
        .filter_map(|c| c.trim().split_once('='))
        .filter(|(n, _)| *n == SESSION_COOKIE)
        .find_map(|(_, v)| {
            let k = key_of(v);
            m.sessions.get(&k).map(|s| (k, s.clone()))
        })
}

fn set_session_cookie(r: &mut Response, value: &str, max_age: u64) {
    let v = format!(
        "{SESSION_COOKIE}={value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={max_age}"
    );
    if let Ok(v) = HeaderValue::from_str(&v) {
        r.headers_mut().append(header::SET_COOKIE, v);
    }
}

fn clear_session_cookie(r: &mut Response) {
    set_session_cookie(r, "", 0);
}

/// RP-Initiated Logout 1.0. With a valid `id_token_hint` (expired or not), the session
/// it names is ended at once; without one, the person confirms on a page (a cross-site
/// request cannot end a session unasked). `post_logout_redirect_uri` must be registered
/// for the client named by the hint or by `client_id`.
async fn logout_get(State(app): State<App>, headers: HeaderMap, RawQuery(q): RawQuery) -> Response {
    let p = params(q.unwrap_or_default().as_bytes()).unwrap_or_default();
    logout(&app, &headers, &p, false)
}

async fn logout_post(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let p = params(&body).unwrap_or_default();
    let confirmed = p.get("confirm").map(String::as_str) == Some("1");
    logout(&app, &headers, &p, confirmed)
}

fn logout(
    app: &App,
    headers: &HeaderMap,
    p: &HashMap<String, String>,
    confirmed: bool,
) -> Response {
    let lang = p
        .get("lang")
        .and_then(|l| Lang::from_code(l))
        .unwrap_or_else(|| {
            Lang::negotiate(
                p.get("ui_locales").map(String::as_str),
                accept_language(headers),
            )
        });
    let bad = |m| error_page(app, StatusCode::BAD_REQUEST, lang, m);
    let hint = match p.get("id_token_hint") {
        None => None,
        Some(t) => match app.0.keys.verify_hint::<IdClaims>(t, app.issuer()) {
            Ok(c) if app.client(&c.aud).is_some() => Some(c),
            _ => return bad(Msg::InvalidRequest),
        },
    };
    let client_id = match (hint.as_ref().map(|h| h.aud.as_str()), p.get("client_id")) {
        (Some(a), Some(c)) if a != c => return bad(Msg::InvalidRequest),
        (Some(a), _) => Some(a.to_owned()),
        (None, c) => c.cloned(),
    };
    let back = match p.get("post_logout_redirect_uri") {
        None => None,
        Some(u) => match client_id.as_deref().and_then(|c| app.client(c)) {
            Some(c) if c.post_logout_redirect_uris.iter().any(|r| r == u) => Some(u.clone()),
            _ => return bad(Msg::BadRedirect),
        },
    };
    let mut tx = app.tx();
    let current = session_of(tx.mem(), headers);
    // A hint for another account than the session's does not end it without asking.
    let proven = hint.as_ref().is_some_and(|h| {
        current
            .as_ref()
            .is_none_or(|(_, s)| h.sub == s.user_id.to_string())
    });
    if !proven && !confirmed {
        let mut hidden: Vec<(&str, &str)> = Vec::new();
        for k in ["client_id", "post_logout_redirect_uri", "state"] {
            if let Some(v) = p.get(k) {
                hidden.push((k, v.as_str()));
            }
        }
        if let Some(c) = client_id
            .as_deref()
            .filter(|_| !p.contains_key("client_id"))
        {
            hidden.push(("client_id", c));
        }
        return tx
            .finish(Html(ui::signout_confirm(lang, &hidden, &app.0.cfg.branding)).into_response());
    }
    if let Some((key, _)) = current {
        tx.apply(Event::SessionEnd { key });
    }
    let mut r = match back {
        Some(u) => {
            let mut q = Vec::new();
            if let Some(s) = p.get("state") {
                q.push(("state", s.as_str()));
            }
            Redirect::to(&with_query(&u, &q)).into_response()
        }
        None => Html(ui::signed_out(lang, &app.0.cfg.branding)).into_response(),
    };
    clear_session_cookie(&mut r);
    tx.finish(r)
}

/// The application of a pending sign-in: an OpenID Connect client, or a SAML service
/// provider.
fn pending_num(app: &App, m: &Mem, pend: &Pending) -> Option<ClientId> {
    match &pend.saml {
        Some(_) => app.0.cfg.saml.as_ref()?.sp(&pend.client_id).map(|s| s.num),
        None => client_in(m, &pend.client_id).map(|c| c.num),
    }
}

// ---------------------------------------------------------------- SAML

/// `GET /saml/metadata`: the identity provider's metadata (its entity ID is this address).
async fn saml_metadata(State(app): State<App>) -> Response {
    let Some(idp) = app.0.cfg.saml.as_ref() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let iss = app.issuer();
    let xml = saml::metadata(
        &format!("{iss}/saml/metadata"),
        &format!("{iss}/saml/sso"),
        &idp.certificate,
    );
    (
        [(header::CONTENT_TYPE, "application/samlmetadata+xml")],
        xml,
    )
        .into_response()
}

async fn saml_sso_get(
    State(app): State<App>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    let p = params(q.unwrap_or_default().as_bytes()).unwrap_or_default();
    saml_sso(&app, &headers, &p, true)
}

async fn saml_sso_post(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let p = params(&body).unwrap_or_default();
    saml_sso(&app, &headers, &p, false)
}

/// An `AuthnRequest` (HTTP-Redirect: `redirect`, else HTTP-POST): from a service
/// provider of the configuration, answered at its registered address only.
fn saml_sso(
    app: &App,
    headers: &HeaderMap,
    p: &HashMap<String, String>,
    redirect: bool,
) -> Response {
    let lang = Lang::negotiate(None, accept_language(headers));
    let bad = |m| error_page(app, StatusCode::BAD_REQUEST, lang, m);
    let Some(idp) = app.0.cfg.saml.as_ref() else {
        return error_page(app, StatusCode::NOT_FOUND, lang, Msg::InvalidRequest);
    };
    let Some(raw) = p.get("SAMLRequest") else {
        return bad(Msg::InvalidRequest);
    };
    let parsed = if redirect {
        saml::parse_redirect(raw)
    } else {
        saml::parse_post(raw)
    };
    let Ok(req) = parsed else {
        return bad(Msg::InvalidRequest);
    };
    let Some(sp) = idp.sp(&req.issuer) else {
        return bad(Msg::UnknownApp);
    };
    if req.acs.as_deref().is_some_and(|a| a != sp.acs_url) {
        return bad(Msg::BadRedirect);
    }
    let relay = p.get("RelayState").filter(|r| r.len() <= 1024).cloned();
    let (Ok(id), now) = (random_token(), app.now()) else {
        return error_page(
            app,
            StatusCode::INTERNAL_SERVER_ERROR,
            lang,
            Msg::Unavailable,
        );
    };
    let mut pk = [0u8; 32];
    if getrandom::fill(&mut pk).is_err() {
        return error_page(
            app,
            StatusCode::INTERNAL_SERVER_ERROR,
            lang,
            Msg::Unavailable,
        );
    }
    let mut tx = app.tx();
    tx.apply(Event::Purge { now });
    let pend = Pending {
        client_id: sp.entity_id.clone(),
        redirect_uri: sp.acs_url.clone(),
        state: None,
        nonce: None,
        challenge: None,
        scope: "openid".into(),
        expires_at: now + PENDING_TTL,
        attempts: 0,
        passkey_challenge: Some(URL_SAFE_NO_PAD.encode(pk)),
        force_consent: false,
        consent_sid: None,
        second_factor_for: None,
        first_factor_external: false,
        saml: Some(journal::SamlPending {
            request_id: req.id,
            relay_state: relay,
        }),
    };
    // Single sign-on, unless the provider asks for a new sign-in (`ForceAuthn`).
    let live = session_of(tx.mem(), headers)
        .and_then(|(_, s)| model_user(tx.mem(), s.user_id).map(|u| (u, s)));
    if let Some((user, s)) = live.filter(|_| !req.force_authn) {
        let r = code_response(app, &mut tx, lang, &pend, user, &s, now, Ask::Page);
        return tx.finish(r);
    }
    if req.is_passive {
        return tx.finish(bad(Msg::Expired));
    }
    let page = login_form(app, lang, &pend, &id, None);
    tx.apply(Event::PendingNew {
        key: key_of(&id),
        p: pend,
    });
    tx.finish(page)
}

/// The signed response for `user`, posted to the provider's registered address.
#[allow(clippy::too_many_arguments)]
fn saml_respond(
    app: &App,
    tx: &mut Tx,
    lang: Lang,
    pend: &Pending,
    sp_req: &journal::SamlPending,
    user: User,
    s: &Session,
    now: u64,
) -> Response {
    let Some((idp, sp)) = app
        .0
        .cfg
        .saml
        .as_ref()
        .and_then(|i| i.sp(&pend.client_id).map(|sp| (i, sp)))
    else {
        return error_page(app, StatusCode::BAD_REQUEST, lang, Msg::UnknownApp);
    };
    // The model decides, as for any sign-in.
    if !login_allowed(&tx.mem().model, &user, sp.num) {
        return error_page(app, StatusCode::FORBIDDEN, lang, Msg::Denied);
    }
    let email = tx
        .mem()
        .accounts
        .values()
        .find(|c| c.user_id == user.id && c.email_verified)
        .and_then(|c| c.email.clone());
    let name_id = match sp.name_id {
        saml::NameId::Persistent => user.id.to_string(),
        saml::NameId::Email => match &email {
            Some(e) => e.clone(),
            None => return error_page(app, StatusCode::FORBIDDEN, lang, Msg::Denied),
        },
    };
    let entity = format!("{}/saml/metadata", app.issuer());
    let a = saml::Assertion {
        idp: &entity,
        sp,
        in_response_to: &sp_req.request_id,
        name_id: &name_id,
        email: email.as_deref(),
        session: &s.sid,
        auth_time: s.auth_time,
        now,
    };
    let Ok(xml) = saml::response(&app.0.keys, &idp.certificate, &a) else {
        return error_page(
            app,
            StatusCode::INTERNAL_SERVER_ERROR,
            lang,
            Msg::Unavailable,
        );
    };
    let page = saml::post_page(
        &sp.acs_url,
        &STANDARD.encode(xml),
        sp_req.relay_state.as_deref(),
        app.0.cfg.branding.txt(lang).saml_continue,
    );
    with_form_csp_targets(
        Html(page).into_response(),
        &saml::post_script_src(),
        &form_target(&sp.acs_url),
    )
}

fn login_allowed(model: &authz::State, u: &User, c: ClientId) -> bool {
    let fresh = model.tokens.iter().map(|t| t.id).max().map_or(0, |m| m + 1);
    authz::authorize(
        &deny_all,
        model,
        u,
        &Action::Login {
            client: c,
            token_id: fresh,
        },
    )
}

/// Sign-in requires no administrative permission; the policy is never consulted.
fn deny_all(_: u64, _: authz::Perm) -> bool {
    false
}

// ---------------------------------------------------------------- /token

fn oauth_error(status: StatusCode, error: &str) -> Response {
    let mut r = (status, Json(json!({ "error": error }))).into_response();
    if status == StatusCode::UNAUTHORIZED {
        r.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"token\""),
        );
    }
    r
}

const JWT_BEARER: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/// Client authentication (RFC 6749, 2.3), one method per request: `private_key_jwt`
/// (RFC 7523) for clients registered with keys, `client_secret_basic` for clients with
/// a secret (or `client_secret_post` for those allowed it), `client_id` alone for public
/// clients. A used assertion is recorded in `tx`
/// and refused afterwards.
fn authenticate_client(
    app: &App,
    tx: &mut Tx,
    headers: &HeaderMap,
    p: &HashMap<String, String>,
) -> Result<Client, Response> {
    let bad = || oauth_error(StatusCode::UNAUTHORIZED, "invalid_client");
    if let Some(secret) = p.get("client_secret") {
        // `client_secret_post`, only for an application allowed it, and alone.
        if headers.contains_key(header::AUTHORIZATION)
            || p.contains_key("client_assertion")
            || p.contains_key("client_assertion_type")
        {
            return Err(bad());
        }
        let c = p
            .get("client_id")
            .and_then(|id| client_in(tx.mem(), id))
            .ok_or_else(bad)?;
        let expected = c.secret_sha256.filter(|_| c.secret_post).ok_or_else(bad)?;
        return if bool::from(sha256(secret).ct_eq(&expected)) {
            Ok(c)
        } else {
            Err(bad())
        };
    }
    if p.contains_key("client_assertion") || p.contains_key("client_assertion_type") {
        if headers.contains_key(header::AUTHORIZATION)
            || p.get("client_assertion_type").map(String::as_str) != Some(JWT_BEARER)
        {
            return Err(bad());
        }
        let jwt = p.get("client_assertion").ok_or_else(bad)?;
        // The client is named by the assertion; a `client_id` parameter must agree.
        let iss = unverified_iss(jwt).ok_or_else(bad)?;
        if p.get("client_id").is_some_and(|c| *c != iss) {
            return Err(bad());
        }
        let c = client_in(tx.mem(), &iss).ok_or_else(bad)?;
        if c.keys.is_empty() {
            return Err(bad());
        }
        let a =
            tokens::verify_client_assertion(jwt, &c.keys, &c.client_id, app.issuer(), app.now())
                .map_err(|_| bad())?;
        let key = key_of(&format!("{}\n{}", c.client_id, a.jti));
        if tx.mem().assertions.contains_key(&key) {
            return Err(bad());
        }
        tx.apply(Event::AssertionUsed { key, exp: a.exp });
        return Ok(c);
    }
    if let Some(h) = headers.get(header::AUTHORIZATION) {
        let h = h.to_str().map_err(|_| bad())?;
        let b64 = h.strip_prefix("Basic ").ok_or_else(bad)?;
        let raw = STANDARD.decode(b64.trim()).map_err(|_| bad())?;
        let raw = String::from_utf8(raw).map_err(|_| bad())?;
        let (id, secret) = raw.split_once(':').ok_or_else(bad)?;
        let dec = |s: &str| {
            form_urlencoded::parse(format!("v={s}").as_bytes())
                .next()
                .map(|(_, v)| v.into_owned())
        };
        let (id, secret) = (dec(id).ok_or_else(bad)?, dec(secret).ok_or_else(bad)?);
        if p.get("client_id").is_some_and(|c| *c != id) {
            return Err(bad());
        }
        let c = client_in(tx.mem(), &id).ok_or_else(bad)?;
        let expected = c.secret_sha256.ok_or_else(bad)?;
        if bool::from(sha256(&secret).ct_eq(&expected)) {
            Ok(c)
        } else {
            Err(bad())
        }
    } else {
        let c = p
            .get("client_id")
            .and_then(|id| client_in(tx.mem(), id))
            .ok_or_else(bad)?;
        if c.secret_sha256.is_some() || !c.keys.is_empty() {
            Err(bad())
        } else {
            Ok(c)
        }
    }
}

/// The `iss` of a JWT, read before its signature is checked only to find which client's
/// keys must check it.
fn unverified_iss(jwt: &str) -> Option<String> {
    let payload = jwt.split('.').nth(1)?;
    let v: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()?;
    v.get("iss")?.as_str().map(str::to_owned)
}

async fn token(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(p) = params(&body) else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let mut tx = app.tx();
    tx.apply(Event::Purge { now: app.now() });
    let client = match authenticate_client(&app, &mut tx, &headers, &p) {
        Ok(c) => c.clone(),
        Err(r) => return tx.finish(r),
    };
    let Ok(jkt) = dpop_proof(&app, &mut tx, &headers, "POST", "/token", None) else {
        return tx.finish(oauth_error(StatusCode::BAD_REQUEST, "invalid_dpop_proof"));
    };
    let r = match p.get("grant_type").map(String::as_str) {
        Some("authorization_code") => token_code(&app, &mut tx, &client, &p, jkt),
        Some("refresh_token") => token_refresh(&app, &mut tx, &client, &p, jkt),
        Some(TOKEN_EXCHANGE) => token_exchange(&app, &mut tx, &client, &p, jkt),
        _ => oauth_error(StatusCode::BAD_REQUEST, "unsupported_grant_type"),
    };
    tx.finish(r)
}

/// The DPoP proof sent with a request, if any (a single `DPoP` header): the thumbprint
/// of its key, its `jti` recorded in `tx` and refused afterwards.
fn dpop_proof(
    app: &App,
    tx: &mut Tx,
    headers: &HeaderMap,
    method: &str,
    path: &str,
    access_token: Option<&str>,
) -> Result<Option<String>, ()> {
    let mut all = headers.get_all("dpop").iter();
    let Some(h) = all.next() else {
        return Ok(None);
    };
    if all.next().is_some() {
        return Err(());
    }
    let proof = h.to_str().map_err(|_| ())?;
    let uri = format!("{}{path}", app.issuer());
    let p =
        tokens::verify_dpop_proof(proof, method, &uri, access_token, app.now()).map_err(|_| ())?;
    let key = key_of(&format!("dpop\n{}\n{}", p.jkt, p.jti));
    if tx.mem().assertions.contains_key(&key) {
        return Err(());
    }
    tx.apply(Event::AssertionUsed {
        key,
        exp: p.iat + tokens::DPOP_WINDOW,
    });
    Ok(Some(p.jkt))
}

/// A public client: no secret and no keys, so only DPoP can tie its refresh token to it.
fn is_public(c: &Client) -> bool {
    c.secret_sha256.is_none() && c.keys.is_empty()
}

struct Signed {
    bound: bool,
    access: String,
    id_token: Option<String>,
    refresh: String,
    token_id: u64,
    family: String,
}

/// Sign in `account` to `client` through the model, then sign the tokens; with a DPoP
/// key, the access token is bound to it, and so is a public client's refresh token.
#[allow(clippy::too_many_arguments)]
fn issue(
    app: &App,
    tx: &mut Tx,
    user: &User,
    client: &Client,
    scope: &str,
    // `Some(meta)`: also issue an ID token (code exchange), `None`: refresh.
    id_token: Option<&CodeMeta>,
    family: Option<String>,
    jkt: Option<String>,
) -> Result<Signed, Response> {
    let now = app.now();
    let invalid = || oauth_error(StatusCode::BAD_REQUEST, "invalid_grant");
    let server = || oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error");
    let mut tid = random_u64().map_err(|_| server())?;
    while tx.mem().model.tokens.iter().any(|t| t.id == tid) {
        tid = random_u64().map_err(|_| server())?;
    }
    let act = Action::Login {
        client: client.num,
        token_id: tid,
    };
    if !authz::authorize(&deny_all, &tx.mem().model, user, &act) {
        return Err(invalid());
    }
    tx.apply(Event::Model { actor: *user, act });
    let ranks = tx
        .mem()
        .model
        .tokens
        .first()
        .filter(|t| t.id == tid)
        .map(|t| t.ranks.clone())
        .ok_or_else(server)?;
    let cfg = &app.0.cfg;
    let iss = app.issuer().to_owned();
    let sub = user.id.to_string();
    let access = AccessClaims {
        iss: iss.clone(),
        sub: sub.clone(),
        aud: client.client_id.clone(),
        exp: now + cfg.access_ttl,
        iat: now,
        jti: tid.to_string(),
        ranks,
        scope: scope.to_owned(),
        cnf: jkt.clone().map(|jkt| tokens::Cnf { jkt }),
        act: None,
    };
    let access = app.0.keys.sign(&access).map_err(|_| server())?;
    let id_token = match id_token {
        Some(meta) => {
            let c = IdClaims {
                iss,
                sub,
                aud: client.client_id.clone(),
                exp: now + cfg.id_ttl,
                iat: now,
                nonce: meta.nonce.clone(),
                auth_time: meta.auth_time,
                sid: meta.sid.clone(),
                amr: meta.amr.clone(),
            };
            let signed = match client.id_token_alg {
                Some(alg) => app.0.keys.sign_with(alg, &c),
                None => app.0.keys.sign(&c),
            };
            Some(signed.map_err(|_| server())?)
        }
        None => None,
    };
    let refresh = random_token().map_err(|_| server())?;
    let family = match family {
        Some(f) => f,
        None => random_token().map_err(|_| server())?,
    };
    tx.apply(Event::TokenExp {
        id: tid,
        exp: now + cfg.access_ttl,
    });
    tx.apply(Event::RefreshNew {
        key: key_of(&refresh),
        r: Refresh {
            family: family.clone(),
            user_id: user.id,
            client_id: client.client_id.clone(),
            token_id: tid,
            scope: scope.to_owned(),
            expires_at: now + cfg.refresh_ttl,
            used: false,
            jkt: jkt.clone().filter(|_| is_public(client)),
        },
    });
    Ok(Signed {
        bound: jkt.is_some(),
        access,
        id_token,
        refresh,
        token_id: tid,
        family,
    })
}

fn token_response(app: &App, i: Signed, scope: &str) -> Response {
    let mut v = json!({
        "access_token": i.access,
        "token_type": if i.bound { "DPoP" } else { "Bearer" },
        "expires_in": app.0.cfg.access_ttl,
        "refresh_token": i.refresh,
        "scope": scope,
    });
    if let Some(id) = i.id_token {
        v["id_token"] = Value::String(id);
    }
    Json(v).into_response()
}

fn token_code(
    app: &App,
    tx: &mut Tx,
    client: &Client,
    p: &HashMap<String, String>,
    jkt: Option<String>,
) -> Response {
    let invalid = || oauth_error(StatusCode::BAD_REQUEST, "invalid_grant");
    let (Some(code), Some(ru)) = (p.get("code"), p.get("redirect_uri")) else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    // Absent only for a code issued without PKCE; `redeem` holds the two together.
    let verifier = p.get("code_verifier").map(String::as_str);
    let now = app.now();
    let key = oidc_core::code_key(code);
    // Decide on a copy, then record the change the decision makes (`spend`).
    let mut codes = tx.mem().codes.clone();
    let outcome = codes.redeem(code, &client.client_id, ru, verifier, now);
    let grant = match outcome {
        Ok(gr) => gr,
        Err(RedeemError::Replay { .. }) => {
            // RFC 9700, 4.5: revoke what the first redemption issued.
            tx.apply(Event::RevokeCode { key });
            return invalid();
        }
        Err(RedeemError::UnknownCode) => return invalid(),
        Err(_) => {
            tx.apply(Event::CodeSpent { key });
            return invalid();
        }
    };
    let meta = tx.mem().code_meta.get(&key).cloned().unwrap_or(CodeMeta {
        nonce: None,
        scope: "openid".into(),
        auth_time: None,
        sid: None,
        amr: Vec::new(),
    });
    tx.apply(Event::CodeSpent { key: key.clone() });
    let Some(user) = model_user(tx.mem(), grant.user_id) else {
        return invalid();
    };
    match issue(app, tx, &user, client, &meta.scope, Some(&meta), None, jkt) {
        Ok(i) => {
            tx.apply(Event::CodeTokens {
                key,
                issued: Issued {
                    ids: vec![i.token_id],
                    families: vec![i.family.clone()],
                },
            });
            token_response(app, i, &meta.scope)
        }
        Err(r) => r,
    }
}

fn token_refresh(
    app: &App,
    tx: &mut Tx,
    client: &Client,
    p: &HashMap<String, String>,
    jkt: Option<String>,
) -> Response {
    let invalid = || oauth_error(StatusCode::BAD_REQUEST, "invalid_grant");
    let Some(rt) = p.get("refresh_token") else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let key = key_of(rt);
    let Some(r) = tx.mem().refresh.get(&key).cloned() else {
        return invalid();
    };
    if r.client_id != client.client_id {
        return invalid();
    }
    // A bound refresh token is refused, untouched, without a proof of its key.
    if r.jkt.is_some() && r.jkt != jkt {
        return invalid();
    }
    if r.used {
        // A spent refresh token presented again: someone holds a copy. Revoke the family.
        tx.apply(Event::RevokeFamily { family: r.family });
        return invalid();
    }
    tx.apply(Event::RefreshUsed { key });
    tx.apply(Event::DropToken { id: r.token_id });
    let Some(user) = model_user(tx.mem(), r.user_id) else {
        tx.apply(Event::RevokeFamily { family: r.family });
        return invalid();
    };
    match issue(
        app,
        tx,
        &user,
        client,
        &r.scope,
        None,
        Some(r.family.clone()),
        jkt,
    ) {
        Ok(i) => token_response(app, i, &r.scope),
        Err(resp) => {
            tx.apply(Event::RevokeFamily { family: r.family });
            resp
        }
    }
}

const TOKEN_EXCHANGE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";

/// Token exchange (RFC 8693) for delegation: a client that authenticates (not a public
/// one) presents a live access token a user gave it and obtains, for one of the clients
/// listed in its `exchange_to`, an access token of the same user. The new token is
/// issued through the model (`Login` for the target application, so the user must be
/// allowed there and the ranks are the model's), names the chain of clients in `act`,
/// expires no later than the token presented, and has no refresh token. A token bound
/// by DPoP is only exchanged with a proof of its key.
fn token_exchange(
    app: &App,
    tx: &mut Tx,
    client: &Client,
    p: &HashMap<String, String>,
    jkt: Option<String>,
) -> Response {
    let err = |e: &str| oauth_error(StatusCode::BAD_REQUEST, e);
    if is_public(client) {
        return err("unauthorized_client");
    }
    if p.get("subject_token_type").map(String::as_str) != Some(ACCESS_TOKEN_TYPE)
        || p.get("requested_token_type")
            .is_some_and(|t| t != ACCESS_TOKEN_TYPE)
        || p.contains_key("actor_token")
    {
        return err("invalid_request");
    }
    let Some(subject) = p.get("subject_token") else {
        return err("invalid_request");
    };
    if p.contains_key("resource") {
        return err("invalid_target");
    }
    let Some(target) = p
        .get("audience")
        .filter(|a| client.exchange_to.contains(a))
        .and_then(|a| client_in(tx.mem(), a))
    else {
        return err("invalid_target");
    };
    // The token presented: signed by this server for this client, still held by the
    // model, and presented by the holder of its key if it is bound.
    let Ok(c) = app
        .0
        .keys
        .verify::<AccessClaims>(subject, app.issuer(), &client.client_id)
    else {
        return err("invalid_grant");
    };
    let (Ok(stid), Ok(uid)) = (c.jti.parse::<u64>(), c.sub.parse::<u64>()) else {
        return err("invalid_grant");
    };
    let live = tx
        .mem()
        .model
        .tokens
        .iter()
        .any(|t| t.id == stid && t.user == uid);
    if !live
        || c.cnf
            .as_ref()
            .is_some_and(|cnf| jkt.as_ref() != Some(&cnf.jkt))
    {
        return err("invalid_grant");
    }
    let Some(user) = model_user(tx.mem(), uid) else {
        return err("invalid_grant");
    };
    let server = || oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error");
    let Ok(mut tid) = random_u64() else {
        return server();
    };
    while tx.mem().model.tokens.iter().any(|t| t.id == tid) {
        let Ok(t) = random_u64() else { return server() };
        tid = t;
    }
    let act = Action::Login {
        client: target.num,
        token_id: tid,
    };
    if !authz::authorize(&deny_all, &tx.mem().model, &user, &act) {
        return err("invalid_grant");
    }
    tx.apply(Event::Model { actor: user, act });
    let Some(ranks) = tx
        .mem()
        .model
        .tokens
        .first()
        .filter(|t| t.id == tid)
        .map(|t| t.ranks.clone())
    else {
        return server();
    };
    let now = app.now();
    let exp = (now + app.0.cfg.access_ttl).min(c.exp);
    let claims = AccessClaims {
        iss: app.issuer().to_owned(),
        sub: c.sub,
        aud: target.client_id.clone(),
        exp,
        iat: now,
        jti: tid.to_string(),
        ranks,
        // The subject token's scopes, never more.
        scope: c.scope,
        cnf: jkt.clone().map(|jkt| tokens::Cnf { jkt }),
        act: Some(tokens::Act {
            sub: client.client_id.clone(),
            act: c.act.map(Box::new),
        }),
    };
    let Ok(access) = app.0.keys.sign(&claims) else {
        return server();
    };
    tx.apply(Event::TokenExp { id: tid, exp });
    Json(json!({
        "access_token": access,
        "issued_token_type": ACCESS_TOKEN_TYPE,
        "token_type": if jkt.is_some() { "DPoP" } else { "Bearer" },
        "expires_in": exp - now,
    }))
    .into_response()
}

// ---------------------------------------------------------------- /userinfo, /revoke

fn bearer_error(error: &str) -> Response {
    let mut r = (StatusCode::UNAUTHORIZED, Json(json!({ "error": error }))).into_response();
    let v = format!("Bearer error=\"{error}\"");
    if let Ok(v) = HeaderValue::from_str(&v) {
        r.headers_mut().insert(header::WWW_AUTHENTICATE, v);
    }
    r
}

fn dpop_error(error: &str) -> Response {
    let mut r = (StatusCode::UNAUTHORIZED, Json(json!({ "error": error }))).into_response();
    let v = format!("DPoP error=\"{error}\", algs=\"EdDSA ES256\"");
    if let Ok(v) = HeaderValue::from_str(&v) {
        r.headers_mut().insert(header::WWW_AUTHENTICATE, v);
    }
    r
}

/// The live access token presented with a request to `path` (RFC 9449, 7): with the
/// `Bearer` scheme for an unbound token; with the `DPoP` scheme and a proof by the bound
/// key, for this request and this token, for a bound one. Returns the token too.
fn presented_access(
    app: &App,
    headers: &HeaderMap,
    method: &Method,
    path: &str,
) -> Result<(AccessClaims, String), Response> {
    let mut all = headers.get_all(header::AUTHORIZATION).iter();
    let (Some(h), None) = (all.next(), all.next()) else {
        return Err(bearer_error("invalid_request"));
    };
    let (scheme, tok) = h
        .to_str()
        .ok()
        .and_then(|h| h.split_once(' '))
        .ok_or_else(|| bearer_error("invalid_request"))?;
    let tok = tok.trim();
    let c = live_access(app, tok).ok_or_else(|| bearer_error("invalid_token"))?;
    match &c.cnf {
        None if scheme.eq_ignore_ascii_case("Bearer") => Ok((c, tok.to_owned())),
        Some(cnf) if scheme.eq_ignore_ascii_case("DPoP") => {
            let mut tx = app.tx();
            let jkt = dpop_proof(app, &mut tx, headers, method.as_str(), path, Some(tok));
            // Written before deciding: a proof by another key is spent all the same.
            tx.flush()
                .map_err(|_| oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error"))?;
            if !matches!(&jkt, Ok(Some(k)) if *k == cnf.jkt) {
                return Err(dpop_error("invalid_dpop_proof"));
            }
            Ok((c, tok.to_owned()))
        }
        Some(_) => Err(dpop_error("invalid_token")),
        None => Err(bearer_error("invalid_token")),
    }
}

/// Verify an access token issued to any registered client, and check that the model
/// still holds it (not revoked, account not deleted).
fn live_access(app: &App, tok: &str) -> Option<AccessClaims> {
    let g = app.lock();
    // The registry, not the configuration: registered applications count, retired
    // ones no longer do.
    let auds: Vec<&str> = g.mem.apps.keys().map(String::as_str).collect();
    let c: AccessClaims = app.0.keys.verify_for(tok, app.issuer(), &auds).ok()?;
    let tid: u64 = c.jti.parse().ok()?;
    let uid: u64 = c.sub.parse().ok()?;
    g.mem
        .model
        .tokens
        .iter()
        .any(|t| t.id == tid && t.user == uid)
        .then_some(c)
}

async fn userinfo(State(app): State<App>, method: Method, headers: HeaderMap) -> Response {
    let c = match presented_access(&app, &headers, &method, "/userinfo") {
        Ok((c, _)) => c,
        Err(r) => return r,
    };
    let mut v = json!({ "sub": c.sub });
    // Claims beyond `sub` only for the scopes the token was granted.
    if !c.scope.split(' ').any(|s| s == "email") {
        return Json(v).into_response();
    }
    let uid: u64 = c.sub.parse().unwrap_or(u64::MAX);
    let email = app
        .lock()
        .mem
        .accounts
        .values()
        .find(|c| c.user_id == uid)
        .and_then(|c| c.email.clone().map(|e| (e, c.email_verified)));
    if let Some((e, verified)) = email {
        v["email"] = Value::String(e);
        v["email_verified"] = Value::Bool(verified);
    }
    Json(v).into_response()
}

/// RFC 7009: answer 200 whether or not the token was known.
async fn revoke(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(p) = params(&body) else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let mut tx = app.tx();
    let client = match authenticate_client(&app, &mut tx, &headers, &p) {
        Ok(c) => c.clone(),
        Err(r) => return tx.finish(r),
    };
    let Some(tok) = p.get("token") else {
        return tx.finish(oauth_error(StatusCode::BAD_REQUEST, "invalid_request"));
    };
    let access = app
        .0
        .keys
        .verify::<AccessClaims>(tok, app.issuer(), &client.client_id)
        .ok();
    let fam = tx
        .mem()
        .refresh
        .get(&key_of(tok))
        .filter(|r| r.client_id == client.client_id)
        .map(|r| r.family.clone());
    if let Some(family) = fam {
        tx.apply(Event::RevokeFamily { family });
    } else if let Some(id) = access.and_then(|c| c.jti.parse::<u64>().ok()) {
        tx.apply(Event::RevokeToken { id });
    }
    tx.finish(StatusCode::OK.into_response())
}

// ---------------------------------------------------------------- /admin

/// The account acting on the administration API: the bearer token must be a live
/// access token issued to the administration client, and its subject must name exactly
/// one account of the model.
fn admin_actor(
    app: &App,
    headers: &HeaderMap,
    method: &Method,
    path: &str,
) -> Result<User, Response> {
    let admin = app
        .0
        .cfg
        .admin
        .as_ref()
        .ok_or_else(|| StatusCode::NOT_FOUND.into_response())?;
    let (c, _) = presented_access(app, headers, method, path)?;
    if c.aud != admin.client_id {
        return Err(bearer_error("invalid_token"));
    }
    let uid: u64 = c.sub.parse().map_err(|_| bearer_error("invalid_token"))?;
    model_user(&app.lock().mem, uid).ok_or_else(|| bearer_error("invalid_token"))
}

fn is_json(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|h| h.to_str().ok())
        .is_some_and(|v| {
            v.split(';')
                .next()
                .is_some_and(|m| m.trim().eq_ignore_ascii_case("application/json"))
        })
}

fn admin_error(status: StatusCode, error: &str) -> Response {
    (status, Json(json!({ "error": error }))).into_response()
}

fn sees(a: &User, sc: authz::Scope) -> bool {
    match a.scope {
        authz::Scope::Central => true,
        authz::Scope::Org(o) => sc == authz::Scope::Org(o),
    }
}

/// `GET /admin/state`: the part of the model the acting account covers. An operator
/// sees everything; an organization account sees its organization's accounts, enabled
/// applications and their roles. Token contents are never shown, only how many each
/// account holds.
async fn admin_state(State(app): State<App>, method: Method, headers: HeaderMap) -> Response {
    let actor = match admin_actor(&app, &headers, &method, "/admin/state") {
        Ok(a) => a,
        Err(r) => return r,
    };
    let g = app.lock();
    let m = &g.mem.model;
    let users: Vec<&User> = m.users.iter().filter(|v| sees(&actor, v.scope)).collect();
    let ids: Vec<u64> = users.iter().map(|v| v.id).collect();
    let users: Vec<Value> = users
        .iter()
        .map(|v| {
            let login = g.mem.accounts.iter().find(|(_, c)| c.user_id == v.id).map(|(l, _)| l.clone());
            let live = m.tokens.iter().filter(|t| t.user == v.id).count();
            // Sessions by their public identifier only; the cookie secret never leaves.
            let mut sessions: Vec<Value> = g
                .mem
                .sessions
                .values()
                .filter(|s| s.user_id == v.id)
                .map(|s| json!({ "sid": s.sid, "auth_time": s.auth_time, "expires_at": s.expires_at }))
                .collect();
            sessions.sort_by_key(|s| s["auth_time"].as_u64());
            json!({ "id": v.id, "scope": v.scope, "level": v.level, "login": login,
                    "live_tokens": live, "sessions": sessions })
        })
        .collect();
    let org_apps: Vec<_> = m
        .org_apps
        .iter()
        .filter(|(o, _)| sees(&actor, authz::Scope::Org(*o)))
        .collect();
    let app_roles: Vec<_> = m
        .app_roles
        .iter()
        .filter(|(u, _, _)| ids.contains(u))
        .collect();
    // Registered applications: public settings only, never a secret or its digest.
    let mut apps: Vec<Value> = g
        .mem
        .apps
        .iter()
        .map(|(id, a)| {
            let kind = if a.secret_sha256.is_some() {
                "secret"
            } else if a.jwks.is_empty() {
                "public"
            } else {
                "keys"
            };
            json!({ "client_id": id, "num": a.num, "kind": kind,
                    "redirect_uris": a.redirect_uris,
                    "post_logout_redirect_uris": a.post_logout_redirect_uris,
                    "consent": a.consent, "pkce_optional": a.pkce_optional,
                    "secret_post": a.secret_post, "id_token_alg": a.id_token_alg,
                    "exchange_to": a.exchange_to, "jwks": a.jwks })
        })
        .collect();
    apps.sort_by_key(|a| a["num"].as_u64());
    Json(json!({
        "actor": { "id": actor.id, "scope": actor.scope, "level": actor.level },
        "apps": apps,
        "users": users,
        "org_apps": org_apps,
        "app_roles": app_roles,
    }))
    .into_response()
}

/// `POST /admin/actions`: one action of the model, as JSON (for example
/// `{"GrantRole":{"target":4,"client":1,"rank":2}}`). It is applied only if
/// `authz::authorize` accepts it for the acting account; then it is stored before the
/// answer. Sign-in (`Login`) is not an administrative action and is refused.
async fn admin_action(
    State(app): State<App>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let actor = match admin_actor(&app, &headers, &method, "/admin/actions") {
        Ok(a) => a,
        Err(r) => return r,
    };
    let Some(admin) = app.0.cfg.admin.as_ref() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !is_json(&headers) {
        return admin_error(StatusCode::UNSUPPORTED_MEDIA_TYPE, "invalid_request");
    }
    let Ok(act) = serde_json::from_slice::<Action>(&body) else {
        return admin_error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    // Sign-in is not administration; applications and providers carry settings, see
    // `/admin/apps`; an external identity is linked only by the sign-in flow, where the
    // person proves that they control it.
    if matches!(
        act,
        Action::Login { .. }
            | Action::ExternalLogin { .. }
            | Action::RegisterApp { .. }
            | Action::RetireApp { .. }
            | Action::UpdateApp { .. }
            | Action::RegisterProvider { .. }
            | Action::RetireProvider { .. }
            | Action::LinkIdentity { .. }
    ) {
        return admin_error(StatusCode::BAD_REQUEST, "invalid_request");
    }
    let mut tx = app.tx();
    if !authz::authorize(&admin.policy, &tx.mem().model, &actor, &act) {
        return admin_error(StatusCode::FORBIDDEN, "forbidden");
    }
    tx.apply(Event::Model { actor, act });
    let ok = Json(json!({ "applied": true })).into_response();
    if matches!(
        act,
        Action::DeleteUser { .. } | Action::UnlinkIdentity { .. }
    ) {
        tx.finish_erasing(ok)
    } else {
        tx.finish(ok)
    }
}

/// Settings of an application, as given to `/admin/apps`.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AppSettings {
    /// `public` (PKCE alone), `secret` (`client_secret_basic`, the server generates the
    /// secret and shows it once) or `keys` (`private_key_jwt`, with `jwks`).
    kind: String,
    redirect_uris: Vec<String>,
    #[serde(default)]
    post_logout_redirect_uris: Vec<String>,
    #[serde(default)]
    jwks: Vec<Value>,
    #[serde(default)]
    exchange_to: Vec<String>,
    /// On change of a `secret` application: issue a new secret (the old one stops).
    #[serde(default)]
    rotate_secret: bool,
    /// Ask the person's consent (a third-party application).
    #[serde(default)]
    consent: bool,
    /// Let a confidential application leave out PKCE.
    #[serde(default)]
    pkce_optional: bool,
    /// Let a `secret` application send its secret in the form (`client_secret_post`).
    #[serde(default)]
    secret_post: bool,
    /// Algorithm of its ID tokens, one the server has a key for (`RS256`, for instance).
    #[serde(default)]
    id_token_alg: Option<String>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct AppRegistration {
    client_id: String,
    #[serde(flatten)]
    settings: AppSettings,
}

/// The record for `s`, checked; `keep` is the current secret digest, kept unless a new
/// secret is asked for. Returns the record and the new secret if one was generated.
fn app_rec(
    m: &Mem,
    algs: &[tokens::Alg],
    id: &str,
    num: u64,
    s: AppSettings,
    keep: Option<[u8; 32]>,
) -> Result<(AppRec, Option<String>), Response> {
    let bad = |e: &str| admin_error(StatusCode::BAD_REQUEST, e);
    if s.id_token_alg
        .as_deref()
        .is_some_and(|a| tokens::Alg::parse(a).is_none_or(|a| !algs.contains(&a)))
    {
        return Err(bad("invalid_id_token_alg"));
    }
    if s.redirect_uris.is_empty() {
        return Err(bad("invalid_redirect_uri"));
    }
    if s.exchange_to
        .iter()
        .any(|t| t == id || !m.apps.contains_key(t))
    {
        return Err(bad("invalid_exchange_to"));
    }
    let (secret_sha256, secret) = match s.kind.as_str() {
        "public" | "keys" if s.rotate_secret => return Err(bad("invalid_request")),
        "public" => (None, None),
        "keys" if s.jwks.is_empty() => return Err(bad("invalid_jwks")),
        "keys" => (None, None),
        "secret" if keep.is_some() && !s.rotate_secret => (keep, None),
        "secret" => {
            let secret = random_token()
                .map_err(|_| admin_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error"))?;
            (Some(sha256(&secret)), Some(secret))
        }
        _ => return Err(bad("invalid_kind")),
    };
    if s.kind != "keys" && !s.jwks.is_empty() {
        return Err(bad("invalid_jwks"));
    }
    let mut rec = AppRec {
        num,
        redirect_uris: s.redirect_uris,
        secret_sha256,
        jwks: Vec::new(),
        exchange_to: s.exchange_to,
        post_logout_redirect_uris: s.post_logout_redirect_uris,
        consent: s.consent,
        pkce_optional: s.pkce_optional,
        secret_post: s.secret_post,
        id_token_alg: s.id_token_alg,
    };
    // Keys are stored in canonical form, so the record reads back the same.
    for j in &s.jwks {
        let k = tokens::ClientKey::from_jwk(j).map_err(|_| bad("invalid_jwks"))?;
        rec.jwks.push(k.jwk());
    }
    client_of(id, &rec).map_err(|e| {
        bad(if e.contains("address") {
            "invalid_redirect_uri"
        } else {
            "invalid_client_metadata"
        })
    })?;
    Ok((rec, secret))
}

fn app_answer(id: &str, num: u64, secret: Option<String>) -> Response {
    let mut v = json!({ "applied": true, "client_id": id, "num": num });
    if let Some(s) = secret {
        v["client_secret"] = json!(s);
    }
    Json(v).into_response()
}

/// `POST /admin/apps`: register an application. Its number in the model is the next
/// free one; the model decides (`RegisterApp`: operator accounts holding the permission).
async fn admin_app_register(
    State(app): State<App>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let actor = match admin_actor(&app, &headers, &method, "/admin/apps") {
        Ok(a) => a,
        Err(r) => return r,
    };
    let Some(admin) = app.0.cfg.admin.as_ref() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !is_json(&headers) {
        return admin_error(StatusCode::UNSUPPORTED_MEDIA_TYPE, "invalid_request");
    }
    let Ok(r) = serde_json::from_slice::<AppRegistration>(&body) else {
        return admin_error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let mut tx = app.tx();
    let m = tx.mem();
    let num = m
        .model
        .apps
        .iter()
        .chain(m.apps.values().map(|a| &a.num))
        .chain(m.model.org_apps.iter().map(|p| &p.1))
        .chain(m.model.app_roles.iter().map(|x| &x.1))
        .max()
        .map_or(1, |n| n + 1);
    let act = Action::RegisterApp { client: num };
    if !authz::authorize(&admin.policy, &m.model, &actor, &act) {
        return admin_error(StatusCode::FORBIDDEN, "forbidden");
    }
    if m.apps.contains_key(&r.client_id) {
        return admin_error(StatusCode::CONFLICT, "client_id_taken");
    }
    let (rec, secret) = match app_rec(
        m,
        &app.0.keys.id_token_algs(),
        &r.client_id,
        num,
        r.settings,
        None,
    ) {
        Ok(x) => x,
        Err(e) => return e,
    };
    tx.apply(Event::Model { actor, act });
    tx.apply(Event::AppSet {
        client_id: r.client_id.clone(),
        rec,
    });
    tx.finish(app_answer(&r.client_id, num, secret))
}

/// `PUT /admin/apps/{client_id}`: change an application's settings (`UpdateApp`).
async fn admin_app_update(
    State(app): State<App>,
    method: Method,
    headers: HeaderMap,
    axum::extract::Path(id): axum::extract::Path<String>,
    body: Bytes,
) -> Response {
    let path = format!("/admin/apps/{id}");
    let actor = match admin_actor(&app, &headers, &method, &path) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let Some(admin) = app.0.cfg.admin.as_ref() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !is_json(&headers) {
        return admin_error(StatusCode::UNSUPPORTED_MEDIA_TYPE, "invalid_request");
    }
    let Ok(s) = serde_json::from_slice::<AppSettings>(&body) else {
        return admin_error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let mut tx = app.tx();
    let m = tx.mem();
    let Some(cur) = m.apps.get(&id).cloned() else {
        return admin_error(StatusCode::NOT_FOUND, "unknown_client");
    };
    let act = Action::UpdateApp { client: cur.num };
    if !authz::authorize(&admin.policy, &m.model, &actor, &act) {
        return admin_error(StatusCode::FORBIDDEN, "forbidden");
    }
    let (rec, secret) = match app_rec(
        m,
        &app.0.keys.id_token_algs(),
        &id,
        cur.num,
        s,
        cur.secret_sha256,
    ) {
        Ok(x) => x,
        Err(e) => return e,
    };
    tx.apply(Event::Model { actor, act });
    tx.apply(Event::AppSet {
        client_id: id.clone(),
        rec,
    });
    tx.finish(app_answer(&id, cur.num, secret))
}

/// `DELETE /admin/apps/{client_id}`: retire an application (`RetireApp`): its
/// enablements, roles, tokens and refresh tokens go with it. The console's own
/// application cannot be retired, which would lock administration out.
async fn admin_app_retire(
    State(app): State<App>,
    method: Method,
    headers: HeaderMap,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> Response {
    let path = format!("/admin/apps/{id}");
    let actor = match admin_actor(&app, &headers, &method, &path) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let Some(admin) = app.0.cfg.admin.as_ref() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mut tx = app.tx();
    let Some(num) = tx.mem().apps.get(&id).map(|a| a.num) else {
        return admin_error(StatusCode::NOT_FOUND, "unknown_client");
    };
    let act = Action::RetireApp { client: num };
    if !authz::authorize(&admin.policy, &tx.mem().model, &actor, &act) {
        return admin_error(StatusCode::FORBIDDEN, "forbidden");
    }
    if id == admin.client_id {
        return admin_error(StatusCode::CONFLICT, "console_app");
    }
    tx.apply(Event::Model { actor, act });
    tx.apply(Event::AppDrop { client_id: id });
    tx.finish(Json(json!({ "applied": true })).into_response())
}

/// Shortest accepted password, in characters, and longest, in bytes (bounds the
/// hashing work an attacker can ask for).
pub const PASSWORD_MIN_CHARS: usize = 12;
pub const PASSWORD_MAX_BYTES: usize = 1024;

fn password_ok(p: &str) -> bool {
    p.chars().count() >= PASSWORD_MIN_CHARS && p.len() <= PASSWORD_MAX_BYTES
}

fn login_ok(l: &str) -> bool {
    !l.is_empty() && l.len() <= 128 && !l.chars().any(|c| c.is_control() || c.is_whitespace())
}

fn email_ok(e: &str) -> bool {
    e.len() <= 254 && e.contains('@') && !e.chars().any(|c| c.is_control() || c.is_whitespace())
}

async fn hash_off_thread(pw: String) -> Result<String, Response> {
    let server = || admin_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error");
    tokio::task::spawn_blocking(move || hash_password(&pw))
        .await
        .map_err(|_| server())?
        .map_err(|_| server())
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CredRequest {
    login: String,
    user_id: u64,
    /// The new password, or else `directory`.
    #[serde(default)]
    password: Option<String>,
    email: Option<String>,
    /// The directory that will check the password, by name.
    #[serde(default)]
    directory: Option<String>,
}

/// `POST /admin/credentials`: set the login, password and e-mail of an account of the
/// model (creating its credentials or resetting them), and sign it out everywhere.
/// Allowed exactly when the model allows the acting account to revoke the target's
/// tokens: same organization, not more powerful, user-management permission. So an
/// organization administrator can never take over an operator or another
/// organization's account by resetting its password.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct FactorsReset {
    user_id: u64,
}

/// `POST /admin/factors/reset`: remove an account's authenticator app and passkeys (a
/// person who lost both phone and recovery codes). The model decides, as for setting a
/// password: the actor must be allowed to sign the account out.
async fn admin_factors_reset(
    State(app): State<App>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let actor = match admin_actor(&app, &headers, &method, "/admin/factors/reset") {
        Ok(a) => a,
        Err(r) => return r,
    };
    let Some(admin) = app.0.cfg.admin.as_ref() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !is_json(&headers) {
        return admin_error(StatusCode::UNSUPPORTED_MEDIA_TYPE, "invalid_request");
    }
    let Ok(r) = serde_json::from_slice::<FactorsReset>(&body) else {
        return admin_error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let act = Action::RevokeTokens { target: r.user_id };
    let mut tx = app.tx();
    if !authz::authorize(&admin.policy, &tx.mem().model, &actor, &act) {
        return admin_error(StatusCode::FORBIDDEN, "forbidden");
    }
    let keys: Vec<String> = tx
        .mem()
        .passkeys
        .iter()
        .filter(|(_, p)| p.user_id == r.user_id)
        .map(|(k, _)| k.clone())
        .collect();
    let had_totp = tx.mem().totp.contains_key(&r.user_id);
    tx.apply(Event::TotpDrop { user_id: r.user_id });
    for id in &keys {
        tx.apply(Event::PasskeyDrop { id: id.clone() });
    }
    // Signed out too: whoever held the lost factors loses their sessions.
    tx.apply(Event::Model { actor, act });
    tx.finish(
        Json(json!({ "applied": true, "totp": had_totp, "passkeys": keys.len() })).into_response(),
    )
}

async fn admin_credentials(
    State(app): State<App>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let actor = match admin_actor(&app, &headers, &method, "/admin/credentials") {
        Ok(a) => a,
        Err(r) => return r,
    };
    let Some(admin) = app.0.cfg.admin.as_ref() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !is_json(&headers) {
        return admin_error(StatusCode::UNSUPPORTED_MEDIA_TYPE, "invalid_request");
    }
    let Ok(r) = serde_json::from_slice::<CredRequest>(&body) else {
        return admin_error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    if !login_ok(&r.login) || r.email.as_deref().is_some_and(|e| !email_ok(e)) {
        return admin_error(StatusCode::BAD_REQUEST, "invalid_request");
    }
    match (&r.password, &r.directory) {
        (Some(p), None) if !password_ok(p) => {
            return admin_error(StatusCode::BAD_REQUEST, "weak_password");
        }
        (Some(_), None) => {}
        (None, Some(d)) if app.0.cfg.directories.iter().any(|x| x.name() == d) => {}
        (None, Some(_)) => return admin_error(StatusCode::BAD_REQUEST, "unknown_directory"),
        _ => return admin_error(StatusCode::BAD_REQUEST, "invalid_request"),
    }
    let act = Action::RevokeTokens { target: r.user_id };
    // Decide before the slow hash, and again on the state it is applied to.
    if !authz::authorize(&admin.policy, &app.lock().mem.model, &actor, &act) {
        return admin_error(StatusCode::FORBIDDEN, "forbidden");
    }
    let hash = match r.password {
        Some(p) => match hash_off_thread(p).await {
            Ok(h) => h,
            Err(resp) => return resp,
        },
        None => String::new(),
    };
    let mut tx = app.tx();
    if !authz::authorize(&admin.policy, &tx.mem().model, &actor, &act) {
        return admin_error(StatusCode::FORBIDDEN, "forbidden");
    }
    if tx
        .mem()
        .accounts
        .get(&r.login)
        .is_some_and(|c| c.user_id != r.user_id)
    {
        return admin_error(StatusCode::CONFLICT, "login_taken");
    }
    // A verified address stays verified only if it does not change.
    let email_verified = tx
        .mem()
        .accounts
        .values()
        .any(|c| c.user_id == r.user_id && c.email_verified && c.email == r.email);
    tx.apply(Event::Model { actor, act });
    let to_verify = r.email.clone().filter(|_| !email_verified);
    tx.apply(Event::AccountSet {
        login: r.login,
        cred: Cred {
            user_id: r.user_id,
            password_hash: hash,
            email: r.email,
            email_verified,
            directory: r.directory,
        },
    });
    // A new address gets its confirmation link at once.
    if let Some(e) = to_verify {
        let lang = Lang::negotiate(None, accept_language(&headers));
        mail_link(&app, &mut tx, lang, r.user_id, &e, Purpose::VerifyEmail);
    }
    tx.finish_erasing(Json(json!({ "applied": true })).into_response())
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PasswordChange {
    current_password: String,
    new_password: String,
}

/// `POST /account/password`: an account changes its own password, with a live access
/// token of any application and its current password. A wrong current password
/// revokes the token presented, so a stolen token allows one guess. On success every
/// token of the account is revoked.
/// Passkeys an account may hold.
pub const MAX_PASSKEYS: usize = 20;
/// How long a passkey registration may take.
const PASSKEY_CHALLENGE_TTL: u64 = 300;

/// The account presenting the access token, by identifier and token identifier.
fn account_of(
    app: &App,
    headers: &HeaderMap,
    method: &Method,
    path: &str,
) -> Result<(u64, u64), Response> {
    let (c, _) = presented_access(app, headers, method, path)?;
    match (c.sub.parse::<u64>(), c.jti.parse::<u64>()) {
        (Ok(u), Ok(t)) => Ok((u, t)),
        _ => Err(bearer_error("invalid_token")),
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PasskeyOptionsReq {
    current_password: String,
}

/// `POST /account/passkeys/options`: the options of `navigator.credentials.create` for a
/// new passkey of the account. The current password is required, so that a stolen
/// access token alone cannot plant a passkey; a wrong one burns the token.
async fn passkey_options(
    State(app): State<App>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (uid, tid) = match account_of(&app, &headers, &method, "/account/passkeys/options") {
        Ok(x) => x,
        Err(r) => return r,
    };
    let Some((rp_id, _)) = rp(&app) else {
        return admin_error(StatusCode::CONFLICT, "passkeys_unavailable");
    };
    if !is_json(&headers) {
        return admin_error(StatusCode::UNSUPPORTED_MEDIA_TYPE, "invalid_request");
    }
    let Ok(r) = serde_json::from_slice::<PasskeyOptionsReq>(&body) else {
        return admin_error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let login = match current_password(&app, uid, tid, &r.current_password).await {
        Ok((l, _)) => l,
        Err(resp) => return resp,
    };
    let mut tx = app.tx();
    let mine: Vec<&String> = tx
        .mem()
        .passkeys
        .iter()
        .filter(|(_, p)| p.user_id == uid)
        .map(|(id, _)| id)
        .collect();
    if mine.len() >= MAX_PASSKEYS {
        return admin_error(StatusCode::CONFLICT, "too_many_passkeys");
    }
    let exclude: Vec<Value> = mine
        .iter()
        .map(|id| json!({ "type": "public-key", "id": id }))
        .collect();
    let mut ch = [0u8; 32];
    if getrandom::fill(&mut ch).is_err() {
        return admin_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error");
    }
    let ch = URL_SAFE_NO_PAD.encode(ch);
    let now = app.now();
    tx.apply(Event::Purge { now });
    tx.apply(Event::ChallengeNew {
        key: key_of(&ch),
        c: Challenge {
            user_id: Some(uid),
            expires_at: now + PASSKEY_CHALLENGE_TTL,
        },
    });
    let options = json!({
        "challenge": ch,
        "rp": { "id": rp_id, "name": "Akwaba ID" },
        "user": {
            "id": URL_SAFE_NO_PAD.encode(user_handle(&app, uid)),
            "name": login,
            "displayName": login,
        },
        "pubKeyCredParams": [
            { "type": "public-key", "alg": -8 },
            { "type": "public-key", "alg": -7 },
        ],
        "authenticatorSelection": { "residentKey": "required", "userVerification": "required" },
        "attestation": "none",
        "excludeCredentials": exclude,
        "timeout": PASSKEY_CHALLENGE_TTL * 1000,
    });
    tx.finish(Json(options).into_response())
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct PasskeyRegistration {
    name: String,
    /// base64url, as the browser returned them.
    client_data: String,
    attestation_object: String,
}

/// `POST /account/passkeys`: store the passkey created with the options above.
async fn passkey_register(
    State(app): State<App>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (uid, _) = match account_of(&app, &headers, &method, "/account/passkeys") {
        Ok(x) => x,
        Err(r) => return r,
    };
    let Some((rp_id, origin)) = rp(&app) else {
        return admin_error(StatusCode::CONFLICT, "passkeys_unavailable");
    };
    if !is_json(&headers) {
        return admin_error(StatusCode::UNSUPPORTED_MEDIA_TYPE, "invalid_request");
    }
    let Ok(r) = serde_json::from_slice::<PasskeyRegistration>(&body) else {
        return admin_error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let name = r.name.trim().to_owned();
    if name.is_empty() || name.chars().count() > 64 || name.chars().any(char::is_control) {
        return admin_error(StatusCode::BAD_REQUEST, "invalid_name");
    }
    let bad = || admin_error(StatusCode::BAD_REQUEST, "invalid_passkey");
    let (Ok(cd), Ok(att)) = (
        URL_SAFE_NO_PAD.decode(&r.client_data),
        URL_SAFE_NO_PAD.decode(&r.attestation_object),
    ) else {
        return bad();
    };
    // The challenge the browser answered names the outstanding registration.
    let Some(ch) = serde_json::from_slice::<Value>(&cd).ok().and_then(|v| {
        v.get("challenge")
            .and_then(Value::as_str)
            .map(str::to_owned)
    }) else {
        return bad();
    };
    let now = app.now();
    let mut tx = app.tx();
    let ckey = key_of(&ch);
    match tx.mem().challenges.get(&ckey) {
        Some(c) if c.user_id == Some(uid) && c.expires_at > now => {}
        _ => return bad(),
    }
    // Used once, whatever the outcome.
    tx.apply(Event::ChallengeDrop { key: ckey });
    let Ok(challenge) = URL_SAFE_NO_PAD.decode(&ch) else {
        return tx.finish(bad());
    };
    let e = tokens::webauthn::Expect {
        rp_id: &rp_id,
        origin: &origin,
        challenge: &challenge,
        user_verification: true,
    };
    let Ok(p) = tokens::webauthn::verify_registration(&e, &cd, &att) else {
        return tx.finish(bad());
    };
    let id = URL_SAFE_NO_PAD.encode(&p.credential_id);
    if tx.mem().passkeys.contains_key(&id) {
        return tx.finish(admin_error(StatusCode::CONFLICT, "passkey_exists"));
    }
    tx.apply(Event::PasskeyAdd {
        id: id.clone(),
        p: journal::Passkey {
            user_id: uid,
            jwk: p.key.jwk(),
            sign_count: p.sign_count,
            name,
            created: now,
            last_used: None,
            backup_eligible: p.backup_eligible,
        },
    });
    tx.finish(Json(json!({ "applied": true, "id": id })).into_response())
}

/// `GET /account/passkeys`: the account's passkeys, without their keys.
async fn passkey_list(State(app): State<App>, method: Method, headers: HeaderMap) -> Response {
    let (uid, _) = match account_of(&app, &headers, &method, "/account/passkeys") {
        Ok(x) => x,
        Err(r) => return r,
    };
    let g = app.lock();
    let mut v: Vec<Value> = g
        .mem
        .passkeys
        .iter()
        .filter(|(_, p)| p.user_id == uid)
        .map(|(id, p)| {
            json!({ "id": id, "name": p.name, "created": p.created,
                    "last_used": p.last_used, "synced": p.backup_eligible })
        })
        .collect();
    v.sort_by_key(|p| p["created"].as_u64());
    Json(json!({ "available": rp(&app).is_some(), "passkeys": v })).into_response()
}

/// `GET /account/consents`: the third-party applications the account allowed.
async fn consent_list(State(app): State<App>, method: Method, headers: HeaderMap) -> Response {
    let (uid, _) = match account_of(&app, &headers, &method, "/account/consents") {
        Ok(x) => x,
        Err(r) => return r,
    };
    let prefix = format!("{uid} ");
    let g = app.lock();
    let mut v: Vec<Value> = g
        .mem
        .grants
        .iter()
        .filter_map(|(k, c)| k.strip_prefix(&prefix).map(|id| (id, c)))
        .map(|(id, c)| json!({ "client_id": id, "scopes": c.scopes, "at": c.at }))
        .collect();
    v.sort_by(|a, b| a["client_id"].as_str().cmp(&b["client_id"].as_str()));
    Json(json!({ "consents": v })).into_response()
}

/// `DELETE /account/consents/{client_id}`: withdraw a consent. The application's refresh
/// tokens for the account end with it; its next sign-in asks again.
async fn consent_withdraw(
    State(app): State<App>,
    method: Method,
    headers: HeaderMap,
    axum::extract::Path(client_id): axum::extract::Path<String>,
) -> Response {
    let path = format!("/account/consents/{client_id}");
    let (uid, _) = match account_of(&app, &headers, &method, &path) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let mut tx = app.tx();
    if !tx
        .mem()
        .grants
        .contains_key(&journal::grant_key(uid, &client_id))
    {
        return admin_error(StatusCode::NOT_FOUND, "unknown_consent");
    }
    tx.apply(Event::GrantDrop {
        user_id: uid,
        client_id,
    });
    tx.finish(Json(json!({ "applied": true })).into_response())
}

/// `DELETE /account/passkeys/{id}`: remove one of the account's passkeys.
async fn passkey_remove(
    State(app): State<App>,
    method: Method,
    headers: HeaderMap,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> Response {
    let path = format!("/account/passkeys/{id}");
    let (uid, _) = match account_of(&app, &headers, &method, &path) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let mut tx = app.tx();
    if tx.mem().passkeys.get(&id).is_none_or(|p| p.user_id != uid) {
        return admin_error(StatusCode::NOT_FOUND, "unknown_passkey");
    }
    tx.apply(Event::PasskeyDrop { id });
    tx.finish(Json(json!({ "applied": true })).into_response())
}

// ---------------------------------------------------------------- external providers

/// Lifetime of a sign-in or linking at an external provider.
pub const UPSTREAM_TTL: u64 = 600;
/// Lifetime of a ticket that starts a linking.
pub const LINK_TICKET_TTL: u64 = 120;

/// Holds the PKCE verifier and, for a sign-in, the sign-in request, in the browser that
/// started: whoever finishes at the provider must be that browser.
const UPSTREAM_COOKIE: &str = "__Host-akwaba-upstream";

/// A provider of the configuration that the model registers, by short name or number.
fn provider_by(app: &App, f: impl Fn(&upstream::Provider) -> bool) -> Option<upstream::Provider> {
    let p = app.0.cfg.providers.iter().find(|p| f(p))?;
    app.lock()
        .mem
        .model
        .providers
        .contains(&p.num)
        .then(|| p.clone())
}

fn provider_named(app: &App, name: &str) -> Option<upstream::Provider> {
    provider_by(app, |p| p.name == name)
}

fn provider_num(app: &App, num: u64) -> Option<upstream::Provider> {
    provider_by(app, |p| p.num == num)
}

/// Where providers send the person back.
fn upstream_redirect_uri(app: &App) -> String {
    format!("{}/upstream/callback", app.issuer())
}

/// The providers offered on the sign-in page: `(short name, label)`. From the
/// configuration alone, whose providers are all registered at startup: the page is
/// also drawn while a transaction holds the state's lock.
fn offered_providers(app: &App) -> Vec<(String, String)> {
    app.0
        .cfg
        .providers
        .iter()
        .map(|p| (p.name.clone(), p.label.clone()))
        .collect()
}

/// Origins the sign-in page's form may lead to through a provider button (browsers apply
/// `form-action` to the redirect after a form): each provider's issuer and, once known,
/// its authorization endpoint.
fn provider_form_targets(app: &App) -> String {
    let mut v: Vec<String> = Vec::new();
    for p in &app.0.cfg.providers {
        v.push(form_target(&p.issuer));
        if let Some(e) = app.0.upstream_meta.authorization_endpoint(p.num) {
            v.push(form_target(&e));
        }
    }
    v.retain(|t| !t.is_empty() && !t.contains(['\'', ';', ' ', '"', ',']));
    v.sort();
    v.dedup();
    v.join(" ")
}

impl App {
    /// Fetch every provider's discovery document and keys now, in the background, so
    /// that the first sign-in page already allows its authorization endpoint.
    pub fn warm_providers(&self) {
        let Some(up) = self.0.cfg.upstream.clone() else {
            return;
        };
        let app = self.clone();
        tokio::task::spawn_blocking(move || {
            for p in &app.0.cfg.providers {
                let _ = app.0.upstream_meta.meta(&*up, p, app.now(), false);
            }
        });
    }
}

/// Send the browser to the provider, the flow recorded under its `state`.
async fn upstream_start(
    app: &App,
    prov: upstream::Provider,
    purpose: UpstreamPurpose,
    req: &str,
    lang: Lang,
) -> Response {
    let now = app.now();
    let Some(up) = app.0.cfg.upstream.clone() else {
        return error_page(app, StatusCode::SERVICE_UNAVAILABLE, lang, Msg::Unavailable);
    };
    let (a, p) = (app.clone(), prov.clone());
    let meta =
        tokio::task::spawn_blocking(move || a.0.upstream_meta.meta(&*up, &p, now, false)).await;
    let Ok(Ok(meta)) = meta else {
        return error_page(app, StatusCode::BAD_GATEWAY, lang, Msg::Unavailable);
    };
    let (Ok(state), Ok(verifier)) = (random_token(), random_token()) else {
        return error_page(
            app,
            StatusCode::INTERNAL_SERVER_ERROR,
            lang,
            Msg::Unavailable,
        );
    };
    // Base64url values: no `.`, nothing a cookie refuses.
    let cookie = format!(
        "{UPSTREAM_COOKIE}={verifier}.{req}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={UPSTREAM_TTL}"
    );
    let Ok(cookie) = HeaderValue::from_str(&cookie) else {
        return error_page(app, StatusCode::BAD_REQUEST, lang, Msg::InvalidRequest);
    };
    let mut tx = app.tx();
    tx.apply(Event::Purge { now });
    tx.apply(Event::UpstreamNew {
        key: key_of(&state),
        u: UpstreamPending {
            provider: prov.num,
            challenge: upstream::challenge(&verifier),
            expires_at: now + UPSTREAM_TTL,
            purpose,
        },
    });
    let url =
        upstream::authorization_url(&prov, &meta, &upstream_redirect_uri(app), &state, &verifier);
    let mut r = Redirect::to(&url).into_response();
    r.headers_mut().append(header::SET_COOKIE, cookie);
    tx.finish(r)
}

/// The value of the flow cookie: `(verifier, sign-in request)`.
fn upstream_cookie(headers: &HeaderMap) -> Option<(String, String)> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|h| h.to_str().ok())
        .flat_map(|h| h.split(';'))
        .filter_map(|c| c.trim().split_once('='))
        .find(|(n, _)| *n == UPSTREAM_COOKIE)
        .and_then(|(_, v)| v.split_once('.'))
        .map(|(a, b)| (a.to_owned(), b.to_owned()))
}

/// `GET /upstream/callback`: the provider sends the person back with a code (or an
/// error). The flow is used once, whatever the outcome.
async fn upstream_callback(
    State(app): State<App>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    let p = params(q.unwrap_or_default().as_bytes()).unwrap_or_default();
    let lang = Lang::negotiate(None, accept_language(&headers));
    let now = app.now();
    let Some(state) = p.get("state") else {
        return error_page(&app, StatusCode::BAD_REQUEST, lang, Msg::InvalidRequest);
    };
    let key = key_of(state);
    let u = {
        let mut tx = app.tx();
        let Some(u) = tx
            .mem()
            .upstream
            .get(&key)
            .filter(|u| u.expires_at > now)
            .cloned()
        else {
            return error_page(&app, StatusCode::BAD_REQUEST, lang, Msg::Expired);
        };
        tx.apply(Event::UpstreamDrop { key });
        if tx.flush().is_err() {
            return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error");
        }
        u
    };
    let mut r = upstream_outcome(&app, &headers, &p, u, now).await;
    let clear = format!("{UPSTREAM_COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0");
    if let Ok(v) = HeaderValue::from_str(&clear) {
        r.headers_mut().append(header::SET_COOKIE, v);
    }
    r
}

async fn upstream_outcome(
    app: &App,
    headers: &HeaderMap,
    p: &HashMap<String, String>,
    u: UpstreamPending,
    now: u64,
) -> Response {
    let lang = match &u.purpose {
        UpstreamPurpose::SignIn { lang, .. } => Lang::from_code(lang),
        UpstreamPurpose::Link { .. } => None,
    }
    .unwrap_or_else(|| Lang::negotiate(None, accept_language(headers)));
    // Only the browser that started may finish: it holds the verifier.
    let Some((verifier, req)) = upstream_cookie(headers).filter(|(v, _)| {
        bool::from(
            upstream::challenge(v)
                .as_bytes()
                .ct_eq(u.challenge.as_bytes()),
        )
    }) else {
        return error_page(app, StatusCode::BAD_REQUEST, lang, Msg::InvalidRequest);
    };
    let Some(prov) = provider_num(app, u.provider) else {
        return error_page(app, StatusCode::BAD_REQUEST, lang, Msg::Unavailable);
    };
    // The person declined, or the provider failed: no identity.
    let identity = match (p.get("code"), p.get("error"), app.0.cfg.upstream.clone()) {
        (Some(code), None, Some(up)) => {
            let (a, pr, code) = (app.clone(), prov.clone(), code.clone());
            let redirect = upstream_redirect_uri(app);
            tokio::task::spawn_blocking(move || {
                upstream::finish(
                    &*up,
                    &a.0.upstream_meta,
                    &pr,
                    &code,
                    &verifier,
                    &redirect,
                    now,
                )
            })
            .await
            .ok()
            .and_then(Result::ok)
        }
        _ => None,
    };
    match u.purpose {
        UpstreamPurpose::SignIn { request_key, .. } => {
            upstream_sign_in(app, headers, lang, &prov, &req, &request_key, identity, now)
        }
        UpstreamPurpose::Link { user_id, return_to } => {
            let outcome = match identity {
                Some(id) => link_identity(app, &prov, user_id, &id, now),
                None => "failed",
            };
            Redirect::to(&with_query(&return_to, &[("linked", outcome)])).into_response()
        }
    }
}

/// The account linked to `(provider, sub)` and the identity's number, if any.
fn linked_account(m: &Mem, provider: u64, sub: &str) -> Option<(u64, User)> {
    let n = *m.subjects.get(&upstream::identity_key(provider, sub))?;
    let mut it = m
        .model
        .links
        .iter()
        .filter(|l| l.provider == provider && l.subject == n);
    match (it.next(), it.next()) {
        (Some(l), None) => model_user(m, l.user).map(|u| (n, u)),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn upstream_sign_in(
    app: &App,
    headers: &HeaderMap,
    lang: Lang,
    prov: &upstream::Provider,
    req: &str,
    request_key: &str,
    identity: Option<tokens::UpstreamIdentity>,
    now: u64,
) -> Response {
    if key_of(req) != request_key {
        return error_page(app, StatusCode::BAD_REQUEST, lang, Msg::InvalidRequest);
    }
    let mut tx = app.tx();
    let Some(pend) = tx
        .mem()
        .pending
        .get(request_key)
        .filter(|x| x.expires_at > now)
        .cloned()
    else {
        return error_page(app, StatusCode::BAD_REQUEST, lang, Msg::Expired);
    };
    if pend.consent_sid.is_some() || pend.second_factor_for.is_some() {
        return error_page(app, StatusCode::BAD_REQUEST, lang, Msg::InvalidRequest);
    }
    let Some(id) = identity else {
        let mut r = login_form(
            app,
            lang,
            &pend,
            req,
            Some(ui::Failed::Upstream(&prov.label)),
        );
        *r.status_mut() = StatusCode::UNAUTHORIZED;
        return r;
    };
    let Some((n, u)) = linked_account(tx.mem(), prov.num, &id.sub) else {
        bump(&app.0.counters.sign_in_failed);
        let mut r = login_form(
            app,
            lang,
            &pend,
            req,
            Some(ui::Failed::NotLinked(&prov.label)),
        );
        *r.status_mut() = StatusCode::UNAUTHORIZED;
        return r;
    };
    // The model decides (`ExternalLogin`, which is `Login` plus the link): refused, the
    // sign-in answers `access_denied` as it does after a password.
    let user = pending_num(app, tx.mem(), &pend).and_then(|c| {
        let m = &tx.mem().model;
        let fresh = m.tokens.iter().map(|t| t.id).max().map_or(0, |t| t + 1);
        let act = Action::ExternalLogin {
            provider: prov.num,
            subject: n,
            client: c,
            token_id: fresh,
        };
        authz::authorize(&deny_all, m, &u, &act).then_some(u)
    });
    if let Some(u) = &user {
        bump(&app.0.counters.sign_in_ok);
        if app.0.cfg.totp_key.is_some() && tx.mem().totp.contains_key(&u.id) {
            tx.apply(Event::PendingSecondFactor {
                key: request_key.to_owned(),
                user_id: u.id,
                external: true,
            });
            return tx.finish(
                Html(ui::second_factor(lang, req, false, &app.0.cfg.branding)).into_response(),
            );
        }
    } else {
        let Some(pend) = tx.mem().pending.get(request_key).cloned() else {
            return error_page(app, StatusCode::BAD_REQUEST, lang, Msg::Expired);
        };
        tx.apply(Event::PendingDrop {
            key: request_key.to_owned(),
        });
        let r = redirect_error(
            app,
            &pend.redirect_uri,
            pend.state.as_deref(),
            "access_denied",
        );
        return tx.finish(r);
    }
    let previous = session_of(tx.mem(), headers).map(|(k, _)| k);
    let r = authorize_decide(
        app,
        &mut tx,
        lang,
        Form {
            req,
            key: request_key,
            failed: ui::Failed::NotLinked(&prov.label),
            previous,
            amr: vec![],
        },
        user,
        now,
    );
    tx.finish(r)
}

/// Link the verified identity to account `uid`, through the model (`LinkIdentity`).
/// The outcome is what the console is told: `ok`, `taken` (linked to an account, not
/// named) or `failed`.
fn link_identity(
    app: &App,
    prov: &upstream::Provider,
    uid: u64,
    id: &tokens::UpstreamIdentity,
    now: u64,
) -> &'static str {
    let mut tx = app.tx();
    let k = upstream::identity_key(prov.num, &id.sub);
    if tx.mem().subjects.contains_key(&k) {
        return "taken";
    }
    let m = tx.mem();
    let Some(actor) = model_user(m, uid) else {
        return "failed";
    };
    let num = m
        .subjects
        .values()
        .copied()
        .chain(m.model.links.iter().map(|l| l.subject))
        .max()
        .map_or(1, |n| n + 1);
    let act = Action::LinkIdentity {
        provider: prov.num,
        subject: num,
        target: uid,
    };
    if !authz::authorize(&deny_all, &m.model, &actor, &act) {
        return "failed";
    }
    tx.apply(Event::SubjectNew {
        key: k,
        num,
        info: SubjectInfo {
            provider: prov.num,
            email: id.email.clone(),
            linked_at: now,
        },
    });
    tx.apply(Event::Model { actor, act });
    match tx.flush() {
        Ok(()) => "ok",
        Err(_) => "failed",
    }
}

/// An address the account's application may be sent back to after linking: the origin
/// of one of its registered redirect addresses.
fn return_acceptable(app: &App, client_id: &str, u: &str) -> bool {
    let Some(c) = app.client(client_id) else {
        return false;
    };
    (u.starts_with("https://") || u.starts_with("http://"))
        && u.len() <= 2048
        && !u.contains(|ch: char| ch.is_whitespace() || ch.is_control() || ch == '#')
        && c.redirect_uris
            .iter()
            .any(|r| r.starts_with("http") && form_target(r) == form_target(u))
}

/// `GET /account/links`: the account's linked identities, and the providers it may link.
async fn links_list(State(app): State<App>, method: Method, headers: HeaderMap) -> Response {
    let (uid, _) = match account_of(&app, &headers, &method, "/account/links") {
        Ok(x) => x,
        Err(r) => return r,
    };
    let g = app.lock();
    let m = &g.mem;
    let prov = |n: u64| app.0.cfg.providers.iter().find(|p| p.num == n);
    let links: Vec<Value> = m
        .model
        .links
        .iter()
        .filter(|l| l.user == uid)
        .map(|l| {
            let info = m.subject_info.get(&l.subject);
            json!({
                "subject": l.subject,
                "provider": prov(l.provider).map(|p| p.name.as_str()),
                "label": prov(l.provider).map(|p| p.label.as_str()),
                "email": info.and_then(|i| i.email.as_deref()),
                "linked_at": info.map(|i| i.linked_at),
            })
        })
        .collect();
    let providers: Vec<Value> = app
        .0
        .cfg
        .providers
        .iter()
        .filter(|p| m.model.providers.contains(&p.num))
        .map(|p| json!({ "provider": p.name, "label": p.label }))
        .collect();
    Json(json!({ "links": links, "providers": providers })).into_response()
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct LinkOptionsReq {
    provider: String,
    current_password: String,
    return_to: String,
}

/// `POST /account/links/options`: a one-time address that starts linking an identity of
/// `provider` to the account, then comes back to `return_to`. The current password is
/// required, so that a stolen access token alone cannot plant a way in; a wrong one burns
/// the token.
async fn link_options(
    State(app): State<App>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (c, _) = match presented_access(&app, &headers, &method, "/account/links/options") {
        Ok(x) => x,
        Err(r) => return r,
    };
    let (Ok(uid), Ok(tid)) = (c.sub.parse::<u64>(), c.jti.parse::<u64>()) else {
        return bearer_error("invalid_token");
    };
    if !is_json(&headers) {
        return admin_error(StatusCode::UNSUPPORTED_MEDIA_TYPE, "invalid_request");
    }
    let Ok(r) = serde_json::from_slice::<LinkOptionsReq>(&body) else {
        return admin_error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let Some(prov) = provider_named(&app, &r.provider) else {
        return admin_error(StatusCode::NOT_FOUND, "unknown_provider");
    };
    if !return_acceptable(&app, &c.aud, &r.return_to) {
        return admin_error(StatusCode::BAD_REQUEST, "invalid_return_to");
    }
    if let Err(resp) = current_password(&app, uid, tid, &r.current_password).await {
        return resp;
    }
    let mut tx = app.tx();
    let Ok(ticket) = random_token() else {
        return admin_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error");
    };
    let now = app.now();
    tx.apply(Event::Purge { now });
    tx.apply(Event::LinkTicketNew {
        key: key_of(&ticket),
        t: LinkTicket {
            user_id: uid,
            provider: prov.num,
            return_to: r.return_to,
            expires_at: now + LINK_TICKET_TTL,
        },
    });
    let url = with_query(
        &format!("{}/upstream/link", app.issuer()),
        &[("ticket", &ticket)],
    );
    tx.finish(Json(json!({ "url": url })).into_response())
}

/// `GET /upstream/link?ticket=`: the console's browser starts the linking at the
/// provider. The ticket is used once.
async fn upstream_link(
    State(app): State<App>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    let p = params(q.unwrap_or_default().as_bytes()).unwrap_or_default();
    let lang = Lang::negotiate(None, accept_language(&headers));
    let now = app.now();
    let Some(ticket) = p.get("ticket") else {
        return error_page(&app, StatusCode::BAD_REQUEST, lang, Msg::InvalidRequest);
    };
    let key = key_of(ticket);
    let t = {
        let mut tx = app.tx();
        let Some(t) = tx
            .mem()
            .link_tickets
            .get(&key)
            .filter(|t| t.expires_at > now)
            .cloned()
        else {
            return error_page(&app, StatusCode::BAD_REQUEST, lang, Msg::LinkInvalid);
        };
        tx.apply(Event::LinkTicketDrop { key });
        if tx.flush().is_err() {
            return oauth_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error");
        }
        t
    };
    let Some(prov) = provider_num(&app, t.provider) else {
        return error_page(&app, StatusCode::BAD_REQUEST, lang, Msg::Unavailable);
    };
    let purpose = UpstreamPurpose::Link {
        user_id: t.user_id,
        return_to: t.return_to,
    };
    upstream_start(&app, prov, purpose, "", lang).await
}

/// `DELETE /account/links/{subject}`: unlink one of the account's identities, through the
/// model (`UnlinkIdentity`); what was kept of it is erased.
async fn link_remove(
    State(app): State<App>,
    method: Method,
    headers: HeaderMap,
    axum::extract::Path(subject): axum::extract::Path<u64>,
) -> Response {
    let path = format!("/account/links/{subject}");
    let (uid, _) = match account_of(&app, &headers, &method, &path) {
        Ok(x) => x,
        Err(r) => return r,
    };
    let mut tx = app.tx();
    let m = tx.mem();
    let found = m
        .model
        .links
        .iter()
        .find(|l| l.subject == subject && l.user == uid)
        .copied();
    let (Some(l), Some(actor)) = (found, model_user(m, uid)) else {
        return admin_error(StatusCode::NOT_FOUND, "unknown_link");
    };
    let act = Action::UnlinkIdentity {
        provider: l.provider,
        subject: l.subject,
        target: uid,
    };
    if !authz::authorize(&deny_all, &m.model, &actor, &act) {
        return admin_error(StatusCode::FORBIDDEN, "forbidden");
    }
    tx.apply(Event::Model { actor, act });
    tx.finish_erasing(Json(json!({ "applied": true })).into_response())
}

// ---------------------------------------------------------------- authenticator apps

/// How long an authenticator app enrollment may take.
const TOTP_ENROLL_TTL: u64 = 600;
/// Recovery codes given with an authenticator app.
pub const RECOVERY_CODES: usize = 10;

/// The account's current password, checked off the lock; a wrong one burns the token.
async fn current_password_ok(
    app: &App,
    uid: u64,
    tid: u64,
    given: String,
) -> Result<(String, Cred), Response> {
    current_password(app, uid, tid, &given).await
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct WithPassword {
    current_password: String,
}

/// `GET /account/totp`: whether the account has an authenticator app.
async fn totp_state(State(app): State<App>, method: Method, headers: HeaderMap) -> Response {
    let (uid, _) = match account_of(&app, &headers, &method, "/account/totp") {
        Ok(x) => x,
        Err(r) => return r,
    };
    let g = app.lock();
    let t = g.mem.totp.get(&uid);
    Json(json!({
        "available": app.0.cfg.totp_key.is_some(),
        "enabled": t.is_some(),
        "created": t.map(|t| t.created),
        "recovery_left": t.map_or(0, |t| t.recovery.len()),
    }))
    .into_response()
}

/// `POST /account/totp/options`: a new secret to add to an authenticator app (current
/// password required). Shown once, as a QR code, a URI and in base32.
async fn totp_options(
    State(app): State<App>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (uid, tid) = match account_of(&app, &headers, &method, "/account/totp/options") {
        Ok(x) => x,
        Err(r) => return r,
    };
    let Some(k) = app.0.cfg.totp_key.clone() else {
        return admin_error(StatusCode::CONFLICT, "totp_unavailable");
    };
    if !is_json(&headers) {
        return admin_error(StatusCode::UNSUPPORTED_MEDIA_TYPE, "invalid_request");
    }
    let Ok(r) = serde_json::from_slice::<WithPassword>(&body) else {
        return admin_error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let (login, _) = match current_password_ok(&app, uid, tid, r.current_password).await {
        Ok(x) => x,
        Err(r) => return r,
    };
    let mut tx = app.tx();
    if tx.mem().totp.contains_key(&uid) {
        return admin_error(StatusCode::CONFLICT, "totp_exists");
    }
    let mut secret = zeroize::Zeroizing::new([0u8; totp::SECRET_LEN]);
    if getrandom::fill(&mut *secret).is_err() {
        return admin_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error");
    }
    let Ok(sealed) = k.seal(uid, &*secret) else {
        return admin_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error");
    };
    let now = app.now();
    tx.apply(Event::Purge { now });
    tx.apply(Event::TotpEnrollNew {
        user_id: uid,
        e: journal::TotpEnroll {
            sealed: URL_SAFE_NO_PAD.encode(sealed),
            expires_at: now + TOTP_ENROLL_TTL,
        },
    });
    let issuer = rp(&app).map_or_else(
        || "Akwaba ID".to_owned(),
        |(h, _)| format!("Akwaba ID ({h})"),
    );
    let (uri, qr) = totp::enrollment(&*secret, &issuer, &login);
    tx.finish(
        Json(json!({ "secret": totp::base32(&*secret), "uri": uri, "qr": qr })).into_response(),
    )
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct TotpCode {
    code: String,
}

/// `POST /account/totp`: the first code proves the app holds the secret; the app is
/// added and the recovery codes are shown, once.
async fn totp_confirm(
    State(app): State<App>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (uid, _) = match account_of(&app, &headers, &method, "/account/totp") {
        Ok(x) => x,
        Err(r) => return r,
    };
    let Some(k) = app.0.cfg.totp_key.clone() else {
        return admin_error(StatusCode::CONFLICT, "totp_unavailable");
    };
    if !is_json(&headers) {
        return admin_error(StatusCode::UNSUPPORTED_MEDIA_TYPE, "invalid_request");
    }
    let Ok(r) = serde_json::from_slice::<TotpCode>(&body) else {
        return admin_error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    let now = app.now();
    let mut tx = app.tx();
    let Some(e) = tx
        .mem()
        .totp_enroll
        .get(&uid)
        .filter(|e| e.expires_at > now)
        .cloned()
    else {
        return admin_error(StatusCode::CONFLICT, "no_enrollment");
    };
    let secret = URL_SAFE_NO_PAD
        .decode(&e.sealed)
        .ok()
        .and_then(|s| k.open(uid, &s));
    let Some(step) = secret.and_then(|s| totp::check(&s, &r.code, now, None)) else {
        return admin_error(StatusCode::BAD_REQUEST, "invalid_code");
    };
    let mut codes = Vec::new();
    for _ in 0..RECOVERY_CODES {
        let mut b = [0u8; 7];
        if getrandom::fill(&mut b).is_err() {
            return admin_error(StatusCode::INTERNAL_SERVER_ERROR, "server_error");
        }
        let c = totp::base32(&b)[..10].to_ascii_lowercase();
        codes.push(format!("{}-{}", &c[..5], &c[5..]));
    }
    tx.apply(Event::TotpSet {
        user_id: uid,
        t: journal::Totp {
            sealed: e.sealed,
            last_step: step,
            created: now,
            recovery: codes.iter().map(|c| recovery_digest(c)).collect(),
        },
    });
    tx.finish(Json(json!({ "applied": true, "recovery_codes": codes })).into_response())
}

/// `DELETE /account/totp`: remove the authenticator app (current password required).
async fn totp_remove(
    State(app): State<App>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (uid, tid) = match account_of(&app, &headers, &method, "/account/totp") {
        Ok(x) => x,
        Err(r) => return r,
    };
    let Ok(r) = serde_json::from_slice::<WithPassword>(&body) else {
        return admin_error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    if let Err(resp) = current_password_ok(&app, uid, tid, r.current_password).await {
        return resp;
    }
    let mut tx = app.tx();
    if !tx.mem().totp.contains_key(&uid) {
        return admin_error(StatusCode::NOT_FOUND, "no_totp");
    }
    tx.apply(Event::TotpDrop { user_id: uid });
    tx.finish(Json(json!({ "applied": true })).into_response())
}

// ---------------------------------------------------------------- mailed links

/// How long a password reset link works.
pub const RESET_TTL: u64 = 30 * 60;
/// How long an address verification link works.
pub const VERIFY_TTL: u64 = 24 * 3600;
/// At most one message per account and purpose in this many seconds.
const MAIL_INTERVAL: u64 = 60;

/// The language of a page reached by a link or a form: `lang`, else the browser's.
fn page_lang(p: &HashMap<String, String>, headers: &HeaderMap) -> Lang {
    p.get("lang")
        .and_then(|l| Lang::from_code(l))
        .unwrap_or_else(|| Lang::negotiate(None, accept_language(headers)))
}

/// Mail a link for `purpose` to `email`, unless one was sent less than a minute ago.
/// An earlier link of the same purpose stops working. Never waits for the mail server.
fn mail_link(app: &App, tx: &mut Tx, lang: Lang, uid: u64, email: &str, purpose: Purpose) {
    let Some(outbox) = app.0.cfg.outbox.clone() else {
        return;
    };
    let now = app.now();
    let recent = tx
        .mem()
        .mail_tokens
        .values()
        .any(|t| t.user_id == uid && t.purpose == purpose && now < t.created + MAIL_INTERVAL);
    let Ok(token) = random_token() else {
        return;
    };
    if recent {
        return;
    }
    let (ttl, path, subject, body) = match purpose {
        Purpose::ResetPassword => (
            RESET_TTL,
            "reset/new",
            app.0.cfg.branding.txt(lang).mail_reset_subject,
            app.0.cfg.branding.txt(lang).mail_reset_body,
        ),
        Purpose::VerifyEmail => (
            VERIFY_TTL,
            "verify-email",
            app.0.cfg.branding.txt(lang).mail_verify_subject,
            app.0.cfg.branding.txt(lang).mail_verify_body,
        ),
    };
    tx.apply(Event::MailTokenNew {
        key: key_of(&token),
        t: MailToken {
            user_id: uid,
            purpose,
            email: email.to_owned(),
            created: now,
            expires_at: now + ttl,
        },
    });
    let link = format!("{}/{path}?t={token}&lang={}", app.issuer(), lang.code());
    outbox.send(email, subject, &body.replace("{link}", &link));
}

/// The live token `t` for `purpose`, still bound to the account's current address.
fn mail_token(m: &Mem, t: &str, purpose: Purpose, now: u64) -> Option<(String, MailToken)> {
    let key = key_of(t);
    let tok = m.mail_tokens.get(&key)?;
    let current = m
        .accounts
        .values()
        .any(|c| c.user_id == tok.user_id && c.email.as_deref() == Some(tok.email.as_str()));
    (tok.purpose == purpose && tok.expires_at > now && current).then(|| (key, tok.clone()))
}

fn query_params(q: Option<String>) -> HashMap<String, String> {
    params(q.unwrap_or_default().as_bytes()).unwrap_or_default()
}

/// `GET /reset`: ask for a reset link.
async fn reset_get(State(app): State<App>, headers: HeaderMap, RawQuery(q): RawQuery) -> Response {
    let lang = page_lang(&query_params(q), &headers);
    if app.0.cfg.outbox.is_none() {
        return error_page(&app, StatusCode::NOT_FOUND, lang, Msg::InvalidRequest);
    }
    Html(ui::reset_request(lang, false, &app.0.cfg.branding)).into_response()
}

/// `POST /reset`: mail a link if a login or a confirmed address matches. The answer is
/// the same page whether or not one does, and comes before the mail is sent.
async fn reset_post(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let p = params(&body).unwrap_or_default();
    let lang = page_lang(&p, &headers);
    if app.0.cfg.outbox.is_none() {
        return error_page(&app, StatusCode::NOT_FOUND, lang, Msg::InvalidRequest);
    }
    let Some(who) = p
        .get("login")
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && l.len() <= 254)
    else {
        return Html(ui::reset_request(lang, false, &app.0.cfg.branding)).into_response();
    };
    let mut tx = app.tx();
    let found = {
        let m = tx.mem();
        m.accounts
            .get(who)
            .or_else(|| {
                m.accounts.values().find(|c| {
                    c.email_verified
                        && c.email
                            .as_deref()
                            .is_some_and(|e| e.eq_ignore_ascii_case(who))
                })
            })
            // A directory account resets its password in the directory: same answer.
            .filter(|c| c.email_verified && c.directory.is_none())
            .and_then(|c| c.email.clone().map(|e| (c.user_id, e)))
            .filter(|(uid, _)| model_user(m, *uid).is_some())
    };
    if let Some((uid, email)) = found {
        tx.apply(Event::Purge { now: app.now() });
        mail_link(&app, &mut tx, lang, uid, &email, Purpose::ResetPassword);
    }
    tx.finish(Html(ui::reset_request(lang, true, &app.0.cfg.branding)).into_response())
}

/// `GET /reset/new?t=`: the form for the new password.
async fn reset_new_get(
    State(app): State<App>,
    headers: HeaderMap,
    RawQuery(q): RawQuery,
) -> Response {
    let p = query_params(q);
    let lang = page_lang(&p, &headers);
    let t = p.get("t").map(String::as_str).unwrap_or("");
    if mail_token(&app.lock().mem, t, Purpose::ResetPassword, app.now()).is_none() {
        return error_page(&app, StatusCode::BAD_REQUEST, lang, Msg::LinkInvalid);
    }
    Html(ui::reset_new(lang, t, None, &app.0.cfg.branding)).into_response()
}

/// `POST /reset/new`: set the new password. The link is spent, the account is signed
/// out everywhere, and the address counts as confirmed (the link reached it).
async fn reset_new_post(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let p = params(&body).unwrap_or_default();
    let lang = page_lang(&p, &headers);
    let t = p.get("t").cloned().unwrap_or_default();
    let (pw, again) = (
        p.get("password").cloned().unwrap_or_default(),
        p.get("again").cloned().unwrap_or_default(),
    );
    if mail_token(&app.lock().mem, &t, Purpose::ResetPassword, app.now()).is_none() {
        return error_page(&app, StatusCode::BAD_REQUEST, lang, Msg::LinkInvalid);
    }
    let txt = app.0.cfg.branding.txt(lang);
    let retry = |e: &str| {
        (
            StatusCode::BAD_REQUEST,
            Html(ui::reset_new(lang, &t, Some(e), &app.0.cfg.branding)),
        )
            .into_response()
    };
    if pw != again {
        return retry(txt.mismatch);
    }
    if !password_ok(&pw) {
        return retry(txt.weak);
    }
    let Ok(hash) = hash_off_thread(pw).await else {
        return error_page(
            &app,
            StatusCode::INTERNAL_SERVER_ERROR,
            lang,
            Msg::Unavailable,
        );
    };
    let mut tx = app.tx();
    // Checked again: the link may have been spent while the password was hashed.
    let Some((key, tok)) = mail_token(tx.mem(), &t, Purpose::ResetPassword, app.now()) else {
        return error_page(&app, StatusCode::BAD_REQUEST, lang, Msg::LinkInvalid);
    };
    let found = tx
        .mem()
        .accounts
        .iter()
        .find(|(_, c)| c.user_id == tok.user_id)
        .map(|(l, c)| (l.clone(), c.clone()));
    tx.apply(Event::MailTokenDrop { key });
    let Some((login, cred)) = found.filter(|(_, c)| c.directory.is_none()) else {
        return tx.finish(error_page(
            &app,
            StatusCode::BAD_REQUEST,
            lang,
            Msg::LinkInvalid,
        ));
    };
    tx.apply(Event::AccountSet {
        login: login.clone(),
        cred: Cred {
            password_hash: hash,
            email_verified: true,
            ..cred
        },
    });
    tx.apply(Event::SignOut {
        user_id: tok.user_id,
    });
    app.0.limits.login_succeeded(&login);
    tx.finish_erasing(
        Html(ui::notice(
            lang,
            txt.reset_title,
            txt.reset_done,
            &app.0.cfg.branding,
        ))
        .into_response(),
    )
}

/// `GET /verify-email?t=`: the confirmation button.
async fn verify_get(State(app): State<App>, headers: HeaderMap, RawQuery(q): RawQuery) -> Response {
    let p = query_params(q);
    let lang = page_lang(&p, &headers);
    let t = p.get("t").map(String::as_str).unwrap_or("");
    match mail_token(&app.lock().mem, t, Purpose::VerifyEmail, app.now()) {
        Some((_, tok)) => {
            Html(ui::verify_confirm(lang, t, &tok.email, &app.0.cfg.branding)).into_response()
        }
        None => error_page(&app, StatusCode::BAD_REQUEST, lang, Msg::LinkInvalid),
    }
}

/// `POST /verify-email`: the address is confirmed.
async fn verify_post(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let p = params(&body).unwrap_or_default();
    let lang = page_lang(&p, &headers);
    let t = p.get("t").map(String::as_str).unwrap_or("");
    let mut tx = app.tx();
    let Some((key, tok)) = mail_token(tx.mem(), t, Purpose::VerifyEmail, app.now()) else {
        return error_page(&app, StatusCode::BAD_REQUEST, lang, Msg::LinkInvalid);
    };
    tx.apply(Event::MailTokenDrop { key });
    tx.apply(Event::EmailVerified {
        user_id: tok.user_id,
        email: tok.email,
    });
    let txt = app.0.cfg.branding.txt(lang);
    tx.finish(
        Html(ui::notice(
            lang,
            txt.verify_title,
            txt.verified,
            &app.0.cfg.branding,
        ))
        .into_response(),
    )
}

#[derive(serde::Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct VerificationReq {
    #[serde(default)]
    lang: Option<String>,
}

/// `POST /account/email/verification`: mail a confirmation link to the account's address.
async fn email_verification(
    State(app): State<App>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let (uid, _) = match account_of(&app, &headers, &method, "/account/email/verification") {
        Ok(x) => x,
        Err(r) => return r,
    };
    if app.0.cfg.outbox.is_none() {
        return admin_error(StatusCode::CONFLICT, "mail_unavailable");
    }
    let r: VerificationReq = if body.is_empty() {
        VerificationReq::default()
    } else {
        match serde_json::from_slice(&body) {
            Ok(r) => r,
            Err(_) => return admin_error(StatusCode::BAD_REQUEST, "invalid_request"),
        }
    };
    let lang = r
        .lang
        .as_deref()
        .and_then(Lang::from_code)
        .unwrap_or_else(|| Lang::negotiate(None, accept_language(&headers)));
    let mut tx = app.tx();
    let cred = tx
        .mem()
        .accounts
        .values()
        .find(|c| c.user_id == uid)
        .cloned();
    let Some(email) = cred.as_ref().and_then(|c| c.email.clone()) else {
        return admin_error(StatusCode::CONFLICT, "no_email");
    };
    if cred.is_some_and(|c| c.email_verified) {
        return admin_error(StatusCode::CONFLICT, "already_verified");
    }
    tx.apply(Event::Purge { now: app.now() });
    mail_link(&app, &mut tx, lang, uid, &email, Purpose::VerifyEmail);
    tx.finish(Json(json!({ "sent": true })).into_response())
}

async fn account_password(
    State(app): State<App>,
    method: Method,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let c = match presented_access(&app, &headers, &method, "/account/password") {
        Ok((c, _)) => c,
        Err(r) => return r,
    };
    let (Ok(uid), Ok(tid)) = (c.sub.parse::<u64>(), c.jti.parse::<u64>()) else {
        return bearer_error("invalid_token");
    };
    if !is_json(&headers) {
        return admin_error(StatusCode::UNSUPPORTED_MEDIA_TYPE, "invalid_request");
    }
    let Ok(r) = serde_json::from_slice::<PasswordChange>(&body) else {
        return admin_error(StatusCode::BAD_REQUEST, "invalid_request");
    };
    if !password_ok(&r.new_password) {
        return admin_error(StatusCode::BAD_REQUEST, "weak_password");
    }
    // The password of a directory account is changed in the directory.
    if app
        .lock()
        .mem
        .accounts
        .values()
        .any(|c| c.user_id == uid && c.directory.is_some())
    {
        return admin_error(StatusCode::CONFLICT, "managed_by_directory");
    }
    let (login, cred) = match current_password(&app, uid, tid, &r.current_password).await {
        Ok(x) => x,
        Err(resp) => return resp,
    };
    let hash = match hash_off_thread(r.new_password).await {
        Ok(h) => h,
        Err(resp) => return resp,
    };
    let mut tx = app.tx();
    if tx.mem().accounts.get(&login) != Some(&cred) {
        return admin_error(StatusCode::CONFLICT, "changed");
    }
    tx.apply(Event::AccountSet {
        login,
        cred: Cred {
            password_hash: hash,
            ..cred
        },
    });
    tx.apply(Event::SignOut { user_id: uid });
    tx.finish_erasing(Json(json!({ "applied": true })).into_response())
}

pub fn secret_digest(secret: &str) -> String {
    URL_SAFE_NO_PAD.encode(sha256(secret))
}

#[cfg(test)]
mod password_tests {
    use super::*;

    /// Hashes written by earlier releases stay valid: this one was produced by argon2 0.5.
    const STORED: &str = "$argon2id$v=19$m=19456,t=2,p=1$BwcHBwcHBwcHBwcHBwcHBw$cTLmpgKLeruU6za+t2cUZ3fNfHVCYhGoJ8inpcUNcwc";

    #[test]
    fn stored_hashes_remain_verifiable() {
        assert!(verify_password(STORED, "correct horse"));
        assert!(!verify_password(STORED, "correct horsf"));
    }

    #[test]
    fn new_hashes_use_the_same_parameters() {
        let h = hash_password("correct horse").unwrap();
        assert!(h.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
        assert!(verify_password(&h, "correct horse"));
        assert_ne!(h, hash_password("correct horse").unwrap());
    }
}
