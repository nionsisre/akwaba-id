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

pub mod i18n;
pub mod journal;
pub mod store;
mod ui;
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
use i18n::{Lang, Msg};
use journal::{AppRec, CodeMeta, Cred, Event, Issued, Mem, Pending, Refresh, Session};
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
}

/// A sign-in identity tied to an account of the authorization model. Accounts of the
/// configuration are stored on first start; afterwards credentials are managed through
/// `/admin/credentials` and `/account/password`.
#[derive(Clone, Debug)]
pub struct Account {
    pub login: String,
    /// Argon2 hash in PHC format.
    pub password_hash: String,
    pub user: User,
    pub email: Option<String>,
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
    /// Administration API; `None` leaves `/admin` unrouted.
    pub admin: Option<AdminConfig>,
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
    inner: Mutex<Inner>,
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
        Ok(App(Arc::new(Shared {
            cfg,
            keys,
            clock,
            dummy_hash,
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
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/jwks", get(jwks))
        .route("/authorize", get(authorize_get).post(authorize_post))
        .route("/token", axum::routing::post(token))
        .route("/userinfo", get(userinfo).post(userinfo))
        .route("/revoke", axum::routing::post(revoke))
        .route("/logout", get(logout_get).post(logout_post))
        .route(
            "/favicon.ico",
            get(|| async { asset("image/x-icon", ui::FAVICON_ICO) }),
        )
        .route(
            "/icon.svg",
            get(|| async { asset("image/svg+xml", ui::ICON_SVG.as_bytes()) }),
        )
        .route(
            "/apple-touch-icon.png",
            get(|| async { asset("image/png", ui::APPLE_TOUCH_ICON) }),
        )
        .layer(DefaultBodyLimit::max(16 * 1024))
        .layer(axum::middleware::map_response(security_headers))
        .with_state(app)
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
        "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; frame-ancestors 'none'; base-uri 'none'",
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
        Some(a) => Json(json!({ "client_id": a.client_id })).into_response(),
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
    public_json(tokens::discovery(app.issuer(), app.0.keys.signing_alg()))
}

async fn jwks(State(app): State<App>) -> Response {
    public_json(app.0.keys.jwks())
}

// ---------------------------------------------------------------- /authorize

fn error_page(status: StatusCode, lang: Lang, m: Msg) -> Response {
    (status, Html(ui::error(lang, m))).into_response()
}

fn login_form(
    lang: Lang,
    request: &str,
    client_id: &str,
    failed_login: Option<&str>,
) -> Html<String> {
    Html(ui::login(lang, request, client_id, failed_login))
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
            StatusCode::BAD_REQUEST,
            Lang::negotiate(None, accept_language(&headers)),
            Msg::Repeated,
        );
    };
    let lang = Lang::negotiate(
        p.get("ui_locales").map(String::as_str),
        accept_language(&headers),
    );
    // Client and redirect URI first: until both are verified, never redirect.
    let Some(client) = p.get("client_id").and_then(|c| app.client(c)) else {
        return error_page(StatusCode::BAD_REQUEST, lang, Msg::UnknownApp);
    };
    let Some(ru) = p
        .get("redirect_uri")
        .filter(|r| oidc_core::redirect_uri_allowed(&client.redirect_uris, r))
    else {
        return error_page(StatusCode::BAD_REQUEST, lang, Msg::BadRedirect);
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
        (Some(c), Some("S256")) if c.len() == 43 => c.clone(),
        _ => return redirect_error(&app, ru, state, "invalid_request"),
    };
    let Ok(id) = random_token() else {
        return error_page(StatusCode::INTERNAL_SERVER_ERROR, lang, Msg::Unavailable);
    };
    let now = app.now();
    let mut tx = app.tx();
    tx.apply(Event::Purge { now });
    let pend = Pending {
        client_id: client.client_id.clone(),
        redirect_uri: ru.clone(),
        state: p.get("state").cloned(),
        nonce: p.get("nonce").cloned(),
        challenge,
        scope,
        expires_at: now + PENDING_TTL,
        attempts: 0,
    };
    // Single sign-on: a live session of an account the model still holds, recent
    // enough for `max_age`, signs in without the form unless `prompt=login`.
    let live = session_of(tx.mem(), &headers)
        .filter(|(_, s)| max_age.is_none_or(|m| now.saturating_sub(s.auth_time) <= m))
        .and_then(|(_, s)| model_user(tx.mem(), s.user_id).map(|u| (u, s)));
    if let Some((user, s)) = live.filter(|_| !force) {
        let r = code_response(&app, &mut tx, lang, &pend, user, &s, now);
        return tx.finish(r);
    }
    if none {
        return tx.finish(redirect_error(&app, ru, state, "login_required"));
    }
    tx.apply(Event::PendingNew {
        key: key_of(&id),
        p: pend,
    });
    tx.finish(login_form(lang, &id, &client.client_id, None).into_response())
}

async fn authorize_post(State(app): State<App>, headers: HeaderMap, body: Bytes) -> Response {
    let Ok(p) = params(&body) else {
        return error_page(
            StatusCode::BAD_REQUEST,
            Lang::negotiate(None, accept_language(&headers)),
            Msg::InvalidRequest,
        );
    };
    // The form carries the language chosen on the first page or with the switch.
    let lang = p
        .get("lang")
        .and_then(|l| Lang::from_code(l))
        .unwrap_or_else(|| Lang::negotiate(None, accept_language(&headers)));
    let Some(req) = p.get("request") else {
        return error_page(StatusCode::BAD_REQUEST, lang, Msg::InvalidRequest);
    };
    let key = key_of(req);
    let now = app.now();
    let client_id = match app.lock().mem.pending.get(&key) {
        Some(x) if x.expires_at > now => x.client_id.clone(),
        _ => return error_page(StatusCode::BAD_REQUEST, lang, Msg::Expired),
    };
    let (Some(login), Some(pw)) = (p.get("login"), p.get("password")) else {
        // The language switch: the same form again, in the chosen language; nothing else changes.
        if p.contains_key("lang") && !p.contains_key("login") && !p.contains_key("password") {
            return login_form(lang, req, &client_id, None).into_response();
        }
        return error_page(StatusCode::BAD_REQUEST, lang, Msg::InvalidRequest);
    };

    // The slow hash runs without holding the lock.
    let found = app.lock().mem.accounts.get(login.as_str()).cloned();
    let hash = found
        .as_ref()
        .map_or(app.0.dummy_hash.clone(), |c| c.password_hash.clone());
    let pw = pw.clone();
    let ok = tokio::task::spawn_blocking(move || verify_password(&hash, &pw))
        .await
        .unwrap_or(false);

    let mut tx = app.tx();
    // The credentials checked must still be the stored ones (no change in between).
    let user = found
        .filter(|c| ok && tx.mem().accounts.get(login.as_str()) == Some(c))
        .and_then(|c| model_user(tx.mem(), c.user_id));
    let previous = session_of(tx.mem(), &headers).map(|(k, _)| k);
    let r = authorize_decide(
        &app,
        &mut tx,
        lang,
        Form {
            req,
            key: &key,
            client_id: &client_id,
            login,
            previous,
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
    client_id: &'a str,
    login: &'a str,
    /// The browser's current session, replaced by the new one (no session fixation).
    previous: Option<String>,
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
        client_id,
        login,
        previous,
    } = f;
    let Some(pend) = tx
        .mem()
        .pending
        .get(key)
        .filter(|x| x.expires_at > now)
        .cloned()
    else {
        return error_page(StatusCode::BAD_REQUEST, lang, Msg::Expired);
    };
    let Some(user) = user else {
        if pend.attempts + 1 >= MAX_ATTEMPTS {
            tx.apply(Event::PendingDrop {
                key: key.to_owned(),
            });
            return error_page(StatusCode::BAD_REQUEST, lang, Msg::TooMany);
        }
        tx.apply(Event::PendingAttempt {
            key: key.to_owned(),
        });
        return (
            StatusCode::UNAUTHORIZED,
            login_form(lang, req, client_id, Some(login)),
        )
            .into_response();
    };
    tx.apply(Event::PendingDrop {
        key: key.to_owned(),
    });
    let Some(client) = client_in(tx.mem(), &pend.client_id) else {
        return error_page(StatusCode::BAD_REQUEST, lang, Msg::UnknownApp);
    };
    // The model decides: deleted account, application not enabled for the organization.
    if !login_allowed(&tx.mem().model, &user, client.num) {
        return redirect_error(
            app,
            &pend.redirect_uri,
            pend.state.as_deref(),
            "access_denied",
        );
    }
    // A new session for this browser.
    let (Ok(cookie), Ok(sid)) = (random_token(), random_token()) else {
        return error_page(StatusCode::INTERNAL_SERVER_ERROR, lang, Msg::Unavailable);
    };
    if let Some(old) = previous {
        tx.apply(Event::SessionEnd { key: old });
    }
    let s = Session {
        user_id: user.id,
        sid,
        auth_time: now,
        expires_at: now + app.0.cfg.session_ttl,
    };
    tx.apply(Event::SessionNew {
        key: key_of(&cookie),
        s: s.clone(),
    });
    let mut r = code_response(app, tx, lang, &pend, user, &s, now);
    set_session_cookie(&mut r, &cookie, app.0.cfg.session_ttl);
    r
}

/// Redirect to the application with a new code for `user`, whose session is `s`.
fn code_response(
    app: &App,
    tx: &mut Tx,
    lang: Lang,
    pend: &Pending,
    user: User,
    s: &Session,
    now: u64,
) -> Response {
    let Some(client) = client_in(tx.mem(), &pend.client_id) else {
        return error_page(StatusCode::BAD_REQUEST, lang, Msg::UnknownApp);
    };
    if !login_allowed(&tx.mem().model, &user, client.num) {
        return redirect_error(
            app,
            &pend.redirect_uri,
            pend.state.as_deref(),
            "access_denied",
        );
    }
    let Ok((code, ckey, grant)) = oidc_core::prepare(
        &client.client_id,
        user.id,
        &pend.redirect_uri,
        &pend.challenge,
        "S256",
        now,
    ) else {
        return error_page(StatusCode::INTERNAL_SERVER_ERROR, lang, Msg::Unavailable);
    };
    tx.apply(Event::CodeIssued {
        key: ckey,
        grant,
        meta: CodeMeta {
            nonce: pend.nonce.clone(),
            scope: pend.scope.clone(),
            auth_time: Some(s.auth_time),
            sid: Some(s.sid.clone()),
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
    let bad = |m| error_page(StatusCode::BAD_REQUEST, lang, m);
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
        return tx.finish(Html(ui::signout_confirm(lang, &hidden)).into_response());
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
        None => Html(ui::signed_out(lang)).into_response(),
    };
    clear_session_cookie(&mut r);
    tx.finish(r)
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
/// a secret, `client_id` alone for public clients. A used assertion is recorded in `tx`
/// and refused afterwards.
fn authenticate_client(
    app: &App,
    tx: &mut Tx,
    headers: &HeaderMap,
    p: &HashMap<String, String>,
) -> Result<Client, Response> {
    let bad = || oauth_error(StatusCode::UNAUTHORIZED, "invalid_client");
    if p.contains_key("client_secret") {
        return Err(bad()); // client_secret_post is not offered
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
            };
            Some(app.0.keys.sign(&c).map_err(|_| server())?)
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
    let (Some(code), Some(ru), Some(verifier)) =
        (p.get("code"), p.get("redirect_uri"), p.get("code_verifier"))
    else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_request");
    };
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
    let auds: Vec<&str> = app
        .0
        .cfg
        .clients
        .iter()
        .map(|c| c.client_id.as_str())
        .collect();
    let c: AccessClaims = app.0.keys.verify_for(tok, app.issuer(), &auds).ok()?;
    let tid: u64 = c.jti.parse().ok()?;
    let uid: u64 = c.sub.parse().ok()?;
    let g = app.lock();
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
    let uid: u64 = c.sub.parse().unwrap_or(u64::MAX);
    let email = app
        .lock()
        .mem
        .accounts
        .values()
        .find(|c| c.user_id == uid)
        .and_then(|c| c.email.clone());
    if let Some(e) = email {
        v["email"] = Value::String(e);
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
    // Sign-in is not administration; applications carry settings, see `/admin/apps`.
    if matches!(
        act,
        Action::Login { .. }
            | Action::RegisterApp { .. }
            | Action::RetireApp { .. }
            | Action::UpdateApp { .. }
    ) {
        return admin_error(StatusCode::BAD_REQUEST, "invalid_request");
    }
    let mut tx = app.tx();
    if !authz::authorize(&admin.policy, &tx.mem().model, &actor, &act) {
        return admin_error(StatusCode::FORBIDDEN, "forbidden");
    }
    tx.apply(Event::Model { actor, act });
    let ok = Json(json!({ "applied": true })).into_response();
    if matches!(act, Action::DeleteUser { .. }) {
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
    id: &str,
    num: u64,
    s: AppSettings,
    keep: Option<[u8; 32]>,
) -> Result<(AppRec, Option<String>), Response> {
    let bad = |e: &str| admin_error(StatusCode::BAD_REQUEST, e);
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
    let (rec, secret) = match app_rec(m, &r.client_id, num, r.settings, None) {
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
    let (rec, secret) = match app_rec(m, &id, cur.num, s, cur.secret_sha256) {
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
    password: String,
    email: Option<String>,
}

/// `POST /admin/credentials`: set the login, password and e-mail of an account of the
/// model (creating its credentials or resetting them), and sign it out everywhere.
/// Allowed exactly when the model allows the acting account to revoke the target's
/// tokens: same organization, not more powerful, user-management permission. So an
/// organization administrator can never take over an operator or another
/// organization's account by resetting its password.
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
    if !password_ok(&r.password) {
        return admin_error(StatusCode::BAD_REQUEST, "weak_password");
    }
    let act = Action::RevokeTokens { target: r.user_id };
    // Decide before the slow hash, and again on the state it is applied to.
    if !authz::authorize(&admin.policy, &app.lock().mem.model, &actor, &act) {
        return admin_error(StatusCode::FORBIDDEN, "forbidden");
    }
    let hash = match hash_off_thread(r.password).await {
        Ok(h) => h,
        Err(resp) => return resp,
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
    tx.apply(Event::Model { actor, act });
    tx.apply(Event::AccountSet {
        login: r.login,
        cred: Cred {
            user_id: r.user_id,
            password_hash: hash,
            email: r.email,
        },
    });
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
    let found = app
        .lock()
        .mem
        .accounts
        .iter()
        .find(|(_, c)| c.user_id == uid)
        .map(|(l, c)| (l.clone(), c.clone()));
    let Some((login, cred)) = found else {
        return admin_error(StatusCode::FORBIDDEN, "forbidden");
    };
    let (h, cur) = (cred.password_hash.clone(), r.current_password);
    let ok = tokio::task::spawn_blocking(move || verify_password(&h, &cur))
        .await
        .unwrap_or(false);
    if !ok {
        let mut tx = app.tx();
        tx.apply(Event::RevokeToken { id: tid });
        return tx.finish(admin_error(StatusCode::FORBIDDEN, "invalid_password"));
    }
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
