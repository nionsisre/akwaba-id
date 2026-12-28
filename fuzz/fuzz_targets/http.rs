//! The whole HTTP server, driven by sequences of requests.
//!
//! Each input is a list of steps run against a fresh in-memory server. Values seen in
//! responses (codes, tokens, sign-in request ids) go into a pool that later steps can
//! reuse, so the fuzzer reaches the token, refresh, revocation and administration paths
//! and not only the parsers.
//!
//! Oracle: no panic (fuzzing builds keep overflow checks) and never a 5xx answer, since
//! without a database no internal failure is legitimate.

#![no_main]

use arbitrary::Arbitrary;
use authz::{Scope, User};
use axum::body::Body;
use axum::http::{Request, header};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use http_body_util::BodyExt;
use libfuzzer_sys::fuzz_target;
use server::{Account, AdminConfig, App, Client, Config, LevelPolicy};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};
use tokens::{KeySet, SignKey};
use tower::ServiceExt;

const ISS: &str = "https://id.example";
const RU: &str = "https://app.example/cb";
// RFC 7636, appendix B.
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const SECRET: &str = "backend-secret-value";
const PASSWORD: &str = "correct horse";

const PATHS: &[&str] = &[
    "/authorize",
    "/token",
    "/userinfo",
    "/revoke",
    "/jwks",
    "/.well-known/openid-configuration",
    "/admin/state",
    "/admin/actions",
    "/admin/credentials",
    "/account/password",
];
const METHODS: &[&str] = &["GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS"];
const CTYPES: &[&str] = &[
    "application/x-www-form-urlencoded",
    "application/json",
    "text/plain",
    "",
];
const KEYS: &[&str] = &[
    "response_type",
    "client_id",
    "redirect_uri",
    "scope",
    "state",
    "nonce",
    "code_challenge",
    "code_challenge_method",
    "request",
    "login",
    "password",
    "grant_type",
    "code",
    "code_verifier",
    "refresh_token",
    "token",
    "token_type_hint",
    "client_secret",
    "prompt",
    "max_age",
];
const KNOWN: &[&str] = &[
    "code",
    "web",
    "backend",
    "console",
    RU,
    "openid email",
    "openid",
    CHALLENGE,
    "S256",
    "plain",
    VERIFIER,
    "authorization_code",
    "refresh_token",
    "operator",
    "alice",
    "bob",
    "carol",
    PASSWORD,
    SECRET,
    "access_token",
    "",
];

/// Precomputed once: hashing is the slow part of building a server.
static PASSWORD_HASH: LazyLock<String> = LazyLock::new(|| server::hash_password(PASSWORD).unwrap());
/// With `FUZZ_STATS` set, every answer is printed as `method path status`, to check
/// which paths a corpus reaches.
static STATS: LazyLock<bool> = LazyLock::new(|| std::env::var_os("FUZZ_STATS").is_some());
static RT: LazyLock<tokio::runtime::Runtime> = LazyLock::new(|| {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
});

fn config() -> Config {
    let digest: [u8; 32] = URL_SAFE_NO_PAD
        .decode(server::secret_digest(SECRET))
        .unwrap()
        .try_into()
        .unwrap();
    let pw = PASSWORD_HASH.clone();
    let user = |id, scope, level| User { id, scope, level };
    Config {
        issuer: ISS.into(),
        clients: vec![
            Client {
                client_id: "web".into(),
                num: 1,
                redirect_uris: vec![RU.into()],
                secret_sha256: None,
                keys: vec![],
                exchange_to: vec![],
                post_logout_redirect_uris: vec![],
                consent: false,
                pkce_optional: false,
                secret_post: false,
                id_token_alg: None,
            },
            Client {
                client_id: "backend".into(),
                num: 2,
                redirect_uris: vec![RU.into()],
                secret_sha256: Some(digest),
                keys: vec![],
                exchange_to: vec![],
                post_logout_redirect_uris: vec![],
                consent: false,
                pkce_optional: false,
                secret_post: false,
                id_token_alg: None,
            },
            Client {
                client_id: "console".into(),
                num: 3,
                redirect_uris: vec![RU.into()],
                secret_sha256: None,
                keys: vec![],
                exchange_to: vec![],
                post_logout_redirect_uris: vec![],
                consent: false,
                pkce_optional: false,
                secret_post: false,
                id_token_alg: None,
            },
        ],
        accounts: vec![
            Account {
                login: "operator".into(),
                password_hash: pw.clone(),
                user: user(1, Scope::Central, 1),
                email: None,
                directory: None,
            },
            Account {
                login: "alice".into(),
                password_hash: pw.clone(),
                user: user(4, Scope::Org(7), 20),
                email: Some("a@example.org".into()),
                directory: None,
            },
            Account {
                login: "bob".into(),
                password_hash: pw.clone(),
                user: user(3, Scope::Org(8), 20),
                email: None,
                directory: None,
            },
            Account {
                login: "carol".into(),
                password_hash: pw,
                user: user(5, Scope::Org(7), 5),
                email: None,
                directory: None,
            },
        ],
        access_ttl: 300,
        id_ttl: 300,
        refresh_ttl: 86400,
        session_ttl: 28800,
        trusted_proxies: vec![],
        access_log: false,
        providers: vec![],
        upstream: None,
        directories: vec![],
        provision: vec![],
        saml: None,
        outbox: None,
        totp_key: None,
        metrics_token: Some("metrics-token-for-the-tests-0123456789".into()),
        admin: Some(AdminConfig {
            client_id: "console".into(),
            policy: LevelPolicy {
                manage_users: 10,
                manage_org_apps: 10,
                manage_app_roles: 10,
                manage_apps: 10,
            },
        }),
        branding: Default::default(),
    }
}

fn model(cfg: &Config) -> authz::State {
    authz::State {
        users: cfg.accounts.iter().map(|a| a.user).collect(),
        org_apps: vec![(7, 1), (7, 2), (7, 3), (8, 1)],
        app_roles: vec![
            (4, 1, 2),
            (4, 2, 1),
            (3, 1, 3),
            (5, 1, 5),
            (5, 3, 1),
            (1, 3, 1),
        ],
        tokens: vec![],
        apps: vec![],
    }
}

#[derive(Arbitrary, Debug)]
enum Val {
    Known(u8),
    /// Any value seen in an answer.
    Pool(u8),
    /// A value of one kind, newest first.
    Code(u8),
    Access(u8),
    Refresh(u8),
    IdToken(u8),
    Request(u8),
    Text(String),
    Number(u64),
}

/// Values kept from answers, by kind.
#[derive(Default)]
struct Pool {
    code: Vec<String>,
    access: Vec<String>,
    refresh: Vec<String>,
    id_token: Vec<String>,
    request: Vec<String>,
}

fn newest(v: &[String], i: u8) -> String {
    if v.is_empty() {
        String::new()
    } else {
        v[v.len() - 1 - usize::from(i) % v.len()].clone()
    }
}

fn keep(v: &mut Vec<String>, s: String) {
    v.push(s);
    if v.len() > 16 {
        v.remove(0);
    }
}

#[derive(Arbitrary, Debug)]
enum Auth {
    None,
    Bearer(Val),
    Basic(Val, Val),
    Raw(String),
}

#[derive(Arbitrary, Debug)]
enum Json {
    Action {
        kind: u8,
        a: u64,
        b: u64,
        c: u64,
        org: Option<u64>,
    },
    Credentials {
        login: Val,
        user_id: u64,
        password: Val,
        email: Option<Val>,
    },
    Password {
        current: Val,
        new: Val,
    },
    Raw(String),
}

#[derive(Arbitrary, Debug)]
enum Step {
    /// A request whose query and form fields come from the parameter names the server knows.
    Request {
        method: u8,
        path: u8,
        query: Vec<(u8, Val)>,
        form: Vec<(u8, Val)>,
        auth: Auth,
        ctype: u8,
    },
    /// An administration or account request with a JSON body.
    Json {
        path: u8,
        body: Json,
        auth: Auth,
    },
    /// Anything at all.
    Raw {
        method: u8,
        uri: String,
        ctype: String,
        body: Vec<u8>,
        auth: Auth,
    },
    /// Start a sign-in (GET /authorize with valid parameters) for a client.
    Start {
        client: u8,
    },
    /// Complete a pending sign-in.
    SignIn {
        request: u8,
        login: u8,
        good_password: bool,
    },
    /// Exchange a pooled code with the right verifier.
    Exchange {
        client: u8,
        code: u8,
        secret: bool,
    },
    /// A complete sign-in of an account on a client: authorization, form, code exchange.
    Login {
        client: u8,
        login: u8,
    },
    /// A request carrying one of the access tokens obtained so far.
    Authed {
        path: u8,
        token: u8,
        body: Json,
    },
    Refresh {
        client: u8,
        token: u8,
        secret: bool,
    },
    Revoke {
        client: u8,
        refresh: bool,
        token: u8,
        secret: bool,
    },
    Clock(u16),
}

struct Run {
    app: App,
    clock: Arc<AtomicU64>,
    pool: Pool,
}

impl Run {
    fn val(&self, v: &Val) -> String {
        match v {
            Val::Known(i) => KNOWN[usize::from(*i) % KNOWN.len()].to_owned(),
            Val::Pool(i) => {
                let p = &self.pool;
                let all: Vec<String> = [&p.code, &p.access, &p.refresh, &p.id_token, &p.request]
                    .into_iter()
                    .flatten()
                    .cloned()
                    .collect();
                newest(&all, *i)
            }
            Val::Code(i) => newest(&self.pool.code, *i),
            Val::Access(i) => newest(&self.pool.access, *i),
            Val::Refresh(i) => newest(&self.pool.refresh, *i),
            Val::IdToken(i) => newest(&self.pool.id_token, *i),
            Val::Request(i) => newest(&self.pool.request, *i),
            Val::Text(s) => s.clone(),
            Val::Number(n) => n.to_string(),
        }
    }

    fn auth(&self, a: &Auth) -> Option<String> {
        match a {
            Auth::None => None,
            Auth::Bearer(v) => Some(format!("Bearer {}", self.val(v))),
            Auth::Basic(u, p) => Some(format!(
                "Basic {}",
                STANDARD.encode(format!("{}:{}", self.val(u), self.val(p)))
            )),
            Auth::Raw(s) => Some(s.clone()),
        }
    }

    fn form(&self, fields: &[(u8, Val)]) -> String {
        let mut ser = form_urlencoded::Serializer::new(String::new());
        for (k, v) in fields {
            ser.append_pair(KEYS[usize::from(*k) % KEYS.len()], &self.val(v));
        }
        ser.finish()
    }

    fn send(&mut self, method: &str, uri: &str, ctype: &str, body: Vec<u8>, auth: Option<String>) {
        let mut b = Request::builder().method(method).uri(uri);
        if !ctype.is_empty() {
            b = b.header(header::CONTENT_TYPE, ctype);
        }
        if let Some(a) = auth {
            b = b.header(header::AUTHORIZATION, a);
        }
        // Requests the HTTP layer itself would refuse never reach the server.
        let Ok(req) = b.body(Body::from(body)) else {
            return;
        };
        let router = server::router(self.app.clone());
        let (status, location, text) = RT.block_on(async move {
            let r = router.oneshot(req).await.unwrap();
            let status = r.status();
            let location = r
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let bytes = r.into_body().collect().await.unwrap().to_bytes();
            (
                status,
                location,
                String::from_utf8_lossy(&bytes).into_owned(),
            )
        });
        assert!(!status.is_server_error(), "{method} {uri}: {status} {text}");
        if *STATS {
            eprintln!(
                "STAT {method} {} {}",
                uri.split('?').next().unwrap_or(""),
                status.as_u16()
            );
        }
        self.harvest(location.as_deref(), &text);
    }

    /// Keep the values a client would keep: codes from redirects, tokens from JSON
    /// answers, sign-in request ids from forms.
    fn harvest(&mut self, location: Option<&str>, body: &str) {
        if let Some(q) = location.and_then(|l| l.split_once('?')).map(|x| x.1) {
            for (k, v) in form_urlencoded::parse(q.as_bytes()) {
                if k == "code" {
                    keep(&mut self.pool.code, v.into_owned());
                }
            }
        }
        if let Ok(serde_json::Value::Object(m)) = serde_json::from_str(body) {
            let p = &mut self.pool;
            for (k, v) in [
                ("access_token", &mut p.access),
                ("refresh_token", &mut p.refresh),
                ("id_token", &mut p.id_token),
            ] {
                if let Some(serde_json::Value::String(s)) = m.get(k) {
                    keep(v, s.clone());
                }
            }
        }
        let k = "name=\"request\" value=\"";
        if let Some(i) = body.find(k) {
            if let Some(id) = body[i + k.len()..].split('"').next() {
                keep(&mut self.pool.request, id.to_owned());
            }
        }
    }

    /// HTTP Basic with the confidential client's secret, or `client_id` in the form.
    fn client_auth(
        &self,
        client: &str,
        secret: bool,
        ser: &mut form_urlencoded::Serializer<String>,
    ) -> Option<String> {
        if secret {
            Some(format!(
                "Basic {}",
                STANDARD.encode(format!("{client}:{SECRET}"))
            ))
        } else {
            ser.append_pair("client_id", client);
            None
        }
    }

    fn json(&self, body: &Json) -> String {
        match body {
            Json::Action { kind, a, b, c, org } => {
                let scope = match org {
                    Some(o) => serde_json::json!({ "Org": o }),
                    None => serde_json::json!("Central"),
                };
                let v = match kind % 8 {
                    0 => serde_json::json!({"Invite": {"id": a, "scope": scope, "level": b}}),
                    1 => serde_json::json!({"EnableApp": {"org": a, "client": b}}),
                    2 => serde_json::json!({"DisableApp": {"org": a, "client": b}}),
                    3 => serde_json::json!({"GrantRole": {"target": a, "client": b, "rank": c}}),
                    4 => serde_json::json!({"RevokeRole": {"target": a, "client": b, "rank": c}}),
                    5 => serde_json::json!({"DeleteUser": {"target": a}}),
                    6 => serde_json::json!({"RevokeTokens": {"target": a}}),
                    _ => serde_json::json!({"Login": {"client": a, "token_id": b}}),
                };
                v.to_string()
            }
            Json::Credentials { login, user_id, password, email } => {
                let mut v = serde_json::json!({"login": self.val(login), "user_id": user_id, "password": self.val(password)});
                if let Some(e) = email {
                    v["email"] = serde_json::json!(self.val(e));
                }
                v.to_string()
            }
            Json::Password { current, new } => {
                serde_json::json!({"current_password": self.val(current), "new_password": self.val(new)}).to_string()
            }
            Json::Raw(s) => s.clone(),
        }
    }

    fn step(&mut self, s: &Step) {
        match s {
            Step::Request {
                method,
                path,
                query,
                form,
                auth,
                ctype,
            } => {
                let mut uri = PATHS[usize::from(*path) % PATHS.len()].to_owned();
                if !query.is_empty() {
                    uri = format!("{uri}?{}", self.form(query));
                }
                let body = self.form(form).into_bytes();
                let auth = self.auth(auth);
                self.send(
                    METHODS[usize::from(*method) % METHODS.len()],
                    &uri,
                    CTYPES[usize::from(*ctype) % CTYPES.len()],
                    body,
                    auth,
                );
            }
            Step::Json { path, body, auth } => {
                let uri = [
                    "/admin/actions",
                    "/admin/credentials",
                    "/account/password",
                    "/admin/state",
                ][usize::from(*path) % 4];
                let body = self.json(body).into_bytes();
                let auth = self.auth(auth);
                self.send("POST", uri, "application/json", body, auth);
            }
            Step::Raw {
                method,
                uri,
                ctype,
                body,
                auth,
            } => {
                let auth = self.auth(auth);
                self.send(
                    METHODS[usize::from(*method) % METHODS.len()],
                    uri,
                    ctype,
                    body.clone(),
                    auth,
                );
            }
            Step::Start { client } => {
                let client = ["web", "backend", "console"][usize::from(*client) % 3];
                let mut ser = form_urlencoded::Serializer::new(String::new());
                ser.append_pair("response_type", "code")
                    .append_pair("client_id", client)
                    .append_pair("redirect_uri", RU)
                    .append_pair("scope", "openid email")
                    .append_pair("state", "st")
                    .append_pair("nonce", "n")
                    .append_pair("code_challenge", CHALLENGE)
                    .append_pair("code_challenge_method", "S256");
                self.send(
                    "GET",
                    &format!("/authorize?{}", ser.finish()),
                    "",
                    Vec::new(),
                    None,
                );
            }
            Step::SignIn {
                request,
                login,
                good_password,
            } => {
                let login =
                    ["operator", "alice", "bob", "carol", "nobody"][usize::from(*login) % 5];
                let password = if *good_password {
                    PASSWORD
                } else {
                    "wrong password"
                };
                let mut ser = form_urlencoded::Serializer::new(String::new());
                ser.append_pair("request", &self.val(&Val::Request(*request)))
                    .append_pair("login", login)
                    .append_pair("password", password);
                self.send(
                    "POST",
                    "/authorize",
                    CTYPES[0],
                    ser.finish().into_bytes(),
                    None,
                );
            }
            Step::Exchange {
                client,
                code,
                secret,
            } => {
                let client = ["web", "backend", "console"][usize::from(*client) % 3];
                let mut ser = form_urlencoded::Serializer::new(String::new());
                ser.append_pair("grant_type", "authorization_code")
                    .append_pair("code", &self.val(&Val::Code(*code)))
                    .append_pair("redirect_uri", RU)
                    .append_pair("code_verifier", VERIFIER);
                let auth = if *secret {
                    Some(format!(
                        "Basic {}",
                        STANDARD.encode(format!("{client}:{SECRET}"))
                    ))
                } else {
                    ser.append_pair("client_id", client);
                    None
                };
                self.send("POST", "/token", CTYPES[0], ser.finish().into_bytes(), auth);
            }
            Step::Login { client, login } => {
                self.step(&Step::Start { client: *client });
                self.step(&Step::SignIn {
                    request: 0,
                    login: *login,
                    good_password: true,
                });
                self.step(&Step::Exchange {
                    client: *client,
                    code: 0,
                    secret: client % 3 == 1,
                });
            }
            Step::Authed { path, token, body } => {
                let (method, uri) = [
                    ("GET", "/userinfo"),
                    ("POST", "/userinfo"),
                    ("GET", "/admin/state"),
                    ("POST", "/admin/actions"),
                    ("POST", "/admin/credentials"),
                    ("POST", "/account/password"),
                ][usize::from(*path) % 6];
                let body = if method == "POST" && uri != "/userinfo" {
                    self.json(body).into_bytes()
                } else {
                    Vec::new()
                };
                let auth = Some(format!("Bearer {}", self.val(&Val::Access(*token))));
                self.send(
                    method,
                    uri,
                    if body.is_empty() {
                        ""
                    } else {
                        "application/json"
                    },
                    body,
                    auth,
                );
            }
            Step::Refresh {
                client,
                token,
                secret,
            } => {
                let client = ["web", "backend", "console"][usize::from(*client) % 3];
                let mut ser = form_urlencoded::Serializer::new(String::new());
                ser.append_pair("grant_type", "refresh_token")
                    .append_pair("refresh_token", &self.val(&Val::Refresh(*token)));
                let auth = self.client_auth(client, *secret, &mut ser);
                self.send("POST", "/token", CTYPES[0], ser.finish().into_bytes(), auth);
            }
            Step::Revoke {
                client,
                refresh,
                token,
                secret,
            } => {
                let client = ["web", "backend", "console"][usize::from(*client) % 3];
                let t = if *refresh {
                    Val::Refresh(*token)
                } else {
                    Val::Access(*token)
                };
                let mut ser = form_urlencoded::Serializer::new(String::new());
                ser.append_pair("token", &self.val(&t));
                let auth = self.client_auth(client, *secret, &mut ser);
                self.send(
                    "POST",
                    "/revoke",
                    CTYPES[0],
                    ser.finish().into_bytes(),
                    auth,
                );
            }
            Step::Clock(d) => {
                self.clock.fetch_add(u64::from(*d), Ordering::SeqCst);
            }
        }
    }
}

fuzz_target!(|steps: Vec<Step>| {
    if steps.len() > 48 {
        return;
    }
    let clock = Arc::new(AtomicU64::new(1_900_000_000));
    let c = clock.clone();
    let cfg = config();
    let m = model(&cfg);
    let keys = KeySet::new(SignKey::from_seed(&[7u8; 32]).unwrap());
    let app = App::new(cfg, keys, m, Arc::new(move || c.load(Ordering::SeqCst))).unwrap();
    let mut run = Run {
        app,
        clock,
        pool: Pool::default(),
    };
    for s in &steps {
        run.step(s);
    }
});
