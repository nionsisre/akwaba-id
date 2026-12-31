//! End-to-end tests of the HTTP server, through the router, without a network socket.

use authz::{Action, Perm, Scope, User};
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use http_body_util::BodyExt;
use serde_json::Value;
use server::{Account, AdminConfig, App, Client, Config, LevelPolicy};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokens::{AccessClaims, IdClaims, KeySet, SignKey};
use tower::ServiceExt;

const ISS: &str = "https://id.example";
const RU: &str = "https://app.example/cb";
// RFC 7636, appendix B.
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const SECRET: &str = "backend-secret-value";

const OPERATOR: User = User {
    id: 1,
    scope: Scope::Central,
    level: 1,
};
const ALICE: User = User {
    id: 4,
    scope: Scope::Org(7),
    level: 20,
};
const BOB: User = User {
    id: 3,
    scope: Scope::Org(8),
    level: 20,
};
/// Administrator of organization 7.
const CAROL: User = User {
    id: 5,
    scope: Scope::Org(7),
    level: 5,
};

struct T {
    app: App,
    router: Router,
    clock: Arc<AtomicU64>,
    verify_keys: KeySet,
    db: String,
    mail: Arc<Mailbox>,
}

/// The test outbox: messages are kept, in order, as (to, subject, text).
#[derive(Default)]
struct Mailbox(std::sync::Mutex<Vec<(String, String, String)>>);

impl server::mail::Outbox for Mailbox {
    fn send(&self, to: &str, subject: &str, text: &str) {
        self.0
            .lock()
            .unwrap()
            .push((to.into(), subject.into(), text.into()));
    }
}

/// Every test runs on a database. At the end, the state rebuilt from the database
/// must equal the live state: replay is exact, whatever the test did.
impl Drop for T {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            let again = open(&self.db, self.clock.clone(), self.mail.clone());
            assert!(
                self.app.same_state(&again),
                "state rebuilt from the database differs from the live state"
            );
        }
        for ext in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{ext}", self.db));
        }
    }
}

fn policy(level: u64, _: Perm) -> bool {
    level <= 10
}

const SEED: [u8; 32] = [7u8; 32];

fn config() -> Config {
    let pw = server::hash_password("correct horse").unwrap();
    let mut secret = [0u8; 32];
    secret.copy_from_slice(&sha2_digest(SECRET));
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
                post_logout_redirect_uris: vec!["https://app.example/bye".into()],
                consent: false,
                pkce_optional: false,
                secret_post: false,
                id_token_alg: None,
            },
            Client {
                client_id: "backend".into(),
                num: 2,
                redirect_uris: vec![RU.into()],
                secret_sha256: Some(secret),
                keys: vec![],
                exchange_to: vec!["web".into()],
                post_logout_redirect_uris: vec![],
                consent: false,
                pkce_optional: true,
                secret_post: false,
                id_token_alg: Some(tokens::Alg::RS256),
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
            Client {
                client_id: "poster".into(),
                num: 5,
                redirect_uris: vec![RU.into()],
                secret_sha256: Some(secret),
                keys: vec![],
                exchange_to: vec![],
                post_logout_redirect_uris: vec![],
                consent: false,
                pkce_optional: false,
                secret_post: true,
                id_token_alg: None,
            },
            Client {
                client_id: "agent".into(),
                num: 4,
                redirect_uris: vec![RU.into()],
                secret_sha256: None,
                keys: vec![tokens::ClientKey::from_jwk(&agent_key().jwk()).unwrap()],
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
                user: OPERATOR,
                email: None,
                directory: None,
            },
            Account {
                login: "alice".into(),
                password_hash: pw.clone(),
                user: ALICE,
                email: Some("alice@example.org".into()),
                directory: None,
            },
            Account {
                login: "bob".into(),
                password_hash: pw.clone(),
                user: BOB,
                email: None,
                directory: None,
            },
            Account {
                login: "carol".into(),
                password_hash: pw,
                user: CAROL,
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

/// Private key of the `agent` client, which the server never sees.
const AGENT_SEED: [u8; 32] = [9u8; 32];

fn agent_key() -> SignKey {
    SignKey::from_seed(&AGENT_SEED).unwrap()
}

fn agent_assertion(seed: [u8; 32], aud: &str, jti: &str, exp: u64) -> String {
    KeySet::new(SignKey::from_seed(&seed).unwrap())
        .sign(&serde_json::json!({"iss": "agent", "sub": "agent", "aud": aud, "exp": exp, "jti": jti}))
        .unwrap()
}

fn model() -> authz::State {
    authz::State {
        users: vec![OPERATOR, ALICE, BOB, CAROL],
        org_apps: vec![(7, 1), (7, 2), (7, 3), (7, 4)],
        app_roles: vec![(4, 1, 2), (4, 2, 1), (3, 1, 3), (5, 1, 5)],
        tokens: vec![],
        apps: vec![],
        providers: vec![],
        links: vec![],
    }
}

/// The RS256 key of the tests, made once (RSA key generation is slow).
static RSA_DER: std::sync::LazyLock<Vec<u8>> =
    std::sync::LazyLock::new(|| tokens::rsa_pkcs8().unwrap());

/// The server's keys: the Ed25519 signing key, and the RS256 key for ID tokens.
fn server_keys() -> KeySet {
    let mut keys = KeySet::new(SignKey::from_seed(&SEED).unwrap());
    keys.add_id_token_key(SignKey::from_rsa_pkcs8(&RSA_DER).unwrap())
        .unwrap();
    keys
}

fn open(db: &str, clock: Arc<AtomicU64>, mail: Arc<Mailbox>) -> App {
    let keys = server_keys();
    App::open(
        Config {
            outbox: Some(mail),
            totp_key: Some(Arc::new(server::totp::SecretKey::new(&[9u8; 32]).unwrap())),
            ..config()
        },
        keys,
        model(),
        Arc::new(move || clock.load(Ordering::SeqCst)),
        db,
    )
    .unwrap()
}

fn setup() -> T {
    let mut r = [0u8; 8];
    getrandom::fill(&mut r).unwrap();
    let db = std::env::temp_dir()
        .join(format!("idp-test-{}.db", u64::from_le_bytes(r)))
        .to_string_lossy()
        .into_owned();
    let clock = Arc::new(AtomicU64::new(1_900_000_000));
    let mail = Arc::new(Mailbox::default());
    let app = open(&db, clock.clone(), mail.clone());
    T {
        mail,
        router: server::router(app.clone()),
        app,
        clock,
        verify_keys: server_keys(),
        db,
    }
}

/// Stop the server and start a new one on the same database.
fn restart(t: &mut T) {
    t.app = open(&t.db, t.clock.clone(), t.mail.clone());
    t.router = server::router(t.app.clone());
}

fn sha2_digest(s: &str) -> Vec<u8> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    URL_SAFE_NO_PAD.decode(server::secret_digest(s)).unwrap()
}

struct Resp {
    status: StatusCode,
    headers: axum::http::HeaderMap,
    body: String,
}

impl Resp {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap()
    }
    fn location(&self) -> Option<String> {
        self.headers
            .get(header::LOCATION)
            .map(|v| v.to_str().unwrap().to_owned())
    }
}

async fn send(t: &T, req: Request<Body>) -> Resp {
    let r = t.router.clone().oneshot(req).await.unwrap();
    let status = r.status();
    let headers = r.headers().clone();
    let body =
        String::from_utf8_lossy(&r.into_body().collect().await.unwrap().to_bytes()).into_owned();
    Resp {
        status,
        headers,
        body,
    }
}

async fn get(t: &T, uri: &str) -> Resp {
    send(t, Request::get(uri).body(Body::empty()).unwrap()).await
}

async fn post(t: &T, uri: &str, form: &[(&str, &str)], auth: Option<String>) -> Resp {
    let mut ser = form_urlencoded::Serializer::new(String::new());
    for (k, v) in form {
        ser.append_pair(k, v);
    }
    let mut b =
        Request::post(uri).header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(a) = auth {
        b = b.header(header::AUTHORIZATION, a);
    }
    send(t, b.body(Body::from(ser.finish())).unwrap()).await
}

fn query(url: &str) -> HashMap<String, String> {
    let q = url.split_once('?').map(|x| x.1).unwrap_or("");
    form_urlencoded::parse(q.as_bytes()).into_owned().collect()
}

fn authorize_uri(client: &str, extra: &[(&str, &str)]) -> String {
    let mut ser = form_urlencoded::Serializer::new(String::new());
    ser.append_pair("response_type", "code")
        .append_pair("client_id", client)
        .append_pair("redirect_uri", RU)
        .append_pair("scope", "openid email")
        .append_pair("state", "st-123")
        .append_pair("nonce", "n-456")
        .append_pair("code_challenge", CHALLENGE)
        .append_pair("code_challenge_method", "S256");
    for (k, v) in extra {
        ser.append_pair(k, v);
    }
    format!("/authorize?{}", ser.finish())
}

fn request_id(form_html: &str) -> String {
    let k = "name=\"request\" value=\"";
    let i = form_html.find(k).unwrap() + k.len();
    form_html[i..].split('"').next().unwrap().to_owned()
}

/// Sign in through the form and return the redirect parameters.
async fn sign_in(t: &T, client: &str, login: &str) -> HashMap<String, String> {
    sign_in_with(t, client, login, "correct horse").await
}

/// Status of a sign-in attempt with `password` (303 on success).
async fn try_password(t: &T, login: &str, password: &str) -> StatusCode {
    let id = request_id(&get(t, &authorize_uri("web", &[])).await.body);
    post(
        t,
        "/authorize",
        &[("request", &id), ("login", login), ("password", password)],
        None,
    )
    .await
    .status
}

async fn sign_in_with(t: &T, client: &str, login: &str, password: &str) -> HashMap<String, String> {
    let r = get(t, &authorize_uri(client, &[])).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let id = request_id(&r.body);
    let r = post(
        t,
        "/authorize",
        &[("request", &id), ("login", login), ("password", password)],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let loc = r.location().unwrap();
    assert!(loc.starts_with(RU));
    query(&loc)
}

async fn exchange(t: &T, code: &str) -> Resp {
    exchange_for(t, "web", code).await
}

async fn exchange_for(t: &T, client: &str, code: &str) -> Resp {
    post(
        t,
        "/token",
        &[
            ("grant_type", "authorization_code"),
            ("client_id", client),
            ("code", code),
            ("redirect_uri", RU),
            ("code_verifier", VERIFIER),
        ],
        None,
    )
    .await
}

/// Sign `login` in to `client` and return the access token.
async fn access_for(t: &T, client: &str, login: &str) -> String {
    let q = sign_in(t, client, login).await;
    let r = exchange_for(t, client, &q["code"]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    r.json()["access_token"].as_str().unwrap().to_owned()
}

async fn admin_get(t: &T, token: Option<&str>) -> Resp {
    let mut b = Request::get("/admin/state");
    if let Some(tok) = token {
        b = b.header(header::AUTHORIZATION, format!("Bearer {tok}"));
    }
    send(t, b.body(Body::empty()).unwrap()).await
}

async fn admin_post(t: &T, token: &str, body: &str) -> Resp {
    admin_json(t, "/admin/actions", token, body).await
}

async fn admin_json(t: &T, uri: &str, token: &str, body: &str) -> Resp {
    let b = Request::post(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json");
    send(t, b.body(Body::from(body.to_owned())).unwrap()).await
}

async fn userinfo(t: &T, access: &str) -> Resp {
    send(
        t,
        Request::get("/userinfo")
            .header(header::AUTHORIZATION, format!("Bearer {access}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await
}

async fn refresh(t: &T, rt: &str) -> Resp {
    post(
        t,
        "/token",
        &[
            ("grant_type", "refresh_token"),
            ("client_id", "web"),
            ("refresh_token", rt),
        ],
        None,
    )
    .await
}

#[tokio::test]
async fn full_code_flow() {
    let t = setup();
    let d = get(&t, "/.well-known/openid-configuration").await;
    assert_eq!(d.status, StatusCode::OK);
    assert_eq!(d.json()["issuer"], ISS);
    let j = get(&t, "/jwks").await.json();
    assert_eq!(j["keys"][0]["crv"], "Ed25519");

    let q = sign_in(&t, "web", "alice").await;
    assert_eq!(q["state"], "st-123");
    assert_eq!(q["iss"], ISS);
    let r = exchange(&t, &q["code"]).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.headers[header::CACHE_CONTROL], "no-store");
    let v = r.json();
    assert_eq!(v["token_type"], "Bearer");
    let id: IdClaims = t
        .verify_keys
        .verify(v["id_token"].as_str().unwrap(), ISS, "web")
        .unwrap();
    assert_eq!(id.sub, "4");
    assert_eq!(id.nonce.as_deref(), Some("n-456"));
    let at: AccessClaims = t
        .verify_keys
        .verify(v["access_token"].as_str().unwrap(), ISS, "web")
        .unwrap();
    // Only Alice's ranks on application 1, as the model's claims say.
    assert_eq!(at.ranks, vec![2]);

    let u = userinfo(&t, v["access_token"].as_str().unwrap()).await;
    assert_eq!(u.status, StatusCode::OK);
    assert_eq!(u.json()["sub"], "4");
    assert_eq!(u.json()["email"], "alice@example.org");
}

#[tokio::test]
async fn wrong_password_then_lockout_of_the_form() {
    let t = setup();
    let id = request_id(&get(&t, &authorize_uri("web", &[])).await.body);
    for i in 1..server::MAX_ATTEMPTS {
        let r = post(
            &t,
            "/authorize",
            &[("request", &id), ("login", "alice"), ("password", "nope")],
            None,
        )
        .await;
        assert_eq!(r.status, StatusCode::UNAUTHORIZED, "attempt {i}");
        assert!(r.location().is_none());
    }
    let r = post(
        &t,
        "/authorize",
        &[("request", &id), ("login", "alice"), ("password", "nope")],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // The form is gone even with the right password.
    let r = post(
        &t,
        "/authorize",
        &[
            ("request", &id),
            ("login", "alice"),
            ("password", "correct horse"),
        ],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // Unknown login: same answer as a wrong password.
    let id = request_id(&get(&t, &authorize_uri("web", &[])).await.body);
    let r = post(
        &t,
        "/authorize",
        &[("request", &id), ("login", "mallory"), ("password", "x")],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn client_and_redirect_errors_are_never_redirected() {
    let t = setup();
    let r = get(&t, &authorize_uri("nobody", &[])).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.location().is_none());
    let bad = authorize_uri("web", &[]).replace("app.example%2Fcb", "app.example%2Fcb%2F..%2Fevil");
    let r = get(&t, &bad).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.location().is_none());
    // Duplicated parameter.
    let r = get(&t, &format!("{}&client_id=web", authorize_uri("web", &[]))).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.location().is_none());
}

#[tokio::test]
async fn protocol_errors_redirect_with_state_and_iss() {
    let t = setup();
    let plain = authorize_uri("web", &[])
        .replace("code_challenge_method=S256", "code_challenge_method=plain");
    let r = get(&t, &plain).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let q = query(&r.location().unwrap());
    assert_eq!(q["error"], "invalid_request");
    assert_eq!(q["state"], "st-123");
    assert_eq!(q["iss"], ISS);
    let r = get(&t, &authorize_uri("web", &[("prompt", "none")])).await;
    assert_eq!(query(&r.location().unwrap())["error"], "login_required");
    let r = get(
        &t,
        &authorize_uri("web", &[]).replace("openid+email", "email"),
    )
    .await;
    assert_eq!(query(&r.location().unwrap())["error"], "invalid_scope");
}

#[tokio::test]
async fn model_refuses_application_not_enabled_for_the_organization() {
    let t = setup();
    // Bob holds a rank on application 1, but organization 8 has not enabled it.
    let r = get(&t, &authorize_uri("web", &[])).await;
    let id = request_id(&r.body);
    let r = post(
        &t,
        "/authorize",
        &[
            ("request", &id),
            ("login", "bob"),
            ("password", "correct horse"),
        ],
        None,
    )
    .await;
    let q = query(&r.location().unwrap());
    assert_eq!(q["error"], "access_denied");
    assert!(!q.contains_key("code"));
}

#[tokio::test]
async fn code_replay_revokes_the_first_tokens() {
    let t = setup();
    let q = sign_in(&t, "web", "alice").await;
    let first = exchange(&t, &q["code"]).await.json();
    let again = exchange(&t, &q["code"]).await;
    assert_eq!(again.status, StatusCode::BAD_REQUEST);
    assert_eq!(again.json()["error"], "invalid_grant");
    assert_eq!(
        userinfo(&t, first["access_token"].as_str().unwrap())
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        refresh(&t, first["refresh_token"].as_str().unwrap())
            .await
            .status,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn wrong_verifier_spends_the_code() {
    let t = setup();
    let q = sign_in(&t, "web", "alice").await;
    let r = post(
        &t,
        "/token",
        &[
            ("grant_type", "authorization_code"),
            ("client_id", "web"),
            ("code", &q["code"]),
            ("redirect_uri", RU),
            ("code_verifier", &"a".repeat(43)),
        ],
        None,
    )
    .await;
    assert_eq!(r.json()["error"], "invalid_grant");
    assert_eq!(
        exchange(&t, &q["code"]).await.status,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn code_expires() {
    let t = setup();
    let q = sign_in(&t, "web", "alice").await;
    t.clock.fetch_add(oidc_core::CODE_TTL, Ordering::SeqCst);
    assert_eq!(
        exchange(&t, &q["code"]).await.json()["error"],
        "invalid_grant"
    );
}

#[tokio::test]
async fn refresh_rotates_and_reuse_revokes_the_family() {
    let t = setup();
    let q = sign_in(&t, "web", "alice").await;
    let v1 = exchange(&t, &q["code"]).await.json();
    let rt1 = v1["refresh_token"].as_str().unwrap();
    let r = refresh(&t, rt1).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let v2 = r.json();
    assert!(v2.get("id_token").is_none());
    let (at2, rt2) = (
        v2["access_token"].as_str().unwrap(),
        v2["refresh_token"].as_str().unwrap(),
    );
    assert_ne!(rt1, rt2);
    // Rotation retires the previous access token.
    assert_eq!(
        userinfo(&t, v1["access_token"].as_str().unwrap())
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(userinfo(&t, at2).await.status, StatusCode::OK);
    // The spent refresh token comes back: everything in the family dies.
    assert_eq!(refresh(&t, rt1).await.json()["error"], "invalid_grant");
    assert_eq!(userinfo(&t, at2).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(refresh(&t, rt2).await.json()["error"], "invalid_grant");
}

#[tokio::test]
async fn refresh_is_bound_to_its_client() {
    let t = setup();
    let q = sign_in(&t, "web", "alice").await;
    let v = exchange(&t, &q["code"]).await.json();
    let basic = format!("Basic {}", STANDARD.encode(format!("backend:{SECRET}")));
    let r = post(
        &t,
        "/token",
        &[
            ("grant_type", "refresh_token"),
            ("refresh_token", v["refresh_token"].as_str().unwrap()),
        ],
        Some(basic),
    )
    .await;
    assert_eq!(r.json()["error"], "invalid_grant");
}

#[tokio::test]
async fn deleting_an_account_kills_its_tokens_and_codes() {
    let t = setup();
    let q = sign_in(&t, "web", "alice").await;
    let v = exchange(&t, &q["code"]).await.json();
    let q2 = sign_in(&t, "web", "alice").await;
    assert!(
        t.app
            .admin(&policy, &OPERATOR, &Action::DeleteUser { target: 4 })
    );
    assert_eq!(
        userinfo(&t, v["access_token"].as_str().unwrap())
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        refresh(&t, v["refresh_token"].as_str().unwrap())
            .await
            .status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        exchange(&t, &q2["code"]).await.json()["error"],
        "invalid_grant"
    );
}

#[tokio::test]
async fn disabling_the_application_blocks_new_tokens() {
    let t = setup();
    let q = sign_in(&t, "web", "alice").await;
    let v = exchange(&t, &q["code"]).await.json();
    assert!(t.app.admin(
        &|l: u64, _| l <= 1,
        &OPERATOR,
        &Action::DisableApp { org: 7, client: 1 }
    ));
    assert_eq!(
        refresh(&t, v["refresh_token"].as_str().unwrap())
            .await
            .json()["error"],
        "invalid_grant"
    );
}

#[tokio::test]
async fn organization_admin_cannot_touch_another_organization_through_the_server() {
    let t = setup();
    let org_admin = User {
        id: 2,
        scope: Scope::Org(7),
        level: 10,
    };
    assert!(
        !t.app
            .admin(&policy, &org_admin, &Action::DeleteUser { target: 3 })
    );
    assert!(
        !t.app
            .admin(&policy, &org_admin, &Action::RevokeTokens { target: 1 })
    );
}

#[tokio::test]
async fn pkce_left_out_only_by_an_allowed_confidential_client() {
    let t = setup();
    let without_pkce = |client: &str| {
        authorize_uri(client, &[])
            .replace(&format!("&code_challenge={CHALLENGE}"), "")
            .replace("&code_challenge_method=S256", "")
    };
    // A public client always uses PKCE, even with a nonce.
    let r = get(&t, &without_pkce("web")).await;
    assert_eq!(query(&r.location().unwrap())["error"], "invalid_request");
    // The allowed confidential client may also leave out the nonce (optional in OpenID
    // Connect Core); it then protects itself.
    let r = get(&t, &without_pkce("backend").replace("&nonce=n-456", "")).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let basic = format!("Basic {}", STANDARD.encode(format!("backend:{SECRET}")));
    let code_without_pkce = async || {
        let r = get(&t, &without_pkce("backend")).await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
        let id = request_id(&r.body);
        let r = post(
            &t,
            "/authorize",
            &[
                ("request", &id),
                ("login", "alice"),
                ("password", "correct horse"),
            ],
            None,
        )
        .await;
        query(&r.location().unwrap())["code"].clone()
    };
    // With its nonce, the code is redeemed without a verifier, and the nonce comes back.
    let code = code_without_pkce().await;
    let form = [
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", RU),
    ];
    let r = post(&t, "/token", &form, Some(basic.clone())).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let id_token = r.json()["id_token"].as_str().unwrap().to_owned();
    let claims: Value = serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(id_token.split('.').nth(1).unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(claims["nonce"], "n-456");
    // A verifier for a code issued without a challenge is a downgrade: refused.
    let code = code_without_pkce().await;
    let mut form = vec![
        ("grant_type", "authorization_code"),
        ("code", code.as_str()),
        ("redirect_uri", RU),
    ];
    form.push(("code_verifier", VERIFIER));
    let r = post(&t, "/token", &form, Some(basic.clone())).await;
    assert_eq!(r.json()["error"], "invalid_grant");
    // And a code issued with PKCE still needs its verifier.
    let q = sign_in(&t, "backend", "alice").await;
    let form = [
        ("grant_type", "authorization_code"),
        ("code", q["code"].as_str()),
        ("redirect_uri", RU),
    ];
    let r = post(&t, "/token", &form, Some(basic)).await;
    assert_eq!(r.json()["error"], "invalid_grant");
}

#[test]
fn a_public_client_cannot_leave_out_pkce() {
    let rec = server::journal::AppRec {
        num: 9,
        redirect_uris: vec![RU.into()],
        secret_sha256: None,
        jwks: vec![],
        exchange_to: vec![],
        post_logout_redirect_uris: vec![],
        consent: false,
        pkce_optional: true,
        secret_post: false,
        id_token_alg: None,
    };
    assert!(server::client_of("pub", &rec).is_err());
    let rec = server::journal::AppRec {
        secret_sha256: Some([1u8; 32]),
        ..rec
    };
    assert!(server::client_of("conf", &rec).unwrap().pkce_optional);
}

#[tokio::test]
async fn client_secret_post_only_for_an_application_allowed_it() {
    let t = setup();
    let revoke = async |form: &[(&str, &str)], auth: Option<String>| {
        let mut f = vec![("token", "not-a-token")];
        f.extend_from_slice(form);
        post(&t, "/revoke", &f, auth).await.status
    };
    // Allowed: the secret in the form authenticates (an unknown token is no error).
    let ok = [("client_id", "poster"), ("client_secret", SECRET)];
    assert_eq!(revoke(&ok, None).await, StatusCode::OK);
    assert_eq!(
        revoke(&[("client_id", "poster"), ("client_secret", "guess")], None).await,
        StatusCode::UNAUTHORIZED
    );
    // One method per request: the form and the header together are refused.
    let basic = format!("Basic {}", STANDARD.encode(format!("poster:{SECRET}")));
    assert_eq!(
        revoke(&ok, Some(basic.clone())).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(revoke(&[], Some(basic)).await, StatusCode::OK);
    // Not allowed: the same secret in the form, for an application without the option.
    assert_eq!(
        revoke(&[("client_id", "backend"), ("client_secret", SECRET)], None).await,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn authorization_request_by_form_post() {
    let t = setup();
    let uri = authorize_uri("web", &[]);
    let form: Vec<(String, String)> =
        form_urlencoded::parse(uri.split_once('?').unwrap().1.as_bytes())
            .into_owned()
            .collect();
    let form: Vec<(&str, &str)> = form.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let r = post(&t, "/authorize", &form, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    // The same sign-in page as by GET, which then completes the flow.
    let id = request_id(&r.body);
    let r = post(
        &t,
        "/authorize",
        &[
            ("request", &id),
            ("login", "alice"),
            ("password", "correct horse"),
        ],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    let q = query(&r.location().unwrap());
    assert_eq!(exchange(&t, &q["code"]).await.status, StatusCode::OK);
    // And its errors are those of GET: a bad redirect address is never followed.
    let bad: Vec<(&str, &str)> = form
        .iter()
        .map(|&(k, v)| {
            if k == "redirect_uri" {
                (k, "https://evil.example/cb")
            } else {
                (k, v)
            }
        })
        .collect();
    let r = post(&t, "/authorize", &bad, None).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn rs256_id_tokens_for_the_applications_asking_for_them() {
    let t = setup();
    let d = get(&t, "/.well-known/openid-configuration").await.json();
    assert_eq!(
        d["id_token_signing_alg_values_supported"],
        serde_json::json!(["EdDSA", "RS256"])
    );
    let jwks = get(&t, "/jwks").await.json();
    assert!(
        jwks["keys"]
            .as_array()
            .unwrap()
            .iter()
            .any(|k| k["kty"] == "RSA" && k["alg"] == "RS256")
    );
    let alg_of = |jwt: &str| -> Value {
        let h = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(jwt.split('.').next().unwrap())
            .unwrap();
        serde_json::from_slice::<Value>(&h).unwrap()["alg"].clone()
    };
    // `backend` asks for RS256: its ID token, and only it; its access token stays EdDSA.
    let q = sign_in(&t, "backend", "alice").await;
    let basic = format!("Basic {}", STANDARD.encode(format!("backend:{SECRET}")));
    let form = [
        ("grant_type", "authorization_code"),
        ("code", q["code"].as_str()),
        ("redirect_uri", RU),
        ("code_verifier", VERIFIER),
    ];
    let r = post(&t, "/token", &form, Some(basic)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let v = r.json();
    let id_token = v["id_token"].as_str().unwrap();
    assert_eq!(alg_of(id_token), "RS256");
    assert_eq!(alg_of(v["access_token"].as_str().unwrap()), "EdDSA");
    let id: IdClaims = t.verify_keys.verify(id_token, ISS, "backend").unwrap();
    assert_eq!(id.nonce.as_deref(), Some("n-456"));
    // An application without the setting keeps the active key's algorithm.
    let q = sign_in(&t, "web", "alice").await;
    let v = exchange(&t, &q["code"]).await.json();
    assert_eq!(alg_of(v["id_token"].as_str().unwrap()), "EdDSA");
    // Its RS256 ID token is accepted as an id_token_hint at logout; with its signature
    // changed, refused.
    let hint = |tok: &str| format!("/logout?id_token_hint={tok}");
    assert_ne!(
        get(&t, &hint(id_token)).await.status,
        StatusCode::BAD_REQUEST
    );
    let (head, sig) = id_token.rsplit_once('.').unwrap();
    let flipped = if sig.starts_with('A') { 'B' } else { 'A' };
    let tampered = format!("{head}.{flipped}{}", &sig[1..]);
    assert_eq!(
        get(&t, &hint(&tampered)).await.status,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn confidential_client_authentication() {
    let t = setup();
    let q = sign_in(&t, "backend", "alice").await;
    let form = [
        ("grant_type", "authorization_code"),
        ("code", q["code"].as_str()),
        ("redirect_uri", RU),
        ("code_verifier", VERIFIER),
    ];
    // No credentials, or claiming to be public: refused before the code is touched.
    let mut with_id = form.to_vec();
    with_id.push(("client_id", "backend"));
    let r = post(&t, "/token", &with_id, None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.headers.contains_key(header::WWW_AUTHENTICATE));
    let wrong = format!("Basic {}", STANDARD.encode("backend:guess"));
    assert_eq!(
        post(&t, "/token", &form, Some(wrong)).await.status,
        StatusCode::UNAUTHORIZED
    );
    let mut post_secret = with_id.clone();
    post_secret.push(("client_secret", SECRET));
    assert_eq!(
        post(&t, "/token", &post_secret, None).await.status,
        StatusCode::UNAUTHORIZED
    );
    let ok = format!("Basic {}", STANDARD.encode(format!("backend:{SECRET}")));
    let r = post(&t, "/token", &form, Some(ok)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let at: AccessClaims = t
        .verify_keys
        .verify(r.json()["access_token"].as_str().unwrap(), ISS, "backend")
        .unwrap();
    assert_eq!(at.ranks, vec![1]);
}

#[tokio::test]
async fn revocation_endpoint() {
    let t = setup();
    let q = sign_in(&t, "web", "alice").await;
    let v = exchange(&t, &q["code"]).await.json();
    let r = post(
        &t,
        "/revoke",
        &[
            ("client_id", "web"),
            ("token", v["refresh_token"].as_str().unwrap()),
        ],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(
        userinfo(&t, v["access_token"].as_str().unwrap())
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        refresh(&t, v["refresh_token"].as_str().unwrap())
            .await
            .status,
        StatusCode::BAD_REQUEST
    );
    // Unknown token: still 200 (RFC 7009, 2.2).
    assert_eq!(
        post(
            &t,
            "/revoke",
            &[("client_id", "web"), ("token", "junk")],
            None
        )
        .await
        .status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn access_token_expires() {
    let t = setup();
    let q = sign_in(&t, "web", "alice").await;
    let v = exchange(&t, &q["code"]).await.json();
    t.clock.fetch_add(301, Ordering::SeqCst);
    // Expired in the model too, not only by the signed `exp` (checked against the real clock).
    let _ = refresh(&t, "junk").await; // any token request purges
    assert_eq!(
        userinfo(&t, v["access_token"].as_str().unwrap())
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn security_headers_on_every_page() {
    let t = setup();
    let r = get(&t, &authorize_uri("web", &[])).await;
    assert_eq!(r.headers[header::X_FRAME_OPTIONS], "DENY");
    assert!(
        r.headers[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap()
            .contains("frame-ancestors 'none'")
    );
    assert_eq!(r.headers[header::CACHE_CONTROL], "no-store");
    assert_eq!(r.headers[header::REFERRER_POLICY], "no-referrer");
}

#[tokio::test]
async fn restart_keeps_tokens_codes_forms_and_replay_detection() {
    let mut t = setup();
    let q = sign_in(&t, "web", "alice").await;
    let v = exchange(&t, &q["code"]).await.json();
    let q2 = sign_in(&t, "web", "alice").await;
    let form = request_id(&get(&t, &authorize_uri("web", &[])).await.body);
    restart(&mut t);
    // Access token still live, refresh still valid, pending form and unredeemed code survive.
    assert_eq!(
        userinfo(&t, v["access_token"].as_str().unwrap())
            .await
            .status,
        StatusCode::OK
    );
    let r = post(
        &t,
        "/authorize",
        &[
            ("request", &form),
            ("login", "alice"),
            ("password", "correct horse"),
        ],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(exchange(&t, &q2["code"]).await.status, StatusCode::OK);
    // A code redeemed before the restart is still recognised as replayed after it.
    assert_eq!(
        exchange(&t, &q["code"]).await.json()["error"],
        "invalid_grant"
    );
    assert_eq!(
        userinfo(&t, v["access_token"].as_str().unwrap())
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    restart(&mut t);
    assert_eq!(
        userinfo(&t, v["access_token"].as_str().unwrap())
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn refresh_reuse_detected_across_a_restart() {
    let mut t = setup();
    let q = sign_in(&t, "web", "alice").await;
    let v1 = exchange(&t, &q["code"]).await.json();
    let rt1 = v1["refresh_token"].as_str().unwrap().to_owned();
    let v2 = refresh(&t, &rt1).await.json();
    restart(&mut t);
    assert_eq!(refresh(&t, &rt1).await.json()["error"], "invalid_grant");
    assert_eq!(
        userinfo(&t, v2["access_token"].as_str().unwrap())
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn admin_changes_survive_a_restart() {
    let mut t = setup();
    assert!(t.app.admin(
        &|l: u64, _| l <= 1,
        &OPERATOR,
        &Action::DisableApp { org: 7, client: 1 }
    ));
    restart(&mut t);
    let id = request_id(&get(&t, &authorize_uri("web", &[])).await.body);
    let r = post(
        &t,
        "/authorize",
        &[
            ("request", &id),
            ("login", "alice"),
            ("password", "correct horse"),
        ],
        None,
    )
    .await;
    assert_eq!(query(&r.location().unwrap())["error"], "access_denied");
}

#[tokio::test]
async fn code_replay_after_refresh_revokes_the_rotated_tokens() {
    let t = setup();
    let q = sign_in(&t, "web", "alice").await;
    let v1 = exchange(&t, &q["code"]).await.json();
    let v2 = refresh(&t, v1["refresh_token"].as_str().unwrap())
        .await
        .json();
    assert_eq!(
        exchange(&t, &q["code"]).await.json()["error"],
        "invalid_grant"
    );
    assert_eq!(
        userinfo(&t, v2["access_token"].as_str().unwrap())
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        refresh(&t, v2["refresh_token"].as_str().unwrap())
            .await
            .json()["error"],
        "invalid_grant"
    );
}

#[tokio::test]
async fn revoking_an_accounts_tokens_also_kills_its_refresh_tokens() {
    let t = setup();
    let q = sign_in(&t, "web", "alice").await;
    let v = exchange(&t, &q["code"]).await.json();
    assert!(
        t.app
            .admin(&policy, &OPERATOR, &Action::RevokeTokens { target: 4 })
    );
    assert_eq!(
        userinfo(&t, v["access_token"].as_str().unwrap())
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        refresh(&t, v["refresh_token"].as_str().unwrap())
            .await
            .json()["error"],
        "invalid_grant"
    );
}

#[tokio::test]
async fn an_unrelated_admin_action_does_not_sign_anyone_out() {
    let t = setup();
    let q = sign_in(&t, "web", "alice").await;
    let v = exchange(&t, &q["code"]).await.json();
    t.clock.fetch_add(301, Ordering::SeqCst); // access token expired, refresh token still valid
    let _ = refresh(&t, "junk").await;
    assert!(t.app.admin(
        &|l: u64, _| l <= 1,
        &OPERATOR,
        &Action::EnableApp { org: 8, client: 1 }
    ));
    assert_eq!(
        refresh(&t, v["refresh_token"].as_str().unwrap())
            .await
            .status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn the_database_holds_no_usable_secret() {
    let t = setup();
    let id = request_id(&get(&t, &authorize_uri("web", &[])).await.body);
    let q = sign_in(&t, "web", "alice").await;
    let q2 = sign_in(&t, "web", "alice").await;
    let v = exchange(&t, &q["code"]).await.json();
    let mut bytes = Vec::new();
    for ext in ["", "-wal"] {
        if let Ok(b) = std::fs::read(format!("{}{ext}", t.db)) {
            bytes.extend(b);
        }
    }
    let hay = String::from_utf8_lossy(&bytes);
    assert!(
        hay.contains("alice") || hay.contains("\"challenge\""),
        "database should contain the journal"
    );
    for secret in [
        id.as_str(),
        q["code"].as_str(),
        q2["code"].as_str(),
        v["refresh_token"].as_str().unwrap(),
        v["access_token"].as_str().unwrap(),
    ] {
        assert!(!hay.contains(secret), "secret found in the database file");
    }
}

#[cfg(unix)]
#[tokio::test]
async fn the_database_is_private_to_its_owner() {
    use std::os::unix::fs::PermissionsExt;
    let t = setup();
    let mode = std::fs::metadata(&t.db).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
}

// ---------------------------------------------------------------- administration API

#[tokio::test]
async fn admin_api_takes_only_live_tokens_of_the_console() {
    let t = setup();
    assert_eq!(admin_get(&t, None).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        admin_get(&t, Some("not-a-token")).await.status,
        StatusCode::UNAUTHORIZED
    );
    // A valid token, but issued to another application.
    let web = access_for(&t, "web", "carol").await;
    assert_eq!(
        admin_get(&t, Some(&web)).await.status,
        StatusCode::UNAUTHORIZED
    );
    // A console token works until it is revoked.
    let console = access_for(&t, "console", "carol").await;
    assert_eq!(admin_get(&t, Some(&console)).await.status, StatusCode::OK);
    let r = post(
        &t,
        "/revoke",
        &[("client_id", "console"), ("token", &console)],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(
        admin_get(&t, Some(&console)).await.status,
        StatusCode::UNAUTHORIZED
    );
    // Bob's organization has not enabled the console: the model refuses the sign-in.
    let r = get(&t, &authorize_uri("console", &[])).await;
    let id = request_id(&r.body);
    let r = post(
        &t,
        "/authorize",
        &[
            ("request", &id),
            ("login", "bob"),
            ("password", "correct horse"),
        ],
        None,
    )
    .await;
    assert_eq!(query(&r.location().unwrap())["error"], "access_denied");
}

#[tokio::test]
async fn operator_enables_an_application_and_the_next_sign_in_sees_it() {
    let t = setup();
    // Bob holds rank 3 on application 1, but his organization has not enabled it.
    let r = get(&t, &authorize_uri("web", &[])).await;
    let id = request_id(&r.body);
    let r = post(
        &t,
        "/authorize",
        &[
            ("request", &id),
            ("login", "bob"),
            ("password", "correct horse"),
        ],
        None,
    )
    .await;
    assert_eq!(query(&r.location().unwrap())["error"], "access_denied");

    let op = access_for(&t, "console", "operator").await;
    let r = admin_post(&t, &op, r#"{"EnableApp":{"org":8,"client":1}}"#).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.json()["applied"], true);

    let tok = access_for(&t, "web", "bob").await;
    let at: AccessClaims = t.verify_keys.verify(&tok, ISS, "web").unwrap();
    assert_eq!(at.ranks, vec![3]);
}

#[tokio::test]
async fn organization_administrator_is_confined_to_its_organization() {
    let mut t = setup();
    let carol = access_for(&t, "console", "carol").await;

    // Sees its own organization only.
    let v = admin_get(&t, Some(&carol)).await.json();
    let mut ids: Vec<u64> = v["users"]
        .as_array()
        .unwrap()
        .iter()
        .map(|u| u["id"].as_u64().unwrap())
        .collect();
    ids.sort();
    assert_eq!(ids, vec![4, 5]);
    assert!(v["org_apps"].as_array().unwrap().iter().all(|x| x[0] == 7));
    assert!(
        v["app_roles"]
            .as_array()
            .unwrap()
            .iter()
            .all(|x| x[0] == 4 || x[0] == 5)
    );
    assert!(
        !v.to_string().contains("ranks"),
        "token contents are never shown"
    );

    // Outside its organization, or above its own rank: refused, nothing changes.
    for body in [
        r#"{"GrantRole":{"target":3,"client":1,"rank":1}}"#,
        r#"{"Invite":{"id":9,"scope":{"Org":8},"level":20}}"#,
        r#"{"Invite":{"id":9,"scope":"Central","level":20}}"#,
        r#"{"Invite":{"id":9,"scope":{"Org":7},"level":1}}"#,
        r#"{"GrantRole":{"target":4,"client":1,"rank":6}}"#,
        r#"{"EnableApp":{"org":8,"client":2}}"#,
        r#"{"DeleteUser":{"target":1}}"#,
        r#"{"DeleteUser":{"target":5}}"#,
    ] {
        let r = admin_post(&t, &carol, body).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{body}");
    }
    assert_eq!(admin_get(&t, Some(&carol)).await.json(), v);

    // Within both: applied, and kept across a restart.
    let r = admin_post(
        &t,
        &carol,
        r#"{"GrantRole":{"target":4,"client":1,"rank":5}}"#,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    restart(&mut t);
    let tok = access_for(&t, "web", "alice").await;
    let mut ranks = t
        .verify_keys
        .verify::<AccessClaims>(&tok, ISS, "web")
        .unwrap()
        .ranks;
    ranks.sort();
    assert_eq!(ranks, vec![2, 5]);
}

#[tokio::test]
async fn accounts_without_the_permission_change_nothing() {
    let t = setup();
    // Alice may sign in to the console, but level 20 holds no permission.
    let alice = access_for(&t, "console", "alice").await;
    assert_eq!(admin_get(&t, Some(&alice)).await.status, StatusCode::OK);
    let r = admin_post(&t, &alice, r#"{"RevokeTokens":{"target":4}}"#).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn malformed_or_non_administrative_actions_are_refused() {
    let t = setup();
    let op = access_for(&t, "console", "operator").await;
    for body in [
        "",
        "{}",
        "not json",
        r#"{"Login":{"client":1,"token_id":77}}"#,
        r#"{"GrantRole":{"target":4}}"#,
        // Social sign-in: sign-in, provider settings and the creation of a link (which
        // needs the person's proof) are not administration either.
        r#"{"ExternalLogin":{"provider":1,"subject":1,"client":1,"token_id":78}}"#,
        r#"{"RegisterProvider":{"provider":1}}"#,
        r#"{"RetireProvider":{"provider":1}}"#,
        r#"{"LinkIdentity":{"provider":1,"subject":1,"target":4}}"#,
    ] {
        let r = admin_post(&t, &op, body).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{body}");
    }
    // A form post (what a cross-site page can send without a preflight) is refused.
    let r = post(
        &t,
        "/admin/actions",
        &[("x", "y")],
        Some(format!("Bearer {op}")),
    )
    .await;
    assert_eq!(r.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
}

#[tokio::test]
async fn deleting_an_account_signs_it_out_everywhere() {
    let t = setup();
    let q = sign_in(&t, "web", "alice").await;
    let v = exchange(&t, &q["code"]).await.json();
    let access = v["access_token"].as_str().unwrap().to_owned();
    let rt = v["refresh_token"].as_str().unwrap().to_owned();
    assert_eq!(userinfo(&t, &access).await.status, StatusCode::OK);

    let op = access_for(&t, "console", "operator").await;
    let r = admin_post(&t, &op, r#"{"DeleteUser":{"target":4}}"#).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);

    assert_eq!(userinfo(&t, &access).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(refresh(&t, &rt).await.status, StatusCode::BAD_REQUEST);
    let r = get(&t, &authorize_uri("web", &[])).await;
    let id = request_id(&r.body);
    let r = post(
        &t,
        "/authorize",
        &[
            ("request", &id),
            ("login", "alice"),
            ("password", "correct horse"),
        ],
        None,
    )
    .await;
    // The credentials went with the account: the sign-in fails like an unknown login.
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.location().is_none());
    // And they cannot be given back: the account no longer exists in the model.
    let r = admin_json(
        &t,
        "/admin/credentials",
        &op,
        r#"{"login":"alice","user_id":4,"password":"a long new password"}"#,
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn without_an_administration_client_there_is_no_admin_route() {
    let mut cfg = config();
    cfg.admin = None;
    let keys = KeySet::new(SignKey::from_seed(&SEED).unwrap());
    let app = App::new(cfg, keys, model(), Arc::new(|| 1_900_000_000)).unwrap();
    let r = server::router(app)
        .oneshot(Request::get("/admin/state").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::NOT_FOUND);
}

// ---------------------------------------------------------------- credentials

#[tokio::test]
async fn an_invited_account_gets_credentials_and_signs_in() {
    let mut t = setup();
    let carol = access_for(&t, "console", "carol").await;
    let r = admin_post(
        &t,
        &carol,
        r#"{"Invite":{"id":9,"scope":{"Org":7},"level":20}}"#,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(
        try_password(&t, "dave", "dave's own passphrase").await,
        StatusCode::UNAUTHORIZED
    );
    let body = r#"{"login":"dave","user_id":9,"password":"dave's own passphrase","email":"dave@example.org"}"#;
    let r = admin_json(&t, "/admin/credentials", &carol, body).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    restart(&mut t);
    let q = sign_in_with(&t, "web", "dave", "dave's own passphrase").await;
    let v = exchange(&t, &q["code"]).await.json();
    let u = userinfo(&t, v["access_token"].as_str().unwrap())
        .await
        .json();
    assert_eq!(u["sub"], "9");
    assert_eq!(u["email"], "dave@example.org");
    let state = admin_get(&t, Some(&access_for(&t, "console", "carol").await))
        .await
        .json();
    assert!(
        state["users"]
            .as_array()
            .unwrap()
            .iter()
            .any(|u| u["id"] == 9 && u["login"] == "dave")
    );
}

#[tokio::test]
async fn resetting_a_password_is_confined_like_the_model() {
    let t = setup();
    let carol = access_for(&t, "console", "carol").await;
    let reset = |login: &str, uid: u64| {
        format!(r#"{{"login":"{login}","user_id":{uid},"password":"a long new password"}}"#)
    };
    // Operator (more powerful, central) and Bob (other organization): refused.
    for (login, uid) in [("operator", 1), ("bob", 3), ("ghost", 99)] {
        let r = admin_json(&t, "/admin/credentials", &carol, &reset(login, uid)).await;
        assert_eq!(r.status, StatusCode::FORBIDDEN, "{login}");
    }
    assert_eq!(
        try_password(&t, "operator", "correct horse").await,
        StatusCode::SEE_OTHER
    );
    // Alice has no permission: she cannot reset anyone, not even herself this way.
    let alice_console = access_for(&t, "console", "alice").await;
    let r = admin_json(&t, "/admin/credentials", &alice_console, &reset("alice", 4)).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    // Taking another account's login, or a weak password: refused.
    let r = admin_json(&t, "/admin/credentials", &carol, &reset("carol", 4)).await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    let r = admin_json(
        &t,
        "/admin/credentials",
        &carol,
        r#"{"login":"alice","user_id":4,"password":"short"}"#,
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(r.json()["error"], "weak_password");
    let r = admin_json(
        &t,
        "/admin/credentials",
        &carol,
        r#"{"login":"al ice","user_id":4,"password":"a long new password"}"#,
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    // Within the organization: the reset applies and signs Alice out everywhere.
    let web = access_for(&t, "web", "alice").await;
    let r = admin_json(&t, "/admin/credentials", &carol, &reset("alice", 4)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(userinfo(&t, &web).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        try_password(&t, "alice", "correct horse").await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        try_password(&t, "alice", "a long new password").await,
        StatusCode::SEE_OTHER
    );
    // Renaming the login keeps one login per account.
    let r = admin_json(&t, "/admin/credentials", &carol, &reset("alice.k", 4)).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(
        try_password(&t, "alice", "a long new password").await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        try_password(&t, "alice.k", "a long new password").await,
        StatusCode::SEE_OTHER
    );
}

#[tokio::test]
async fn an_account_changes_its_own_password() {
    let t = setup();
    let change =
        |cur: &str, new: &str| format!(r#"{{"current_password":"{cur}","new_password":"{new}"}}"#);
    // A wrong current password burns the token presented.
    let a = access_for(&t, "web", "alice").await;
    let r = admin_json(
        &t,
        "/account/password",
        &a,
        &change("guess", "a long new password"),
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = admin_json(
        &t,
        "/account/password",
        &a,
        &change("correct horse", "a long new password"),
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert_eq!(userinfo(&t, &a).await.status, StatusCode::UNAUTHORIZED);

    let a = access_for(&t, "web", "alice").await;
    let other = access_for(&t, "console", "alice").await;
    let r = admin_json(
        &t,
        "/account/password",
        &a,
        &change("correct horse", "short"),
    )
    .await;
    assert_eq!(r.json()["error"], "weak_password");
    let r = admin_json(
        &t,
        "/account/password",
        &a,
        &change("correct horse", "a long new password"),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    // Signed out everywhere, on every application.
    assert_eq!(userinfo(&t, &a).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(userinfo(&t, &other).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        try_password(&t, "alice", "correct horse").await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        try_password(&t, "alice", "a long new password").await,
        StatusCode::SEE_OTHER
    );
}

#[tokio::test]
async fn passwords_are_never_stored_in_clear() {
    let t = setup();
    let carol = access_for(&t, "console", "carol").await;
    let pw = "a quite distinctive passphrase 7f3a";
    let r = admin_json(
        &t,
        "/admin/credentials",
        &carol,
        &format!(r#"{{"login":"alice","user_id":4,"password":"{pw}"}}"#),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    let mut bytes = Vec::new();
    for ext in ["", "-wal"] {
        if let Ok(b) = std::fs::read(format!("{}{ext}", t.db)) {
            bytes.extend(b);
        }
    }
    let hay = String::from_utf8_lossy(&bytes);
    assert!(hay.contains("$argon2id$"));
    assert!(!hay.contains(pw) && !hay.contains("correct horse"));
}

fn db_text(t: &T) -> String {
    let mut bytes = Vec::new();
    for ext in ["", "-wal"] {
        if let Ok(b) = std::fs::read(format!("{}{ext}", t.db)) {
            bytes.extend(b);
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

#[tokio::test]
async fn deletion_and_password_changes_leave_no_old_data_on_disk() {
    let t = setup();
    let carol = access_for(&t, "console", "carol").await;
    let set = |pw: &str| {
        format!(
            r#"{{"login":"alice","user_id":4,"password":"{pw}","email":"alice.private@example.org"}}"#
        )
    };
    let r = admin_json(
        &t,
        "/admin/credentials",
        &carol,
        &set("first long password"),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    let r = admin_json(
        &t,
        "/admin/credentials",
        &carol,
        &set("second long password"),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    // One hash per account with credentials: the superseded ones are gone.
    assert_eq!(db_text(&t).matches("$argon2id$").count(), 4);
    assert!(db_text(&t).contains("alice.private@example.org"));

    let r = admin_post(&t, &carol, r#"{"DeleteUser":{"target":4}}"#).await;
    assert_eq!(r.status, StatusCode::OK);
    let hay = db_text(&t);
    assert!(
        !hay.contains("alice.private@example.org"),
        "a deleted account's e-mail is still on disk"
    );
    assert_eq!(hay.matches("$argon2id$").count(), 3);
}

/// Switch the running deployment from EdDSA to ES256: tokens signed before the switch stay
/// valid while the old key is kept as retired, and stop being accepted once it is dropped.
#[tokio::test]
async fn changing_the_signing_algorithm_is_a_rotation() {
    let mut t = setup();
    let old_access = access_for(&t, "web", "alice").await;

    let p256 = tokens::p256_scalar().unwrap();
    let es256 = || SignKey::from_p256_scalar(&p256).unwrap();
    let clock = t.clock.clone();
    let now = move || clock.load(Ordering::SeqCst);
    let mut keys = KeySet::new(es256());
    keys.retire(SignKey::from_seed(&SEED).unwrap());
    t.app = App::open(config(), keys, model(), Arc::new(now.clone()), &t.db).unwrap();
    t.router = server::router(t.app.clone());

    let d = get(&t, "/.well-known/openid-configuration").await.json();
    assert_eq!(
        d["id_token_signing_alg_values_supported"],
        serde_json::json!(["ES256"])
    );
    let jwks = get(&t, "/jwks").await.json();
    let kty: Vec<&str> = jwks["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["kty"].as_str().unwrap())
        .collect();
    assert_eq!(kty, ["EC", "OKP"]);

    assert_eq!(userinfo(&t, &old_access).await.status, StatusCode::OK);
    let q = sign_in(&t, "web", "alice").await;
    let v = exchange(&t, &q["code"]).await.json();
    let id_token = v["id_token"].as_str().unwrap();
    let header = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(id_token.split('.').next().unwrap())
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&header).unwrap()["alg"],
        "ES256"
    );
    let id: IdClaims = KeySet::new(es256()).verify(id_token, ISS, "web").unwrap();
    assert_eq!(id.sub, "4");
    let new_access = v["access_token"].as_str().unwrap().to_owned();
    assert_eq!(userinfo(&t, &new_access).await.status, StatusCode::OK);

    t.app = App::open(
        config(),
        KeySet::new(es256()),
        model(),
        Arc::new(now),
        &t.db,
    )
    .unwrap();
    t.router = server::router(t.app.clone());
    assert_eq!(
        userinfo(&t, &old_access).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(userinfo(&t, &new_access).await.status, StatusCode::OK);
    assert_eq!(
        get(&t, "/jwks").await.json()["keys"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

/// The deployment moves to ML-DSA-65 signatures (FIPS 204) by a rotation: ID and access
/// tokens are signed by the lattice key, published as an AKP JWK, and the EdDSA tokens
/// issued before keep working until the old key is dropped.
#[tokio::test]
async fn post_quantum_signatures_by_rotation() {
    let mut t = setup();
    let old_access = access_for(&t, "web", "alice").await;
    let ml_dsa = || SignKey::from_ml_dsa_seed(tokens::Alg::MlDsa65, &[21u8; 32]).unwrap();
    let clock = t.clock.clone();
    let now = move || clock.load(Ordering::SeqCst);
    let mut keys = KeySet::new(ml_dsa());
    keys.retire(SignKey::from_seed(&SEED).unwrap());
    t.app = App::open(config(), keys, model(), Arc::new(now), &t.db).unwrap();
    t.router = server::router(t.app.clone());

    let d = get(&t, "/.well-known/openid-configuration").await.json();
    assert_eq!(
        d["id_token_signing_alg_values_supported"],
        serde_json::json!(["ML-DSA-65"])
    );
    let jwks = get(&t, "/jwks").await.json();
    assert_eq!(jwks["keys"][0]["kty"], "AKP");
    assert_eq!(jwks["keys"][0]["alg"], "ML-DSA-65");
    assert_eq!(userinfo(&t, &old_access).await.status, StatusCode::OK);

    let q = sign_in(&t, "web", "alice").await;
    let v = exchange(&t, &q["code"]).await.json();
    let id_token = v["id_token"].as_str().unwrap();
    let id: IdClaims = KeySet::new(ml_dsa()).verify(id_token, ISS, "web").unwrap();
    assert_eq!(id.sub, "4");
    // The ML-DSA-65 signature is 3309 bytes.
    let sig = id_token.rsplit('.').next().unwrap();
    assert_eq!(
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(sig)
            .unwrap()
            .len(),
        3309
    );
    let access = v["access_token"].as_str().unwrap();
    assert_eq!(userinfo(&t, access).await.status, StatusCode::OK);
    // A refresh token issued under ML-DSA rotates as before.
    let r = refresh(&t, v["refresh_token"].as_str().unwrap()).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
}

#[tokio::test]
async fn pages_follow_the_language_and_the_switch_changes_nothing_else() {
    let t = setup();
    // ui_locales first, then Accept-Language, then English.
    let ar = get(&t, &authorize_uri("web", &[("ui_locales", "xx ar-EG")])).await;
    assert!(ar.body.contains("lang=\"ar\" dir=\"rtl\""), "{}", ar.body);
    let req = Request::get(authorize_uri("web", &[]))
        .header(header::ACCEPT_LANGUAGE, "de-CH, fr;q=0.8")
        .body(Body::empty());
    let de = send(&t, req.unwrap()).await;
    assert!(de.body.contains("lang=\"de\"") && de.body.contains("Anmelden"));
    let en = get(&t, &authorize_uri("web", &[])).await;
    // No inline code: the only scripts are the passkey one and the language switch's,
    // both from this server.
    assert!(en.body.contains("lang=\"en\""));
    assert_eq!(en.body.matches("<script").count(), 2);
    assert!(
        en.body
            .contains("<script src=\"lang-select.js\" defer></script>")
    );
    let js = get(&t, "/lang-select.js").await;
    assert_eq!(js.status, StatusCode::OK);
    assert!(js.body.contains("form.lang-switch"));
    let bg = get(&t, "/branding/background").await;
    assert_eq!(bg.status, StatusCode::NOT_FOUND, "no background configured");
    let pj = get(&t, "/particles.js").await;
    assert_eq!(pj.status, StatusCode::OK);
    assert!(pj.body.contains("canvas.particles"));
    let font = get(&t, "/branding/fonts/Brand.woff2").await;
    assert_eq!(font.status, StatusCode::NOT_FOUND, "no font configured");
    let csp = en.headers[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap();
    assert!(
        csp.contains("font-src 'self'") && !csp.contains("data:"),
        "{csp}"
    );
    assert!(
        en.body
            .contains("<script src=\"passkey.js\" defer></script>")
    );

    // The switch shows the same form in another language, without counting an attempt.
    let id = request_id(&en.body);
    for _ in 0..10 {
        let r = post(&t, "/authorize", &[("request", &id), ("lang", "ja")], None).await;
        assert_eq!(r.status, StatusCode::OK);
        assert!(r.body.contains("lang=\"ja\"") && r.body.contains(&format!("value=\"{id}\"")));
    }
    // The language travels with the form, also on a refused attempt.
    let r = post(
        &t,
        "/authorize",
        &[
            ("request", &id),
            ("lang", "fr"),
            ("login", "alice"),
            ("password", "nope"),
        ],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(
        r.body.contains("Identifiant ou mot de passe incorrect.")
            && r.body.contains("value=\"alice\"")
    );
    let r = post(
        &t,
        "/authorize",
        &[
            ("request", &id),
            ("lang", "fr"),
            ("login", "alice"),
            ("password", "correct horse"),
        ],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    // A switch without a live request is an error page, in the chosen language.
    let r = post(&t, "/authorize", &[("request", &id), ("lang", "es")], None).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert!(r.body.contains("ha caducado"));

    for (path, ctype) in [
        ("/favicon.ico", "image/x-icon"),
        ("/icon.svg", "image/svg+xml"),
        ("/apple-touch-icon.png", "image/png"),
    ] {
        let r = get(&t, path).await;
        assert_eq!(r.status, StatusCode::OK, "{path}");
        assert_eq!(r.headers[header::CONTENT_TYPE], ctype);
    }
}

#[tokio::test]
async fn console_is_served_with_its_own_policy() {
    let t = setup();
    let r = get(&t, "/console/").await;
    assert_eq!(r.status, StatusCode::OK);
    let csp = r.headers[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
    assert!(
        csp.contains("script-src 'self'")
            && csp.contains("frame-ancestors 'none'")
            && !csp.contains("unsafe")
    );
    assert!(r.body.contains("./app.js") && !r.body.contains("<script>"));
    for (p, ctype) in [
        ("/console/app.js", "text/javascript"),
        ("/console/app.css", "text/css"),
    ] {
        let r = get(&t, p).await;
        assert_eq!(r.status, StatusCode::OK);
        assert!(
            r.headers[header::CONTENT_TYPE]
                .to_str()
                .unwrap()
                .starts_with(ctype)
        );
    }
    let c = get(&t, "/console/config.json").await;
    assert!(c.json()["client_id"].is_string());
    assert_eq!(
        get(&t, "/console").await.status,
        StatusCode::PERMANENT_REDIRECT
    );
}

async fn post_owned(t: &T, f: Vec<(&str, String)>, auth: Option<String>) -> Resp {
    let f: Vec<(&str, &str)> = f.iter().map(|(k, v)| (*k, v.as_str())).collect();
    post(t, "/token", &f, auth).await
}

#[tokio::test]
async fn private_key_jwt_client_authentication() {
    let mut t = setup();
    let now = t.clock.load(Ordering::SeqCst);
    let d = get(&t, "/.well-known/openid-configuration").await.json();
    assert!(
        d["token_endpoint_auth_methods_supported"]
            .as_array()
            .unwrap()
            .contains(&"private_key_jwt".into())
    );
    let q = sign_in(&t, "agent", "alice").await;
    let form = |assertion: &str| {
        vec![
            ("grant_type", "authorization_code".to_owned()),
            ("code", q["code"].clone()),
            ("redirect_uri", RU.to_owned()),
            ("code_verifier", VERIFIER.to_owned()),
            (
                "client_assertion_type",
                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer".to_owned(),
            ),
            ("client_assertion", assertion.to_owned()),
        ]
    };
    // Refused before the code is touched: no assertion, another key, the token
    // endpoint as audience, an assertion plus a secret, a client_id that disagrees.
    let only_id = vec![
        ("grant_type", "authorization_code".to_owned()),
        ("client_id", "agent".to_owned()),
        ("code", q["code"].clone()),
        ("redirect_uri", RU.to_owned()),
        ("code_verifier", VERIFIER.to_owned()),
    ];
    assert_eq!(
        post_owned(&t, only_id, None).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        post_owned(
            &t,
            form(&agent_assertion([10u8; 32], ISS, "j0", now + 60)),
            None
        )
        .await
        .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        post_owned(
            &t,
            form(&agent_assertion(
                AGENT_SEED,
                &format!("{ISS}/token"),
                "j1",
                now + 60
            )),
            None
        )
        .await
        .status,
        StatusCode::UNAUTHORIZED
    );
    let basic = format!("Basic {}", STANDARD.encode("agent:x"));
    assert_eq!(
        post_owned(
            &t,
            form(&agent_assertion(AGENT_SEED, ISS, "j2", now + 60)),
            Some(basic)
        )
        .await
        .status,
        StatusCode::UNAUTHORIZED
    );
    let mut other_id = form(&agent_assertion(AGENT_SEED, ISS, "j3", now + 60));
    other_id.push(("client_id", "web".to_owned()));
    assert_eq!(
        post_owned(&t, other_id, None).await.status,
        StatusCode::UNAUTHORIZED
    );
    // The right assertion exchanges the code.
    let good = agent_assertion(AGENT_SEED, ISS, "j4", now + 60);
    let r = post_owned(&t, form(&good), None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let rt = r.json()["refresh_token"].as_str().unwrap().to_owned();
    // An assertion authenticates once, even after a restart.
    restart(&mut t);
    let again = vec![
        ("grant_type", "refresh_token".to_owned()),
        ("refresh_token", rt.clone()),
        (
            "client_assertion_type",
            "urn:ietf:params:oauth:client-assertion-type:jwt-bearer".to_owned(),
        ),
        ("client_assertion", good.clone()),
    ];
    assert_eq!(
        post_owned(&t, again.clone(), None).await.status,
        StatusCode::UNAUTHORIZED
    );
    let fresh = agent_assertion(AGENT_SEED, ISS, "j5", now + 60);
    let mut renewed = again;
    renewed[3].1 = fresh;
    let r = post_owned(&t, renewed, None).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    // A used assertion is remembered while it could pass, then purged; the state
    // rebuilt from the database (checked when `t` is dropped) agrees.
    t.clock
        .store(now + 60 + tokens::ASSERTION_SKEW, Ordering::SeqCst);
    let later = agent_assertion(AGENT_SEED, ISS, "j6", now + 120 + tokens::ASSERTION_SKEW);
    let r = post_owned(
        &t,
        vec![
            ("token", rt),
            (
                "client_assertion_type",
                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer".to_owned(),
            ),
            ("client_assertion", later),
        ],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST, "{}", r.body); // authenticated, then an unsupported grant
}

fn form_body(form: &[(&str, &str)]) -> String {
    let mut ser = form_urlencoded::Serializer::new(String::new());
    for (k, v) in form {
        ser.append_pair(k, v);
    }
    ser.finish()
}

async fn token_with_proof(t: &T, form: &[(&str, &str)], proof: Option<String>) -> Resp {
    let mut b =
        Request::post("/token").header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(p) = proof {
        b = b.header("DPoP", p);
    }
    send(t, b.body(Body::from(form_body(form))).unwrap()).await
}

async fn userinfo_with(t: &T, authorization: &str, proof: Option<String>) -> Resp {
    let mut b = Request::get("/userinfo").header(header::AUTHORIZATION, authorization);
    if let Some(p) = proof {
        b = b.header("DPoP", p);
    }
    send(t, b.body(Body::empty()).unwrap()).await
}

#[tokio::test]
async fn dpop_binds_tokens_to_the_client_key() {
    let mut t = setup();
    let now = t.clock.load(Ordering::SeqCst);
    let key = SignKey::from_seed(&[11u8; 32]).unwrap();
    let thief = SignKey::from_seed(&[12u8; 32]).unwrap();
    let token_uri = format!("{ISS}/token");
    let info_uri = format!("{ISS}/userinfo");
    let d = get(&t, "/.well-known/openid-configuration").await.json();
    assert_eq!(
        d["dpop_signing_alg_values_supported"],
        serde_json::json!(["EdDSA", "ES256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"])
    );

    // A proof for another URI is refused at the token endpoint, before the code is used.
    let q = sign_in(&t, "web", "alice").await;
    let form = [
        ("grant_type", "authorization_code"),
        ("client_id", "web"),
        ("code", q["code"].as_str()),
        ("redirect_uri", RU),
        ("code_verifier", VERIFIER),
    ];
    let wrong = key.dpop_proof("POST", &info_uri, None, now, "t0").unwrap();
    let r = token_with_proof(&t, &form, Some(wrong)).await;
    assert_eq!(
        (r.status, r.json()["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("invalid_dpop_proof"))
    );
    let r = token_with_proof(
        &t,
        &form,
        Some(key.dpop_proof("POST", &token_uri, None, now, "t1").unwrap()),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.json()["token_type"], "DPoP");
    let at = r.json()["access_token"].as_str().unwrap().to_owned();
    let rt = r.json()["refresh_token"].as_str().unwrap().to_owned();
    let c: AccessClaims = t.verify_keys.verify(&at, ISS, "web").unwrap();
    assert_eq!(c.cnf.unwrap().jkt, key.kid());

    // The bound token is useless without the key.
    assert_eq!(
        userinfo_with(&t, &format!("Bearer {at}"), None)
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    let r = userinfo_with(&t, &format!("DPoP {at}"), None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(
        r.headers[header::WWW_AUTHENTICATE]
            .to_str()
            .unwrap()
            .starts_with("DPoP ")
    );
    let stolen = thief
        .dpop_proof("GET", &info_uri, Some(&at), now, "u0")
        .unwrap();
    assert_eq!(
        userinfo_with(&t, &format!("DPoP {at}"), Some(stolen))
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    let elsewhere = key
        .dpop_proof("GET", &format!("{ISS}/admin/state"), Some(&at), now, "u1")
        .unwrap();
    assert_eq!(
        userinfo_with(&t, &format!("DPoP {at}"), Some(elsewhere))
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    let other_token = key
        .dpop_proof("GET", &info_uri, Some("another token"), now, "u2")
        .unwrap();
    assert_eq!(
        userinfo_with(&t, &format!("DPoP {at}"), Some(other_token))
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    let good = key
        .dpop_proof("GET", &info_uri, Some(&at), now, "u3")
        .unwrap();
    let r = userinfo_with(&t, &format!("DPoP {at}"), Some(good.clone())).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    // A proof is used once, even after a restart.
    restart(&mut t);
    assert_eq!(
        userinfo_with(&t, &format!("DPoP {at}"), Some(good))
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );

    // The public client's refresh token is bound too: refused untouched without the key.
    let refresh = [
        ("grant_type", "refresh_token"),
        ("client_id", "web"),
        ("refresh_token", rt.as_str()),
    ];
    let r = token_with_proof(&t, &refresh, None).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = token_with_proof(
        &t,
        &refresh,
        Some(
            thief
                .dpop_proof("POST", &token_uri, None, now, "t2")
                .unwrap(),
        ),
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    let r = token_with_proof(
        &t,
        &refresh,
        Some(key.dpop_proof("POST", &token_uri, None, now, "t3").unwrap()),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.json()["token_type"], "DPoP");

    // An unbound token is presented as Bearer only.
    let plain = access_for(&t, "web", "alice").await;
    assert_eq!(
        userinfo_with(&t, &format!("Bearer {plain}"), None)
            .await
            .status,
        StatusCode::OK
    );
    let p = key
        .dpop_proof("GET", &info_uri, Some(&plain), now, "u4")
        .unwrap();
    assert_eq!(
        userinfo_with(&t, &format!("DPoP {plain}"), Some(p))
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn token_exchange_delegates_through_the_model() {
    let t = setup();
    let basic = format!("Basic {}", STANDARD.encode(format!("backend:{SECRET}")));
    let q = sign_in(&t, "backend", "alice").await;
    let r = post(
        &t,
        "/token",
        &[
            ("grant_type", "authorization_code"),
            ("code", q["code"].as_str()),
            ("redirect_uri", RU),
            ("code_verifier", VERIFIER),
        ],
        Some(basic.clone()),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let subject = r.json()["access_token"].as_str().unwrap().to_owned();
    let te = "urn:ietf:params:oauth:grant-type:token-exchange";
    let at = "urn:ietf:params:oauth:token-type:access_token";
    let exchange = |audience: &'static str, token: String, auth: Option<String>| {
        let t = &t;
        async move {
            let f = [
                ("grant_type", te),
                ("subject_token", token.as_str()),
                ("subject_token_type", at),
                ("audience", audience),
            ];
            post(t, "/token", &f, auth).await
        }
    };
    let r = exchange("web", subject.clone(), Some(basic.clone())).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.json()["issued_token_type"], at);
    assert!(r.json().get("refresh_token").is_none());
    let new = r.json()["access_token"].as_str().unwrap().to_owned();
    let c: AccessClaims = t.verify_keys.verify(&new, ISS, "web").unwrap();
    let s: AccessClaims = t.verify_keys.verify(&subject, ISS, "backend").unwrap();
    assert_eq!(
        (c.sub.as_str(), c.ranks.clone()),
        ("4", vec![2]),
        "the model's ranks of alice in application 1"
    );
    assert_eq!(c.act.unwrap().sub, "backend");
    assert!(c.exp <= s.exp);
    assert_eq!(userinfo(&t, &new).await.status, StatusCode::OK);

    // Only to the listed clients, only by a client that authenticates, only its own tokens.
    let r = exchange("console", subject.clone(), Some(basic.clone())).await;
    assert_eq!(r.json()["error"], "invalid_target");
    let r = exchange("web", subject.clone(), None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    let web_token = access_for(&t, "web", "alice").await;
    let r = exchange("web", web_token, Some(basic.clone())).await;
    assert_eq!(r.json()["error"], "invalid_grant");
    let r = post(
        &t,
        "/token",
        &[
            ("grant_type", te),
            ("client_id", "web"),
            ("subject_token", subject.as_str()),
            ("subject_token_type", at),
            ("audience", "backend"),
        ],
        None,
    )
    .await;
    assert_eq!(r.json()["error"], "unauthorized_client");
    // A revoked token is not exchanged.
    let r = post(
        &t,
        "/revoke",
        &[("token", subject.as_str())],
        Some(basic.clone()),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    let r = exchange("web", subject, Some(basic)).await;
    assert_eq!(r.json()["error"], "invalid_grant");
}

fn session_cookie(r: &Resp) -> Option<String> {
    r.headers
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find(|v| v.starts_with("__Host-akwaba-session="))
        .map(str::to_owned)
}

async fn get_with_cookie(t: &T, uri: &str, cookie: &str) -> Resp {
    let r = Request::get(uri).header(header::COOKIE, format!("theme=dark; {cookie}; x=y"));
    send(t, r.body(Body::empty()).unwrap()).await
}

/// Sign in through the form; returns the code parameters and the session cookie (`name=value`).
async fn sign_in_session(t: &T, client: &str, login: &str) -> (HashMap<String, String>, String) {
    let id = request_id(&get(t, &authorize_uri(client, &[])).await.body);
    let r = post(
        t,
        "/authorize",
        &[
            ("request", &id),
            ("login", login),
            ("password", "correct horse"),
        ],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let set = session_cookie(&r).expect("a session cookie");
    let pair = set.split(';').next().unwrap().to_owned();
    (query(&r.location().unwrap()), pair)
}

fn id_claims(t: &T, r: &Resp) -> IdClaims {
    t.verify_keys
        .verify(r.json()["id_token"].as_str().unwrap(), ISS, "web")
        .unwrap()
}

#[tokio::test]
async fn single_sign_on_session() {
    let mut t = setup();
    let t0 = t.clock.load(Ordering::SeqCst);
    let d = get(&t, "/.well-known/openid-configuration").await.json();
    assert_eq!(d["end_session_endpoint"], format!("{ISS}/logout"));
    let (q, cookie) = sign_in_session(&t, "web", "alice").await;
    // The cookie: host-only, secure, out of reach of scripts, not sent cross-site.
    let id = request_id(&get(&t, &authorize_uri("web", &[])).await.body);
    let r = post(
        &t,
        "/authorize",
        &[
            ("request", &id),
            ("login", "alice"),
            ("password", "correct horse"),
        ],
        None,
    )
    .await;
    let set = session_cookie(&r).unwrap();
    for attr in [
        "Path=/",
        "Secure",
        "HttpOnly",
        "SameSite=Lax",
        "Max-Age=28800",
    ] {
        assert!(set.contains(attr), "{set}");
    }
    let first = id_claims(&t, &exchange(&t, &q["code"]).await);
    assert_eq!(first.auth_time, Some(t0));
    let sid = first.sid.clone().unwrap();

    // A second sign-in with the session: no form, same session, same auth_time.
    t.clock.store(t0 + 100, Ordering::SeqCst);
    let r = get_with_cookie(&t, &authorize_uri("web", &[]), &cookie).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let q2 = query(&r.location().unwrap());
    assert_eq!(q2["state"], "st-123");
    let second = id_claims(&t, &exchange(&t, &q2["code"]).await);
    assert_eq!(
        (second.sid.as_deref(), second.auth_time),
        (Some(sid.as_str()), Some(t0))
    );

    // prompt=login asks again; max_age older than the sign-in asks again.
    let r = get_with_cookie(&t, &authorize_uri("web", &[("prompt", "login")]), &cookie).await;
    assert_eq!(r.status, StatusCode::OK);
    let r = get_with_cookie(&t, &authorize_uri("web", &[("max_age", "50")]), &cookie).await;
    assert_eq!(r.status, StatusCode::OK);
    let r = get_with_cookie(&t, &authorize_uri("web", &[("max_age", "500")]), &cookie).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    // prompt=none: a code with the session, login_required without, never a form.
    let r = get_with_cookie(&t, &authorize_uri("web", &[("prompt", "none")]), &cookie).await;
    assert!(query(&r.location().unwrap()).contains_key("code"));
    let r = get(&t, &authorize_uri("web", &[("prompt", "none")])).await;
    assert_eq!(query(&r.location().unwrap())["error"], "login_required");
    let r = get_with_cookie(
        &t,
        &authorize_uri("web", &[("prompt", "none"), ("max_age", "50")]),
        &cookie,
    )
    .await;
    assert_eq!(query(&r.location().unwrap())["error"], "login_required");
    let r = get(&t, &authorize_uri("web", &[("prompt", "none login")])).await;
    assert_eq!(query(&r.location().unwrap())["error"], "invalid_request");
    // The model still decides: an application not enabled for the organization.
    let r = get_with_cookie(
        &t,
        &authorize_uri("web", &[]).replace("client_id=web", "client_id=backend"),
        &cookie,
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);

    // The session survives a restart, and ends at its lifetime.
    restart(&mut t);
    assert_eq!(
        get_with_cookie(&t, &authorize_uri("web", &[]), &cookie)
            .await
            .status,
        StatusCode::SEE_OTHER
    );
    t.clock.store(t0 + 28800, Ordering::SeqCst);
    assert_eq!(
        get_with_cookie(&t, &authorize_uri("web", &[]), &cookie)
            .await
            .status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn revoking_an_account_ends_its_sessions() {
    let t = setup();
    let (_, cookie) = sign_in_session(&t, "web", "alice").await;
    let admin = access_for(&t, "console", "operator").await;
    let st = admin_get(&t, Some(&admin)).await.json();
    let alice = st["users"]
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["id"] == 4)
        .unwrap()
        .clone();
    assert_eq!(alice["sessions"].as_array().unwrap().len(), 1);
    assert!(
        !alice
            .to_string()
            .contains(cookie.split('=').nth(1).unwrap())
    );
    let r = admin_post(&t, &admin, r#"{"RevokeTokens":{"target":4}}"#).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(
        get_with_cookie(&t, &authorize_uri("web", &[]), &cookie)
            .await
            .status,
        StatusCode::OK
    );
}

#[tokio::test]
async fn rp_initiated_logout() {
    let t = setup();
    let (q, cookie) = sign_in_session(&t, "web", "alice").await;
    let id_token = exchange(&t, &q["code"]).await.json()["id_token"]
        .as_str()
        .unwrap()
        .to_owned();
    // An address that is not registered is refused, the session kept.
    let bad = format!(
        "/logout?id_token_hint={id_token}&post_logout_redirect_uri=https%3A%2F%2Fevil.example%2F"
    );
    assert_eq!(
        get_with_cookie(&t, &bad, &cookie).await.status,
        StatusCode::BAD_REQUEST
    );
    let forged = "/logout?id_token_hint=e30.e30.AAAA";
    assert_eq!(
        get_with_cookie(&t, forged, &cookie).await.status,
        StatusCode::BAD_REQUEST
    );
    // Without a hint, the person is asked; nothing ends yet.
    let r = get_with_cookie(
        &t,
        "/logout?client_id=web&post_logout_redirect_uri=https%3A%2F%2Fapp.example%2Fbye",
        &cookie,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("name=\"confirm\"") && session_cookie(&r).is_none());
    assert_eq!(
        get_with_cookie(&t, &authorize_uri("web", &[]), &cookie)
            .await
            .status,
        StatusCode::SEE_OTHER
    );
    // With the hint, even expired: the session ends, back to the registered address with state.
    t.clock.fetch_add(3600, Ordering::SeqCst);
    let ok = format!(
        "/logout?id_token_hint={id_token}&post_logout_redirect_uri=https%3A%2F%2Fapp.example%2Fbye&state=s1"
    );
    let r = get_with_cookie(&t, &ok, &cookie).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    assert_eq!(r.location().unwrap(), "https://app.example/bye?state=s1");
    assert!(session_cookie(&r).unwrap().contains("Max-Age=0"));
    assert_eq!(
        get_with_cookie(&t, &authorize_uri("web", &[]), &cookie)
            .await
            .status,
        StatusCode::OK
    );
    // The confirmation form, posted: signed out page.
    let (_, cookie2) = sign_in_session(&t, "web", "alice").await;
    let r = {
        let req = Request::post("/logout")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::COOKIE, &cookie2)
            .body(Body::from("confirm=1&lang=fr"))
            .unwrap();
        send(&t, req).await
    };
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("Vous êtes déconnecté"));
    assert_eq!(
        get_with_cookie(&t, &authorize_uri("web", &[]), &cookie2)
            .await
            .status,
        StatusCode::OK
    );
}

const RU_ENC: &str = "https%3A%2F%2Fapp.example%2Fcb";

async fn admin_req(t: &T, method: &str, uri: &str, token: &str, body: &str) -> Resp {
    let b = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json");
    send(t, b.body(Body::from(body.to_owned())).unwrap()).await
}

#[tokio::test]
async fn applications_are_managed_through_the_model() {
    let mut t = setup();
    let op = access_for(&t, "console", "operator").await;
    let carol = access_for(&t, "console", "carol").await;
    let mobile = r#"{"client_id":"mobile","kind":"public","redirect_uris":["https://app.example/cb","com.example.app:/cb"]}"#;

    // An organization administrator registers an application: the model refuses.
    let r = admin_json(&t, "/admin/apps", &carol, mobile).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    // Raw registry actions are not accepted on /admin/actions.
    let r = admin_post(&t, &op, r#"{"RegisterApp":{"client":9}}"#).await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // Unacceptable addresses, unknown kind, taken identifier.
    for bad in [
        r#"{"client_id":"m","kind":"public","redirect_uris":["http://app.example/cb"]}"#,
        r#"{"client_id":"m","kind":"public","redirect_uris":["https://app.example/cb#x"]}"#,
        r#"{"client_id":"m","kind":"public","redirect_uris":["https://user@app.example/cb"]}"#,
        r#"{"client_id":"m","kind":"public","redirect_uris":[]}"#,
        r#"{"client_id":"m","kind":"magic","redirect_uris":["https://app.example/cb"]}"#,
        r#"{"client_id":"m","kind":"secret","redirect_uris":["https://app.example/cb"],"id_token_alg":"ES256"}"#,
        r#"{"client_id":"m","kind":"secret","redirect_uris":["https://app.example/cb"],"id_token_alg":"HS256"}"#,
        r#"{"client_id":"m","kind":"keys","redirect_uris":["https://app.example/cb"]}"#,
        r#"{"client_id":"m","kind":"public","redirect_uris":["https://app.example/cb"],"exchange_to":["nowhere"]}"#,
    ] {
        let r = admin_json(&t, "/admin/apps", &op, bad).await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST, "{bad}: {}", r.body);
    }
    let r = admin_json(&t, "/admin/apps", &op, &mobile.replace("mobile", "web")).await;
    assert_eq!(r.status, StatusCode::CONFLICT);

    // The operator registers it; the next free number is taken.
    let r = admin_json(&t, "/admin/apps", &op, mobile).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let num = r.json()["num"].as_u64().unwrap();
    assert_eq!(num, 6); // after the five of the configuration
    assert!(r.json().get("client_secret").is_none());
    // Not yet enabled for organization 7: alice is refused.
    let id = request_id(&get(&t, &authorize_uri("mobile", &[])).await.body);
    let r = post(
        &t,
        "/authorize",
        &[
            ("request", &id),
            ("login", "alice"),
            ("password", "correct horse"),
        ],
        None,
    )
    .await;
    assert_eq!(query(&r.location().unwrap())["error"], "access_denied");
    let r = admin_post(
        &t,
        &op,
        &format!(r#"{{"EnableApp":{{"org":7,"client":{num}}}}}"#),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let q = sign_in(&t, "mobile", "alice").await;
    assert_eq!(
        exchange_for(&t, "mobile", &q["code"]).await.status,
        StatusCode::OK
    );

    // A confidential application: its secret is shown once, never stored nor listed.
    let r = admin_json(
        &t,
        "/admin/apps",
        &op,
        r#"{"client_id":"svc","kind":"secret","redirect_uris":["https://svc.example/cb"]}"#,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let secret = r.json()["client_secret"].as_str().unwrap().to_owned();
    let st = admin_get(&t, Some(&op)).await;
    assert!(!st.body.contains(&secret));
    let svc = st.json()["apps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["client_id"] == "svc")
        .unwrap()
        .clone();
    assert_eq!(svc["kind"], "secret");
    // Rotation: a new secret, the settings changed.
    let upd =
        r#"{"kind":"secret","redirect_uris":["https://svc.example/back"],"rotate_secret":true}"#;
    let r = admin_req(&t, "PUT", "/admin/apps/svc", &carol, upd).await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    let r = admin_req(&t, "PUT", "/admin/apps/svc", &op, upd).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let secret2 = r.json()["client_secret"].as_str().unwrap().to_owned();
    assert_ne!(secret, secret2);
    let r = admin_req(
        &t,
        "PUT",
        "/admin/apps/svc",
        &op,
        r#"{"kind":"secret","redirect_uris":["https://svc.example/b2"]}"#,
    )
    .await;
    assert!(
        r.json().get("client_secret").is_none(),
        "no rotation asked, none given"
    );
    assert_eq!(
        admin_req(&t, "PUT", "/admin/apps/nope", &op, upd)
            .await
            .status,
        StatusCode::NOT_FOUND
    );

    // Retiring: the console cannot be; mobile can, and leaves nothing behind.
    assert_eq!(
        admin_req(&t, "DELETE", "/admin/apps/console", &op, "")
            .await
            .status,
        StatusCode::CONFLICT
    );
    assert_eq!(
        admin_req(&t, "DELETE", "/admin/apps/mobile", &carol, "")
            .await
            .status,
        StatusCode::FORBIDDEN
    );
    let r = admin_req(&t, "DELETE", "/admin/apps/mobile", &op, "").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let m = t.app.model();
    assert!(!m.apps.contains(&num));
    assert!(m.org_apps.iter().all(|p| p.1 != num) && m.tokens.iter().all(|k| k.client != num));
    assert_eq!(
        get(&t, &authorize_uri("mobile", &[])).await.status,
        StatusCode::BAD_REQUEST
    );
    // A restart keeps the registry as it is: the retired application does not come back.
    restart(&mut t);
    assert_eq!(
        get(&t, &authorize_uri("mobile", &[])).await.status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        get(
            &t,
            &authorize_uri("svc", &[]).replace(RU_ENC, "https%3A%2F%2Fsvc.example%2Fb2")
        )
        .await
        .status,
        StatusCode::OK
    );
}

fn b64u(b: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

fn unb64u(s: &str) -> Vec<u8> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .unwrap()
}

fn attr<'a>(body: &'a str, name: &str) -> &'a str {
    let k = format!("{name}=\"");
    let i = body.find(&k).unwrap() + k.len();
    &body[i..i + body[i..].find('"').unwrap()]
}

async fn bearer_get(t: &T, uri: &str, token: &str) -> Resp {
    let b = Request::get(uri).header(header::AUTHORIZATION, format!("Bearer {token}"));
    send(t, b.body(Body::empty()).unwrap()).await
}

#[tokio::test]
async fn passkeys_register_and_sign_in() {
    use tokens::webauthn::soft::Soft;
    let t = setup();
    let (rp, origin) = ("id.example", "https://id.example");
    let tok = access_for(&t, "web", "alice").await;

    // A wrong current password refuses and burns the token presented.
    let r = admin_json(
        &t,
        "/account/passkeys/options",
        &tok,
        r#"{"current_password":"wrong guess here"}"#,
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(
        bearer_get(&t, "/account/passkeys", &tok).await.status,
        StatusCode::UNAUTHORIZED
    );
    let tok = access_for(&t, "web", "alice").await;
    let r = admin_json(
        &t,
        "/account/passkeys/options",
        &tok,
        r#"{"current_password":"correct horse"}"#,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let o = r.json();
    assert_eq!(o["rp"]["id"], rp);
    assert_eq!(o["authenticatorSelection"]["userVerification"], "required");
    assert_eq!(o["attestation"], "none");
    let handle = o["user"]["id"].as_str().unwrap().to_owned();
    assert_eq!(unb64u(&handle).len(), 16, "an opaque user handle");
    let ch = unb64u(o["challenge"].as_str().unwrap());

    // Registration with the software authenticator; its challenge is then spent.
    let mut a = Soft::new(11);
    let (cd, att) = a.create(rp, origin, &ch);
    let body = serde_json::json!({ "name": "Laptop", "client_data": b64u(&cd), "attestation_object": b64u(&att) }).to_string();
    let r = admin_json(&t, "/account/passkeys", &tok, &body).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let id = r.json()["id"].as_str().unwrap().to_owned();
    assert_eq!(
        admin_json(&t, "/account/passkeys", &tok, &body)
            .await
            .status,
        StatusCode::BAD_REQUEST
    );
    let list = bearer_get(&t, "/account/passkeys", &tok).await.json();
    assert_eq!(list["available"], true);
    assert_eq!(list["passkeys"][0]["name"], "Laptop");
    assert!(
        list.to_string().find("\"x\"").is_none(),
        "no key material listed"
    );

    // Sign-in with it: the page's challenge, a code, amr in the ID token.
    let sign = |a: &mut Soft, page: &str, handle: &str| {
        let ch = unb64u(attr(page, "data-challenge"));
        let (cd, d, sig) = a.get(rp, origin, &ch);
        vec![
            ("request".to_owned(), request_id(page)),
            ("credential".to_owned(), b64u(&a.id)),
            ("client_data".to_owned(), b64u(&cd)),
            ("authenticator_data".to_owned(), b64u(&d)),
            ("signature".to_owned(), b64u(&sig)),
            ("user_handle".to_owned(), handle.to_owned()),
        ]
    };
    let page = get(&t, &authorize_uri("web", &[])).await.body;
    assert!(page.contains("<script src=\"passkey.js\" defer></script>"));
    let f = sign(&mut a, &page, &handle);
    let fr: Vec<(&str, &str)> = f.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    let r = post(&t, "/authorize", &fr, None).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let q = query(&r.location().unwrap());
    let idt = id_claims(&t, &exchange(&t, &q["code"]).await);
    assert_eq!(idt.sub, "4");
    assert_eq!(idt.amr, vec!["swk".to_owned(), "mfa".to_owned()]);
    let pw = sign_in(&t, "web", "alice").await;
    assert_eq!(
        id_claims(&t, &exchange(&t, &pw["code"]).await).amr,
        vec!["pwd".to_owned()]
    );

    // The same answer on another page, a wrong user handle, a counter going back: refused.
    let page2 = get(&t, &authorize_uri("web", &[])).await.body;
    let mut replay = f.clone();
    replay[0].1 = request_id(&page2);
    let fr: Vec<(&str, &str)> = replay
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();
    let r = post(&t, "/authorize", &fr, None).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.body.contains("The passkey could not be used"));
    let page3 = get(&t, &authorize_uri("web", &[])).await.body;
    let f = sign(&mut a, &page3, &b64u(&[0u8; 16]));
    let fr: Vec<(&str, &str)> = f.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    assert_eq!(
        post(&t, "/authorize", &fr, None).await.status,
        StatusCode::UNAUTHORIZED
    );
    a.count = 0;
    let page4 = get(&t, &authorize_uri("web", &[])).await.body;
    let f = sign(&mut a, &page4, &handle);
    let fr: Vec<(&str, &str)> = f.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    assert_eq!(
        post(&t, "/authorize", &fr, None).await.status,
        StatusCode::UNAUTHORIZED,
        "cloned counter"
    );

    // Removed, it no longer signs in; another account cannot remove it.
    let carol = access_for(&t, "console", "carol").await;
    assert_eq!(
        admin_req(&t, "DELETE", &format!("/account/passkeys/{id}"), &carol, "")
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        admin_req(&t, "DELETE", &format!("/account/passkeys/{id}"), &tok, "")
            .await
            .status,
        StatusCode::OK
    );
    a.count = 100;
    let page5 = get(&t, &authorize_uri("web", &[])).await.body;
    let f = sign(&mut a, &page5, &handle);
    let fr: Vec<(&str, &str)> = f.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    assert_eq!(
        post(&t, "/authorize", &fr, None).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn failed_passwords_slow_down_the_login_across_pages() {
    let t = setup();
    let attempt = |pw: &'static str| {
        let t = &t;
        async move {
            let id = request_id(&get(t, &authorize_uri("web", &[])).await.body);
            post(
                t,
                "/authorize",
                &[("request", &id), ("login", "alice"), ("password", pw)],
                None,
            )
            .await
        }
    };
    // A fresh page each time: the per-page limit alone would never stop this.
    for _ in 0..server::limits::FREE_FAILURES {
        assert_eq!(
            attempt("wrong password!").await.status,
            StatusCode::UNAUTHORIZED
        );
    }
    // Now even the right password waits, and the page says why.
    let r = attempt("correct horse").await;
    assert_eq!(r.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(r.body.contains("Too many attempts for this account"));
    // Another login is not affected.
    let id = request_id(&get(&t, &authorize_uri("web", &[])).await.body);
    let r = post(
        &t,
        "/authorize",
        &[
            ("request", &id),
            ("login", "bob"),
            ("password", "correct horse"),
        ],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER);
    // After the wait, the right password signs in and clears the count.
    t.clock.fetch_add(2, Ordering::SeqCst);
    assert_eq!(attempt("correct horse").await.status, StatusCode::SEE_OTHER);
    assert_eq!(
        attempt("wrong password!").await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(attempt("correct horse").await.status, StatusCode::SEE_OTHER);
}

#[tokio::test]
async fn health_and_metrics() {
    let t = setup();
    let r = get(&t, "/health").await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.json()["status"], "ok");
    sign_in(&t, "web", "alice").await;
    // Metrics need their own token, never an access token or nothing.
    assert_eq!(get(&t, "/metrics").await.status, StatusCode::UNAUTHORIZED);
    let tok = access_for(&t, "web", "alice").await;
    assert_eq!(
        bearer_get(&t, "/metrics", &tok).await.status,
        StatusCode::UNAUTHORIZED
    );
    let r = bearer_get(&t, "/metrics", "metrics-token-for-the-tests-0123456789").await;
    assert_eq!(r.status, StatusCode::OK);
    assert!(r.body.contains("# TYPE akwaba_sign_in_ok_total counter"));
    assert!(
        r.body
            .lines()
            .any(|l| l.starts_with("akwaba_sign_in_ok_total ") && l != "akwaba_sign_in_ok_total 0")
    );
    assert!(!r.body.contains("alice"), "counts only");
}

async fn post_with_cookie(t: &T, form: &[(&str, &str)], cookie: &str) -> Resp {
    let mut ser = form_urlencoded::Serializer::new(String::new());
    for (k, v) in form {
        ser.append_pair(k, v);
    }
    let b = Request::post("/authorize")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::COOKIE, cookie);
    send(t, b.body(Body::from(ser.finish())).unwrap()).await
}

fn partner_uri(extra: &[(&str, &str)]) -> String {
    authorize_uri("partner", extra)
        .replace("scope=openid+email", "scope=openid+email+calendar.read")
}

#[tokio::test]
async fn third_party_applications_ask_consent() {
    let t = setup();
    let op = access_for(&t, "console", "operator").await;
    let body = r#"{"client_id":"partner","kind":"public","consent":true,"redirect_uris":["https://app.example/cb"]}"#;
    let r = admin_json(&t, "/admin/apps", &op, body).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let num = r.json()["num"].as_u64().unwrap();
    let r = admin_post(
        &t,
        &op,
        &format!(r#"{{"EnableApp":{{"org":7,"client":{num}}}}}"#),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);

    // Signing in shows the consent page, with the scopes, instead of a code.
    let id = request_id(&get(&t, &partner_uri(&[])).await.body);
    let r = post(
        &t,
        "/authorize",
        &[
            ("request", &id),
            ("login", "alice"),
            ("password", "correct horse"),
        ],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(
        r.body.contains(
            "<bdi class=\"app-name\">partner</bdi> is asking for access to your account."
        )
    );
    assert!(
        r.body.contains("See your email address")
            && r.body.contains("<strong>calendar.read</strong>")
    );
    let csp = r.headers[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(
        csp.contains("form-action 'self' https://app.example;"),
        "{csp}"
    );
    let cookie = session_cookie(&r)
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let consent_id = request_id(&r.body);

    // Only the session that signed in may answer; a password cannot be posted there.
    let r = post(
        &t,
        "/authorize",
        &[("request", &consent_id), ("consent", "allow")],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    // That attempt spent the request: sign in again through SSO.
    let r = get_with_cookie(&t, &partner_uri(&[]), &cookie).await;
    assert_eq!(
        r.status,
        StatusCode::OK,
        "consent asked again, without a password"
    );
    let consent_id = request_id(&r.body);
    let r = post_with_cookie(
        &t,
        &[
            ("request", &consent_id),
            ("login", "alice"),
            ("password", "x"),
        ],
        &cookie,
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    // Deny: access_denied, nothing remembered.
    let consent_id = request_id(&get_with_cookie(&t, &partner_uri(&[]), &cookie).await.body);
    let r = post_with_cookie(
        &t,
        &[("request", &consent_id), ("consent", "deny")],
        &cookie,
    )
    .await;
    assert_eq!(query(&r.location().unwrap())["error"], "access_denied");
    let tok = access_for(&t, "web", "alice").await;
    let list = bearer_get(&t, "/account/consents", &tok).await.json();
    assert_eq!(list["consents"].as_array().unwrap().len(), 0);
    // prompt=none without consent: consent_required, no page.
    let r = get_with_cookie(&t, &partner_uri(&[("prompt", "none")]), &cookie).await;
    assert_eq!(query(&r.location().unwrap())["error"], "consent_required");

    // Allow: a code, remembered; the next sign-in goes straight through.
    let consent_id = request_id(&get_with_cookie(&t, &partner_uri(&[]), &cookie).await.body);
    let r = post_with_cookie(
        &t,
        &[("request", &consent_id), ("consent", "allow")],
        &cookie,
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let q = query(&r.location().unwrap());
    assert_eq!(q["state"], "st-123");
    let v = exchange_for(&t, "partner", &q["code"]).await.json();
    assert_eq!(
        userinfo(&t, v["access_token"].as_str().unwrap())
            .await
            .json()["email"],
        "alice@example.org"
    );
    let r = get_with_cookie(&t, &partner_uri(&[("prompt", "none")]), &cookie).await;
    assert!(query(&r.location().unwrap()).contains_key("code"));
    // A new scope, or prompt=consent, asks again.
    let more = partner_uri(&[]).replace("calendar.read", "calendar.write");
    assert_eq!(
        get_with_cookie(&t, &more, &cookie).await.status,
        StatusCode::OK
    );
    assert_eq!(
        get_with_cookie(&t, &partner_uri(&[("prompt", "consent")]), &cookie)
            .await
            .status,
        StatusCode::OK
    );

    // Listed for the account, withdrawn by it: refresh tokens end, consent asked again.
    let list = bearer_get(&t, "/account/consents", &tok).await.json();
    assert_eq!(list["consents"][0]["client_id"], "partner");
    assert_eq!(
        list["consents"][0]["scopes"],
        serde_json::json!(["calendar.read", "email", "openid"])
    );
    let r = admin_req(&t, "DELETE", "/account/consents/partner", &tok, "").await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let rt = v["refresh_token"].as_str().map(str::to_owned);
    if let Some(rt) = rt {
        let r = post(
            &t,
            "/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", &rt),
                ("client_id", "partner"),
            ],
            None,
        )
        .await;
        assert_eq!(r.status, StatusCode::BAD_REQUEST);
    }
    let r = get_with_cookie(&t, &partner_uri(&[("prompt", "none")]), &cookie).await;
    assert_eq!(query(&r.location().unwrap())["error"], "consent_required");
    assert_eq!(
        admin_req(&t, "DELETE", "/account/consents/partner", &tok, "")
            .await
            .status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn userinfo_releases_email_only_for_its_scope() {
    let t = setup();
    let uri = authorize_uri("web", &[]).replace("scope=openid+email", "scope=openid");
    let id = request_id(&get(&t, &uri).await.body);
    let r = post(
        &t,
        "/authorize",
        &[
            ("request", &id),
            ("login", "alice"),
            ("password", "correct horse"),
        ],
        None,
    )
    .await;
    let q = query(&r.location().unwrap());
    let v = exchange(&t, &q["code"]).await.json();
    let u = userinfo(&t, v["access_token"].as_str().unwrap())
        .await
        .json();
    assert_eq!(u["sub"], "4");
    assert!(u.get("email").is_none(), "{u}");
}

/// The token of the last link mailed to `to`.
fn mailed_token(t: &T, to: &str) -> String {
    let m = t.mail.0.lock().unwrap();
    let (_, _, text) = m
        .iter()
        .rev()
        .find(|(dest, _, _)| dest == to)
        .expect("a message");
    let i = text.find("?t=").unwrap() + 3;
    text[i..i + text[i..].find('&').unwrap()].to_owned()
}

fn mail_count(t: &T) -> usize {
    t.mail.0.lock().unwrap().len()
}

#[tokio::test]
async fn addresses_are_verified_and_passwords_reset_by_mail() {
    let t = setup();
    let page = get(&t, &authorize_uri("web", &[])).await.body;
    assert!(page.contains("<a href=\"reset?lang=en\">Forgot your password?</a>"));
    // An unconfirmed address gets no reset link; the page says the same as always.
    let r = post(&t, "/reset", &[("login", "alice"), ("lang", "en")], None).await;
    assert!(
        r.body
            .contains("If an account matches, a message is on its way")
    );
    assert_eq!(mail_count(&t), 0);

    // Confirming the address: a link, a button (a scanner following the link changes nothing).
    let tok = access_for(&t, "web", "alice").await;
    let r = admin_json(&t, "/account/email/verification", &tok, r#"{"lang":"fr"}"#).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(
        t.mail.0.lock().unwrap()[0].1,
        "Confirmez votre adresse e-mail"
    );
    let v = mailed_token(&t, "alice@example.org");
    let r = get(&t, &format!("/verify-email?t={v}&lang=fr")).await;
    assert!(r.body.contains("alice@example.org") && r.body.contains("Confirmer"));
    assert_eq!(userinfo(&t, &tok).await.json()["email_verified"], false);
    let r = post(&t, "/verify-email", &[("t", &v), ("lang", "fr")], None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(userinfo(&t, &tok).await.json()["email_verified"], true);
    assert_eq!(
        post(&t, "/verify-email", &[("t", &v)], None).await.status,
        StatusCode::BAD_REQUEST,
        "used once"
    );
    let r = admin_json(&t, "/account/email/verification", &tok, "{}").await;
    assert_eq!(r.status, StatusCode::CONFLICT);

    // Reset by login or by address, the same page for an unknown one; one message a minute.
    let n = mail_count(&t);
    post(&t, "/reset", &[("login", "nobody")], None).await;
    assert_eq!(mail_count(&t), n);
    post(&t, "/reset", &[("login", "ALICE@example.org")], None).await;
    assert_eq!(mail_count(&t), n + 1);
    post(&t, "/reset", &[("login", "alice")], None).await;
    assert_eq!(mail_count(&t), n + 1, "not twice in a minute");
    let k = mailed_token(&t, "alice@example.org");
    assert!(
        get(&t, &format!("/reset/new?t={k}"))
            .await
            .body
            .contains("New password")
    );
    // Mismatch and weak passwords are refused on the page, the link still works.
    let r = post(
        &t,
        "/reset/new",
        &[
            ("t", &k),
            ("password", "a new long passphrase"),
            ("again", "another"),
        ],
        None,
    )
    .await;
    assert!(r.status == StatusCode::BAD_REQUEST && r.body.contains("The two passwords differ"));
    let r = post(
        &t,
        "/reset/new",
        &[("t", &k), ("password", "short"), ("again", "short")],
        None,
    )
    .await;
    assert!(r.body.contains("at least 12 characters"));
    let r = post(
        &t,
        "/reset/new",
        &[
            ("t", &k),
            ("password", "a new long passphrase"),
            ("again", "a new long passphrase"),
        ],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.contains("signed out everywhere"));
    // Signed out everywhere; the old password no longer works, the new one does.
    assert_eq!(userinfo(&t, &tok).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        try_password(&t, "alice", "correct horse").await,
        StatusCode::UNAUTHORIZED
    );
    assert!(
        sign_in_with(&t, "web", "alice", "a new long passphrase")
            .await
            .contains_key("code")
    );
    // The link is spent.
    let r = post(
        &t,
        "/reset/new",
        &[
            ("t", &k),
            ("password", "a third passphrase!"),
            ("again", "a third passphrase!"),
        ],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);

    // A link expires.
    t.clock.fetch_add(120, Ordering::SeqCst);
    post(&t, "/reset", &[("login", "alice")], None).await;
    let k = mailed_token(&t, "alice@example.org");
    t.clock.fetch_add(server::RESET_TTL + 1, Ordering::SeqCst);
    assert_eq!(
        get(&t, &format!("/reset/new?t={k}")).await.status,
        StatusCode::BAD_REQUEST
    );
}

fn unbase32(s: &str) -> Vec<u8> {
    let (mut buf, mut bits, mut out) = (0u32, 0u32, Vec::new());
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'2'..=b'7' => c - b'2' + 26,
            _ => panic!("base32"),
        };
        buf = (buf << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    out
}

fn otp_at(secret: &[u8], t: &T) -> String {
    let now = t.clock.load(Ordering::SeqCst);
    format!(
        "{:06}",
        server::totp::code(secret, now / server::totp::STEP)
    )
}

#[tokio::test]
async fn authenticator_app_is_a_second_step() {
    let t = setup();
    let tok = access_for(&t, "web", "alice").await;
    let st = bearer_get(&t, "/account/totp", &tok).await.json();
    assert_eq!(
        (st["available"].clone(), st["enabled"].clone()),
        (serde_json::json!(true), serde_json::json!(false))
    );
    // Enrollment: password first, then the first code proves the app.
    let r = admin_json(
        &t,
        "/account/totp/options",
        &tok,
        r#"{"current_password":"correct horse"}"#,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let o = r.json();
    assert!(
        o["uri"]
            .as_str()
            .unwrap()
            .starts_with("otpauth://totp/Akwaba%20ID%20%28id.example%29:alice?secret=")
    );
    assert!(!o["qr"].as_array().unwrap().is_empty());
    let secret = unbase32(o["secret"].as_str().unwrap());
    assert_eq!(
        admin_json(&t, "/account/totp", &tok, r#"{"code":"000000"}"#)
            .await
            .status,
        StatusCode::BAD_REQUEST
    );
    let r = admin_json(
        &t,
        "/account/totp",
        &tok,
        &format!(r#"{{"code":"{}"}}"#, otp_at(&secret, &t)),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let codes: Vec<String> = r.json()["recovery_codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap().to_owned())
        .collect();
    assert_eq!(codes.len(), server::RECOVERY_CODES);
    let st = bearer_get(&t, "/account/totp", &tok).await.json();
    assert_eq!(st["enabled"], true);
    assert!(
        !st.to_string().contains(o["secret"].as_str().unwrap()),
        "never shown again"
    );

    // Sign-in: the password leads to the code page, not to a code.
    let password = || async {
        let id = request_id(&get(&t, &authorize_uri("web", &[])).await.body);
        let r = post(
            &t,
            "/authorize",
            &[
                ("request", &id),
                ("login", "alice"),
                ("password", "correct horse"),
            ],
            None,
        )
        .await;
        assert_eq!(r.status, StatusCode::OK, "{}", r.body);
        assert!(r.body.contains("authenticator app"));
        id
    };
    let id = password().await;
    // The code used at enrollment is spent; a wrong code is refused and counted.
    let r = post(
        &t,
        "/authorize",
        &[("request", &id), ("otp", &otp_at(&secret, &t))],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    // Nothing else is accepted on that request, not even the password again.
    let r = post(
        &t,
        "/authorize",
        &[
            ("request", &id),
            ("login", "alice"),
            ("password", "correct horse"),
        ],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    t.clock.fetch_add(server::totp::STEP, Ordering::SeqCst);
    let r = post(
        &t,
        "/authorize",
        &[("request", &id), ("otp", &otp_at(&secret, &t))],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let q = query(&r.location().unwrap());
    let idt = id_claims(&t, &exchange(&t, &q["code"]).await);
    assert_eq!(
        idt.amr,
        vec!["pwd".to_owned(), "otp".to_owned(), "mfa".to_owned()]
    );

    // A recovery code works once, written any way.
    let id = password().await;
    let r = post(
        &t,
        "/authorize",
        &[
            ("request", &id),
            ("otp", &codes[0].to_uppercase().replace('-', " ")),
        ],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let id = password().await;
    assert_eq!(
        post(
            &t,
            "/authorize",
            &[("request", &id), ("otp", &codes[0])],
            None
        )
        .await
        .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        bearer_get(&t, "/account/totp", &tok).await.json()["recovery_left"],
        9
    );

    // Five wrong codes end the request.
    let id = password().await;
    for _ in 0..server::MAX_ATTEMPTS - 1 {
        assert_eq!(
            post(
                &t,
                "/authorize",
                &[("request", &id), ("otp", "111111")],
                None
            )
            .await
            .status,
            StatusCode::UNAUTHORIZED
        );
    }
    assert!(
        post(
            &t,
            "/authorize",
            &[("request", &id), ("otp", "111111")],
            None
        )
        .await
        .body
        .contains("Too many attempts")
    );

    // Removed with the password, the password alone signs in again.
    let r = admin_req(
        &t,
        "DELETE",
        "/account/totp",
        &tok,
        r#"{"current_password":"correct horse"}"#,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(sign_in(&t, "web", "alice").await.contains_key("code"));
}

#[tokio::test]
async fn an_administrator_resets_lost_factors() {
    let t = setup();
    let tok = access_for(&t, "web", "alice").await;
    let o = admin_json(
        &t,
        "/account/totp/options",
        &tok,
        r#"{"current_password":"correct horse"}"#,
    )
    .await
    .json();
    let secret = unbase32(o["secret"].as_str().unwrap());
    let r = admin_json(
        &t,
        "/account/totp",
        &tok,
        &format!(r#"{{"code":"{}"}}"#, otp_at(&secret, &t)),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK);
    // The operator may: the app is gone and alice is signed out.
    let op = access_for(&t, "console", "operator").await;
    let r = admin_json(&t, "/admin/factors/reset", &op, r#"{"user_id":4}"#).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert_eq!(r.json()["totp"], true);
    assert_eq!(userinfo(&t, &tok).await.status, StatusCode::UNAUTHORIZED);
    assert!(
        sign_in(&t, "web", "alice").await.contains_key("code"),
        "the password alone again"
    );
    let carol = access_for(&t, "console", "carol").await;
    let r = admin_json(&t, "/admin/factors/reset", &carol, r#"{"user_id":1}"#).await;
    assert_eq!(
        r.status,
        StatusCode::FORBIDDEN,
        "carol cannot act on the operator"
    );
}

// ---------------------------------------------------------------- external providers

const UP: &str = "https://upstream.example";

/// A fake external provider: its discovery document, keys and token endpoint, answered
/// without a network. The test plays the browser at its authorization endpoint.
struct FakeUp {
    keys: std::sync::Mutex<KeySet>,
    /// Codes issued: (nonce, PKCE challenge, sub).
    codes: std::sync::Mutex<HashMap<String, (String, String, String)>>,
    calls: std::sync::Mutex<Vec<String>>,
    clock: Arc<AtomicU64>,
    /// Sign ID tokens with another nonce than the one asked.
    wrong_nonce: std::sync::atomic::AtomicBool,
}

impl server::upstream::Upstream for FakeUp {
    fn get_json(&self, url: &str) -> Result<Value, String> {
        self.calls.lock().unwrap().push(url.to_owned());
        if url == format!("{UP}/.well-known/openid-configuration") {
            Ok(serde_json::json!({
                "issuer": UP,
                "authorization_endpoint": format!("{UP}/auth"),
                "token_endpoint": format!("{UP}/token"),
                "jwks_uri": format!("{UP}/jwks"),
            }))
        } else if url == format!("{UP}/jwks") {
            Ok(self.keys.lock().unwrap().jwks())
        } else {
            Err("not found".into())
        }
    }

    fn post_form(
        &self,
        url: &str,
        form: &[(&str, &str)],
        basic: Option<(&str, &str)>,
    ) -> Result<Value, String> {
        assert_eq!(url, format!("{UP}/token"));
        assert_eq!(
            basic,
            Some(("akwaba", "up%2Bsecret")),
            "form-encoded secret"
        );
        let f: HashMap<&str, &str> = form.iter().copied().collect();
        assert_eq!(f["grant_type"], "authorization_code");
        assert_eq!(f["redirect_uri"], format!("{ISS}/upstream/callback"));
        let (nonce, challenge, sub) = self
            .codes
            .lock()
            .unwrap()
            .remove(f["code"])
            .ok_or("invalid_grant")?;
        if server::upstream::challenge(f["code_verifier"]) != challenge {
            return Err("invalid_grant".into());
        }
        let now = self.clock.load(Ordering::SeqCst);
        let nonce = if self.wrong_nonce.load(Ordering::SeqCst) {
            "another".into()
        } else {
            nonce
        };
        let id = self
            .keys
            .lock()
            .unwrap()
            .sign_with(
                tokens::Alg::RS256,
                &serde_json::json!({"iss": UP, "sub": sub, "aud": "akwaba", "exp": now + 300,
                    "iat": now, "nonce": nonce, "email": format!("{sub}@upstream.example"),
                    "email_verified": true}),
            )
            .unwrap();
        Ok(serde_json::json!({"id_token": id, "access_token": "opaque", "token_type": "Bearer"}))
    }
}

fn fake_keys() -> KeySet {
    let mut k = KeySet::new(SignKey::generate(tokens::Alg::ES256).unwrap());
    k.add_id_token_key(SignKey::from_rsa_pkcs8(&RSA_DER).unwrap())
        .unwrap();
    k
}

fn open_social(db: &str, clock: Arc<AtomicU64>, mail: Arc<Mailbox>, up: Arc<FakeUp>) -> App {
    App::open(
        Config {
            outbox: Some(mail),
            totp_key: Some(Arc::new(server::totp::SecretKey::new(&[9u8; 32]).unwrap())),
            providers: vec![server::upstream::Provider {
                kind: server::upstream::Kind::Oidc,
                num: 50,
                name: "upstream".into(),
                label: "Upstream".into(),
                issuer: UP.into(),
                client_id: "akwaba".into(),
                client_secret: Some(zeroize::Zeroizing::new("up+secret".into())),
                scope: "openid email".into(),
            }],
            upstream: Some(up),
            ..config()
        },
        server_keys(),
        model(),
        Arc::new(move || clock.load(Ordering::SeqCst)),
        db,
    )
    .unwrap()
}

fn setup_social() -> (T, Arc<FakeUp>) {
    let mut t = setup();
    let up = Arc::new(FakeUp {
        keys: std::sync::Mutex::new(fake_keys()),
        codes: Default::default(),
        calls: Default::default(),
        clock: t.clock.clone(),
        wrong_nonce: Default::default(),
    });
    t.app = open_social(&t.db, t.clock.clone(), t.mail.clone(), up.clone());
    t.router = server::router(t.app.clone());
    (t, up)
}

/// The flow cookie the server set.
fn upstream_cookie(r: &Resp) -> String {
    r.headers
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap())
        .find(|v| v.starts_with("__Host-akwaba-upstream="))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

/// The person at the provider, as `sub`, allows the request the server sent it to:
/// the provider's answer, as the address the browser comes back to.
fn at_provider(up: &FakeUp, location: &str, sub: &str) -> String {
    assert!(location.starts_with(&format!("{UP}/auth?")), "{location}");
    let q = query(location);
    assert_eq!(q["client_id"], "akwaba");
    assert_eq!(q["response_type"], "code");
    assert_eq!(q["code_challenge_method"], "S256");
    assert_eq!(q["redirect_uri"], format!("{ISS}/upstream/callback"));
    assert_eq!(q["scope"], "openid email");
    let mut codes = up.codes.lock().unwrap();
    let code = format!("up-code-{}", codes.len() + 1);
    codes.insert(
        code.clone(),
        (q["nonce"].clone(), q["code_challenge"].clone(), sub.into()),
    );
    format!("/upstream/callback?code={code}&state={}", q["state"])
}

async fn get_cookie(t: &T, uri: &str, cookie: &str) -> Resp {
    let b = Request::get(uri).header(header::COOKIE, cookie);
    send(t, b.body(Body::empty()).unwrap()).await
}

/// Click the provider's button on a new sign-in page: the server's redirect.
async fn external_button(t: &T) -> (String, Resp) {
    let page = get(t, &authorize_uri("web", &[])).await;
    assert!(
        page.body
            .contains("value=\"upstream\">Sign in with Upstream</button>")
    );
    let id = request_id(&page.body);
    let r = post(
        t,
        "/authorize",
        &[("request", &id), ("provider", "upstream")],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    (id, r)
}

/// Sign in through the provider as `sub`: the server's answer at the callback.
async fn external_sign_in(t: &T, up: &FakeUp, sub: &str) -> Resp {
    let (_, r) = external_button(t).await;
    let back = at_provider(up, &r.location().unwrap(), sub);
    get_cookie(t, &back, &upstream_cookie(&r)).await
}

/// Link `sub` at the provider to the account of `token`, through the console's flow.
async fn link(t: &T, up: &FakeUp, token: &str, sub: &str) -> String {
    let r = admin_json(
        t,
        "/account/links/options",
        token,
        r#"{"provider":"upstream","current_password":"correct horse","return_to":"https://app.example/account"}"#,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let url = r.json()["url"].as_str().unwrap().to_owned();
    let path = url.strip_prefix(ISS).unwrap().to_owned();
    let r = get(t, &path).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    // The ticket is used once.
    assert_eq!(get(t, &path).await.status, StatusCode::BAD_REQUEST);
    let back = at_provider(up, &r.location().unwrap(), sub);
    let r = get_cookie(t, &back, &upstream_cookie(&r)).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let loc = r.location().unwrap();
    assert!(
        loc.starts_with("https://app.example/account?linked="),
        "{loc}"
    );
    query(&loc)["linked"].clone()
}

#[tokio::test]
async fn an_external_identity_signs_in_only_to_the_account_that_linked_it() {
    let (t, up) = setup_social();
    // The provider is registered in the model from the configuration.
    assert_eq!(t.app.model().providers, vec![50]);
    // Not linked: the provider's word alone opens nothing.
    let page = get(&t, &authorize_uri("web", &[])).await;
    let csp = page.headers[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap();
    assert!(
        csp.contains("form-action 'self' https://app.example https://upstream.example;"),
        "{csp}"
    );
    let r = external_sign_in(&t, &up, "ext-alice").await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.body);
    assert!(
        r.body
            .contains("This Upstream account is not linked to an account here.")
    );
    assert!(
        r.headers[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .contains("Max-Age=0")
    );

    // Linking asks for the current password; a wrong one burns the token.
    let tok = access_for(&t, "console", "alice").await;
    let r = admin_json(
        &t,
        "/account/links/options",
        &tok,
        r#"{"provider":"upstream","current_password":"wrong","return_to":"https://app.example/account"}"#,
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN);
    assert_eq!(
        bearer_get(&t, "/account/links", &tok).await.status,
        StatusCode::UNAUTHORIZED
    );
    let tok = access_for(&t, "console", "alice").await;
    // Back only to the application's own origin.
    let r = admin_json(
        &t,
        "/account/links/options",
        &tok,
        r#"{"provider":"upstream","current_password":"correct horse","return_to":"https://evil.example/"}"#,
    )
    .await;
    assert_eq!(r.status, StatusCode::BAD_REQUEST);
    assert_eq!(link(&t, &up, &tok, "ext-alice").await, "ok");
    let l = bearer_get(&t, "/account/links", &tok).await.json();
    assert_eq!(l["links"].as_array().unwrap().len(), 1);
    assert_eq!(l["links"][0]["label"], "Upstream");
    assert_eq!(l["links"][0]["email"], "ext-alice@upstream.example");
    assert_eq!(l["providers"][0]["provider"], "upstream");
    let subject = l["links"][0]["subject"].as_u64().unwrap();
    assert_eq!(
        t.app.model().links,
        vec![authz::Link {
            provider: 50,
            subject,
            user: 4
        }]
    );

    // Now the external identity signs in to that account, and that account only.
    let r = external_sign_in(&t, &up, "ext-alice").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let q = query(&r.location().unwrap());
    let tokens = exchange(&t, &q["code"]).await.json();
    let id: IdClaims = t
        .verify_keys
        .verify(tokens["id_token"].as_str().unwrap(), ISS, "web")
        .unwrap();
    assert_eq!(id.sub, "4");

    // Carol cannot take it over: an identity is linked once.
    let carol = access_for(&t, "console", "carol").await;
    assert_eq!(link(&t, &up, &carol, "ext-alice").await, "taken");
    assert_eq!(t.app.model().links.len(), 1);

    // Unlinked, it opens nothing again, and what was kept of it is erased.
    let del = Request::delete(format!("/account/links/{subject}"))
        .header(header::AUTHORIZATION, format!("Bearer {tok}"));
    let r = send(&t, del.body(Body::empty()).unwrap()).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(t.app.model().links.is_empty());
    assert!(!db_text(&t).contains("ext-alice"));
    let r = external_sign_in(&t, &up, "ext-alice").await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn the_flow_is_bound_to_its_browser_and_used_once() {
    let (t, up) = setup_social();
    let tok = access_for(&t, "console", "alice").await;
    assert_eq!(link(&t, &up, &tok, "ext-alice").await, "ok");
    let (_, r) = external_button(&t).await;
    let cookie = upstream_cookie(&r);
    let back = at_provider(&up, &r.location().unwrap(), "ext-alice");
    // Another browser (no cookie, or the cookie of another flow) cannot finish it.
    assert_eq!(get(&t, &back).await.status, StatusCode::BAD_REQUEST);
    let (_, other) = external_button(&t).await;
    // The first try spent the flow: even the right browser cannot finish it now.
    assert_eq!(
        get_cookie(&t, &back, &cookie).await.status,
        StatusCode::BAD_REQUEST
    );
    let back = at_provider(&up, &other.location().unwrap(), "ext-alice");
    assert_eq!(
        get_cookie(&t, &back, &cookie).await.status,
        StatusCode::BAD_REQUEST,
        "a cookie of another flow"
    );
    // Declined at the provider: back to the sign-in page.
    let (_, r) = external_button(&t).await;
    let state = query(&r.location().unwrap())["state"].clone();
    let r = get_cookie(
        &t,
        &format!("/upstream/callback?error=access_denied&state={state}"),
        &upstream_cookie(&r),
    )
    .await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    assert!(r.body.contains("Signing in with Upstream did not succeed."));
    // An ID token answering another request (wrong nonce) is refused.
    up.wrong_nonce.store(true, Ordering::SeqCst);
    let r = external_sign_in(&t, &up, "ext-alice").await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED);
    up.wrong_nonce.store(false, Ordering::SeqCst);
    // Expired flows are refused.
    let (_, r) = external_button(&t).await;
    let back = at_provider(&up, &r.location().unwrap(), "ext-alice");
    t.clock
        .fetch_add(server::UPSTREAM_TTL + 1, Ordering::SeqCst);
    assert_eq!(
        get_cookie(&t, &back, &upstream_cookie(&r)).await.status,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn provider_keys_rotate_and_the_second_factor_still_applies() {
    let (t, up) = setup_social();
    let tok = access_for(&t, "console", "alice").await;
    assert_eq!(link(&t, &up, &tok, "ext-alice").await, "ok");
    // The provider rotates its keys: the server fetches them again on the unknown kid.
    let mut k = KeySet::new(SignKey::generate(tokens::Alg::ES256).unwrap());
    k.add_id_token_key(SignKey::from_rsa_pkcs8(&tokens::rsa_pkcs8().unwrap()).unwrap())
        .unwrap();
    *up.keys.lock().unwrap() = k;
    let r = external_sign_in(&t, &up, "ext-alice").await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let jwks = up
        .calls
        .lock()
        .unwrap()
        .iter()
        .filter(|u| u.ends_with("/jwks"))
        .count();
    assert_eq!(jwks, 2, "fetched again after the rotation");

    // With an authenticator app, the provider is the first step only.
    let st = admin_json(
        &t,
        "/account/totp/options",
        &tok,
        r#"{"current_password":"correct horse"}"#,
    )
    .await
    .json();
    let secret = unbase32(st["secret"].as_str().unwrap());
    let r = admin_json(
        &t,
        "/account/totp",
        &tok,
        &format!(r#"{{"code":"{}"}}"#, otp_at(&secret, &t)),
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    t.clock.fetch_add(server::totp::STEP, Ordering::SeqCst);
    let (id, r) = external_button(&t).await;
    let back = at_provider(&up, &r.location().unwrap(), "ext-alice");
    let r = get_cookie(&t, &back, &upstream_cookie(&r)).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(r.body.contains("authenticator app"));
    let r = post(
        &t,
        "/authorize",
        &[("request", &id), ("otp", &otp_at(&secret, &t))],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let q = query(&r.location().unwrap());
    let tokens = exchange(&t, &q["code"]).await.json();
    let id: IdClaims = t
        .verify_keys
        .verify(tokens["id_token"].as_str().unwrap(), ISS, "web")
        .unwrap();
    assert_eq!(id.sub, "4");
    assert_eq!(
        id.amr,
        vec!["otp".to_owned(), "mfa".to_owned()],
        "no password"
    );
}

// ---------------------------------------------------------------- directories

/// A fake directory: logins and their passwords, and a switch to make it unreachable.
struct FakeDir {
    users: HashMap<&'static str, &'static str>,
    groups: Mutex<HashMap<&'static str, Vec<String>>>,
    down: std::sync::atomic::AtomicBool,
}

impl server::directory::Directory for FakeDir {
    fn name(&self) -> &str {
        "corp"
    }
    fn verify<'a>(&'a self, login: &'a str, password: &'a str) -> server::directory::Verify<'a> {
        Box::pin(async move {
            if self.down.load(Ordering::SeqCst) {
                return Err("unreachable".into());
            }
            let ok = !password.is_empty() && self.users.get(login) == Some(&password);
            Ok(ok.then(|| {
                self.groups
                    .lock()
                    .unwrap()
                    .get(login)
                    .cloned()
                    .unwrap_or_default()
            }))
        })
    }
}

fn setup_directory() -> (T, Arc<FakeDir>) {
    let mut t = setup();
    let dir = Arc::new(FakeDir {
        users: HashMap::from([("alice", "directory pass 1")]),
        groups: Default::default(),
        down: Default::default(),
    });
    let clock = t.clock.clone();
    t.app = App::open(
        Config {
            outbox: Some(t.mail.clone()),
            totp_key: Some(Arc::new(server::totp::SecretKey::new(&[9u8; 32]).unwrap())),
            directories: vec![dir.clone()],
            ..config()
        },
        server_keys(),
        model(),
        Arc::new(move || clock.load(Ordering::SeqCst)),
        &t.db,
    )
    .unwrap();
    t.router = server::router(t.app.clone());
    (t, dir)
}

#[tokio::test]
async fn a_directory_checks_the_password_of_its_accounts() {
    let (t, dir) = setup_directory();
    let cfg = get(&t, "/console/config.json").await.json();
    assert_eq!(cfg["directories"], serde_json::json!(["corp"]));
    let op = access_for(&t, "console", "operator").await;
    let set = |body: &'static str| {
        let (t, op) = (&t, op.clone());
        async move { admin_json(t, "/admin/credentials", &op, body).await }
    };
    // A password, or a known directory: not both, not neither, not another directory.
    for body in [
        r#"{"user_id":4,"login":"alice","email":null,"directory":"corp","password":"long enough password"}"#,
        r#"{"user_id":4,"login":"alice","email":null}"#,
        r#"{"user_id":4,"login":"alice","email":null,"directory":"other"}"#,
    ] {
        assert_eq!(set(body).await.status, StatusCode::BAD_REQUEST, "{body}");
    }
    let r = set(r#"{"user_id":4,"login":"alice","email":null,"directory":"corp"}"#).await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);

    // The directory's password signs in; the one set here before no longer does.
    assert_eq!(
        try_password(&t, "alice", "correct horse").await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        try_password(&t, "alice", "directory pass 1").await,
        StatusCode::SEE_OTHER
    );
    // Unreachable: the sign-in says so, and it is not counted as a failed attempt.
    dir.down.store(true, Ordering::SeqCst);
    for _ in 0..8 {
        assert_eq!(
            try_password(&t, "alice", "directory pass 1").await,
            StatusCode::SERVICE_UNAVAILABLE
        );
    }
    dir.down.store(false, Ordering::SeqCst);
    let q = sign_in_with(&t, "web", "alice", "directory pass 1").await;
    let tok = exchange(&t, &q["code"]).await.json()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();

    // The password is changed in the directory, not here.
    let r = admin_json(
        &t,
        "/account/password",
        &tok,
        r#"{"current_password":"directory pass 1","new_password":"another long password"}"#,
    )
    .await;
    assert_eq!(r.status, StatusCode::CONFLICT);
    assert!(r.body.contains("managed_by_directory"));
    // The current password asked before sensitive changes is the directory's.
    let r = admin_json(
        &t,
        "/account/totp/options",
        &tok,
        r#"{"current_password":"directory pass 1"}"#,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    dir.down.store(true, Ordering::SeqCst);
    let r = admin_json(
        &t,
        "/account/totp/options",
        &tok,
        r#"{"current_password":"directory pass 1"}"#,
    )
    .await;
    assert_eq!(r.status, StatusCode::SERVICE_UNAVAILABLE);
    dir.down.store(false, Ordering::SeqCst);
    assert_eq!(
        bearer_get(&t, "/account/totp", &tok).await.status,
        StatusCode::OK,
        "an unreachable directory burns no token"
    );
    // The account itself is the model's, unchanged.
    let stored = t.app.model();
    assert!(stored.users.contains(&ALICE));
    // Back to a password set here: the directory no longer applies.
    let r =
        set(r#"{"user_id":4,"login":"alice","email":null,"password":"a password set here"}"#).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(
        try_password(&t, "alice", "directory pass 1").await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        try_password(&t, "alice", "a password set here").await,
        StatusCode::SEE_OTHER
    );
}

/// Provisioning as Carol, administrator of organization 7 (level 5, rank 5 on `web`).
fn setup_provision() -> (T, Arc<FakeDir>) {
    use server::provision::{AccountRule, Provision, RoleRule};
    let mut t = setup();
    let dir = Arc::new(FakeDir {
        users: HashMap::from([
            ("dave", "dave directory pass"),
            ("eve", "eve directory pass"),
        ]),
        groups: Mutex::new(HashMap::from([
            (
                "dave",
                vec![
                    "CN=Staff,DC=corp".into(),
                    "cn=billing,dc=corp".into(),
                    "cn=root,dc=corp".into(),
                ],
            ),
            ("eve", vec!["cn=outsiders,dc=corp".into()]),
        ])),
        down: Default::default(),
    });
    let rule = |group: &str, scope, level| AccountRule {
        group: group.into(),
        scope,
        level,
    };
    let role = |group: &str, rank| RoleRule {
        group: group.into(),
        client: 1,
        rank,
    };
    let clock = t.clock.clone();
    t.app = App::open(
        Config {
            directories: vec![dir.clone()],
            provision: vec![Provision {
                directory: "corp".into(),
                acting_as: CAROL.id,
                accounts: vec![
                    rule("cn=staff,dc=corp", Scope::Org(7), 20),
                    // Organization 8 is not Carol's: the model refuses the invitation.
                    rule("cn=outsiders,dc=corp", Scope::Org(8), 20),
                ],
                roles: vec![
                    role("cn=billing,dc=corp", 3),
                    // Above Carol's own rank: the model refuses it.
                    role("cn=root,dc=corp", 9),
                ],
            }],
            ..config()
        },
        server_keys(),
        model(),
        Arc::new(move || clock.load(Ordering::SeqCst)),
        &t.db,
    )
    .unwrap();
    t.router = server::router(t.app.clone());
    (t, dir)
}

#[tokio::test]
async fn directory_groups_provision_through_the_model() {
    let (t, dir) = setup_provision();
    // An unknown login the directory knows, in an account group: created as Carol would.
    let q = sign_in_with(&t, "web", "dave", "dave directory pass").await;
    let m = t.app.model();
    let dave = *m.users.iter().find(|u| !model().users.contains(u)).unwrap();
    assert_eq!((dave.scope, dave.level), (Scope::Org(7), 20));
    // The role Carol may give, and not the one above her rank.
    assert!(m.app_roles.contains(&(dave.id, 1, 3)));
    assert!(!m.app_roles.contains(&(dave.id, 1, 9)));
    let tok = exchange(&t, &q["code"]).await.json()["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        bearer_get(&t, "/account/totp", &tok).await.status,
        StatusCode::OK
    );

    // Out of the billing group: the role goes at the next sign-in, the account stays.
    dir.groups
        .lock()
        .unwrap()
        .insert("dave", vec!["cn=staff,dc=corp".into()]);
    sign_in_with(&t, "web", "dave", "dave directory pass").await;
    let m = t.app.model();
    assert!(m.users.contains(&dave));
    assert!(!m.app_roles.contains(&(dave.id, 1, 3)));

    // Out of every account group: refused, signed out everywhere, not a failed attempt.
    dir.groups.lock().unwrap().insert("dave", vec![]);
    for _ in 0..8 {
        assert_eq!(
            try_password(&t, "dave", "dave directory pass").await,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        bearer_get(&t, "/account/totp", &tok).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert!(t.app.model().users.contains(&dave), "the account is kept");
    dir.groups
        .lock()
        .unwrap()
        .insert("dave", vec!["cn=staff,dc=corp".into()]);
    sign_in_with(&t, "web", "dave", "dave directory pass").await;

    // A rule asking more than Carol may do creates nothing.
    let before = t.app.model().users.len();
    assert_eq!(
        try_password(&t, "eve", "eve directory pass").await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(t.app.model().users.len(), before);
    // A wrong password creates nothing either.
    assert_eq!(
        try_password(&t, "zoe", "whatever it is").await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(t.app.model().users.len(), before);
    // Unreachable: the sign-in says so.
    dir.down.store(true, Ordering::SeqCst);
    assert_eq!(
        try_password(&t, "dave", "dave directory pass").await,
        StatusCode::SERVICE_UNAVAILABLE
    );
}

// ---------------------------------------------------------------- GitHub

/// A fake GitHub: its token endpoint (secret in the form, refusals as 200 with `error`)
/// and `GET /user`. Codes carry (PKCE challenge, account number).
#[derive(Default)]
struct FakeGh {
    codes: std::sync::Mutex<HashMap<String, (String, u64)>>,
}

impl server::upstream::Upstream for FakeGh {
    fn get_json(&self, url: &str) -> Result<Value, String> {
        Err(format!("unexpected GET {url}"))
    }

    fn post_form(
        &self,
        url: &str,
        form: &[(&str, &str)],
        basic: Option<(&str, &str)>,
    ) -> Result<Value, String> {
        assert_eq!(url, "https://github.com/login/oauth/access_token");
        assert_eq!(basic, None, "GitHub takes the secret in the form");
        let f: HashMap<&str, &str> = form.iter().copied().collect();
        assert_eq!(
            (f["client_id"], f["client_secret"]),
            ("akwaba-gh", "gh-secret")
        );
        assert_eq!(f["redirect_uri"], format!("{ISS}/upstream/callback"));
        let Some((challenge, id)) = self.codes.lock().unwrap().remove(f["code"]) else {
            return Ok(serde_json::json!({"error": "bad_verification_code"}));
        };
        if server::upstream::challenge(f["code_verifier"]) != challenge {
            return Ok(serde_json::json!({"error": "bad_verification_code"}));
        }
        Ok(
            serde_json::json!({"access_token": format!("gho_{id}"), "token_type": "bearer", "scope": ""}),
        )
    }

    fn get_json_bearer(&self, url: &str, token: &str) -> Result<Value, String> {
        assert_eq!(url, "https://api.github.com/user");
        let id: u64 = token
            .strip_prefix("gho_")
            .ok_or("bad token")?
            .parse()
            .unwrap();
        // The login may change; the number does not.
        Ok(serde_json::json!({"id": id, "login": format!("octo{id}")}))
    }
}

fn setup_github() -> (T, Arc<FakeGh>) {
    let mut t = setup();
    let gh = Arc::new(FakeGh::default());
    let clock = t.clock.clone();
    t.app = App::open(
        Config {
            providers: vec![server::upstream::Provider {
                kind: server::upstream::Kind::Github,
                num: 60,
                name: "github".into(),
                label: "GitHub".into(),
                issuer: server::upstream::GITHUB.into(),
                client_id: "akwaba-gh".into(),
                client_secret: Some(zeroize::Zeroizing::new("gh-secret".into())),
                scope: String::new(),
            }],
            upstream: Some(gh.clone()),
            ..config()
        },
        server_keys(),
        model(),
        Arc::new(move || clock.load(Ordering::SeqCst)),
        &t.db,
    )
    .unwrap();
    t.router = server::router(t.app.clone());
    (t, gh)
}

/// The person at GitHub, account `id`, allows the request: where the browser comes back.
fn at_github(gh: &FakeGh, location: &str, id: u64) -> String {
    assert!(
        location.starts_with("https://github.com/login/oauth/authorize?"),
        "{location}"
    );
    let q = query(location);
    assert_eq!(q["client_id"], "akwaba-gh");
    assert_eq!(q["code_challenge_method"], "S256");
    assert!(
        !q.contains_key("nonce") && !q.contains_key("scope"),
        "{location}"
    );
    let mut codes = gh.codes.lock().unwrap();
    let code = format!("gh-code-{}", codes.len() + 1);
    codes.insert(code.clone(), (q["code_challenge"].clone(), id));
    format!("/upstream/callback?code={code}&state={}", q["state"])
}

async fn github_sign_in(t: &T, gh: &FakeGh, id: u64, spoil: bool) -> Resp {
    let page = get(t, &authorize_uri("web", &[])).await;
    assert!(
        page.body
            .contains("value=\"github\">Sign in with GitHub</button>")
    );
    let rid = request_id(&page.body);
    let r = post(
        t,
        "/authorize",
        &[("request", &rid), ("provider", "github")],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let mut back = at_github(gh, &r.location().unwrap(), id);
    if spoil {
        back = back.replace("gh-code-", "gh-spoilt-");
    }
    get_cookie(t, &back, &upstream_cookie(&r)).await
}

#[tokio::test]
async fn a_github_account_signs_in_only_to_the_account_that_linked_it() {
    let (t, gh) = setup_github();
    assert_eq!(t.app.model().providers, vec![60]);
    let csp = get(&t, &authorize_uri("web", &[])).await.headers[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(csp.contains("https://github.com;"), "{csp}");
    // Not linked yet: nothing opens.
    let r = github_sign_in(&t, &gh, 4242, false).await;
    assert_eq!(r.status, StatusCode::UNAUTHORIZED, "{}", r.body);
    assert!(
        r.body
            .contains("This GitHub account is not linked to an account here.")
    );

    // Alice links GitHub account 4242, through the same flow as any provider.
    let tok = access_for(&t, "console", "alice").await;
    let r = admin_json(
        &t,
        "/account/links/options",
        &tok,
        r#"{"provider":"github","current_password":"correct horse","return_to":"https://app.example/account"}"#,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let path = r.json()["url"]
        .as_str()
        .unwrap()
        .strip_prefix(ISS)
        .unwrap()
        .to_owned();
    let r = get(&t, &path).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let back = at_github(&gh, &r.location().unwrap(), 4242);
    let r = get_cookie(&t, &back, &upstream_cookie(&r)).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    assert!(
        r.location().unwrap().ends_with("?linked=ok"),
        "{:?}",
        r.location()
    );
    let links = t.app.model().links;
    assert_eq!(links.len(), 1);
    assert_eq!((links[0].provider, links[0].user), (60, ALICE.id));

    // Account 4242 now signs in to Alice's account, and only to hers.
    let r = github_sign_in(&t, &gh, 4242, false).await;
    assert_eq!(r.status, StatusCode::SEE_OTHER, "{}", r.body);
    let q = query(&r.location().unwrap());
    let c = id_claims(&t, &exchange(&t, &q["code"]).await);
    assert_eq!(c.sub, ALICE.id.to_string());
    assert_eq!(
        github_sign_in(&t, &gh, 77, false).await.status,
        StatusCode::UNAUTHORIZED,
        "another GitHub account opens nothing"
    );
    // A code GitHub refuses (200 with an error) opens nothing either.
    assert_eq!(
        github_sign_in(&t, &gh, 4242, true).await.status,
        StatusCode::UNAUTHORIZED
    );
}

// ---------------------------------------------------------------- SAML

const SP: &str = "https://sp.example/metadata";
const ACS: &str = "https://sp.example/acs";

/// A self-signed certificate of the RS256 key of the tests.
fn saml_cert() -> Vec<u8> {
    use rcgen::{CertificateParams, KeyPair, PKCS_RSA_SHA256};
    let der = rustls::pki_types::PrivatePkcs8KeyDer::from(RSA_DER.clone());
    let kp = KeyPair::from_pkcs8_der_and_sign_algo(&der, &PKCS_RSA_SHA256).unwrap();
    let cert = CertificateParams::new(vec!["akwaba-test".into()])
        .unwrap()
        .self_signed(&kp)
        .unwrap();
    cert.der().to_vec()
}

fn setup_saml() -> T {
    let mut t = setup();
    let clock = t.clock.clone();
    t.app = App::open(
        Config {
            saml: Some(server::saml::Idp {
                certificate: saml_cert(),
                sps: vec![server::saml::Sp {
                    entity_id: SP.into(),
                    acs_url: ACS.into(),
                    num: 20,
                    name_id: server::saml::NameId::Persistent,
                }],
            }),
            ..config()
        },
        server_keys(),
        model(),
        Arc::new(move || clock.load(Ordering::SeqCst)),
        &t.db,
    )
    .unwrap();
    t.router = server::router(t.app.clone());
    t
}

fn authn_request(id: &str, issuer: &str, extra: &str) -> String {
    format!(
        r#"<samlp:AuthnRequest xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol" xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion" ID="{id}" Version="2.0" IssueInstant="2030-03-17T17:46:40Z" AssertionConsumerServiceURL="{ACS}"{extra}><saml:Issuer>{issuer}</saml:Issuer></samlp:AuthnRequest>"#
    )
}

/// The HTTP-Redirect binding's address for `xml`.
fn saml_redirect(xml: &str, relay: &str) -> String {
    use base64::Engine;
    let raw = miniz_oxide::deflate::compress_to_vec(xml.as_bytes(), 6);
    let b64 = base64::engine::general_purpose::STANDARD.encode(raw);
    let q: String = form_urlencoded::Serializer::new(String::new())
        .append_pair("SAMLRequest", &b64)
        .append_pair("RelayState", relay)
        .finish();
    format!("/saml/sso?{q}")
}

/// The `SAMLResponse` of the auto-posting page, decoded.
fn saml_response_of(r: &Resp) -> String {
    use base64::Engine;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    assert!(
        r.body
            .contains(&format!("<form method=\"post\" action=\"{ACS}\">")),
        "{}",
        r.body
    );
    let v = r
        .body
        .split("name=\"SAMLResponse\" value=\"")
        .nth(1)
        .unwrap();
    let v = &v[..v.find('"').unwrap()];
    String::from_utf8(base64::engine::general_purpose::STANDARD.decode(v).unwrap()).unwrap()
}

fn between<'a>(s: &'a str, a: &str, b: &str) -> &'a str {
    let i = s.find(a).unwrap() + a.len();
    &s[i..i + s[i..].find(b).unwrap()]
}

#[tokio::test]
async fn saml_sign_in_answers_a_signed_assertion_to_the_registered_provider_only() {
    use base64::Engine;
    let t = setup_saml();
    // The application is registered in the model from the configuration; organization 7
    // enables it, as for any application.
    assert!(t.app.model().apps.contains(&20));
    let op = access_for(&t, "console", "operator").await;
    let r = admin_json(
        &t,
        "/admin/actions",
        &op,
        r#"{"EnableApp":{"org":7,"client":20}}"#,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let md = get(&t, "/saml/metadata").await;
    assert_eq!(md.status, StatusCode::OK);
    assert!(
        md.body
            .contains(&format!("entityID=\"{ISS}/saml/metadata\""))
    );
    assert!(md.body.contains(&format!("Location=\"{ISS}/saml/sso\"")));

    // A request of the provider: the sign-in page, then the signed response.
    let page = get(
        &t,
        &saml_redirect(&authn_request("_req1", SP, ""), "back-to-x"),
    )
    .await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    let rid = request_id(&page.body);
    let r = post(
        &t,
        "/authorize",
        &[
            ("request", &rid),
            ("login", "alice"),
            ("password", "correct horse"),
        ],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::OK, "{}", r.body);
    let csp = r.headers[header::CONTENT_SECURITY_POLICY]
        .to_str()
        .unwrap()
        .to_owned();
    assert!(
        csp.contains("script-src 'sha256-")
            && csp.contains("form-action 'self' https://sp.example;"),
        "{csp}"
    );
    assert!(r.body.contains("name=\"RelayState\" value=\"back-to-x\""));
    let cookie = r
        .headers
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap())
        .find(|v| v.starts_with("__Host-akwaba-session="))
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let xml = saml_response_of(&r);
    assert!(xml.contains("InResponseTo=\"_req1\""));
    assert!(xml.contains(&format!("Destination=\"{ACS}\"")));
    assert!(xml.contains(&format!("<saml:Audience>{SP}</saml:Audience>")));
    assert!(xml.contains(&format!(">{}</saml:NameID>", ALICE.id)));
    assert!(xml.contains(&format!("Recipient=\"{ACS}\"")));

    // The digest is of the assertion without its signature, as sent.
    let a0 = xml.find("<saml:Assertion ").unwrap();
    let a1 = xml.find("</saml:Assertion>").unwrap() + "</saml:Assertion>".len();
    let assertion = &xml[a0..a1];
    let s0 = assertion.find("<ds:Signature ").unwrap();
    let s1 = assertion.find("</ds:Signature>").unwrap() + "</ds:Signature>".len();
    let unsigned = format!("{}{}", &assertion[..s0], &assertion[s1..]);
    let digest = base64::engine::general_purpose::STANDARD.encode(sha2_digest(&unsigned));
    assert_eq!(between(&xml, "<ds:DigestValue>", "<"), digest);
    // An independent check of the whole signature (xmlsec1, in CI).
    if let Ok(dir) = std::env::var("AKWABA_SAML_OUT") {
        std::fs::write(format!("{dir}/response.xml"), &xml).unwrap();
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            base64::engine::general_purpose::STANDARD.encode(saml_cert())
        );
        std::fs::write(format!("{dir}/cert.pem"), pem).unwrap();
    }

    // Single sign-on: the session answers the next request without a page.
    let r = get_cookie(
        &t,
        &saml_redirect(&authn_request("_req2", SP, ""), "r"),
        &cookie,
    )
    .await;
    assert!(saml_response_of(&r).contains("InResponseTo=\"_req2\""));
    // ForceAuthn: the sign-in page again.
    let r = get_cookie(
        &t,
        &saml_redirect(&authn_request("_req3", SP, " ForceAuthn=\"true\""), "r"),
        &cookie,
    )
    .await;
    assert!(r.body.contains("name=\"password\""), "{}", r.body);

    // Never to another address, never for another provider, never a DTD.
    let other = authn_request("_req4", SP, "").replace(ACS, "https://evil.example/acs");
    assert_eq!(
        get(&t, &saml_redirect(&other, "r")).await.status,
        StatusCode::BAD_REQUEST
    );
    let unknown = authn_request("_req5", "https://other.example/metadata", "");
    assert_eq!(
        get(&t, &saml_redirect(&unknown, "r")).await.status,
        StatusCode::BAD_REQUEST
    );
    let dtd = format!(
        "<!DOCTYPE x [<!ENTITY e \"y\">]>{}",
        authn_request("_req6", SP, "")
    );
    assert_eq!(
        get(&t, &saml_redirect(&dtd, "r")).await.status,
        StatusCode::BAD_REQUEST
    );

    // The model decides: Bob's organization did not enable the application.
    let page = get(&t, &saml_redirect(&authn_request("_req7", SP, ""), "r")).await;
    let rid = request_id(&page.body);
    let r = post(
        &t,
        "/authorize",
        &[
            ("request", &rid),
            ("login", "bob"),
            ("password", "correct horse"),
        ],
        None,
    )
    .await;
    assert_eq!(r.status, StatusCode::FORBIDDEN, "{}", r.body);
    assert!(!r.body.contains("SAMLResponse"));
}
