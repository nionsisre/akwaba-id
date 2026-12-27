//! Server state as a journal of events.
//!
//! Every change of state is an `Event`, applied by the single function `apply`, both
//! live and when the state is rebuilt from storage. The state after a restart is
//! therefore, by construction, the state before it: the replay runs the same code.
//! For the authorization model the journal is literally a trace of `(actor, action)`
//! steps, the object the confinement theorem of `proofs/` speaks about.
//!
//! Nothing secret is stored: codes, refresh tokens and sign-in requests are keyed by
//! their SHA-256; access and ID tokens are signed and never stored; passwords only as
//! Argon2id hashes.

use authz::{Action, User};
use oidc_core::{CodeStore, Grant};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pending {
    pub client_id: String,
    pub redirect_uri: String,
    pub state: Option<String>,
    pub nonce: Option<String>,
    /// PKCE `S256` challenge; `None` for an application allowed to leave it out.
    #[serde(default)]
    pub challenge: Option<String>,
    pub scope: String,
    pub expires_at: u64,
    pub attempts: u32,
    /// WebAuthn challenge of the page (base64url), for signing in with a passkey.
    #[serde(default)]
    pub passkey_challenge: Option<String>,
    /// The password was right; the account's authenticator app code is awaited.
    #[serde(default)]
    pub second_factor_for: Option<u64>,
    /// That first factor was an external provider.
    #[serde(default)]
    pub first_factor_external: bool,
    /// `prompt=consent`: ask even if the scopes were allowed before.
    #[serde(default)]
    pub force_consent: bool,
    /// Awaiting consent: the session (`sid`) that signed in, which alone may answer.
    #[serde(default)]
    pub consent_sid: Option<String>,
    /// A SAML request: `client_id` is then the service provider's entity ID and
    /// `redirect_uri` its Assertion Consumer Service.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saml: Option<SamlPending>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SamlPending {
    /// The `ID` of the `AuthnRequest`, answered as `InResponseTo`.
    pub request_id: String,
    pub relay_state: Option<String>,
}

/// A sign-in or linking at an external provider, under way. Keyed by the SHA-256 of
/// its `state`; the PKCE verifier stays in the browser's cookie, only its challenge here.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamPending {
    pub provider: u64,
    /// `S256` challenge of the verifier held by the browser that started.
    pub challenge: String,
    pub expires_at: u64,
    pub purpose: UpstreamPurpose,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum UpstreamPurpose {
    /// Signing in to answer the sign-in request of this key.
    SignIn { request_key: String, lang: String },
    /// Linking the identity to this account, which then goes back to `return_to`.
    Link { user_id: u64, return_to: String },
}

/// A one-time ticket that starts the linking of an external identity to `user_id`,
/// given after its current password. Keyed by its SHA-256.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkTicket {
    pub user_id: u64,
    pub provider: u64,
    pub return_to: String,
    pub expires_at: u64,
}

/// What is shown of a linked external identity to its account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubjectInfo {
    pub provider: u64,
    /// Its address, when the provider verified it.
    pub email: Option<String>,
    pub linked_at: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeMeta {
    pub nonce: Option<String>,
    pub scope: String,
    /// When the person authenticated, and the session, for the ID token.
    #[serde(default)]
    pub auth_time: Option<u64>,
    #[serde(default)]
    pub sid: Option<String>,
    #[serde(default)]
    pub amr: Vec<String>,
}

/// A registered application, as stored: its public settings and, for a confidential
/// client, only the SHA-256 of its secret. Whether it may be registered, changed or
/// retired is decided by the model (`RegisterApp`, `UpdateApp`, `RetireApp`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppRec {
    pub num: u64,
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub secret_sha256: Option<[u8; 32]>,
    /// Public JWKs of a `private_key_jwt` client, canonical form.
    #[serde(default)]
    pub jwks: Vec<serde_json::Value>,
    #[serde(default)]
    pub exchange_to: Vec<String>,
    #[serde(default)]
    pub post_logout_redirect_uris: Vec<String>,
    /// Ask the person's consent before the first sign-in (a third-party application).
    #[serde(default)]
    pub consent: bool,
    /// A confidential client that may leave out PKCE.
    #[serde(default)]
    pub pkce_optional: bool,
    /// A client with a secret that may send it in the form (`client_secret_post`).
    #[serde(default)]
    pub secret_post: bool,
    /// Algorithm of its ID tokens (`RS256`, for instance); absent: the active key's.
    #[serde(default)]
    pub id_token_alg: Option<String>,
}

/// Scopes an account allowed an application, and when.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Consent {
    pub scopes: Vec<String>,
    pub at: u64,
}

/// Key of a grant in `Mem::grants`.
pub fn grant_key(user_id: u64, client_id: &str) -> String {
    format!("{user_id} {client_id}")
}

/// A passkey (WebAuthn credential) of an account: its public key only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Passkey {
    pub user_id: u64,
    /// Public key, canonical JWK.
    pub jwk: serde_json::Value,
    pub sign_count: u32,
    /// Name given by the person, to tell their passkeys apart.
    pub name: String,
    pub created: u64,
    #[serde(default)]
    pub last_used: Option<u64>,
    /// May be synchronized across devices (a synced passkey rather than a security key).
    pub backup_eligible: bool,
}

/// A WebAuthn challenge issued by the server, used once.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Challenge {
    /// Registration: the account enrolling; sign-in: none (any passkey may answer).
    pub user_id: Option<u64>,
    pub expires_at: u64,
}

/// A browser session (single sign-on), keyed by the SHA-256 of its cookie.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    pub user_id: u64,
    /// Public identifier of the session, the `sid` claim; not the cookie secret.
    pub sid: String,
    pub auth_time: u64,
    pub expires_at: u64,
    /// How the person authenticated (RFC 8176): `pwd`, or `user` and `hwk`/`swk` for a
    /// passkey with user verification.
    #[serde(default)]
    pub amr: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Issued {
    pub ids: Vec<u64>,
    pub families: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Refresh {
    pub family: String,
    pub user_id: u64,
    pub client_id: String,
    pub token_id: u64,
    pub scope: String,
    pub expires_at: u64,
    pub used: bool,
    /// DPoP key a public client's refresh token is bound to (RFC 9449, 5).
    #[serde(default)]
    pub jkt: Option<String>,
}

/// Sign-in credentials of one account of the model.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cred {
    pub user_id: u64,
    /// Argon2id hash in PHC format.
    pub password_hash: String,
    pub email: Option<String>,
    /// The person proved they receive mail at `email`.
    #[serde(default)]
    pub email_verified: bool,
    /// The directory that checks the password (`directory::Directory`); `password_hash`
    /// is then empty, and matches nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directory: Option<String>,
}

/// An authenticator app of an account (TOTP): its secret, encrypted (see `totp`), the
/// last time step used, and the digests of its unused recovery codes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Totp {
    pub sealed: String,
    pub last_step: u64,
    pub created: u64,
    pub recovery: Vec<String>,
}

/// An authenticator app being added: its secret until the first code proves it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpEnroll {
    pub sealed: String,
    pub expires_at: u64,
}

/// What a mailed link is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Purpose {
    VerifyEmail,
    ResetPassword,
}

/// A link sent by mail, by SHA-256 of its token: single use, short-lived, bound to the
/// account and to the address it was sent to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MailToken {
    pub user_id: u64,
    pub purpose: Purpose,
    pub email: String,
    pub created: u64,
    pub expires_at: u64,
}

/// The whole mutable state of the server.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mem {
    pub model: authz::State,
    pub codes: CodeStore,
    pub code_meta: HashMap<String, CodeMeta>,
    /// What each code issued (access token ids, refresh families), revoked if the code
    /// is replayed, even after the refresh token has rotated.
    pub code_tokens: HashMap<String, Issued>,
    pub pending: HashMap<String, Pending>,
    pub refresh: HashMap<String, Refresh>,
    pub token_exp: HashMap<u64, u64>,
    /// Credentials by login; at most one login per account.
    #[serde(default)]
    pub accounts: HashMap<String, Cred>,
    /// One-time proofs already used, client assertions and DPoP proofs (SHA-256 of their
    /// key and `jti`), with the time after which they could no longer pass, so that each
    /// is accepted once, across restarts too.
    #[serde(default)]
    pub assertions: HashMap<String, u64>,
    #[serde(default)]
    pub sessions: HashMap<String, Session>,
    /// Registered applications by `client_id`.
    #[serde(default)]
    pub apps: HashMap<String, AppRec>,
    /// Passkeys by credential identifier (base64url).
    #[serde(default)]
    pub passkeys: HashMap<String, Passkey>,
    /// Outstanding WebAuthn challenges by SHA-256.
    #[serde(default)]
    pub challenges: HashMap<String, Challenge>,
    /// Consents, by `grant_key`.
    #[serde(default)]
    pub grants: HashMap<String, Consent>,
    /// Outstanding mailed links.
    #[serde(default)]
    pub mail_tokens: HashMap<String, MailToken>,
    /// Authenticator apps, by account.
    #[serde(default)]
    pub totp: HashMap<u64, Totp>,
    #[serde(default)]
    pub totp_enroll: HashMap<u64, TotpEnroll>,
    /// Sign-ins and linkings at external providers under way.
    #[serde(default)]
    pub upstream: HashMap<String, UpstreamPending>,
    #[serde(default)]
    pub link_tickets: HashMap<String, LinkTicket>,
    /// Numbers of the linked external identities (`authz::Subject`), by
    /// `upstream::identity_key`. Kept only while linked.
    #[serde(default)]
    pub subjects: HashMap<String, u64>,
    #[serde(default)]
    pub subject_info: HashMap<u64, SubjectInfo>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Event {
    /// Initial state of the authorization model (first start only).
    Seed(authz::State),
    /// Applications of the configuration, registered in the model at startup if they
    /// are not yet (configuration, like `Seed`, is the operator's own setup).
    AppsConfigured(Vec<u64>),
    /// External providers of the configuration, registered likewise.
    ProvidersConfigured(Vec<u64>),
    UpstreamNew {
        key: String,
        u: UpstreamPending,
    },
    UpstreamDrop {
        key: String,
    },
    LinkTicketNew {
        key: String,
        t: LinkTicket,
    },
    LinkTicketDrop {
        key: String,
    },
    /// A number for an external identity about to be linked (the `LinkIdentity` step
    /// follows in the same transaction).
    SubjectNew {
        key: String,
        num: u64,
        info: SubjectInfo,
    },
    /// A step of the model, recorded only after `authz::authorize` accepted it.
    Model {
        actor: User,
        act: Action,
    },
    PendingNew {
        key: String,
        p: Pending,
    },
    PendingAttempt {
        key: String,
    },
    PendingDrop {
        key: String,
    },
    CodeIssued {
        key: String,
        grant: Grant,
        meta: CodeMeta,
    },
    CodeSpent {
        key: String,
    },
    CodeTokens {
        key: String,
        issued: Issued,
    },
    RefreshNew {
        key: String,
        r: Refresh,
    },
    RefreshUsed {
        key: String,
    },
    RevokeFamily {
        family: String,
    },
    RevokeCode {
        key: String,
    },
    /// Retire one access token (rotation), keeping the refresh history.
    DropToken {
        id: u64,
    },
    TokenExp {
        id: u64,
        exp: u64,
    },
    RevokeToken {
        id: u64,
    },
    Purge {
        now: u64,
    },
    /// Set the credentials of `login`, replacing any other login of the same account.
    AccountSet {
        login: String,
        cred: Cred,
    },
    /// Revoke every token of an account (its own password change). Like every
    /// revocation, it only removes tokens from the model's state.
    SignOut {
        user_id: u64,
    },
    AssertionUsed {
        key: String,
        exp: u64,
    },
    SessionNew {
        key: String,
        s: Session,
    },
    SessionEnd {
        key: String,
    },
    /// An application registered or changed (after `RegisterApp` or `UpdateApp`, or from
    /// the configuration).
    AppSet {
        client_id: String,
        rec: AppRec,
    },
    /// An application retired (after `RetireApp`): what the server keeps for it outside
    /// the model goes too.
    AppDrop {
        client_id: String,
    },
    PasskeyAdd {
        id: String,
        p: Passkey,
    },
    /// A sign-in with the passkey: its new counter.
    PasskeyUsed {
        id: String,
        sign_count: u32,
        at: u64,
    },
    PasskeyDrop {
        id: String,
    },
    ChallengeNew {
        key: String,
        c: Challenge,
    },
    ChallengeDrop {
        key: String,
    },
    /// The account allowed these scopes to the application (added to earlier ones).
    GrantSet {
        user_id: u64,
        client_id: String,
        scopes: Vec<String>,
        at: u64,
    },
    /// A link was mailed; an earlier one of the same account and purpose stops working.
    MailTokenNew {
        key: String,
        t: MailToken,
    },
    MailTokenDrop {
        key: String,
    },
    /// The password was right for this request; its second factor is awaited.
    PendingSecondFactor {
        key: String,
        user_id: u64,
        /// The first factor was an external provider, not the password.
        #[serde(default)]
        external: bool,
    },
    TotpEnrollNew {
        user_id: u64,
        e: TotpEnroll,
    },
    /// The app is added (the enrollment ends).
    TotpSet {
        user_id: u64,
        t: Totp,
    },
    /// A code of this step signed in: no code of this step or before is accepted again.
    TotpUsed {
        user_id: u64,
        step: u64,
    },
    /// A recovery code was used up.
    TotpRecoveryUsed {
        user_id: u64,
        digest: String,
    },
    TotpDrop {
        user_id: u64,
    },
    /// The account proved it receives mail at `email` (ignored if the address changed).
    EmailVerified {
        user_id: u64,
        email: String,
    },
    /// The account withdrew its consent: the application's refresh tokens go too.
    GrantDrop {
        user_id: u64,
        client_id: String,
    },
}

/// How long a spent code is remembered after its expiry, to detect late replays.
pub const SPENT_CODE_MEMORY: u64 = 3600;

pub fn apply(m: &mut Mem, ev: &Event) {
    match ev {
        Event::Seed(s) => m.model = s.clone(),
        Event::AppsConfigured(cs) => {
            for c in cs {
                if !m.model.apps.contains(c) {
                    m.model.apps.insert(0, *c);
                }
            }
        }
        Event::ProvidersConfigured(ps) => {
            for p in ps {
                if !m.model.providers.contains(p) {
                    m.model.providers.insert(0, *p);
                }
            }
        }
        Event::UpstreamNew { key, u } => {
            m.upstream.insert(key.clone(), u.clone());
        }
        Event::UpstreamDrop { key } => {
            m.upstream.remove(key);
        }
        Event::LinkTicketNew { key, t } => {
            m.link_tickets.insert(key.clone(), t.clone());
        }
        Event::LinkTicketDrop { key } => {
            m.link_tickets.remove(key);
        }
        Event::SubjectNew { key, num, info } => {
            m.subjects.insert(key.clone(), *num);
            m.subject_info.insert(*num, info.clone());
        }
        Event::Model { actor, act } => {
            m.model = authz::step(&m.model, actor, act);
            // An identity no longer linked (unlinked, provider retired, account deleted)
            // leaves nothing behind.
            if !m.subjects.is_empty() {
                let links = &m.model.links;
                m.subjects
                    .retain(|_, n| links.iter().any(|l| l.subject == *n));
                m.subject_info
                    .retain(|n, _| links.iter().any(|l| l.subject == *n));
            }
            // The model removed the account's tokens; its refresh tokens go with them.
            if let Action::DeleteUser { target } | Action::RevokeTokens { target } = act {
                m.refresh.retain(|_, r| r.user_id != *target);
                m.sessions.retain(|_, s| s.user_id != *target);
            }
            // A deleted account keeps no way to sign in: no password, no passkey.
            if let Action::DeleteUser { target } = act {
                m.accounts.retain(|_, c| c.user_id != *target);
                m.link_tickets.retain(|_, t| t.user_id != *target);
                m.upstream.retain(|_, u| {
                    !matches!(&u.purpose, UpstreamPurpose::Link { user_id, .. } if user_id == target)
                });
                m.passkeys.retain(|_, p| p.user_id != *target);
                let prefix = format!("{target} ");
                m.grants.retain(|k, _| !k.starts_with(&prefix));
                m.mail_tokens.retain(|_, t| t.user_id != *target);
                m.totp.remove(target);
                m.totp_enroll.remove(target);
            }
        }
        Event::PendingNew { key, p } => {
            m.pending.insert(key.clone(), p.clone());
        }
        Event::PendingAttempt { key } => {
            if let Some(p) = m.pending.get_mut(key) {
                p.attempts += 1;
            }
        }
        Event::PendingDrop { key } => {
            m.pending.remove(key);
        }
        Event::CodeIssued { key, grant, meta } => {
            m.codes.insert(key.clone(), grant.clone());
            m.code_meta.insert(key.clone(), meta.clone());
        }
        Event::CodeSpent { key } => {
            m.codes.spend(key);
            m.code_meta.remove(key);
        }
        Event::CodeTokens { key, issued } => {
            m.code_tokens.insert(key.clone(), issued.clone());
        }
        Event::RefreshNew { key, r } => {
            m.refresh.insert(key.clone(), r.clone());
        }
        Event::RefreshUsed { key } => {
            if let Some(r) = m.refresh.get_mut(key) {
                r.used = true;
            }
        }
        Event::RevokeFamily { family } => revoke_family(m, family),
        Event::RevokeCode { key } => {
            let issued = m.code_tokens.remove(key).unwrap_or_default();
            for f in &issued.families {
                revoke_family(m, f);
            }
            revoke_ids(m, &issued.ids);
        }
        Event::DropToken { id } => {
            m.model.tokens.retain(|t| t.id != *id);
            m.token_exp.remove(id);
        }
        Event::TokenExp { id, exp } => {
            m.token_exp.insert(*id, *exp);
        }
        Event::RevokeToken { id } => revoke_ids(m, &[*id]),
        Event::Purge { now } => purge(m, *now),
        Event::AccountSet { login, cred } => {
            m.accounts
                .retain(|l, c| c.user_id != cred.user_id || l == login);
            // Links mailed to another address than the account's now stop working.
            m.mail_tokens.retain(|_, t| {
                t.user_id != cred.user_id || cred.email.as_deref() == Some(t.email.as_str())
            });
            m.accounts.insert(login.clone(), cred.clone());
        }
        Event::AssertionUsed { key, exp } => {
            m.assertions.insert(key.clone(), *exp);
        }
        Event::SessionNew { key, s } => {
            m.sessions.insert(key.clone(), s.clone());
        }
        Event::SessionEnd { key } => {
            m.sessions.remove(key);
        }
        Event::AppSet { client_id, rec } => {
            m.apps.insert(client_id.clone(), rec.clone());
        }
        Event::PasskeyAdd { id, p } => {
            m.passkeys.insert(id.clone(), p.clone());
        }
        Event::PasskeyUsed { id, sign_count, at } => {
            if let Some(p) = m.passkeys.get_mut(id) {
                p.sign_count = *sign_count;
                p.last_used = Some(*at);
            }
        }
        Event::PasskeyDrop { id } => {
            m.passkeys.remove(id);
        }
        Event::ChallengeNew { key, c } => {
            m.challenges.insert(key.clone(), c.clone());
        }
        Event::ChallengeDrop { key } => {
            m.challenges.remove(key);
        }
        Event::GrantSet {
            user_id,
            client_id,
            scopes,
            at,
        } => {
            let g = m
                .grants
                .entry(grant_key(*user_id, client_id))
                .or_insert(Consent {
                    scopes: Vec::new(),
                    at: *at,
                });
            for s in scopes {
                if !g.scopes.contains(s) {
                    g.scopes.push(s.clone());
                }
            }
            g.scopes.sort();
            g.at = *at;
        }
        Event::MailTokenNew { key, t } => {
            m.mail_tokens
                .retain(|_, o| o.user_id != t.user_id || o.purpose != t.purpose);
            m.mail_tokens.insert(key.clone(), t.clone());
        }
        Event::MailTokenDrop { key } => {
            m.mail_tokens.remove(key);
        }
        Event::PendingSecondFactor {
            key,
            user_id,
            external,
        } => {
            if let Some(p) = m.pending.get_mut(key) {
                p.second_factor_for = Some(*user_id);
                p.first_factor_external = *external;
            }
        }
        Event::TotpEnrollNew { user_id, e } => {
            m.totp_enroll.insert(*user_id, e.clone());
        }
        Event::TotpSet { user_id, t } => {
            m.totp_enroll.remove(user_id);
            m.totp.insert(*user_id, t.clone());
        }
        Event::TotpUsed { user_id, step } => {
            if let Some(t) = m.totp.get_mut(user_id) {
                t.last_step = t.last_step.max(*step);
            }
        }
        Event::TotpRecoveryUsed { user_id, digest } => {
            if let Some(t) = m.totp.get_mut(user_id) {
                t.recovery.retain(|d| d != digest);
            }
        }
        Event::TotpDrop { user_id } => {
            m.totp.remove(user_id);
            m.totp_enroll.remove(user_id);
        }
        Event::EmailVerified { user_id, email } => {
            for c in m.accounts.values_mut() {
                if c.user_id == *user_id && c.email.as_deref() == Some(email.as_str()) {
                    c.email_verified = true;
                }
            }
        }
        Event::GrantDrop { user_id, client_id } => {
            m.grants.remove(&grant_key(*user_id, client_id));
            m.refresh
                .retain(|_, r| r.user_id != *user_id || r.client_id != *client_id);
        }
        Event::AppDrop { client_id } => {
            m.apps.remove(client_id);
            m.refresh.retain(|_, r| r.client_id != *client_id);
            m.pending.retain(|_, p| p.client_id != *client_id);
            let suffix = format!(" {client_id}");
            m.grants.retain(|k, _| !k.ends_with(&suffix));
            for a in m.apps.values_mut() {
                a.exchange_to.retain(|t| t != client_id);
            }
        }
        Event::SignOut { user_id } => {
            let ids: Vec<u64> = m
                .model
                .tokens
                .iter()
                .filter(|t| t.user == *user_id)
                .map(|t| t.id)
                .collect();
            revoke_ids(m, &ids);
            m.refresh.retain(|_, r| r.user_id != *user_id);
            m.sessions.retain(|_, s| s.user_id != *user_id);
        }
    }
}

fn revoke_ids(m: &mut Mem, ids: &[u64]) {
    m.model.tokens.retain(|t| !ids.contains(&t.id));
    m.refresh.retain(|_, r| !ids.contains(&r.token_id));
    for t in ids {
        m.token_exp.remove(t);
    }
}

fn revoke_family(m: &mut Mem, family: &str) {
    let ids: Vec<u64> = m
        .refresh
        .values()
        .filter(|r| r.family == family)
        .map(|r| r.token_id)
        .collect();
    m.refresh.retain(|_, r| r.family != family);
    revoke_ids(m, &ids);
}

fn purge(m: &mut Mem, now: u64) {
    m.codes.purge(now, SPENT_CODE_MEMORY);
    m.pending.retain(|_, x| x.expires_at > now);
    m.sessions.retain(|_, s| s.expires_at > now);
    m.challenges.retain(|_, c| c.expires_at > now);
    m.mail_tokens.retain(|_, t| t.expires_at > now);
    m.totp_enroll.retain(|_, e| e.expires_at > now);
    m.upstream.retain(|_, u| u.expires_at > now);
    m.link_tickets.retain(|_, t| t.expires_at > now);
    // Kept past the expiry by the tolerated skew, while the assertion could still pass.
    m.assertions
        .retain(|_, exp| *exp + tokens::ASSERTION_SKEW > now);
    m.refresh.retain(|_, r| r.expires_at > now);
    let expired: Vec<u64> = m
        .token_exp
        .iter()
        .filter(|(_, e)| **e <= now)
        .map(|(t, _)| *t)
        .collect();
    for t in &expired {
        m.token_exp.remove(t);
    }
    m.model.tokens.retain(|t| !expired.contains(&t.id));
    // Keep what a code issued while any of it is alive.
    let live: Vec<u64> = m.model.tokens.iter().map(|t| t.id).collect();
    let fams: Vec<&str> = m.refresh.values().map(|r| r.family.as_str()).collect();
    m.code_tokens.retain(|_, i| {
        i.ids.iter().any(|t| live.contains(t))
            || i.families.iter().any(|f| fams.contains(&f.as_str()))
    });
}
