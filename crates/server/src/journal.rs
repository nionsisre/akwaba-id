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
    pub challenge: String,
    pub scope: String,
    pub expires_at: u64,
    pub attempts: u32,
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
}

/// A browser session (single sign-on), keyed by the SHA-256 of its cookie.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    pub user_id: u64,
    /// Public identifier of the session, the `sid` claim; not the cookie secret.
    pub sid: String,
    pub auth_time: u64,
    pub expires_at: u64,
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
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Event {
    /// Initial state of the authorization model (first start only).
    Seed(authz::State),
    /// Applications of the configuration, registered in the model at startup if they
    /// are not yet (configuration, like `Seed`, is the operator's own setup).
    AppsConfigured(Vec<u64>),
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
        Event::Model { actor, act } => {
            m.model = authz::step(&m.model, actor, act);
            // The model removed the account's tokens; its refresh tokens go with them.
            if let Action::DeleteUser { target } | Action::RevokeTokens { target } = act {
                m.refresh.retain(|_, r| r.user_id != *target);
                m.sessions.retain(|_, s| s.user_id != *target);
            }
            // A deleted account keeps no way to sign in.
            if let Action::DeleteUser { target } = act {
                m.accounts.retain(|_, c| c.user_id != *target);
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
        Event::AppDrop { client_id } => {
            m.apps.remove(client_id);
            m.refresh.retain(|_, r| r.client_id != *client_id);
            m.pending.retain(|_, p| p.client_id != *client_id);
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
