//! Authorization model of a multi-tenant OpenID Connect provider.
//!
//! This crate is a line by line port of `proofs/Authz/Model.lean`. The Lean model
//! carries the proofs (confinement to one organization, no privilege escalation,
//! complete deletion, sound tokens); this code is what runs. Both must take the same
//! decision on the same state and request: the tests below replay
//! `proofs/Authz/Examples.lean`, and differential tests against the compiled Lean
//! model will follow.
//!
//! Conventions, as in the model: smaller account level is more powerful; larger
//! application rank is more powerful; lists are prepended to, like Lean's `::`.

#![forbid(unsafe_code)]

pub type OrgId = u64;
pub type UserId = u64;
pub type ClientId = u64;
pub type ProviderId = u64;
/// A subject at an external provider. The server numbers each `(provider, sub)` it sees.
pub type Subject = u64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Scope {
    Central,
    Org(OrgId),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Perm {
    ManageUsers,
    ManageOrgApps,
    ManageAppRoles,
    ManageApps,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct User {
    pub id: UserId,
    pub scope: Scope,
    pub level: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Token {
    pub id: u64,
    pub user: UserId,
    pub client: ClientId,
    pub ranks: Vec<u64>,
}

/// External identity `(provider, subject)` linked to account `user`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Link {
    pub provider: ProviderId,
    pub subject: Subject,
    pub user: UserId,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct State {
    pub users: Vec<User>,
    /// `(o, c)`: application `c` is enabled for organization `o`.
    pub org_apps: Vec<(OrgId, ClientId)>,
    /// `(u, c, r)`: account `u` holds rank `r` on application `c`.
    pub app_roles: Vec<(UserId, ClientId, u64)>,
    pub tokens: Vec<Token>,
    /// Registered applications.
    #[cfg_attr(feature = "serde", serde(default))]
    pub apps: Vec<ClientId>,
    /// Registered external identity providers.
    #[cfg_attr(feature = "serde", serde(default))]
    pub providers: Vec<ProviderId>,
    /// Linked external identities.
    #[cfg_attr(feature = "serde", serde(default))]
    pub links: Vec<Link>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum Action {
    Invite {
        id: UserId,
        scope: Scope,
        level: u64,
    },
    EnableApp {
        org: OrgId,
        client: ClientId,
    },
    DisableApp {
        org: OrgId,
        client: ClientId,
    },
    GrantRole {
        target: UserId,
        client: ClientId,
        rank: u64,
    },
    RevokeRole {
        target: UserId,
        client: ClientId,
        rank: u64,
    },
    DeleteUser {
        target: UserId,
    },
    RevokeTokens {
        target: UserId,
    },
    Login {
        client: ClientId,
        token_id: u64,
    },
    RegisterApp {
        client: ClientId,
    },
    RetireApp {
        client: ClientId,
    },
    /// Change a registered application's settings, which live outside the model.
    UpdateApp {
        client: ClientId,
    },
    RegisterProvider {
        provider: ProviderId,
    },
    /// Retire a provider: its links go with it.
    RetireProvider {
        provider: ProviderId,
    },
    /// Link `(provider, subject)` to account `target`. The proof that the person controls
    /// the external identity (a verified ID token) is the server's, outside the model.
    LinkIdentity {
        provider: ProviderId,
        subject: Subject,
        target: UserId,
    },
    UnlinkIdentity {
        provider: ProviderId,
        subject: Subject,
        target: UserId,
    },
    /// The acting account signs in to `client` through its linked identity.
    ExternalLogin {
        provider: ProviderId,
        subject: Subject,
        client: ClientId,
        token_id: u64,
    },
}

/// Which account levels hold which permission. Every proved property holds for every policy.
pub trait Policy {
    fn allows(&self, level: u64, perm: Perm) -> bool;
}

impl<F: Fn(u64, Perm) -> bool> Policy for F {
    fn allows(&self, level: u64, perm: Perm) -> bool {
        self(level, perm)
    }
}

pub fn required(act: &Action) -> Option<Perm> {
    match act {
        Action::Invite { .. } | Action::DeleteUser { .. } | Action::RevokeTokens { .. } => {
            Some(Perm::ManageUsers)
        }
        Action::EnableApp { .. } | Action::DisableApp { .. } => Some(Perm::ManageOrgApps),
        Action::GrantRole { .. } | Action::RevokeRole { .. } => Some(Perm::ManageAppRoles),
        Action::Login { .. }
        | Action::LinkIdentity { .. }
        | Action::UnlinkIdentity { .. }
        | Action::ExternalLogin { .. } => None,
        Action::RegisterApp { .. }
        | Action::RetireApp { .. }
        | Action::UpdateApp { .. }
        | Action::RegisterProvider { .. }
        | Action::RetireProvider { .. } => Some(Perm::ManageApps),
    }
}

fn is_central(a: &User) -> bool {
    matches!(a.scope, Scope::Central)
}

/// `a` may act on something that lives in scope `sc`.
fn covers(a: &User, sc: Scope) -> bool {
    match a.scope {
        Scope::Central => true,
        Scope::Org(o) => sc == Scope::Org(o),
    }
}

fn registered(s: &State, c: ClientId) -> bool {
    s.apps.contains(&c)
}

fn enabled(s: &State, o: OrgId, c: ClientId) -> bool {
    s.org_apps.contains(&(o, c))
}

fn client_ok(s: &State, v: &User, c: ClientId) -> bool {
    match v.scope {
        Scope::Central => true,
        Scope::Org(o) => enabled(s, o, c),
    }
}

/// Highest rank held by account `uid` on application `c` (0 if none).
pub fn max_rank(s: &State, uid: UserId, c: ClientId) -> u64 {
    s.app_roles
        .iter()
        .filter(|r| r.0 == uid && r.1 == c)
        .map(|r| r.2)
        .fold(0, u64::max)
}

/// Every account carrying identifier `t` is covered by `a` and not more powerful than `a`.
fn manages_all(s: &State, a: &User, t: UserId) -> bool {
    s.users
        .iter()
        .all(|v| v.id != t || (covers(a, v.scope) && a.level <= v.level))
}

fn provider_ok(s: &State, p: ProviderId) -> bool {
    s.providers.contains(&p)
}

/// Some account carries `(p, sub)`.
fn linked(s: &State, p: ProviderId, sub: Subject) -> bool {
    s.links.iter().any(|l| l.provider == p && l.subject == sub)
}

/// `a` may act on the external identities of account `t`: itself, or an account it
/// manages when it manages users.
fn may_link(p: &impl Policy, s: &State, a: &User, t: UserId) -> bool {
    t == a.id || (p.allows(a.level, Perm::ManageUsers) && manages_all(s, a, t))
}

/// The acting account is a real, consistent account.
fn present(s: &State, a: &User) -> bool {
    s.users.contains(a) && s.users.iter().all(|v| v.id != a.id || v == a)
}

fn exists(s: &State, t: UserId) -> bool {
    s.users.iter().any(|v| v.id == t)
}

/// Role ranks put in a token issued to account `u` for application `c`.
pub fn claims(s: &State, u: &User, c: ClientId) -> Vec<u64> {
    if client_ok(s, u, c) {
        s.app_roles
            .iter()
            .filter(|x| x.0 == u.id && x.1 == c)
            .map(|x| x.2)
            .collect()
    } else {
        Vec::new()
    }
}

/// The authorization decision. Default deny: anything not matched is refused.
pub fn authorize(p: &impl Policy, s: &State, a: &User, act: &Action) -> bool {
    match *act {
        Action::Invite { id, scope, level } => {
            p.allows(a.level, Perm::ManageUsers)
                && covers(a, scope)
                && a.level <= level
                && s.users.iter().all(|v| v.id != id)
        }
        Action::EnableApp { org, client } => {
            p.allows(a.level, Perm::ManageOrgApps)
                && covers(a, Scope::Org(org))
                && registered(s, client)
        }
        Action::DisableApp { org, .. } => {
            p.allows(a.level, Perm::ManageOrgApps) && covers(a, Scope::Org(org))
        }
        Action::GrantRole {
            target,
            client,
            rank,
        } => {
            p.allows(a.level, Perm::ManageAppRoles)
                && exists(s, target)
                && manages_all(s, a, target)
                && s.users
                    .iter()
                    .all(|v| v.id != target || client_ok(s, v, client))
                && (is_central(a) || rank <= max_rank(s, a.id, client))
        }
        Action::RevokeRole {
            target,
            client,
            rank,
        } => {
            p.allows(a.level, Perm::ManageAppRoles)
                && exists(s, target)
                && manages_all(s, a, target)
                && (is_central(a) || rank <= max_rank(s, a.id, client))
        }
        Action::DeleteUser { target } => {
            p.allows(a.level, Perm::ManageUsers)
                && exists(s, target)
                && manages_all(s, a, target)
                && target != a.id
        }
        Action::RevokeTokens { target } => {
            p.allows(a.level, Perm::ManageUsers) && exists(s, target) && manages_all(s, a, target)
        }
        Action::Login { client, token_id } => {
            s.users.contains(a)
                && s.users.iter().all(|v| v.id != a.id || v == a)
                && client_ok(s, a, client)
                && s.tokens.iter().all(|k| k.id != token_id)
                && registered(s, client)
        }
        Action::RegisterApp { client } => {
            p.allows(a.level, Perm::ManageApps) && is_central(a) && !registered(s, client)
        }
        Action::RetireApp { client } | Action::UpdateApp { client } => {
            p.allows(a.level, Perm::ManageApps) && is_central(a) && registered(s, client)
        }
        Action::RegisterProvider { provider } => {
            p.allows(a.level, Perm::ManageApps) && is_central(a) && !provider_ok(s, provider)
        }
        Action::RetireProvider { provider } => {
            p.allows(a.level, Perm::ManageApps) && is_central(a) && provider_ok(s, provider)
        }
        Action::LinkIdentity {
            provider,
            subject,
            target,
        } => {
            present(s, a)
                && provider_ok(s, provider)
                && !linked(s, provider, subject)
                && exists(s, target)
                && may_link(p, s, a, target)
        }
        Action::UnlinkIdentity {
            provider,
            subject,
            target,
        } => {
            present(s, a)
                && s.links.contains(&Link {
                    provider,
                    subject,
                    user: target,
                })
                && may_link(p, s, a, target)
        }
        Action::ExternalLogin {
            provider,
            subject,
            client,
            token_id,
        } => {
            s.users.contains(a)
                && s.users.iter().all(|v| v.id != a.id || v == a)
                && client_ok(s, a, client)
                && s.tokens.iter().all(|k| k.id != token_id)
                && registered(s, client)
                && provider_ok(s, provider)
                && s.links.contains(&Link {
                    provider,
                    subject,
                    user: a.id,
                })
        }
    }
}

/// Effect of an authorized action. Callers must check `authorize` first.
pub fn step(s: &State, a: &User, act: &Action) -> State {
    let mut n = s.clone();
    match *act {
        Action::Invite { id, scope, level } => n.users.insert(0, User { id, scope, level }),
        Action::EnableApp { org, client } => n.org_apps.insert(0, (org, client)),
        Action::DisableApp { org, client } => n.org_apps.retain(|p| *p != (org, client)),
        Action::GrantRole {
            target,
            client,
            rank,
        } => n.app_roles.insert(0, (target, client, rank)),
        Action::RevokeRole {
            target,
            client,
            rank,
        } => n.app_roles.retain(|x| *x != (target, client, rank)),
        Action::DeleteUser { target } => {
            n.users.retain(|v| v.id != target);
            n.app_roles.retain(|x| x.0 != target);
            n.tokens.retain(|k| k.user != target);
            n.links.retain(|l| l.user != target);
        }
        Action::RevokeTokens { target } => n.tokens.retain(|k| k.user != target),
        Action::Login { client, token_id } => n.tokens.insert(
            0,
            Token {
                id: token_id,
                user: a.id,
                client,
                ranks: claims(s, a, client),
            },
        ),
        Action::RegisterApp { client } => n.apps.insert(0, client),
        Action::RetireApp { client } => {
            n.apps.retain(|x| *x != client);
            n.org_apps.retain(|p| p.1 != client);
            n.app_roles.retain(|x| x.1 != client);
            n.tokens.retain(|k| k.client != client);
        }
        Action::UpdateApp { .. } => {}
        Action::RegisterProvider { provider } => n.providers.insert(0, provider),
        Action::RetireProvider { provider } => {
            n.providers.retain(|x| *x != provider);
            n.links.retain(|l| l.provider != provider);
        }
        Action::LinkIdentity {
            provider,
            subject,
            target,
        } => n.links.insert(
            0,
            Link {
                provider,
                subject,
                user: target,
            },
        ),
        Action::UnlinkIdentity {
            provider,
            subject,
            target,
        } => {
            let k = Link {
                provider,
                subject,
                user: target,
            };
            n.links.retain(|l| *l != k)
        }
        Action::ExternalLogin {
            client, token_id, ..
        } => n.tokens.insert(
            0,
            Token {
                id: token_id,
                user: a.id,
                client,
                ranks: claims(s, a, client),
            },
        ),
    }
    n
}

/// Run a trace of requests; stop at the first refusal.
pub fn run(p: &impl Policy, s: &State, trace: &[(User, Action)]) -> Option<State> {
    let mut cur = s.clone();
    for (a, act) in trace {
        if !authorize(p, &cur, a, act) {
            return None;
        }
        cur = step(&cur, a, act);
    }
    Some(cur)
}

#[cfg(test)]
mod tests {
    //! The scenario of `proofs/Authz/Examples.lean`, same expected decisions.
    use super::*;
    use Action::*;

    fn policy(lvl: u64, p: Perm) -> bool {
        match p {
            Perm::ManageUsers | Perm::ManageAppRoles => lvl <= 10,
            Perm::ManageOrgApps | Perm::ManageApps => lvl <= 1,
        }
    }

    const OPERATOR: User = User {
        id: 1,
        scope: Scope::Central,
        level: 1,
    };
    const ORG_ADMIN: User = User {
        id: 2,
        scope: Scope::Org(7),
        level: 10,
    };
    const OTHER_EMP: User = User {
        id: 3,
        scope: Scope::Org(8),
        level: 20,
    };
    const EMPLOYEE: User = User {
        id: 4,
        scope: Scope::Org(7),
        level: 20,
    };

    fn s0() -> State {
        State {
            users: vec![OPERATOR, ORG_ADMIN, OTHER_EMP, EMPLOYEE],
            org_apps: vec![(7, 100), (8, 100)],
            app_roles: vec![(2, 100, 3), (4, 100, 1), (3, 100, 2)],
            tokens: vec![],
            apps: vec![100, 101],
            providers: vec![],
            links: vec![],
        }
    }

    #[test]
    fn application_registry() {
        // An organization administrator registers or retires an application: refused.
        assert!(!ok(&ORG_ADMIN, RegisterApp { client: 102 }));
        assert!(!ok(&ORG_ADMIN, RetireApp { client: 100 }));
        assert!(!ok(&ORG_ADMIN, UpdateApp { client: 100 }));
        assert!(ok(&OPERATOR, UpdateApp { client: 100 }));
        assert!(!ok(&OPERATOR, UpdateApp { client: 102 }));
        // Enabling an unregistered application, registering twice: refused.
        assert!(!ok(
            &OPERATOR,
            EnableApp {
                org: 7,
                client: 102
            }
        ));
        assert!(!ok(&OPERATOR, RegisterApp { client: 100 }));
        assert!(ok(&OPERATOR, RegisterApp { client: 102 }));
        // Retiring after a sign-in leaves nothing of the application.
        let s1 = step(
            &s0(),
            &EMPLOYEE,
            &Login {
                client: 100,
                token_id: 1,
            },
        );
        let s2 = step(&s1, &OPERATOR, &RetireApp { client: 100 });
        assert!(s2.tokens.is_empty() && s2.org_apps.is_empty() && s2.app_roles.is_empty());
        assert_eq!(s2.apps, vec![101]);
        assert!(!authorize(
            &policy,
            &s2,
            &EMPLOYEE,
            &Login {
                client: 100,
                token_id: 2
            }
        ));
    }

    fn ok(a: &User, act: Action) -> bool {
        authorize(&policy, &s0(), a, &act)
    }

    #[test]
    fn attacks_are_refused() {
        assert!(!ok(
            &ORG_ADMIN,
            GrantRole {
                target: 3,
                client: 100,
                rank: 1
            }
        ));
        assert!(!ok(
            &ORG_ADMIN,
            RevokeRole {
                target: 3,
                client: 100,
                rank: 2
            }
        ));
        assert!(!ok(
            &ORG_ADMIN,
            GrantRole {
                target: 4,
                client: 100,
                rank: 4
            }
        ));
        assert!(!ok(
            &ORG_ADMIN,
            GrantRole {
                target: 4,
                client: 101,
                rank: 1
            }
        ));
        assert!(!ok(
            &ORG_ADMIN,
            EnableApp {
                org: 7,
                client: 101
            }
        ));
        assert!(!ok(
            &ORG_ADMIN,
            EnableApp {
                org: 8,
                client: 101
            }
        ));
        assert!(!ok(
            &ORG_ADMIN,
            Invite {
                id: 9,
                scope: Scope::Central,
                level: 1
            }
        ));
        assert!(!ok(
            &ORG_ADMIN,
            Invite {
                id: 9,
                scope: Scope::Org(8),
                level: 20
            }
        ));
        assert!(!ok(
            &ORG_ADMIN,
            Invite {
                id: 9,
                scope: Scope::Org(7),
                level: 5
            }
        ));
        assert!(!ok(
            &ORG_ADMIN,
            Invite {
                id: 1,
                scope: Scope::Org(7),
                level: 20
            }
        ));
        assert!(!ok(
            &ORG_ADMIN,
            RevokeRole {
                target: 1,
                client: 100,
                rank: 1
            }
        ));
        assert!(!ok(
            &EMPLOYEE,
            GrantRole {
                target: 4,
                client: 100,
                rank: 3
            }
        ));
        assert!(!ok(
            &OPERATOR,
            GrantRole {
                target: 42,
                client: 100,
                rank: 1
            }
        ));
        assert!(!ok(&ORG_ADMIN, DeleteUser { target: 3 }));
        assert!(!ok(&ORG_ADMIN, DeleteUser { target: 1 }));
        assert!(!ok(&ORG_ADMIN, RevokeTokens { target: 3 }));
        let impostor = User {
            id: 3,
            scope: Scope::Org(7),
            level: 1,
        };
        assert!(!ok(
            &impostor,
            Login {
                client: 100,
                token_id: 1
            }
        ));
        assert!(!ok(
            &EMPLOYEE,
            Login {
                client: 101,
                token_id: 1
            }
        ));
    }

    #[test]
    fn legitimate_requests_are_accepted() {
        assert!(ok(
            &ORG_ADMIN,
            Invite {
                id: 9,
                scope: Scope::Org(7),
                level: 20
            }
        ));
        assert!(ok(
            &ORG_ADMIN,
            GrantRole {
                target: 4,
                client: 100,
                rank: 2
            }
        ));
        assert!(ok(
            &ORG_ADMIN,
            RevokeRole {
                target: 4,
                client: 100,
                rank: 1
            }
        ));
        assert!(ok(
            &OPERATOR,
            EnableApp {
                org: 8,
                client: 101
            }
        ));
        assert!(ok(
            &OPERATOR,
            GrantRole {
                target: 3,
                client: 100,
                rank: 3
            }
        ));
        assert!(ok(&ORG_ADMIN, DeleteUser { target: 4 }));
        assert!(ok(
            &EMPLOYEE,
            Login {
                client: 100,
                token_id: 1
            }
        ));
    }

    #[test]
    fn traces() {
        let colleague = User {
            id: 9,
            scope: Scope::Org(7),
            level: 10,
        };
        let bad = [
            (
                ORG_ADMIN,
                Invite {
                    id: 9,
                    scope: Scope::Org(7),
                    level: 10,
                },
            ),
            (
                colleague,
                GrantRole {
                    target: 3,
                    client: 100,
                    rank: 1,
                },
            ),
        ];
        assert!(run(&policy, &s0(), &bad).is_none());
        let good = [
            (
                ORG_ADMIN,
                Invite {
                    id: 9,
                    scope: Scope::Org(7),
                    level: 20,
                },
            ),
            (
                ORG_ADMIN,
                GrantRole {
                    target: 9,
                    client: 100,
                    rank: 1,
                },
            ),
            (
                ORG_ADMIN,
                RevokeRole {
                    target: 4,
                    client: 100,
                    rank: 1,
                },
            ),
        ];
        assert!(run(&policy, &s0(), &good).is_some());
    }

    #[test]
    fn tokens() {
        assert_eq!(claims(&s0(), &ORG_ADMIN, 100), vec![3]);
        let mut s = s0();
        s.app_roles.insert(0, (4, 101, 3));
        assert!(claims(&s, &EMPLOYEE, 101).is_empty());
        let s = step(
            &s0(),
            &OPERATOR,
            &DisableApp {
                org: 8,
                client: 100,
            },
        );
        assert!(claims(&s, &OTHER_EMP, 100).is_empty());

        let s1 = step(
            &s0(),
            &EMPLOYEE,
            &Login {
                client: 100,
                token_id: 1,
            },
        );
        assert_eq!(
            s1.tokens,
            vec![Token {
                id: 1,
                user: 4,
                client: 100,
                ranks: vec![1]
            }]
        );
        let s2 = step(&s1, &ORG_ADMIN, &DeleteUser { target: 4 });
        assert!(s2.tokens.is_empty());
        assert_eq!(s2.app_roles, vec![(2, 100, 3), (3, 100, 2)]);
        let s3 = step(&s1, &ORG_ADMIN, &RevokeTokens { target: 4 });
        assert!(s3.tokens.is_empty());
        assert!(s3.users.contains(&EMPLOYEE));
    }

    /// The social sign-in examples of `proofs/Authz/Examples.lean`.
    #[test]
    fn social_sign_in() {
        let s1 = State {
            providers: vec![50],
            links: vec![Link {
                provider: 50,
                subject: 7001,
                user: 1,
            }],
            ..s0()
        };
        let link = |subject, target| LinkIdentity {
            provider: 50,
            subject,
            target,
        };
        for (a, act) in [
            (ORG_ADMIN, link(7002, 1)),
            (ORG_ADMIN, link(7002, 3)),
            (EMPLOYEE, link(7002, 2)),
            (EMPLOYEE, link(7001, 4)),
            (
                ORG_ADMIN,
                UnlinkIdentity {
                    provider: 50,
                    subject: 7001,
                    target: 1,
                },
            ),
            (
                ORG_ADMIN,
                ExternalLogin {
                    provider: 50,
                    subject: 7001,
                    client: 100,
                    token_id: 1,
                },
            ),
            (ORG_ADMIN, RegisterProvider { provider: 51 }),
            (
                EMPLOYEE,
                LinkIdentity {
                    provider: 51,
                    subject: 7002,
                    target: 4,
                },
            ),
        ] {
            assert!(!authorize(&policy, &s1, &a, &act), "{a:?} {act:?}");
        }
        assert!(authorize(&policy, &s1, &EMPLOYEE, &link(7002, 4)));
        assert!(authorize(&policy, &s1, &ORG_ADMIN, &link(7002, 4)));
        let s = step(&s1, &EMPLOYEE, &link(7002, 4));
        let login = ExternalLogin {
            provider: 50,
            subject: 7002,
            client: 100,
            token_id: 1,
        };
        assert!(authorize(&policy, &s, &EMPLOYEE, &login));
        assert_eq!(
            step(&s, &EMPLOYEE, &login).tokens,
            vec![Token {
                id: 1,
                user: 4,
                client: 100,
                ranks: vec![1]
            }]
        );
        assert_eq!(
            step(&s, &ORG_ADMIN, &DeleteUser { target: 4 }).links,
            vec![Link {
                provider: 50,
                subject: 7001,
                user: 1
            }]
        );
        assert!(
            step(&s1, &OPERATOR, &RetireProvider { provider: 50 })
                .links
                .is_empty()
        );
    }
}
