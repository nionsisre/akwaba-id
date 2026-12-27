//! Accounts and roles provisioned from the groups of a directory.
//!
//! The directory never acts on the model by itself. At each sign-in of one of its
//! people, the groups it reports are turned into ordinary requests (`Invite`,
//! `GrantRole`, `RevokeRole`, `RevokeTokens`) made by one administrator account the
//! operator names (`acting_as`), each authorized by `authz::authorize` as any request
//! of that account, and refused ones are not applied. So the directory can do nothing
//! that account could not do itself: what the model proves of an administrator holds of
//! it, over the whole synchronization too (`provision_levels`, `provision_ranks` in
//! `proofs/Authz/Provision.lean`).
//!
//! * Account rules: the first rule whose group the person is in creates the account,
//!   with that scope and level, when the login is unknown here. A person in none of
//!   them cannot sign in, and the tokens of their account are revoked.
//! * Role rules: each `(client, rank)` a rule names is held exactly when the person is
//!   in one of the groups giving it; roles no rule names are left alone.

use crate::journal::{Cred, Event};
use crate::{App, Tx, model_user};
use authz::{Action, ClientId, Scope, User};

#[derive(Clone, Debug)]
pub struct AccountRule {
    /// The group's name as the directory gives it (a DN for `memberOf`).
    pub group: String,
    pub scope: Scope,
    pub level: u64,
}

#[derive(Clone, Debug)]
pub struct RoleRule {
    pub group: String,
    pub client: ClientId,
    pub rank: u64,
}

#[derive(Clone, Debug)]
pub struct Provision {
    /// The directory, by name.
    pub directory: String,
    /// The administrator account whose requests these are.
    pub acting_as: u64,
    pub accounts: Vec<AccountRule>,
    pub roles: Vec<RoleRule>,
}

/// Why a provisioned person may not sign in.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    /// In no group of an account rule.
    NotAllowed,
    /// The administrator account is missing, or the model refused to create the account.
    Unauthorized,
}

fn member(groups: &[String], group: &str) -> bool {
    let g = group.trim();
    groups.iter().any(|x| x.trim().eq_ignore_ascii_case(g))
}

/// Apply the rules of `p` to the person `login` of the directory, in `tx`: create the
/// account if needed, then set the roles the rules decide. The account's identifier.
pub(crate) fn apply(
    app: &App,
    tx: &mut Tx<'_>,
    p: &Provision,
    login: &str,
    groups: &[String],
) -> Result<u64, Refused> {
    let Some(policy) = app.0.cfg.admin.as_ref().map(|a| a.policy) else {
        return Err(Refused::Unauthorized);
    };
    let Some(actor) = model_user(tx.mem(), p.acting_as) else {
        return Err(Refused::Unauthorized);
    };
    let rule = p.accounts.iter().find(|r| member(groups, &r.group));
    let existing = tx.mem().accounts.get(login).cloned();
    let uid = match (existing, rule) {
        (Some(c), Some(_)) => c.user_id,
        (Some(c), None) => {
            // No longer allowed: signed out everywhere, as the administrator would.
            act(
                &policy,
                tx,
                &actor,
                Action::RevokeTokens { target: c.user_id },
            );
            return Err(Refused::NotAllowed);
        }
        (None, None) => return Err(Refused::NotAllowed),
        (None, Some(r)) => {
            let m = tx.mem();
            let id = m
                .model
                .users
                .iter()
                .map(|u| u.id)
                .chain(m.accounts.values().map(|c| c.user_id))
                .max()
                .map_or(1, |x| x + 1);
            let invite = Action::Invite {
                id,
                scope: r.scope,
                level: r.level,
            };
            if !act(&policy, tx, &actor, invite) {
                return Err(Refused::Unauthorized);
            }
            tx.apply(Event::AccountSet {
                login: login.to_owned(),
                cred: Cred {
                    user_id: id,
                    password_hash: String::new(),
                    email: None,
                    email_verified: false,
                    directory: Some(p.directory.clone()),
                },
            });
            id
        }
    };
    // Every (client, rank) a rule names: held exactly when a group gives it.
    let mut pairs: Vec<(ClientId, u64)> = p.roles.iter().map(|r| (r.client, r.rank)).collect();
    pairs.sort_unstable();
    pairs.dedup();
    for (client, rank) in pairs {
        let want = p
            .roles
            .iter()
            .any(|r| r.client == client && r.rank == rank && member(groups, &r.group));
        let held = tx.mem().model.app_roles.contains(&(uid, client, rank));
        let a = match (want, held) {
            (true, false) => Action::GrantRole {
                target: uid,
                client,
                rank,
            },
            (false, true) => Action::RevokeRole {
                target: uid,
                client,
                rank,
            },
            _ => continue,
        };
        act(&policy, tx, &actor, a);
    }
    Ok(uid)
}

/// The request of `actor`, applied if the model authorizes it.
fn act(policy: &crate::LevelPolicy, tx: &mut Tx<'_>, actor: &User, a: Action) -> bool {
    if !authz::authorize(policy, &tx.mem().model, actor, &a) {
        // For the operator: a rule asks for more than the administrator account may do.
        eprintln!(
            "{}",
            serde_json::json!({ "provisioning_refused": format!("{a:?}"), "acting_as": actor.id })
        );
        return false;
    }
    tx.apply(Event::Model {
        actor: *actor,
        act: a,
    });
    true
}
