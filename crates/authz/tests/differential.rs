//! Differential tests: the Rust port against the compiled Lean model.
//!
//! Random states, accounts, policies and requests are drawn from small domains (so
//! that identifiers, organizations and applications collide often), sent to the Lean
//! oracle `proofs/.lake/build/bin/difftest`, and every answer is compared with the
//! Rust answer: decision, full state after `step`, token claims. Build the oracle with
//! `lake build difftest` in `proofs/`, or point `AUTHZ_ORACLE` at it.
//!
//! The case count defaults to 20 000 and can be raised with `AUTHZ_DIFF_CASES`.

use authz::*;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

/// xorshift64*: deterministic, no dependency.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn pick<T: Copy>(&mut self, xs: &[T]) -> T {
        xs[self.below(xs.len() as u64) as usize]
    }
}

const LEVELS: [u64; 6] = [0, 1, 5, 10, 20, 30];

fn scope(r: &mut Rng) -> Scope {
    if r.below(4) == 0 {
        Scope::Central
    } else {
        Scope::Org(r.below(3))
    }
}

fn user(r: &mut Rng) -> User {
    User {
        id: r.below(6),
        scope: scope(r),
        level: r.pick(&LEVELS),
    }
}

fn gen_case(r: &mut Rng) -> ([u64; 4], State, User, Action) {
    let thr = [
        r.pick(&LEVELS),
        r.pick(&LEVELS),
        r.pick(&LEVELS),
        r.pick(&LEVELS),
    ];
    let users: Vec<User> = (0..r.below(6)).map(|_| user(r)).collect();
    let org_apps = (0..r.below(5)).map(|_| (r.below(3), r.below(3))).collect();
    let app_roles = (0..r.below(7))
        .map(|_| (r.below(6), r.below(3), r.below(5)))
        .collect();
    let tokens = (0..r.below(4))
        .map(|_| Token {
            id: r.below(4),
            user: r.below(6),
            client: r.below(3),
            ranks: (0..r.below(3)).map(|_| r.below(5)).collect(),
        })
        .collect();
    // Most cases have the three applications registered, so that the other conditions
    // are exercised too.
    let apps = if r.below(10) < 7 {
        vec![0, 1, 2]
    } else {
        (0..r.below(3)).map(|_| r.below(3)).collect()
    };
    // Providers 0 and 1 registered in most cases; links on small subjects, so that a
    // linked identity, a free one and the actor's own links all come up.
    let providers = if r.below(10) < 7 {
        vec![0, 1]
    } else {
        (0..r.below(3)).map(|_| r.below(3)).collect()
    };
    let actor = if !users.is_empty() && r.below(10) < 7 {
        users[r.below(users.len() as u64) as usize]
    } else {
        user(r)
    };
    let links = (0..r.below(4))
        .map(|_| Link {
            provider: r.below(3),
            subject: r.below(3),
            user: if r.below(2) == 0 {
                actor.id
            } else {
                r.below(6)
            },
        })
        .collect();
    let act = match r.below(16) {
        0 => Action::Invite {
            id: r.below(7),
            scope: scope(r),
            level: r.pick(&LEVELS),
        },
        1 => Action::EnableApp {
            org: r.below(3),
            client: r.below(3),
        },
        2 => Action::DisableApp {
            org: r.below(3),
            client: r.below(3),
        },
        3 => Action::GrantRole {
            target: r.below(6),
            client: r.below(3),
            rank: r.below(5),
        },
        4 => Action::RevokeRole {
            target: r.below(6),
            client: r.below(3),
            rank: r.below(5),
        },
        5 => Action::DeleteUser { target: r.below(6) },
        6 => Action::RevokeTokens { target: r.below(6) },
        7 => Action::Login {
            client: r.below(3),
            token_id: r.below(5),
        },
        8 => Action::RegisterApp { client: r.below(4) },
        9 => Action::RetireApp { client: r.below(4) },
        10 => Action::UpdateApp { client: r.below(4) },
        11 => Action::RegisterProvider {
            provider: r.below(3),
        },
        12 => Action::RetireProvider {
            provider: r.below(3),
        },
        13 => Action::LinkIdentity {
            provider: r.below(3),
            subject: r.below(3),
            target: if r.below(2) == 0 {
                actor.id
            } else {
                r.below(6)
            },
        },
        14 => Action::UnlinkIdentity {
            provider: r.below(3),
            subject: r.below(3),
            target: if r.below(2) == 0 {
                actor.id
            } else {
                r.below(6)
            },
        },
        _ => Action::ExternalLogin {
            provider: r.below(3),
            subject: r.below(3),
            client: r.below(3),
            token_id: r.below(5),
        },
    };
    (
        thr,
        State {
            users,
            org_apps,
            app_roles,
            tokens,
            apps,
            providers,
            links,
        },
        actor,
        act,
    )
}

fn ser_scope(sc: Scope, o: &mut Vec<u64>) {
    match sc {
        Scope::Central => o.extend([0, 0]),
        Scope::Org(x) => o.extend([1, x]),
    }
}

fn ser_user(u: &User, o: &mut Vec<u64>) {
    o.push(u.id);
    ser_scope(u.scope, o);
    o.push(u.level);
}

fn ser_state(s: &State, o: &mut Vec<u64>) {
    o.push(s.users.len() as u64);
    s.users.iter().for_each(|u| ser_user(u, o));
    o.push(s.org_apps.len() as u64);
    s.org_apps.iter().for_each(|p| o.extend([p.0, p.1]));
    o.push(s.app_roles.len() as u64);
    s.app_roles.iter().for_each(|x| o.extend([x.0, x.1, x.2]));
    o.push(s.tokens.len() as u64);
    for k in &s.tokens {
        o.extend([k.id, k.user, k.client, k.ranks.len() as u64]);
        o.extend(&k.ranks);
    }
    o.push(s.apps.len() as u64);
    o.extend(&s.apps);
    o.push(s.providers.len() as u64);
    o.extend(&s.providers);
    o.push(s.links.len() as u64);
    s.links
        .iter()
        .for_each(|l| o.extend([l.provider, l.subject, l.user]));
}

fn ser_action(a: &Action, o: &mut Vec<u64>) {
    match *a {
        Action::Invite { id, scope, level } => {
            o.extend([0, id]);
            ser_scope(scope, o);
            o.push(level);
        }
        Action::EnableApp { org, client } => o.extend([1, org, client]),
        Action::DisableApp { org, client } => o.extend([2, org, client]),
        Action::GrantRole {
            target,
            client,
            rank,
        } => o.extend([3, target, client, rank]),
        Action::RevokeRole {
            target,
            client,
            rank,
        } => o.extend([4, target, client, rank]),
        Action::DeleteUser { target } => o.extend([5, target]),
        Action::RevokeTokens { target } => o.extend([6, target]),
        Action::Login { client, token_id } => o.extend([7, client, token_id]),
        Action::RegisterApp { client } => o.extend([8, client]),
        Action::RetireApp { client } => o.extend([9, client]),
        Action::UpdateApp { client } => o.extend([10, client]),
        Action::RegisterProvider { provider } => o.extend([11, provider]),
        Action::RetireProvider { provider } => o.extend([12, provider]),
        Action::LinkIdentity {
            provider,
            subject,
            target,
        } => o.extend([13, provider, subject, target]),
        Action::UnlinkIdentity {
            provider,
            subject,
            target,
        } => o.extend([14, provider, subject, target]),
        Action::ExternalLogin {
            provider,
            subject,
            client,
            token_id,
        } => o.extend([15, provider, subject, client, token_id]),
    }
}

fn line(v: &[u64]) -> String {
    v.iter().map(u64::to_string).collect::<Vec<_>>().join(" ")
}

fn rust_answer(thr: [u64; 4], s: &State, a: &User, act: &Action) -> String {
    let policy = move |lvl: u64, p: Perm| match p {
        Perm::ManageUsers => lvl <= thr[0],
        Perm::ManageOrgApps => lvl <= thr[1],
        Perm::ManageAppRoles => lvl <= thr[2],
        Perm::ManageApps => lvl <= thr[3],
    };
    let mut o = vec![u64::from(authorize(&policy, s, a, act))];
    ser_state(&step(s, a, act), &mut o);
    for c in 0..3 {
        let cl = claims(s, a, c);
        o.push(cl.len() as u64);
        o.extend(cl);
    }
    line(&o)
}

fn oracle_path() -> PathBuf {
    std::env::var_os("AUTHZ_ORACLE")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../proofs/.lake/build/bin/difftest")
        })
}

#[test]
fn rust_agrees_with_lean_model() {
    let n: usize = std::env::var("AUTHZ_DIFF_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(20_000);
    let oracle = oracle_path();
    assert!(
        oracle.exists(),
        "Lean oracle not found at {}: run `lake build difftest` in proofs/",
        oracle.display()
    );

    let mut r = Rng(0x9E37_79B9_7F4A_7C15);
    let cases: Vec<_> = (0..n).map(|_| gen_case(&mut r)).collect();
    let input: String = cases
        .iter()
        .map(|(thr, s, a, act)| {
            let mut o = thr.to_vec();
            ser_state(s, &mut o);
            ser_user(a, &mut o);
            ser_action(act, &mut o);
            line(&o) + "\n"
        })
        .collect();

    let mut child = Command::new(&oracle)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("cannot start the Lean oracle");
    let mut stdin = child.stdin.take().unwrap();
    let writer = std::thread::spawn(move || stdin.write_all(input.as_bytes()));
    let answers: Vec<String> = BufReader::new(child.stdout.take().unwrap())
        .lines()
        .map(|l| l.unwrap())
        .collect();
    writer.join().unwrap().unwrap();
    assert!(child.wait().unwrap().success());
    assert_eq!(
        answers.len(),
        n,
        "the oracle answered {} cases out of {n}",
        answers.len()
    );

    let (mut allowed, mut refused) = (0usize, 0usize);
    for (i, ((thr, s, a, act), lean)) in cases.iter().zip(&answers).enumerate() {
        let rust = rust_answer(*thr, s, a, act);
        assert_eq!(
            &rust, lean,
            "case {i} differs\nstate {s:?}\nactor {a:?}\naction {act:?}"
        );
        if rust.starts_with('1') {
            allowed += 1
        } else {
            refused += 1
        }
    }
    // The generator must exercise both outcomes, or the comparison proves little.
    assert!(
        allowed > n / 50 && refused > n / 50,
        "allowed {allowed}, refused {refused}"
    );
    eprintln!("{n} cases agree: {allowed} allowed, {refused} refused");
}
