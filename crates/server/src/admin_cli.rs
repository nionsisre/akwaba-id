//! `akwaba-id admin`: command line client of the administration API.
//!
//! It goes through the same endpoints as any console, never through the database: every
//! change is decided by the proved authorization model for the account whose access
//! token is presented, and recorded in the journal. The token comes from a file (an
//! access token issued to the administration client), the server from `--issuer` or
//! `AKWABA_ID_ISSUER`; plain `http://` is refused except to a loopback address.
//!
//! Exit codes: 0 done, 1 usage or network error, 2 refused by the model (403),
//! 3 token missing, expired or revoked (401), 4 conflict (409), 5 other refusal (4xx/5xx).

use serde_json::{Value, json};
use zeroize::Zeroizing;

pub const USAGE: &str = "\
usage: akwaba-id admin [--issuer URL] [--token-file FILE] [--json] COMMAND
  state                                          accounts, applications and roles you can see
  invite --id N (--org O | --central) --level L  add an account to the model
  delete-user --user N
  revoke-tokens --user N                         sign an account out everywhere
  enable-app --org O --client C | disable-app --org O --client C
  grant --user N --client C --rank R | revoke-role --user N --client C --rank R
  set-credentials --user N --login L [--email E] password on standard input
  passwd                                         your own password: current then new on stdin
environment: AKWABA_ID_ISSUER, AKWABA_ID_TOKEN_FILE";

struct Opts {
    issuer: String,
    token: Zeroizing<String>,
    json: bool,
}

fn fail(code: i32, msg: &str) -> i32 {
    eprintln!("error: {msg}");
    code
}

/// `--name value` pairs of a command, each name at most once.
fn flags(args: &[String]) -> Result<Vec<(String, String)>, String> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let name = a
            .strip_prefix("--")
            .ok_or_else(|| format!("unexpected argument {a}"))?;
        if name == "central" {
            out.push((name.into(), String::new()));
            continue;
        }
        let v = it.next().ok_or_else(|| format!("--{name} needs a value"))?;
        if out.iter().any(|(n, _)| n == name) {
            return Err(format!("--{name} given twice"));
        }
        out.push((name.into(), v.clone()));
    }
    Ok(out)
}

struct Flags(Vec<(String, String)>);

impl Flags {
    fn take(&mut self, name: &str) -> Option<String> {
        let i = self.0.iter().position(|(n, _)| n == name)?;
        Some(self.0.remove(i).1)
    }
    fn num(&mut self, name: &str) -> Result<u64, String> {
        let v = self
            .take(name)
            .ok_or_else(|| format!("--{name} is required"))?;
        v.parse()
            .map_err(|_| format!("--{name}: not a number: {v}"))
    }
    fn done(self) -> Result<(), String> {
        match self.0.first() {
            Some((n, _)) => Err(format!("unexpected --{n}")),
            None => Ok(()),
        }
    }
}

/// The request for a command: path and JSON body (`None` for `GET /admin/state`).
fn request(cmd: &str, args: &[String]) -> Result<(&'static str, Option<Value>), String> {
    let mut f = Flags(flags(args)?);
    let r = match cmd {
        "state" => ("/admin/state", None),
        "invite" => {
            let id = f.num("id")?;
            let scope = match (f.take("org"), f.take("central")) {
                (Some(o), None) => {
                    json!({ "Org": o.parse::<u64>().map_err(|_| format!("--org: not a number: {o}"))? })
                }
                (None, Some(_)) => json!("Central"),
                _ => return Err("give exactly one of --org O and --central".into()),
            };
            let level = f.num("level")?;
            (
                "/admin/actions",
                Some(json!({ "Invite": { "id": id, "scope": scope, "level": level } })),
            )
        }
        "delete-user" => (
            "/admin/actions",
            Some(json!({ "DeleteUser": { "target": f.num("user")? } })),
        ),
        "revoke-tokens" => (
            "/admin/actions",
            Some(json!({ "RevokeTokens": { "target": f.num("user")? } })),
        ),
        "enable-app" | "disable-app" => {
            let a = if cmd == "enable-app" {
                "EnableApp"
            } else {
                "DisableApp"
            };
            (
                "/admin/actions",
                Some(json!({ a: { "org": f.num("org")?, "client": f.num("client")? } })),
            )
        }
        "grant" | "revoke-role" => {
            let a = if cmd == "grant" {
                "GrantRole"
            } else {
                "RevokeRole"
            };
            let b = json!({ a: { "target": f.num("user")?, "client": f.num("client")?, "rank": f.num("rank")? } });
            ("/admin/actions", Some(b))
        }
        "set-credentials" => {
            let user = f.num("user")?;
            let login = f.take("login").ok_or("--login is required")?;
            let email = f.take("email");
            let pw = read_lines(1)?.remove(0);
            let b =
                json!({ "user_id": user, "login": login, "email": email, "password": pw.as_str() });
            ("/admin/credentials", Some(b))
        }
        "passwd" => {
            let mut p = read_lines(2)?;
            let (cur, new) = (p.remove(0), p.remove(0));
            (
                "/account/password",
                Some(json!({ "current_password": cur.as_str(), "new_password": new.as_str() })),
            )
        }
        _ => return Err(format!("unknown command {cmd}")),
    };
    f.done()?;
    Ok(r)
}

fn read_lines(n: usize) -> Result<Vec<Zeroizing<String>>, String> {
    use std::io::Read;
    let mut s = Zeroizing::new(String::new());
    std::io::stdin()
        .read_to_string(&mut s)
        .map_err(|e| e.to_string())?;
    let v: Vec<_> = s
        .lines()
        .take(n)
        .map(|l| Zeroizing::new(l.trim_end_matches('\r').to_owned()))
        .collect();
    if v.len() < n || v.iter().any(|l| l.is_empty()) {
        return Err(format!("expected {n} line(s) on standard input"));
    }
    Ok(v)
}

/// Plain HTTP only to this machine: elsewhere the token would travel in clear.
fn issuer_ok(issuer: &str) -> bool {
    if issuer.starts_with("https://") {
        return true;
    }
    let Some(rest) = issuer.strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.contains('@') {
        return false; // user information would hide the real host
    }
    // The host, then nothing or a port.
    let (host, after) = match authority.strip_prefix('[') {
        Some(v6) => match v6.split_once(']') {
            Some((h, after)) => (format!("[{h}]"), after),
            None => return false,
        },
        None => match authority.split_once(':') {
            Some((h, port)) => (h.to_owned(), &authority[h.len()..][..port.len() + 1]),
            None => (authority.to_owned(), ""),
        },
    };
    let port_ok = after.is_empty()
        || after
            .strip_prefix(':')
            .is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    port_ok && matches!(host.as_str(), "localhost" | "127.0.0.1" | "[::1]")
}

fn options(args: &[String]) -> Result<(Opts, String, Vec<String>), String> {
    let mut issuer = std::env::var("AKWABA_ID_ISSUER").ok();
    let mut token_file = std::env::var("AKWABA_ID_TOKEN_FILE").ok();
    let mut json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--issuer" => {
                issuer = Some(args.get(i + 1).ok_or("--issuer needs a value")?.clone());
                i += 2;
            }
            "--token-file" => {
                token_file = Some(args.get(i + 1).ok_or("--token-file needs a value")?.clone());
                i += 2;
            }
            "--json" => {
                json = true;
                i += 1;
            }
            _ => break,
        }
    }
    let cmd = args.get(i).ok_or(USAGE)?.clone();
    let issuer = issuer
        .ok_or("no server: give --issuer or set AKWABA_ID_ISSUER")?
        .trim_end_matches('/')
        .to_owned();
    if !issuer_ok(&issuer) {
        return Err(format!(
            "{issuer}: use https:// (plain http only to localhost)"
        ));
    }
    let tf = token_file.ok_or("no token: give --token-file or set AKWABA_ID_TOKEN_FILE")?;
    let raw = Zeroizing::new(std::fs::read_to_string(&tf).map_err(|e| format!("{tf}: {e}"))?);
    let token = Zeroizing::new(raw.trim().to_owned());
    if token.is_empty() {
        return Err(format!("{tf}: empty"));
    }
    Ok((
        Opts {
            issuer,
            token,
            json,
        },
        cmd,
        args[i + 1..].to_vec(),
    ))
}

fn print_state(v: &Value) {
    let scope = |s: &Value| match s {
        Value::String(c) => c.to_lowercase(),
        Value::Object(o) => o.get("Org").map_or("?".into(), |n| format!("org {n}")),
        _ => "?".into(),
    };
    let a = &v["actor"];
    println!(
        "signed in as account {} ({}, level {})",
        a["id"],
        scope(&a["scope"]),
        a["level"]
    );
    println!(
        "\n{:>6}  {:<12} {:>5}  {:>6}  login",
        "id", "scope", "level", "tokens"
    );
    for u in v["users"].as_array().into_iter().flatten() {
        let login = u["login"].as_str().unwrap_or("-");
        println!(
            "{:>6}  {:<12} {:>5}  {:>6}  {login}",
            u["id"],
            scope(&u["scope"]),
            u["level"],
            u["live_tokens"]
        );
    }
    let apps: Vec<String> = v["org_apps"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|p| format!("org {} -> app {}", p[0], p[1]))
        .collect();
    println!(
        "\napplications enabled: {}",
        if apps.is_empty() {
            "none".into()
        } else {
            apps.join(", ")
        }
    );
    let roles: Vec<String> = v["app_roles"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|r| format!("account {} app {} rank {}", r[0], r[1], r[2]))
        .collect();
    println!(
        "roles: {}",
        if roles.is_empty() {
            "none".into()
        } else {
            roles.join(", ")
        }
    );
}

/// Run a command; returns the exit code.
pub fn run(args: &[String]) -> i32 {
    let (o, cmd, rest) = match options(args) {
        Ok(x) => x,
        Err(e) => return fail(1, &e),
    };
    let (path, body) = match request(&cmd, &rest) {
        Ok(x) => x,
        Err(e) => return fail(1, &format!("{e}\n{USAGE}")),
    };
    // ring keeps the build free of C toolchains beyond what ring needs. rustls 0.23.48
    // deprecates it for lacking post-quantum key exchange; moving to a provider with
    // X25519MLKEM768 is a recorded follow-up.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(std::time::Duration::from_secs(30)))
        .build()
        .into();
    let url = format!("{}{path}", o.issuer);
    let auth = Zeroizing::new(format!("Bearer {}", o.token.as_str()));
    let sent = match &body {
        None => agent
            .get(&url)
            .header("Authorization", auth.as_str())
            .call(),
        Some(b) => agent
            .post(&url)
            .header("Authorization", auth.as_str())
            .send_json(b),
    };
    let mut resp = match sent {
        Ok(r) => r,
        Err(e) => return fail(1, &format!("{url}: {e}")),
    };
    let status = resp.status().as_u16();
    let v: Value = resp.body_mut().read_json().unwrap_or(Value::Null);
    if status == 200 {
        if o.json {
            println!("{v}");
        } else if path == "/admin/state" {
            print_state(&v);
        } else {
            println!("done");
        }
        return 0;
    }
    let what = v["error"].as_str().unwrap_or("");
    let (code, msg) = match status {
        401 => (
            3,
            "the token is missing, expired or revoked: get a new one".to_owned(),
        ),
        403 => (
            2,
            "refused: the model does not allow this to your account".to_owned(),
        ),
        409 => (4, format!("conflict ({what})")),
        _ => (5, format!("the server answered {status} {what}")),
    };
    if o.json {
        println!("{}", json!({ "status": status, "error": what }));
    }
    fail(code, &msg)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn requests() {
        let (p, b) = request("invite", &s(&["--id", "7", "--org", "3", "--level", "2"])).unwrap();
        assert_eq!(p, "/admin/actions");
        assert_eq!(
            b.unwrap(),
            json!({ "Invite": { "id": 7, "scope": { "Org": 3 }, "level": 2 } })
        );
        let (_, b) = request("invite", &s(&["--id", "1", "--central", "--level", "0"])).unwrap();
        assert_eq!(b.unwrap()["Invite"]["scope"], "Central");
        let (_, b) = request(
            "grant",
            &s(&["--user", "4", "--client", "1", "--rank", "2"]),
        )
        .unwrap();
        assert_eq!(
            b.unwrap(),
            json!({ "GrantRole": { "target": 4, "client": 1, "rank": 2 } })
        );
        assert_eq!(request("state", &[]).unwrap(), ("/admin/state", None));
        assert!(
            request(
                "invite",
                &s(&["--id", "1", "--org", "3", "--central", "--level", "0"])
            )
            .is_err()
        );
        assert!(request("grant", &s(&["--user", "4", "--client", "1"])).is_err());
        assert!(
            request(
                "grant",
                &s(&["--user", "4", "--user", "5", "--client", "1", "--rank", "1"])
            )
            .is_err()
        );
        assert!(request("delete-user", &s(&["--user", "x"])).is_err());
        assert!(request("delete-user", &s(&["--user", "1", "--extra", "2"])).is_err());
        assert!(request("frobnicate", &[]).is_err());
    }

    #[test]
    fn plain_http_only_to_this_machine() {
        assert!(issuer_ok("https://id.example"));
        assert!(issuer_ok("http://localhost:8080"));
        assert!(issuer_ok("http://127.0.0.1"));
        assert!(issuer_ok("http://[::1]:9000/x"));
        assert!(!issuer_ok("http://id.example"));
        assert!(!issuer_ok("http://localhost.evil.example"));
        assert!(!issuer_ok("http://127.0.0.1.evil.example:80"));
        assert!(!issuer_ok("ftp://localhost"));
        assert!(!issuer_ok("http://localhost:80@evil.example"));
        assert!(!issuer_ok("http://[::1].evil.example"));
        assert!(!issuer_ok("http://localhost:80x"));
        assert!(!issuer_ok("http://[::1"));
    }
}
