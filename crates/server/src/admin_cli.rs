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
  reset-factors --user N                         remove its authenticator app and passkeys
  enable-app --org O --client C | disable-app --org O --client C
  grant --user N --client C --rank R | revoke-role --user N --client C --rank R
  set-credentials --user N --login L [--email E] password on standard input
  passwd                                         your own password: current then new on stdin
  register-app --client-id ID --kind public|secret|keys --redirect-uris U1,U2
               [--post-logout-uris U1,U2] [--exchange-to ID1,ID2] [--jwks-file FILE]
               [--consent]                       a secret is generated and printed once;
                                                 --consent: a third-party application
  update-app --client-id ID (same settings) [--rotate-secret]
  retire-app --client-id ID                      with its enablements, roles and tokens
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
        if name == "central" || name == "rotate-secret" || name == "consent" {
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

/// A request of the administration API.
#[derive(Debug, PartialEq)]
struct Req {
    method: &'static str,
    path: String,
    body: Option<Value>,
}

fn post(path: &str, body: Value) -> Req {
    Req {
        method: "POST",
        path: path.into(),
        body: Some(body),
    }
}

fn list(v: Option<String>) -> Vec<String> {
    v.map(|x| {
        x.split(',')
            .map(str::trim)
            .filter(|u| !u.is_empty())
            .map(String::from)
            .collect()
    })
    .unwrap_or_default()
}

/// Settings of `register-app` and `update-app`.
fn app_settings(f: &mut Flags) -> Result<Value, String> {
    let kind = f.take("kind").ok_or("--kind is required")?;
    let jwks: Vec<Value> = match f.take("jwks-file") {
        None => Vec::new(),
        Some(path) => {
            let t = std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
            let v: Value = serde_json::from_str(&t).map_err(|e| format!("{path}: {e}"))?;
            match v.get("keys").cloned().unwrap_or(v) {
                Value::Array(a) => a,
                one @ Value::Object(_) => vec![one],
                _ => return Err(format!("{path}: a JWK or a JWK Set is expected")),
            }
        }
    };
    Ok(json!({
        "kind": kind,
        "redirect_uris": list(f.take("redirect-uris")),
        "post_logout_redirect_uris": list(f.take("post-logout-uris")),
        "exchange_to": list(f.take("exchange-to")),
        "jwks": jwks,
        "consent": f.take("consent").is_some(),
    }))
}

/// The request for a command.
fn request(cmd: &str, args: &[String]) -> Result<Req, String> {
    let mut f = Flags(flags(args)?);
    let r = match cmd {
        "state" => Req {
            method: "GET",
            path: "/admin/state".into(),
            body: None,
        },
        "register-app" => {
            let id = f.take("client-id").ok_or("--client-id is required")?;
            let mut b = app_settings(&mut f)?;
            b["client_id"] = json!(id);
            post("/admin/apps", b)
        }
        "update-app" => {
            let id = f.take("client-id").ok_or("--client-id is required")?;
            let mut b = app_settings(&mut f)?;
            b["rotate_secret"] = json!(f.take("rotate-secret").is_some());
            Req {
                method: "PUT",
                path: format!("/admin/apps/{}", path_segment(&id)),
                body: Some(b),
            }
        }
        "retire-app" => {
            let id = f.take("client-id").ok_or("--client-id is required")?;
            Req {
                method: "DELETE",
                path: format!("/admin/apps/{}", path_segment(&id)),
                body: None,
            }
        }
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
            post(
                "/admin/actions",
                json!({ "Invite": { "id": id, "scope": scope, "level": level } }),
            )
        }
        "delete-user" => post(
            "/admin/actions",
            json!({ "DeleteUser": { "target": f.num("user")? } }),
        ),
        "reset-factors" => post("/admin/factors/reset", json!({ "user_id": f.num("user")? })),
        "revoke-tokens" => post(
            "/admin/actions",
            json!({ "RevokeTokens": { "target": f.num("user")? } }),
        ),
        "enable-app" | "disable-app" => {
            let a = if cmd == "enable-app" {
                "EnableApp"
            } else {
                "DisableApp"
            };
            post(
                "/admin/actions",
                json!({ a: { "org": f.num("org")?, "client": f.num("client")? } }),
            )
        }
        "grant" | "revoke-role" => {
            let a = if cmd == "grant" {
                "GrantRole"
            } else {
                "RevokeRole"
            };
            let b = json!({ a: { "target": f.num("user")?, "client": f.num("client")?, "rank": f.num("rank")? } });
            post("/admin/actions", b)
        }
        "set-credentials" => {
            let user = f.num("user")?;
            let login = f.take("login").ok_or("--login is required")?;
            let email = f.take("email");
            let pw = read_lines(1)?.remove(0);
            let b =
                json!({ "user_id": user, "login": login, "email": email, "password": pw.as_str() });
            post("/admin/credentials", b)
        }
        "passwd" => {
            let mut p = read_lines(2)?;
            let (cur, new) = (p.remove(0), p.remove(0));
            post(
                "/account/password",
                json!({ "current_password": cur.as_str(), "new_password": new.as_str() }),
            )
        }
        _ => return Err(format!("unknown command {cmd}")),
    };
    f.done()?;
    Ok(r)
}

/// A client identifier as one path segment, percent-encoded.
fn path_segment(id: &str) -> String {
    id.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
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
    println!("\n{:>6}  {:<8} application", "number", "kind");
    for a in v["apps"].as_array().into_iter().flatten() {
        println!(
            "{:>6}  {:<8} {}",
            a["num"],
            a["kind"].as_str().unwrap_or("?"),
            a["client_id"].as_str().unwrap_or("?")
        );
    }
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
    let req = match request(&cmd, &rest) {
        Ok(x) => x,
        Err(e) => return fail(1, &format!("{e}\n{USAGE}")),
    };
    // AWS-LC offers the hybrid post-quantum key exchange X25519MLKEM768 first, so what
    // the command line sends to the server cannot be recorded today and decrypted later.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .http_status_as_error(false)
        .timeout_global(Some(std::time::Duration::from_secs(30)))
        .build()
        .into();
    let url = format!("{}{}", o.issuer, req.path);
    let auth = Zeroizing::new(format!("Bearer {}", o.token.as_str()));
    let sent = match (req.method, &req.body) {
        ("GET", _) => agent
            .get(&url)
            .header("Authorization", auth.as_str())
            .call(),
        ("DELETE", _) => agent
            .delete(&url)
            .header("Authorization", auth.as_str())
            .call(),
        ("PUT", Some(b)) => agent
            .put(&url)
            .header("Authorization", auth.as_str())
            .send_json(b),
        (_, b) => agent
            .post(&url)
            .header("Authorization", auth.as_str())
            .send_json(b.clone().unwrap_or(Value::Null)),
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
        } else if req.path == "/admin/state" {
            print_state(&v);
        } else if let Some(secret) = v["client_secret"].as_str() {
            println!(
                "done: application {} is number {}",
                v["client_id"], v["num"]
            );
            println!("client secret, shown only now: {secret}");
        } else if v.get("num").is_some() {
            println!(
                "done: application {} is number {}",
                v["client_id"], v["num"]
            );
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
    fn tls_prefers_the_hybrid_post_quantum_key_exchange() {
        let p = rustls::crypto::aws_lc_rs::default_provider();
        assert_eq!(
            p.kx_groups.first().map(|g| g.name()),
            Some(rustls::NamedGroup::X25519MLKEM768)
        );
    }

    #[test]
    fn requests() {
        let r = request("invite", &s(&["--id", "7", "--org", "3", "--level", "2"])).unwrap();
        assert_eq!((r.method, r.path.as_str()), ("POST", "/admin/actions"));
        assert_eq!(
            r.body.unwrap(),
            json!({ "Invite": { "id": 7, "scope": { "Org": 3 }, "level": 2 } })
        );
        let b = request("invite", &s(&["--id", "1", "--central", "--level", "0"]))
            .unwrap()
            .body;
        assert_eq!(b.unwrap()["Invite"]["scope"], "Central");
        let b = request(
            "grant",
            &s(&["--user", "4", "--client", "1", "--rank", "2"]),
        )
        .unwrap()
        .body;
        assert_eq!(
            b.unwrap(),
            json!({ "GrantRole": { "target": 4, "client": 1, "rank": 2 } })
        );
        let st = request("state", &[]).unwrap();
        assert_eq!(
            (st.method, st.path.as_str(), st.body),
            ("GET", "/admin/state", None)
        );
        // Applications.
        let r = request(
            "register-app",
            &s(&[
                "--client-id",
                "my app",
                "--kind",
                "public",
                "--redirect-uris",
                "https://a.example/cb, com.example.app:/cb",
            ]),
        )
        .unwrap();
        assert_eq!((r.method, r.path.as_str()), ("POST", "/admin/apps"));
        let b = r.body.unwrap();
        assert_eq!(b["client_id"], "my app");
        assert_eq!(
            b["redirect_uris"],
            json!(["https://a.example/cb", "com.example.app:/cb"])
        );
        let r = request(
            "update-app",
            &s(&[
                "--client-id",
                "my app/x",
                "--kind",
                "secret",
                "--redirect-uris",
                "https://a.example/cb",
                "--rotate-secret",
            ]),
        )
        .unwrap();
        assert_eq!(
            (r.method, r.path.as_str()),
            ("PUT", "/admin/apps/my%20app%2Fx")
        );
        let b = r.body.unwrap();
        assert_eq!(
            (b["rotate_secret"].clone(), b["consent"].clone()),
            (json!(true), json!(false))
        );
        let r = request(
            "register-app",
            &s(&[
                "--client-id",
                "p",
                "--kind",
                "public",
                "--redirect-uris",
                "https://a.example/cb",
                "--consent",
            ]),
        )
        .unwrap();
        assert_eq!(r.body.unwrap()["consent"], true);
        let r = request("retire-app", &s(&["--client-id", "web"])).unwrap();
        assert_eq!(
            (r.method, r.path.as_str(), r.body),
            ("DELETE", "/admin/apps/web", None)
        );
        assert!(request("register-app", &s(&["--client-id", "x"])).is_err());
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
