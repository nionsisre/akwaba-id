//! Command line entry point.
//!
//! ```text
//! akwaba-id run <config.json>        serve
//! akwaba-id hash-password            read a password on stdin, print its Argon2id hash
//! akwaba-id secret-digest           read a client secret on stdin, print its digest
//! akwaba-id gen-key <file> [alg]     write a new signing key (mode 0600); alg is EdDSA
//!                                 (default, 32-byte seed) or ES256 (PKCS#8 DER)
//! ```

#![forbid(unsafe_code)]

use authz::{Scope, User};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use server::{Account, AdminConfig, App, Client, Config, LevelPolicy};
use std::io::Read;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileConfig {
    issuer: String,
    bind: String,
    /// Path of the key written by `gen-key`: it signs every new token.
    signing_key: String,
    /// Keys signed with before a rotation, still accepted until their tokens expire.
    #[serde(default)]
    retired_signing_keys: Vec<String>,
    /// SQLite database file. Without it, state is kept in memory and lost on restart.
    database: Option<String>,
    #[serde(default = "d_access")]
    access_ttl: u64,
    #[serde(default = "d_access")]
    id_ttl: u64,
    #[serde(default = "d_refresh")]
    refresh_ttl: u64,
    clients: Vec<FileClient>,
    accounts: Vec<FileAccount>,
    #[serde(default)]
    org_apps: Vec<(u64, u64)>,
    #[serde(default)]
    app_roles: Vec<(u64, u64, u64)>,
    /// Administration API; absent, `/admin` is not served.
    admin: Option<FileAdmin>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileAdmin {
    /// A registered client: the administration console.
    client_id: String,
    /// Largest account level holding each permission (smaller is more powerful).
    manage_users: u64,
    manage_org_apps: u64,
    manage_app_roles: u64,
}

fn d_access() -> u64 {
    300
}
fn d_refresh() -> u64 {
    30 * 24 * 3600
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileClient {
    client_id: String,
    num: u64,
    redirect_uris: Vec<String>,
    /// Output of `secret-digest`; absent for public clients.
    secret_digest: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileAccount {
    login: String,
    password_hash: String,
    id: u64,
    /// Organization identifier, absent for operator accounts.
    org: Option<u64>,
    level: u64,
    email: Option<String>,
}

fn stdin_line() -> Result<String, String> {
    let mut s = String::new();
    std::io::stdin().read_to_string(&mut s).map_err(|e| e.to_string())?;
    Ok(s.trim_end_matches(['\r', '\n']).to_owned())
}

fn load(path: &str) -> Result<(App, String), String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let f: FileConfig = serde_json::from_str(&raw).map_err(|e| format!("{path}: {e}"))?;
    let mut keys = tokens::KeySet::new(read_key(&f.signing_key)?);
    for path in &f.retired_signing_keys {
        keys.retire(read_key(path)?);
    }

    let mut clients = Vec::new();
    for c in f.clients {
        let secret_sha256 = match c.secret_digest {
            Some(d) => {
                let b = URL_SAFE_NO_PAD.decode(d).map_err(|e| format!("{}: {e}", c.client_id))?;
                Some(b.try_into().map_err(|_| format!("{}: bad secret digest", c.client_id))?)
            }
            None => None,
        };
        clients.push(Client { client_id: c.client_id, num: c.num, redirect_uris: c.redirect_uris, secret_sha256 });
    }
    let accounts: Vec<Account> = f
        .accounts
        .into_iter()
        .map(|a| Account {
            login: a.login,
            password_hash: a.password_hash,
            user: User { id: a.id, scope: a.org.map_or(Scope::Central, Scope::Org), level: a.level },
            email: a.email,
        })
        .collect();
    let model = authz::State {
        users: accounts.iter().map(|a| a.user).collect(),
        org_apps: f.org_apps,
        app_roles: f.app_roles,
        tokens: Vec::new(),
    };
    let admin = match f.admin {
        Some(a) => {
            if !clients.iter().any(|c| c.client_id == a.client_id) {
                return Err(format!("admin client {} is not a registered client", a.client_id));
            }
            let policy = LevelPolicy {
                manage_users: a.manage_users,
                manage_org_apps: a.manage_org_apps,
                manage_app_roles: a.manage_app_roles,
            };
            Some(AdminConfig { client_id: a.client_id, policy })
        }
        None => None,
    };
    let cfg = Config {
        issuer: f.issuer,
        admin,
        clients,
        accounts,
        access_ttl: f.access_ttl,
        id_ttl: f.id_ttl,
        refresh_ttl: f.refresh_ttl,
    };
    let app = match &f.database {
        Some(db) => App::open(cfg, keys, model, server::system_clock(), db)?,
        None => {
            eprintln!("warning: no database configured, state is lost on restart");
            App::new(cfg, keys, model, server::system_clock())?
        }
    };
    for login in app.ignored_accounts() {
        eprintln!("warning: account {login} differs from the stored one; the stored one is used");
    }
    Ok((app, f.bind))
}

/// A key file is either a 32-byte Ed25519 seed or a P-256 key in PKCS#8 DER.
fn read_key(path: &str) -> Result<tokens::SignKey, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    match <[u8; 32]>::try_from(bytes.as_slice()) {
        Ok(seed) => tokens::SignKey::from_seed(&seed),
        Err(_) => tokens::SignKey::from_p256_pkcs8(&bytes),
    }
    .map_err(|e| format!("{path}: {e}"))
}

fn new_key(alg: &str) -> Result<Vec<u8>, String> {
    match tokens::Alg::parse(alg) {
        Some(tokens::Alg::EdDSA) => {
            let mut seed = [0u8; 32];
            getrandom::fill(&mut seed).map_err(|e| e.to_string())?;
            Ok(seed.to_vec())
        }
        Some(tokens::Alg::ES256) => tokens::p256_pkcs8(&tokens::p256_scalar()?),
        None => Err(format!("unknown algorithm {alg}, expected EdDSA or ES256")),
    }
}

#[cfg(unix)]
fn write_secret(path: &str, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?.write_all(data)
}

#[cfg(not(unix))]
fn write_secret(path: &str, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    std::fs::OpenOptions::new().write(true).create_new(true).open(path)?.write_all(data)
}

async fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("run") if args.len() == 3 => {
            let (app, bind) = load(&args[2])?;
            let listener = tokio::net::TcpListener::bind(&bind).await.map_err(|e| format!("{bind}: {e}"))?;
            eprintln!("listening on {bind}");
            axum::serve(listener, server::router(app))
                .with_graceful_shutdown(async {
                    let _ = tokio::signal::ctrl_c().await;
                })
                .await
                .map_err(|e| e.to_string())
        }
        Some("hash-password") => {
            println!("{}", server::hash_password(&stdin_line()?)?);
            Ok(())
        }
        Some("secret-digest") => {
            println!("{}", server::secret_digest(&stdin_line()?));
            Ok(())
        }
        Some("gen-key") if args.len() == 3 || args.len() == 4 => {
            let key = new_key(args.get(3).map_or("EdDSA", String::as_str))?;
            write_secret(&args[2], &key).map_err(|e| format!("{}: {e}", args[2]))
        }
        _ => Err("usage: akwaba-id run <config.json> | hash-password | secret-digest | gen-key <file> [EdDSA|ES256]".into()),
    }
}

#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
