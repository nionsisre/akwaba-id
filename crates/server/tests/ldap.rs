//! The LDAP client against a real directory. Runs when `AKWABA_TEST_LDAP_URL` names one
//! (CI starts OpenLDAP with the entries of `ldap_fixture.ldif`); otherwise it is skipped.

use server::directory::{BindName, Directory, DirectoryConfig, Ldap};
use std::time::Duration;
use zeroize::Zeroizing;

fn dir(bind: BindName) -> Option<Ldap> {
    let url = std::env::var("AKWABA_TEST_LDAP_URL").ok()?;
    Some(
        Ldap::new(DirectoryConfig {
            name: "test".into(),
            url,
            starttls: false,
            bind,
            ca_pem: Vec::new(),
            timeout: Duration::from_secs(5),
        })
        .unwrap(),
    )
}

async fn checks(d: &Ldap) {
    assert_eq!(d.check("jdoe", "jdoe directory pass").await, Ok(true));
    assert_eq!(d.check("jdoe", "wrong").await, Ok(false));
    // An empty password would be an unauthenticated bind: never a success.
    assert_eq!(d.check("jdoe", "").await, Ok(false));
    assert_eq!(d.check("nobody", "jdoe directory pass").await, Ok(false));
    // Injection through the login finds or binds nobody else.
    assert_ne!(d.check("*", "jdoe directory pass").await, Ok(true));
    assert_ne!(
        d.check("jdoe,ou=users", "jdoe directory pass").await,
        Ok(true)
    );
}

#[tokio::test]
async fn template_bind() {
    let Some(d) = dir(BindName::Template(
        "uid={login},ou=people,dc=example,dc=org".into(),
    )) else {
        eprintln!("skipped: AKWABA_TEST_LDAP_URL not set");
        return;
    };
    checks(&d).await;
}

#[tokio::test]
async fn search_then_bind() {
    let Some(d) = dir(BindName::Search {
        base: "dc=example,dc=org".into(),
        filter: "(&(objectClass=inetOrgPerson)(uid={login}))".into(),
        bind_dn: "cn=admin,dc=example,dc=org".into(),
        bind_password: Zeroizing::new("admin directory pass".into()),
    }) else {
        eprintln!("skipped: AKWABA_TEST_LDAP_URL not set");
        return;
    };
    checks(&d).await;
    // A refused service account is an error, not a wrong password.
    let bad = dir(BindName::Search {
        base: "dc=example,dc=org".into(),
        filter: "(uid={login})".into(),
        bind_dn: "cn=admin,dc=example,dc=org".into(),
        bind_password: Zeroizing::new("wrong".into()),
    })
    .unwrap();
    assert!(bad.check("jdoe", "jdoe directory pass").await.is_err());
}
