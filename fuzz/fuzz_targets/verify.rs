//! Token verification on arbitrary and on mutated tokens.
//!
//! Oracle: no panic on any input, and a token accepted after mutation carries exactly
//! the claims that were signed (JWS encodings are not unique, so the bytes may differ).

#![no_main]

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;
use tokens::{AccessClaims, Alg, KeySet, SignKey};

const ISS: &str = "https://id.example";

static KEYS: LazyLock<KeySet> = LazyLock::new(|| {
    let mut ks = KeySet::new(SignKey::from_p256_scalar(&[3u8; 32]).unwrap());
    ks.retire(SignKey::from_seed(&[7u8; 32]).unwrap());
    ks
});
static ED_ONLY: LazyLock<KeySet> =
    LazyLock::new(|| KeySet::new(SignKey::from_seed(&[7u8; 32]).unwrap()));

fn claims() -> AccessClaims {
    AccessClaims {
        iss: ISS.into(),
        sub: "4".into(),
        aud: "web".into(),
        exp: u64::MAX / 4,
        iat: 0,
        jti: "t".into(),
        ranks: vec![2, 1],
        scope: String::new(),
        cnf: None,
        act: None,
    }
}

#[derive(Arbitrary, Debug)]
enum Input {
    Raw(String),
    Mutated {
        ed25519: bool,
        edits: Vec<(u16, u8)>,
        truncate: Option<u16>,
    },
}

fuzz_target!(|input: Input| {
    match input {
        Input::Raw(s) => {
            let _ = KEYS.verify::<AccessClaims>(&s, ISS, "web");
            let _ = KEYS.verify::<serde_json::Value>(&s, ISS, "web");
        }
        Input::Mutated {
            ed25519,
            edits,
            truncate,
        } => {
            let signer: &KeySet = if ed25519 { &ED_ONLY } else { &KEYS };
            let token = signer.sign(&claims()).unwrap();
            assert_eq!(
                signer.signing_alg(),
                if ed25519 { Alg::EdDSA } else { Alg::ES256 }
            );
            let mut b = token.into_bytes();
            for (at, byte) in edits {
                if !b.is_empty() {
                    let i = usize::from(at) % b.len();
                    b[i] = byte;
                }
            }
            if let Some(n) = truncate {
                b.truncate(usize::from(n));
            }
            let Ok(s) = String::from_utf8(b) else { return };
            if let Ok(c) = KEYS.verify::<AccessClaims>(&s, ISS, "web") {
                assert_eq!(
                    c,
                    claims(),
                    "a mutated token was accepted with other claims"
                );
            }
        }
    }
});
