//! Rate limits, in memory (a restart forgets them, which only ever helps a legitimate
//! person).
//!
//! * Per login: after `FREE_FAILURES` failed passwords for the same login, each new
//!   attempt waits twice as long as the previous one, up to `MAX_WAIT`. It applies to
//!   any login string, existing or not, so it tells nothing about which accounts exist;
//!   a passkey still signs in meanwhile. A success clears it.
//! * Per client address: a token bucket on requests that change state (`POST`, `PUT`,
//!   `DELETE`), `BUCKET` requests at once, refilled by one every `REFILL` seconds.
//!
//! Both tables are bounded; the oldest entries go first.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;

pub const FREE_FAILURES: u32 = 5;
pub const MAX_WAIT: u64 = 15 * 60;
pub const BUCKET: u64 = 60;
pub const REFILL: u64 = 1;
const MAX_ENTRIES: usize = 100_000;

#[derive(Clone, Copy, Debug)]
struct Backoff {
    failures: u32,
    /// No attempt before this time.
    until: u64,
    last: u64,
}

#[derive(Clone, Copy, Debug)]
struct Bucket {
    tokens: u64,
    at: u64,
}

#[derive(Default)]
pub struct Limits {
    logins: Mutex<HashMap<String, Backoff>>,
    ips: Mutex<HashMap<IpAddr, Bucket>>,
}

fn bounded<K: Clone + Eq + std::hash::Hash, V>(m: &mut HashMap<K, V>, age: impl Fn(&V) -> u64) {
    if m.len() >= MAX_ENTRIES {
        let mut v: Vec<(K, u64)> = m.iter().map(|(k, x)| (k.clone(), age(x))).collect();
        v.sort_by_key(|(_, a)| *a);
        for (k, _) in v.into_iter().take(MAX_ENTRIES / 10) {
            m.remove(&k);
        }
    }
}

impl Limits {
    /// Seconds to wait before `login` may try a password again (0: now).
    pub fn login_wait(&self, login: &str, now: u64) -> u64 {
        let g = self.logins.lock().unwrap_or_else(|e| e.into_inner());
        g.get(login).map_or(0, |b| b.until.saturating_sub(now))
    }

    pub fn login_failed(&self, login: &str, now: u64) {
        let mut g = self.logins.lock().unwrap_or_else(|e| e.into_inner());
        bounded(&mut g, |b| b.last);
        let b = g.entry(login.to_owned()).or_insert(Backoff {
            failures: 0,
            until: 0,
            last: now,
        });
        // Failures long past are forgiven.
        if now.saturating_sub(b.last) > MAX_WAIT * 4 {
            b.failures = 0;
        }
        b.failures = b.failures.saturating_add(1);
        b.last = now;
        if b.failures >= FREE_FAILURES {
            let wait = 1u64
                .checked_shl(b.failures - FREE_FAILURES)
                .unwrap_or(MAX_WAIT)
                .min(MAX_WAIT);
            b.until = now + wait;
        }
    }

    pub fn login_succeeded(&self, login: &str) {
        let mut g = self.logins.lock().unwrap_or_else(|e| e.into_inner());
        g.remove(login);
    }

    /// Take one request from the address's bucket; `false`: over the limit.
    pub fn ip_allows(&self, ip: IpAddr, now: u64) -> bool {
        let mut g = self.ips.lock().unwrap_or_else(|e| e.into_inner());
        bounded(&mut g, |b| b.at);
        let b = g.entry(ip).or_insert(Bucket {
            tokens: BUCKET,
            at: now,
        });
        let refill = now.saturating_sub(b.at) / REFILL;
        if refill > 0 {
            b.tokens = (b.tokens + refill).min(BUCKET);
            b.at = now;
        }
        if b.tokens == 0 {
            return false;
        }
        b.tokens -= 1;
        true
    }
}

/// The client address: the connection's peer, or, when the peer is a trusted proxy, the
/// last address of `X-Forwarded-For` that is not itself a trusted proxy.
pub fn client_ip(
    peer: Option<IpAddr>,
    forwarded: Option<&str>,
    trusted: &[IpAddr],
) -> Option<IpAddr> {
    let peer = peer?;
    if !trusted.contains(&peer) {
        return Some(peer);
    }
    let Some(f) = forwarded else {
        return Some(peer);
    };
    let mut last = peer;
    for a in f.rsplit(',') {
        let Ok(ip) = a.trim().parse::<IpAddr>() else {
            return Some(last);
        };
        if !trusted.contains(&ip) {
            return Some(ip);
        }
        last = ip;
    }
    Some(last)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_grows_and_clears() {
        let l = Limits::default();
        for _ in 0..FREE_FAILURES - 1 {
            l.login_failed("alice", 100);
        }
        assert_eq!(l.login_wait("alice", 100), 0);
        l.login_failed("alice", 100);
        assert_eq!(l.login_wait("alice", 100), 1);
        l.login_failed("alice", 101);
        assert_eq!(l.login_wait("alice", 101), 2);
        for _ in 0..30 {
            l.login_failed("alice", 200);
        }
        assert_eq!(l.login_wait("alice", 200), MAX_WAIT);
        assert_eq!(l.login_wait("bob", 200), 0, "per login");
        l.login_succeeded("alice");
        assert_eq!(l.login_wait("alice", 200), 0);
    }

    #[test]
    fn buckets_refill() {
        let l = Limits::default();
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        for _ in 0..BUCKET {
            assert!(l.ip_allows(ip, 10));
        }
        assert!(!l.ip_allows(ip, 10));
        assert!(l.ip_allows("192.0.2.2".parse().unwrap(), 10));
        assert!(l.ip_allows(ip, 10 + REFILL));
        assert!(!l.ip_allows(ip, 10 + REFILL));
    }

    #[test]
    fn forwarded_only_through_trusted_proxies() {
        let p: IpAddr = "10.0.0.1".parse().unwrap();
        let c: IpAddr = "198.51.100.7".parse().unwrap();
        // Not a trusted proxy: the header is ignored.
        assert_eq!(client_ip(Some(c), Some("1.2.3.4"), &[p]), Some(c));
        assert_eq!(
            client_ip(Some(p), Some("1.2.3.4, 198.51.100.7"), &[p]),
            Some(c)
        );
        // A forged left part cannot hide the real client.
        assert_eq!(
            client_ip(Some(p), Some("garbage, 198.51.100.7"), &[p]),
            Some(c)
        );
        assert_eq!(client_ip(Some(p), None, &[p]), Some(p));
        assert_eq!(client_ip(None, Some("1.2.3.4"), &[p]), None);
    }
}
