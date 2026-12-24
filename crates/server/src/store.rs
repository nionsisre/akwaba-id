//! Durable storage of the journal in SQLite.
//!
//! Two tables: `journal` (events appended in order, one transaction per request) and
//! `snapshot` (one row: the state after event `upto`). Loading reads the snapshot and
//! replays the later events. Compaction writes a new snapshot and deletes the events
//! it covers, in one transaction. WAL mode and `synchronous=FULL`: a request is
//! answered only after its events are on disk.

use crate::journal::{Event, Mem, apply};
use rusqlite::{Connection, OptionalExtension, params};

const SCHEMA_VERSION: &str = "1";
/// Write a snapshot once this many events have accumulated after the last one.
pub const COMPACT_EVERY: u64 = 10_000;

pub struct Store {
    conn: Connection,
    since_snapshot: u64,
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

#[cfg(unix)]
fn create_private(path: &str) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
    {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        Err(e) => Err(format!("{path}: {e}")),
    }
}

#[cfg(not(unix))]
fn create_private(_: &str) -> Result<(), String> {
    Ok(())
}

impl Store {
    /// Open (creating if needed, readable by the owner only) and load the state.
    pub fn open(path: &str) -> Result<(Store, Mem, bool), String> {
        create_private(path)?;
        let conn = Connection::open(path).map_err(err)?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(err)?;
        conn.pragma_update(None, "synchronous", "FULL")
            .map_err(err)?;
        // Deleted content is overwritten with zeros, not left in free pages.
        conn.pragma_update(None, "secure_delete", "ON")
            .map_err(err)?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS snapshot (id INTEGER PRIMARY KEY CHECK (id = 1),
                 upto INTEGER NOT NULL, state TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS journal (seq INTEGER PRIMARY KEY AUTOINCREMENT,
                 event TEXT NOT NULL);",
        )
        .map_err(err)?;
        let v: Option<String> = conn
            .query_row("SELECT v FROM meta WHERE k = 'schema'", [], |r| r.get(0))
            .optional()
            .map_err(err)?;
        match v.as_deref() {
            None => {
                conn.execute(
                    "INSERT INTO meta (k, v) VALUES ('schema', ?1)",
                    [SCHEMA_VERSION],
                )
                .map_err(err)?;
            }
            Some(SCHEMA_VERSION) => {}
            Some(other) => return Err(format!("{path}: unknown schema version {other}")),
        }
        let mut store = Store {
            conn,
            since_snapshot: 0,
        };
        let (mem, empty) = store.load()?;
        Ok((store, mem, empty))
    }

    /// Rebuild the state: snapshot, then every later event through `apply`.
    /// Also reports whether the store holds nothing at all.
    pub fn load(&mut self) -> Result<(Mem, bool), String> {
        let snap: Option<(i64, String)> = self
            .conn
            .query_row("SELECT upto, state FROM snapshot WHERE id = 1", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()
            .map_err(err)?;
        let (upto, mut mem) = match &snap {
            Some((u, s)) => (
                *u,
                serde_json::from_str::<Mem>(s).map_err(|e| format!("snapshot: {e}"))?,
            ),
            None => (0, Mem::default()),
        };
        let mut stmt = self
            .conn
            .prepare("SELECT seq, event FROM journal WHERE seq > ?1 ORDER BY seq")
            .map_err(err)?;
        let rows = stmt
            .query_map([upto], |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?))
            })
            .map_err(err)?;
        let mut n = 0;
        for row in rows {
            let (seq, text) = row.map_err(err)?;
            let ev: Event =
                serde_json::from_str(&text).map_err(|e| format!("journal entry {seq}: {e}"))?;
            apply(&mut mem, &ev);
            n += 1;
        }
        self.since_snapshot = n;
        Ok((mem, snap.is_none() && n == 0))
    }

    /// Append the events of one request, atomically.
    pub fn append(&mut self, events: &[Event]) -> Result<(), String> {
        let tx = self.conn.transaction().map_err(err)?;
        {
            let mut stmt = tx
                .prepare_cached("INSERT INTO journal (event) VALUES (?1)")
                .map_err(err)?;
            for ev in events {
                stmt.execute([serde_json::to_string(ev).map_err(err)?])
                    .map_err(err)?;
            }
        }
        tx.commit().map_err(err)?;
        self.since_snapshot += events.len() as u64;
        Ok(())
    }

    pub fn needs_compaction(&self) -> bool {
        self.since_snapshot >= COMPACT_EVERY
    }

    /// Replace the journal by a snapshot of `mem`, which must be the state after the last
    /// appended event.
    pub fn compact(&mut self, mem: &Mem) -> Result<(), String> {
        let state = serde_json::to_string(mem).map_err(err)?;
        let tx = self.conn.transaction().map_err(err)?;
        let upto: i64 = tx
            .query_row("SELECT COALESCE(MAX(seq), 0) FROM journal", [], |r| {
                r.get(0)
            })
            .map_err(err)?;
        let prev: i64 = tx
            .query_row("SELECT upto FROM snapshot WHERE id = 1", [], |r| r.get(0))
            .optional()
            .map_err(err)?
            .unwrap_or(0);
        let upto = upto.max(prev);
        tx.execute(
            "INSERT INTO snapshot (id, upto, state) VALUES (1, ?1, ?2)
             ON CONFLICT (id) DO UPDATE SET upto = excluded.upto, state = excluded.state",
            params![upto, state],
        )
        .map_err(err)?;
        tx.execute("DELETE FROM journal WHERE seq <= ?1", [upto])
            .map_err(err)?;
        tx.commit().map_err(err)?;
        self.since_snapshot = 0;
        Ok(())
    }
}

impl Store {
    /// Compact, then checkpoint the write-ahead log into the database and truncate it:
    /// afterwards no superseded event (an old password hash, a deleted account's
    /// e-mail) is left anywhere in the database files.
    pub fn erase_history(&mut self, mem: &Mem) -> Result<(), String> {
        self.compact(mem)?;
        self.conn
            .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
            .map_err(err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::journal::{Event, Pending};

    fn db() -> String {
        let mut r = [0u8; 8];
        getrandom::fill(&mut r).unwrap();
        std::env::temp_dir()
            .join(format!("idp-store-{}.db", u64::from_le_bytes(r)))
            .to_string_lossy()
            .into_owned()
    }

    fn pending(i: u64) -> Event {
        Event::PendingNew {
            key: format!("k{i}"),
            p: Pending {
                client_id: "web".into(),
                redirect_uri: "https://app.example/cb".into(),
                state: None,
                nonce: None,
                challenge: "c".repeat(43),
                scope: "openid".into(),
                expires_at: 1000 + i,
                attempts: 0,
            },
        }
    }

    #[test]
    fn compaction_preserves_the_state() {
        let path = db();
        let (mut s, mut live, empty) = Store::open(&path).unwrap();
        assert!(empty);
        let step = |s: &mut Store, live: &mut Mem, ev: Event| {
            s.append(std::slice::from_ref(&ev)).unwrap();
            apply(live, &ev);
        };
        for i in 0..5 {
            step(&mut s, &mut live, pending(i));
        }
        s.compact(&live).unwrap();
        step(&mut s, &mut live, Event::PendingDrop { key: "k1".into() });
        step(&mut s, &mut live, Event::Purge { now: 1003 });
        s.compact(&live).unwrap();
        step(&mut s, &mut live, pending(9));
        drop(s);
        let (_, loaded, empty) = Store::open(&path).unwrap();
        assert!(!empty);
        assert_eq!(loaded, live);
        // k0 to k3 expired at 1003, k1 dropped: k4 and k9 remain.
        assert_eq!(loaded.pending.len(), 2);
        for ext in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{path}{ext}"));
        }
    }

    #[test]
    fn unknown_schema_is_refused() {
        let path = db();
        drop(Store::open(&path).unwrap());
        let c = Connection::open(&path).unwrap();
        c.execute("UPDATE meta SET v = '99' WHERE k = 'schema'", [])
            .unwrap();
        drop(c);
        assert!(Store::open(&path).is_err());
        for ext in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{path}{ext}"));
        }
    }
}
