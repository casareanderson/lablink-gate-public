"""SQLite storage: passkeys, setup tokens, requests, issued certificates, revocations."""
from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import threading
import time
from pathlib import Path

WAL_CHECKPOINT_INTERVAL = 60.0     # seconds between WAL checkpoints

SCHEMA = """
CREATE TABLE IF NOT EXISTS credentials (
    id TEXT PRIMARY KEY,            -- base64url credential ID
    public_key BLOB NOT NULL,
    sign_count INTEGER NOT NULL,
    name TEXT NOT NULL,
    prf_enabled INTEGER,            -- NULL = unknown
    created REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS setup_tokens (
    token_hash TEXT PRIMARY KEY,
    expires REAL NOT NULL,
    used INTEGER NOT NULL DEFAULT 0,
    challenge BLOB
);
CREATE TABLE IF NOT EXISTS requests (
    id TEXT PRIMARY KEY,
    device_id TEXT NOT NULL,
    device_name TEXT NOT NULL,
    public_key TEXT NOT NULL,
    words TEXT NOT NULL,
    profiles TEXT NOT NULL,         -- JSON list
    source_ip TEXT NOT NULL,
    created REAL NOT NULL,
    expires REAL NOT NULL,
    secret_hash TEXT NOT NULL,
    state TEXT NOT NULL,            -- pending | approved | denied | revoked
    challenge BLOB,
    hours INTEGER,
    decided_by TEXT,
    decided REAL,
    delivered REAL
);
CREATE INDEX IF NOT EXISTS requests_device ON requests(device_id, created);
CREATE INDEX IF NOT EXISTS requests_source ON requests(source_ip, created);
CREATE TABLE IF NOT EXISTS certs (
    serial INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id TEXT NOT NULL,
    device_id TEXT NOT NULL,
    profile TEXT NOT NULL,
    key_id TEXT NOT NULL,
    valid_before REAL NOT NULL,
    cert TEXT,
    issued REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS revoked (
    device_id TEXT PRIMARY KEY,
    revoked REAL NOT NULL,
    reason TEXT
);
CREATE TABLE IF NOT EXISTS oidc_logins (
    state TEXT PRIMARY KEY,         -- one login attempt, bound to one request
    nonce TEXT NOT NULL,
    code_verifier TEXT NOT NULL,
    request_id TEXT NOT NULL,
    decision TEXT NOT NULL,
    hours INTEGER NOT NULL,
    words TEXT NOT NULL,
    sso_user TEXT,
    created REAL NOT NULL,
    used INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS challenges (
    challenge BLOB PRIMARY KEY,
    purpose TEXT NOT NULL,
    expires REAL NOT NULL
);
"""


def hash_secret(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def new_id(nbytes: int = 16) -> str:
    return secrets.token_urlsafe(nbytes)


class Store:
    def __init__(self, path: Path, clock=time.time):
        self.path = Path(path)
        self.clock = clock
        self._lock = threading.RLock()
        self.db = sqlite3.connect(str(self.path), check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript(SCHEMA)

    # -- helpers -----------------------------------------------------------
    def tx(self):
        store = self

        class _Tx:
            def __enter__(self_inner):
                store._lock.acquire()
                try:
                    store.db.execute("BEGIN IMMEDIATE")
                except BaseException:
                    store._lock.release()   # __exit__ does not run when __enter__ fails
                    raise
                return store.db

            def __exit__(self_inner, exc_type, *_):
                try:
                    store.db.execute("ROLLBACK" if exc_type else "COMMIT")
                finally:
                    store._lock.release()
                return False

        return _Tx()

    # All threads share one connection, so a read must hold the lock until its rows are
    # fetched. Otherwise another thread's query can replace the result halfway through.
    def _one(self, sql: str, args=()):
        with self._lock:
            return self.db.execute(sql, args).fetchone()

    def _all(self, sql: str, args=()):
        with self._lock:
            return self.db.execute(sql, args).fetchall()

    def now(self) -> float:
        return self.clock()

    # -- WAL checkpointing -------------------------------------------------
    def checkpoint_wal(self) -> tuple[int, int, int]:
        """Checkpoint and truncate the WAL so it cannot grow without limit."""
        with self._lock:
            return self.db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()

    def start_wal_checkpointing(self) -> threading.Event:
        """Run the WAL checkpoint every WAL_CHECKPOINT_INTERVAL seconds in the background."""
        stop = threading.Event()
        threading.Thread(target=self._wal_checkpoint_loop, args=(stop,),
                         daemon=True, name="wal-checkpoint").start()
        return stop

    def _wal_checkpoint_loop(self, stop: threading.Event) -> None:
        while not stop.wait(WAL_CHECKPOINT_INTERVAL):
            self.checkpoint_wal()

    # -- setup tokens ------------------------------------------------------
    def create_setup_token(self, ttl: int) -> str:
        token = secrets.token_urlsafe(18)
        with self.tx() as db:
            db.execute("INSERT INTO setup_tokens(token_hash, expires) VALUES (?, ?)",
                       (hash_secret(token), self.now() + ttl))
        return token

    def setup_token_row(self, token: str):
        row = self._one("SELECT * FROM setup_tokens WHERE token_hash = ?",
                        (hash_secret(token),))
        if row is None or row["used"] or row["expires"] < self.now():
            return None
        return row

    def set_setup_challenge(self, token: str, challenge: bytes) -> None:
        with self.tx() as db:
            db.execute("UPDATE setup_tokens SET challenge = ? WHERE token_hash = ?",
                       (challenge, hash_secret(token)))

    def use_setup_token(self, token: str) -> bool:
        with self.tx() as db:
            cur = db.execute("UPDATE setup_tokens SET used = 1, challenge = NULL "
                             "WHERE token_hash = ? AND used = 0 AND expires >= ?",
                             (hash_secret(token), self.now()))
            return cur.rowcount == 1

    # -- passkeys ----------------------------------------------------------
    def add_credential(self, cred_id: str, public_key: bytes, sign_count: int,
                       name: str, prf_enabled: bool | None) -> None:
        with self.tx() as db:
            db.execute("INSERT INTO credentials VALUES (?, ?, ?, ?, ?, ?)",
                       (cred_id, public_key, sign_count, name,
                        None if prf_enabled is None else int(prf_enabled), self.now()))

    def credentials(self):
        return self._all("SELECT * FROM credentials ORDER BY created")

    def credential(self, cred_id: str):
        return self._one("SELECT * FROM credentials WHERE id = ?", (cred_id,))

    def update_sign_count(self, cred_id: str, count: int) -> None:
        with self.tx() as db:
            db.execute("UPDATE credentials SET sign_count = ? WHERE id = ?", (count, cred_id))

    def remove_credential(self, cred_id: str) -> bool:
        with self.tx() as db:
            return db.execute("DELETE FROM credentials WHERE id = ?", (cred_id,)).rowcount == 1

    # -- loose challenges (PRF test) ---------------------------------------
    def add_challenge(self, challenge: bytes, purpose: str, ttl: int = 300) -> None:
        with self.tx() as db:
            db.execute("DELETE FROM challenges WHERE expires < ?", (self.now(),))
            db.execute("INSERT INTO challenges VALUES (?, ?, ?)",
                       (challenge, purpose, self.now() + ttl))

    def take_challenge(self, challenge: bytes, purpose: str) -> bool:
        with self.tx() as db:
            cur = db.execute("DELETE FROM challenges WHERE challenge = ? AND purpose = ? "
                             "AND expires >= ?", (challenge, purpose, self.now()))
            return cur.rowcount == 1

    # -- OIDC logins (plan 2 approvals) --------------------------------------
    def add_oidc_login(self, state, nonce, code_verifier, request_id, decision, hours, words,
                       sso_user):
        with self.tx() as db:
            db.execute("DELETE FROM oidc_logins WHERE created < ?", (self.now() - 3600,))
            db.execute("INSERT INTO oidc_logins(state, nonce, code_verifier, request_id, decision, "
                       "hours, words, sso_user, created) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                       (state, nonce, code_verifier, request_id, decision, hours, words, sso_user,
                        self.now()))

    def take_oidc_login(self, state: str, max_age: int):
        """Return and burn a login attempt; None if unknown, used or too old."""
        with self.tx() as db:
            row = db.execute("SELECT * FROM oidc_logins WHERE state = ?", (state,)).fetchone()
            if row is None or row["used"] or row["created"] < self.now() - max_age:
                return None
            db.execute("UPDATE oidc_logins SET used = 1 WHERE state = ?", (state,))
            return row

    # -- requests ----------------------------------------------------------
    def count_recent(self, column: str, value: str, window: int = 3600) -> int:
        assert column in ("device_id", "source_ip")
        return self._one(f"SELECT COUNT(*) FROM requests WHERE {column} = ? AND created > ?",
                               (value, self.now() - window))[0]

    def count_device_source(self, device_id: str, source_ip: str, window: int = 3600) -> int:
        return self._one("SELECT COUNT(*) FROM requests WHERE device_id = ? AND source_ip = ? "
                         "AND created > ?", (device_id, source_ip, self.now() - window))[0]

    def count_pending_source(self, source_ip: str) -> int:
        return self._one("SELECT COUNT(*) FROM requests WHERE state = 'pending' AND source_ip = ? "
                         "AND expires > ?", (source_ip, self.now()))[0]

    def count_pending(self) -> int:
        return self._one("SELECT COUNT(*) FROM requests WHERE state = 'pending' "
                               "AND expires > ?", (self.now(),))[0]

    def create_request(self, device_id, device_name, public_key, words, profiles,
                       source_ip, ttl) -> tuple[str, str]:
        request_id, secret = new_id(), new_id(24)
        now = self.now()
        with self.tx() as db:
            db.execute(
                "INSERT INTO requests(id, device_id, device_name, public_key, words, profiles, "
                "source_ip, created, expires, secret_hash, state) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending')",
                (request_id, device_id, device_name, public_key, words, json.dumps(profiles),
                 source_ip, now, now + ttl, hash_secret(secret)))
        return request_id, secret

    def request(self, request_id: str):
        return self._one("SELECT * FROM requests WHERE id = ?", (request_id,))

    def set_request_challenge(self, request_id: str, challenge: bytes) -> bool:
        with self.tx() as db:
            cur = db.execute("UPDATE requests SET challenge = ? WHERE id = ? AND state = 'pending' "
                             "AND expires > ?", (challenge, request_id, self.now()))
            return cur.rowcount == 1

    def take_request_challenge(self, request_id: str) -> bytes | None:
        """Return and clear the stored challenge, so an assertion is usable once."""
        with self.tx() as db:
            row = db.execute("SELECT challenge FROM requests WHERE id = ?", (request_id,)).fetchone()
            if row is None or row["challenge"] is None:
                return None
            db.execute("UPDATE requests SET challenge = NULL WHERE id = ?", (request_id,))
            return row["challenge"]

    def decide(self, request_id: str, state: str, decided_by: str, hours: int | None,
               public_key: str, words: str) -> bool:
        """Move a pending, unexpired request to approved/denied. True only for the first caller.

        public_key and words are what the approver was shown; they must still match the row."""
        assert state in ("approved", "denied")
        with self.tx() as db:
            cur = db.execute("UPDATE requests SET state = ?, decided_by = ?, decided = ?, hours = ? "
                             "WHERE id = ? AND state = 'pending' AND expires > ? "
                             "AND public_key = ? AND words = ?",
                             (state, decided_by, self.now(), hours, request_id, self.now(),
                              public_key, words))
            return cur.rowcount == 1

    def mark_delivered(self, request_id: str) -> None:
        with self.tx() as db:
            db.execute("UPDATE requests SET delivered = COALESCE(delivered, ?) WHERE id = ?",
                       (self.now(), request_id))

    def recent_requests(self, limit: int = 20):
        return self._all("SELECT * FROM requests ORDER BY created DESC LIMIT ?",
                               (limit,))

    # -- certificates ------------------------------------------------------
    def next_serial(self, request_id, device_id, profile, valid_before) -> tuple[int, str]:
        with self.tx() as db:
            cur = db.execute("INSERT INTO certs(request_id, device_id, profile, key_id, "
                             "valid_before, issued) VALUES (?, ?, ?, '', ?, ?)",
                             (request_id, device_id, profile, valid_before, self.now()))
            serial = cur.lastrowid
            key_id = f"lablink:{device_id}:{request_id}"
            db.execute("UPDATE certs SET key_id = ? WHERE serial = ?", (key_id, serial))
        return serial, key_id

    def store_cert(self, serial: int, cert: str) -> None:
        with self.tx() as db:
            db.execute("UPDATE certs SET cert = ? WHERE serial = ?", (cert, serial))

    def certs_for_request(self, request_id: str):
        return self._all("SELECT * FROM certs WHERE request_id = ? AND cert IS NOT NULL "
                               "ORDER BY serial", (request_id,))

    def certs_for_device(self, device_id: str):
        return self._all("SELECT * FROM certs WHERE device_id = ? ORDER BY serial",
                               (device_id,))

    # -- revocation --------------------------------------------------------
    def revoke(self, device_id: str, reason: str) -> None:
        with self.tx() as db:
            db.execute("INSERT OR REPLACE INTO revoked VALUES (?, ?, ?)",
                       (device_id, self.now(), reason))
            db.execute("UPDATE requests SET state = 'revoked' WHERE device_id = ? "
                       "AND state IN ('pending', 'approved')", (device_id,))

    def is_revoked(self, device_id: str) -> bool:
        return self._one("SELECT 1 FROM revoked WHERE device_id = ?",
                               (device_id,)) is not None

    def revoked_certs(self):
        return self._all("SELECT certs.* FROM certs JOIN revoked USING (device_id) "
                               "ORDER BY serial")

    def revoked_devices(self):
        return self._all("SELECT * FROM revoked ORDER BY revoked")
