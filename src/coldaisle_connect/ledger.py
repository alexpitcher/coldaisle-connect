"""Single-instance durable, actor-bound operation state; never stores raw inputs/results."""
import fcntl
import hashlib
import hmac
import os
import sqlite3
import time
import uuid
from pathlib import Path
from .policy import canonical


class Ledger:
    def __init__(self, path, clock=time.time):
        self.clock = clock
        self.lock_fd = None
        if path != ":memory:":
            p = Path(path)
            p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            # Reject symlinks and world/group accessible existing ledgers.
            if p.is_symlink() or (p.exists() and p.stat().st_mode & 0o077):
                raise ValueError("ledger must be an owner-only regular file")
            # Lock a sidecar file: on macOS and BSD, flock on the database itself blocks SQLite.
            fd = os.open(f"{path}.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
            try:
                if os.fstat(fd).st_mode & 0o077:
                    raise ValueError("ledger must be owner-only")
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                self.lock_fd = fd
            except BaseException:
                os.close(fd)
                raise
        if path != ":memory:":
            os.close(os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600))
        self.db = sqlite3.connect(path, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS operations (
          id TEXT PRIMARY KEY, actor TEXT NOT NULL, tool TEXT NOT NULL,
          binding TEXT NOT NULL, state TEXT NOT NULL, created REAL NOT NULL,
          expires REAL NOT NULL, updated REAL NOT NULL, note TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS metadata (key TEXT PRIMARY KEY, value BLOB NOT NULL);
        """)
        self.db.execute("INSERT OR IGNORE INTO metadata VALUES ('hmac', ?)", (os.urandom(32),))
        self.key = self.db.execute("SELECT value FROM metadata WHERE key='hmac'").fetchone()[0]
        # Do not resume a mutation after process loss. Outcome could be unknown.
        self.db.execute("UPDATE operations SET state='unknown', note='Interrupted; inspect live state', updated=? WHERE state='running'", (self.clock(),))

    def actor(self, subject):
        return hmac.new(self.key, subject.encode(), hashlib.sha256).hexdigest()

    def binding(self, value):
        return hmac.new(self.key, canonical(value).encode(), hashlib.sha256).hexdigest()

    def create(self, subject, tool, binding, ttl, state="planned"):
        op = str(uuid.uuid4())
        now = self.clock()
        self.db.execute("INSERT INTO operations VALUES (?,?,?,?,?,?,?,?,?)",
                        (op, self.actor(subject), tool, binding, state, now, now+ttl, now, ""))
        return op

    def get(self, op, subject):
        row = self.db.execute("SELECT id,tool,state,created,expires,updated,note FROM operations WHERE id=? AND actor=?",
                              (op, self.actor(subject))).fetchone()
        if row is None:
            return None
        if row["state"] == "planned" and row["expires"] <= self.clock():
            self.db.execute("UPDATE operations SET state='expired', updated=? WHERE id=? AND state='planned'",
                            (self.clock(), op))
            return self.get(op, subject)
        return dict(row)

    def unresolved(self, subject, binding):
        """True while an identical write is running, or recently ended with an unknown outcome."""
        row = self.db.execute("""SELECT 1 FROM operations WHERE actor=? AND binding=? AND
          (state='running' OR (state='unknown' AND expires>?)) LIMIT 1""",
          (self.actor(subject), binding, self.clock())).fetchone()
        return row is not None

    def claim(self, op, subject, tool, binding):
        now = self.clock()
        cursor = self.db.execute("""UPDATE operations SET state='running', updated=?
          WHERE id=? AND actor=? AND tool=? AND binding=? AND state='planned' AND expires>?""",
          (now, op, self.actor(subject), tool, binding, now))
        return cursor.rowcount == 1

    def finish(self, op, state, note=""):
        if state not in {"succeeded", "failed", "unknown"}:
            raise ValueError("invalid terminal state")
        self.db.execute("UPDATE operations SET state=?, note=?, updated=? WHERE id=? AND state='running'",
                        (state, note, self.clock(), op))

    def list(self, subject):
        ids = self.db.execute("SELECT id FROM operations WHERE actor=? ORDER BY created DESC LIMIT 50", (self.actor(subject),))
        return [self.get(row[0], subject) for row in ids.fetchall()]

    def close(self):
        self.db.close()
        if self.lock_fd is not None:
            os.close(self.lock_fd)
            self.lock_fd = None
