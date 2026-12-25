"""Changes an agent may propose and only an operator may release.

The service, the console and the CLI share this store; each change of state is one SQLite transaction, so
an approval is consumed once however many times anyone clicks, retries or restarts. Arguments are kept
only until the request is over. The audit table records who did what against which plan, never values.
"""
import json
import os
import sqlite3
import time
from pathlib import Path

OPEN = ("pending", "approved", "dispatched")


class Approvals:
    def __init__(self, path, clock=time.time):
        self.clock = clock
        if path != ":memory:":
            Path(path).parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
            try:
                if os.fstat(fd).st_mode & 0o077:
                    raise ValueError("approvals must be owner-only")
            finally:
                os.close(fd)
        self.db = sqlite3.connect(path, isolation_level=None, timeout=15)
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS requests (
          id TEXT PRIMARY KEY, requester TEXT NOT NULL, subject TEXT NOT NULL, scopes TEXT NOT NULL,
          tool TEXT NOT NULL, arguments TEXT NOT NULL, plan TEXT NOT NULL, digest TEXT NOT NULL,
          created REAL NOT NULL, expires REAL NOT NULL, state TEXT NOT NULL, note TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS audit (
          at REAL NOT NULL, id TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
          digest TEXT NOT NULL, note TEXT NOT NULL
        );
        """)

    def record(self, request, actor, action, note=""):
        self.db.execute("INSERT INTO audit SELECT ?,id,?,?,digest,? FROM requests WHERE id=?",
                        (self.clock(), actor, action, note[:300], request))

    def clear(self, request):
        self.db.execute("UPDATE requests SET subject='', arguments='null' WHERE id=?", (request,))

    def move(self, request, state, sources, actor, note="", live=False):
        """One transition, or False when someone else got there first."""
        marks = ",".join("?" * len(sources))
        guard = " AND expires>?" if live else ""
        self.db.execute("BEGIN IMMEDIATE")
        try:
            moved = self.db.execute(f"UPDATE requests SET state=?, note=? WHERE id=? AND state IN ({marks}){guard}",
                                    (state, note[:500], request, *sources, *([self.clock()] if live else []))).rowcount == 1
            if moved:
                self.record(request, actor, state, note)
                if state not in OPEN:
                    self.clear(request)
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise
        return moved

    def add(self, request, requester, subject, scopes, tool, arguments, plan, digest, expires):
        added = self.db.execute("INSERT OR IGNORE INTO requests VALUES (?,?,?,?,?,?,?,?,?,?,'pending','')",
                                (request, requester, subject, json.dumps(sorted(scopes)), tool, json.dumps(arguments),
                                 json.dumps(plan), digest, self.clock(), expires)).rowcount
        if added:
            self.record(request, requester, "requested")

    def expire(self):
        for row in self.db.execute("SELECT id FROM requests WHERE state IN ('pending','approved') AND expires<=?",
                                   (self.clock(),)).fetchall():
            self.move(row["id"], "expired", ("pending", "approved"), "clock")

    def get(self, request):
        self.expire()
        row = self.db.execute("SELECT * FROM requests WHERE id=?", (request,)).fetchone()
        return dict(row) if row else None

    def listing(self, requester=None, limit=50):
        self.expire()
        where, values = ("WHERE requester=?", (requester,)) if requester else ("", ())
        rows = self.db.execute(f"SELECT id,tool,plan,digest,created,expires,state,note FROM requests {where} "
                               "ORDER BY created DESC LIMIT ?", (*values, limit)).fetchall()
        return [{**dict(row), "plan": json.loads(row["plan"])} for row in rows]

    def audit(self, limit=100):
        rows = self.db.execute("SELECT * FROM audit ORDER BY rowid DESC LIMIT ?", (limit,)).fetchall()
        return [dict(row) for row in rows]

    def take_approved(self):
        """Consume each approval before acting on it, so nothing can run it twice."""
        self.expire()
        rows = [dict(r) for r in self.db.execute("SELECT * FROM requests WHERE state='approved'").fetchall()]
        return [row for row in rows if self.move(row["id"], "dispatched", ("approved",), "service", live=True)]

    def interrupted(self):
        """After a restart, something already dispatched is uncertain and is never sent again."""
        for row in self.db.execute("SELECT id FROM requests WHERE state='dispatched'").fetchall():
            self.move(row["id"], "unknown", ("dispatched",), "service", "Interrupted; inspect live state")

    def close(self):
        self.db.close()
