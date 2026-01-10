"""SQLite multi-client inventory and historical DNS snapshot Time-Machine."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sqlite3
from typing import Any

from dns_flightcheck.email_auth import DomainAudit

DEFAULT_DB_PATH = Path.home() / ".dns-flightcheck" / "state.db"

_SCHEMA_SQL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS clients (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT UNIQUE NOT NULL,
    notes TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS domains (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    client_id INTEGER NOT NULL,
    domain TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(client_id, domain),
    FOREIGN KEY(client_id) REFERENCES clients(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    domain_id INTEGER NOT NULL,
    captured_at TEXT NOT NULL,
    score INTEGER NOT NULL,
    status TEXT NOT NULL,
    audit_json TEXT NOT NULL,
    FOREIGN KEY(domain_id) REFERENCES domains(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_snapshots_domain_time
    ON snapshots(domain_id, captured_at DESC, id DESC);
"""


def resolve_db_path(db_path: str | Path | None = None) -> Path:
    """Resolve the SQLite database path from arg, env var, or default."""
    if db_path is not None:
        return Path(db_path).expanduser()
    env_path = os.environ.get("DNS_FLIGHTCHECK_DB")
    if env_path:
        return Path(env_path).expanduser()
    return DEFAULT_DB_PATH


class InventoryStore:
    """SQLite-backed multi-client domain inventory and snapshot store."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self.db_path = resolve_db_path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self.db_path))
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(_SCHEMA_SQL)
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> InventoryStore:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    @staticmethod
    def _now_iso() -> str:
        return datetime.now(timezone.utc).isoformat()

    def add_client(self, name: str, notes: str = "") -> int:
        """Create a new MSP client record."""
        clean_name = name.strip()
        if not clean_name:
            raise ValueError("Client name cannot be empty")
        try:
            cur = self._conn.execute(
                "INSERT INTO clients (name, notes, created_at) VALUES (?, ?, ?)",
                (clean_name, notes.strip(), self._now_iso()),
            )
            self._conn.commit()
            return int(cur.lastrowid)
        except sqlite3.IntegrityError as exc:
            raise ValueError(f"Client '{clean_name}' already exists") from exc

    def get_or_create_client(self, name: str, notes: str = "") -> int:
        """Return existing client ID or create the client."""
        clean_name = name.strip()
        row = self._conn.execute("SELECT id FROM clients WHERE name = ?", (clean_name,)).fetchone()
        if row is not None:
            return int(row["id"])
        return self.add_client(clean_name, notes=notes)

    def list_clients(self) -> list[dict[str, Any]]:
        """List all clients with domain counts."""
        rows = self._conn.execute(
            """
            SELECT c.id, c.name, c.notes, c.created_at, COUNT(d.id) AS domain_count
            FROM clients c
            LEFT JOIN domains d ON d.client_id = c.id
            GROUP BY c.id
            ORDER BY c.name ASC
            """
        ).fetchall()
        return [dict(r) for r in rows]

    def add_domain(self, client_name: str, domain: str, auto_create_client: bool = False) -> int:
        """Register a domain under a client."""
        clean_client = client_name.strip()
        clean_domain = domain.strip().rstrip(".").lower()
        if not clean_domain:
            raise ValueError("Domain cannot be empty")

        client_row = self._conn.execute("SELECT id FROM clients WHERE name = ?", (clean_client,)).fetchone()
        if client_row is None:
            if auto_create_client:
                client_id = self.add_client(clean_client)
            else:
                raise ValueError(f"Client '{clean_client}' not found. Run 'client add {clean_client}' first.")
        else:
            client_id = int(client_row["id"])

        try:
            cur = self._conn.execute(
                "INSERT INTO domains (client_id, domain, created_at) VALUES (?, ?, ?)",
                (client_id, clean_domain, self._now_iso()),
            )
            self._conn.commit()
            return int(cur.lastrowid)
        except sqlite3.IntegrityError as exc:
            raise ValueError(f"Domain '{clean_domain}' is already registered under client '{clean_client}'") from exc

    def get_client_domains(self, client_name: str) -> list[str]:
        """Return all domain names registered for a given client."""
        rows = self._conn.execute(
            """
            SELECT d.domain
            FROM domains d
            JOIN clients c ON c.id = d.client_id
            WHERE c.name = ?
            ORDER BY d.domain ASC
            """,
            (client_name.strip(),),
        ).fetchall()
        return [str(r["domain"]) for r in rows]

    def list_inventory(self, client_name: str | None = None) -> list[dict[str, Any]]:
        """List all clients and domains with latest snapshot metadata."""
        params: tuple[Any, ...] = ()
        where_clause = ""
        if client_name:
            where_clause = "WHERE c.name = ?"
            params = (client_name.strip(),)

        rows = self._conn.execute(
            f"""
            SELECT
                c.name AS client,
                d.id AS domain_id,
                d.domain AS domain,
                (SELECT COUNT(*) FROM snapshots s WHERE s.domain_id = d.id) AS snapshot_count,
                (SELECT s.captured_at FROM snapshots s WHERE s.domain_id = d.id ORDER BY s.id DESC LIMIT 1) AS last_audit,
                (SELECT s.score FROM snapshots s WHERE s.domain_id = d.id ORDER BY s.id DESC LIMIT 1) AS last_score,
                (SELECT s.status FROM snapshots s WHERE s.domain_id = d.id ORDER BY s.id DESC LIMIT 1) AS last_status
            FROM clients c
            LEFT JOIN domains d ON d.client_id = c.id
            {where_clause}
            ORDER BY c.name ASC, d.domain ASC
            """,
            params,
        ).fetchall()
        return [dict(r) for r in rows]

    def save_snapshot(self, domain: str, audit: DomainAudit, client_name: str | None = None) -> int:
        """Persist a DomainAudit snapshot to SQLite, auto-registering if needed."""
        clean_domain = domain.strip().rstrip(".").lower()
        row = self._conn.execute(
            "SELECT id FROM domains WHERE domain = ? ORDER BY id ASC LIMIT 1",
            (clean_domain,),
        ).fetchone()

        if row is not None and client_name is None:
            domain_id = int(row["id"])
        else:
            target_client = (client_name or "default").strip()
            client_id = self.get_or_create_client(target_client)
            dom_row = self._conn.execute(
                "SELECT id FROM domains WHERE client_id = ? AND domain = ?",
                (client_id, clean_domain),
            ).fetchone()
            if dom_row is not None:
                domain_id = int(dom_row["id"])
            else:
                domain_id = self.add_domain(target_client, clean_domain, auto_create_client=True)

        payload = json.dumps(audit.to_dict(), sort_keys=True)
        cur = self._conn.execute(
            "INSERT INTO snapshots (domain_id, captured_at, score, status, audit_json) VALUES (?, ?, ?, ?, ?)",
            (domain_id, audit.audited_at, audit.score, audit.status, payload),
        )
        self._conn.commit()
        return int(cur.lastrowid)

    def get_snapshots(self, domain: str, limit: int = 10) -> list[dict[str, Any]]:
        """Retrieve historical snapshots for a domain (newest first)."""
        clean_domain = domain.strip().rstrip(".").lower()
        rows = self._conn.execute(
            """
            SELECT s.id, c.name AS client, d.domain, s.captured_at, s.score, s.status, s.audit_json
            FROM snapshots s
            JOIN domains d ON d.id = s.domain_id
            JOIN clients c ON c.id = d.client_id
            WHERE d.domain = ?
            ORDER BY s.id DESC
            LIMIT ?
            """,
            (clean_domain, limit),
        ).fetchall()
        results: list[dict[str, Any]] = []
        for r in rows:
            item = dict(r)
            item["audit"] = json.loads(item.pop("audit_json"))
            results.append(item)
        return results

    def diff_snapshots(
        self,
        domain: str,
        snap_a_id: int | None = None,
        snap_b_id: int | None = None,
    ) -> dict[str, Any]:
        """Compare two historical snapshots for a domain (Time-Machine diff)."""
        snaps = self.get_snapshots(domain, limit=50)
        if len(snaps) < 2 and (snap_a_id is None or snap_b_id is None):
            raise ValueError(f"Need at least 2 snapshots for '{domain}' to compute a diff (found {len(snaps)})")

        by_id = {s["id"]: s for s in snaps}
        if snap_a_id is None or snap_b_id is None:
            newer = snaps[0]
            older = snaps[1]
        else:
            if snap_a_id not in by_id or snap_b_id not in by_id:
                raise ValueError(f"Snapshot ID not found for '{domain}'")
            older = by_id[snap_a_id]
            newer = by_id[snap_b_id]

        a_old = older["audit"]
        a_new = newer["audit"]

        def _mx_set(audit_dict: dict[str, Any]) -> list[str]:
            return sorted(f"{m['priority']} {m['host']}" for m in audit_dict.get("mx", []))

        def _dkim_map(audit_dict: dict[str, Any]) -> dict[str, str]:
            return dict(audit_dict.get("dkim", {}).get("found", {}))

        comparisons: list[tuple[str, Any, Any]] = [
            ("A", sorted(a_old.get("a_records", [])), sorted(a_new.get("a_records", []))),
            ("AAAA", sorted(a_old.get("aaaa_records", [])), sorted(a_new.get("aaaa_records", []))),
            ("NS", sorted(a_old.get("ns_records", [])), sorted(a_new.get("ns_records", []))),
            ("MX", _mx_set(a_old), _mx_set(a_new)),
            ("SPF", (a_old.get("spf") or {}).get("record"), (a_new.get("spf") or {}).get("record")),
            ("DMARC", (a_old.get("dmarc") or {}).get("record"), (a_new.get("dmarc") or {}).get("record")),
            ("DKIM", _dkim_map(a_old), _dkim_map(a_new)),
            ("MTA-STS", (a_old.get("mta_sts") or {}).get("record"), (a_new.get("mta_sts") or {}).get("record")),
        ]

        changes: list[dict[str, Any]] = []
        for field_name, old_val, new_val in comparisons:
            if old_val != new_val:
                changes.append({"field": field_name, "before": old_val, "after": new_val})

        return {
            "domain": domain.strip().rstrip(".").lower(),
            "from_snapshot": {"id": older["id"], "captured_at": older["captured_at"], "score": older["score"]},
            "to_snapshot": {"id": newer["id"], "captured_at": newer["captured_at"], "score": newer["score"]},
            "score_delta": newer["score"] - older["score"],
            "changes": changes,
        }
