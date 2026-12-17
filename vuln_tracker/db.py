import sqlite3
from datetime import date
from .sla import due_date

SCHEMA = """
CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  host TEXT NOT NULL, plugin_id TEXT NOT NULL, plugin_name TEXT NOT NULL,
  cve TEXT NOT NULL DEFAULT '', cvss REAL, severity TEXT NOT NULL,
  port TEXT DEFAULT '', description TEXT DEFAULT '',
  exploit_available INTEGER NOT NULL DEFAULT 0,
  priority_score REAL NOT NULL DEFAULT 0, priority TEXT NOT NULL DEFAULT 'P4',
  owner TEXT NOT NULL DEFAULT 'Unassigned',
  first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, due_date TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'open', closed_at TEXT,
  scan_count INTEGER NOT NULL DEFAULT 1,
  UNIQUE(host, plugin_id, cve)
);
"""

ALLOWED_TRANSITIONS = {
    "open": {"in progress", "retest", "closed"},
    "in progress": {"retest", "closed", "open"},
    "retest": {"closed", "in progress"},
    "closed": {"open"},
}
STATUSES = set(ALLOWED_TRANSITIONS)

def connect(db_path):
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    return conn

def import_findings(conn, findings, scan_date: date, sla, owners):
    """Insert new findings. On a dedup-key conflict (same host, plugin and
    CVE) update last_seen and scan_count instead of creating a second row,
    so first_seen and the original due date are preserved."""
    inserted = duplicates = 0
    for f in findings:
        existing = conn.execute(
            "SELECT id, exploit_available FROM findings WHERE host=? AND plugin_id=? AND cve=?",
            f.dedup_key).fetchone()
        if existing is None:
            owner = owners.get(f.host, "Unassigned")
            due = due_date(scan_date, f.severity, sla).isoformat()
            conn.execute(
                """INSERT INTO findings (host,plugin_id,plugin_name,cve,cvss,severity,port,description,
                   exploit_available,priority_score,priority,owner,first_seen,last_seen,due_date)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (f.host, f.plugin_id, f.plugin_name, f.cve, f.cvss, f.severity, f.port,
                 f.description, int(f.exploit_available), f.priority_score, f.priority,
                 owner, scan_date.isoformat(), scan_date.isoformat(), due))
            inserted += 1
        else:
            exploit = bool(existing["exploit_available"]) or f.exploit_available
            from dataclasses import replace as _replace
            merged = _replace(f, exploit_available=exploit)
            conn.execute(
                """UPDATE findings SET last_seen=?, scan_count=scan_count+1,
                   exploit_available=?, priority_score=?, priority=? WHERE id=?""",
                (scan_date.isoformat(), int(exploit), merged.priority_score,
                 merged.priority, existing["id"]))
            duplicates += 1
    conn.commit()
    return inserted, duplicates

def set_status(conn, finding_id, new_status, on: date):
    if new_status not in STATUSES:
        raise ValueError(f"Unknown status '{new_status}'. Valid: {', '.join(sorted(STATUSES))}")
    row = conn.execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone()
    if row is None:
        raise ValueError(f"No finding with id {finding_id}")
    current = row["status"]
    if new_status == current:
        return row
    if new_status not in ALLOWED_TRANSITIONS[current]:
        raise ValueError(
            f"Invalid status transition: {current} -> {new_status}. "
            f"Allowed from {current}: {', '.join(sorted(ALLOWED_TRANSITIONS[current]))}")
    if new_status == "closed":
        closed_at = on.isoformat()
    elif new_status == "open":
        closed_at = None
    else:
        closed_at = row["closed_at"]
    conn.execute("UPDATE findings SET status=?, closed_at=? WHERE id=?",
                 (new_status, closed_at, finding_id))
    conn.commit()
    return conn.execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone()

def is_overdue(row, as_of: date):
    return row["status"] != "closed" and date.fromisoformat(row["due_date"]) < as_of
