"""SQLite storage for past email authentication checks.

Only DNS records and findings are stored — no passwords, no email
content, nothing private. A domain's public DNS records are public
information.
"""

import json
import sqlite3
from datetime import datetime, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS audits (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    domain TEXT NOT NULL,
    score INTEGER,
    grade TEXT,
    spoofable INTEGER,
    spf_found INTEGER,
    dkim_found INTEGER,
    dmarc_found INTEGER,
    findings_json TEXT NOT NULL,
    records_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""


def connect(path):
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(path):
    conn = connect(path)
    conn.executescript(SCHEMA)
    conn.commit()
    return conn


def _records_summary(audit):
    return {
        "spf": audit.get("spf", {}),
        "dkim": audit.get("dkim", {}),
        "dmarc": audit.get("dmarc", {}),
        "mx": audit.get("mx", {}),
    }


def save_audit(conn, audit):
    cur = conn.execute(
        "INSERT INTO audits (domain, score, grade, spoofable,"
        " spf_found, dkim_found, dmarc_found,"
        " findings_json, records_json, created_at)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (
            audit.get("domain", ""),
            audit.get("score"),
            audit.get("grade"),
            1 if audit.get("spoofable") else 0,
            1 if audit.get("spf", {}).get("found") else 0,
            1 if audit.get("dkim", {}).get("found") else 0,
            1 if audit.get("dmarc", {}).get("found") else 0,
            json.dumps(audit.get("findings", [])),
            json.dumps(_records_summary(audit)),
            datetime.now(timezone.utc).isoformat(),
        ),
    )
    conn.commit()
    return cur.lastrowid


def list_audits(conn, limit=20):
    rows = conn.execute(
        "SELECT id, domain, score, grade, spoofable, spf_found,"
        " dkim_found, dmarc_found, created_at"
        " FROM audits ORDER BY id DESC LIMIT ?",
        (limit,),
    ).fetchall()
    return [dict(r) for r in rows]


def get_audit(conn, audit_id):
    row = conn.execute("SELECT * FROM audits WHERE id = ?", (audit_id,)).fetchone()
    if row is None:
        return None
    audit = dict(row)
    audit["findings"] = json.loads(audit["findings_json"])
    records = json.loads(audit["records_json"])
    audit["spf"] = records.get("spf", {})
    audit["dkim"] = records.get("dkim", {})
    audit["dmarc"] = records.get("dmarc", {})
    audit["mx"] = records.get("mx", {})
    audit["spoofable"] = bool(audit["spoofable"])
    audit["counts"] = {}
    for finding in audit["findings"]:
        sev = finding.get("severity", "info")
        audit["counts"][sev] = audit["counts"].get(sev, 0) + 1
    audit["error"] = None
    return audit
