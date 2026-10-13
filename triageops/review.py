"""Day 5: data layer for the dashboard. No Streamlit here, so it can be unit-tested."""
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

DB_PATH = Path("data/triageops.db")
DECISIONS = ("approve", "override", "escalate")
BANDS = ("High", "Medium", "Low")
MAX_NOTE = 1000


def incident_key(host, peer, first_seen) -> str:
    """Stable identity for an incident. Survives correlate.py rebuilding the table."""
    return f"{host}|{peer}|{first_seen}"


def open_db(db_path: Path = DB_PATH) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    init_review_table(conn)
    return conn


def init_review_table(conn: sqlite3.Connection) -> None:
    # Append-only: every decision is a new row, so there is an audit trail.
    conn.execute(
        """CREATE TABLE IF NOT EXISTS incident_reviews (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            incident_key TEXT NOT NULL,
            decision TEXT NOT NULL,
            override_band TEXT,
            note TEXT,
            reviewed_at TEXT NOT NULL
        )"""
    )
    conn.commit()


def add_review(conn, key, decision, note="", override_band=None) -> None:
    """Record an analyst decision. Never touches the rule score."""
    if decision not in DECISIONS:
        raise ValueError(f"decision must be one of {DECISIONS}")
    note = (note or "").strip()
    if len(note) > MAX_NOTE:
        raise ValueError(f"note is longer than {MAX_NOTE} characters")
    if decision == "override":
        if override_band not in BANDS:
            raise ValueError(f"override needs a band: {BANDS}")
        if not note:
            raise ValueError("override needs a written reason")
    else:
        override_band = None
    conn.execute(
        "INSERT INTO incident_reviews (incident_key, decision, override_band, note, reviewed_at)"
        " VALUES (?,?,?,?,?)",
        (key, decision, override_band, note,
         datetime.now(timezone.utc).isoformat(timespec="seconds")),
    )
    conn.commit()


def latest_reviews(conn) -> dict:
    """Newest review per incident key (later rows overwrite earlier ones)."""
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute("SELECT * FROM incident_reviews ORDER BY id ASC").fetchall()
    except sqlite3.OperationalError:  # table not created yet: the dashboard has never opened this database
        return {}
    return {r["incident_key"]: dict(r) for r in rows}


def _json_list(text) -> list:
    """Parse a JSON list stored as text. Anything unexpected becomes an empty list."""
    if not text:
        return []
    try:
        value = json.loads(text)
    except (TypeError, ValueError):
        return []
    return value if isinstance(value, list) else []


def _flag_list(text) -> list:
    """Parse the flags column into a list. NULL, '', 'null' and '[]' all mean no flags.
    Text that is not a JSON list is kept as a single flag, so a real warning is never dropped."""
    if text is None:
        return []
    s = str(text).strip()
    if not s:
        return []
    try:
        value = json.loads(s)
    except ValueError:
        return [s]
    if not value:
        return []
    if isinstance(value, list):
        return [str(v) for v in value if v not in (None, "")]
    return [s]


_SQL = """
SELECT i.id, i.host, i.peer, i.first_seen, i.last_seen, i.alert_count,
       i.distinct_signatures, i.top_severity, i.top_signature,
       e.mean_gap_s, e.cv, e.beacon_like, e.exe_download, e.ti_match, e.ti_source,
       s.score, s.band, s.reasons, s.techniques,
       t.status AS triage_status, t.summary, t.actions, t.confidence,
       t.model, t.flags
FROM incidents i
LEFT JOIN incident_enrichment e ON e.incident_id = i.id
LEFT JOIN incident_scores s     ON s.incident_id = i.id
LEFT JOIN incident_triage t     ON t.incident_id = i.id
ORDER BY s.score DESC, i.id ASC
"""


def load_incidents(conn) -> list:
    """All incidents with evidence, score, LLM triage and latest review, highest score first."""
    conn.row_factory = sqlite3.Row
    reviews = latest_reviews(conn)
    out = []
    for row in conn.execute(_SQL):
        d = dict(row)
        d["key"] = incident_key(d["host"], d["peer"], d["first_seen"])
        d["reasons"] = _json_list(d["reasons"])
        d["techniques"] = _json_list(d["techniques"])
        d["actions"] = _json_list(d["actions"])
        d["flags"] = _flag_list(d["flags"])
        d["review"] = reviews.get(d["key"])
        out.append(d)
    return out
