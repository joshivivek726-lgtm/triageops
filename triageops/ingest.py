"""Day 1: read Suricata eve.json alerts, validate them, store them in SQLite."""
import json
import sqlite3
import sys
from pathlib import Path
from typing import Optional

from pydantic import BaseModel

DB_PATH = Path("data/triageops.db")


class Alert(BaseModel):
    timestamp: str
    src_ip: str
    src_port: Optional[int] = None
    dest_ip: str
    dest_port: Optional[int] = None
    proto: Optional[str] = None
    signature: str
    signature_id: int
    category: Optional[str] = None
    severity: Optional[int] = None
    mitre_tactics: Optional[str] = None
    mitre_techniques: Optional[str] = None


def parse_alert(event: dict) -> Optional[Alert]:
    """Turn one eve.json line into an Alert. Returns None if it is not an alert."""
    if event.get("event_type") != "alert":
        return None
    a = event.get("alert", {})
    meta = a.get("metadata") or {}
    return Alert(
        timestamp=event["timestamp"],
        src_ip=event["src_ip"],
        src_port=event.get("src_port"),
        dest_ip=event["dest_ip"],
        dest_port=event.get("dest_port"),
        proto=event.get("proto"),
        signature=a.get("signature", "unknown"),
        signature_id=a.get("signature_id", 0),
        category=a.get("category"),
        severity=a.get("severity"),
        mitre_tactics=",".join(meta.get("mitre_tactic_name", [])) or None,
        mitre_techniques=",".join(meta.get("mitre_technique_id", [])) or None,
    )


def init_db(conn: sqlite3.Connection) -> None:
    conn.execute(
        """CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT, src_ip TEXT, src_port INTEGER,
            dest_ip TEXT, dest_port INTEGER, proto TEXT,
            signature TEXT, signature_id INTEGER, category TEXT,
            severity INTEGER, mitre_tactics TEXT, mitre_techniques TEXT,
            UNIQUE(timestamp, src_ip, src_port, dest_ip, dest_port, signature_id)
        )"""
    )


def ingest(eve_path: Path, db_path: Path = DB_PATH) -> tuple[int, int]:
    """Load alerts from eve.json. Returns (inserted, skipped)."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    init_db(conn)
    inserted = skipped = 0
    with open(eve_path) as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                alert = parse_alert(json.loads(line))
            except Exception:
                skipped += 1  # malformed line: skip it, keep going
                continue
            if alert is None:
                continue
            cur = conn.execute(
                """INSERT OR IGNORE INTO alerts
                (timestamp, src_ip, src_port, dest_ip, dest_port, proto,
                 signature, signature_id, category, severity,
                 mitre_tactics, mitre_techniques)
                VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                tuple(alert.model_dump().values()),
            )
            inserted += cur.rowcount
    conn.commit()
    conn.close()
    return inserted, skipped


def summary(db_path: Path = DB_PATH) -> None:
    conn = sqlite3.connect(db_path)
    total = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    print(f"\nTotal alerts in database: {total}\nTop signatures:")
    rows = conn.execute(
        "SELECT signature, COUNT(*) c FROM alerts GROUP BY signature ORDER BY c DESC LIMIT 10"
    )
    for sig, c in rows:
        print(f"  {c:5d}  {sig}")
    conn.close()


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("Usage: python -m triageops.ingest path/to/eve.json")
    ins, skip = ingest(Path(sys.argv[1]))
    print(f"Inserted {ins} new alerts, skipped {skip} malformed lines.")
    summary()
