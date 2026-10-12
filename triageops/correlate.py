"""Day 2 (part 1): group related alerts into incidents."""
import ipaddress
import sqlite3
import sys
from datetime import datetime
from pathlib import Path

DB_PATH = Path("data/triageops.db")
WINDOW_SECONDS = 600  # alerts for the same hosts within 10 minutes = same incident


def parse_ts(ts: str) -> datetime:
    return datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%f%z")


def host_pair(src: str, dest: str) -> tuple[str, str]:
    """Return (host, peer). If exactly one side is private, host is the private one."""
    src_priv = ipaddress.ip_address(src).is_private
    dest_priv = ipaddress.ip_address(dest).is_private
    if src_priv and not dest_priv:
        return src, dest
    if dest_priv and not src_priv:
        return dest, src
    return tuple(sorted((src, dest)))


def init_tables(conn: sqlite3.Connection) -> None:
    cols = [r[1] for r in conn.execute("PRAGMA table_info(alerts)")]
    if "incident_id" not in cols:
        conn.execute("ALTER TABLE alerts ADD COLUMN incident_id INTEGER")
    conn.execute("DROP TABLE IF EXISTS incidents")
    conn.execute(
        """CREATE TABLE incidents (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            host TEXT, peer TEXT,
            first_seen TEXT, last_seen TEXT,
            alert_count INTEGER, distinct_signatures INTEGER,
            top_severity INTEGER, top_signature TEXT
        )"""
    )
    conn.execute("UPDATE alerts SET incident_id = NULL")


def correlate(db_path: Path = DB_PATH, window: int = WINDOW_SECONDS) -> tuple[int, int]:
    """Group alerts into incidents. Returns (alerts, incidents)."""
    conn = sqlite3.connect(db_path)
    init_tables(conn)
    rows = conn.execute(
        "SELECT id, timestamp, src_ip, dest_ip, signature, severity FROM alerts"
    ).fetchall()

    by_pair: dict[tuple[str, str], list] = {}
    for rid, ts, src, dest, sig, sev in rows:
        by_pair.setdefault(host_pair(src, dest), []).append((parse_ts(ts), rid, ts, sig, sev))

    n_incidents = 0
    for (host, peer), items in by_pair.items():
        items.sort()
        group = [items[0]]
        groups = []
        for prev, cur in zip(items, items[1:]):
            if (cur[0] - prev[0]).total_seconds() > window:
                groups.append(group)
                group = []
            group.append(cur)
        groups.append(group)

        for g in groups:
            sigs = [x[3] for x in g]
            sevs = [x[4] for x in g if x[4] is not None]
            top_sev = min(sevs) if sevs else None  # Suricata: 1 = most severe
            sev_of = {}
            for x in g:
                sev_of[x[3]] = min(sev_of.get(x[3], 99), x[4] if x[4] is not None else 99)
            top_sig = min(set(sigs), key=lambda s: (sev_of[s], -sigs.count(s), s))
            cur = conn.execute(
                """INSERT INTO incidents
                (host, peer, first_seen, last_seen, alert_count,
                 distinct_signatures, top_severity, top_signature)
                VALUES (?,?,?,?,?,?,?,?)""",
                (host, peer, g[0][2], g[-1][2], len(g), len(set(sigs)), top_sev, top_sig),
            )
            n_incidents += 1
            conn.executemany(
                "UPDATE alerts SET incident_id = ? WHERE id = ?",
                [(cur.lastrowid, x[1]) for x in g],
            )
    conn.commit()
    conn.close()
    return len(rows), n_incidents


def show(db_path: Path = DB_PATH) -> None:
    conn = sqlite3.connect(db_path)
    print("\nIncidents (largest first):")
    for r in conn.execute(
        """SELECT id, host, peer, alert_count, distinct_signatures, top_severity, top_signature
           FROM incidents ORDER BY alert_count DESC LIMIT 10"""
    ):
        print(f"  #{r[0]:<3} {r[1]} <-> {r[2]:<16} alerts={r[3]:<4} sigs={r[4]} sev={r[5]}  {r[6]}")
    conn.close()


if __name__ == "__main__":
    window = int(sys.argv[1]) if len(sys.argv) > 1 else WINDOW_SECONDS
    a, i = correlate(window=window)
    pct = 100 * (a - i) / a if a else 0
    print(f"{a} alerts grouped into {i} incidents ({pct:.1f}% reduction, window={window}s)")
    show()
