"""Day 2 (part 2): enrich incidents with beaconing stats, an exe-download flag, and a threat-intel lookup."""
import csv
import re
import sqlite3
import statistics
from pathlib import Path

from triageops.correlate import parse_ts

DB_PATH = Path("data/triageops.db")
TI_PATH = Path("data/threat_intel.csv")

MIN_BEACON_ALERTS = 5   # need at least 5 alerts to judge regularity
BEACON_CV_MAX = 0.3     # gaps this regular (low variation) look like a timer
EXE_PATTERN = re.compile(r"\b(exe|dll|executable)\b", re.IGNORECASE)


def beacon_stats(timestamps: list[str]):
    """Return (mean, stdev, cv) of the gaps in seconds between alerts, or None if too few."""
    ts = sorted(parse_ts(t) for t in timestamps)
    gaps = [(b - a).total_seconds() for a, b in zip(ts, ts[1:])]
    if len(gaps) < MIN_BEACON_ALERTS - 1:
        return None
    mean = statistics.mean(gaps)
    if mean == 0:
        return None
    stdev = statistics.pstdev(gaps)
    return mean, stdev, stdev / mean


def is_exe_download(signatures: list[str]) -> bool:
    """Keyword check on signature text (we do not store HTTP or file details)."""
    return any(EXE_PATTERN.search(s) for s in signatures)


def load_blocklist(path: Path = TI_PATH) -> dict[str, str]:
    """Read ip -> source from the CSV. Missing file means an empty blocklist."""
    if not path.exists():
        return {}
    with open(path, newline="") as f:
        return {row["ip"]: row["source"] for row in csv.DictReader(f)}


def enrich(db_path: Path = DB_PATH, ti_path: Path = TI_PATH) -> int:
    blocklist = load_blocklist(ti_path)
    conn = sqlite3.connect(db_path)
    conn.execute("DROP TABLE IF EXISTS incident_enrichment")
    conn.execute(
        """CREATE TABLE incident_enrichment (
            incident_id INTEGER PRIMARY KEY,
            mean_gap_s REAL, stdev_gap_s REAL, cv REAL,
            beacon_like INTEGER, exe_download INTEGER,
            ti_match INTEGER, ti_source TEXT
        )"""
    )
    incidents = conn.execute("SELECT id, peer FROM incidents ORDER BY id").fetchall()
    for inc_id, peer in incidents:
        rows = conn.execute(
            "SELECT timestamp, signature FROM alerts WHERE incident_id = ?", (inc_id,)
        ).fetchall()
        stats = beacon_stats([r[0] for r in rows])
        mean, stdev, cv = stats if stats else (None, None, None)
        beacon = None if cv is None else int(cv <= BEACON_CV_MAX)  # None = not enough data to judge
        exe = int(is_exe_download([r[1] for r in rows]))
        source = blocklist.get(peer)
        conn.execute(
            "INSERT INTO incident_enrichment VALUES (?,?,?,?,?,?,?,?)",
            (inc_id, mean, stdev, cv, beacon, exe, int(source is not None), source),
        )
    conn.commit()
    conn.close()
    return len(incidents)


def show(db_path: Path = DB_PATH) -> None:
    conn = sqlite3.connect(db_path)
    print("\nEnriched incidents:")
    for r in conn.execute(
        """SELECT i.id, i.peer, i.alert_count, e.mean_gap_s, e.cv,
                  e.beacon_like, e.exe_download, e.ti_source
           FROM incidents i JOIN incident_enrichment e ON e.incident_id = i.id
           ORDER BY i.alert_count DESC"""
    ):
        mean = f"{r[3]:.1f}s" if r[3] is not None else "n/a"
        cv = f"{r[4]:.2f}" if r[4] is not None else "n/a"
        print(f"  #{r[0]:<3} peer={r[1]:<16} alerts={r[2]:<4} gap={mean:<9} cv={cv:<5} "
              f"beacon={r[5]} exe={r[6]} intel={r[7]}")
    conn.close()


if __name__ == "__main__":
    n = enrich()
    print(f"Enriched {n} incidents.")
    show()
