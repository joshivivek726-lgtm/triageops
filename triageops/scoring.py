"""Day 3: transparent rule-based severity score (0-100) and ATT&CK mapping per incident."""
import json
import re
import sqlite3
from datetime import datetime
from pathlib import Path

DB_PATH = Path("data/triageops.db")

# Keyword -> (technique id, technique name, tactic). Analyst-assigned mapping, to be reviewed.
ATTACK_RULES = [
    (re.compile(r"macro", re.I),
     ("T1204.002", "User Execution: Malicious File", "Execution")),
    (re.compile(r"\b(exe|dll|executable)\b|MZ Response", re.I),
     ("T1105", "Ingress Tool Transfer", "Command and Control")),
    (re.compile(r"\b(ssl|tls)\b", re.I),
     ("T1573", "Encrypted Channel", "Command and Control")),
    (re.compile(r"\bc2\b|beacon|remcos", re.I),
     ("T1071", "Application Layer Protocol", "Command and Control")),
]
BEACON_TECHNIQUE = ("T1071", "Application Layer Protocol", "Command and Control")


KNOWN = {t[0]: t for _, t in ATTACK_RULES}


def map_attack(signatures: list[str], beacon_like, suricata_ids=()) -> list[dict]:
    """Return ATT&CK techniques from signature text, beacon timing, and Suricata's own metadata."""
    found = {}
    for tid in suricata_ids:
        found[tid] = KNOWN.get(tid, (tid, "(name not in local table)", "unknown"))
    for sig in signatures:
        for pattern, tech in ATTACK_RULES:
            if pattern.search(sig):
                found[tech[0]] = tech
    if beacon_like == 1:
        found[BEACON_TECHNIQUE[0]] = BEACON_TECHNIQUE
    return [{"id": t[0], "name": t[1], "tactic": t[2]} for t in sorted(found.values())]


BURST_GAP_S = 1.0            # candidate change: alerts within this gap belong to one burst
MULTISTAGE_MIN_BURSTS = 2    # candidate change: multi-stage points also need this many bursts


def count_bursts(timestamps) -> int:
    """Runs of alerts in which each alert is at most BURST_GAP_S after the previous one."""
    times = sorted(datetime.fromisoformat(t) for t in timestamps if t)
    if not times:
        return 0
    bursts = 1
    for prev, cur in zip(times, times[1:]):
        if (cur - prev).total_seconds() > BURST_GAP_S:
            bursts += 1
    return bursts


def score_incident(row, signatures: list[str], bursts=None) -> tuple[int, list[str]]:
    """Add up points from fixed rules. Every point comes with a written reason.

    bursts=None keeps the frozen rule (no burst condition). score_all always passes the burst count.
    """
    pts = 0
    reasons = []

    def add(p: int, why: str) -> None:
        nonlocal pts
        pts += p
        reasons.append(f"+{p}: {why}")

    sev_points = {1: 30, 2: 20, 3: 10}.get(row["top_severity"], 0)
    if sev_points:
        add(sev_points, f"top Suricata severity is {row['top_severity']} (1 = most severe)")
    if row["exe_download"]:
        add(25, "executable download signatures present")
    if row["beacon_like"]:
        add(30, f"regular timing (CV {row['cv']:.2f}, about {row['mean_gap_s']:.0f}s between alerts)")
    ti = row["ti_source"]
    if ti and not ti.startswith("TEST"):  # test entries never raise a real score
        add(20, f"threat-intel match ({ti})")
    if any(s.startswith("ET MALWARE") for s in signatures):
        add(15, "at least one ET MALWARE signature")
    if row["alert_count"] >= 50:
        add(10, f"high alert volume ({row['alert_count']} alerts)")
    elif row["alert_count"] >= 10:
        add(5, f"moderate alert volume ({row['alert_count']} alerts)")
    multistage_bursts_ok = bursts is None or bursts >= MULTISTAGE_MIN_BURSTS
    if row["distinct_signatures"] >= 5 and multistage_bursts_ok:
        add(10, f"{row['distinct_signatures']} different signatures fired (multi-stage evidence)")
    return min(pts, 100), reasons


def band(score: int) -> str:
    return "High" if score >= 70 else "Medium" if score >= 40 else "Low"


def score_all(db_path: Path = DB_PATH) -> int:
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("DROP TABLE IF EXISTS incident_scores")
    conn.execute(
        """CREATE TABLE incident_scores (
            incident_id INTEGER PRIMARY KEY,
            score INTEGER, band TEXT, reasons TEXT, techniques TEXT
        )"""
    )
    incidents = conn.execute(
        """SELECT i.*, e.mean_gap_s, e.cv, e.beacon_like, e.exe_download, e.ti_source
           FROM incidents i JOIN incident_enrichment e ON e.incident_id = i.id
           ORDER BY i.id"""
    ).fetchall()
    for row in incidents:
        sigs = [r[0] for r in conn.execute(
            "SELECT signature FROM alerts WHERE incident_id = ?", (row["id"],))]
        stamps = [r[0] for r in conn.execute(
            "SELECT timestamp FROM alerts WHERE incident_id = ?", (row["id"],))]
        score, reasons = score_incident(row, sigs, bursts=count_bursts(stamps))
        suri_ids = {t for (m,) in conn.execute(
            "SELECT DISTINCT mitre_techniques FROM alerts "
            "WHERE incident_id = ? AND mitre_techniques IS NOT NULL",
            (row["id"],)) for t in m.split(",")}
        techniques = map_attack(sigs, row["beacon_like"], sorted(suri_ids))
        conn.execute(
            "INSERT INTO incident_scores VALUES (?,?,?,?,?)",
            (row["id"], score, band(score), json.dumps(reasons), json.dumps(techniques)),
        )
    conn.commit()
    conn.close()
    return len(incidents)


def show(db_path: Path = DB_PATH) -> None:
    conn = sqlite3.connect(db_path)
    for inc_id, peer, score, bnd, reasons, techs in conn.execute(
        """SELECT i.id, i.peer, s.score, s.band, s.reasons, s.techniques
           FROM incidents i JOIN incident_scores s ON s.incident_id = i.id
           ORDER BY s.score DESC, i.id"""
    ):
        ids = ", ".join(t["id"] for t in json.loads(techs)) or "none"
        print(f"\n#{inc_id}  peer={peer}  score={score}  {bnd}  ATT&CK: {ids}")
        for r in json.loads(reasons):
            print(f"    {r}")
    conn.close()


if __name__ == "__main__":
    n = score_all()
    print(f"Scored {n} incidents.")
    show()
