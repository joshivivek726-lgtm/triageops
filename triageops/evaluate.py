"""Day 6: evaluation harness. Compares the pipeline's output with ground truth from the answers PDF.

Read-only: it never writes to the database. It reports what the data can and cannot show.

Run:  python3 -m triageops.evaluate --out docs/evaluation.md
"""
import argparse
import csv
import re
import sqlite3
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

from triageops import report, review

BAND_ORDER = {"Low": 0, "Medium": 1, "High": 2}
LABEL_COLUMNS = ("incident_key", "peer", "is_malicious", "role", "campaign", "expected_band", "justification")
IOC_COLUMNS = ("ip", "port", "description", "role")

# Keyword rules are deliberately small and literal. They cannot understand negation
# ("no beaconing seen" still counts as a mention), so the report prints the real text.
_BEACON = re.compile(r"\bbeacon|\bperiodic|\bregular(ly)?\b|\bcheck-?in|\bheartbeat", re.I)
_EXE = re.compile(r"executable|\.exe\b|\bpe32\b|\bpe file\b|\bbinary\b|downloaded files?\b|file downloads?\b", re.I)
_IPV4 = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")

CHECKS = ("host_or_peer_named", "beaconing_mentioned", "executable_mentioned", "family_named",
          "unsupported_beaconing", "unsupported_executable", "invented_ip")
CHECK_TITLES = {
    "host_or_peer_named": "Names the host or peer IP",
    "beaconing_mentioned": "Mentions beaconing (when evidence says beaconing)",
    "executable_mentioned": "Mentions the executable (when evidence says download)",
    "family_named": "Names the malware family (when the signature names it)",
    "unsupported_beaconing": "No beaconing claim without evidence",
    "unsupported_executable": "No executable claim without evidence",
    "invented_ip": "No IP address other than host and peer",
}


# ---------- loading ----------

def _read_csv(path, columns):
    with open(path, newline="") as f:
        reader = csv.DictReader(f)
        missing = [c for c in columns if c not in (reader.fieldnames or [])]
        if missing:
            raise ValueError(f"{path} is missing column(s): {', '.join(missing)}")
        return list(reader)


def load_labels(path) -> list:
    rows = _read_csv(path, LABEL_COLUMNS)
    for row in rows:
        if row["expected_band"] not in BAND_ORDER:
            raise ValueError(f"{path}: expected_band must be one of {list(BAND_ORDER)}, got {row['expected_band']!r}")
    return rows


def load_iocs(path) -> list:
    return _read_csv(path, IOC_COLUMNS)


def open_readonly(db_path) -> sqlite3.Connection:
    """Read-only connection: cannot modify the database, and does not create a missing file."""
    return sqlite3.connect(Path(db_path).resolve().as_uri() + "?mode=ro", uri=True)


def alert_ips(conn) -> set:
    rows = conn.execute("SELECT src_ip FROM alerts UNION SELECT dest_ip FROM alerts")
    return {r[0] for r in rows if r[0]}


# ---------- matching ----------

def match_labels(incidents, labels) -> list:
    """Pair every label with its incident. Any mismatch is an error, never silently skipped."""
    keys = [lab["incident_key"] for lab in labels]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate incident_key in the labels file")
    by_key = {i["key"]: i for i in incidents}
    unmatched = [k for k in keys if k not in by_key]
    if unmatched:
        raise ValueError(f"label(s) with no matching incident: {unmatched}")
    unlabeled = [i["id"] for i in incidents if i["key"] not in set(keys)]
    if unlabeled:
        raise ValueError(f"incident(s) with no label: {unlabeled}")
    pairs = []
    for lab in labels:
        incident = by_key[lab["incident_key"]]
        if incident["peer"] != lab["peer"]:
            raise ValueError(f"peer column {lab['peer']!r} disagrees with incident #{incident['id']} peer {incident['peer']!r}")
        pairs.append((incident, lab))
    return pairs


# ---------- metrics ----------

def band_outcome(rule_band, expected) -> str:
    if rule_band not in BAND_ORDER:
        return "unscored"
    diff = BAND_ORDER[rule_band] - BAND_ORDER[expected]
    return "match" if diff == 0 else ("over-triaged" if diff > 0 else "under-triaged")


def band_agreement(pairs):
    rows = [{"id": i["id"], "peer": i["peer"], "score": i["score"], "band": i["band"],
             "expected": lab["expected_band"], "outcome": band_outcome(i["band"], lab["expected_band"])}
            for i, lab in pairs]
    rows.sort(key=lambda r: r["id"])
    counts = Counter(r["outcome"] for r in rows)
    return rows, {k: counts.get(k, 0) for k in ("match", "under-triaged", "over-triaged", "unscored")}


def ioc_coverage(iocs, alert_ips, peers):
    rows = [{"ip": i["ip"], "port": i["port"], "description": i["description"], "role": i["role"],
             "in_alerts": i["ip"] in alert_ips, "has_incident": i["ip"] in peers} for i in iocs]
    counts = {"total": len(rows), "in_alerts": sum(r["in_alerts"] for r in rows),
              "has_incident": sum(r["has_incident"] for r in rows)}
    return rows, counts


def _has_ip(text, ip) -> bool:
    return re.search(rf"(?<![\d.]){re.escape(ip)}(?![\d.])", text) is not None


def check_summary(inc, label) -> dict:
    """pass / fail / n/a for each check. Empty dict when there is no valid AI summary.

    Coverage checks look at the summary only (it is what tells the analyst what happened).
    Unsupported-claim checks look at the summary and the actions (a wrong recommendation misleads too).
    """
    if inc.get("triage_status") != "ok" or not inc.get("summary"):
        return {}
    summary = inc["summary"]
    text = " ".join([summary] + [str(a) for a in inc.get("actions") or []])
    beacon, exe = inc.get("beacon_like"), inc.get("exe_download")
    host, peer = inc["host"], inc["peer"]
    campaign = (label.get("campaign") or "").strip().lower()
    signature = (inc.get("top_signature") or "").lower()

    def verdict(applies, ok):
        return "n/a" if not applies else ("pass" if ok else "fail")

    extra_ips = set(_IPV4.findall(text)) - {host, peer}
    return {
        "host_or_peer_named": verdict(True, _has_ip(summary, host) or _has_ip(summary, peer)),
        "beaconing_mentioned": verdict(beacon == 1, bool(_BEACON.search(summary))),
        "executable_mentioned": verdict(exe == 1, bool(_EXE.search(summary))),
        "family_named": verdict(bool(campaign) and campaign in signature, campaign in summary.lower()),
        "unsupported_beaconing": verdict(beacon == 0, not _BEACON.search(text)),
        "unsupported_executable": verdict(exe == 0, not _EXE.search(text)),
        "invented_ip": verdict(True, not extra_ips),
    }


def check_totals(results) -> dict:
    totals = {c: {"pass": 0, "fail": 0, "n/a": 0} for c in CHECKS}
    for result in results:
        for check, verdict in result.items():
            totals[check][verdict] += 1
    return totals


# ---------- report ----------

def build_report(band_rows, band_counts, cov_rows, cov_counts, checked, generated_at=None) -> str:
    stamp = generated_at or datetime.now(timezone.utc).isoformat(timespec="seconds")
    models = sorted({report.clean(c["inc"].get("model"), 40) for c in checked if c["inc"].get("model")})
    out = [
        "# TriageOps evaluation (Day 6)", "",
        f"Generated: {stamp}",
        f"Model that wrote the AI summaries: {', '.join(models) or 'none'}",
        "Ground truth: data/labels.csv and data/iocs.csv, from the 2019-03-19 answers PDF.",
        "The labels were NOT blind: see data/LABELING_RULES.md.", "",
        "## 1. Rule bands versus labels", "",
        "| Incident | Peer | Rule score | Rule band | Expected band | Result |",
        "|---|---|---|---|---|---|",
    ]
    for r in band_rows:
        out.append(f"| #{r['id']} | {report.clean(r['peer'], 40)} | {report.clean(r['score'], 6)} | "
                   f"{report.clean(r['band'], 10)} | {report.clean(r['expected'], 10)} | {r['outcome']} |")
    n = len(band_rows)
    out += ["", f"Result: {band_counts['match']} of {n} match, {band_counts['under-triaged']} under-triaged, "
                f"{band_counts['over-triaged']} over-triaged, {band_counts['unscored']} unscored.", "",
            "## 2. IOC coverage", "",
            f"{cov_counts['in_alerts']} of {cov_counts['total']} IOC addresses appear in at least one alert; "
            f"{cov_counts['has_incident']} of {cov_counts['total']} are the peer of an incident.",
            "No alert means the Suricata rules did not fire on that traffic, not that nothing happened.", ""]
    missing = [r for r in cov_rows if not r["has_incident"]]
    if missing:
        out += ["IOC addresses with no incident:", "", "| IP | Port | Role | Description |", "|---|---|---|---|"]
        out += [f"| {report.clean(r['ip'], 40)} | {report.clean(r['port'], 8)} | {report.clean(r['role'], 20)} | "
                f"{report.clean(r['description'], 80)} |" for r in missing]
        out.append("")

    results = [c["checks"] for c in checked]
    totals = check_totals(results)
    valid = sum(1 for r in results if r)
    out += ["## 3. AI summaries versus the evidence", "",
            "Rules-only gives a score, its reasons and ATT&CK techniques. Rules plus LLM adds a plain-English "
            "summary and suggested actions. These checks test whether that addition is consistent with the "
            "evidence the pipeline already holds. They are keyword rules, not a judgment of summary quality.", "",
            f"Incidents with a valid AI summary: {valid} of {len(checked)}.", "",
            "| Check | pass | fail | n/a |", "|---|---|---|---|"]
    for check in CHECKS:
        t = totals[check]
        out.append(f"| {CHECK_TITLES[check]} | {t['pass']} | {t['fail']} | {t['n/a']} |")
    out += ["", "Per incident (fail means a problem was found):", "",
            "| Incident | Stated confidence | Failed checks | Which |", "|---|---|---|---|"]
    for c in sorted(checked, key=lambda c: c["inc"]["id"]):
        failed = [k for k, v in c["checks"].items() if v == "fail"]
        which = ", ".join(failed) if failed else ("no valid summary" if not c["checks"] else "none")
        out.append(f"| #{c['inc']['id']} | {report.clean(c['inc'].get('confidence'), 12)} | {len(failed)} | {which} |")
    out += ["", "Stored summaries and actions (read these to confirm the checks are fair):", ""]
    for c in sorted(checked, key=lambda c: c["inc"]["id"]):
        i = c["inc"]
        out.append(f"- Incident #{i['id']}: {report.md_code(i.get('summary'), 600)}")
        out += [f"  - action: {report.md_code(a, 300)}" for a in i.get("actions") or []]
    out += ["", "## 4. What this evaluation cannot show", "",
            "- Five incidents from one capture, one labeler. The labels were not blind.",
            "- Every incident is a real infection, so false positives are not measured, and ranking inside "
            "the High band is not labeled, so rank agreement is not evaluated.",
            "- For these five incidents the rule bands were already visible before labeling: Section 1 "
            "confirms what was known, it does not discover it.",
            "- The summary checks are keyword rules. They cannot understand negation or meaning, and they test "
            "specific failure modes, not whether a summary is good or useful.",
            "- Coverage checks read the summary only; unsupported-claim checks read the summary and the actions.",
            "- Results describe one small model on one run.", ""]
    return "\n".join(out)


# ---------- command line ----------

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate TriageOps output against ground-truth labels.")
    parser.add_argument("--db", default=str(review.DB_PATH))
    parser.add_argument("--labels", default="data/labels.csv")
    parser.add_argument("--iocs", default="data/iocs.csv")
    parser.add_argument("--out", default=None, help="also write the report to this file")
    args = parser.parse_args(argv)
    try:
        conn = open_readonly(args.db)
        incidents = review.load_incidents(conn)
        ips = alert_ips(conn)
        conn.close()
        pairs = match_labels(incidents, load_labels(args.labels))
        iocs = load_iocs(args.iocs)
    except (sqlite3.Error, OSError, ValueError) as exc:
        print(f"Evaluation stopped: {report.clean(exc, 500)}", file=sys.stderr)
        return 1
    band_rows, band_counts = band_agreement(pairs)
    cov_rows, cov_counts = ioc_coverage(iocs, ips, {i["peer"] for i in incidents})
    checked = [{"inc": i, "label": lab, "checks": check_summary(i, lab)} for i, lab in pairs]
    text = build_report(band_rows, band_counts, cov_rows, cov_counts, checked)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(text)
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
