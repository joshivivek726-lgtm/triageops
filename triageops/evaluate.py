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

from triageops import report, review, scoring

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
        kind, key = row["is_malicious"], row["incident_key"]
        if kind not in ("yes", "unconfirmed"):
            raise ValueError(f"{path}: is_malicious must be 'yes' or 'unconfirmed', got {kind!r}")
        if kind == "unconfirmed":
            if row["expected_band"] != "Low" or row["role"] or row["campaign"]:
                raise ValueError(f"{path}: unconfirmed rows must be Low with no role or campaign ({key})")
        elif not (row["role"] and row["campaign"]):
            raise ValueError(f"{path}: confirmed rows need role and campaign ({key})")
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
    """Rule band versus label for every incident. Counts cover confirmed (is_malicious = yes) incidents only.
    Unconfirmed incidents keep their own outcome labels and are reported separately."""
    rows = []
    for i, lab in pairs:
        kind = lab.get("is_malicious", "yes")
        outcome = band_outcome(i["band"], lab["expected_band"])
        if kind == "unconfirmed" and outcome != "unscored":
            outcome = "unconfirmed: Low" if outcome == "match" else "unconfirmed: above Low"
        rows.append({"id": i["id"], "peer": i["peer"], "score": i["score"], "band": i["band"],
                     "expected": lab["expected_band"], "malicious": kind, "outcome": outcome})
    rows.sort(key=lambda r: r["id"])
    counts = Counter(r["outcome"] for r in rows if r["malicious"] == "yes")
    return rows, {k: counts.get(k, 0) for k in ("match", "under-triaged", "over-triaged", "unscored")}


def unconfirmed_summary(rows) -> dict:
    unc = [r for r in rows if r.get("malicious") == "unconfirmed"]
    return {"total": len(unc), "above_low": sum(1 for r in unc if r["outcome"] == "unconfirmed: above Low")}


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


# ---------- robustness: leave-one-rule-out ----------

_POINTS = re.compile(r"^\+(\d+):")


def reason_points(reasons) -> list:
    """Points from reason strings such as '+30: top Suricata severity is 1'."""
    points = []
    for reason in reasons:
        match = _POINTS.match(str(reason).strip())
        if not match:
            raise ValueError(f"cannot read points from reason {reason!r}")
        points.append(int(match.group(1)))
    return points


def band_floors() -> dict:
    """Lowest score of each band, read from scoring.band so the thresholds live in one place."""
    floors = {}
    for score in range(101):
        floors.setdefault(scoring.band(score), score)
    return floors


def sensitivity(inc):
    """Does removing one rule's points change the band? Returns None for an unscored incident."""
    if inc.get("score") is None:
        return None
    points = reason_points(inc.get("reasons") or [])
    total = sum(points)
    if min(total, 100) != inc["score"]:
        raise ValueError(f"reasons of incident #{inc['id']} add up to {min(total, 100)} "
                         f"but the stored score is {inc['score']}")
    band = scoring.band(inc["score"])
    if band != inc.get("band"):
        raise ValueError(f"stored band {inc.get('band')!r} of incident #{inc['id']} "
                         f"does not match its score {inc['score']}")
    detail = []
    for p in points:
        new_band = scoring.band(min(total - p, 100))
        if new_band != band:
            detail.append((p, new_band))
    return {"id": inc["id"], "score": inc["score"], "band": band, "rules": len(points),
            "flips": len(detail), "headroom": inc["score"] - band_floors()[band], "detail": detail}


def robustness(incidents):
    rows = [r for r in (sensitivity(i) for i in incidents) if r]
    rows.sort(key=lambda r: r["id"])
    totals = {"incidents": len(rows), "removals": sum(r["rules"] for r in rows),
              "flips": sum(r["flips"] for r in rows),
              "incidents_with_flip": sum(1 for r in rows if r["flips"])}
    return rows, totals


# ---------- report ----------

DEFAULT_GROUND_TRUTH = "Ground truth: data/labels.csv and data/iocs.csv, from the 2019-03-19 answers PDF."
DEFAULT_LABELING_NOTE = "The labels were NOT blind: see data/LABELING_RULES.md."


def build_report(band_rows, band_counts, cov_rows, cov_counts, checked, robustness=None, generated_at=None,
                 ground_truth=DEFAULT_GROUND_TRUTH, labeling_note=DEFAULT_LABELING_NOTE) -> str:
    stamp = generated_at or datetime.now(timezone.utc).isoformat(timespec="seconds")
    models = sorted({report.clean(c["inc"].get("model"), 40) for c in checked if c["inc"].get("model")})
    confirmed = [r for r in band_rows if r.get("malicious", "yes") == "yes"]
    unconfirmed = [r for r in band_rows if r.get("malicious", "yes") == "unconfirmed"]
    unc = unconfirmed_summary(band_rows)
    out = [
        "# TriageOps evaluation", "",
        f"Generated: {stamp}",
        f"Model that wrote the AI summaries: {', '.join(models) or 'none'}",
        ground_truth,
        labeling_note, "",
        "## 1. Rule bands versus confirmed labels", "",
        "| Incident | Peer | Rule score | Rule band | Expected band | Result |",
        "|---|---|---|---|---|---|",
    ]
    for r in confirmed:
        out.append(f"| #{r['id']} | {report.clean(r['peer'], 40)} | {report.clean(r['score'], 6)} | "
                   f"{report.clean(r['band'], 10)} | {report.clean(r['expected'], 10)} | {r['outcome']} |")
    n = len(confirmed)
    out += ["", f"Result: {band_counts['match']} of {n} match, {band_counts['under-triaged']} under-triaged, "
                f"{band_counts['over-triaged']} over-triaged, {band_counts['unscored']} unscored.", "",
            "## 1b. Unconfirmed incidents (not confirmed as malicious)", "",
            "These incidents are not on the answers' list of malicious activity. Unconfirmed does not mean benign. "
            "A rule band above Low is not confirmed as wrong: the answers may simply not list all activity. "
            "They are shown here and are not counted in section 1.", ""]
    if unconfirmed:
        out += ["| Incident | Peer | Rule score | Rule band | Result |", "|---|---|---|---|---|"]
        out += [f"| #{r['id']} | {report.clean(r['peer'], 40)} | {report.clean(r['score'], 6)} | "
                f"{report.clean(r['band'], 10)} | {r['outcome']} |" for r in unconfirmed]
        out += ["", f"Result: {unc['above_low']} of {unc['total']} unconfirmed incidents are scored above Low.", ""]
    else:
        out += ["None in this capture.", ""]
    out += ["## 2. IOC coverage", "",
            f"{cov_counts['in_alerts']} of {cov_counts['total']} IOC addresses appear in at least one alert; "
            f"{cov_counts['has_incident']} of {cov_counts['total']} are the peer of an incident.",
            "No alert means the Suricata rules did not fire on that traffic, not that nothing happened.", ""]
    missing = [r for r in cov_rows if not r["has_incident"]]
    if missing:
        out += ["IOC addresses with no incident:", "", "| IP | Port | Role | Description |", "|---|---|---|---|"]
        out += [f"| {report.clean(r['ip'], 40)} | {report.clean(r['port'], 8)} | {report.clean(r['role'], 20)} | "
                f"{report.clean(r['description'], 80)} |" for r in missing]
        out.append("")

    if robustness is not None:
        r_rows, r_totals = robustness
        out += ["## 3. Robustness of the rule bands (leave-one-rule-out)", "",
                "For each incident, one rule's points are removed at a time and the band is recomputed with the "
                "same thresholds scoring.py uses. A band that flips often depends on a few large weights. "
                "This shows brittleness, not that a band is wrong.", "",
                "| Incident | Score | Band | Rules | Points above band floor | Removals that change the band | Which |",
                "|---|---|---|---|---|---|---|"]
        for r in r_rows:
            which = "; ".join(f"-{p} gives {b}" for p, b in r["detail"]) or "none"
            out.append(f"| #{r['id']} | {r['score']} | {r['band']} | {r['rules']} | {r['headroom']} | "
                       f"{r['flips']} | {which} |")
        out += ["", f"Result: {r_totals['flips']} of {r_totals['removals']} single-rule removals change a band; "
                    f"{r_totals['incidents_with_flip']} of {r_totals['incidents']} incidents change band under "
                    "at least one removal.", ""]

    results = [c["checks"] for c in checked]
    totals = check_totals(results)
    valid = sum(1 for r in results if r)
    out += ["## 4. AI summaries versus the evidence", "",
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
    out += ["", "## 5. What this evaluation cannot show", ""]
    if unconfirmed:
        out.append(f"- {len(unconfirmed)} incident(s) are unconfirmed. They are not confirmed false positives, "
                   "and they cannot be measured as false positives either way.")
    else:
        out.append("- Every incident here is confirmed malicious, so false positives are not measured, and "
                   "ranking inside the High band is not labeled, so rank agreement is not evaluated.")
    out += [f"- {labeling_note}",
            f"- {len(band_rows)} incidents from one capture, one labeler.",
            "- The robustness check shows how much a band depends on single rules. It does not show that a "
            "band is right or wrong.",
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
    parser.add_argument("--ground-truth", default=DEFAULT_GROUND_TRUTH,
                        help="one line saying where the ground truth came from")
    parser.add_argument("--labeling-note", default=DEFAULT_LABELING_NOTE,
                        help="one line saying how and when the labels were written")
    args = parser.parse_args(argv)
    try:
        conn = open_readonly(args.db)
        incidents = review.load_incidents(conn)
        ips = alert_ips(conn)
        conn.close()
        pairs = match_labels(incidents, load_labels(args.labels))
        iocs = load_iocs(args.iocs)
        robust = robustness([i for i, _ in pairs])
    except (sqlite3.Error, OSError, ValueError) as exc:
        print(f"Evaluation stopped: {report.clean(exc, 500)}", file=sys.stderr)
        return 1
    band_rows, band_counts = band_agreement(pairs)
    cov_rows, cov_counts = ioc_coverage(iocs, ips, {i["peer"] for i in incidents})
    checked = [{"inc": i, "label": lab, "checks": check_summary(i, lab)} for i, lab in pairs]
    text = build_report(band_rows, band_counts, cov_rows, cov_counts, checked, robustness=robust,
                        ground_truth=args.ground_truth, labeling_note=args.labeling_note)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(text)
    print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
