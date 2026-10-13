"""Day 5: report export and display helpers. Pure functions, no Streamlit, so they can be unit-tested.

Everything that came from network logs, the LLM, or an analyst is untrusted text.
It is cleaned before display and placed inside code spans in the Markdown report.
"""
import csv
import io
import re
from datetime import datetime, timezone

_NON_PRINTABLE = re.compile(r"[^\x20-\x7E]")


def clean(text, limit=300) -> str:
    """Printable ASCII only, no angle brackets, one line, capped in length."""
    s = "" if text is None else str(text)
    s = _NON_PRINTABLE.sub(" ", s).replace("<", "").replace(">", "")
    return " ".join(s.split())[:limit]


def flag_text(flags, limit=120) -> str:
    """Detector flags as one cleaned line. Accepts a list (normal) or a plain string."""
    if isinstance(flags, (list, tuple)):
        flags = ", ".join(str(f) for f in flags)
    return clean(flags, limit)


def md_code(text, limit=300) -> str:
    """Untrusted text inside an inline code span, so Markdown links and formatting stay inert."""
    return "`" + clean(text, limit).replace("`", "'") + "`"


def technique_label(t) -> str:
    if isinstance(t, dict):
        return clean(f"{t.get('id', '?')} {t.get('name', '')} ({t.get('tactic', '')})", 120)
    return clean(t, 120)


def _yes_no(value) -> str:
    if value is None:
        return "unknown"
    return "yes" if value else "no"


def review_text(inc) -> str:
    r = inc.get("review")
    if not r:
        return "unreviewed"
    text = clean(r["decision"], 20)
    if r.get("override_band"):
        text += f" (analyst band: {clean(r['override_band'], 10)})"
    return text


def evidence_rows(inc) -> list:
    """(label, value) pairs shown next to the AI summary. All values are already cleaned."""
    beacon = inc.get("beacon_like")
    if beacon is None:
        timing = "unknown (fewer than 5 alerts)"
    else:
        timing = "yes" if beacon else "no"
        if inc.get("cv") is not None and inc.get("mean_gap_s") is not None:
            timing += f" (CV {inc['cv']:.2f}, mean gap {inc['mean_gap_s']:.1f}s)"
    if inc.get("ti_match"):
        source = clean(inc.get("ti_source"), 60)
        intel = "test entry only, not a real match" if source.upper().startswith("TEST") else f"match: {source}"
    else:
        intel = "no match"
    return [
        ("Alerts", clean(inc.get("alert_count"), 12)),
        ("Distinct signatures", clean(inc.get("distinct_signatures"), 12)),
        ("Top Suricata severity", clean(inc.get("top_severity"), 12)),
        ("Top signature", clean(inc.get("top_signature"), 120)),
        ("First seen", clean(inc.get("first_seen"), 40)),
        ("Last seen", clean(inc.get("last_seen"), 40)),
        ("Regular timing (beacon-like)", timing),
        ("Executable-download signatures", _yes_no(inc.get("exe_download"))),
        ("Threat intel", intel),
    ]


def build_markdown(incidents, generated_at=None) -> str:
    stamp = generated_at or datetime.now(timezone.utc).isoformat(timespec="seconds")
    lines = [
        "# TriageOps incident report", "",
        f"Generated: {stamp}",
        f"Incidents in this report: {len(incidents)}", "",
        "Scores come from transparent rules. AI summaries are unverified and must be",
        "checked against the evidence. Analyst decisions never change the rule score.", "",
    ]
    for inc in incidents:
        score = "n/a" if inc.get("score") is None else inc["score"]
        lines += [f"## Incident {inc['id']}: score {score} ({clean(inc.get('band') or 'unscored', 10)})", ""]
        lines.append(f"- Host: {md_code(inc['host'], 60)}  Peer: {md_code(inc['peer'], 60)}")
        lines.append(f"- Analyst review: {review_text(inc)}")
        review = inc.get("review")
        if review and review.get("note"):
            lines.append(f"- Analyst note: {md_code(review['note'], 1000)}")
        if inc.get("flags"):
            lines.append(f"- WARNING: injection hint flagged in signature text: {md_code(flag_text(inc['flags']), 120)}")
        lines += ["", "Evidence:"]
        lines += [f"- {label}: {md_code(value, 120)}" for label, value in evidence_rows(inc)]
        if inc.get("reasons"):
            lines += ["", "Why this score:"] + [f"- {md_code(r, 200)}" for r in inc["reasons"]]
        if inc.get("techniques"):
            lines += ["", "ATT&CK techniques (suggested mapping):"]
            lines += [f"- {md_code(technique_label(t), 120)}" for t in inc["techniques"]]
        lines.append("")
        status = inc.get("triage_status")
        if status == "ok":
            lines.append(f"AI summary (model {md_code(inc.get('model'), 40)}, unverified):")
            lines.append(f"- {md_code(inc.get('summary'), 600)}")
            lines += [f"- Suggested action: {md_code(a, 300)}" for a in inc.get("actions", [])]
        elif status:
            lines.append(f"No valid AI summary (status: {md_code(status, 30)}). Rule score only.")
        else:
            lines.append("No AI triage was run for this incident.")
        lines.append("")
    return "\n".join(lines)


CSV_COLUMNS = ["incident_id", "host", "peer", "first_seen", "last_seen", "alert_count",
               "score", "band", "techniques", "review", "analyst_band", "analyst_note",
               "injection_flag"]


def _csv_safe(value):
    """Stop spreadsheet formula injection: text starting with = + - @ is prefixed with an apostrophe."""
    if isinstance(value, str):
        value = clean(value, 1000)
        if value[:1] in ("=", "+", "-", "@"):
            value = "'" + value
    return value


def build_csv(incidents) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(CSV_COLUMNS)
    for inc in incidents:
        review = inc.get("review") or {}
        tech_ids = ";".join(
            str(t.get("id", "?")) if isinstance(t, dict) else str(t) for t in inc.get("techniques", [])
        )
        row = [
            inc["id"], inc["host"], inc["peer"], inc["first_seen"], inc["last_seen"],
            inc["alert_count"], inc["score"], inc["band"], tech_ids,
            review.get("decision", "unreviewed"), review.get("override_band"),
            review.get("note"), "yes" if inc.get("flags") else "no",
        ]
        writer.writerow([_csv_safe(v) for v in row])
    return buf.getvalue()
