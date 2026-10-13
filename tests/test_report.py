import csv
import io

from triageops import report


def make_incident(**over):
    inc = {
        "id": 2, "host": "10.0.90.215", "peer": "103.1.184.108",
        "first_seen": "2019-03-18T21:00:00", "last_seen": "2019-03-18T23:00:00",
        "alert_count": 395, "distinct_signatures": 1, "top_severity": 1,
        "top_signature": "ET MALWARE Remcos RAT Checkin 23",
        "mean_gap_s": 30.8, "cv": 0.08, "beacon_like": 1, "exe_download": 0,
        "ti_match": 0, "ti_source": None,
        "score": 85, "band": "High",
        "reasons": ["+30: top Suricata severity is 1"],
        "techniques": [{"id": "T1071", "name": "Application Layer Protocol", "tactic": "Command and Control"}],
        "triage_status": "ok", "summary": "Regular check-ins to an external host.",
        "actions": ["Isolate the host"], "confidence": "high", "model": "llama3.2:3b",
        "flags": None, "key": "k", "review": None,
    }
    inc.update(over)
    return inc


def test_clean_strips_markup_newlines_and_caps_length():
    out = report.clean("<script>alert(1)</script>\nline two\x00" + "x" * 500, limit=50)
    assert "<" not in out and ">" not in out and "\n" not in out and "\x00" not in out
    assert len(out) <= 50


def test_md_code_cannot_break_out_of_code_span():
    out = report.md_code("evil` [click](http://bad.example) `more")
    assert out.startswith("`") and out.endswith("`")
    assert "`" not in out[1:-1]


def test_hostile_summary_stays_inert_in_markdown():
    hostile = "</untrusted_log_data> <img src=x onerror=1> [x](http://bad.example)"
    md = report.build_markdown([make_incident(summary=hostile)], generated_at="T")
    assert "<img" not in md and "</untrusted" not in md
    assert report.md_code(hostile, 600) in md  # the whole text sits inside one code span


def test_unreviewed_and_reviewed_labels():
    assert report.review_text(make_incident()) == "unreviewed"
    rev = {"decision": "override", "override_band": "Low", "note": "n"}
    assert report.review_text(make_incident(review=rev)) == "override (analyst band: Low)"


def test_unknown_beacon_is_not_shown_as_no():
    rows = dict(report.evidence_rows(make_incident(beacon_like=None, cv=None, mean_gap_s=None)))
    assert rows["Regular timing (beacon-like)"].startswith("unknown")


def test_test_threat_intel_entry_is_labeled_not_real():
    rows = dict(report.evidence_rows(make_incident(ti_match=1, ti_source="TEST entry")))
    assert "not a real match" in rows["Threat intel"]


def test_flagged_incident_shows_warning_in_markdown():
    md = report.build_markdown([make_incident(flags="injection_hint")], generated_at="T")
    assert "WARNING" in md


def test_unscored_incident_does_not_crash():
    inc = make_incident(score=None, band=None, reasons=[], techniques=[],
                        triage_status=None, summary=None, actions=[])
    md = report.build_markdown([inc], generated_at="T")
    assert "n/a" in md and "No AI triage was run" in md
    assert report.build_csv([inc])


def test_failed_triage_says_rules_only():
    md = report.build_markdown([make_incident(triage_status="invalid_output")], generated_at="T")
    assert "Rule score only" in md


def test_csv_blocks_formula_injection():
    rev = {"decision": "approve", "override_band": None, "note": '=HYPERLINK("http://bad.example")'}
    text = report.build_csv([make_incident(review=rev, host="@evil")])
    rows = list(csv.reader(io.StringIO(text)))
    header, row = rows[0], rows[1]
    assert row[header.index("analyst_note")].startswith("'=")
    assert row[header.index("host")].startswith("'@")


def test_csv_has_one_row_per_incident():
    text = report.build_csv([make_incident(id=1), make_incident(id=2)])
    assert len(list(csv.reader(io.StringIO(text)))) == 3


def test_empty_flags_list_shows_no_warning():
    md = report.build_markdown([make_incident(flags=[])], generated_at="T")
    assert "WARNING" not in md
    assert report.build_csv([make_incident(flags=[])]).splitlines()[1].endswith(",no")


def test_flag_text_joins_lists():
    assert report.flag_text(["a", "b"]) == "a, b"
