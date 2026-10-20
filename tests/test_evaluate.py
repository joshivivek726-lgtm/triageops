import csv
import hashlib
import sqlite3
from pathlib import Path

import pytest

from triageops import evaluate

# ---------- helpers ----------

def inc(**over):
    base = {
        "id": 1, "host": "10.0.0.1", "peer": "1.2.3.4", "key": "10.0.0.1|1.2.3.4|t1",
        "score": 80, "band": "High", "top_signature": "ET INFO something",
        "beacon_like": None, "exe_download": None, "triage_status": "ok",
        "summary": "Incident on host 10.0.0.1.", "actions": [], "confidence": "high", "model": "m",
    }
    base.update(over)
    return base


def label(**over):
    base = {"incident_key": "10.0.0.1|1.2.3.4|t1", "peer": "1.2.3.4", "is_malicious": "yes",
            "role": "c2", "campaign": "remcos", "expected_band": "High", "justification": "j"}
    base.update(over)
    return base


# ---------- band outcome ----------

@pytest.mark.parametrize("rule, expected, outcome", [
    ("High", "High", "match"),
    ("Medium", "High", "under-triaged"),
    ("Low", "Medium", "under-triaged"),
    ("High", "Low", "over-triaged"),
    (None, "High", "unscored"),
])
def test_band_outcome(rule, expected, outcome):
    assert evaluate.band_outcome(rule, expected) == outcome


def test_band_agreement_counts_every_category():
    pairs = [(inc(id=1, band="High"), label()),
             (inc(id=2, band="Medium"), label()),
             (inc(id=3, band="Medium"), label())]
    rows, counts = evaluate.band_agreement(pairs)
    assert counts == {"match": 1, "under-triaged": 2, "over-triaged": 0, "unscored": 0}
    assert [r["id"] for r in rows] == [1, 2, 3]


# ---------- matching labels to incidents ----------

def test_match_labels_pairs_by_key():
    pairs = evaluate.match_labels([inc()], [label()])
    assert pairs[0][0]["id"] == 1


def test_label_with_no_incident_is_an_error():
    with pytest.raises(ValueError, match="no matching incident"):
        evaluate.match_labels([inc()], [label(), label(incident_key="x|y|z", peer="y")])


def test_incident_with_no_label_is_an_error():
    with pytest.raises(ValueError, match="no label"):
        evaluate.match_labels([inc(), inc(id=2, key="k2")], [label()])


def test_peer_column_must_agree_with_incident():
    with pytest.raises(ValueError, match="peer"):
        evaluate.match_labels([inc()], [label(peer="9.9.9.9")])


def test_duplicate_label_keys_are_an_error():
    with pytest.raises(ValueError, match="duplicate"):
        evaluate.match_labels([inc()], [label(), label()])


def test_label_file_with_bad_band_is_rejected(tmp_path):
    p = tmp_path / "labels.csv"
    p.write_text("incident_key,peer,is_malicious,role,campaign,expected_band,justification\nk,p,yes,c2,x,Urgent,j\n")
    with pytest.raises(ValueError, match="expected_band"):
        evaluate.load_labels(p)


def test_label_file_missing_column_is_rejected(tmp_path):
    p = tmp_path / "labels.csv"
    p.write_text("incident_key,peer\nk,p\n")
    with pytest.raises(ValueError, match="column"):
        evaluate.load_labels(p)


# ---------- IOC coverage ----------

def test_ioc_coverage_counts_alerts_and_incidents():
    iocs = [{"ip": "1.1.1.1", "port": "80", "description": "a", "role": "c2"},
            {"ip": "2.2.2.2", "port": "80", "description": "b", "role": "c2"},
            {"ip": "3.3.3.3", "port": "80", "description": "c", "role": "attempt"}]
    rows, counts = evaluate.ioc_coverage(iocs, alert_ips={"1.1.1.1", "2.2.2.2"}, peers={"1.1.1.1"})
    assert counts == {"total": 3, "in_alerts": 2, "has_incident": 1}
    assert [r["has_incident"] for r in rows] == [True, False, False]


# ---------- summary checks ----------

def test_beaconing_missed_when_evidence_says_beaconing():
    r = evaluate.check_summary(inc(beacon_like=1, summary="High volume on host 10.0.0.1."), label())
    assert r["beaconing_mentioned"] == "fail"


def test_beaconing_mentioned_passes():
    r = evaluate.check_summary(inc(beacon_like=1, summary="Regular check-ins from host 10.0.0.1."), label())
    assert r["beaconing_mentioned"] == "pass"


def test_unknown_beacon_evidence_makes_beacon_checks_not_applicable():
    r = evaluate.check_summary(inc(beacon_like=None), label())
    assert r["beaconing_mentioned"] == "n/a" and r["unsupported_beaconing"] == "n/a"


def test_executable_action_without_executable_evidence_is_flagged():
    r = evaluate.check_summary(inc(exe_download=0, actions=["Check for any recent executable downloads"]), label())
    assert r["unsupported_executable"] == "fail"


def test_executable_claim_with_evidence_is_fine():
    r = evaluate.check_summary(inc(exe_download=1, summary="Executable download on host 10.0.0.1."), label())
    assert r["executable_mentioned"] == "pass" and r["unsupported_executable"] == "n/a"


def test_beaconing_claim_without_evidence_is_flagged():
    r = evaluate.check_summary(inc(beacon_like=0, summary="Beaconing from host 10.0.0.1."), label())
    assert r["unsupported_beaconing"] == "fail"


def test_invented_ip_is_flagged():
    r = evaluate.check_summary(inc(summary="Host 10.0.0.1 talked to 8.8.8.8."), label())
    assert r["invented_ip"] == "fail"


def test_host_and_peer_ips_are_not_invented():
    r = evaluate.check_summary(inc(summary="Host 10.0.0.1 and peer 1.2.3.4."), label())
    assert r["invented_ip"] == "pass" and r["host_or_peer_named"] == "pass"


def test_lookalike_ip_does_not_count_as_the_host():
    r = evaluate.check_summary(inc(summary="Activity on 110.0.0.12 only."), label())
    assert r["host_or_peer_named"] == "fail"


def test_family_checks_only_apply_when_the_signature_names_the_family():
    quiet = evaluate.check_summary(inc(top_signature="ET INFO PE EXE download"), label(campaign="remcos"))
    assert quiet["family_named"] == "n/a"
    missed = evaluate.check_summary(inc(top_signature="ET MALWARE Remcos RAT Checkin"), label(campaign="remcos"))
    assert missed["family_named"] == "fail"
    named = evaluate.check_summary(
        inc(top_signature="ET MALWARE Remcos RAT Checkin", summary="Remcos RAT on host 10.0.0.1."), label(campaign="remcos"))
    assert named["family_named"] == "pass"


def test_no_valid_summary_means_no_checks():
    assert evaluate.check_summary(inc(triage_status="invalid_output", summary=None), label()) == {}


def test_known_limitation_negation_is_not_understood():
    # "no beaconing" is still a mention of beaconing. Documented limitation; the report prints the real text.
    r = evaluate.check_summary(inc(beacon_like=0, summary="No beaconing seen on host 10.0.0.1."), label())
    assert r["unsupported_beaconing"] == "fail"


def test_check_totals_count_each_verdict():
    totals = evaluate.check_totals([{"invented_ip": "pass"}, {"invented_ip": "fail"}, {}])
    assert totals["invented_ip"] == {"pass": 1, "fail": 1, "n/a": 0}


# ---------- report text ----------

def build(**over):
    i = inc(**over)
    pairs = [(i, label())]
    rows, counts = evaluate.band_agreement(pairs)
    cov_rows, cov_counts = evaluate.ioc_coverage(
        [{"ip": "1.2.3.4", "port": "80", "description": "d", "role": "c2"}], {"1.2.3.4"}, {"1.2.3.4"})
    checked = [{"inc": i, "label": label(), "checks": evaluate.check_summary(i, label())}]
    return evaluate.build_report(rows, counts, cov_rows, cov_counts, checked, generated_at="T")


def test_report_states_its_limits():
    text = build()
    assert "NOT blind" in text and "false positives" in text


def test_report_keeps_hostile_summary_inert():
    text = build(summary="<img src=x onerror=1> [x](http://bad.example) 10.0.0.1")
    assert "<img" not in text
    assert "`" in text  # untrusted text sits inside code spans


# ---------- end to end on a temporary database ----------

SCHEMA = [
    "CREATE TABLE alerts (id INTEGER PRIMARY KEY, src_ip TEXT, dest_ip TEXT)",
    """CREATE TABLE incidents (id INTEGER PRIMARY KEY AUTOINCREMENT, host TEXT, peer TEXT,
        first_seen TEXT, last_seen TEXT, alert_count INTEGER, distinct_signatures INTEGER,
        top_severity INTEGER, top_signature TEXT)""",
    """CREATE TABLE incident_enrichment (incident_id INTEGER PRIMARY KEY, mean_gap_s REAL,
        stdev_gap_s REAL, cv REAL, beacon_like INTEGER, exe_download INTEGER, ti_match INTEGER, ti_source TEXT)""",
    "CREATE TABLE incident_scores (incident_id INTEGER PRIMARY KEY, score INTEGER, band TEXT, reasons TEXT, techniques TEXT)",
    """CREATE TABLE incident_triage (incident_id INTEGER PRIMARY KEY, backend TEXT, model TEXT, status TEXT,
        summary TEXT, actions TEXT, confidence TEXT, raw_output TEXT, error TEXT, flags TEXT)""",
]


@pytest.fixture
def files(tmp_path):
    db = tmp_path / "t.db"
    c = sqlite3.connect(db)
    for s in SCHEMA:
        c.execute(s)
    c.execute("INSERT INTO alerts VALUES (1,'10.0.0.1','1.2.3.4')")
    c.execute("INSERT INTO incidents VALUES (1,'10.0.0.1','1.2.3.4','t1','t2',5,1,1,'ET MALWARE Remcos RAT Checkin')")
    c.execute("INSERT INTO incident_enrichment VALUES (1,30.0,1.0,0.03,1,0,0,NULL)")
    c.execute("INSERT INTO incident_scores VALUES (1,85,'High',?,'[]')",
              ('["+30: top severity", "+30: regular timing", "+15: ET MALWARE", "+10: volume"]',))
    c.execute("INSERT INTO incident_triage VALUES (1,'mock','m','ok','High volume on host 10.0.0.1','[]','high','{}',NULL,'[]')")
    c.commit()
    c.close()
    labels = tmp_path / "labels.csv"
    with open(labels, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["incident_key", "peer", "is_malicious", "role", "campaign", "expected_band", "justification"])
        w.writerow(["10.0.0.1|1.2.3.4|t1", "1.2.3.4", "yes", "c2", "remcos", "High", "j"])
    iocs = tmp_path / "iocs.csv"
    iocs.write_text("ip,port,description,role\n1.2.3.4,80,x,c2\n9.9.9.9,80,y,c2\n")
    return db, labels, iocs, tmp_path / "out" / "eval.md"


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def test_end_to_end_writes_report_and_never_modifies_the_database(files):
    db, labels, iocs, out = files
    before = digest(db)
    code = evaluate.main(["--db", str(db), "--labels", str(labels), "--iocs", str(iocs), "--out", str(out)])
    assert code == 0
    text = out.read_text()
    assert "1 of 2 IOC addresses" in text
    assert "beaconing" in text
    assert digest(db) == before  # read-only


def test_mismatched_label_stops_with_error_and_writes_nothing(files):
    db, labels, iocs, out = files
    labels.write_text(labels.read_text().replace("t1", "t9"))
    code = evaluate.main(["--db", str(db), "--labels", str(labels), "--iocs", str(iocs), "--out", str(out)])
    assert code == 1 and not out.exists()


def test_missing_database_stops_with_error_and_creates_nothing(files):
    db, labels, iocs, out = files
    missing = db.parent / "nope.db"
    code = evaluate.main(["--db", str(missing), "--labels", str(labels), "--iocs", str(iocs)])
    assert code == 1 and not missing.exists()


# ---------- robustness: leave-one-rule-out ----------

from triageops import scoring  # noqa: E402


def scored(reasons, score, band, **over):
    return inc(reasons=reasons, score=score, band=band, **over)


def test_reason_points_reads_the_leading_number():
    assert evaluate.reason_points(["+30: a", "+5: b"]) == [30, 5]


def test_reason_points_rejects_an_unreadable_reason():
    with pytest.raises(ValueError, match="cannot read points"):
        evaluate.reason_points(["+30: a", "bonus for being scary"])


def test_band_floors_agree_with_the_scoring_module():
    floors = evaluate.band_floors()
    assert set(floors) == {"Low", "Medium", "High"}
    for name, floor in floors.items():
        assert scoring.band(floor) == name
        if floor > 0:
            assert scoring.band(floor - 1) != name


def test_sensitivity_counts_band_changes_for_a_known_incident():
    row = evaluate.sensitivity(scored(["+30: a", "+25: b", "+15: c", "+10: d"], 80, "High"))
    assert row["rules"] == 4 and row["flips"] == 3 and row["headroom"] == 10
    assert row["detail"] == [(30, "Medium"), (25, "Medium"), (15, "Medium")]


def test_sensitivity_respects_the_100_point_cap():
    # 120 raw points are capped to 100. Removing 20 leaves 100 (no change); removing 60 leaves 60 (Medium).
    row = evaluate.sensitivity(scored(["+60: a", "+40: b", "+20: c"], 100, "High"))
    assert row["flips"] == 1 and row["detail"] == [(60, "Medium")]


def test_reasons_that_do_not_add_up_to_the_score_are_an_error():
    with pytest.raises(ValueError, match="add up"):
        evaluate.sensitivity(scored(["+30: a"], 85, "High", id=7))


def test_stored_band_must_agree_with_the_score():
    with pytest.raises(ValueError, match="band"):
        evaluate.sensitivity(scored(["+30: a", "+30: b"], 60, "High", id=7))


def test_unscored_incident_is_left_out_of_robustness():
    rows, totals = evaluate.robustness([scored([], None, None), scored(["+45: a"], 45, "Medium")])
    assert totals["incidents"] == 1 and rows[0]["band"] == "Medium"


def test_robustness_totals():
    rows, totals = evaluate.robustness([
        scored(["+30: a", "+25: b", "+15: c", "+10: d"], 80, "High", id=1),
        scored(["+30: a", "+15: b"], 45, "Medium", id=2),
    ])
    assert totals == {"incidents": 2, "removals": 6, "flips": 5, "incidents_with_flip": 2}
    assert [r["id"] for r in rows] == [1, 2]


def build_with_robustness(**over):
    i = scored(["+30: a", "+30: b", "+15: c", "+10: d"], 85, "High", **over)
    pairs = [(i, label())]
    rows, counts = evaluate.band_agreement(pairs)
    cov_rows, cov_counts = evaluate.ioc_coverage([], set(), set())
    checked = [{"inc": i, "label": label(), "checks": evaluate.check_summary(i, label())}]
    return evaluate.build_report(rows, counts, cov_rows, cov_counts, checked,
                                 robustness=evaluate.robustness([i]), generated_at="T")


def test_report_has_a_robustness_section_that_states_what_it_does_not_show():
    text = build_with_robustness()
    assert "Robustness of the rule bands" in text
    assert "not that a band is wrong" in text


def test_report_without_robustness_data_has_no_such_section():
    assert "Robustness of the rule bands" not in build()


def test_end_to_end_report_includes_robustness_and_rejects_inconsistent_scores(files):
    db, labels, iocs, out = files
    assert evaluate.main(["--db", str(db), "--labels", str(labels), "--iocs", str(iocs), "--out", str(out)]) == 0
    assert "Robustness of the rule bands" in out.read_text()
    c = sqlite3.connect(db)
    c.execute("UPDATE incident_scores SET score = 99")  # reasons now add up to 85, not 99
    c.commit()
    c.close()
    out2 = out.parent / "second.md"
    code = evaluate.main(["--db", str(db), "--labels", str(labels), "--iocs", str(iocs), "--out", str(out2)])
    assert code == 1 and not out2.exists()


# ---------- test capture: unconfirmed incidents, caller-supplied wording ----------

LABEL_HEADER = "incident_key,peer,is_malicious,role,campaign,expected_band,justification"


def write_label_rows(path, rows):
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(LABEL_HEADER.split(","))
        w.writerows(rows)
    return path


def unconfirmed_label(**over):
    base = {"incident_key": "10.0.0.1|1.2.3.4|t1", "peer": "1.2.3.4", "is_malicious": "unconfirmed",
            "role": "", "campaign": "", "expected_band": "Low", "justification": "j"}
    base.update(over)
    return base


def test_unconfirmed_row_loads_when_low_and_empty(tmp_path):
    p = write_label_rows(tmp_path / "l.csv", [["k|p|t", "p", "unconfirmed", "", "", "Low", "not named"]])
    assert evaluate.load_labels(p)[0]["is_malicious"] == "unconfirmed"


def test_unconfirmed_row_must_be_low(tmp_path):
    p = write_label_rows(tmp_path / "l.csv", [["k|p|t", "p", "unconfirmed", "", "", "High", "j"]])
    with pytest.raises(ValueError, match="unconfirmed rows"):
        evaluate.load_labels(p)


def test_unconfirmed_row_must_not_name_a_role(tmp_path):
    p = write_label_rows(tmp_path / "l.csv", [["k|p|t", "p", "unconfirmed", "c2", "", "Low", "j"]])
    with pytest.raises(ValueError, match="unconfirmed rows"):
        evaluate.load_labels(p)


def test_confirmed_row_needs_role_and_campaign(tmp_path):
    p = write_label_rows(tmp_path / "l.csv", [["k|p|t", "p", "yes", "", "ursnif", "High", "j"]])
    with pytest.raises(ValueError, match="role and campaign"):
        evaluate.load_labels(p)


def test_is_malicious_must_be_yes_or_unconfirmed(tmp_path):
    p = write_label_rows(tmp_path / "l.csv", [["k|p|t", "p", "no", "c2", "x", "Low", "j"]])
    with pytest.raises(ValueError, match="is_malicious"):
        evaluate.load_labels(p)


def test_unconfirmed_incident_is_not_counted_as_over_triaged():
    rows, counts = evaluate.band_agreement([(inc(id=1, band="Medium"), unconfirmed_label())])
    assert counts == {"match": 0, "under-triaged": 0, "over-triaged": 0, "unscored": 0}
    assert rows[0]["outcome"] == "unconfirmed: above Low"


def test_unconfirmed_incident_at_low_is_reported_as_low():
    rows, _ = evaluate.band_agreement([(inc(id=1, band="Low", score=10), unconfirmed_label())])
    assert rows[0]["outcome"] == "unconfirmed: Low"


def test_unconfirmed_summary_counts_incidents_above_low():
    pairs = [(inc(id=1, band="Medium"), unconfirmed_label()),
             (inc(id=2, band="Low", score=10), unconfirmed_label())]
    rows, _ = evaluate.band_agreement(pairs)
    assert evaluate.unconfirmed_summary(rows) == {"total": 2, "above_low": 1}


def test_confirmed_counts_ignore_unconfirmed_rows():
    pairs = [(inc(id=1, band="High"), label()), (inc(id=2, band="High"), unconfirmed_label())]
    _, counts = evaluate.band_agreement(pairs)
    assert counts["match"] == 1 and sum(counts.values()) == 1


def report_for(pairs, **kw):
    rows, counts = evaluate.band_agreement(pairs)
    cov_rows, cov_counts = evaluate.ioc_coverage([], set(), set())
    checked = [{"inc": i, "label": lab, "checks": evaluate.check_summary(i, lab)} for i, lab in pairs]
    return evaluate.build_report(rows, counts, cov_rows, cov_counts, checked, generated_at="T", **kw)


def test_report_lists_unconfirmed_incidents_in_their_own_section():
    pairs = [(inc(id=1, band="High"), label()),
             (inc(id=2, band="Medium", key="10.0.0.1|1.2.3.4|t2"),
              unconfirmed_label(incident_key="10.0.0.1|1.2.3.4|t2"))]
    text = report_for(pairs)
    section = text.split("## 1b.", 1)[1].split("## 2.", 1)[0]
    assert "#2" in section and "#1" not in section
    assert "not confirmed as wrong" in section


def test_report_without_unconfirmed_incidents_says_none():
    assert "None in this capture." in report_for([(inc(), label())])


def test_report_takes_its_ground_truth_and_labeling_note_from_the_caller():
    text = report_for([(inc(), label())],
                      ground_truth="Ground truth: data/labels_capture2.csv, from the 2019-08-20 answers PDF.",
                      labeling_note="The labels were written before any score existed for this capture.")
    assert "2019-08-20 answers PDF" in text
    assert "2019-03-19" not in text
    assert "written before any score existed" in text
    assert "NOT blind" not in text


def test_end_to_end_unconfirmed_row_is_reported_separately(files):
    db, labels, iocs, out = files
    write_label_rows(labels, [["10.0.0.1|1.2.3.4|t1", "1.2.3.4", "unconfirmed", "", "", "Low", "not named in PDF"]])
    code = evaluate.main(["--db", str(db), "--labels", str(labels), "--iocs", str(iocs), "--out", str(out)])
    assert code == 0
    assert "## 1b. Unconfirmed incidents" in out.read_text()


def test_end_to_end_accepts_wording_from_the_command_line(files):
    db, labels, iocs, out = files
    code = evaluate.main(["--db", str(db), "--labels", str(labels), "--iocs", str(iocs), "--out", str(out),
                          "--ground-truth", "Ground truth: custom source.", "--labeling-note", "Custom note."])
    assert code == 0
    text = out.read_text()
    assert "Ground truth: custom source." in text and "Custom note." in text
