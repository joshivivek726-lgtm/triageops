"""Candidate change (declared in docs/CANDIDATE_CHANGE.md): the multi-stage +10 also needs 2 bursts."""
import json
import sqlite3
from datetime import datetime, timedelta

import pytest

from triageops import scoring


def base_row(**over):
    # Defaults match the development incidents #1 and #3: severity 1, executable download, ET MALWARE.
    row = {"top_severity": 1, "exe_download": 1, "beacon_like": 0, "cv": None, "mean_gap_s": None,
           "ti_source": None, "alert_count": 7, "distinct_signatures": 7}
    row.update(over)
    return row


SIGS = ["ET MALWARE Test", "ET INFO x", "ET INFO y", "ET INFO z", "ET INFO w", "ET INFO v", "ET INFO u"]


def stamps_in_one_burst(n=7, start="2019-03-18T21:47:04.645061-0400", span_s=0.081):
    t0 = datetime.fromisoformat(start)
    return [(t0 + timedelta(seconds=span_s * k / (n - 1))).isoformat() for k in range(n)]


# ---------- count_bursts ----------

def test_no_alerts_means_no_bursts():
    assert scoring.count_bursts([]) == 0


def test_one_alert_is_one_burst():
    assert scoring.count_bursts(["2019-03-18T21:47:04.645061-0400"]) == 1


def test_alerts_within_one_second_are_one_burst():
    assert scoring.count_bursts(stamps_in_one_burst(span_s=0.31)) == 1


def test_gap_of_exactly_one_second_does_not_start_a_new_burst():
    t = ["2019-03-18T21:47:04.000000-0400", "2019-03-18T21:47:05.000000-0400"]
    assert scoring.count_bursts(t) == 1


def test_gap_over_one_second_starts_a_new_burst():
    t = ["2019-03-18T21:47:04.000000-0400", "2019-03-18T21:47:05.500000-0400"]
    assert scoring.count_bursts(t) == 2


def test_order_of_input_does_not_matter():
    t = ["2019-03-18T21:47:05.500000-0400", "2019-03-18T21:47:04.000000-0400"]
    assert scoring.count_bursts(t) == 2


def test_same_instant_in_two_offsets_is_one_burst():
    t = ["2019-03-18T21:47:04.000000-0400", "2019-03-19T01:47:04.100000+0000"]
    assert scoring.count_bursts(t) == 1


# ---------- score_incident ----------

def test_without_burst_information_the_old_rule_is_unchanged():
    _, reasons = scoring.score_incident(base_row(), SIGS)
    assert any("multi-stage" in r for r in reasons)


def test_seven_signatures_in_one_burst_do_not_earn_multi_stage_points():
    score, reasons = scoring.score_incident(base_row(), SIGS, bursts=1)
    assert not any("multi-stage" in r for r in reasons)
    assert score == 70


def test_seven_signatures_in_two_bursts_keep_multi_stage_points():
    score, reasons = scoring.score_incident(base_row(), SIGS, bursts=2)
    assert any("multi-stage" in r for r in reasons)
    assert score == 80


def test_development_incident_1_pattern_goes_from_80_to_70():
    assert scoring.score_incident(base_row(), SIGS)[0] == 80
    assert scoring.score_incident(base_row(), SIGS, bursts=1)[0] == 70


def test_development_incident_3_pattern_goes_from_85_to_75():
    row = base_row(alert_count=11, distinct_signatures=11)
    sigs = SIGS + ["ET INFO t", "ET INFO s", "ET INFO r", "ET INFO q"]
    assert scoring.score_incident(row, sigs)[0] == 85
    assert scoring.score_incident(row, sigs, bursts=1)[0] == 75


def test_fewer_than_five_signatures_is_unaffected_by_bursts():
    row = base_row(alert_count=4, distinct_signatures=1)
    assert scoring.score_incident(row, SIGS[:1]) == scoring.score_incident(row, SIGS[:1], bursts=1)


# ---------- score_all end to end on a temporary database ----------

@pytest.fixture
def db(tmp_path):
    path = tmp_path / "t.db"
    c = sqlite3.connect(path)
    c.executescript("""
        CREATE TABLE incidents (id INTEGER PRIMARY KEY AUTOINCREMENT, host TEXT, peer TEXT,
            first_seen TEXT, last_seen TEXT, alert_count INTEGER, distinct_signatures INTEGER,
            top_severity INTEGER, top_signature TEXT);
        CREATE TABLE incident_enrichment (incident_id INTEGER PRIMARY KEY, mean_gap_s REAL,
            stdev_gap_s REAL, cv REAL, beacon_like INTEGER, exe_download INTEGER,
            ti_match INTEGER, ti_source TEXT);
        CREATE TABLE alerts (id INTEGER PRIMARY KEY AUTOINCREMENT, incident_id INTEGER,
            signature TEXT, timestamp TEXT, mitre_techniques TEXT);
    """)
    # Incident 1: seven alerts inside 81 ms (one burst). Incident 2: same seven signatures in two bursts.
    for inc_id, gaps in ((1, [0.0] * 7), (2, [0.0, 0.0, 0.0, 0.0, 2.0, 2.0, 2.0])):
        c.execute("INSERT INTO incidents VALUES (?,?,?,?,?,?,?,?,?)",
                  (inc_id, "10.0.0.1", f"1.2.3.{inc_id}", "t", "t", 7, 7, 1, "ET MALWARE x"))
        c.execute("INSERT INTO incident_enrichment VALUES (?,NULL,NULL,NULL,0,1,0,NULL)", (inc_id,))
        t0 = datetime.fromisoformat("2019-03-18T21:47:04.645061-0400")
        offset = 0.0
        for k, sig in enumerate(SIGS):
            offset += gaps[k] if k else 0.0
            stamp = (t0 + timedelta(seconds=offset + 0.0115 * k * (1 if inc_id == 1 else 0))).isoformat()
            c.execute("INSERT INTO alerts (incident_id, signature, timestamp, mitre_techniques) VALUES (?,?,?,NULL)",
                      (inc_id, sig, stamp))
    c.commit()
    c.close()
    return path


def test_score_all_applies_the_burst_condition_end_to_end(db):
    scoring.score_all(db)
    c = sqlite3.connect(db)
    scores = dict(c.execute("SELECT incident_id, score FROM incident_scores"))
    reasons = {i: json.loads(r) for i, r in c.execute("SELECT incident_id, reasons FROM incident_scores")}
    assert scores[1] == 70 and not any("multi-stage" in r for r in reasons[1])
    assert scores[2] == 80 and any("multi-stage" in r for r in reasons[2])
