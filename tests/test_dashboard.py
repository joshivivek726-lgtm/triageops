"""Smoke tests for the Streamlit screen, run headless with Streamlit's own AppTest.
They use a temporary database, never data/triageops.db."""
import json
import sqlite3
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

SCRIPT = str(Path(__file__).resolve().parent.parent / "triageops" / "dashboard.py")


@pytest.fixture
def db(tmp_path):
    path = tmp_path / "test.db"
    c = sqlite3.connect(path)
    c.executescript(
        """
        CREATE TABLE incidents (id INTEGER PRIMARY KEY AUTOINCREMENT, host TEXT, peer TEXT,
            first_seen TEXT, last_seen TEXT, alert_count INTEGER, distinct_signatures INTEGER,
            top_severity INTEGER, top_signature TEXT);
        CREATE TABLE incident_enrichment (incident_id INTEGER PRIMARY KEY, mean_gap_s REAL,
            stdev_gap_s REAL, cv REAL, beacon_like INTEGER, exe_download INTEGER,
            ti_match INTEGER, ti_source TEXT);
        CREATE TABLE incident_scores (incident_id INTEGER PRIMARY KEY, score INTEGER, band TEXT,
            reasons TEXT, techniques TEXT);
        CREATE TABLE incident_triage (incident_id INTEGER PRIMARY KEY, backend TEXT, model TEXT,
            status TEXT, summary TEXT, actions TEXT, confidence TEXT, raw_output TEXT,
            error TEXT, flags TEXT);
        """
    )
    c.execute("INSERT INTO incidents VALUES (1,'10.0.0.1','1.2.3.4','2019-03-18T21:00:00','2019-03-18T22:00:00',395,1,1,'ET MALWARE X')")
    c.execute("INSERT INTO incidents VALUES (2,'10.0.0.1','5.6.7.8','2019-03-18T23:00:00','2019-03-18T23:10:00',4,1,1,'ET MALWARE Y')")
    c.execute("INSERT INTO incident_enrichment VALUES (1,30.8,2.4,0.08,1,0,0,NULL)")
    c.execute("INSERT INTO incident_enrichment VALUES (2,NULL,NULL,NULL,NULL,0,0,NULL)")
    c.execute("INSERT INTO incident_scores VALUES (1,85,'High',?,?)",
              (json.dumps(["+30: top severity"]), json.dumps([{"id": "T1071", "name": "App Layer", "tactic": "C2"}])))
    c.execute("INSERT INTO incident_scores VALUES (2,45,'Medium',?,?)", (json.dumps(["+30: top severity"]), "[]"))
    c.execute("INSERT INTO incident_triage VALUES (1,'mock','m','ok','<img src=x> summary',?, 'high','{}',NULL,'[]')",
              (json.dumps(["Isolate host"]),))
    c.execute("INSERT INTO incident_triage VALUES (2,'mock','m','ok','summary',?, 'low','{}',NULL,'[\"injection_hint\"]')",
              (json.dumps(["Verify"]),))
    c.commit()
    c.close()
    return path


def start(db):
    at = AppTest.from_file(SCRIPT, default_timeout=30).run()
    at.sidebar.text_input[0].set_value(str(db)).run()
    assert not at.exception
    return at


def form(at):
    return (
        next(r for r in at.radio if r.label == "Decision"),
        next(s for s in at.selectbox if s.label.startswith("Analyst band")),
        at.text_area[0],
        next(b for b in at.button if b.label == "Save decision"),
    )


def saved(db):
    return sqlite3.connect(db).execute("SELECT decision, override_band FROM incident_reviews").fetchall()


def test_page_loads_ranked_and_never_renders_hostile_html(db):
    at = start(db)
    assert [m.value for m in at.metric] == ["2", "399", "1", "2"]
    assert at.selectbox[0].options[0].startswith("#1")  # highest score first
    assert not any("<img" in t.value for t in at.text)


def test_missing_database_shows_error_and_creates_nothing(tmp_path):
    at = AppTest.from_file(SCRIPT, default_timeout=30).run()
    missing = tmp_path / "nope.db"
    at.sidebar.text_input[0].set_value(str(missing)).run()
    assert at.error and not missing.exists()


def test_only_flagged_incident_shows_injection_warning(db):
    at = start(db)
    assert len(at.warning) == 0
    at.selectbox[0].select(2).run()
    assert len(at.warning) == 1


def test_override_without_note_is_rejected_then_valid_one_saved(db):
    at = start(db)
    dec, band, note, btn = form(at)
    dec.set_value("override")
    band.set_value("Low")
    btn.click().run()
    assert at.error and saved(db) == []
    dec, band, note, btn = form(at)
    dec.set_value("override")
    band.set_value("Low")
    note.set_value("test entry only")
    btn.click().run()
    assert saved(db) == [("override", "Low")]
    scores = sqlite3.connect(db).execute("SELECT score FROM incident_scores ORDER BY incident_id").fetchall()
    assert scores == [(85,), (45,)]  # a review never changes a rule score


def test_empty_flag_list_means_no_warning_anywhere(db):
    c = sqlite3.connect(db)
    c.execute("UPDATE incident_triage SET flags = '[]'")  # the real stored format for "no flags"
    c.commit()
    c.close()
    at = start(db)
    at.selectbox[0].select(2).run()
    assert len(at.warning) == 0
    assert set(at.dataframe[0].value["Injection warning"]) == {""}
