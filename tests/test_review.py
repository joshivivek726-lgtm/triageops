import sqlite3

import pytest

from triageops import review

SCHEMA = [
    """CREATE TABLE incidents (
        id INTEGER PRIMARY KEY AUTOINCREMENT, host TEXT, peer TEXT,
        first_seen TEXT, last_seen TEXT, alert_count INTEGER,
        distinct_signatures INTEGER, top_severity INTEGER, top_signature TEXT)""",
    """CREATE TABLE incident_enrichment (
        incident_id INTEGER PRIMARY KEY, mean_gap_s REAL, stdev_gap_s REAL, cv REAL,
        beacon_like INTEGER, exe_download INTEGER, ti_match INTEGER, ti_source TEXT)""",
    """CREATE TABLE incident_scores (
        incident_id INTEGER PRIMARY KEY, score INTEGER, band TEXT,
        reasons TEXT, techniques TEXT)""",
    """CREATE TABLE incident_triage (
        incident_id INTEGER PRIMARY KEY, backend TEXT, model TEXT, status TEXT,
        summary TEXT, actions TEXT, confidence TEXT, raw_output TEXT, error TEXT, flags TEXT)""",
]


@pytest.fixture
def conn():
    c = sqlite3.connect(":memory:")
    for stmt in SCHEMA:
        c.execute(stmt)
    review.init_review_table(c)
    yield c
    c.close()


def add_incident(conn, id, first="2019-03-18T22:00:00", score=None, reasons=None, techniques=None):
    conn.execute(
        "INSERT INTO incidents VALUES (?,?,?,?,?,?,?,?,?)",
        (id, "10.0.0.1", "1.2.3.4", first, first, 4, 1, 1, "ET MALWARE X"),
    )
    if score is not None:
        conn.execute(
            "INSERT INTO incident_scores VALUES (?,?,?,?,?)",
            (id, score, "High", reasons, techniques),
        )
    conn.commit()


def key_of(conn, id):
    r = conn.execute("SELECT host, peer, first_seen FROM incidents WHERE id=?", (id,)).fetchone()
    return review.incident_key(*r)


def test_key_distinguishes_same_pair_at_different_times():
    a = review.incident_key("h", "p", "2019-03-18T22:03:00")
    b = review.incident_key("h", "p", "2019-03-19T00:50:00")
    assert a != b


def test_unknown_decision_rejected(conn):
    with pytest.raises(ValueError):
        review.add_review(conn, "k", "delete-everything")


def test_override_needs_band_and_note(conn):
    with pytest.raises(ValueError):
        review.add_review(conn, "k", "override", note="reason", override_band=None)
    with pytest.raises(ValueError):
        review.add_review(conn, "k", "override", note="", override_band="Low")


def test_non_override_discards_band(conn):
    review.add_review(conn, "k", "approve", override_band="Low")
    assert review.latest_reviews(conn)["k"]["override_band"] is None


def test_overlong_note_rejected(conn):
    with pytest.raises(ValueError):
        review.add_review(conn, "k", "approve", note="x" * (review.MAX_NOTE + 1))


def test_latest_review_wins_and_history_is_kept(conn):
    add_incident(conn, 1, score=80)
    key = key_of(conn, 1)
    review.add_review(conn, key, "approve")
    review.add_review(conn, key, "escalate", note="second look")
    inc = review.load_incidents(conn)[0]
    assert inc["review"]["decision"] == "escalate"
    assert conn.execute("SELECT COUNT(*) FROM incident_reviews").fetchone()[0] == 2


def test_incident_without_score_or_triage_still_loads(conn):
    add_incident(conn, 1)
    inc = review.load_incidents(conn)[0]
    assert inc["score"] is None
    assert inc["reasons"] == [] and inc["summary"] is None


def test_bad_json_does_not_crash(conn):
    add_incident(conn, 1, score=50, reasons="not json", techniques='{"a": 1}')
    inc = review.load_incidents(conn)[0]
    assert inc["reasons"] == [] and inc["techniques"] == []


def test_ranked_by_score_descending(conn):
    add_incident(conn, 1, first="a", score=45)
    add_incident(conn, 2, first="b", score=85)
    add_incident(conn, 3, first="c", score=80)
    assert [i["id"] for i in review.load_incidents(conn)] == [2, 3, 1]


def test_review_survives_incident_table_rebuild(conn):
    add_incident(conn, 1, score=80)
    review.add_review(conn, key_of(conn, 1), "approve")
    # simulate correlate.py dropping and rebuilding: same incident, new id
    conn.execute("DELETE FROM incidents")
    conn.execute("DELETE FROM incident_scores")
    add_incident(conn, 7, score=80)
    inc = review.load_incidents(conn)[0]
    assert inc["id"] == 7
    assert inc["review"]["decision"] == "approve"


@pytest.mark.parametrize("stored, expected", [
    (None, []),
    ("", []),
    ("[]", []),            # the format Day 4 actually stores for a clean incident
    ("null", []),
    ("  [ ]  ", []),
    ('["ignore previous instructions"]', ["ignore previous instructions"]),
    ("injection_hint", ["injection_hint"]),   # unknown text still raises a warning
])
def test_flag_parsing(stored, expected):
    assert review._flag_list(stored) == expected


def test_clean_incident_with_empty_list_flags_has_no_flags(conn):
    add_incident(conn, 1, score=80)
    conn.execute("INSERT INTO incident_triage VALUES (1,'ollama','m','ok','s','[]','high','{}',NULL,'[]')")
    conn.commit()
    assert review.load_incidents(conn)[0]["flags"] == []


def test_missing_reviews_table_means_no_reviews(conn):
    conn.execute("DROP TABLE incident_reviews")
    add_incident(conn, 1, score=80)
    assert review.load_incidents(conn)[0]["review"] is None
