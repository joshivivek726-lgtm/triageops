from triageops.scoring import band, map_attack, score_incident


def make_row(**overrides):
    """A baseline incident with no evidence; each test switches on what it needs."""
    row = {"top_severity": None, "exe_download": 0, "beacon_like": 0, "cv": None,
           "mean_gap_s": None, "ti_source": None, "alert_count": 1, "distinct_signatures": 1}
    row.update(overrides)
    return row


def test_no_evidence_scores_zero():
    score, reasons = score_incident(make_row(), ["ET INFO something"])
    assert score == 0 and reasons == []


def test_severity_one_adds_30():
    score, _ = score_incident(make_row(top_severity=1), [])
    assert score == 30


def test_beacon_none_adds_nothing():
    # None means "not enough data" and must never be scored like a beacon
    score, _ = score_incident(make_row(beacon_like=None), [])
    assert score == 0


def test_beacon_adds_30_with_reason():
    score, reasons = score_incident(make_row(beacon_like=1, cv=0.08, mean_gap_s=30.8), [])
    assert score == 30 and "regular timing" in reasons[0]


def test_test_threat_intel_entry_is_ignored():
    score, _ = score_incident(make_row(ti_source="TEST-ENTRY - not a real feed"), [])
    assert score == 0


def test_real_threat_intel_match_adds_20():
    score, _ = score_incident(make_row(ti_source="SomeFeed"), [])
    assert score == 20


def test_score_is_capped_at_100():
    row = make_row(top_severity=1, exe_download=1, beacon_like=1, cv=0.1, mean_gap_s=30,
                   ti_source="SomeFeed", alert_count=100, distinct_signatures=6)
    score, _ = score_incident(row, ["ET MALWARE x"])
    assert score == 100


def test_band_boundaries():
    assert band(70) == "High" and band(69) == "Medium"
    assert band(40) == "Medium" and band(39) == "Low"


def test_attack_mapping_from_signatures():
    ids = {t["id"] for t in map_attack(["ET INFO PE EXE or DLL Windows file download HTTP"], 0)}
    assert ids == {"T1105"}


def test_beacon_adds_t1071():
    ids = {t["id"] for t in map_attack(["ET INFO unrelated"], 1)}
    assert ids == {"T1071"}


def test_suricata_metadata_is_merged_with_keyword_mapping():
    sigs = ["ET MALWARE Malicious SSL certificate detected"]
    ids = {t["id"] for t in map_attack(sigs, 0, ["T1071"])}
    assert ids == {"T1071", "T1573"}
