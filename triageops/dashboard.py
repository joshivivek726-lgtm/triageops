"""Day 5: Streamlit analyst dashboard.

Run from the project folder:
    python3 -m streamlit run triageops/dashboard.py --browser.gatherUsageStats false

Rules own the score. The LLM text is shown as unverified. Analyst decisions are
saved to their own table and never change a score.
"""
import sqlite3
from pathlib import Path

import streamlit as st

from triageops import report, review

st.set_page_config(page_title="TriageOps", layout="wide")
st.title("TriageOps: analyst review")
st.caption(
    "Scores come from transparent rules. AI summaries are unverified text: "
    "check them against the evidence shown next to them."
)

# ---- sidebar: database and filters ----------------------------------------
db_file = Path(st.sidebar.text_input("Database", str(review.DB_PATH)))
if not db_file.is_file():
    # open_db would silently create an empty database file, so check first.
    st.error(f"Database not found: {report.clean(db_file)}. Run the pipeline first.")
    st.stop()

try:
    conn = review.open_db(db_file)
    incidents = review.load_incidents(conn)
except sqlite3.Error as exc:
    st.error(f"Could not read the database: {report.clean(exc)}")
    st.stop()

bands = st.sidebar.multiselect("Score band", review.BANDS, default=list(review.BANDS))
status_filter = st.sidebar.radio("Review status", ["All", "Unreviewed", "Reviewed"])
flagged_only = st.sidebar.checkbox("Only incidents with an injection warning")

shown = [
    i for i in incidents
    if (i["band"] in bands or i["band"] is None)
    and (status_filter == "All"
         or (status_filter == "Reviewed") == (i["review"] is not None))
    and (not flagged_only or i["flags"])
]

st.sidebar.download_button(
    "Download report (.md)", report.build_markdown(shown),
    file_name="triageops_report.md", mime="text/markdown",
)
st.sidebar.download_button(
    "Download table (.csv)", report.build_csv(shown),
    file_name="triageops_incidents.csv", mime="text/csv",
)
st.sidebar.caption("Downloads contain the incidents currently shown, after filters.")

# ---- summary numbers --------------------------------------------------------
c1, c2, c3, c4 = st.columns(4)
c1.metric("Incidents", len(incidents))
c2.metric("Alerts", sum(i["alert_count"] or 0 for i in incidents))
c3.metric("High band", sum(1 for i in incidents if i["band"] == "High"))
c4.metric("Unreviewed", sum(1 for i in incidents if i["review"] is None))

if not shown:
    st.info("No incidents match the current filters.")
    st.stop()

st.subheader("Incidents, highest score first")
st.dataframe(
    [
        {
            "ID": i["id"],
            "Score": i["score"],
            "Band": i["band"],
            "Host": report.clean(i["host"], 40),
            "Peer": report.clean(i["peer"], 40),
            "Alerts": i["alert_count"],
            "Review": report.review_text(i),
            "Injection warning": "yes" if i["flags"] else "",
        }
        for i in shown
    ],
    hide_index=True,
)

# ---- detail view -------------------------------------------------------------
by_id = {i["id"]: i for i in shown}
chosen = st.selectbox(
    "Open an incident",
    list(by_id),
    format_func=lambda n: f"#{n}  score {by_id[n]['score']}  peer {report.clean(by_id[n]['peer'], 40)}",
)
inc = by_id[chosen]

flash = st.session_state.pop("flash", None)
if flash:
    st.success(flash)

if inc["flags"]:
    st.warning(
        "An injection hint was detected in this incident's signature text. "
        "Treat the AI summary with extra suspicion."
    )
    st.text("Detector flag: " + report.clean(inc["flags"], 120))

left, right = st.columns(2)

with left:
    score_text = "not scored" if inc["score"] is None else f"{inc['score']} ({inc['band']})"
    st.subheader(f"Rule score: {score_text}")
    for reason in inc["reasons"]:
        st.text(report.clean(reason, 200))
    st.markdown("**ATT&CK techniques (suggested mapping)**")
    for technique in inc["techniques"]:
        st.text(report.technique_label(technique))
    if not inc["techniques"]:
        st.text("none")

with right:
    st.subheader("Evidence")
    for label, value in report.evidence_rows(inc):
        st.text(f"{label}: {value}")

st.subheader("AI summary (unverified)")
if inc["triage_status"] == "ok":
    st.caption(
        f"Written by {report.clean(inc['model'], 40)}. It cannot change the score and may be "
        "wrong or incomplete. Compare it with the evidence above."
    )
    st.text(report.clean(inc["summary"], 600))
    for action in inc["actions"]:
        st.text("- " + report.clean(action, 300))
    st.text("Model confidence: " + report.clean(inc["confidence"], 20))
elif inc["triage_status"]:
    st.info(f"No valid AI output (status: {report.clean(inc['triage_status'], 30)}). Rule score only.")
else:
    st.info("No AI triage has been run for this incident.")

# ---- analyst decision ---------------------------------------------------------
st.subheader("Analyst decision")
current = inc["review"]
if current:
    st.info(f"Current decision: {report.review_text(inc)} (saved {report.clean(current['reviewed_at'], 30)})")
    if current["note"]:
        st.text("Note: " + report.clean(current["note"], 1000))
else:
    st.info("This incident has not been reviewed yet.")

with st.form(f"review_form_{inc['id']}"):
    decision = st.radio("Decision", review.DECISIONS, horizontal=True)
    band = st.selectbox("Analyst band (used only for override)", review.BANDS)
    note = st.text_area("Note (required for override)", max_chars=review.MAX_NOTE)
    submitted = st.form_submit_button("Save decision")

if submitted:
    try:
        review.add_review(conn, inc["key"], decision, note, band if decision == "override" else None)
    except ValueError as exc:
        st.error(str(exc))
    else:
        st.session_state["flash"] = f"Saved: {decision} for incident {inc['id']}."
        st.rerun()
