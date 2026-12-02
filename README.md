# TriageOps

[![CI](https://github.com/joshivivek726-lgtm/triageops/actions/workflows/ci.yml/badge.svg)](https://github.com/joshivivek726-lgtm/triageops/actions/workflows/ci.yml)

AI-assisted SOC alert triage. TriageOps turns raw Suricata alerts into a short, ranked list of incidents.
Each incident gets a transparent rule-based score, MITRE ATT&CK suggestions, and an LLM-written summary
that is shown as **unverified** next to the evidence. A Streamlit dashboard lets a human review it.

**Design rule:** the rules own the score. The local LLM only explains and recommends, its output is treated
as untrusted, and analyst decisions are stored separately and never change a score.

![Dashboard overview](docs/images/dashboard-overview.png)

## How it works

```
Suricata eve.json -> ingest -> correlate -> enrich -> score -> LLM triage -> analyst dashboard
                     SQLite    incidents    evidence   rules    llama3.2:3b     approve / override / escalate
```

| Stage | What it does |
|---|---|
| `ingest.py` | Validates alerts with pydantic and stores them in SQLite. Malformed lines are skipped. |
| `correlate.py` | Groups alerts by host pair and time window into incidents (deterministic). |
| `enrich.py` | Beacon-timing statistics, executable-download flag, threat-intel hook. |
| `scoring.py` | Fixed rules, 0 to 100. Every point has a written reason. Suggests ATT&CK techniques. |
| `triage.py` | Local LLM (Ollama) writes a summary and actions. Output is schema-validated. A failure falls back to rules only. |
| `review.py`, `report.py`, `dashboard.py` | Streamlit review screen, append-only analyst decisions, Markdown and CSV export. |
| `evaluate.py` | Compares rule bands with labels and checks AI summaries against the evidence. |

On the development capture, 421 alerts became 5 incidents.

## Does it work? Results

I tested it twice. The held-out capture is the result to trust.

**Capture 2 (held-out, never used to build the rules).** Labels were written and committed *before* any
score existed for this capture, following the protocol in [docs/EVALUATION_PROTOCOL.md](docs/EVALUATION_PROTOCOL.md).

| Measure | Result |
|---|---|
| Rule band matches the expected band | **1 of 8** confirmed incidents |
| Under-triaged / over-triaged | 7 / 0 |
| IOC addresses that produced any alert | 7 of 13 |
| Single-rule removals that change a band | 11 of 20 |

**Development capture.** 3 of 5 incidents match the labels, with 0 over-triaged. The labels were **not blind**,
so treat this as a sanity check only, not as accuracy.

What this means:

- The rules **under-rank** real malicious activity. The weights were never validated and did not generalize.
  I did not tune them on capture 2, because that would make the test meaningless.
- Several scores sit close to a band boundary: removing one rule's points often changes the band.
- If Suricata raises no alert, TriageOps never sees the traffic. 6 of 13 capture 2 IOC addresses never alerted.
- **Pre-registered experiment.** One candidate change (multi-stage points need 2 bursts of alerts) was written
  down before any capture 2 score existed ([docs/CANDIDATE_CHANGE.md](docs/CANDIDATE_CHANGE.md)). It changed
  no capture 2 score, so it is not merged. The frozen pipeline is tagged `protocol-v1`.
- **AI summaries.** All 10 capture 2 summaries were schema-valid. Keyword checks found problems: 3 did not name the
  host or peer, and 3 mentioned an executable download the evidence did not support. These checks cannot judge
  whether a summary is good. Not measured: whether the LLM improves triage.

Full reports: [development](docs/evaluation.md), [capture 2 (frozen)](docs/evaluation_capture2_frozen.md),
[findings](docs/FINDINGS_DAY6.md).

## Safety choices

- Log text, model output and analyst notes are untrusted: cleaned, shown as plain text, and neutralized in exports.
- The model cannot write scores. Its output must pass a schema check, and a keyword detector flags possible
  prompt injection. That detector can be evaded by rewording, and I tested one payload against one model.
- The LLM runs locally through Ollama, so incident data stays on the machine.
- The dashboard binds to `127.0.0.1` only (committed in `.streamlit/config.toml`). There is no login.

![Evidence next to the AI summary, and the decision form](docs/images/ai-summary-and-decision.png)

The AI summary above omits the regular beaconing that the evidence panel shows, yet states high confidence.
That is why the dashboard puts the evidence beside the summary and labels the summary unverified. The decision
shown was saved during testing.

## Quick start

Python 3.12 (the version CI uses).

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

python3 -m triageops.ingest path/to/eve.json
python3 -m triageops.correlate 600
python3 -m triageops.enrich
python3 -m triageops.scoring
python3 -m triageops.triage --backend mock          # or: --backend ollama --model llama3.2:3b

python3 -m streamlit run triageops/dashboard.py     # http://127.0.0.1:8501
```

The `mock` backend needs no model. Use `python3 -m streamlit`, not plain `streamlit`, so the package imports.
Packet captures and the database are not in this repository.

## Tests

```bash
pip install -r requirements-dev.txt
python3 -m playwright install chromium
python3 -m pytest tests -v
```

123 tests, run in CI on every push: unit tests, adversarial validator tests, headless UI tests, and
real-browser tests (Playwright) that use a temporary database and check that the real one is untouched.

## Limitations

- Two captures from one source, one labeler, one small model (3B), one run.
- Scoring weights and the beacon threshold are unvalidated starting values. The ATT&CK mapping is keyword-based.
- Correlation groups by host pair and time window only.
- Single analyst, no login, localhost only. Not a multi-user or production tool.
- Not shown: robustness to prompt injection, that the LLM improves triage, or that review improves accuracy.

## Data and license

The packet captures and answer sheets come from public traffic-analysis exercises published on
[Malware-Traffic-Analysis.net](https://www.malware-traffic-analysis.net/) (the 2019-03-19 and 2019-08-20
exercises). The label and IOC files in `data/` were transcribed from those answers for evaluation. No captures
are included and no malware samples were downloaded or run. Credit for the exercises belongs to their author.

Code is MIT licensed (see [LICENSE](LICENSE)). The license covers the code, not the third-party exercises.
