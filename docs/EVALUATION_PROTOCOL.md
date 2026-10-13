# Evaluation protocol for the test capture

Written and committed before the test capture was downloaded, run, scored or labeled.
It is tagged protocol-v1 in Git.

## Purpose

The findings in docs/FINDINGS_DAY6.md come from one capture that was also used to design the labels.
This protocol tests whether the current pipeline behaves the same way on traffic it has not seen, and
prevents the evaluation from being fitted to the answers.

## Datasets

- Development capture: the 2019-03-19 traffic analysis exercise. Already seen. The findings come from it.
- Test capture: the 2019-08-20 traffic analysis exercise ("BadBundt") from malware-traffic-analysis.net,
  chosen from its scenario description before its alerts or answers were read. Same site, author, format
  and year as the development capture, but a different victim network and its own malware. It tests
  generalization across captures of this style, not across different environments or real-world traffic.

## Frozen system

- Pipeline code: everything in triageops/ at the commit tagged protocol-v1 (scoring weights and thresholds,
  ATT&CK keyword rules, enrichment, correlation, triage prompt and validator).
- Suricata and rules: the installed version and ruleset recorded in docs/environment_before_capture2.txt.
  suricata-update will not be run before the test capture is processed. If that file shows the ruleset
  changed after the development capture was processed, it is reported as a limitation.
- Correlation window: 600 seconds. LLM: llama3.2:3b via Ollama. Labeling rules: data/LABELING_RULES.md
  plus the extension below.
- To check at any time that nothing was tuned:
  git diff protocol-v1 -- triageops/scoring.py triageops/enrich.py triageops/correlate.py triageops/triage.py

## Order of work (the order is the protection)

1. Run the test capture through Suricata, ingest and correlate only, in a separate folder with its own
   database. Do not run enrich, scoring or triage yet, so no score or summary exists to be seen.
2. Read the answers PDF and write the labels and the IOC list for the test capture. Commit them.
3. Write down any candidate rule change (see below) and commit it.
4. Run enrich, scoring and triage with the frozen code. Run evaluate.py. Commit the report.
5. Report the frozen-system result as the main result, whatever it is.

## Labeling the test capture

Same rules as data/LABELING_RULES.md, extended for one case that the development capture did not have:
an incident whose peer is not on the answers PDF's IOC list gets is_malicious = unconfirmed and
expected_band = Low ("nothing confirmed"). Unconfirmed does not mean benign: the PDF may simply not list
every address. These rows are the only source of false-positive-style evidence and are reported
separately from the confirmed ones.

The campaign column holds the malware family name in lowercase as the answers PDF names it, and is empty
for unconfirmed incidents.

## Candidate rule change (optional)

At most one rule change may be tested. It must be written to docs/CANDIDATE_CHANGE.md and committed before
step 4, with its reason and the bands it would give on the development capture. The test report shows the
frozen system and the changed system side by side. The result on the test capture is reported even if the
change does not help. After the test result is seen, no further change is tested on this capture;
anything later is labeled exploratory.

## What will not be done

- No weight, threshold or keyword rule changes after step 4 to improve a result.
- No editing of labels after step 4.
- No reading of the test capture's scores or summaries before step 2 is committed.

## What the result can and cannot show

One test capture, one labeler, one small model, one run. A single capture can show that a problem repeats
or does not; it cannot give an accuracy figure or a statistical conclusion.
