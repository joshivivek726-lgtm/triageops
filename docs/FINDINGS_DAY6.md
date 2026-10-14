# Day 6 findings on the development capture (2019-03-19)

Status: written before any scoring change, and before the test capture was downloaded, run or labeled.
Every number below comes from docs/evaluation.md (commit 9fdb41d) or from the score reasons stored in
data/triageops.db, except the robustness figures in finding 4, which were computed by hand and will be
reproduced by evaluate.py in the next step.

## 1. Rule bands versus labels

3 of 5 incidents match the labels (#1, #2 and #3: High). #4 and #5 (Dridex TLS traffic, 4 alerts each)
score 45 (Medium) but are labeled High. 0 incidents are over-triaged. The labels were not blind (see
data/LABELING_RULES.md), and the rule bands were already visible before labeling.

## 2. Why #4 and #5 score 45

Their points are +30 for top Suricata severity and +15 for an ET MALWARE signature. The other rules reward
evidence they do not have: an executable download (+25), regular timing (+30, needs at least 5 alerts),
volume (+5 from 10 alerts, +10 from 50), 5 or more distinct signatures (+10), or a real threat-intel
match (+20).

Under the current rules, an incident with fewer than 5 alerts, no executable-download signature and no real
threat-intel match cannot score above 45. The score measures how much evidence was observed, not how
reliable the one signature is, and unknown evidence counts as no evidence.

## 3. Fixes considered and rejected

- Treat the ABUSE.CH SSL blacklist signature as a threat-intel match (+20): #4 and #5 would score 65,
  still Medium, because High starts at 70.
- Lower the High threshold from 70 to 45: all five incidents become High (5 of 5) and none is Medium, so
  the agreement figure would mean nothing. That is fitting the rules to the answers.

No weight or threshold has been changed.

## 4. The bands are brittle

#1's "+10: 7 different signatures fired (multi-stage evidence)" comes from 7 alerts spanning about 81 ms,
which looks like one HTTP download triggering overlapping rules. #3's 11 signatures span about 0.31 s.

Removing one rule's points at a time (computed by hand from the stored reasons), 11 of 17 single-rule
removals change an incident's band: #1 3 of 4, #2 2 of 4, #3 2 of 5, #4 2 of 2, #5 2 of 2.
Matching a label is therefore weaker evidence than it looks. This shows brittleness, not wrongness.

## 5. Coverage

4 of the answers PDF's 9 IOC addresses produced an alert. 203.45.1.75, 115.112.43.81 and 46.105.131.77
(Dridex TLS) and 109.230.231.176 and 189.189.64.242 (no server response) never alerted. The pipeline
cannot prioritize what no Suricata rule flagged.

## 6. AI summaries

3 of 5 summaries fail at least one check:

- #2 fails 3: it misses the regular timing, does not name Remcos, and recommends checking executable
  downloads that the evidence says did not occur. It states confidence "high".
- #4 fails 2: it names no IP address and does not name Dridex.
- #5 fails 1: the summary does not name Dridex (the name appears only in an action that quotes the signature).

None of the 3 summaries whose signature names a malware family names it. No summary names an IP address
other than the host and peer (0 of 5). Every summary repeats the rule band, so the LLM cannot correct an
under-triaged incident.

Limits: keyword checks that cannot read negation or meaning, one small model (llama3.2:3b), one run.

## 7. Not tested

A host-level rule (raise incidents on a host that already has a High incident) matches how the answers PDF
treats this as one compromise. All five incidents share one host, so this capture cannot test it.
Future work.

## 8. Decision

Document these findings (this file), add a robustness check to evaluate.py, then test on a second capture
under the protocol in docs/EVALUATION_PROTOCOL.md.

## Update after Part B

evaluate.py now reproduces finding 4: 11 of 17 single-rule removals change a band (#1 3 of 4, #2 2 of 4,
#3 2 of 5, #4 2 of 2, #5 2 of 2), and all 5 incidents change band under at least one removal. See section 3
of docs/evaluation.md. The original text above is unchanged; the Git tag protocol-v1 still shows this
file as first written.
