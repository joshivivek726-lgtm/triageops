# Candidate change for the capture 2 test

Status: proposed. Written before any capture 2 score exists. Must be committed to Git
before the scoring step of the protocol (step 4 in EVALUATION_PROTOCOL.md).

## The change

One change only. The "multi-stage" +10 in scoring.py currently fires when an incident has
at least 5 distinct signatures. The candidate adds a second condition: the incident's alerts must
form at least 2 bursts.

A burst is a run of alerts, sorted by timestamp, in which each alert is no more than 1 second
after the previous one. The +10 requires at least 5 distinct signatures (unchanged) and at least
2 bursts (new).

Nothing else changes: no other weight, threshold, rule, band boundary or the 1-second value.

## Reason, from the development capture only

docs/FINDINGS_DAY6.md, section 4: incident #1's 7 signatures span about 81 ms, and incident #3's
11 signatures span about 0.31 s. Each is a single burst: one HTTP download triggering overlapping
rules. The current rule scores that as multi-stage behavior. The candidate tests whether the rule
measures what its name says.

## Predicted effect on the development capture (written before any run)

- #1: 80 becomes 70. Band stays High, but sits exactly on the High boundary.
- #3: 85 becomes 75. Band stays High.
- #2, #4 and #5: unchanged.
- No band changes on the development capture. Margins shrink.

If a run differs from this prediction, the difference is reported, not explained away.

## What could make this change wrong

Multi-stage behavior can finish within one second, for example an exploit kit that chains several
requests. The 1-second value is fixed here, is not tuned, and no other value will be tested on
capture 2. If it misfires, that is a finding.

## Protocol consequences

- The frozen run uses the pipeline at tag protocol-v1, checked out in a separate worktree:
  git worktree add ~/triageops_frozen protocol-v1
- The candidate run uses the same code plus this change only. The check is:
  git diff protocol-v1 -- triageops/scoring.py   (must show only the burst condition)
  git diff protocol-v1 --stat -- triageops/enrich.py triageops/correlate.py triageops/triage.py   (must print nothing)
- Each run gets its own copy of the capture 2 database, because scoring rebuilds incident_scores.
  Copy the database before enrich runs, and record its checksum.
- Both results go in the report, frozen first. The frozen result is the main result.
- If the candidate changes a capture 2 band, report it. Do not pick whichever version looks better.

## Result on capture 2 (added after the run)

The frozen and candidate reports are identical. Cause, checked directly with count_bursts on the
capture 2 database: only 2 incidents have at least 5 distinct signatures, and both span several
bursts (#10: 12 signatures, 7 bursts; #6: 7 signatures, 9 bursts). The burst condition is
therefore satisfied for both and the multi-stage points are unchanged. Every other incident has
fewer than 5 signatures, so the rule never applies to it.

Finding: C1 has no effect on capture 2. It does not explain the 7 under-triaged incidents.
The frozen result remains the main result. No claim is made that C1 improves accuracy.
