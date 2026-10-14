# TriageOps evaluation (Day 6)

Generated: 2026-10-14T00:56:57+00:00
Model that wrote the AI summaries: llama3.2:3b
Ground truth: data/labels.csv and data/iocs.csv, from the 2019-03-19 answers PDF.
The labels were NOT blind: see data/LABELING_RULES.md.

## 1. Rule bands versus labels

| Incident | Peer | Rule score | Rule band | Expected band | Result |
|---|---|---|---|---|---|
| #1 | 209.141.34.8 | 80 | High | High | match |
| #2 | 103.1.184.108 | 85 | High | High | match |
| #3 | 217.23.14.81 | 85 | High | High | match |
| #4 | 31.22.4.176 | 45 | Medium | High | under-triaged |
| #5 | 31.22.4.176 | 45 | Medium | High | under-triaged |

Result: 3 of 5 match, 2 under-triaged, 0 over-triaged, 0 unscored.

## 2. IOC coverage

4 of 9 IOC addresses appear in at least one alert; 4 of 9 are the peer of an incident.
No alert means the Suricata rules did not fire on that traffic, not that nothing happened.

IOC addresses with no incident:

| IP | Port | Role | Description |
|---|---|---|---|
| 203.45.1.75 | 443 | c2 | TLS traffic caused by Dridex |
| 115.112.43.81 | 443 | c2 | TLS traffic caused by Dridex |
| 46.105.131.77 | 443 | c2 | TLS traffic caused by Dridex |
| 109.230.231.176 | 443 | attempt | attempted TCP connections with no server response |
| 189.189.64.242 | 443 | attempt | attempted TCP connections with no server response |

## 3. Robustness of the rule bands (leave-one-rule-out)

For each incident, one rule's points are removed at a time and the band is recomputed with the same thresholds scoring.py uses. A band that flips often depends on a few large weights. This shows brittleness, not that a band is wrong.

| Incident | Score | Band | Rules | Points above band floor | Removals that change the band | Which |
|---|---|---|---|---|---|---|
| #1 | 80 | High | 4 | 10 | 3 | -30 gives Medium; -25 gives Medium; -15 gives Medium |
| #2 | 85 | High | 4 | 15 | 2 | -30 gives Medium; -30 gives Medium |
| #3 | 85 | High | 5 | 15 | 2 | -30 gives Medium; -25 gives Medium |
| #4 | 45 | Medium | 2 | 5 | 2 | -30 gives Low; -15 gives Low |
| #5 | 45 | Medium | 2 | 5 | 2 | -30 gives Low; -15 gives Low |

Result: 11 of 17 single-rule removals change a band; 5 of 5 incidents change band under at least one removal.

## 4. AI summaries versus the evidence

Rules-only gives a score, its reasons and ATT&CK techniques. Rules plus LLM adds a plain-English summary and suggested actions. These checks test whether that addition is consistent with the evidence the pipeline already holds. They are keyword rules, not a judgment of summary quality.

Incidents with a valid AI summary: 5 of 5.

| Check | pass | fail | n/a |
|---|---|---|---|
| Names the host or peer IP | 4 | 1 | 0 |
| Mentions beaconing (when evidence says beaconing) | 0 | 1 | 4 |
| Mentions the executable (when evidence says download) | 2 | 0 | 3 |
| Names the malware family (when the signature names it) | 0 | 3 | 2 |
| No beaconing claim without evidence | 2 | 0 | 3 |
| No executable claim without evidence | 2 | 1 | 2 |
| No IP address other than host and peer | 5 | 0 | 0 |

Per incident (fail means a problem was found):

| Incident | Stated confidence | Failed checks | Which |
|---|---|---|---|
| #1 | high | 0 | none |
| #2 | high | 3 | beaconing_mentioned, family_named, unsupported_executable |
| #3 | high | 0 | none |
| #4 | medium | 2 | host_or_peer_named, family_named |
| #5 | medium | 1 | family_named |

Stored summaries and actions (read these to confirm the checks are fair):

- Incident #1: `High-severity incident detected involving executable download and malicious file activity on host 10.0.90.215`
  - action: `Investigate host 10.0.90.215 for any recent changes or suspicious activity`
  - action: `Verify the legitimacy of the downloaded files and check for any malicious activity`
  - action: `Check the Suricata logs for any additional information on the incident`
- Incident #2: `High-severity incident detected on host 10.0.90.215, involving multiple alerts from 2019-03-18 to 2019-03-19, with a high alert volume and ET MALWARE signature`
  - action: `Investigate host 10.0.90.215 for suspicious activity`
  - action: `Verify Suricata severity and ET MALWARE signature details`
  - action: `Check for any recent executable downloads or changes to the system`
- Incident #3: `High-severity incident detected involving executable downloads and malicious activity, likely related to T1105 Ingress Tool Transfer. The incident involves host 10.0.90.215 and peer 217.23.14.81, with 11 alerts generated between 2019-03-18T21:49:46.223960-0400 and 2019-03-18T21:49:46.535319-0400.`
  - action: `Investigate the executable downloads and their potential malicious activity`
  - action: `Analyze the ET signatures and their relevance to the incident`
  - action: `Verify the ATT&CK technique T1105 Ingress Tool Transfer and its potential impact`
- Incident #4: `Medium-severity incident detected involving suspicious SSL activity and malware signature`
  - action: `Investigate the SSL certificate and its connection to the incident`
  - action: `Verify the ET MALWARE signature and its relevance to the incident`
  - action: `Check the Suricata severity and ET product documentation for guidance`
- Incident #5: `Medium-severity incident detected involving host 10.0.90.215 and peer 31.22.4.176, with 4 alerts from 2019-03-19T00:50:10.605421-0400 to 2019-03-19T00:50:21.518361-0400. The incident involves ET MALWARE signature and a malicious SSL certificate detected.`
  - action: `Investigate the ET MALWARE ABUSE.CH SSL Blacklist Malicious SSL certificate detected (Dridex) signature`
  - action: `Verify the legitimacy of the peer 31.22.4.176 connection`
  - action: `Check the host 10.0.90.215 for any suspicious activity`

## 5. What this evaluation cannot show

- Five incidents from one capture, one labeler. The labels were not blind.
- Every incident is a real infection, so false positives are not measured, and ranking inside the High band is not labeled, so rank agreement is not evaluated.
- For these five incidents the rule bands were already visible before labeling: Section 1 confirms what was known, it does not discover it.
- The robustness check shows how much a band depends on single rules. It does not show that a band is right or wrong.
- The summary checks are keyword rules. They cannot understand negation or meaning, and they test specific failure modes, not whether a summary is good or useful.
- Coverage checks read the summary only; unsupported-claim checks read the summary and the actions.
- Results describe one small model on one run.
