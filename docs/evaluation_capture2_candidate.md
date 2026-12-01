# TriageOps evaluation

Generated: 2026-10-20T15:39:39+00:00
Model that wrote the AI summaries: llama3.2:3b
Ground truth: data/labels_capture2.csv and data/iocs_capture2.csv, from the 2019-08-20 answers PDF.
The labels were written before any score existed for this capture; the addendum was committed first (docs/LABELING_ADDENDUM_CAPTURE2.md).

## 1. Rule bands versus confirmed labels

| Incident | Peer | Rule score | Rule band | Expected band | Result |
|---|---|---|---|---|---|
| #1 | 172.217.6.174 | 45 | Medium | Medium | match |
| #2 | 94.103.86.146 | 45 | Medium | High | under-triaged |
| #3 | 191.37.181.152 | 10 | Low | High | under-triaged |
| #5 | 10.8.20.8 | 20 | Low | Medium | under-triaged |
| #7 | 185.248.87.88 | 10 | Low | Medium | under-triaged |
| #8 | 94.103.87.160 | 55 | Medium | High | under-triaged |
| #9 | 185.183.98.232 | 60 | Medium | High | under-triaged |
| #10 | 170.238.117.187 | 60 | Medium | High | under-triaged |

Result: 1 of 8 match, 7 under-triaged, 0 over-triaged, 0 unscored.

## 1b. Unconfirmed incidents (not confirmed as malicious)

These incidents are not on the answers' list of malicious activity. Unconfirmed does not mean benign. A rule band above Low is not confirmed as wrong: the answers may simply not list all activity. They are shown here and are not counted in section 1.

| Incident | Peer | Rule score | Rule band | Result |
|---|---|---|---|---|
| #4 | 208.67.222.222 | 20 | Low | unconfirmed: Low |
| #6 | 10.8.20.8 | 45 | Medium | unconfirmed: above Low |

Result: 1 of 2 unconfirmed incidents are scored above Low.

## 2. IOC coverage

7 of 13 IOC addresses appear in at least one alert; 7 of 13 are the peer of an incident.
No alert means the Suricata rules did not fire on that traffic, not that nothing happened.

IOC addresses with no incident:

| IP | Port | Role | Description |
|---|---|---|---|
| 185.193.141.166 | 443 | c2 | kjoanaxbrennan.top HTTPS/SSL/TLS traffic caused by Ursnif |
| 139.198.5.65 | 80 and 4 | payload_delivery | activity.qingcloud.com GET 4antifreeze.rar (Trickbot binary retrieval) and HTTPS |
| 206.189.74.47 | 80 and 4 | payload_delivery | idogoiania.com.br GET 3antifreeze.rar (Trickbot binary retrieval) and HTTPS redi |
| 68.183.185.221 | 80 | payload_delivery | boozzdigital.com GET antifreeze.rar (Trickbot binary retrieval) |
| 89.105.203.184 | 443 | c2 | SSL/TLS traffic caused by Trickbot |
| 185.117.75.41 | 447 | c2 | SSL/TLS traffic caused by Trickbot |

## 3. Robustness of the rule bands (leave-one-rule-out)

For each incident, one rule's points are removed at a time and the band is recomputed with the same thresholds scoring.py uses. A band that flips often depends on a few large weights. This shows brittleness, not that a band is wrong.

| Incident | Score | Band | Rules | Points above band floor | Removals that change the band | Which |
|---|---|---|---|---|---|---|
| #1 | 45 | Medium | 2 | 5 | 2 | -30 gives Low; -15 gives Low |
| #2 | 45 | Medium | 2 | 5 | 2 | -30 gives Low; -15 gives Low |
| #3 | 10 | Low | 1 | 10 | 0 | none |
| #4 | 20 | Low | 1 | 20 | 0 | none |
| #5 | 20 | Low | 1 | 20 | 0 | none |
| #6 | 45 | Medium | 3 | 5 | 2 | -30 gives Low; -10 gives Low |
| #7 | 10 | Low | 1 | 10 | 0 | none |
| #8 | 55 | Medium | 2 | 15 | 2 | -30 gives Low; -25 gives Low |
| #9 | 60 | Medium | 3 | 20 | 2 | -30 gives Low; -25 gives Low |
| #10 | 60 | Medium | 4 | 20 | 1 | -30 gives Low |

Result: 11 of 20 single-rule removals change a band; 6 of 10 incidents change band under at least one removal.

## 4. AI summaries versus the evidence

Rules-only gives a score, its reasons and ATT&CK techniques. Rules plus LLM adds a plain-English summary and suggested actions. These checks test whether that addition is consistent with the evidence the pipeline already holds. They are keyword rules, not a judgment of summary quality.

Incidents with a valid AI summary: 10 of 10.

| Check | pass | fail | n/a |
|---|---|---|---|
| Names the host or peer IP | 7 | 3 | 0 |
| Mentions beaconing (when evidence says beaconing) | 0 | 0 | 10 |
| Mentions the executable (when evidence says download) | 2 | 0 | 8 |
| Names the malware family (when the signature names it) | 1 | 2 | 7 |
| No beaconing claim without evidence | 2 | 1 | 7 |
| No executable claim without evidence | 5 | 3 | 2 |
| No IP address other than host and peer | 10 | 0 | 0 |

Per incident (fail means a problem was found):

| Incident | Stated confidence | Failed checks | Which |
|---|---|---|---|
| #1 | medium | 2 | family_named, unsupported_executable |
| #2 | medium | 1 | family_named |
| #3 | low | 0 | none |
| #4 | low | 2 | host_or_peer_named, unsupported_executable |
| #5 | low | 0 | none |
| #6 | medium | 0 | none |
| #7 | medium | 0 | none |
| #8 | medium | 1 | host_or_peer_named |
| #9 | medium | 0 | none |
| #10 | medium | 3 | host_or_peer_named, unsupported_beaconing, unsupported_executable |

Stored summaries and actions (read these to confirm the checks are fair):

- Incident #1: `Medium-severity incident detected on host 10.8.20.101, involving ET MALWARE signature and potential CnC beacon activity`
  - action: `Investigate host 10.8.20.101 for suspicious activity`
  - action: `Verify ET MALWARE signature and its relevance to the incident`
  - action: `Check for any recent executable downloads or changes to the system`
- Incident #2: `Incident 2 involves host 10.8.20.101 communicating with peer 94.103.86.146, with 3 alerts from August 20, 2019, indicating potential malicious activity. The top Suricata severity is 1 and at least one ET MALWARE signature is present.`
  - action: `Investigate host 10.8.20.101 and peer 94.103.86.146 for potential malicious activity`
  - action: `Review Suricata and ET MALWARE signatures for further insights`
  - action: `Check system logs for any additional relevant information`
- Incident #3: `Low-severity incident detected on 10.8.20.101, involving peer 191.37.181.152, with a single alert from 2019-08-20T15:42:12.123544-0400. The incident is associated with a Suricata severity of 3.`
  - action: `Monitor the peer relationship between 10.8.20.101 and 191.37.181.152`
  - action: `Verify the legitimacy of the OpenSSL Demo CA - Internet Widgits Pty (O) signature`
- Incident #4: `Incident 4 shows a low-severity alert from 2019, involving a peer connection with OpenDNS. The Suricata severity is 2, indicating a potential issue with external IP lookup domain. No executable download signatures or beacon timing anomalies are present.`
  - action: `Investigate the OpenDNS connection`
  - action: `Verify the external IP lookup domain`
  - action: `Check for any recent changes to the incident`
- Incident #5: `Host 10.8.20.101 received a DNS query to a potentially hostile *.top domain`
  - action: `Investigate the DNS query`
  - action: `Check the host's DNS settings`
  - action: `Verify the domain's legitimacy`
- Incident #6: `Medium-severity incident detected on host 10.8.20.101, involving multiple Suricata SMB alerts and ET EXPLOIT ETERNALBLUE Probe indicators`
  - action: `Investigate host 10.8.20.101 for any recent changes or suspicious activity`
  - action: `Verify the integrity of the host's SMB service and ensure it is up-to-date`
  - action: `Monitor the host for any further suspicious activity or changes`
- Incident #7: `Host 10.8.20.101 is communicating with 185.248.87.88, with a Suricata severity of 3, indicating a potential security issue. The incident is classified as Low risk due to the score of 10.`
  - action: `Investigate the communication between 10.8.20.101 and 185.248.87.88`
  - action: `Verify the TLS version used in the communication`
  - action: `Check for any other suspicious activity`
- Incident #8: `Medium-severity incident detected, likely related to executable download, with multiple potential indicators`
  - action: `Investigate the top Suricata severity alert`
  - action: `Analyze the executable download signatures`
  - action: `Verify the presence of potential second-stage downloads`
- Incident #9: `Incident 9: Medium-severity incident detected with top Suricata severity 1, executable download signatures present, and moderate alert volume. The incident involves host 10.8.20.101 and peer 185.183.98.232, and is related to T1105 Ingress Tool Transfer. The incident is likely related to a malicious executable download.`
  - action: `Investigate host 10.8.20.101 and peer 185.183.98.232 for potential malicious activity`
  - action: `Analyze Suricata severity 1 and executable download signatures for further insight`
  - action: `Monitor for potential second-stage downloads`
- Incident #10: `Medium-severity incident detected involving Trickbot malware, with 20 alerts from 2019-08-20, multiple ET signatures, and application layer protocol usage.`
  - action: `Investigate host 10.8.20.101 and peer 170.238.117.187 for potential Trickbot infection`
  - action: `Review Suricata severity and ET signatures for further analysis`
  - action: `Check for any recent executable downloads or beacon activity`

## 5. What this evaluation cannot show

- 2 incident(s) are unconfirmed. They are not confirmed false positives, and they cannot be measured as false positives either way.
- The labels were written before any score existed for this capture; the addendum was committed first (docs/LABELING_ADDENDUM_CAPTURE2.md).
- 10 incidents from one capture, one labeler.
- The robustness check shows how much a band depends on single rules. It does not show that a band is right or wrong.
- The summary checks are keyword rules. They cannot understand negation or meaning, and they test specific failure modes, not whether a summary is good or useful.
- Coverage checks read the summary only; unsupported-claim checks read the summary and the actions.
- Results describe one small model on one run.
