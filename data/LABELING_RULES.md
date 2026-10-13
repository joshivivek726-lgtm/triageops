# Ground-truth labeling rules (Day 6)

Source: 2019-03-19-traffic-analysis-exercise-answers.pdf (malware-traffic-analysis.net): the executive summary and the IOC list.
Labeler: Vivek Joshi Amarlapudi (one person). Date: October 12, 2026.

| Label | Rule |
|---|---|
| is_malicious | yes if the incident's peer IP is on the PDF's IOC list |
| role | taken from the PDF's description of that IOC (payload_delivery or c2) |
| expected_band | High = confirmed malicious AND (a payload was delivered to the host OR an attacker is actively communicating with or controlling it). Medium = confirmed malicious but only an attempt, no sign it worked. Low = nothing confirmed. |
| campaign | remcos or dridex, from the PDF. Incidents #4 and #5 share an IOC, so they are one campaign. |

## Limits of these labels

- NOT blind: the labeler had already seen the rule scores and bands (80, 85, 85, 45, 45) before writing the labels. The labels come from the PDF and the rules above, not from the scores.
- All five incidents are real infections, so every label is High. The data contains no benign incident: false positives cannot be measured, and ranking inside the High band is not labeled, so rank agreement is not evaluated.
- Coverage: the PDF lists 9 IOC addresses; only 4 produced alerts. No alerts for 203.45.1.75, 115.112.43.81, 46.105.131.77, 109.230.231.176, 189.189.64.242.
- The PDF does not confirm a macro delivery, an HFS web server, or an exploit kit. Those remain hypotheses.
- One labeler, one capture, five incidents.
