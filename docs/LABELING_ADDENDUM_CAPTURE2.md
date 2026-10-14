# Labeling addendum for the test capture (2019-08-20)

Written and committed before the answers PDF for this capture was opened.
It extends data/LABELING_RULES.md for cases the development capture did not have.
The original rules still apply.

Known before reading the answers: all 10 incidents involve one internal host (10.8.20.101);
two incidents (#5 and #6) have an internal peer, the domain controller 10.8.20.8, which cannot
appear on a list of external addresses; five incidents have a single alert.

## Rules

1. confirmed (is_malicious = yes): the answers PDF names the incident's peer address, OR names the
   specific activity or domain the incident's alerts are about (for example a domain from a DNS
   alert, or movement from the infected host to the domain controller).
2. unconfirmed (is_malicious = unconfirmed, expected_band = Low): the PDF names neither the peer nor
   the activity. Unconfirmed does not mean benign.
3. If the PDF is ambiguous about an incident, label it unconfirmed and say so in the justification.
   Do not guess.
4. For confirmed incidents: High when the PDF states that an attack succeeded (a payload was
   delivered, an attacker is communicating with the host, or another host was compromised). Medium
   when the PDF confirms the activity but states no success (reconnaissance, probes, attempts).
5. The campaign column holds the malware family named in the PDF, in lowercase, and is empty for
   unconfirmed incidents. The family-naming check applies only when the incident's signature names
   that family.
6. Labels are written from the PDF text alone. Scores, bands and AI summaries for this capture do
   not exist yet.
