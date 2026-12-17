# Remediation SLA Policy

Due dates are calculated from the date a finding is first seen, using the
severity derived from its CVSS base score.

| Severity | CVSS range | Remediation due |
|---|---|---|
| Critical | 9.0 to 10.0 | 7 days |
| High | 7.0 to 8.9 | 30 days |
| Medium | 4.0 to 6.9 | 90 days |
| Low | 0.1 to 3.9 | 180 days |
| None | 0.0 or no score | 180 days |

The code reads these values from `config/sla.json`, so changing the policy
means editing that file, not the code. A finding is overdue when its due
date is before the report date and its status is not `closed`.

Risk priority combines the CVSS score with exploit availability: the
priority score is the CVSS score plus 1.5 when an exploit is flagged as
available, capped at 10.0. Scores map to priorities P1 (9.0 and above),
P2 (7.0 and above), P3 (4.0 and above) and P4 (below 4.0). Priority is an
ordering aid only. It does not change the SLA due date.
