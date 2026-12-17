# Vulnerability Management Report

As of: 2026-12-15

## Open findings by severity

| Severity | Open |
|---|---|
| Critical | 1 |
| High | 3 |
| Medium | 1 |
| Low | 1 |

Total open: 6
Total tracked: 7

## Overdue findings

| ID | Host | Plugin | CVE | Severity | CVSS | Exploit | Owner | Due | Status |
|---|---|---|---|---|---|---|---|---|---|
| 1 | 192.168.10.10 | TLS Certificate Expiry Allows Interception | CVE-2024-12345 | Critical | 9.8 | yes | Infrastructure Team | 2026-11-08 | open |
| 2 | 192.168.10.10 | OpenSSH Authentication Bypass Weakness | CVE-2023-99999 | High | 7.5 | no | Infrastructure Team | 2026-12-01 | open |

## Remediation

Closed findings: 1
Mean time to remediate (closed items): 39.0 days

## All findings

| ID | Host | Plugin | CVE | Severity | CVSS | Priority | Owner | First seen | Last seen | Due | Status | Scans |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | 192.168.10.10 | TLS Certificate Expiry Allows Interception | CVE-2024-12345 | Critical | 9.8 | P1 (10.0) | Infrastructure Team | 2026-11-01 | 2026-12-01 | 2026-11-08 | open | 2 |
| 5 | 192.168.10.11 | Web Framework Remote Code Execution | CVE-2025-11111 | High | 8.1 | P1 (9.6) | Platform Team | 2026-12-01 | 2026-12-01 | 2026-12-31 | open | 1 |
| 2 | 192.168.10.10 | OpenSSH Authentication Bypass Weakness | CVE-2023-99999 | High | 7.5 | P2 (7.5) | Infrastructure Team | 2026-11-01 | 2026-12-01 | 2026-12-01 | open | 2 |
| 6 | 192.168.10.10 | SSL/TLS Weak Cipher Suites | CVE-2024-33333 | High | 7.4 | P2 (7.4) | Infrastructure Team | 2026-12-01 | 2026-12-01 | 2026-12-31 | open | 1 |
| 7 | 192.168.10.12 | Unpatched DNS Server Cache Poisoning Risk | CVE-2023-44444 | Medium | 5.9 | P3 (5.9) | Infrastructure Team | 2026-12-01 | 2026-12-01 | 2027-03-01 | open | 1 |
| 3 | 192.168.10.11 | MySQL Default Credentials Check | CVE-2024-22222 | Medium | 5.3 | P3 (5.3) | Platform Team | 2026-11-01 | 2026-12-01 | 2027-01-30 | closed | 2 |
| 4 | 192.168.10.12 | HTTP Server Banner Disclosure | - | Low | 3.1 | P4 (3.1) | Infrastructure Team | 2026-11-01 | 2026-12-01 | 2027-04-30 | open | 2 |
