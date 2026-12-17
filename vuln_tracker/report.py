from datetime import date
from .db import is_overdue
from .models import SEVERITIES

def generate_report(conn, as_of: date) -> str:
    rows = [dict(r) for r in conn.execute("SELECT * FROM findings ORDER BY cvss DESC")]
    open_rows = [r for r in rows if r["status"] != "closed"]
    closed = [r for r in rows if r["status"] == "closed"]
    overdue = [r for r in open_rows if is_overdue(r, as_of)]
    mttr = None
    if closed:
        spans = [(date.fromisoformat(r["closed_at"]) - date.fromisoformat(r["first_seen"])).days
                 for r in closed if r["closed_at"]]
        if spans:
            mttr = sum(spans) / len(spans)
    lines = ["# Vulnerability Management Report", "",
             f"As of: {as_of.isoformat()}", "",
             "## Open findings by severity", "",
             "| Severity | Open |", "|---|---|"]
    for sev in SEVERITIES:
        n = sum(1 for r in open_rows if r["severity"] == sev)
        if n or sev in ("Critical", "High", "Medium", "Low"):
            lines.append(f"| {sev} | {n} |")
    lines += ["", f"Total open: {len(open_rows)}", f"Total tracked: {len(rows)}", "",
              "## Overdue findings", ""]
    if overdue:
        lines += ["| ID | Host | Plugin | CVE | Severity | CVSS | Exploit | Owner | Due | Status |",
                  "|---|---|---|---|---|---|---|---|---|---|"]
        for r in sorted(overdue, key=lambda x: x["due_date"]):
            cvss = r["cvss"] if r["cvss"] is not None else "-"
            lines.append(f"| {r['id']} | {r['host']} | {r['plugin_name']} | {r['cve'] or '-'} | "
                         f"{r['severity']} | {cvss} | {'yes' if r['exploit_available'] else 'no'} | "
                         f"{r['owner']} | {r['due_date']} | {r['status']} |")
    else:
        lines.append("None.")
    lines += ["", "## Remediation", "",
              f"Closed findings: {len(closed)}",
              (f"Mean time to remediate (closed items): {mttr:.1f} days" if mttr is not None
               else "Mean time to remediate (closed items): n/a (none closed)"),
              "", "## All findings", "",
              "| ID | Host | Plugin | CVE | Severity | CVSS | Priority | Owner | First seen | Last seen | Due | Status | Scans |",
              "|---|---|---|---|---|---|---|---|---|---|---|---|---|"]
    for r in rows:
        cvss = r["cvss"] if r["cvss"] is not None else "-"
        lines.append(f"| {r['id']} | {r['host']} | {r['plugin_name']} | {r['cve'] or '-'} | "
                     f"{r['severity']} | {cvss} | {r['priority']} ({r['priority_score']}) | {r['owner']} | "
                     f"{r['first_seen']} | {r['last_seen']} | {r['due_date']} | {r['status']} | {r['scan_count']} |")
    lines.append("")
    return "\n".join(lines)
