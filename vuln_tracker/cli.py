import argparse
import sys
from datetime import date
from pathlib import Path
from .parsers import parse_file
from .sla import load_sla, load_owners
from .db import connect, import_findings, set_status
from .report import generate_report

def _date(s):
    try:
        return date.fromisoformat(s)
    except ValueError:
        raise argparse.ArgumentTypeError(f"Invalid date '{s}', expected YYYY-MM-DD")

def main(argv=None):
    p = argparse.ArgumentParser(
        prog="vuln-tracker",
        description="Track vulnerabilities from Nessus and OpenVAS scanner exports.")
    p.add_argument("--db", default="vuln-tracker.db", help="SQLite database path")
    sub = p.add_subparsers(dest="cmd", required=True)

    pi = sub.add_parser("import", help="Import a Nessus or OpenVAS export")
    pi.add_argument("file")
    pi.add_argument("--scan-date", type=_date, default=date.today())
    pi.add_argument("--owners", help="Host-to-owner mapping CSV")
    pi.add_argument("--sla", help="SLA policy JSON (defaults to the built-in policy)")

    pl = sub.add_parser("list", help="List findings")
    pl.add_argument("--status")
    pl.add_argument("--severity")

    ps = sub.add_parser("set-status", help="Change a finding's status")
    ps.add_argument("--id", type=int, required=True)
    ps.add_argument("--status", required=True, help="open, in progress, retest or closed")
    ps.add_argument("--date", type=_date, default=date.today(),
                    help="Date of the change (used as the closure date)")

    pr = sub.add_parser("report", help="Generate a Markdown report")
    pr.add_argument("--output")
    pr.add_argument("--as-of", type=_date, default=date.today())

    args = p.parse_args(argv)
    conn = connect(args.db)
    try:
        if args.cmd == "import":
            findings = parse_file(args.file)
            ins, dup = import_findings(conn, findings, args.scan_date,
                                       load_sla(args.sla), load_owners(args.owners))
            print(f"Imported {args.file}: {len(findings)} findings parsed, "
                  f"{ins} new, {dup} duplicate(s) merged.")
        elif args.cmd == "list":
            q = "SELECT * FROM findings WHERE 1=1"
            params = []
            if args.status:
                q += " AND status=?"
                params.append(args.status)
            if args.severity:
                q += " AND severity=?"
                params.append(args.severity)
            for r in conn.execute(q + " ORDER BY cvss DESC", params):
                print(f"{r['id']}: [{r['severity']}] {r['host']} {r['plugin_name']} "
                      f"({r['cve'] or 'no CVE'}) CVSS={r['cvss']} priority={r['priority']} "
                      f"owner={r['owner']} due={r['due_date']} status={r['status']} "
                      f"seen x{r['scan_count']}")
        elif args.cmd == "set-status":
            row = set_status(conn, args.id, args.status, args.date)
            extra = f" (closed {row['closed_at']})" if row["closed_at"] else ""
            print(f"Finding {row['id']} is now '{row['status']}'{extra}")
        elif args.cmd == "report":
            text = generate_report(conn, args.as_of)
            if args.output:
                Path(args.output).write_text(text, encoding="utf-8")
                print(f"Report written to {args.output}")
            else:
                print(text)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
