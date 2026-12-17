import sys
from datetime import date
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from vuln_tracker.parsers import parse_file
from vuln_tracker.sla import load_sla, due_date
from vuln_tracker.db import connect, import_findings, set_status, is_overdue
from vuln_tracker.report import generate_report

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "samples"
SLA = load_sla(ROOT / "config" / "sla.json")
OWNERS = {"192.168.10.10": "Infrastructure Team"}

@pytest.fixture()
def conn(tmp_path):
    return connect(tmp_path / "test.db")

def import_round1(conn):
    findings = parse_file(SAMPLES / "scan_round1.nessus")
    return import_findings(conn, findings, date(2026, 11, 1), SLA, OWNERS)

# --- parsers ---------------------------------------------------------------

def test_parse_nessus():
    findings = parse_file(SAMPLES / "scan_round1.nessus")
    assert len(findings) == 4
    crit = [f for f in findings if f.cve == "CVE-2024-12345"][0]
    assert crit.host == "192.168.10.10"
    assert crit.plugin_id == "100001"
    assert crit.cvss == 9.8
    assert crit.severity == "Critical"
    assert crit.port == "443"
    assert crit.exploit_available is True
    assert "certificate" in crit.description

def test_parse_openvas():
    findings = parse_file(SAMPLES / "openvas_scan.xml")
    assert len(findings) == 2
    first = findings[0]
    assert first.host == "192.168.10.10"
    assert first.plugin_id == "1.3.6.1.4.1.25623.1.0.900001"
    assert first.cve == "CVE-2024-33333"
    assert first.cvss == 7.4
    assert first.severity == "High"
    assert first.port == "443/tcp"

def test_malformed_xml_rejected(tmp_path):
    bad = tmp_path / "bad.nessus"
    bad.write_text("<NessusClientData_v2><Report><unclosed>", encoding="utf-8")
    with pytest.raises(ValueError, match="Malformed XML"):
        parse_file(bad)

def test_unrecognised_format_rejected(tmp_path):
    other = tmp_path / "other.xml"
    other.write_text("<somethingelse/>", encoding="utf-8")
    with pytest.raises(ValueError, match="Unrecognised scanner format"):
        parse_file(other)

# --- SLA -------------------------------------------------------------------

def test_sla_due_dates():
    first = date(2026, 11, 1)
    assert due_date(first, "Critical", SLA) == date(2026, 11, 8)
    assert due_date(first, "High", SLA) == date(2026, 12, 1)
    assert due_date(first, "Medium", SLA) == date(2027, 1, 30)
    assert due_date(first, "Low", SLA) == date(2027, 4, 30)

def test_import_assigns_owner_and_due_date(conn):
    import_round1(conn)
    row = conn.execute("SELECT * FROM findings WHERE cve='CVE-2024-12345'").fetchone()
    assert row["owner"] == "Infrastructure Team"
    assert row["due_date"] == "2026-11-08"
    assert row["priority"] == "P1"  # 9.8 CVSS + exploit flag, capped at 10.0
    unassigned = conn.execute("SELECT * FROM findings WHERE host='192.168.10.11'").fetchone()
    assert unassigned["owner"] == "Unassigned"

# --- deduplication ----------------------------------------------------------

def test_dedup_across_scans(conn):
    ins, dup = import_round1(conn)
    assert (ins, dup) == (4, 0)
    findings2 = parse_file(SAMPLES / "scan_round2.nessus")
    ins, dup = import_findings(conn, findings2, date(2026, 12, 1), SLA, OWNERS)
    assert (ins, dup) == (1, 4)  # one new finding, four repeats
    total = conn.execute("SELECT COUNT(*) c FROM findings").fetchone()["c"]
    assert total == 5
    row = conn.execute("SELECT * FROM findings WHERE cve='CVE-2024-12345'").fetchone()
    assert row["first_seen"] == "2026-11-01"  # preserved
    assert row["last_seen"] == "2026-12-01"   # updated
    assert row["scan_count"] == 2
    assert row["due_date"] == "2026-11-08"    # still based on first seen

# --- overdue ----------------------------------------------------------------

def test_overdue_detection(conn):
    import_round1(conn)
    row = conn.execute("SELECT * FROM findings WHERE cve='CVE-2024-12345'").fetchone()
    assert not is_overdue(row, date(2026, 11, 8))   # due date itself is not overdue
    assert is_overdue(row, date(2026, 11, 9))
    set_status(conn, row["id"], "closed", date(2026, 11, 20))
    row = conn.execute("SELECT * FROM findings WHERE id=?", (row["id"],)).fetchone()
    assert not is_overdue(row, date(2026, 12, 1))   # closed items are never overdue

# --- status transitions ------------------------------------------------------

def test_status_transitions(conn):
    import_round1(conn)
    fid = conn.execute("SELECT id FROM findings LIMIT 1").fetchone()["id"]
    assert set_status(conn, fid, "in progress", date(2026, 11, 5))["status"] == "in progress"
    assert set_status(conn, fid, "retest", date(2026, 11, 20))["status"] == "retest"
    row = set_status(conn, fid, "closed", date(2026, 11, 25))
    assert row["status"] == "closed" and row["closed_at"] == "2026-11-25"
    row = set_status(conn, fid, "open", date(2026, 11, 26))  # reopen
    assert row["status"] == "open" and row["closed_at"] is None

def test_unknown_status_rejected(conn):
    import_round1(conn)
    fid = conn.execute("SELECT id FROM findings LIMIT 1").fetchone()["id"]
    with pytest.raises(ValueError, match="Unknown status"):
        set_status(conn, fid, "bogus", date(2026, 11, 5))

def test_closed_to_retest_is_invalid(conn):
    import_round1(conn)
    fid = conn.execute("SELECT id FROM findings LIMIT 1").fetchone()["id"]
    set_status(conn, fid, "closed", date(2026, 11, 10))
    with pytest.raises(ValueError, match="Invalid status transition"):
        set_status(conn, fid, "retest", date(2026, 11, 11))

# --- report ------------------------------------------------------------------

def test_report_contents(conn):
    import_round1(conn)
    fid = conn.execute("SELECT id FROM findings WHERE cve='CVE-2024-22222'").fetchone()["id"]
    set_status(conn, fid, "closed", date(2026, 11, 21))
    text = generate_report(conn, date(2026, 12, 15))
    assert "Closed findings: 1" in text
    assert "Mean time to remediate (closed items): 20.0 days" in text
    assert "CVE-2024-12345" in text  # appears in overdue list
    assert "| Critical | 1 |" in text
