import csv
import json
from datetime import date, timedelta

DEFAULT_SLA = {"Critical": 7, "High": 30, "Medium": 90, "Low": 180, "None": 180}

def load_sla(path=None):
    if path is None:
        return dict(DEFAULT_SLA)
    data = json.loads(open(path, encoding="utf-8").read())
    sla = dict(DEFAULT_SLA)
    sla.update({k: int(v) for k, v in data.items()})
    return sla

def due_date(first_seen: date, severity: str, sla: dict) -> date:
    return first_seen + timedelta(days=sla.get(severity, 180))

def load_owners(path=None):
    owners = {}
    if path is None:
        return owners
    with open(path, newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            if row.get("host"):
                owners[row["host"].strip()] = (row.get("owner") or "Unassigned").strip()
    return owners
