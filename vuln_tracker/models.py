from dataclasses import dataclass

SEVERITIES = ["Critical", "High", "Medium", "Low", "None"]

def severity_from_cvss(cvss):
    if cvss is None:
        return "None"
    if cvss >= 9.0:
        return "Critical"
    if cvss >= 7.0:
        return "High"
    if cvss >= 4.0:
        return "Medium"
    if cvss > 0.0:
        return "Low"
    return "None"

@dataclass
class Finding:
    host: str
    plugin_id: str
    plugin_name: str
    cve: str = ""
    cvss: float | None = None
    severity: str = "None"
    port: str = ""
    description: str = ""
    exploit_available: bool = False

    @property
    def dedup_key(self):
        return (self.host, self.plugin_id, self.cve)

    @property
    def priority_score(self):
        base = self.cvss or 0.0
        return round(min(10.0, base + (1.5 if self.exploit_available else 0.0)), 2)

    @property
    def priority(self):
        if self.priority_score >= 9.0:
            return "P1"
        if self.priority_score >= 7.0:
            return "P2"
        if self.priority_score >= 4.0:
            return "P3"
        return "P4"
