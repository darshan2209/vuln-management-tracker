"""Generate the synthetic sample scanner exports in samples/.

The samples are invented data for a small three-host lab estate. They are
not output from a real scan of any production system. Two Nessus rounds
(2026-11-01 and 2026-12-01) share most findings so deduplication and ageing
can be demonstrated, round 2 adds one new finding, and one OpenVAS report
(2026-12-01) covers the same estate in the other format.

Run from the repository root:  python tools/generate_samples.py
"""
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "samples"

NESSUS_HEAD = """<?xml version="1.0" encoding="UTF-8"?>
<NessusClientData_v2>
<Policy><policyName>Synthetic Lab Scan</policyName></Policy>
<Report name="Synthetic Lab Scan">
"""
NESSUS_TAIL = "</Report>\n</NessusClientData_v2>\n"

def nessus_host(host, items):
    rows = [f'<ReportHost name="{host}"><HostProperties>'
            f'<tag name="host-ip">{host}</tag></HostProperties>']
    for plugin_id, name, port, cve, cvss, risk, exploit, desc in items:
        rows.append(
            f'<ReportItem port="{port}" svc_name="www" protocol="tcp" '
            f'severity="3" pluginID="{plugin_id}" pluginName="{name}" pluginFamily="General">'
            f"<plugin_output>Synthetic output for {name}.</plugin_output>"
            f"<description>{desc}</description>"
            f"<risk_factor>{risk}</risk_factor>"
            f"<solution>Apply the vendor fix.</solution>"
            f"<cve>{cve}</cve>"
            f"<cvss_base_score>{cvss}</cvss_base_score>"
            f"<exploit_available>{str(exploit).lower()}</exploit_available>"
            f"</ReportItem>")
    rows.append("</ReportHost>")
    return "\n".join(rows)

# (plugin_id, name, port, cve, cvss, risk, exploit_available, description)
F_TLS = ("100001", "TLS Certificate Expiry Allows Interception", "443",
         "CVE-2024-12345", "9.8", "Critical", True,
         "The TLS service on this host uses a certificate chain that allows interception of encrypted traffic.")
F_SSH = ("100002", "OpenSSH Authentication Bypass Weakness", "22",
         "CVE-2023-99999", "7.5", "High", False,
         "The OpenSSH version on this host is affected by an authentication weakness.")
F_MYSQL = ("100003", "MySQL Default Credentials Check", "3306",
           "CVE-2024-22222", "5.3", "Medium", False,
           "The database service accepts a known default credential pair.")
F_BANNER = ("100004", "HTTP Server Banner Disclosure", "80",
            "", "3.1", "Low", False,
            "The web server banner discloses version information to unauthenticated users.")
F_RCE = ("100005", "Web Framework Remote Code Execution", "8080",
         "CVE-2025-11111", "8.1", "High", True,
         "The web framework on this host allows unauthenticated remote code execution. An exploit is available for this issue.")

ROUND1 = "\n".join([
    nessus_host("192.168.10.10", [F_TLS, F_SSH]),
    nessus_host("192.168.10.11", [F_MYSQL]),
    nessus_host("192.168.10.12", [F_BANNER]),
])
ROUND2 = "\n".join([
    nessus_host("192.168.10.10", [F_TLS, F_SSH]),
    nessus_host("192.168.10.11", [F_MYSQL, F_RCE]),
    nessus_host("192.168.10.12", [F_BANNER]),
])

OPENVAS = """<?xml version="1.0" encoding="UTF-8"?>
<report id="synthetic-openvas-1" format_id="xml">
<report_format><name>XML</name></report_format>
<results start="1" max="10">
<result id="r1">
<name>SSL/TLS Weak Cipher Suites</name>
<host>192.168.10.10</host>
<port>443/tcp</port>
<threat>High</threat>
<description>The SSL/TLS service on this host offers weak cipher suites that should be disabled.</description>
<nvt oid="1.3.6.1.4.1.25623.1.0.900001">
<name>SSL/TLS Weak Cipher Suites</name>
<cve>CVE-2024-33333</cve>
<cvss_base>7.4</cvss_base>
</nvt>
</result>
<result id="r2">
<name>Unpatched DNS Server Cache Poisoning Risk</name>
<host>192.168.10.12</host>
<port>53/udp</port>
<threat>Medium</threat>
<description>The DNS server on this host is missing a patch for a cache poisoning issue.</description>
<nvt oid="1.3.6.1.4.1.25623.1.0.900002">
<name>Unpatched DNS Server Cache Poisoning Risk</name>
<cve>CVE-2023-44444</cve>
<cvss_base>5.9</cvss_base>
</nvt>
</result>
</results>
</report>
"""

def main():
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "scan_round1.nessus").write_text(NESSUS_HEAD + ROUND1 + "\n" + NESSUS_TAIL, encoding="utf-8")
    (OUT / "scan_round2.nessus").write_text(NESSUS_HEAD + ROUND2 + "\n" + NESSUS_TAIL, encoding="utf-8")
    (OUT / "openvas_scan.xml").write_text(OPENVAS, encoding="utf-8")
    print(f"Wrote scan_round1.nessus, scan_round2.nessus and openvas_scan.xml to {OUT}")

if __name__ == "__main__":
    main()
