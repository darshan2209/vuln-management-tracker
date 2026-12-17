"""Parsers for Nessus (.nessus) and OpenVAS/GVM XML reports.

The two formats have different schemas:
- Nessus: NessusClientData_v2 > Report > ReportHost > ReportItem, with
  child elements such as <cve>, <cvss_base_score>, <description>,
  <risk_factor> and <exploit_available>.
- OpenVAS/GVM: report > results > result, with a nested <nvt> element
  carrying @oid, <cve> and <cvss_base>, plus <threat> and <port>.
Only the fields listed in the README are extracted.
"""
import xml.etree.ElementTree as ET
from .models import Finding, severity_from_cvss

def _float(text):
    try:
        return float(text) if text not in (None, "", "NOCVE") else None
    except ValueError:
        return None

def _excerpt(text, limit=300):
    t = " ".join((text or "").split())
    return t[:limit]

def parse_file(path):
    """Parse a scanner export, auto-detecting the format.

    Raises ValueError with a clear message on malformed XML or an
    unrecognised format.
    """
    try:
        tree = ET.parse(path)
    except ET.ParseError as exc:
        raise ValueError(f"Malformed XML in {path}: {exc}") from exc
    except FileNotFoundError:
        raise ValueError(f"File not found: {path}") from None
    root = tree.getroot()
    if root.tag == "NessusClientData_v2":
        return parse_nessus(root)
    if root.tag == "report":
        return parse_openvas(root)
    raise ValueError(
        f"Unrecognised scanner format in {path}: root element <{root.tag}> "
        "(expected NessusClientData_v2 or report)")

def parse_nessus(root):
    findings = []
    for host_el in root.iter("ReportHost"):
        host = host_el.get("name", "")
        for item in host_el.findall("ReportItem"):
            cvss = None
            cve = ""
            desc = ""
            exploit = False
            for child in item:
                if child.tag == "cvss_base_score":
                    cvss = _float(child.text)
                elif child.tag == "cve":
                    cve = (child.text or "").strip()
                elif child.tag == "description":
                    desc = child.text or ""
                elif child.tag == "exploit_available":
                    exploit = (child.text or "").strip().lower() == "true"
            findings.append(Finding(
                host=host, plugin_id=item.get("pluginID", ""),
                plugin_name=item.get("pluginName", ""),
                cve=cve, cvss=cvss, severity=severity_from_cvss(cvss),
                port=item.get("port", ""), description=_excerpt(desc),
                exploit_available=exploit))
    return findings

def parse_openvas(root):
    findings = []
    results = root.find("results")
    if results is None:
        return findings
    for result in results.findall("result"):
        host_el = result.find("host")
        host = (host_el.text or "").strip() if host_el is not None else ""
        nvt = result.find("nvt")
        plugin_id = nvt.get("oid", "") if nvt is not None else ""
        name = ""
        cve = ""
        cvss = None
        if nvt is not None:
            name_el = nvt.find("name")
            name = name_el.text if name_el is not None and name_el.text else ""
            cve_el = nvt.find("cve")
            cve = (cve_el.text or "").strip() if cve_el is not None else ""
            if cve == "NOCVE":
                cve = ""
            cvss_el = nvt.find("cvss_base")
            cvss = _float(cvss_el.text if cvss_el is not None else None)
        desc_el = result.find("description")
        desc = desc_el.text if desc_el is not None else ""
        # The OpenVAS fields parsed here carry no dedicated exploit flag, so
        # a result is flagged only if its description explicitly states an
        # exploit is available.
        exploit = "exploit is available" in (desc or "").lower()
        port_el = result.find("port")
        findings.append(Finding(
            host=host, plugin_id=plugin_id,
            plugin_name=name or (result.findtext("name") or ""),
            cve=cve, cvss=cvss, severity=severity_from_cvss(cvss),
            port=(port_el.text or "") if port_el is not None else "",
            description=_excerpt(desc), exploit_available=exploit))
    return findings
