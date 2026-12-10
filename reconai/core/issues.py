"""Group saved findings into issues: one per outdated product version or repeated problem.

Shared by the PDF reports and the AI features so every view counts issues the same way
(the dashboard has the same rule in web/static/js/dashboard/views.js)."""

SEV_ORDER = ["critical", "high", "medium", "low", "info"]
PLAIN_WHY = {
    "cve": "This software version has publicly known security flaws. Attackers search for these versions.",
    "port": "This service can be reached by anyone on the internet.",
    "tls": "The website certificate has a problem, so browsers may warn visitors.",
    "email": "Weak email protection makes it easier to send fake mail in this domain's name.",
    "technology": "The site reveals its software, which helps attackers plan.",
}


def sev_of(finding):
    value = str(finding.get("severity") or "info").lower().split(".")[-1]
    return value if value in SEV_ORDER else "info"


def group_findings(assessment):
    """One issue per outdated product version, or per repeated problem (same rule as the dashboard)."""
    cves = assessment.get("cves") or []
    groups = {}
    for f in assessment.get("findings") or []:
        host = f.get("hostname") or ""
        if f.get("category") == "cve" and f.get("cve_id"):
            record = next((c for c in cves if c.get("cve_id") == f.get("cve_id") and (not host or c.get("hostname") == host)), {})
            product = " ".join(str(x) for x in (record.get("technology"), record.get("observed_version")) if x) or "detected software"
            key, title = f"cve|{product}", f"Outdated {product}"
            action = f"Upgrade {product} to a supported version that includes the supplier's fixes."
        else:
            title = str(f.get("title") or "Finding")
            if host:
                title = title.replace(f" on {host}", "").replace(host, "").rstrip(": ").strip() or str(f.get("title"))
            key, action = f"{f.get('category')}|{title}", f.get("remediation") or "Review this finding with the system owner."
        g = groups.setdefault(key, {"key": key, "title": title, "action": action, "category": f.get("category"),
                                    "items": [], "hosts": [], "kev": 0, "cvss": None, "worst": "info"})
        g["items"].append(f)
        if host and host not in g["hosts"]:
            g["hosts"].append(host)
        g["kev"] += 1 if f.get("is_kev") else 0
        if isinstance(f.get("cvss_score"), (int, float)):
            g["cvss"] = max(g["cvss"] or 0, f["cvss_score"])
        if SEV_ORDER.index(sev_of(f)) < SEV_ORDER.index(g["worst"]):
            g["worst"] = sev_of(f)
    return sorted(groups.values(), key=lambda g: (SEV_ORDER.index(g["worst"]), -g["kev"], -(g["cvss"] or 0), -len(g["items"])))
