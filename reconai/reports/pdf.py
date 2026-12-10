"""ReconAI PDF presentation of captured saved facts. No security calculations."""

from collections import Counter
from io import BytesIO
import json
from pathlib import Path
from xml.sax.saxutils import escape

import reportlab
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    PageBreak,
    Spacer,
    Table,
    TableStyle,
    Flowable,
)

from reconai.reports.snapshot import VERSION
from reconai.version import __version__ as application_version

INK = colors.HexColor("#142a32")
MUTED = colors.HexColor("#4b6169")
SAGE = colors.HexColor("#b2dec4")
RULE = colors.HexColor("#d5e1db")
PAPER = colors.HexColor("#f0f5f2")
MAX_PAGES = 120
LIMITS = {
    "assets": 80,
    "relationships": 80,
    "services": 60,
    "technologies": 60,
    "tls": 60,
    "vulnerabilities": 60,
    "findings": 40,
    "paths": 15,
    "fixes": 40,
    "evidence": 50,
    "history": 60,
}


SEV_ORDER = ["critical", "high", "medium", "low", "info"]
SEV_FILL = {"critical": "#c62845", "high": "#e0662a", "medium": "#c99a12", "low": "#3f7fd0", "info": "#6b7b86"}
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
        g = groups.setdefault(key, {"title": title, "action": action, "category": f.get("category"),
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


def coverage_label(saved):
    """Summarize recorded limits for the brief while retaining raw technical evidence."""
    if not isinstance(saved, dict):
        return saved or "Not recorded"
    if saved.get("partial") or saved.get("truncated") or saved.get("graph_complete") is False:
        return "Partial coverage"
    return saved.get("status") or ("Complete" if saved.get("graph_complete") is True else "Not recorded")


def readable(value):
    if value is None:
        return "Not recorded"
    if isinstance(value, dict):
        return "; ".join(f"{str(k).replace('_', ' ')}: {readable(v)}" for k, v in sorted(value.items(), key=lambda item: str(item[0]))) or "None recorded"
    if isinstance(value, (list, tuple)):
        return ", ".join(readable(item) for item in value) or "None recorded"
    if isinstance(value, bool):
        return "Yes" if value else "No"
    return str(value)


CHECK_NAMES = {"ports": "Port checks", "technology": "Technology identification", "tls": "TLS certificate checks",
               "http": "Web service checks", "cve": "Known vulnerability matching", "email": "Email security",
               "ai": "Optional AI analysis", "dns": "DNS records", "dkim": "DKIM email authentication"}
CHECK_RESULTS = {"COMPLETED": "Completed", "UNKNOWN": "Outcome unknown", "ERROR": "Check failed",
                 "NOT_ASSESSED": "Not assessed", "PARTIAL": "Partially assessed", "SKIPPED": "Skipped", "FAILED": "Check failed", "DEGRADED": "Incomplete results"}


def fonts():
    # Portable fonts shipped with the already-pinned ReportLab dependency.
    root = Path(reportlab.__file__).parent / "fonts"
    for name, file in (("ReconBody", "Vera.ttf"), ("ReconBold", "VeraBd.ttf")):
        if name not in pdfmetrics.getRegisteredFontNames():
            pdfmetrics.registerFont(TTFont(name, str(root / file)))
    pdfmetrics.registerFontFamily("ReconBody", normal="ReconBody", bold="ReconBold")


def text(value, limit=1400):
    if value is None:
        return "Not available"
    if isinstance(value, str) and value.lstrip().startswith(("{", "[")):
        try:
            value = json.loads(value)
        except (ValueError, RecursionError):
            pass
    if isinstance(value, (dict, list)):
        value = readable(value)
    value = str(value)
    omitted = max(0, len(value) - limit)
    value = value[:limit]
    glyphs = pdfmetrics.getFont("ReconBody").face.charToGlyph
    value = "".join(
        ch
        if ch in "\n\t" or (ord(ch) >= 32 and glyphs.get(ord(ch)))
        else f"[U+{ord(ch):04X}]"
        for ch in value
    )
    if omitted:
        value += f" [TRUNCATED: {omitted} characters omitted; consult saved evidence]"
    return escape(value).replace("\n", "<br/>").replace("\t", "    ")


class NumberedCanvas(canvas.Canvas):
    def __init__(self, *args, bundle, **kwargs):
        super().__init__(*args, **kwargs)
        self.pages = []
        self.bundle = bundle

    def showPage(self):
        if len(self.pages) >= MAX_PAGES:
            raise ValueError(
                "Report exceeds the 120-page rendering bound; choose the executive report or a smaller saved assessment"
            )
        self.pages.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        total = len(self.pages)
        for state in self.pages:
            self.__dict__.update(state)
            self.setFillColor(MUTED)
            self.setFont("ReconBody", 7)
            target_label = (
                str(self.bundle["assessment"]["domain"])
                .encode("ascii", "backslashreplace")
                .decode()[:50]
            )
            self.drawString(
                42,
                34,
                f"{target_label} | {str(self.bundle['assessment'].get('started_at', ''))[:10]}",
            )
            self.drawString(
                42,
                25,
                f"Assessment #{self.bundle['assessment']['id']} | {self.bundle['options']['classification']}",
            )
            self.drawRightString(A4[0] - 42, 25, f"Page {self._pageNumber} of {total}")
            super().showPage()
        super().save()


class RouteDiagram(Flowable):
    """Ordered saved nodes/edges, with no topology inference or renderer dependency."""

    def __init__(self, path, graph, style, width):
        super().__init__()
        self.route = path
        self.nodes = {n["node_id"]: n for n in graph.get("graph", {}).get("nodes", [])}
        self.edges = {e["edge_id"]: e for e in graph.get("graph", {}).get("edges", [])}
        self.ids = path.get("node_ids", [])[:6]
        self.style = style
        self.width = width
        self.labels = []
        for nid in self.ids:
            node = self.nodes.get(nid, {})
            label = Paragraph(
                f"<b>{text(node.get('type', 'NODE'), 40)}</b> - {text(node.get('label', nid), 160)}<br/>{text(nid, 100)}",
                style,
            )
            _, height = label.wrap(width - 20, 1000)
            self.labels.append((label, height, max(48, height + 12)))
        self.height = max(28, sum(h + 16 for _, _, h in self.labels))

    def draw(self):
        c = self.canv
        cursor = self.height
        for i, nid in enumerate(self.ids):
            label, h, box_height = self.labels[i]
            y = cursor - box_height
            cursor = y - 16
            c.setFillColor(PAPER)
            c.setStrokeColor(RULE)
            c.roundRect(0, y, self.width, box_height, 4, fill=1, stroke=1)
            label.drawOn(c, 10, y + (box_height - h) / 2)
            if i < len(self.ids) - 1:
                eid = (
                    (self.route.get("edge_ids") or [])[i]
                    if i < len(self.route.get("edge_ids") or [])
                    else None
                )
                edge = self.edges.get(eid, {})
                matches = (
                    edge.get("source") == nid and edge.get("target") == self.ids[i + 1]
                )
                c.setStrokeColor(MUTED)
                c.line(10, y - 1, 10, y - 14)
                c.line(10, y - 14, 7, y - 10)
                c.line(10, y - 14, 13, y - 10)
                c.setFont("ReconBody", 8)
                c.setFillColor(MUTED)
                c.drawString(
                    22,
                    y - 11,
                    str(
                        edge.get("type") if matches else "Missing/mismatched saved edge"
                    )[:70],
                )


class Report:
    def __init__(self, bundle):
        fonts()
        self.b = bundle
        self.s = bundle["assessment"]
        self.story = []
        self.width = A4[0] - 84
        self.style = {
            "body": ParagraphStyle(
                "Body",
                fontName="ReconBody",
                fontSize=9,
                leading=13,
                textColor=INK,
                spaceAfter=5,
                splitLongWords=1,
            ),
            "small": ParagraphStyle(
                "Small",
                fontName="ReconBody",
                fontSize=8,
                leading=11,
                textColor=MUTED,
                spaceAfter=6,
                splitLongWords=1,
            ),
            "h1": ParagraphStyle(
                "H1",
                fontName="ReconBold",
                fontSize=22,
                leading=28,
                textColor=INK,
                spaceBefore=14,
                spaceAfter=14,
                keepWithNext=True,
            ),
            "h2": ParagraphStyle(
                "H2",
                fontName="ReconBold",
                fontSize=12,
                leading=16,
                textColor=INK,
                spaceBefore=12,
                spaceAfter=8,
                keepWithNext=True,
            ),
            "cell": ParagraphStyle(
                "Cell",
                fontName="ReconBody",
                fontSize=8,
                leading=11,
                textColor=INK,
                splitLongWords=1,
            ),
        }

        if self.b["options"]["report_type"] == "technical":
            # Dense evidence sections need less inter-field whitespace, not
            # fewer records or a smaller typeface. Keep executive spacing intact.
            self.style["body"].leading = 12
            self.style["body"].spaceAfter = 2
            self.style["h2"].spaceBefore = 9
            self.style["h2"].spaceAfter = 5

    def p(self, value, style="body", limit=1400):
        self.story.append(Paragraph(text(value, limit), self.style[style]))

    def h(self, value):
        self.p(value, "h1")

    def detail(self, title, fields):
        self.p(title, "h2", 240)
        for label, value in fields.items():
            self.story.append(
                Paragraph(
                    f"<b>{text(label, 80)}</b>: {text(value)}", self.style["body"]
                )
            )

    def table(self, headers, rows, widths=None):
        if not rows:
            self.p(
                "No retained records in this section. Review coverage before interpreting an empty result.",
                "small",
            )
            return
        cells = [
            [Paragraph(text(v, 500), self.style["cell"]) for v in row]
            for row in [headers, *rows]
        ]
        table = Table(
            cells,
            colWidths=[self.width * w for w in widths]
            if widths
            else [self.width / len(headers)] * len(headers),
            repeatRows=1,
            splitByRow=1,
            splitInRow=1,
            hAlign="LEFT",
        )
        table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), SAGE),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LINEBELOW", (0, 0), (-1, 0), 1, INK),
                    ("LINEBELOW", (0, 1), (-1, -1), 0.3, RULE),
                    ("TOPPADDING", (0, 0), (-1, -1), 8),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
                    ("LEFTPADDING", (0, 0), (-1, -1), 6),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                ]
            )
        )
        self.story.extend([table, Spacer(1, 10)])

    def selected(self, kind, rows, limit=None):
        cap = limit or LIMITS[kind]
        if len(rows) > cap:
            self.p(f"Showing {cap} of {len(rows)}. Omitted from this section: {len(rows) - cap}.", "small")
        return rows[:cap]

    def snapshots(self):
        g = self.s.get("graph_provenance") or {}
        rm = self.s.get("remediation_provenance") or {}
        if not g.get("available"):
            g = {}
        if (
            rm.get("historical_snapshot_absent")
            or rm.get("snapshot_basis") == "CURRENT_MODEL_SIMULATION"
        ):
            rm = {}
        return g, rm

    def cover(self):
        self.h(self.b["options"]["report_type"].title() + " Report")
        self.p(self.s["domain"], "h2", 300)
        self.p(
            f"Assessment #{self.s['id']} | Assessed {self.s.get('started_at')} | "
            f"Generated {self.b['generated_at']} | {self.b['options']['classification']}",
            "small",
        )

    def short_host(self, host):
        domain = self.s["domain"]
        return host[: -len(domain) - 1] if host and host != domain and host.endswith("." + domain) else (host or domain)

    def kpis(self, cells):
        """A row of big-number boxes: (value, label, colour)."""
        big = ParagraphStyle("Kpi", parent=self.style["h1"], fontSize=20, leading=24, spaceBefore=0, spaceAfter=2, alignment=1)
        lab = ParagraphStyle("KpiLabel", parent=self.style["small"], alignment=1, spaceAfter=0)
        row = [[Paragraph(f'<font color="{colour}">{escape(str(value))}</font>', big), Paragraph(escape(label), lab)] for value, label, colour in cells]
        table = Table([row], colWidths=[self.width / len(cells)] * len(cells), hAlign="LEFT")
        table.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 0.6, RULE), ("INNERGRID", (0, 0), (-1, -1), 0.6, RULE),
                                   ("BACKGROUND", (0, 0), (-1, -1), PAPER), ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                                   ("TOPPADDING", (0, 0), (-1, -1), 10), ("BOTTOMPADDING", (0, 0), (-1, -1), 10)]))
        self.story.extend([table, Spacer(1, 12)])

    def executive_summary(self):
        """Plain-language first pages: the numbers, what to fix first, progress and how to read it."""
        s, domain = self.s, self.s["domain"]
        findings = s.get("findings") or []
        counts = Counter(sev_of(f) for f in findings)
        groups = group_findings(s)
        hosts = len(s.get("assets") or [])
        open_services = sum(1 for x in (s.get("services") or []) if str(x.get("state") or "").lower() == "open")
        graph, _ = self.snapshots()
        paths = len(graph.get("paths") or []) if graph else 0
        kev = sum(1 for f in findings if f.get("is_kev"))
        score = self.b["score"]
        security = score.get("security_score")
        if str(s.get("notes") or s.get("authorization") or "").startswith("SYNTHETIC DEMO DATA") or any("SYNTHETIC DEMO DATA" in str(e) for e in (s.get("errors") or [])[:2]):
            self.p("Classroom example. The observations below are simulated: this is a fictional organisation and no real system was scanned.", "h2")
        self.p("At a glance", "h2")
        tone = "#1f8a5b" if isinstance(security, (int, float)) and security >= 70 else "#c99a12" if isinstance(security, (int, float)) and security >= 40 else "#c62845"
        self.kpis([
            (f"{round(security)}/100" if isinstance(security, (int, float)) else "n/a", "Security score (higher is better)", tone),
            (len(findings), f"Findings: {counts['critical']} critical, {counts['high']} high", SEV_FILL["critical"] if counts["critical"] else "#142a32"),
            (hosts, f"Public hosts, {open_services} open services", "#142a32"),
            (paths, "Possible attack routes", "#142a32"),
            (kev, "Known-exploited flaws (CISA KEV)", SEV_FILL["critical"] if kev else "#1f8a5b"),
        ])
        started = str(s.get("started_at") or "")[:10]
        top = groups[0] if groups else None
        summary = (f"ReconAI checked {domain} from the internet on {started}. It found {hosts} public "
                   f"{'host' if hosts == 1 else 'hosts'} with {open_services} open {'service' if open_services == 1 else 'services'} "
                   f"and recorded {len(findings)} {'finding' if len(findings) == 1 else 'findings'}, which come down to {len(groups)} separate "
                   f"{'issue' if len(groups) == 1 else 'issues'}. ")
        if counts["critical"] or counts["high"]:
            summary += f"{counts['critical']} findings are critical and {counts['high']} are high. "
        if kev:
            summary += f"{kev} involve software flaws that attackers are already known to exploit. "
        if top:
            where = ", ".join(self.short_host(h) for h in top["hosts"][:3]) or domain
            summary += f"The most urgent issue is: {top['title']} ({where})."
        self.p(summary)
        if score.get("rating"):
            rating = str(score.get("rating")).lower()
            note = (" A core check (port scan or vulnerability lookup) did not run, so no rating is given. The findings below are still valid."
                    if "incomplete" in rating else
                    " Some checks were incomplete (for example, ports that never answered), so the rating covers what was checked."
                    if "partial coverage" in rating else "")
            self.p(f"Saved rating: {score['rating']}.{note}", "small")

        self.p("What to fix first", "h2")
        rows = []
        for i, g in enumerate(groups[:6], 1):
            where = ", ".join(self.short_host(h) for h in g["hosts"][:3]) + (f" +{len(g['hosts']) - 3} more" if len(g["hosts"]) > 3 else "")
            label = g["worst"].upper() + (" | KEV" if g["kev"] else "")
            count = f" ({len(g['items'])} CVEs)" if g["category"] == "cve" and len(g["items"]) > 1 else ""
            if g["category"] == "cve":
                ids = [str(f.get("cve_id")) for f in sorted(g["items"], key=lambda f: -(f.get("cvss_score") or 0))]
                why = f"Known flaw{'s' if len(ids) > 1 else ''}: {', '.join(ids[:2])}{f' and {len(ids) - 2} more' if len(ids) > 2 else ''}."
                if g["kev"]:
                    why += " Attackers already exploit at least one of them."
            else:
                why = PLAIN_WHY.get(g["category"], "")
            rows.append([str(i), f"<b>{escape(g['title'])}</b>{count}<br/>{escape(why)}",
                         where or domain, escape(str(g["action"] or "")), f'<font color="{SEV_FILL[g["worst"]]}"><b>{label}</b></font>'])
        if rows:
            cells = [[Paragraph(v, self.style["cell"]) for v in r] for r in [["#", "Issue and why it matters", "Where", "What to do", "Priority"], *rows]]
            table = Table(cells, colWidths=[self.width * w for w in (0.05, 0.37, 0.16, 0.30, 0.12)], repeatRows=1, hAlign="LEFT")
            table.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), SAGE), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                                       ("LINEBELOW", (0, 0), (-1, 0), 1, INK), ("LINEBELOW", (0, 1), (-1, -1), 0.3, RULE),
                                       ("TOPPADDING", (0, 0), (-1, -1), 6), ("BOTTOMPADDING", (0, 0), (-1, -1), 6)]))
            self.story.extend([table, Spacer(1, 6)])
            if len(groups) > 6:
                self.p(f"{len(groups) - 6} smaller issues are listed in the technical report.", "small")
        else:
            self.p("No findings were recorded. That only covers the checks ReconAI ran; it is not proof that nothing is wrong.")

        h = self.b.get("history")
        if h:
            f = (h.get("summary") or {}).get("findings") or {}
            before, now = h["scores"]["baseline"].get("security_score"), h["scores"]["current"].get("security_score")
            self.p("Progress since the last scan", "h2")
            line = f"Compared with the scan of {str(h['baseline'].get('started_at') or '')[:10]}: "
            if isinstance(before, (int, float)) and isinstance(now, (int, float)):
                line += f"security score went from {round(before)} to {round(now)}. "
            line += f"{f.get('RESOLVED', 0)} findings resolved, {f.get('NEW', 0)} new, {f.get('PERSISTENT', 0)} still open"
            line += f", {f['NOT_REASSESSED']} could not be re-checked." if f.get("NOT_REASSESSED") else "."
            self.p(line)

        self.p("How to read this report", "h2")
        for line in (
            "ReconAI only sees what anyone on the internet can see. It does not log in or attack anything.",
            "A software version that matches a known flaw (CVE) is a strong clue, not proof. The owner should confirm the installed version and whether the supplier's notice applies.",
            "An attack route is a possible chain of steps an attacker could try. It shows where to look first; it does not mean anyone broke in.",
            "Glossary: CVE = public ID of a software flaw. CVSS = its severity score from 0 to 10. KEV = CISA's list of flaws that are actively exploited. "
            "TLS certificate = what lets a browser trust a website. DMARC/SPF = records that stop others sending mail as this domain.",
        ):
            self.p("- " + line)

    def issues_table(self):
        self.h("All issues")
        self.p("Every finding, grouped into issues. Each issue lists the affected hosts and the findings behind it.", "small")
        rows = []
        for g in group_findings(self.s):
            ids = [str(f.get("cve_id") or f.get("finding_id")) for f in g["items"]]
            shown = ", ".join(ids[:12]) + (f" and {len(ids) - 12} more" if len(ids) > 12 else "")
            rows.append([g["worst"].upper() + (" / KEV" if g["kev"] else ""), g["title"], ", ".join(g["hosts"]) or self.s["domain"],
                         f"{len(g['items'])}: {shown}", g["action"]])
        self.table(["Priority", "Issue", "Hosts", "Findings", "What to do"], rows, [0.11, 0.2, 0.22, 0.24, 0.23])

    def reader_summary(self):
        """Explain one defensible decision before presenting the underlying records."""
        domain = self.s["domain"]
        example = any(str(self.s.get(field) or "").startswith("SYNTHETIC DEMO DATA") for field in ("notes", "authorization"))
        if example:
            self.p("Classroom example. The observations below are simulated.", "h2")
        self.p(f"ReconAI reviewed {domain} from the outside. It looked for information a visitor could see "
               "that might help the owner spot a security problem.")
        findings = self.s.get("findings") or []
        _, remediation = self.snapshots()
        first_fix = next(iter(remediation.get("remediations") or []), {})
        linked = set(first_fix.get("finding_ids") or [])
        if first_fix.get("finding_id"):
            linked.add(first_fix["finding_id"])
        finding = next((f for f in findings if f.get("finding_id") in linked), None)
        if finding is None and findings:
            finding = max(findings, key=lambda f: f["finding_risk"] if isinstance(f.get("finding_risk"), (int, float)) else -1)
        self.h("What did we find?")
        if finding:
            host = finding.get("hostname") or domain
            category = finding.get("category")
            record = next((c for c in self.s.get("cves", []) if c.get("cve_id") == finding.get("cve_id")
                           and c.get("hostname") == host and c.get("port") == finding.get("port")), {})
            if category == "cve":
                product = " ".join(str(x) for x in (record.get("technology"), record.get("observed_version")) if x)
                if str(record.get("technology") or "").lower() == "nginx":
                    product += " (software that answers web requests)"
                self.p(f"ReconAI flagged {product or 'the software'} on {host}. Its details resemble those in "
                       "a security notice about a software flaw.")
                self.p("A version number is a clue. The server owner can check whether the installed copy "
                       "already includes a fix. The scan alone cannot answer that question.")
                action = (f"Check the installed version on {host} against the supplier's notice for "
                          f"{finding.get('cve_id') or 'the reported flaw'}. If the installed copy is affected, "
                          "apply the supplier's fix and check the version again.")
            else:
                self.p(f"{host}: {finding.get('title') or 'A finding was recorded'}.")
                meaning = {
                    "port": "A port is a point where a service accepts connections. The owner should know who needs to reach it.",
                    "email": "Email checks look at how other mail servers can recognise messages genuinely sent by this domain.",
                    "tls": "A website certificate helps a visitor's browser check that it reached the intended site.",
                    "technology": "A service can reveal details about the software it runs. Those details help the owner decide what to review.",
                }
                self.p(meaning.get(category) or finding.get("description") or "The owner should verify this observation.")
                action = (first_fix.get("action") if finding.get("finding_id") in linked else None) or finding.get("remediation") or f"Ask the owner of {host} to verify the recorded finding."
            if len(findings) > 1:
                self.p(f"This is one of {len(findings)} recorded findings. The technical report lists the evidence.", "small")
        else:
            self.p("The assessment recorded no findings. Its checks cover only part of what could go wrong.")
            action = "Review the checks that were completed before deciding whether more testing is needed."
        self.h("What should the owner do?")
        self.p(action)
        self.h("What is still unknown?")
        graph, _ = self.snapshots()
        if graph:
            count = len(graph.get("paths") or [])
            if count:
                self.p(f"ReconAI linked the observations into {count} possible " +
                       ("route" if count == 1 else "routes") +
                       " someone might use to reach an exposed service. A possible route is a reason to investigate. "
                       "It does not show that anyone broke in.")
            else:
                self.p("ReconAI did not identify a route through the observations it collected. Other routes may exist.")
        else:
            self.p("There is no saved route analysis for this assessment.")
        coverage = self.s.get("completeness") or {}
        unknown = []
        for host, checks in (coverage.get("hosts") or {}).items():
            if isinstance(checks, dict) and checks.get("tls") in ("UNKNOWN", "ERROR", "FAILED", "DEGRADED", "PARTIAL", "NOT_ASSESSED"):
                unknown.append(host)
        if unknown:
            self.p(f"The scan could not confirm whether the website certificate on {unknown[0]} was valid. "
                   "Check the certificate before drawing a conclusion about the site's secure connection.")
        pending = [CHECK_NAMES.get(key, key) for key, state in (coverage.get("checks") or {}).items()
                   if key != "ai" and state in ("UNKNOWN", "ERROR", "FAILED", "DEGRADED", "PARTIAL", "NOT_ASSESSED", "SKIPPED")]
        if pending:
            self.p("Checks with missing or incomplete results: " + ", ".join(pending) + ".")
        if self.b["options"]["report_type"] == "technical" and finding:
            self.p("To verify this finding, look up " + str(finding.get("finding_id") or finding.get("title") or host)
                   + " in the evidence pages that follow. The record identifies the affected service and the observation behind the finding.", "small")
        score = self.b["score"]
        self.p(f"Recorded rating: {score['rating']}. " +
               ("Missing evidence limits how much confidence to place in the overall score."
                if 'incomplete' in str(score['rating']).lower() else
                "The rating describes the checks recorded for this assessment."), "small")

    def posture(self):
        score = self.b["score"]
        technical = self.b["options"]["report_type"] == "technical"
        self.h(
            "Security posture and assessment coverage"
            if technical
            else "What needs attention"
        )
        self.table(
            [
                "Security Score /100",
                "Overall Risk /100",
                "Saved rating",
                "Score confidence",
            ],
            [
                [
                    score["security_score"],
                    score["overall_risk"],
                    score["rating"],
                    (score["confidence"] or {}).get("state", "UNKNOWN"),
                ]
            ],
            [0.18, 0.18, 0.34, 0.30],
        )
        self.p(
            "Numbers and rating are copied from saved assessment data. A high numeric score does not override an Unrated or incomplete rating."
        )
        self.p("What the assessment covered", "h2")
        coverage = self.s.get("completeness") or {}
        groups = [("Assessment", coverage.get("checks") or {})]
        groups.extend((coverage.get("hosts") or {}).items())
        rows = []
        gaps = []
        for host, checks in groups:
            if not isinstance(checks, dict):
                continue
            for key, state in checks.items():
                label = CHECK_NAMES.get(key, str(key).replace("_", " "))
                result = CHECK_RESULTS.get(state, state) if isinstance(state, str) else readable(state)
                rows.append([host, label, result])
                if key != "ai" and state in ("UNKNOWN", "ERROR", "NOT_ASSESSED", "PARTIAL", "SKIPPED", "FAILED", "DEGRADED", None):
                    gaps.append(label)
        if technical and rows:
            self.table(["Scope", "Check", "Recorded outcome"], self.selected("assets", rows, 20), [0.4, 0.32, 0.28])
        if gaps:
            self.p("Follow up on " + ", ".join(dict.fromkeys(gaps)) +
                   ". The saved assessment leaves these checks unresolved.")
        elif not rows:
            self.p("Individual check outcomes were not recorded. Coverage cannot be confirmed.")
        else:
            self.p("Recorded check outcomes are available in the technical evidence.")
        g, rm = self.snapshots()
        if g:
            count = len(g.get("paths") or [])
            noun = "route" if count == 1 else "routes"
            self.p(f"The model identified {count} possible {noun} from the saved evidence. "
                   "These are hypotheses for review. The assessment does not establish a compromise.")
            if coverage_label(g.get("completeness")) == "Partial coverage":
                self.p("The model had partial coverage. Other routes may exist.")
        else:
            self.p("No saved path analysis is available for this assessment.")
        if technical:
            self.p(f"Scan profile: {(self.s.get('scan_policy') or {}).get('profile', 'Not recorded')}. "
                   f"Vulnerability coverage: {readable(self.s.get('intelligence_completeness'))}. "
                   f"Remediation coverage: {coverage_label(rm.get('completeness'))}.", "small")

    def metadata(self):
        g, rm = self.snapshots()
        self.h(
            "Assessment provenance",
        )
        self.detail(
            "Pinned report snapshot",
            {
                "Assessment ID": self.s["id"],
                "Assessment UUID": self.s.get("assessment_uid"),
                "Target": self.s["domain"],
                "Started / finished": [
                    self.s.get("started_at"),
                    self.s.get("finished_at"),
                ],
                "Report generated": self.b["generated_at"],
                "Report model": VERSION,
                "Generating application": application_version,
                "Captured bundle SHA-256": self.b["digest"],
                "Score version": self.b["score"]["engine_version"],
                "Graph / path / MITRE versions": {
                    k: g.get(k)
                    for k in ("graph_version", "engine_version", "mitre_version")
                },
                "Remediation versions": {
                    k: rm.get(k)
                    for k in (
                        "engine_version",
                        "path_impact_version",
                        "priority_version",
                        "remediation_rules_version",
                    )
                },
                "Selected AI revision": self.b["options"]["ai_revision"],
                "Selected history baseline": self.b["options"]["baseline_id"],
                "Saved scan policy": self.s.get("scan_policy"),
            },
        )
        self.p(
            "Text and record bounds are disclosed per section. Any TRUNCATED marker identifies omitted characters; consult the saved assessment for full evidence. Unsupported font glyphs are represented by explicit U+codepoint markers. Report contents do not update or regenerate saved results.",
            "small",
        )

    def surface(self, technical):
        self.h("Digital Footprint and attack surface")
        assets = self.s.get("historical_assets", self.s.get("assets", []))
        services = self.s.get("services") or self.s.get("ports") or []
        cves = self.s.get("cves", [])
        strong = sum(
            c.get("applicability") == "APPLICABLE"
            and c.get("match_confidence") in {"HIGH", "MEDIUM"}
            and c.get("query_state") in {"SUCCESS", "CACHE_HIT"}
            and c.get("freshness") in {"LIVE", "FRESH_CACHE", "FRESH"}
            for c in cves
        )
        self.table(
            [
                "Retained inventory assets",
                "Open services",
                "Review-required exposures",
                "Strong fresh CVE records",
            ],
            [
                [
                    len(assets),
                    sum(s.get("state") == "open" for s in services),
                    sum(s.get("exposure_class") == "REVIEW_REQUIRED" for s in services),
                    strong,
                ]
            ],
        )
        self.p(
            "Counts describe retained evidence, including the explicit inventory root where available. They do not imply full Internet visibility or confirmed ownership. Strong CVEs describe saved applicability/confidence/freshness, not confirmed exploitation.",
            "small",
        )
        if technical:
            rows = self.selected("assets", assets)
            self.table(
                [
                    "Identity / asset",
                    "Type / attribution",
                    "Analyst review",
                    "First / last seen",
                ],
                [
                    [
                        f"{a.get('asset_id') or a.get('asset_uid') or a.get('id')}\n{a.get('hostname') or a.get('value')}",
                        f"{a.get('asset_type', 'Not recorded')}\n{a.get('confidence', 'UNKNOWN')}",
                        a.get("review_state", "Not recorded"),
                        f"{a.get('first_seen', 'Not recorded')}\n{a.get('last_seen', 'Not recorded')}",
                    ]
                    for a in rows
                ],
                [0.35, 0.21, 0.16, 0.28],
            )
            self.p(
                "Attribution confidence and analyst review are separate. DNS changes and shared IPs do not establish ownership. Sources and exact inventory observation identifiers are retained in the evidence appendix.",
                "small",
            )
            self.p("Asset relationships", "h2")
            self.table(
                ["Relationship ID", "From / to asset", "Relationship"],
                [
                    [
                        r.get("relationship_id"),
                        f"{r.get('from_asset_id')}\n{r.get('to_asset_id')}",
                        r.get("relationship_type"),
                    ]
                    for r in self.selected(
                        "relationships", self.s.get("historical_relationships", [])
                    )
                ],
                [0.32, 0.43, 0.25],
            )
        return services

    def factors(self, technical):
        score = self.s.get("scoring_provenance", {}).get("breakdown", {})
        if not technical:
            contributors = [f for f in score.get("factors", []) if f.get("finding_count")]
            if contributors:
                self.p("Areas with recorded findings: " + ", ".join(str(f.get("name")) for f in contributors) + ".")
            return
        self.p("Saved score factors", "h2")
        self.table(
            ["Factor", "Risk Score", "Security Score", "Finding count"],
            [
                [
                    f.get("name"),
                    f.get("risk_score"),
                    f.get("security_score"),
                    f.get("finding_count"),
                ]
                for f in score.get("factors", [])
            ],
            [0.46, 0.18, 0.18, 0.18],
        )
        self.p(
            "Factors are not averaged or recomputed by this report. Missing components remain unavailable.",
            "small",
        )
        if technical:
            self.detail(
                "Saved score policy and contributors",
                {
                    "Score confidence": score.get("confidence"),
                    "Score configuration": self.s.get("scoring_provenance", {}).get(
                        "configuration"
                    ),
                    "Top saved contributors": score.get("top_contributors"),
                },
            )
            self.table(
                [
                    "Asset / persistent ID",
                    "Asset Risk",
                    "Security Score",
                    "Finding count",
                ],
                [
                    [
                        a.get("hostname") or a.get("asset_id"),
                        a.get("risk_score"),
                        a.get("security_score"),
                        a.get("finding_count"),
                    ]
                    for a in self.selected("assets", score.get("assets", []))
                ],
                [0.46, 0.18, 0.18, 0.18],
            )

    def findings(self, technical):
        self.h("Findings and saved key risks")
        rows = self.s.get("findings", [])
        if not technical:
            order = {
                r.get("finding_id"): i
                for i, r in enumerate(
                    self.s.get("scoring_provenance", {})
                    .get("breakdown", {})
                    .get("top_contributors", [])
                )
            }
            rows = sorted(
                rows, key=lambda r: order.get(r.get("finding_id"), len(order))
            )
        g, rm = self.snapshots()
        for f in self.selected("findings", rows, 40 if technical else 5):
            fid = f.get("finding_id")
            if not technical:
                self.p(f.get("title") or "Saved finding", "h2")
                self.p(f.get("description") or "No description recorded.", limit=360)
                self.p(f"Affected asset: {readable(f.get('hostname'))}. Evidence reference: {readable(fid)}.", "small")
                continue
            self.detail(
                f.get("title", "Saved finding"),
                {
                    "Finding ID": fid,
                    "Asset / port": [f.get("hostname"), f.get("port")],
                    "Severity / Finding Risk / confidence": [
                        f.get("severity"),
                        f.get("finding_risk"),
                        f.get("confidence"),
                    ],
                    "Category / CVE": [f.get("category"), f.get("cve_id")],
                    "Explanation": f.get("description"),
                },
            )
            if technical:
                self.detail(
                    "Linked saved evidence",
                    {
                        "Evidence": f.get("evidence"),
                        "Related AP IDs": [
                            p["path_id"]
                            for p in g.get("paths", [])
                            if fid in p.get("finding_ids", [])
                            or fid == p.get("terminal_finding_id")
                        ],
                        "Related RM IDs": [
                            r["remediation_id"]
                            for r in rm.get("remediations", [])
                            if fid in r.get("finding_ids", [])
                            or fid == r.get("finding_id")
                        ],
                    },
                )

    def exposures(self, services):
        self.h("Services, technologies and security configuration")
        health = self.s.get("health")
        if isinstance(health, str):
            try:
                health = json.loads(health)
            except ValueError:
                health = None
        if isinstance(health, dict) and health.get("nmap"):
            self.p(f"Nmap TCP check: {health['nmap']}")
        if isinstance(health, dict) and health.get("subfinder"):
            self.p(f"Subdomain cross-check (subfinder): {health['subfinder']}")
        for s in self.selected("services", services):
            self.detail(
                f"{s.get('hostname') or s.get('host')} / {s.get('ip')}:{s.get('port')}",
                {
                    "Observation ID / protocol": [
                        s.get("observation_id"),
                        s.get("protocol"),
                    ],
                    "State / service / version": [
                        s.get("state", "NOT_ASSESSED"),
                        s.get("service_name") or s.get("service"),
                        s.get("version"),
                    ],
                    **({"Nmap TCP comparison": s["nmap_check"]} if s.get("nmap_check") else {}),
                    "Confidence / exposure class": [
                        s.get("confidence"),
                        s.get("exposure_class", "Not recorded"),
                    ],
                    "Banner / error": [s.get("banner"), s.get("error")],
                    "HTTP state / evidence": s.get("http"),
                    "TLS state / evidence": s.get("tls"),
                    "Endpoint technologies": s.get("technologies"),
                },
            )
        self.p("Technology observations", "h2")
        self.table(
            ["Endpoint", "Technology / version", "Confidence / source", "Evidence"],
            [
                [
                    f"{t.get('hostname')}:{t.get('port')}",
                    f"{t.get('name')} {t.get('version')}",
                    f"{t.get('confidence')} / {t.get('source')}",
                    t.get("evidence"),
                ]
                for t in self.selected("technologies", self.s.get("technologies", []))
            ],
            [0.23, 0.25, 0.22, 0.30],
        )
        self.p("TLS certificate observations", "h2")
        for t in self.selected("tls", self.s.get("tls", [])):
            self.detail(
                f"TLS {t.get('hostname')}:{t.get('port')}",
                {
                    "Check / certificate state": [
                        t.get("check_state", "UNKNOWN"),
                        t.get("certificate_state", "UNKNOWN"),
                    ],
                    "Validity / expiry": [
                        t.get("not_before"),
                        t.get("not_after"),
                        t.get("days_remaining"),
                    ],
                    **({"SSLyze certificate trust": t["sslyze_check"]} if t.get("sslyze_check") else {}),
                    "Hostname validity / chain trust": [
                        t.get("hostname_valid"),
                        t.get("chain_valid"),
                    ],
                    "Issuer / subject / SAN": [
                        t.get("issuer"),
                        t.get("subject"),
                        t.get("san"),
                    ],
                    "Problems / errors": [t.get("problems"), t.get("error")],
                },
            )
        self.detail(
            "SPF / DMARC / DKIM / MX",
            {
                "Saved email configuration": self.s.get("email_security")
                or "NOT_AVAILABLE - no retained email observations"
            },
        )

    def vulnerabilities(self):
        self.h("Vulnerability intelligence")
        self.detail(
            "Provider coverage",
            {
                "Saved completeness": self.s.get(
                    "intelligence_completeness", "UNKNOWN"
                ),
                "Saved query outcomes": self.s.get("intelligence_queries"),
            },
        )
        self.p(
            "APPLICABLE, POTENTIALLY_APPLICABLE, UNKNOWN and NOT_APPLICABLE remain distinct. A candidate, CVSS score or KEV listing alone is not proof of exploitation.",
            "small",
        )
        for c in self.selected("vulnerabilities", self.s.get("cves", [])):
            self.detail(
                c.get("cve_id", "Saved candidate"),
                {
                    "Record / endpoint": [
                        c.get("record_id"),
                        c.get("hostname"),
                        c.get("ip"),
                        c.get("port"),
                        c.get("protocol"),
                    ],
                    "Product / observed version": [
                        c.get("normalized_product") or c.get("technology"),
                        c.get("observed_version"),
                    ],
                    "Applicability / match confidence": [
                        c.get("applicability", "UNKNOWN"),
                        c.get("match_confidence", "UNKNOWN"),
                    ],
                    "CVSS / version / vector": [
                        c.get("cvss_score"),
                        c.get("cvss_version"),
                        c.get("cvss_vector"),
                    ],
                    "KEV / provider / freshness / query": [
                        c.get("kev_status", "UNKNOWN"),
                        c.get("provider"),
                        c.get("freshness", "UNKNOWN"),
                        c.get("query_state", "UNKNOWN"),
                    ],
                    "Explanation / evidence": [
                        c.get("explanation"),
                        c.get("supporting_evidence"),
                    ],
                },
            )

    def paths(self, technical):
        g, _ = self.snapshots()
        self.h("Saved attack paths and graph")
        if not g:
            self.p(
                "NOT_AVAILABLE - no saved Phase 7 graph snapshot. No historical paths were rebuilt."
            )
            return
        if not technical:
            paths = g.get("paths", [])
            if not paths:
                self.p("No paths were recorded in the saved graph.")
            for path in self.selected("paths", paths, 3):
                techniques = ", ".join(str(m.get("technique_id")) for m in path.get("mitre_mappings", []) if m.get("technique_id"))
                self.p(f"{path.get('path_id')} | Conditional scenario requiring validation. "
                       f"Supporting findings: {readable(path.get('finding_ids') or path.get('terminal_finding_id'))}. "
                       f"MITRE: {techniques or 'Not recorded'}.")
            return
        self.table(
            ["Nodes by saved type", "Edges by saved relationship", "Selected paths"],
            [
                [
                    dict(
                        Counter(
                            n.get("type") for n in g.get("graph", {}).get("nodes", [])
                        )
                    ),
                    dict(
                        Counter(
                            e.get("type") for e in g.get("graph", {}).get("edges", [])
                        )
                    ),
                    len(g.get("paths", [])),
                ]
            ],
            [0.38, 0.38, 0.24],
        )
        limits = g.get("completeness") or {}
        if limits.get("truncated"):
            self.p("The model reached a search limit. Additional routes may have been left out.")
        if limits.get("depth_limited"):
            self.p(f"Routes stopped at the depth limit: {limits['depth_limited']}.")
        if limits.get("excluded_uncertain_vulnerabilities"):
            self.p(f"Vulnerability matches excluded because evidence was uncertain: {limits['excluded_uncertain_vulnerabilities']}.")
        entries = [n["node_id"] for n in g.get("graph", {}).get("nodes", []) if n.get("is_entry_point")]
        if entries:
            self.p("Entry-point references: " + ", ".join(entries), "small")
        ranked = sorted(g.get("paths", []), key=lambda x: -(x.get("risk") or 0))
        for p in self.selected("paths", ranked, 8 if technical else 3):
            last_node = next(
                (
                    n
                    for n in g.get("graph", {}).get("nodes", [])
                    if p.get("node_ids") and n.get("node_id") == p["node_ids"][-1]
                ),
                {},
            )
            self.detail(
                p["path_id"],
                {
                    "Entry service": p.get("entry"),
                    "Path Risk / confidence": [p.get("risk"), p.get("confidence")],
                    "Terminal / supporting findings": [
                        p.get("terminal_finding_id", last_node.get("finding_id")),
                        p.get("finding_ids"),
                    ],
                    "Conditional objective": p.get("objectives", p.get("objective")),
                    "Saved MITRE mappings": p.get("mitre_mappings"),
                },
            )
            self.story.append(RouteDiagram(p, g, self.style["cell"], self.width))
            if len(p.get("node_ids", [])) > 6:
                self.p(
                    "Diagram bounded to the first six saved nodes; full saved node sequence is listed below.",
                    "small",
                )
            self.p(
                "Conditional modeled opportunity requiring validation; not successful compromise.",
                "small",
            )
            if technical:
                self.detail(
                    "Ordered saved route identifiers",
                    {
                        "Node IDs": p.get("node_ids"),
                        "Edge IDs": p.get("edge_ids"),
                        "Evidence references": p.get("evidence_refs"),
                        "Verification prerequisites": p.get("verification_required"),
                    },
                )

        if technical and len(ranked) > 8:
            self.p("Other modeled routes", "h2")
            self.table(["Route", "Risk", "Objective"],
                       [[p.get("path_id"), p.get("risk"), readable(p.get("objectives") or p.get("objective"))] for p in ranked[8:40]],
                       [0.3, 0.1, 0.6])

    def fixes(self, technical):
        _, rm = self.snapshots()
        self.h("Remediation priorities and modeled improvement")
        self.p(
            "MODELED REMEDIATION EFFECT - not deployed or verified. Each simulation is independent; modeled benefits are not added together.",
            "h2",
        )
        if not rm:
            self.p(
                "NOT_AVAILABLE - no saved Phase 8 remediation snapshot. No ranking or Path Impact was regenerated."
            )
            return
        items = rm.get("remediations", [])
        if technical and len(items) > 10:
            rest = items[10:40]
            items = items[:10]
        else:
            rest = []
        for r in self.selected(
            "fixes", items, 40 if technical else 3
        ):
            if not technical:
                self.p(f"#{r.get('priority_rank')} {r.get('title')} ({r.get('remediation_id')})", "h2")
                self.p(r.get("action"))
                self.p(
                    f"Finding Risk {r.get('finding_risk')} | Path Impact {r.get('path_impact_score')} | "
                    f"Priority Score {r.get('priority_score')}. Confidence: {r.get('confidence')}. "
                    f"Coverage: {coverage_label(r.get('completeness'))}.",
                    "small",
                )
                continue
            self.detail(
                f"Priority #{r.get('priority_rank')} - {r.get('title')}",
                {
                    "RM ID": r.get("remediation_id"),
                    "Action": r.get("action"),
                    "Finding Risk": r.get("finding_risk"),
                    "Path Impact": r.get("path_impact_score"),
                    "Priority Score": r.get("priority_score"),
                    "Risk before / after": [r.get("risk_before"), r.get("risk_after")],
                    "Security Score before / after": [
                        r.get("security_score_before"),
                        r.get("security_score_after"),
                    ],
                    "Confidence / completeness": [
                        r.get("confidence"),
                        coverage_label(r.get("completeness")),
                    ],
                },
            )
            if technical:
                self.detail(
                    "Saved remediation detail",
                    {
                        "Explanation": r.get("explanation"),
                        "Affected / broken / weakened AP IDs": [
                            r.get("affected_path_ids") or r.get("affected_paths"),
                            r.get("broken_paths", r.get("broken_path_ids")),
                            r.get("weakened_paths", r.get("weakened_path_ids")),
                        ],
                        "Saved path effects": [e for e in (r.get("path_effects") or []) if not isinstance(e, dict) or e.get("status") != "UNAFFECTED"] or "No modeled route changes",
                        "Supporting findings": r.get("finding_ids"),
                    },
                )

        if rest:
            self.p("Further remediation items", "h2")
            self.table(["#", "Item", "Action", "Priority Score"],
                       [[r.get("priority_rank"), r.get("title"), r.get("action"), r.get("priority_score")] for r in rest],
                       [0.07, 0.38, 0.4, 0.15])

    def historical(self, technical):
        h = self.b["history"]
        self.h("Historical change summary")
        if not h:
            self.p(self.b["history_note"])
            return
        self.detail(
            "Selected assessment comparison",
            {
                "Baseline": [h["baseline"]["id"], h["baseline"]["started_at"]],
                "Current": [h["current"]["id"], h["current"]["started_at"]],
                "Comparison confidence / reasons": h["comparability"],
                "Score comparability": h["scores"]["label"],
            },
        )
        self.table(
            ["Saved metric", "Baseline", "Current", "Delta"],
            [
                [
                    f,
                    h["scores"]["baseline"][f],
                    h["scores"]["current"][f],
                    h["scores"]["deltas"][f]
                    if h["scores"]["comparable"]
                    else "NOT DIRECTLY COMPARABLE",
                ]
                for f in ("security_score", "overall_risk")
            ],
            [0.28, 0.24, 0.24, 0.24],
        )
        if h["scores"].get("coverage_limited"):
            self.p(
                "COVERAGE-LIMITED MOVEMENT: observed saved score movement must not be interpreted as verified improvement.",
                "h2",
            )
        self.table(
            ["Evidence group", "Saved change states"],
            [[k, v] for k, v in h["summary"].items()],
            [0.28, 0.72],
        )
        for section in ("attack_paths", "remediations"):
            if not h[section]["available"]:
                self.p(f"{section}: NOT_AVAILABLE - {h[section]['reason']}")
        self.p(
            "NOT_REASSESSED, UNKNOWN and NOT_AVAILABLE are not resolved. Missing observations never establish improvement.",
            "h2",
        )
        if technical:
            records = [
                dict(row, section=section)
                for section in (
                    "assets",
                    "exposure",
                    "vulnerabilities",
                    "findings",
                    "attack_paths",
                    "remediations",
                )
                for row in h[section]["records"]
                if row["state"] != "PERSISTENT"
            ]
            for r in self.selected("history", records):
                self.detail(
                    f"{r['section']} / {r['state']}",
                    {
                        "Stable identity": r["identity"],
                        "Reason": r["reason"],
                        "Material differences": r.get("differences"),
                        "Baseline evidence": r["baseline"],
                        "Current evidence": r["current"],
                    },
                )

    def ai(self, technical):
        self.h("Saved explanatory attachment")
        ai = self.b["ai"]
        if not ai:
            self.p(self.b["ai_note"])
            return
        source = (
            "AI-assisted explanation - non-authoritative"
            if ai.get("source") == "llm"
            else "Deterministic fallback explanation - not an LLM response"
            if ai.get("source") == "fallback"
            else "Saved explanation - source not recorded or unsupported; non-authoritative"
        )
        self.p(source, "h2")
        self.detail(
            "Explicit saved attachment provenance",
            {
                k: ai.get(k)
                for k in (
                    "source",
                    "provider",
                    "model",
                    "data_boundary",
                    "revision",
                    "saved_at",
                    "analysis_status",
                    "analysis_version",
                    "fallback_used",
                )
            },
        )
        narration = ai.get("investigation") or ai.get("analysis") or {}
        for field in (
            (
                "executive_summary",
                "technical_summary",
                "attack_path_narratives",
                "priority_explanations",
                "coverage_notes",
                "analyst_next_steps",
            )
            if technical
            else ("executive_summary",)
        ):
            if narration.get(field):
                self.detail(field.replace("_", " ").title(), {source: narration[field]})
        self.p(
            "Explanation is not evidence. Authoritative score, AP, RM, Path Impact and Priority values are printed from saved assessment snapshots in their own sections. No model was called for this report.",
            "small",
        )

    def appendix(self):
        self.h("Technical evidence appendix")
        evidence = self.b.get("footprint_evidence", [])
        self.p("Inventory evidence and source identifiers", "h2")
        self.table(
            [
                "Evidence / observation ID",
                "Asset / source / strength",
                "Saved evidence",
            ],
            [
                [
                    f"{e.get('evidence_id')}\n{e.get('observation_id')}",
                    f"{e.get('asset_id')}\n{e.get('source')} / {e.get('confidence')}",
                    e.get("payload"),
                ]
                for e in self.selected("evidence", evidence)
            ],
            [0.34, 0.31, 0.35],
        )
        graph, _ = self.snapshots()
        self.p("Graph evidence identifiers", "h2")
        self.table(
            ["Evidence ID", "Source / kind", "Saved provenance"],
            [
                [
                    e.get("evidence_id") or e.get("id"),
                    e.get("source") or e.get("kind"),
                    e,
                ]
                for e in self.selected("evidence", graph.get("evidence", []))
            ],
            [0.28, 0.22, 0.50],
        )

    def build(self):
        technical = self.b["options"]["report_type"] == "technical"
        self.cover()
        self.executive_summary()
        if technical:
            self.story.append(PageBreak())
            self.issues_table()
            self.fixes(True)
            self.paths(True)
            self.findings(True)
            services = self.surface(True)
            self.exposures(services)
            self.vulnerabilities()
        if technical or self.b.get("history") or self.b["options"].get("include_history"):
            self.historical(technical)
        if technical or self.b.get("ai") or self.b["options"].get("include_ai"):
            self.ai(technical)
        if technical:
            self.story.append(PageBreak())
            self.h("Scoring details (for reviewers)")
            self.p("How the saved scores were calculated. Most readers can skip this section.", "small")
            self.posture()
            self.factors(True)
            self.reader_summary()
            self.appendix()
            self.metadata()
        buffer = BytesIO()
        doc = SimpleDocTemplate(
            buffer,
            pagesize=A4,
            leftMargin=42,
            rightMargin=42,
            topMargin=55,
            bottomMargin=44,
            title=f"ReconAI {self.b['options']['report_type'].title()} Report",
            author="ReconAI",
        )

        def header(c, _doc):
            c.setFillColor(MUTED)
            c.setFont("ReconBody", 7)
            c.drawString(
                42,
                A4[1] - 28,
                f"RECONAI / {self.b['options']['report_type'].upper()} / saved assessment #{self.s['id']}",
            )
            c.setStrokeColor(RULE)
            c.line(42, A4[1] - 36, A4[0] - 42, A4[1] - 36)

        doc.build(
            self.story,
            onFirstPage=header,
            onLaterPages=header,
            canvasmaker=lambda *args, **kwargs: NumberedCanvas(
                *args, bundle=self.b, **kwargs
            ),
        )
        data = buffer.getvalue()
        if len(data) > 30 * 1024 * 1024:
            raise ValueError("Report exceeds the 30 MB download bound")
        return data


def render(bundle):
    return Report(bundle).build()
