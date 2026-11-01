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
    Spacer,
    PageBreak,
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
    if isinstance(value, (dict, list)):
        value = json.dumps(value, ensure_ascii=False, sort_keys=True, default=str)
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
            self.setFillColor(colors.white if self._pageNumber == 1 else MUTED)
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
            "cover": ParagraphStyle(
                "Cover",
                fontName="ReconBold",
                fontSize=37,
                leading=44,
                textColor=colors.white,
                spaceAfter=22,
            ),
            "coverbody": ParagraphStyle(
                "CoverBody",
                fontName="ReconBody",
                fontSize=11,
                leading=18,
                textColor=SAGE,
                spaceAfter=16,
            ),
        }

    def p(self, value, style="body", limit=1400):
        self.story.append(Paragraph(text(value, limit), self.style[style]))

    def h(self, value, new_page=False):
        if new_page:
            self.story.append(PageBreak())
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
        self.p(
            f"Retained objects: {len(rows)}. Displayed: {min(len(rows), cap)}. Omitted from this section: {max(0, len(rows) - cap)}. Saved order retained.",
            "small",
        )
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
        self.story.append(Spacer(1, 90))
        self.p("EXTERNAL SECURITY ASSESSMENT", "coverbody")
        self.p(self.b["options"]["report_type"].title() + " Report", "cover")
        self.p(self.s["domain"], "coverbody", 300)
        self.story.append(Spacer(1, 35))
        for name, value in [
            ("Assessment", self.s["id"]),
            ("Assessment date", self.s.get("started_at")),
            ("Generated", self.b["generated_at"]),
            ("Classification", self.b["options"]["classification"]),
        ]:
            self.p(f"{name}: {value}", "coverbody", 400)
        self.story.append(PageBreak())

    def posture(self):
        score = self.b["score"]
        technical = self.b["options"]["report_type"] == "technical"
        self.h(
            "Security posture and assessment coverage"
            if technical
            else "Executive summary and security posture"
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
        if not technical:
            g, rm = self.snapshots()
            first = next(iter(rm.get("remediations", [])), None)
            self.p(
                f"Saved attack paths: {len(g.get('paths', [])) if g else 'NOT_AVAILABLE'}. "
                + (
                    f"Top saved remediation: #{first.get('priority_rank')} {first.get('remediation_id')} - {first.get('action')}. MODELED REMEDIATION EFFECT; not deployed."
                    if first
                    else "No saved remediation priority available; none was regenerated."
                )
            )
            saved_assets = (
                self.s.get("scoring_provenance", {})
                .get("breakdown", {})
                .get("assets", [])
            )
            top_assets = sorted(
                saved_assets,
                key=lambda a: (
                    a.get("risk_score")
                    if isinstance(a.get("risk_score"), (int, float))
                    else -1
                ),
                reverse=True,
            )[:3]
            self.p("Highest saved Asset Risk", "h2")
            self.table(
                ["Asset", "Asset Risk"],
                [
                    [a.get("hostname") or a.get("asset_id"), a.get("risk_score")]
                    for a in top_assets
                ],
                [0.75, 0.25],
            )
        self.detail(
            "Coverage and limitations",
            {
                "Assessment status": self.s.get("status"),
                "Saved checks / hosts": self.s.get("completeness")
                if technical
                else self.s.get("completeness", {}).get("checks", "UNKNOWN"),
                "Scan profile": self.s.get("scan_policy", {}).get(
                    "profile", "Not recorded"
                ),
                "Vulnerability coverage": self.s.get(
                    "intelligence_completeness", "UNKNOWN"
                ),
            },
        )
        g, rm = self.snapshots()
        self.detail(
            "Saved capability coverage",
            {
                "Graph coverage": g.get("completeness")
                if g
                else "NOT_AVAILABLE - saved graph snapshot absent",
                "Remediation coverage": rm.get("completeness")
                if rm
                else "NOT_AVAILABLE - saved remediation snapshot absent",
                "AI inclusion": self.b["ai_note"],
                "History inclusion": self.b["history_note"],
            },
        )
        self.p(
            "Scope: external defensive attack-surface analysis of retained observations. This is not a penetration test, proof of compromise, breach prediction or exhaustive Internet discovery. Attack paths are conditional modeled opportunities; remediation effects are modeled and not deployed."
        )

    def metadata(self):
        g, rm = self.snapshots()
        self.h(
            "Assessment provenance",
            new_page=self.b["options"]["report_type"] == "technical",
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
        self.h("Digital Footprint and attack surface", new_page=technical)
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
        self.h("Findings and saved key risks", new_page=technical)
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
        self.h("Services, technologies and security configuration", new_page=True)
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
        self.h("Vulnerability intelligence", new_page=True)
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
        self.h("Saved attack paths and graph", new_page=True)
        if not g:
            self.p(
                "NOT_AVAILABLE - no saved Phase 7 graph snapshot. No historical paths were rebuilt."
            )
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
        self.detail(
            "Graph coverage / truncation", {"Saved completeness": g.get("completeness")}
        )
        self.p(
            "Saved entry-point node IDs: "
            + json.dumps(
                [
                    n["node_id"]
                    for n in g.get("graph", {}).get("nodes", [])
                    if n.get("is_entry_point") is True
                ]
            ),
            "small",
        )
        for p in self.selected("paths", g.get("paths", []), 15 if technical else 3):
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

    def fixes(self, technical):
        _, rm = self.snapshots()
        self.h("Remediation priorities and modeled improvement", new_page=True)
        self.p(
            "MODELED REMEDIATION EFFECT - not deployed or verified. Each simulation is independent; modeled benefits are not added together.",
            "h2",
        )
        if not rm:
            self.p(
                "NOT_AVAILABLE - no saved Phase 8 remediation snapshot. No ranking or Path Impact was regenerated."
            )
            return
        for r in self.selected(
            "fixes", rm.get("remediations", []), 40 if technical else 3
        ):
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
                        r.get("completeness"),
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
                        "Saved path effects": r.get("path_effects"),
                        "Supporting findings": r.get("finding_ids"),
                    },
                )

    def historical(self, technical):
        h = self.b["history"]
        self.h("Historical change summary", new_page=technical or bool(h))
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
        self.h("Saved explanatory attachment", new_page=technical)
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
        self.h("Technical evidence appendix", new_page=True)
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
        self.posture()
        self.factors(technical)
        services = self.surface(technical)
        if technical:
            self.exposures(services)
            self.vulnerabilities()
        self.findings(technical)
        self.paths(technical)
        self.fixes(technical)
        self.historical(technical)
        self.ai(technical)
        if technical:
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
            if c.getPageNumber() == 1:
                c.setFillColor(INK)
                c.rect(0, 0, *A4, fill=1, stroke=0)
                c.setFillColor(SAGE)
                c.roundRect(42, A4[1] - 88, 34, 34, 5, fill=1, stroke=0)
                c.setFillColor(INK)
                c.setFont("ReconBold", 19)
                c.drawString(51, A4[1] - 78, "R")
                c.setFillColor(colors.white)
                c.setFont("ReconBold", 11)
                c.drawString(87, A4[1] - 76, "RECONAI")
            else:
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
