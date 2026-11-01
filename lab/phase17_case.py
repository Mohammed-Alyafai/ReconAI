"""Reproducible Phase 17 case report; only owned loopback receives requests."""
from __future__ import annotations

import argparse
import asyncio
from datetime import datetime, timezone
import hashlib
from html import escape
import json
from pathlib import Path

import aiohttp
from aiohttp import web

from reconai.core import analyzer, database
from reconai.core.models import Technology
from reconai.scanners import tech
from scripts.create_demo import assessment

PROTOCOL = {
    "version": "phase17-case-1",
    "objective": "Compare top-one independently modeled retained paths broken; no summed benefits.",
    "baselines": "Severity descending then remediation_id ascending; finding risk descending then remediation_id ascending.",
    "candidate": "Persisted priority_rank ascending; do not recalculate priority.",
    "sample": "One synthetic assessment; no general superiority or exploit-prevention claim.",
    "lab": "Same owned HTTP endpoint: dummy dotenv response 200 -> configuration disabled -> 404; collector before and after.",
    "gate": "All references valid; >=2 routes; marker detected before, absent after; explicit 200/404 and no collector errors.",
}
CHECKLIST = [
    "Verify the hostname and endpoint belong to the authorized target; shared IP alone is not ownership or lateral trust.",
    "Recheck service identity, version and applicability against current evidence. Contradictory evidence refutes the modeled premise.",
    "Inspect access controls with authorization; a reachable endpoint does not prove authentication bypass.",
    "Reassess the exact affected endpoint after change. Missing or failed observations are not resolution.",
    "No exploitation, credential validity, lateral movement or actual objective attainment was tested.",
]


def comparison(rows):
    severity = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
    orders = {
        "severity": sorted(rows, key=lambda r: (-severity.get(r["severity"].lower(), -1), r["remediation_id"])),
        "finding_risk": sorted(rows, key=lambda r: (-r["finding_risk"], r["remediation_id"])),
        "saved_priority": sorted(rows, key=lambda r: r["priority_rank"]),
    }
    return {name: {"order": [r["remediation_id"] for r in order],
                   "top_one_paths_broken": order[0]["paths_removed"] if order else None}
            for name, order in orders.items()}


def validate(snapshot, findings, fixes):
    """Reject broken proof chains instead of rendering dangling references."""
    nodes = {n["node_id"]: n for n in snapshot["graph"]["nodes"]}
    edges = {e["edge_id"]: e for e in snapshot["graph"]["edges"]}
    evidence = {e["evidence_id"] for e in snapshot["evidence"]}
    fids = {f["finding_id"] for f in findings}
    paths = {p["path_id"] for p in snapshot["paths"]}
    for item in [*nodes.values(), *edges.values()]:
        assert item["evidence_refs"] and set(item["evidence_refs"]) <= evidence
    for edge in edges.values():
        assert edge["source"] in nodes and edge["target"] in nodes
    for path in snapshot["paths"]:
        assert path["entry_node_id"] in nodes
        assert set(path["finding_ids"]) <= fids
        assert set(path["evidence_refs"]) <= evidence
        assert len(path["node_ids"]) == len(path["edge_ids"]) + 1
        for a, b, eid in zip(path["node_ids"], path["node_ids"][1:], path["edge_ids"]):
            assert (edges[eid]["source"], edges[eid]["target"]) == (a, b)
        for mapping in path["mitre_mappings"]:
            assert mapping["edge_id"] in path["edge_ids"]
    for fix in fixes:
        assert set(fix["finding_ids"]) <= fids
        assert set(fix["affected_path_ids"]) <= paths
        assert {e["path_id"] for e in fix["path_effects"]} <= paths


async def controlled_change():
    """Change a live in-memory fixture configuration; never touch a user's service."""
    config = {"expose_dummy_env": True}
    requests = []

    async def handler(request):
        status = 200 if request.path == "/.env" and config["expose_dummy_env"] else 404
        requests.append({"path": request.path, "status": status, "observed_at": datetime.now(timezone.utc).isoformat()})
        return web.Response(status=status, text="DB_PASSWORD=PHASE17_DUMMY_NOT_A_SECRET" if status == 200 else "Not found")

    app = web.Application()
    app.router.add_get("/{tail:.*}", handler)
    runner = web.AppRunner(app)
    await runner.setup()
    try:
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        base = f"http://127.0.0.1:{site._server.sockets[0].getsockname()[1]}"
        phases = []
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=5)) as session:
            for exposed in (True, False):
                config["expose_dummy_env"] = exposed
                errors = []
                start = len(requests)
                observed = await tech.fingerprint_paths(session, base, errors=errors)
                async with session.get(base + "/.env", allow_redirects=False) as response:
                    body = await response.text()
                    direct = {"status": response.status, "body_sha256": hashlib.sha256(body.encode()).hexdigest(),
                              "observed_at": datetime.now(timezone.utc).isoformat()}
                phases.append({"config": dict(config), "technologies": [t.model_dump(mode="json") for t in observed],
                               "errors": errors, "direct_response": direct, "requests": requests[start:]})
        before, after = phases
        passed = (before["direct_response"]["status"] == 200 and after["direct_response"]["status"] == 404
                  and any(t["name"] == "exposed-dotenv" for t in before["technologies"])
                  and not after["technologies"] and not before["errors"] and not after["errors"])
        return {"endpoint": base, "before": before, "after": after, "passed": passed,
                "interpretation": "Affirmative HTTP 404 at the same endpoint plus collector recheck; only this fixture exposure changed. No public path or production-history resolution claim."}
    finally:
        await runner.cleanup()


def render(case):
    def esc(value):
        return escape(str(value), quote=True)

    def link(key):
        return f'<a href="#{esc(key)}">{esc(key)}</a>'

    def raw(value):
        return '<pre>' + esc(json.dumps(value, indent=2, ensure_ascii=False)) + '</pre>'

    graph = case["saved"]["graph_provenance"]
    fixes = case["saved"]["remediation_provenance"]["remediations"]
    ranks = {name: {rid: i + 1 for i, rid in enumerate(row["order"])} for name, row in case["comparison"].items()}
    html = ['<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>ReconAI | Phase 17 evidence case</title>',
            '<style>body{font:16px/1.6 "Segoe UI",sans-serif;overflow-wrap:anywhere;max-width:1120px;margin:40px auto;padding:0 24px;color:#172b3a;background:#f5f8fa}a{color:#005c80}article,section{background:white;padding:24px;margin:20px 0;border:1px solid #cbd6dd;border-radius:8px}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#edf2f5;padding:16px;font-size:13px}table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:10px;border-bottom:1px solid #ccd6dd}h1{font:54px/1.08 Georgia,serif;max-width:800px}h2{font:30px/1.2 Georgia,serif}body>h1{border-top:8px solid #005c80;padding-top:28px}td{overflow-wrap:anywhere}details{padding:12px 0}summary{cursor:pointer}article:target,details:target{outline:3px solid #c57d00}.table-scroll{overflow-x:auto}@media(max-width:600px){body{margin:20px auto;padding:0 12px}h1{font-size:38px}article,section{padding:16px}table{min-width:680px}}a:focus{outline:3px solid #c57d00}small{display:block}nav{display:flex;gap:20px;flex-wrap:wrap}</style>',
            '<h1>From saved evidence to a verified change</h1><p><strong>Synthetic public-entry model + separate measured loopback experiment.</strong> These are different evidence sources. No public IP was contacted.</p>',
            '<nav><a href="#comparison">Priority comparison</a><a href="#routes">Routes</a><a href="#lab">Observed change</a><a href="#limits">Limits</a></nav>',
            '<section id="comparison"><h2>Why this action comes first</h2><p>Ranks below use the same saved actions. The predeclared objective measures top-one independently modeled retained paths broken, not exploit prevention. Benefits must not be added.</p>',
            '<details><summary>Predeclared experiment protocol</summary>', raw(case["protocol"]), '</details><div class="table-scroll"><table><caption>Saved metrics and baseline ranks</caption><thead><tr><th>Action</th><th>Severity rank</th><th>Finding-risk rank</th><th>Saved priority</th><th>Path Impact</th><th>Broken paths</th></tr></thead><tbody>']
    for r in fixes:
        rid = r["remediation_id"]
        html.append(f'<tr><td>{link(rid)}<small>{esc(r["title"])}</small></td><td>{ranks["severity"][rid]}</td><td>{ranks["finding_risk"][rid]}</td><td>{r["priority_rank"]}</td><td>{r["path_impact_score"]}</td><td>{r["paths_removed"]}</td></tr>')
    html += ['</tbody></table></div><p><strong>Read the top-one outcomes below.</strong> Different ordering alone does not demonstrate superiority.</p><details><summary>Exact baseline comparison results</summary>', raw(case["comparison"]), '</details></section>']
    for r in fixes:
        html += [f'<article id="{esc(r["remediation_id"])}"><h2>{esc(r["title"])}</h2><p>{esc(r["action"])}</p><p>{esc(r["explanation"])}</p>',
                 '<p>Finding: ' + ' '.join(link(fid) for fid in r["finding_ids"]) + '</p>']
        for effect in r["path_effects"]:
            html.append(f'<p>{link(effect["path_id"])}: {esc(effect["status"])} — {esc(effect["reason"])}</p>')
        html += ['<details><summary>Exact saved remediation</summary>', raw(r), '</details></article>']
    html += ['<section id="routes"><h2>Conditional routes and their assumptions</h2>', raw(graph["completeness"]), '</section>']
    for p in graph["paths"]:
        html += [f'<article id="{esc(p["path_id"])}"><h2>{esc(p["path_id"])}</h2>', raw({k:p[k] for k in ("entry", "confidence", "objectives", "mitre_mappings", "verification_required")}), '<ol>']
        html += ['<li>' + link(nid) + '</li>' for nid in p["node_ids"]]
        html += ['</ol><p>Ordered relationships: ' + ' → '.join(link(eid) for eid in p["edge_ids"]) + '</p>',
                 '<p>Findings: ' + ' '.join(link(fid) for fid in p["finding_ids"]) + '</p>',
                 '<p>Evidence: ' + ' '.join(link(eid) for eid in p["evidence_refs"]) + '</p>',
                 '<h3>Verify or refute these assumptions</h3><ul>' + ''.join('<li>' + esc(c) + '</li>' for c in CHECKLIST) + '</ul></article>']
    for kind, rows, key in (("Node", graph["graph"]["nodes"], "node_id"), ("Relationship", graph["graph"]["edges"], "edge_id"), ("Finding", case["saved"]["findings"], "finding_id"), ("Evidence", graph["evidence"], "evidence_id")):
        for row in rows:
            html += [f'<details id="{esc(row[key])}"><summary>{kind}: {esc(row[key])}</summary>', raw(row)]
            html += ['<p>' + ' '.join(link(eid) for eid in row.get("evidence_refs", [])) + '</p></details>']
    html += ['<section id="lab"><h2>Applied change and affirmative recheck</h2><p>The owned server changed from exposing a dummy environment file to returning HTTP 404. This corroborates removal of this response only. The synthetic model independently predicts removing the matching finding and its retained route. The live loopback experiment cannot validate a public route or score delta.</p>', '<p>Matching synthetic action: ' + link(case["lab"]["model_comparison"]["synthetic_remediation_id"]) + '</p>', raw(case["lab"]), '</section>',
             '<section id="limits"><h2>Limits and remaining qualification</h2><p>One synthetic assessment, one local HTTP change. No ranking advantage is inferred from this sample. No joint-remediation prediction, exploitation, public reassessment, live AI, human usability or production-scale qualification. A full authorized public-endpoint history case remains open. Missing historical paths and truncated graphs do not establish no exposure.</p>', raw(case["source_hashes"]), '</section></html>']
    return ''.join(html)


def run(destination):
    destination = Path(destination).resolve()
    destination.mkdir(parents=True, exist_ok=False)
    # Persist the protocol before collecting any measurement.
    (destination / "protocol.json").write_text(json.dumps(PROTOCOL, indent=2), encoding="utf-8")
    result = assessment()
    result.technologies.append(Technology(hostname=result.services[0].hostname, ip=result.services[0].ip,
        port=443, name="exposed-dotenv", confidence=95, evidence="SYNTHETIC: /.env -> HTTP 200 + dummy marker"))
    result.findings = analyzer.build_findings(result)
    for f in result.findings:
        f.description = "SYNTHETIC MODEL ONLY: " + f.description
    db = destination / "synthetic-case.sqlite3"
    database.init_db(db)
    sid = database.save_scan(result, "SYNTHETIC OFFLINE CASE; no public network", db_path=db)
    saved = database.get_scan(sid, db)
    fixes = saved["remediation_provenance"]["remediations"]
    validate(saved["graph_provenance"], saved["findings"], fixes)
    assert len(saved["graph_provenance"]["paths"]) >= 2
    selected = next(r for r in fixes if "exposed-dotenv" in r["title"])
    lab = asyncio.run(controlled_change())
    lab["model_comparison"] = {
        "synthetic_remediation_id": selected["remediation_id"],
        "synthetic_finding_id": selected["finding_id"],
        "independent_modeled_paths_removed": selected["paths_removed"],
        "independent_modeled_security_score_before": selected["security_score_before"],
        "independent_modeled_security_score_after": selected["security_score_after"],
        "observed_public_paths_removed": None,
        "observed_security_score_delta": None,
        "conclusion": "Local response removal observed. Public-path removal and score delta remain unvalidated.",
    }
    root = Path(__file__).resolve().parents[1]
    paths = [*sorted((root / "reconai").rglob("*.py")), Path(__file__), root / "scripts/create_demo.py"]
    case = {"protocol": PROTOCOL, "generated_at": datetime.now(timezone.utc).isoformat(), "saved": saved,
            "comparison": comparison(fixes), "lab": lab,
            "status": "PASS" if lab["passed"] else "FAIL",
            "source_hashes": {p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}}
    (destination / "case.json").write_text(json.dumps(case, indent=2, ensure_ascii=False), encoding="utf-8")
    (destination / "case.html").write_text(render(case), encoding="utf-8")
    return case


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    case = run(args.output)
    print(json.dumps({"status": case["status"], "paths": len(case["saved"]["graph_provenance"]["paths"]), "comparison": case["comparison"]}, indent=2))
    return 0 if case["status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
