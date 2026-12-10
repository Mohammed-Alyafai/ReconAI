"""Ask ReconAI and Explain: short answers grounded only in one saved assessment.

How it stays trustworthy (the same idea as the full AI analysis, in a smaller form):
1. The model never sees the raw scan. It gets a compact *evidence pack*: the score, hosts,
   issues (findings grouped per product/problem), top attack routes and top fixes. Each item
   has a short ID (I1, P1, F1). The pack has a fixed size limit, so a scan with 700 findings
   produces the same small pack as one with 20.
2. The model must answer in JSON with the IDs it used.
3. Before anyone sees the answer, ReconAI checks it: every ID must exist, every CVE and host it
   names must be in the pack, every number must appear in the pack, and it must not claim
   that anything was hacked (claim_guard). A failed answer is sent back once with the
   reason; if it fails again the user gets an honest "could not answer from the evidence".
"""
import json
import re

from reconai.ai import claim_guard
from reconai.core.issues import group_findings

PACK_LIMIT = 14000  # characters of evidence sent to the model (about 3,500 tokens)
MAX_QUESTION = 400
MAX_ANSWER = 1500

SYSTEM = (
    "You are ReconAI's security analyst. You explain the results of ONE saved external scan to the "
    "owner of the systems. Use ONLY the JSON evidence pack in the user message; it is the only truth. "
    "If the pack does not contain the answer, say so plainly and set answerable to false. "
    "Write clear, plain English for a non-expert (short sentences, at most about 150 words). "
    "Name hosts, CVE IDs and products exactly as written in the pack. Only use numbers that appear in "
    "the pack. A matched software version or an attack route is a reason to check, never proof: do not "
    "say that anything was hacked, compromised, exploited or breached. "
    "List in references the pack IDs (like I1, P2, F1) of every item you relied on."
)
SCHEMA = {
    "type": "object",
    "properties": {
        "answer": {"type": "string"},
        "references": {"type": "array", "items": {"type": "string"}},
        "answerable": {"type": "boolean"},
    },
    "required": ["answer", "references", "answerable"],
}

_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)
_HOST = re.compile(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b", re.IGNORECASE)
_NUMBER = re.compile(r"(?<![\w.-])\d+(?:\.\d+)?(?![\w-])")
_ID = re.compile(r"^[IPFH]\d{1,3}$")


def _load(value):
    if isinstance(value, str):
        try:
            return json.loads(value)
        except ValueError:
            return {}
    return value or {}


def evidence_pack(scan, focus_key=None):
    """Compact, size-limited summary of one saved scan. Returns (pack, ids)."""
    groups = group_findings(scan)
    if focus_key:
        keys = focus_key if isinstance(focus_key, (list, tuple)) else [focus_key]
        groups = [g for g in groups if g["key"] in keys or g["title"] in keys][:1] or groups[:1]
    graph = _load(scan.get("graph_provenance"))
    remediation = _load(scan.get("remediation_provenance"))
    scoring = _load(scan.get("scoring_provenance")).get("breakdown") or {}
    services = scan.get("services") or []
    techs = scan.get("technologies") or []
    hosts = []
    for a in scan.get("assets") or []:
        name = a.get("hostname")
        hosts.append({
            "host": name,
            "open_ports": sorted({s.get("port") for s in services if s.get("hostname") == name and str(s.get("state")).lower() == "open"}),
            "software": sorted({" ".join(str(x) for x in (t.get("name"), t.get("version")) if x) for t in techs if t.get("hostname") == name}),
        })
    issues = []
    for i, g in enumerate(groups, 1):
        ranked = sorted(g["items"], key=lambda f: (not f.get("is_kev"), -(f.get("cvss_score") or 0)))
        cves = list(dict.fromkeys(f.get("cve_id") for f in ranked if f.get("cve_id")))
        issues.append({
            "id": f"I{i}", "issue": g["title"], "priority": g["worst"], "known_exploited": g["kev"] > 0,
            "hosts": g["hosts"], "finding_count": len(g["items"]), "max_cvss": g["cvss"],
            "cve_examples": cves[:5], "more_cves": max(0, len(cves) - 5), "fix": g["action"],
            "why": None if g["category"] == "cve" else (g["items"][0].get("description") or "").replace("SYNTHETIC DEMO DATA: ", "")[:160],
        })
    paths = []
    for i, p in enumerate(sorted(graph.get("paths") or [], key=lambda x: -(x.get("risk") or 0))[:8], 1):
        steps = [s.get("reason") or s.get("type") for s in (p.get("ordered_steps") or [])][:6]
        paths.append({"id": f"P{i}", "route_risk": round(p.get("risk") or 0), "entry_host": (p.get("entry") or {}).get("hostname"),
                      "goal": (p.get("objectives") or [p.get("objective")])[0], "steps": steps})
    fixes = [{"id": f"F{i}", "rank": r.get("priority_rank"), "fix": r.get("title"), "action": r.get("action")}
             for i, r in enumerate((remediation.get("remediations") or [])[:8], 1)]
    counts = {}
    for f in scan.get("findings") or []:
        sev = str(f.get("severity") or "info").lower()
        counts[sev] = counts.get(sev, 0) + 1
    pack = {
        "target": scan.get("domain"), "scanned_on": str(scan.get("started_at") or "")[:10],
        "security_score_out_of_100": scan.get("security_score"), "rating": scoring.get("rating"),
        "findings_by_severity": counts, "finding_total": len(scan.get("findings") or []),
        "issue_total": len(groups), "host_total": len(hosts),
        "limits": "Outside view only. Version matches and attack routes need confirmation by the owner.",
        "data_type": ("SYNTHETIC DEMO DATA: a fictional organisation used for teaching; say so if asked whether it is real."
                      if any(str(f.get("description") or "").startswith("SYNTHETIC DEMO DATA") for f in scan.get("findings") or [])
                      else "Real saved scan results."),
        "issues": issues, "attack_routes": paths, "fix_plan": fixes, "hosts": hosts,
    }
    # Keep the pack inside the limit: drop the least important items first.
    while len(json.dumps(pack)) > PACK_LIMIT:
        for key in ("attack_routes", "fix_plan", "issues", "hosts"):
            if len(pack[key]) > 3:
                pack[key] = pack[key][:-1]
                pack["note"] = "Some lower-priority items were left out to keep this summary short."
                break
        else:
            break
    ids = {x["id"] for k in ("issues", "attack_routes", "fix_plan") for x in pack[k]}
    return pack, ids


def check_answer(data, pack, ids):
    """Raise ValueError with a short reason when the answer is not grounded in the pack."""
    if not isinstance(data, dict) or not isinstance(data.get("answer"), str) or not data["answer"].strip():
        raise ValueError("The answer must be JSON with a non-empty 'answer' text")
    # Models often write CVE-2024-1 with non-breaking or en dashes; normalise so every check sees it.
    answer = re.sub("[‐‑‒–−]", "-", data["answer"]).strip()
    answer = re.sub(r"\*\*|__|`", "", answer)  # the dashboard shows plain text, not Markdown
    if len(answer) > MAX_ANSWER:
        raise ValueError("The answer is too long; keep it under about 150 words")
    refs = data.get("references") or []
    if not isinstance(refs, list) or any(not isinstance(r, str) for r in refs):
        raise ValueError("references must be a list of pack IDs")
    unknown = [r for r in refs if r not in ids]
    if unknown:
        raise ValueError(f"Unknown reference IDs: {', '.join(unknown[:5])}")
    text = json.dumps(pack).lower()
    bad_cves = [c for c in _CVE.findall(answer) if c.lower() not in text]
    if bad_cves:
        raise ValueError(f"CVE IDs not in the evidence: {', '.join(bad_cves[:3])}")
    bad_hosts = [h for h in _HOST.findall(answer) if h.lower() not in text]
    if bad_hosts:
        raise ValueError(f"Host names not in the evidence: {', '.join(bad_hosts[:3])}")
    numbers = re.findall(r"\d+(?:\.\d+)?", text)
    bad_numbers = [n for n in _NUMBER.findall(_CVE.sub("", answer)) if n not in numbers and n not in {"0", "1", "2", "3", "4", "5", "10", "100"}]
    if bad_numbers:
        raise ValueError(f"Numbers not in the evidence: {', '.join(bad_numbers[:3])}")
    claim_guard.validate(answer)
    return {"answer": answer, "references": refs, "answerable": bool(data.get("answerable", True))}


def _parse(raw):
    raw = (raw or "").strip()
    if raw.startswith("```"):
        raw = raw.strip("`")
        raw = raw[raw.find("{"):]
    start, end = raw.find("{"), raw.rfind("}")
    if start < 0 or end < start:
        raise ValueError("The answer must be a JSON object")
    try:
        return json.loads(raw[start:end + 1])
    except ValueError as exc:
        raise ValueError("The answer must be valid JSON") from exc


def ask(scan, question, provider, focus_key=None, max_attempts=2):
    """Answer one question about a saved scan. Never raises for model problems."""
    question = " ".join(str(question or "").split())[:MAX_QUESTION]
    if not question:
        raise ValueError("Type a question first.")
    pack, ids = evidence_pack(scan, focus_key)
    user = f"Evidence pack (JSON):\n{json.dumps(pack, ensure_ascii=False)}\n\nQuestion: {question}"
    attempts, feedback = [], ""
    for attempt in range(1, max_attempts + 1):
        try:
            raw = provider.generate(SYSTEM, user + feedback, SCHEMA)
        except Exception:  # provider down, timeout, bad key: details stay in the server log
            attempts.append({"attempt": attempt, "accepted": False, "reason": "The AI provider could not be reached"})
            break
        try:
            checked = check_answer(_parse(raw), pack, ids)
        except ValueError as exc:
            attempts.append({"attempt": attempt, "accepted": False, "reason": str(exc)})
            feedback = (f"\n\nYour previous answer was rejected: {exc}. Answer again using only the pack, "
                        "with valid JSON and only pack IDs in references.")
            continue
        attempts.append({"attempt": attempt, "accepted": True, "reason": "Checked against the evidence pack"})
        cited = [x for k in ("issues", "attack_routes", "fix_plan") for x in pack[k] if x["id"] in checked["references"]]
        return {"status": "answered", "source": "llm", "provider": provider.name, "model": getattr(provider, "model", ""),
                **checked, "cited": [{"id": c["id"], "label": c.get("issue") or c.get("goal") or c.get("fix")} for c in cited],
                "attempts": attempts}
    return {"status": "unanswered", "source": "none", "provider": provider.name, "model": getattr(provider, "model", ""),
            "answer": "ReconAI could not produce an answer that matches the saved evidence, so it shows none rather than guess. "
                      "Try a shorter or more specific question.",
            "references": [], "cited": [], "answerable": False, "attempts": attempts}


EXPLAIN_QUESTION = ("Explain this issue for a non-technical manager in 3 or 4 short sentences: what it is, why it matters "
                    "for this organisation, and exactly what to do about it. Mention the affected host names.")


def explain(scan, issue_key, provider):
    return ask(scan, EXPLAIN_QUESTION, provider, focus_key=issue_key)
