"""Deterministic review stages over saved evidence; no collectors or engines."""
from copy import deepcopy

from reconai.ai import investigation


def prepare(state):
    result = state["assessment"].model_copy(deep=True)
    for snapshot in (result.graph_provenance, result.remediation_provenance):
        if snapshot and snapshot.get("assessment_uid") not in {None, result.assessment_uid}:
            raise ValueError("Saved snapshot belongs to a different assessment")
    return {"assessment": result, "context": investigation.build_context(result)}


def review_exposure(state):
    context = state["context"]
    return {"exposure_review": {"services": deepcopy(context["services"]),
        "technologies": deepcopy(context["technologies"]), "tls": deepcopy(context["tls_observations"]),
        "email": deepcopy(context["email_posture"]), "completeness": deepcopy(context["completeness"])}}


def review_vulnerabilities(state):
    return {"vulnerability_review": [{key: deepcopy(row.get(key)) for key in
        ("record_id", "cve_id", "hostname", "service_observation_id", "applicability",
         "match_confidence", "freshness", "query_state", "kev_status")}
        for row in state["context"]["vulnerabilities"]]}


def correlate_findings(state):
    context = state["context"]
    finding_ids = {row["finding_id"] for row in context["findings"]}
    links = {fid: {"path_ids": [], "remediation_ids": []} for fid in finding_ids}
    for collection, identity, field in (("paths", "path_id", "path_ids"),
                                         ("remediations", "remediation_id", "remediation_ids")):
        for row in context[collection]:
            for fid in row.get("finding_ids", [row.get("finding_id")]):
                if fid not in finding_ids:
                    raise ValueError("Saved path or remediation references an unknown finding")
                links[fid][field].append(row[identity])
    return {"finding_links": links}


def review_paths(state):
    context = state["context"]
    paths = []
    for path in context["paths"]:
        fids = set(path.get("finding_ids", []))
        for mapping in path.get("mitre_mappings", []):
            if mapping.get("finding_id") and mapping["finding_id"] not in fids:
                raise ValueError("MITRE mapping references a finding outside its saved path")
            if mapping.get("edge_id") and mapping["edge_id"] not in path.get("edge_ids", []):
                raise ValueError("MITRE mapping references an edge outside its saved path")
        paths.append(deepcopy(path))
    return {"path_review": paths}
