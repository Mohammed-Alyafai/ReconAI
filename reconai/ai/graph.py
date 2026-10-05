"""Attack-graph construction and path enumeration — the deterministic core.

This is Layer A of the AI pipeline: it decides *what paths exist* using graph
reachability over facts the scanners produced. Layer B (the LLM) may only
explain and prioritise these paths; it never invents one. That split is what
makes the output defensible — an examiner asking "is the path-finding the LLM or
graph search?" gets a precise answer: graph search, and here is the measured
accuracy of it.

Method: monotone reachability, in the sense of Ammann et al. (2002) — once an
attacker holds a capability it is never revoked, so the search space stays a
DAG and enumeration terminates. This is a simplification of MulVAL-style logical
attack graphs: capability rules are hand-written per pivot class rather than
inferred, which trades completeness for auditability. Every edge carries the
finding that justifies it, so a path can always be traced back to evidence.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from enum import Enum

from reconai.core.models import CVEMatch, Finding, ScanResult, Severity

logger = logging.getLogger(__name__)


class Pivot(str, Enum):
    """Why one asset can be reached from another. Each maps to a technique."""

    DIRECT_EXPOSURE = "direct_exposure"      # unauthenticated service, internet-reachable
    REMOTE_EXPLOIT = "remote_exploit"        # known-exploited or RCE CVE
    CREDENTIAL_LEAK = "credential_leak"      # secrets file exposes usable credentials
    CREDENTIAL_REUSE = "credential_reuse"    # leaked creds reach another service
    ADMIN_PANEL = "admin_panel"              # management interface reachable
    MAIL_SPOOFING = "mail_spoofing"          # domain can be spoofed from outside
    SHARED_HOST = "shared_host"              # two names, one machine


# (pivot, technique, capability gained, human explanation)
PIVOT_RULES: dict[Pivot, tuple[str, str, str]] = {
    Pivot.DIRECT_EXPOSURE: (
        "T1190", "execute_on_host",
        "Service accepts unauthenticated connections from the internet.",
    ),
    Pivot.REMOTE_EXPLOIT: (
        "T1190", "execute_on_host",
        "Known-vulnerable software is reachable and remotely exploitable.",
    ),
    Pivot.CREDENTIAL_LEAK: (
        "T1552.001", "obtain_credentials",
        "A secrets file is readable over HTTP, exposing credentials.",
    ),
    Pivot.CREDENTIAL_REUSE: (
        "T1213", "access_data_store",
        "Leaked credentials grant access to a data store.",
    ),
    Pivot.ADMIN_PANEL: (
        "T1190", "obtain_credentials",
        "A management interface is reachable from the internet.",
    ),
    Pivot.MAIL_SPOOFING: (
        "T1566", "impersonate_identity",
        "No enforced mail policy, so email from this domain can be spoofed.",
    ),
    Pivot.SHARED_HOST: (
        "T1590.002", "reconnaissance",
        "Two hostnames resolve to the same machine, widening the entry surface.",
    ),
}

# Services whose exposure is itself an entry point, with the capability granted.
_UNAUTH_SERVICES: dict[int, tuple[str, str]] = {
    6379: ("Redis", "execute_on_host"),
    27017: ("MongoDB", "execute_on_host"),
    2379: ("etcd", "obtain_credentials"),
    2375: ("Docker API", "execute_on_host"),
    9200: ("Elasticsearch", "access_data_store"),
    6443: ("Kubernetes API", "execute_on_host"),
    10250: ("Kubelet API", "execute_on_host"),
    3389: ("RDP", "obtain_credentials"),
}

_ADMIN_PORTS = {3000: "Grafana/admin panel", 5601: "Kibana", 15672: "RabbitMQ management"}
_DATA_PORTS = {3306: "MySQL", 5432: "PostgreSQL", 1521: "Oracle", 1433: "MSSQL"}


@dataclass
class Node:
    """One host in the attack graph."""

    hostname: str
    ip_addresses: list[str] = field(default_factory=list)
    is_entry_point: bool = False
    findings: list[Finding] = field(default_factory=list)

    @property
    def max_severity(self) -> Severity:
        if not self.findings:
            return Severity.INFO
        return max((f.severity for f in self.findings), key=lambda s: s.rank)


@dataclass
class Edge:
    """A directed, evidence-carrying pivot between two nodes.

    `structural` marks context edges (e.g. two names on one IP) that describe
    the surface rather than granting a capability. They are excluded from the
    first hop of a path, because "these are the same machine" is not an attack
    step — walking it as a hop buried the real credential chains.
    """

    source: str
    target: str
    pivot: Pivot
    technique: str
    capability: str
    evidence: Finding | None = None
    structural: bool = False

    @property
    def reason(self) -> str:
        base = PIVOT_RULES[self.pivot][2]
        if self.evidence is not None:
            return f"{base} ({self.evidence.title})"
        return base

    @property
    def severity(self) -> Severity:
        return self.evidence.severity if self.evidence else Severity.MEDIUM


@dataclass
class AttackPath:
    """An ordered chain from an entry point to a meaningful objective."""

    nodes: list[str]
    edges: list[Edge]
    objectives: list[str] = field(default_factory=list)

    @property
    def length(self) -> int:
        return len(self.edges)

    @property
    def entry(self) -> str:
        return self.nodes[0] if self.nodes else ""

    @property
    def risk(self) -> int:
        """Path score: severity of its worst link plus a length bonus.

        A long chain of medium findings is more dangerous than a single
        medium finding, which is the whole premise of chaining.
        """
        if not self.edges:
            return 0
        worst = max(edge.severity.rank for edge in self.edges)
        return min(100, worst * 15 + (len(self.edges) - 1) * 10)

    def as_dict(self) -> dict:
        return {
            "nodes": self.nodes,
            "objectives": self.objectives,
            "length": self.length,
            "risk": self.risk,
            "mitre_techniques": sorted({e.technique for e in self.edges}),
            "steps": [
                {
                    "from": edge.source,
                    "to": edge.target,
                    "pivot": edge.pivot.value,
                    "technique": edge.technique,
                    "reason": edge.reason,
                    "severity": edge.severity.value,
                    "evidence": edge.evidence.title if edge.evidence else None,
                }
                for edge in self.edges
            ],
        }


@dataclass
class AttackGraph:
    nodes: dict[str, Node]
    edges: list[Edge] = field(default_factory=list)

    def outgoing(self, hostname: str, include_structural: bool = True) -> list[Edge]:
        edges = [e for e in self.edges if e.source == hostname]
        if not include_structural:
            edges = [e for e in edges if not e.structural]
        return edges

    def node(self, hostname: str) -> Node | None:
        return self.nodes.get(hostname)


def build_graph(result: ScanResult) -> AttackGraph:
    """Construct the attack graph from a completed scan.

    Nodes are hosts. Edges are pivots, each backed by a specific finding so the
    reasoning is auditable end to end.
    """
    graph = AttackGraph(nodes={})

    for asset in result.assets:
        graph.nodes[asset.hostname] = Node(
            hostname=asset.hostname, ip_addresses=list(asset.ip_addresses)
        )

    def attach(hostname: str | None, finding: Finding) -> None:
        if hostname and hostname in graph.nodes:
            graph.nodes[hostname].findings.append(finding)

    # --- Host-level pivots ------------------------------------------------
    for finding in result.findings:
        host = finding.hostname
        if not host:
            continue
        attach(host, finding)

        if finding.category == "port" and finding.port:
            port = finding.port
            if port in _UNAUTH_SERVICES:
                service, capability = _UNAUTH_SERVICES[port]
                graph.edges.append(Edge(
                    source="internet", target=host, pivot=Pivot.DIRECT_EXPOSURE,
                    technique=PIVOT_RULES[Pivot.DIRECT_EXPOSURE][0],
                    capability=capability, evidence=finding,
                ))
                graph.nodes[host].is_entry_point = True
            elif port in _ADMIN_PORTS:
                graph.edges.append(Edge(
                    source="internet", target=host, pivot=Pivot.ADMIN_PANEL,
                    technique=PIVOT_RULES[Pivot.ADMIN_PANEL][0],
                    capability=PIVOT_RULES[Pivot.ADMIN_PANEL][1], evidence=finding,
                ))
                graph.nodes[host].is_entry_point = True

        elif finding.category == "technology":
            # A leaked secrets file is the strongest single pivot: it hands the
            # attacker credentials that unlock everything else on the host.
            lowered = finding.title.lower()
            if "exposed .env" in lowered or "exposed .git" in lowered:
                graph.edges.append(Edge(
                    source="internet", target=host, pivot=Pivot.CREDENTIAL_LEAK,
                    technique=PIVOT_RULES[Pivot.CREDENTIAL_LEAK][0],
                    capability=PIVOT_RULES[Pivot.CREDENTIAL_LEAK][1], evidence=finding,
                ))
                graph.nodes[host].is_entry_point = True

        elif finding.category == "cve" and finding.cve_id:
            # Only internet-reachable, remotely-exploitable CVEs count as entry
            # points. A local privilege escalation needs a foothold already.
            severity = finding.severity
            remotely_exploitable = severity in (Severity.CRITICAL, Severity.HIGH)
            if remotely_exploitable or finding.is_kev:
                graph.edges.append(Edge(
                    source="internet", target=host, pivot=Pivot.REMOTE_EXPLOIT,
                    technique=PIVOT_RULES[Pivot.REMOTE_EXPLOIT][0],
                    capability=PIVOT_RULES[Pivot.REMOTE_EXPLOIT][1], evidence=finding,
                ))
                graph.nodes[host].is_entry_point = True

    # --- Host-to-host pivots ----------------------------------------------
    # Credentials leaked on one host unlock services on any host. A leak on the
    # SAME host is the strongest case and must not be skipped: an exposed .env
    # next to an internet-reachable MySQL is exactly the classic chain, and
    # excluding same-host pairs meant it was never modelled.
    leak_hosts = {
        e.target for e in graph.edges if e.pivot is Pivot.CREDENTIAL_LEAK
    }
    for finding in result.findings:
        if finding.category != "port" or not finding.port:
            continue
        if finding.port not in _DATA_PORTS:
            continue
        host = finding.hostname
        if not host:
            continue
        # Is there a leak on this host, or on a host sharing its IP?
        sources = [
            source for source in leak_hosts
            if source == host
            or (source in graph.nodes and host in graph.nodes
                and set(graph.nodes[source].ip_addresses) & set(graph.nodes[host].ip_addresses))
        ]
        if not sources:
            continue
        graph.edges.append(Edge(
            source=sources[0], target=host, pivot=Pivot.CREDENTIAL_REUSE,
            technique=PIVOT_RULES[Pivot.CREDENTIAL_REUSE][0],
            capability=PIVOT_RULES[Pivot.CREDENTIAL_REUSE][1], evidence=finding,
        ))

    # Shared-IP relationships: two names, one machine.
    # These are recon/context edges, NOT entry points — they must not be walked
    # as the first hop or they crowd out the credential chains that matter.
    by_ip: dict[str, list[str]] = {}
    for hostname, node in graph.nodes.items():
        for ip in node.ip_addresses:
            by_ip.setdefault(ip, []).append(hostname)
    for ip, hostnames in by_ip.items():
        if len(hostnames) < 2:
            continue
        primary = sorted(hostnames)[0]
        for other in sorted(hostnames)[1:]:
            graph.edges.append(Edge(
                source=primary, target=other, pivot=Pivot.SHARED_HOST,
                technique=PIVOT_RULES[Pivot.SHARED_HOST][0],
                capability=PIVOT_RULES[Pivot.SHARED_HOST][1],
                evidence=None, structural=True,
            ))

    logger.info(
        "attack graph: %d nodes, %d edges, %d entry points",
        len(graph.nodes), len(graph.edges),
        sum(1 for n in graph.nodes.values() if n.is_entry_point),
    )
    return graph


def _objectives_for(graph: AttackGraph, reached: set[str]) -> list[str]:
    """What the attacker has actually achieved at the end of a path."""
    objectives: list[str] = []
    for hostname in reached:
        node = graph.node(hostname)
        if node is None:
            continue
        for finding in node.findings:
            if finding.category != "port" or not finding.port:
                continue
            service = _DATA_PORTS.get(finding.port)
            if service and finding.severity.rank >= Severity.HIGH.rank:
                objectives.append(f"Access the {service} database on {hostname}")
            elif finding.port in _UNAUTH_SERVICES:
                objectives.append(
                    f"Compromise {hostname} via exposed {_UNAUTH_SERVICES[finding.port][0]}"
                )
    # Deduplicate while preserving order.
    seen: set[str] = set()
    return [o for o in objectives if not (o in seen or seen.add(o))]


def _substantive(edges: list[Edge]) -> list[Edge]:
    """The edges that represent actual attacker capability gain."""
    return [e for e in edges if not e.structural]


def _signature(edges: list[Edge]) -> tuple:
    """Identity of a path for deduplication.

    Structural hops are excluded: without this, one shared IP produced four
    near-identical paths that differed only in which hostname it landed on,
    crowding out genuinely different chains.
    """
    return tuple((e.target, e.pivot) for e in _substantive(edges))


def enumerate_paths(
    graph: AttackGraph, max_depth: int = 4, limit: int = 25
) -> list[AttackPath]:
    """Enumerate attack paths by monotone forward search from entry points.

    Monotone (Ammann et al. 2002): a capability, once gained, is never lost, so
    the reachable set grows monotonically and the search terminates. Bounded by
    *max_depth* and *limit* so a large surface cannot explode combinatorially.
    """
    entry_points = sorted(
        (n for n in graph.nodes.values() if n.is_entry_point), key=lambda n: n.hostname
    )
    if not entry_points:
        logger.info("no entry points found — nothing to chain")
        return []

    paths: list[AttackPath] = []
    seen_signatures: set[tuple[str, ...]] = set()

    def record(nodes: list[str], edges: list[Edge]) -> None:
        objectives = _objectives_for(graph, set(nodes))
        if not objectives:
            return
        signature = _signature(edges)
        if signature in seen_signatures:
            return
        seen_signatures.add(signature)
        paths.append(AttackPath(nodes=nodes, edges=list(edges), objectives=objectives))

    def walk(nodes: list[str], visited: set[str], edges: list[Edge]) -> None:
        """Extend the chain from its current end.

        Entry edges originate at the pseudo-node "internet", so the walk starts
        from the edge rather than from the host — otherwise the first hop, which
        is the entry itself, is skipped entirely.
        """
        if len(paths) >= limit or len(edges) >= max_depth:
            return
        current = nodes[-1]
        # A structural edge (shared IP) describes the surface, not an attack
        # step, so it is never the first hop.
        for edge in graph.outgoing(current, include_structural=bool(edges)):
            # A same-host credential edge (leaked secrets next to an exposed DB)
            # is a capability gain without a new host, so it is recorded rather
            # than walked — `visited` would otherwise reject it as a self-loop.
            if edge.target in visited:
                if not edge.structural and edge.target == current:
                    record(nodes, edges + [edge])
                continue  # monotonicity: a capability is never lost, so no revisits
            new_nodes = nodes + [edge.target]
            new_edges = edges + [edge]
            record(new_nodes, new_edges)
            walk(new_nodes, visited | {edge.target}, new_edges)

    for edge in graph.outgoing("internet"):
        entry = edge.target
        chain = [edge]
        record(["internet", entry], chain)
        walk(["internet", entry], {entry}, chain)

    # Longest, riskiest first: the chains that matter most. Structural hops
    # (shared IPs) are noise for prioritisation, so risk is measured without
    # them even though they remain visible in the path for context.
    paths.sort(key=lambda p: (p.risk, len(_substantive(p.edges)), p.length), reverse=True)
    return paths[:limit]


def analyse(result: ScanResult, max_depth: int = 4) -> dict:
    """Build the graph and enumerate paths — the Layer A output.

    Returns the structure Layer B (the LLM) is allowed to describe, plus the
    facts it must stay inside.
    """
    graph = build_graph(result)
    paths = enumerate_paths(graph, max_depth=max_depth)
    techniques = sorted({e.technique for e in graph.edges})
    return {
        "graph": graph,
        "paths": paths,
        "path_count": len(paths),
        "entry_points": sorted(n.hostname for n in graph.nodes.values() if n.is_entry_point),
        "techniques": techniques,
        "cves": sorted({c.cve_id for c in result.cves if c.cve_id}),
        "hosts": sorted(graph.nodes),
    }