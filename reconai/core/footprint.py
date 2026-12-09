"""Persistent inventory and deterministic attribution, independent of scan authorization.

Names have global identities; their role, attribution and review belong to a root
target. Observations and evidence are append-only per assessment. No network I/O.
"""

import ipaddress
import json
import re
import uuid
from datetime import datetime, timezone


SCHEMA = """
CREATE TABLE footprint_organizations (
    organization_id TEXT PRIMARY KEY, name TEXT NOT NULL
);
CREATE TABLE footprint_targets (
    target_id TEXT PRIMARY KEY, organization_id TEXT NOT NULL REFERENCES footprint_organizations,
    root TEXT NOT NULL UNIQUE, root_asset_id TEXT NOT NULL REFERENCES footprint_assets
);
CREATE TABLE footprint_assets (
    asset_id TEXT PRIMARY KEY, identity_kind TEXT NOT NULL, value TEXT NOT NULL,
    UNIQUE(identity_kind,value)
);
CREATE TABLE footprint_memberships (
    target_id TEXT NOT NULL REFERENCES footprint_targets,
    asset_id TEXT NOT NULL REFERENCES footprint_assets, asset_type TEXT NOT NULL,
    confidence TEXT NOT NULL CHECK(confidence IN ('CONFIRMED','LIKELY','POSSIBLE','UNKNOWN')),
    review_state TEXT NOT NULL DEFAULT 'UNREVIEWED' CHECK(review_state IN ('UNREVIEWED','CONFIRMED','EXCLUDED')),
    first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
    first_assessment INTEGER NOT NULL REFERENCES scans, last_assessment INTEGER NOT NULL REFERENCES scans,
    PRIMARY KEY(target_id,asset_id)
);
CREATE TABLE footprint_observations (
    observation_id TEXT PRIMARY KEY, target_id TEXT NOT NULL, asset_id TEXT NOT NULL,
    scan_id INTEGER NOT NULL REFERENCES scans, observed_at TEXT NOT NULL, payload TEXT NOT NULL,
    FOREIGN KEY(target_id,asset_id) REFERENCES footprint_memberships,
    UNIQUE(target_id,asset_id,scan_id)
);
CREATE TABLE footprint_relationships (
    relationship_id TEXT PRIMARY KEY, target_id TEXT NOT NULL REFERENCES footprint_targets,
    from_asset_id TEXT NOT NULL REFERENCES footprint_assets, to_asset_id TEXT NOT NULL REFERENCES footprint_assets,
    relationship_type TEXT NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
    UNIQUE(target_id,from_asset_id,to_asset_id,relationship_type),
    FOREIGN KEY(target_id,from_asset_id) REFERENCES footprint_memberships,
    FOREIGN KEY(target_id,to_asset_id) REFERENCES footprint_memberships
);
CREATE TABLE footprint_evidence (
    evidence_id TEXT PRIMARY KEY, observation_id TEXT NOT NULL REFERENCES footprint_observations,
    relationship_id TEXT REFERENCES footprint_relationships, source TEXT NOT NULL,
    evidence_type TEXT NOT NULL, confidence TEXT NOT NULL, payload TEXT NOT NULL
);
CREATE TABLE footprint_events (
    event_id TEXT PRIMARY KEY, target_id TEXT NOT NULL, asset_id TEXT NOT NULL,
    scan_id INTEGER REFERENCES scans, occurred_at TEXT NOT NULL, event_type TEXT NOT NULL,
    actor_id INTEGER REFERENCES users, reason TEXT NOT NULL, payload TEXT NOT NULL,
    FOREIGN KEY(target_id,asset_id) REFERENCES footprint_memberships
);
CREATE INDEX idx_footprint_observations_scan ON footprint_observations(scan_id);
CREATE INDEX idx_footprint_evidence_observation ON footprint_evidence(observation_id);
CREATE INDEX idx_footprint_events_target ON footprint_events(target_id,occurred_at);
CREATE INDEX idx_footprint_relationships_target ON footprint_relationships(target_id);
"""


def identity(*parts):
    return str(uuid.uuid5(uuid.NAMESPACE_URL, json.dumps(['reconai:footprint:v1', *parts])))


def canonical(raw):
    raw = str(raw).strip().rstrip('.').lower()
    try:
        return 'IP', str(ipaddress.ip_address(raw))
    except ValueError:
        name = raw.encode('idna').decode('ascii')
        if not re.fullmatch(r'(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+', name):
            raise ValueError('Invalid inventory name')
        return 'NAME', name


def _time(value):
    parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
    return (parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)).astimezone(timezone.utc).isoformat()


def attribution(asset_type, evidence):
    """Rules v1: association certainty, never proof of legal ownership."""
    types = {e['evidence_type'] for e in evidence}
    if 'EXPLICIT_TARGET' in types:
        return 'CONFIRMED', 'Explicit assessment target recorded in the scan policy; ownership is not independently verified.'
    if asset_type == 'SUBDOMAIN' and types & {'DNS_A', 'DNS_AAAA', 'DNS_CNAME'}:
        return 'LIKELY', 'Name is beneath the root target and has a retained successful DNS answer.'
    if types & {'CT', 'TLS_SAN', 'DNS_A', 'DNS_AAAA', 'DNS_CNAME', 'DNS_ASSOCIATION', 'REPORTED_IP', 'ENUMERATION'}:
        return 'POSSIBLE', 'Observed association; certificates, aliases and shared IPs do not establish ownership.'
    return 'UNKNOWN', 'Insufficient retained evidence for attribution; legacy resolution success is not inferred.'


def ingest(conn, result, scan_id):
    """Called inside the assessment transaction (also used by migration backfill)."""
    root_kind, root = canonical(result.domain)
    target_id, root_id = identity('target', root), identity(root_kind, root)
    organization_id = identity('organization', 'local')
    conn.execute('INSERT OR IGNORE INTO footprint_organizations VALUES (?,?)', (organization_id, 'Local organization'))
    conn.execute('INSERT OR IGNORE INTO footprint_assets VALUES (?,?,?)', (root_id, root_kind, root))
    conn.execute('INSERT OR IGNORE INTO footprint_targets VALUES (?,?,?,?)', (target_id, organization_id, root, root_id))
    when = _time(result.finished_at or result.started_at)
    members = {}

    def event(aid, kind, reason, payload=None):
        conn.execute('INSERT INTO footprint_events VALUES (?,?,?,?,?,?,?,?,?)', (
            str(uuid.uuid4()), target_id, aid, scan_id, when, kind, None, reason, json.dumps(payload or {})))

    def asset(raw, payload=None):
        try:
            kind, value = canonical(raw)
        except (ValueError, UnicodeError):
            return None
        aid = identity(kind, value)
        if aid in members:
            if payload:
                conn.execute('UPDATE footprint_observations SET payload=? WHERE observation_id=?', (json.dumps(payload), members[aid][0]))
            return aid
        role = ('IP_ADDRESS' if kind == 'IP' else 'ROOT_DOMAIN' if value == root else
                'SUBDOMAIN' if value.endswith('.' + root) else 'DOMAIN')
        conn.execute('INSERT OR IGNORE INTO footprint_assets VALUES (?,?,?)', (aid, kind, value))
        previous = conn.execute('SELECT * FROM footprint_memberships WHERE target_id=? AND asset_id=?', (target_id, aid)).fetchone()
        if previous is None:
            conn.execute('INSERT INTO footprint_memberships VALUES (?,?,?,?,?,?,?,?,?)', (
                target_id, aid, role, 'UNKNOWN', 'UNREVIEWED', when, when, scan_id, scan_id))
            event(aid, 'ASSET_DISCOVERED', 'First retained observation')
        else:
            first = min(when, previous['first_seen'])
            last = max(when, previous['last_seen'])
            conn.execute('UPDATE footprint_memberships SET first_seen=?,last_seen=?,first_assessment=?,last_assessment=? WHERE target_id=? AND asset_id=?', (
                first, last, scan_id if when < previous['first_seen'] else previous['first_assessment'],
                scan_id if when >= previous['last_seen'] else previous['last_assessment'], target_id, aid))
            if previous['review_state'] == 'EXCLUDED':
                event(aid, 'EXCLUDED_REDISCOVERED', 'Fresh observation retained; exclusion preserved')
        oid = identity(target_id, aid, result.assessment_uid)
        conn.execute('INSERT OR IGNORE INTO footprint_observations VALUES (?,?,?,?,?,?)', (
            oid, target_id, aid, scan_id, when, json.dumps(payload or {})))
        members[aid] = (oid, role, previous)
        return aid

    def record(aid, source, kind, payload, other=None, relation=None):
        if aid is None:
            return
        rid = None
        if other and other != aid:
            rid = identity(target_id, aid, other, relation)
            inserted = conn.execute('INSERT OR IGNORE INTO footprint_relationships VALUES (?,?,?,?,?,?,?)', (
                rid, target_id, aid, other, relation, when, when)).rowcount
            conn.execute('UPDATE footprint_relationships SET first_seen=min(first_seen,?),last_seen=max(last_seen,?) WHERE relationship_id=?', (when, when, rid))
            if inserted:
                event(aid, 'RELATIONSHIP_ADDED', relation, {'relationship_id': rid})
        eid = identity(members[aid][0], source, kind, rid, json.dumps(payload, sort_keys=True))
        strength = ('CONFIRMED' if kind in {'EXPLICIT_TARGET', 'ROOT_RELATION', 'DNS_A', 'DNS_AAAA', 'DNS_CNAME'} else
                    'POSSIBLE' if kind in {'CT', 'TLS_SAN', 'DNS_ASSOCIATION', 'ENUMERATION'} else 'UNKNOWN')
        conn.execute('INSERT OR IGNORE INTO footprint_evidence VALUES (?,?,?,?,?,?,?)', (
            eid, members[aid][0], rid, source, kind, strength, json.dumps(payload)))

    asset(root)
    if result.scan_policy.get('scope', {}).get('target') == result.domain:
        record(root_id, 'scan_policy', 'EXPLICIT_TARGET', {'target': root})
    candidates = list(getattr(result, 'footprint_candidates', [])) + list(result.assets)
    for candidate in candidates:
        aid = asset(candidate.hostname, candidate.model_dump(mode='json'))
        if aid is None:
            continue
        if members[aid][1] == 'SUBDOMAIN':
            record(aid, 'root_relationship', 'ROOT_RELATION', {'root': root}, root_id, 'SUBDOMAIN_OF')
        sources = getattr(candidate, 'discovery_evidence', []) or [{'source': candidate.source}]
        for entry in sources:
            source = entry.get('source', 'unknown')
            if source in {'crtsh', 'certspotter'} and entry.get('wildcard') is True:
                record(root_id, source, 'CT_WILDCARD_PATTERN', entry)
                continue
            kind = 'CT' if source in {'crtsh', 'certspotter'} else 'ENUMERATION' if source == 'bruteforce' else 'DISCOVERY'
            record(aid, source, kind, entry, root_id, 'CERTIFICATE_ASSOCIATED_WITH' if kind == 'CT' else 'DISCOVERED_FROM')
        records = getattr(candidate, 'dns_records', {})
        outcomes = getattr(candidate, 'dns_outcomes', {})
        # Old snapshots can contain addresses without successful query states.
        # Preserve those addresses as weak observations without asserting DNS edges.
        for value in candidate.ip_addresses:
            try:
                address = str(ipaddress.ip_address(value))
            except ValueError:
                continue
            other = asset(address)
            record(other, 'asset_observation', 'REPORTED_IP', {'observed_from': candidate.hostname, 'address': address,
                   'note': 'Reported address alone does not prove a successful DNS lookup or ownership.'})
        for rtype in ('A', 'AAAA', 'CNAME'):
            if outcomes.get(rtype) != 'EXISTS':
                continue
            for value in records.get(rtype, []):
                try:
                    value_kind, normalized = canonical(value)
                    if rtype in {'A', 'AAAA'} and (value_kind != 'IP' or ipaddress.ip_address(normalized).version != (4 if rtype == 'A' else 6)):
                        continue
                    if rtype == 'CNAME' and value_kind != 'NAME':
                        continue
                except (ValueError, UnicodeError):
                    continue
                other = asset(normalized)
                record(aid, 'dns', 'DNS_' + rtype, {'record_type': rtype, 'value': normalized}, other,
                       'CNAME_TO' if rtype == 'CNAME' else 'RESOLVES_TO')
                record(other, 'dns', 'DNS_ASSOCIATION', {'record_type': rtype, 'observed_from': candidate.hostname, 'value': normalized})
    for certificate in result.tls:
        host = asset(certificate.hostname)
        for san in certificate.san:
            # Wildcard SANs represent patterns, not observed hosts.
            if '*' in san:
                continue
            other = asset(san)
            if other:
                record(host, 'tls', 'TLS_SAN', {'san': san, 'issuer': certificate.issuer}, other, 'CERTIFICATE_ASSOCIATED_WITH')
                record(other, 'tls', 'TLS_SAN', {'observed_from': certificate.hostname, 'san': san})
    for aid, (oid, role, previous) in members.items():
        # Use all retained evidence: a resolver outage does not erase prior sightings.
        all_evidence = [dict(row) for row in conn.execute('SELECT e.evidence_type FROM footprint_evidence e JOIN footprint_observations o USING(observation_id) WHERE o.target_id=? AND o.asset_id=?', (target_id, aid))]
        confidence, explanation = attribution(role, all_evidence)
        conn.execute('UPDATE footprint_memberships SET confidence=? WHERE target_id=? AND asset_id=?', (confidence, target_id, aid))
        old = previous['confidence'] if previous else 'UNKNOWN'
        if confidence != old:
            event(aid, 'CONFIDENCE_CHANGED', explanation, {'before': old, 'after': confidence, 'rules_version': 1})


def query(conn, target_id):
    target = conn.execute('SELECT * FROM footprint_targets WHERE target_id=?', (target_id,)).fetchone()
    if not target:
        return None
    assets = []
    for row in conn.execute('SELECT a.*,m.* FROM footprint_assets a JOIN footprint_memberships m USING(asset_id) WHERE m.target_id=? ORDER BY a.value', (target_id,)):
        item = dict(row)
        observations = [dict(r) for r in conn.execute('SELECT * FROM footprint_observations WHERE target_id=? AND asset_id=? ORDER BY observed_at,scan_id', (target_id, item['asset_id']))]
        retained = [dict(r) for r in conn.execute('SELECT e.*,o.scan_id,o.observed_at FROM footprint_evidence e JOIN footprint_observations o USING(observation_id) WHERE o.target_id=? AND o.asset_id=? ORDER BY o.observed_at,e.source,e.evidence_id', (target_id, item['asset_id']))]
        for entry in observations + retained:
            entry['payload'] = json.loads(entry['payload'])
        item.update(observations=observations, evidence=retained, sources=sorted({e['source'] for e in retained}),
                    explanation=attribution(item['asset_type'], retained)[1], rules_version=1)
        assets.append(item)
    events = [dict(r) for r in conn.execute('SELECT * FROM footprint_events WHERE target_id=? ORDER BY occurred_at,event_id', (target_id,))]
    for event in events:
        event['payload'] = json.loads(event['payload'])
    relationships = [dict(r) for r in conn.execute('SELECT * FROM footprint_relationships WHERE target_id=? ORDER BY relationship_id', (target_id,))]
    supporting = {}
    for item in assets:
        for entry in item['evidence']:
            if entry['relationship_id']:
                supporting.setdefault(entry['relationship_id'], []).append({key: entry[key] for key in (
                    'evidence_id', 'source', 'confidence', 'scan_id', 'observed_at')})
    for relationship in relationships:
        relationship['supporting_observations'] = supporting.get(relationship['relationship_id'], [])
    return dict(version=1, target=dict(target), assets=assets,
                relationships=relationships, events=events,
                authorization_note='Inventory association and analyst confirmation never authorize active scanning.')


def review(conn, target_id, asset_id, action, actor_id, reason):
    states = {'confirm': 'CONFIRMED', 'exclude': 'EXCLUDED', 'restore': 'UNREVIEWED'}
    if not isinstance(action, str) or action not in states or not isinstance(reason, str) or not reason.strip() or len(reason) > 2000:
        raise ValueError('Choose confirm, exclude or restore and provide a reason (1–2000 characters).')
    conn.execute('BEGIN IMMEDIATE')
    previous = conn.execute('SELECT review_state FROM footprint_memberships WHERE target_id=? AND asset_id=?', (target_id, asset_id)).fetchone()
    if not previous:
        raise LookupError('Asset not found for this target')
    if action == 'restore' and previous[0] != 'EXCLUDED':
        raise ValueError('Only excluded assets can be restored.')
    state = states[action]
    conn.execute('UPDATE footprint_memberships SET review_state=? WHERE target_id=? AND asset_id=?', (state, target_id, asset_id))
    conn.execute('INSERT INTO footprint_events VALUES (?,?,?,?,?,?,?,?,?)', (
        str(uuid.uuid4()), target_id, asset_id, None, datetime.now(timezone.utc).isoformat(),
        'REVIEW_' + action.upper(), actor_id, reason.strip(), json.dumps({'before': previous[0], 'after': state})))
    return {'review_state': state}


def upgrade(conn):
    """Add schema and conservatively import retained historical observations."""
    from types import SimpleNamespace
    from reconai.core.migrations import statements, add_column
    from reconai.core.models import Asset, TLSFinding
    for statement in statements(SCHEMA):
        conn.execute(statement)
    add_column(conn, 'assets', 'discovery_payload', "TEXT DEFAULT '{}'")
    for scan in conn.execute('SELECT * FROM scans ORDER BY started_at,id').fetchall():
        raw = conn.execute('SELECT payload FROM scan_observations WHERE scan_id=?', (scan['id'],)).fetchone()
        saved = json.loads(raw[0]) if raw else {}
        assets = [Asset(hostname=a['hostname'], source=a['source'] or 'unknown', ip_addresses=json.loads(a['ip_addresses'] or '[]'))
                  for a in conn.execute('SELECT * FROM assets WHERE scan_id=?', (scan['id'],))]
        # Phase 2 DNS observations contain outcomes and addresses, never CNAME values.
        for row in conn.execute("SELECT * FROM observations WHERE scan_id=? AND source='dns'", (scan['id'],)):
            payload = json.loads(row['payload']).get('payload', {})
            for a in assets:
                if a.hostname == row['target']:
                    a.dns_outcomes = payload.get('query_outcomes', {})
                    a.dns_records = {rt: [ip for ip in payload.get('ip_addresses', []) if ':' in ip] if rt == 'AAAA' else
                                     [ip for ip in payload.get('ip_addresses', []) if ':' not in ip] for rt in ('A', 'AAAA')}
        ingest(conn, SimpleNamespace(domain=scan['domain'], assessment_uid=scan['assessment_uid'],
               started_at=scan['started_at'], finished_at=scan['finished_at'], scan_policy=json.loads(scan['scan_policy'] or '{}'),
               assets=assets, tls=[TLSFinding(**t) for t in saved.get('tls', [])]), scan['id'])
