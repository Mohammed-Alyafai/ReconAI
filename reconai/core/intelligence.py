"""Assessment enrichment coordinating bounded provider lookups and evidence."""

import asyncio
import time

from reconai.core import vulnerability
from reconai.core.models import utcnow


async def enrich(result, technologies, kev, *, client, deadline, cancelled, await_stage):
    work = {}
    incomplete_mapping = False
    for technology in technologies:
        identity = vulnerability.normalize(technology.name, technology.version, technology.confidence)
        if not identity['cpes']:
            incomplete_mapping = True
            result.intelligence_queries.append(dict(provider='NORMALIZATION', state='NOT_ASSESSED',
                requested_at=utcnow(), normalization=identity, scanner=technology.model_dump(mode='json')))
        if not identity['normalized_version']:
            incomplete_mapping = True
        technology.cpe = identity['cpes'][0] if identity['cpes'] else None
        for cpe in identity['cpes']:
            work.setdefault(cpe, []).append((technology, identity))
    semaphore = asyncio.Semaphore(5)
    finished = set()

    async def lookup(cpe, observations):
        async with semaphore:
            if cancelled():
                return
            try:
                query = await asyncio.to_thread(client.query, cpe, cancelled=cancelled, deadline=deadline)
            except Exception as exc:
                query = dict(provider='NVD', query_key=cpe, state='HTTP_ERROR', freshness='UNKNOWN',
                             records=[], requested_at=utcnow(), error=f'NVD adapter failed: {type(exc).__name__}')
            result.intelligence_queries.append({k: v for k, v in query.items() if k != 'records'})
            for technology, identity in observations:
                for record in query['records']:
                    if record.get('vuln_status') == 'Rejected':
                        continue
                    result.cves.append(vulnerability.match_record(result, technology, identity, record, query, kev))
            finished.add(cpe)

    if work:
        try:
            outcome = await await_stage(asyncio.gather(*(lookup(cpe, values) for cpe, values in work.items())),
                                        deadline=deadline, cancelled=cancelled)
        except asyncio.TimeoutError:
            outcome = None
        if outcome is None:
            result.errors.append('CVE lookup cancelled; completed evidence preserved and remaining coverage unknown.')
            result.health['nvd'] = 'cancelled'
        for cpe in work.keys() - finished:
            result.intelligence_queries.append(dict(provider='NVD', query_key=cpe, state='CANCELLED',
                freshness='UNKNOWN', requested_at=utcnow(), error='Assessment deadline or cancellation interrupted query'))
    result.cves = vulnerability.deduplicate(result.cves)
    queries = [q for q in result.intelligence_queries if q['provider'] == 'NVD']
    successful = queries and all(q['state'] in {'SUCCESS', 'CACHE_HIT'} for q in queries)
    kev_fresh = kev.freshness in {'LIVE', 'FRESH_CACHE'}
    if successful and kev_fresh and not incomplete_mapping:
        result.intelligence_completeness = 'COMPLETE'
    elif any(q['state'] in {'SUCCESS', 'CACHE_HIT', 'PARTIAL', 'STALE_CACHE'} for q in queries) or result.cves:
        result.intelligence_completeness = 'PARTIAL'
    elif queries and all(q['state'] in {'HTTP_ERROR', 'INVALID_RESPONSE', 'RATE_LIMIT'} for q in queries):
        result.intelligence_completeness = 'ERROR'
    else:
        result.intelligence_completeness = 'UNKNOWN' if technologies or cancelled() or time.monotonic() >= deadline else 'NOT_ASSESSED'
    if any(c.applicability in {'UNKNOWN', 'POTENTIALLY_APPLICABLE'} for c in result.cves):
        result.intelligence_completeness = 'PARTIAL'
    if result.health.get('nvd') != 'cancelled':
        result.health['nvd'] = 'ok' if successful else 'skipped' if not queries else 'degraded'
    result.health['kev'] = 'ok' if kev_fresh else 'stale' if kev.loaded else 'down' if technologies else 'skipped'
    result.intelligence_queries.append(dict(provider='CISA_KEV', state='SUCCESS' if kev_fresh else 'STALE_CACHE' if kev.loaded else 'ERROR',
        source=kev.source, fetched_at=kev.fetched_at, freshness=kev.freshness, data_version=kev.catalog_version, error=kev.note))
    for query in queries:
        if query.get('error'):
            result.errors.append(query['error'])
    if incomplete_mapping:
        result.errors.append('Some product identities or versions could not be resolved; vulnerability applicability remains incomplete.')
    if result.intelligence_completeness in {'PARTIAL', 'ERROR', 'UNKNOWN'}:
        result.status = 'PARTIAL'
