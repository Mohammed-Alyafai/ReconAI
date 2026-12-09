"""Bounded NVD/KEV adapters with explicit provider and freshness outcomes."""

from __future__ import annotations

import json
import logging
import math
import re
import threading
import time
from pathlib import Path

import requests

from reconai.core.config import CONFIG, scan_config
from reconai.core.models import utcnow
from reconai.core import intelligence_cache as cache
from reconai.core.vulnerability import normalize

logger = logging.getLogger(__name__)
_RATE_LOCK = threading.Lock()
_RATE_LAST = {}


def build_cpe(technology, version):
    identity = normalize(technology, version)
    return identity['cpes'][0] if identity['cpes'] and identity['normalized_version'] else None


def severity_from_cvss(score):
    return 'unknown' if score is None else 'critical' if score >= 9 else 'high' if score >= 7 else 'medium' if score >= 4 else 'low' if score > 0 else 'none'


def parse_record(cve, cpe):
    if not isinstance(cve, dict) or not re.fullmatch(r'CVE-\d{4}-\d{4,}', str(cve.get('id', ''))):
        return None
    metrics = cve.get('metrics') if isinstance(cve.get('metrics'), dict) else {}
    selected, data, metric_version = {}, {}, None
    # Prefer newest supported family, Primary, NVD source, then stable source/vector.
    for family in ('cvssMetricV40', 'cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2'):
        candidates = [m for m in metrics.get(family, []) if isinstance(m, dict) and isinstance(m.get('cvssData'), dict)] if isinstance(metrics.get(family), list) else []
        candidates.sort(key=lambda m: (m.get('type') != 'Primary', m.get('source') != 'nvd@nist.gov', str(m.get('source', '')), str(m['cvssData'].get('vectorString', ''))))
        valid = [m for m in candidates if isinstance(m['cvssData'].get('baseScore'), (int, float)) and
                 not isinstance(m['cvssData']['baseScore'], bool) and math.isfinite(m['cvssData']['baseScore']) and 0 <= m['cvssData']['baseScore'] <= 10]
        if valid:
            selected, data = valid[0], valid[0]['cvssData']
            metric_version = {'cvssMetricV40': '4.0', 'cvssMetricV31': '3.1', 'cvssMetricV30': '3.0', 'cvssMetricV2': '2.0'}[family]
            break
    descriptions = cve.get('descriptions', [])
    description = next((d['value'] for d in descriptions if isinstance(d, dict) and d.get('lang') == 'en' and isinstance(d.get('value'), str)), '') if isinstance(descriptions, list) else ''
    def text(value):
        return value if isinstance(value, str) else None
    return dict(cve_id=cve['id'], cvss_score=data.get('baseScore'), cvss_vector=text(data.get('vectorString')),
        severity=text(data.get('baseSeverity') or selected.get('baseSeverity')), cvss_version=text(data.get('version')) or metric_version,
        cvss_source=text(selected.get('source')), cvss_metrics=metrics, description=description[:600],
        published=text(cve.get('published')), last_modified=text(cve.get('lastModified')), matched_cpe=cpe,
        configurations=cve.get('configurations') if isinstance(cve.get('configurations'), list) else [],
        vuln_status=cve.get('vulnStatus'), references=cve.get('references', []))


class KEVCache:
    """Retain the last successful catalogue; stale negatives never imply absence."""

    def __init__(self, cache_path: Path | None = None):
        self.cache_path = cache_path or scan_config(CONFIG).db_path.parent / 'kev_cache.json'
        self._by_cve = {}
        self.loaded = False
        self.source = scan_config(CONFIG).kev_url
        self.fetched_at = None
        self.freshness = 'UNKNOWN'
        self.note = ''
        self.catalog_version = None

    def _accept(self, envelope):
        data = envelope.get('data')
        if not isinstance(data, dict) or not isinstance(data.get('vulnerabilities'), list):
            raise ValueError('Invalid KEV catalogue')
        rows = data['vulnerabilities']
        if data.get('count') != len(rows):
            raise ValueError('KEV entry count does not match catalogue')
        if any(not isinstance(v, dict) or not re.fullmatch(r'CVE-\d{4}-\d{4,}', str(v.get('cveID', ''))) for v in rows):
            raise ValueError('Invalid KEV entries')
        self._by_cve = {v['cveID'].upper(): v for v in rows}
        self.loaded, self.fetched_at = True, envelope.get('fetched_at')
        self.catalog_version = data.get('catalogVersion')

    def load(self, refresh=False):
        ttl = scan_config(CONFIG).kev_cache_ttl
        if self.loaded and not refresh and cache.fresh({'fetched_at': self.fetched_at}, ttl):
            self.freshness = 'FRESH_CACHE'
            return True
        if not self.loaded and self.cache_path.is_file():
            try:
                old = json.loads(self.cache_path.read_text(encoding='utf-8'))
                envelope = old if old.get('source') == self.source and 'data' in old else (
                    {'data': old, 'fetched_at': None} if 'vulnerabilities' in old else None)
                if envelope:
                    self._accept(envelope)
            except (OSError, ValueError, TypeError, AttributeError):
                self.note = 'Stored KEV catalogue is invalid'
        if self.loaded and not refresh and cache.fresh({'fetched_at': self.fetched_at}, ttl):
            self.freshness = 'FRESH_CACHE'
            return True
        try:
            response = requests.get(self.source, timeout=30, headers={'User-Agent': scan_config(CONFIG).user_agent})
            response.raise_for_status()
            envelope = dict(data=response.json(), source=self.source, fetched_at=utcnow())
            self._accept(envelope)
            self.freshness, self.note = 'LIVE', ''
            try:
                self.cache_path.parent.mkdir(parents=True, exist_ok=True)
                import uuid
                temp = self.cache_path.with_name(self.cache_path.name + '.' + uuid.uuid4().hex + '.tmp')
                try:
                    temp.write_text(json.dumps(envelope), encoding='utf-8')
                    temp.replace(self.cache_path)
                finally:
                    temp.unlink(missing_ok=True)
            except OSError:
                self.note = 'KEV fetched; disk cache write failed'
            return True
        except (requests.RequestException, ValueError, TypeError, AttributeError):
            self.note = 'KEV refresh failed'
            self.freshness = 'STALE_CACHE' if self.loaded else 'UNKNOWN'
            return self.loaded

    def lookup(self, cve_id):
        return self._by_cve.get(cve_id.upper())

    def is_kev(self, cve_id):
        return cve_id.upper() in self._by_cve

    @property
    def count(self):
        return len(self._by_cve)


class NVDClient:
    def __init__(self, api_key=None):
        self.api_key = scan_config(CONFIG).nvd_api_key if api_key is None else api_key
        self.min_interval = 30.0 / (50 if self.api_key else 5) + .05
        self._cache = {}
        self.rate_limited, self.note = False, ''
        self.source = scan_config(CONFIG).nvd_base_url
        self._retry_until = 0.0

    @property
    def viable(self):
        return bool(self.api_key)

    def _throttle(self, cancelled=lambda: False, deadline=float('inf')):
        bucket = (self.source, bool(self.api_key))
        with _RATE_LOCK:
            delay = self.min_interval - (time.monotonic() - _RATE_LAST.get(bucket, 0))
            while delay > 0:
                if cancelled() or time.monotonic() + delay >= deadline:
                    return False
                time.sleep(min(delay, .1))
                delay = self.min_interval - (time.monotonic() - _RATE_LAST.get(bucket, 0))
            if cancelled() or time.monotonic() >= deadline:
                return False
            _RATE_LAST[bucket] = time.monotonic()
        return True

    def query(self, cpe, *, use_cache=True, cancelled=lambda: False, deadline=float('inf')):
        requested = utcnow()
        old = self._cache.get(cpe)
        if use_cache and old is None:
            try:
                old = cache.read('NVD', self.source, cpe)
            except Exception:
                old = None
        ttl = scan_config(CONFIG).nvd_cache_ttl
        if use_cache and old and old.get('state') == 'SUCCESS' and cache.fresh(old, ttl):
            return dict(old, state='CACHE_HIT', freshness='FRESH_CACHE', requested_at=requested)
        metadata = dict(provider='NVD', source=self.source, query_key=cpe, requested_at=requested,
                        fetched_at=None, provider_timestamp=None, data_version=None, freshness='UNKNOWN',
                        state='NOT_ASSESSED', records=[], pages=0, total_results=None, complete=False, error=None)
        if not self.viable:
            metadata['error'] = 'NVD live lookup not assessed: no NVD_API_KEY configured'
            if old:
                return dict(metadata, records=old.get('records', []), fetched_at=old.get('fetched_at'),
                            freshness='STALE_CACHE', state='STALE_CACHE', upstream_state='NOT_ASSESSED')
            return metadata
        metadata['freshness'] = 'LIVE'
        records, start, total = {}, 0, None
        page_size = max(1, min(2000, scan_config(CONFIG).nvd_page_size))
        max_pages = max(1, min(50, scan_config(CONFIG).nvd_max_pages))
        headers = {'User-Agent': scan_config(CONFIG).user_agent}
        if self.api_key:
            headers['apiKey'] = self.api_key
        for _ in range(max_pages):
            if not self._throttle(cancelled, deadline):
                metadata.update(state='CANCELLED', error='NVD lookup cancelled or deadline exceeded')
                break
            if time.monotonic() < self._retry_until:
                metadata.update(state='RATE_LIMIT', error='NVD provider cooldown active')
                break
            try:
                response = None
                parameter = 'virtualMatchString' if cpe.split(':')[5] == '*' else 'cpeName'
                response = requests.get(self.source, params={parameter: cpe, 'startIndex': start, 'resultsPerPage': page_size},
                                        headers=headers, timeout=max(.001, min(30, deadline - time.monotonic())))
                if response.status_code in {403, 429}:
                    state = 'RATE_LIMIT' if response.status_code == 429 else 'HTTP_ERROR'
                    metadata.update(state=state, error=f'NVD HTTP {response.status_code}', retry_after=response.headers.get('Retry-After') if hasattr(response, 'headers') else None)
                    self.rate_limited = response.status_code == 429
                    if self.rate_limited:
                        try:
                            delay = max(30, min(300, int(metadata.get('retry_after') or 30)))
                        except (ValueError, TypeError):
                            delay = 30
                        self._retry_until = time.monotonic() + delay
                    break
                response.raise_for_status()
                data = response.json()
                if not isinstance(data, dict):
                    raise ValueError('unexpected JSON payload')
                rows = data.get('vulnerabilities')
                if not isinstance(rows, list):
                    raise ValueError('unexpected vulnerabilities list')
                offset, per_page, count = (data.get('startIndex'), data.get('resultsPerPage'), data.get('totalResults'))
                if any(isinstance(v, bool) or not isinstance(v, int) or v < 0 for v in (offset, per_page, count)) or offset != start or len(rows) > page_size or start + len(rows) > count or (rows and per_page < len(rows)):
                    raise ValueError('invalid pagination metadata')
                if total is not None and total != count:
                    raise ValueError('provider result count changed during pagination')
                total = count
                malformed = False
                for row in rows:
                    parsed = parse_record(row.get('cve'), cpe) if isinstance(row, dict) else None
                    if parsed:
                        records[parsed['cve_id']] = parsed
                    else:
                        malformed = True
                metadata.update(pages=metadata['pages'] + 1, total_results=total,
                                provider_timestamp=data.get('timestamp'), data_version=data.get('version'), fetched_at=utcnow())
                if malformed:
                    metadata.update(state='INVALID_RESPONSE', error='Invalid CVE entries; retained valid rows only')
                    break
                if start + len(rows) >= total:
                    metadata.update(state='SUCCESS', complete=True)
                    break
                if not rows or per_page == 0:
                    raise ValueError('pagination made no progress')
                start += len(rows)
            except requests.Timeout:
                metadata.update(state='TIMEOUT', error='NVD request timed out')
                break
            except requests.RequestException:
                metadata.update(state='HTTP_ERROR', error=f'NVD HTTP {response.status_code}' if response is not None else 'NVD provider request failed')
                break
            except (ValueError, TypeError, AttributeError, IndexError):
                metadata.update(state='INVALID_RESPONSE', error='NVD returned unexpected JSON payload, unexpected vulnerabilities list or invalid pagination/record metadata')
                break
        else:
            metadata.update(state='PARTIAL', error='NVD pagination safety limit reached')
        metadata['records'] = list(records.values())
        if metadata['state'] == 'SUCCESS':
            self._cache[cpe] = metadata.copy()
            if use_cache:
                try:
                    cache.write('NVD', self.source, cpe, metadata)
                except Exception:
                    metadata['cache_write_error'] = True
        else:
            self.note = metadata['error'] or 'NVD query incomplete'
            if old and old.get('state') == 'SUCCESS':
                combined = {r['cve_id']: r for r in old.get('records', [])}
                combined.update(records)
                metadata.update(upstream_state=metadata['state'], state='STALE_CACHE', freshness='STALE_CACHE',
                                fetched_at=old.get('fetched_at'), records=list(combined.values()))
        return metadata

    def lookup_cpe(self, cpe):
        """Compatibility list API; production uses query() to retain failure states."""
        return self.query(cpe, use_cache=False)['records']
