"""Provider cache envelopes: only successful complete queries are reusable."""

import json
from datetime import datetime, timezone

from reconai.core import database


def fresh(envelope, ttl, now=None):
    if not isinstance(envelope, dict) or not isinstance(envelope.get('fetched_at'), str):
        return False
    try:
        fetched = datetime.fromisoformat(envelope['fetched_at'].replace('Z', '+00:00'))
        if fetched.tzinfo is None:
            return False
        age = (now or datetime.now(timezone.utc)).timestamp() - fetched.timestamp()
        return 0 <= age < max(0, ttl)
    except (KeyError, TypeError, ValueError, OverflowError):
        return False


def read(provider, source, key):
    with database.get_conn() as conn:
        row = conn.execute('SELECT payload FROM intelligence_cache WHERE provider=? AND source=? AND query_key=?',
                           (provider, source, key)).fetchone()
        return json.loads(row[0]) if row else None


def write(provider, source, key, envelope):
    with database.get_conn() as conn:
        conn.execute('INSERT INTO intelligence_cache VALUES (?,?,?,?) ON CONFLICT(provider,source,query_key) DO UPDATE SET payload=excluded.payload',
                     (provider, source, key, json.dumps(envelope)))
