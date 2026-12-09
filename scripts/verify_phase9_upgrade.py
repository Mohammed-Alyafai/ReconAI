"""Upgrade a verified backup copy; never migrate the source database."""

import argparse
import hashlib
import json
import shutil
import sqlite3
import sys
import uuid
from contextlib import closing
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from reconai.core import database, migrations  # noqa: E402
from reconai.core.backup import backup_database  # noqa: E402


def snapshot(path):
    with closing(sqlite3.connect(path)) as conn:
        tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
        return {table: ([r[1] for r in conn.execute(f'PRAGMA table_info("{table}")')],
                        conn.execute(f'SELECT * FROM "{table}" ORDER BY rowid').fetchall()) for table in tables}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, default=Path('data/reconai.db'))
    args = parser.parse_args()
    source_digest = hashlib.sha256(args.source.read_bytes()).hexdigest()
    tag = uuid.uuid4().hex[:12]
    backup = Path('backups') / f'phase9-before-upgrade-{tag}.sqlite3'
    drill = Path('.test-tmp') / f'phase9-upgrade-drill-{tag}.sqlite3'
    backup.parent.mkdir(exist_ok=True)
    drill.parent.mkdir(exist_ok=True)
    backup_database(args.source, backup)
    original = snapshot(backup)
    shutil.copy2(backup, drill)
    database.init_db(drill)
    database.init_db(drill)
    with closing(sqlite3.connect(drill)) as conn:
        for table, (columns, rows) in original.items():
            selected = ','.join(f'"{c}"' for c in columns)
            upgraded = conn.execute(f'SELECT {selected} FROM "{table}" ORDER BY rowid').fetchall()
            if table == 'schema_migrations':
                assert upgraded[:len(rows)] == rows, table
            else:
                assert upgraded == rows, table
        assert conn.execute('PRAGMA integrity_check').fetchall() == [('ok',)]
        assert conn.execute('PRAGMA foreign_key_check').fetchall() == []
        versions = [r[0] for r in conn.execute('SELECT version FROM schema_migrations ORDER BY version')]
        assert versions == [v for v, _ in migrations.MIGRATIONS]
        for column in ('security_score', 'graph_provenance', 'remediation_provenance'):
            if column not in original['scans'][0]:
                assert conn.execute(f'SELECT count(*) FROM scans WHERE {column} IS NOT NULL').fetchone()[0] == 0
        if 'ai_analysis_versions' not in original:
            assert conn.execute('SELECT scan_id,payload,created_at,source,provider,model FROM ai_analysis_versions WHERE revision=1 ORDER BY scan_id').fetchall() == conn.execute('SELECT scan_id,payload,created_at,source,provider,model FROM analysis_outcomes ORDER BY scan_id').fetchall()
        counts = {table: conn.execute(f'SELECT count(*) FROM "{table}"').fetchone()[0] for table in (
            'footprint_targets', 'footprint_assets', 'footprint_memberships', 'footprint_observations',
            'footprint_relationships', 'footprint_evidence', 'footprint_events', 'exposure_services', 'vulnerability_intelligence', 'intelligence_assessments', 'intelligence_cache')}
    assert hashlib.sha256(args.source.read_bytes()).hexdigest() == source_digest, 'Source database bytes changed during verification'
    report = {'status': 'PASS', 'source_modified': False, 'source_sha256': source_digest, 'backup': str(backup.resolve()),
              'upgraded_copy': str(drill.resolve()), 'schema_versions': versions,
              'preserved_rows': {table: len(rows) for table, (_, rows) in original.items()},
              'inventory_rows': counts, 'integrity_check': 'ok', 'foreign_key_check': [], 'repeat_initialization': 'PASS'}
    Path('docs/PHASE9_UPGRADE_DRILL.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()


