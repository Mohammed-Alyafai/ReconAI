"""Backup, restore, upgrade and saved-report acceptance on copies only."""

import argparse
from contextlib import closing
import hashlib
from io import BytesIO
import json
from pathlib import Path
import sqlite3
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from pypdf import PdfReader  # noqa: E402
from reconai.core import database  # noqa: E402
from reconai.core.backup import backup_database  # noqa: E402
from reconai.core.migrations import MIGRATIONS  # noqa: E402
from reconai.reports.snapshot import capture, Options, filename  # noqa: E402
from reconai.reports.pdf import render  # noqa: E402
from scripts.create_demo import create  # noqa: E402


def inventory(path):
    with closing(sqlite3.connect(path.as_uri() + '?mode=ro', uri=True)) as conn:
        tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
        return {table: ([r[1] for r in conn.execute(f'PRAGMA table_info("{table}")')],
                        conn.execute(f'SELECT * FROM "{table}" ORDER BY rowid').fetchall()) for table in tables}


def verify(source, directory):
    source = source.resolve(strict=True)
    directory.mkdir(parents=True, exist_ok=False)
    before = hashlib.sha256(source.read_bytes()).hexdigest()
    with closing(sqlite3.connect(source.as_uri() + '?mode=ro', uri=True)) as conn:
        assert conn.execute('PRAGMA integrity_check').fetchall() == [('ok',)]
        assert conn.execute('PRAGMA foreign_key_check').fetchall() == []
    started = time.perf_counter()
    backup = backup_database(source, directory / 'backup.sqlite3')
    original = inventory(backup)
    restored = backup_database(backup, directory / 'restored.sqlite3')
    assert inventory(restored) == original
    database.init_db(restored)
    database.init_db(restored)
    with database.get_conn(restored) as conn:
        for table, (columns, rows) in original.items():
            columns_sql = ','.join(f'"{c}"' for c in columns)
            retained = [tuple(r) for r in conn.execute(f'SELECT {columns_sql} FROM "{table}" ORDER BY rowid')]
            assert (retained[:len(rows)] if table == 'schema_migrations' else retained) == rows, table
        versions = [r[0] for r in conn.execute('SELECT version FROM schema_migrations ORDER BY version')]
        assert versions == [v for v, _ in MIGRATIONS]
        assert [tuple(r) for r in conn.execute('PRAGMA integrity_check')] == [('ok',)]
        assert conn.execute('PRAGMA foreign_key_check').fetchall() == []
    demo = directory / 'demo.sqlite3'
    ids = create(demo)
    source_snapshots = database.get_scan(ids[-1], demo)
    outputs = []
    for kind in ('executive', 'technical'):
        started_pdf = time.perf_counter()
        bundle = capture(ids[-1], Options(report_type=kind, include_ai=True, ai_revision=1, include_history=True, baseline_id=ids[0]), demo)
        pdf = render(bundle)
        reader = PdfReader(BytesIO(pdf))
        text = '\n'.join(page.extract_text() for page in reader.pages)
        assert pdf.startswith(b'%PDF-') and len(reader.pages) > 0
        assert kind.title() + ' Report' in text and 'demo.example.test' in text
        assert str(bundle['score']['security_score']) in text
        for row in source_snapshots['graph_provenance']['paths']:
            assert row['path_id'] in text
        assert source_snapshots['remediation_provenance']['remediations'][0]['remediation_id'] in text
        assert 'SYNTHETIC' in text and 'MODELED REMEDIATION EFFECT' in text
        output = directory / filename(bundle)
        output.write_bytes(pdf)
        outputs.append({'type': kind, 'file': output.name, 'pages': len(reader.pages), 'bytes': len(pdf),
                        'generation_ms': round((time.perf_counter() - started_pdf) * 1000, 2)})
    assert database.get_scan(ids[-1], demo) == source_snapshots
    assert hashlib.sha256(source.read_bytes()).hexdigest() == before
    return {'status': 'PASS', 'source_modified': False, 'source_sha256': before,
            'schema_versions': versions, 'integrity_check': 'ok', 'foreign_key_check': [],
            'preserved_rows': {table: len(rows) for table, (_, rows) in original.items()},
            'backup_restore_repeat_initialization': 'PASS', 'reports': outputs,
            'elapsed_seconds': round(time.perf_counter() - started, 3),
            'artifact_directory': str(directory.resolve()), 'scope': 'Source read-only; restore/upgrade and synthetic reporting on isolated copies. No network or cloud calls.'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--output', type=Path, default=Path('docs/PHASE13_RECOVERY_REVIEW.json'))
    args = parser.parse_args()
    result = verify(args.source, ROOT / '.test-tmp' / ('phase13-recovery-' + uuid.uuid4().hex[:10]))
    args.output.write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
