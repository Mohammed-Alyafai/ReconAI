from pathlib import Path
from contextlib import closing
import hashlib
import json
import sqlite3
import sys
import zipfile

ROOT = Path('D:/ReconAI')
OUT = Path(__file__).parent / 'phase14-1-evidence'
sys.path.insert(0, str(ROOT))
from reconai.core import database
from reconai.core.backup import backup_database
from reconai.core.migrations import MIGRATIONS, migrate
from scripts.verify_phase13_release import verify

legacy = OUT / 'legacy-phase8.sqlite3'
assert not legacy.exists()
payload = '{"analysis":{"executive_summary":"synthetic upgrade fixture","risk":17},"provider":"ollama"}'
with database._connect(legacy) as conn:
    migrate(conn, MIGRATIONS[:8])
    conn.execute("INSERT INTO scans(domain,started_at) VALUES('upgrade.example.test','2026-01-01')")
    conn.execute("INSERT INTO analysis_outcomes(scan_id,source,provider,model,payload,created_at) VALUES(1,'llm','ollama','fixture',?,'2026-01-02')", (payload,))
before = hashlib.sha256(legacy.read_bytes()).hexdigest()
upgraded = backup_database(legacy, OUT / 'upgraded-copy.sqlite3')
database.init_db(upgraded)
database.init_db(upgraded)
with database.get_conn(upgraded) as conn:
    assert conn.execute('SELECT payload FROM ai_analysis_versions WHERE scan_id=1 AND revision=1').fetchone()[0] == payload
    assert [r[0] for r in conn.execute('SELECT version FROM schema_migrations ORDER BY version')] == [v for v, _ in MIGRATIONS]
    assert conn.execute('PRAGMA integrity_check').fetchone()[0] == 'ok'
    assert not conn.execute('PRAGMA foreign_key_check').fetchall()
assert before == hashlib.sha256(legacy.read_bytes()).hexdigest()
result = verify(OUT / 'installation-synthetic.sqlite3', OUT / 'recovery-drill')
result['legacy_upgrade'] = {'status': 'PASS', 'source_sha256': before, 'source_modified': False, 'from_schema': 8, 'to_schema': 9, 'saved_ai_payload_preserved': True}
manifest = json.loads((OUT / 'source-manifest.json').read_text())['files']
with zipfile.ZipFile(OUT / 'ReconAI-phase14-baseline.zip') as archive:
    saved = json.loads(archive.read('ReconAI-1.0.1/RELEASE_MANIFEST.json'))['sha256']
    assert all(manifest.get(p) == digest for p, digest in saved.items())
    assert all(hashlib.sha256(archive.read('ReconAI-1.0.1/' + p)).hexdigest() == digest for p, digest in saved.items())
result['archive_matches_tested_source'] = True
result['archive_entries'] = len(saved)
(OUT / 'recovery-results.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
print(json.dumps(result, indent=2))
