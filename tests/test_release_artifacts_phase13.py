"""Synthetic demo and release packaging must not overwrite or ship local data."""

import json
import zipfile

import pytest

from scripts.create_demo import create
from scripts.build_release import build, files
from scripts.build_release import build_with_metadata
from reconai.core import database
from reconai.core.history_store import compare


def test_synthetic_demo_is_offline_and_has_real_saved_contracts(tmp_path, monkeypatch):
    monkeypatch.setattr('requests.sessions.Session.request', lambda *_a, **_k: pytest.fail('demo must be offline'))
    path = tmp_path / 'demo.sqlite3'
    identifiers = create(path)
    assert identifiers == [1, 2]
    before, after = [database.get_scan(i, path) for i in identifiers]
    assert before['graph_provenance']['paths'] and after['remediation_provenance']['remediations']
    assert database.get_ai_outcome(2, path, revision=1)['source'] == 'fallback'
    assert 'SYNTHETIC DEMO DATA' in after['errors'][0]
    result = compare(1, 2, path)
    assert result['scores']['comparable']
    with pytest.raises(FileExistsError):
        create(path)


def test_archive_excludes_secrets_databases_artifacts_and_links(tmp_path):
    for name in ('README.md', '.env.example', '.env', 'data/live.db', 'backups/snapshot.sqlite3', 'tests/source.py', 'web/static/app.js', 'test-artifacts/evidence.json', '.codex/history.txt', 'docs/guide.md', 'web/static/unsafe.db'):
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text('synthetic', encoding='utf-8')
    result = build(tmp_path / 'release.zip', tmp_path)
    assert result['sha256'] and result['files'] == 5
    with zipfile.ZipFile(result['file']) as archive:
        names = archive.namelist()
        assert not any(name.endswith(('.db', '.sqlite3', '/.env')) or 'test-artifacts' in name or '.codex' in name for name in names)
        manifest = json.loads(archive.read(next(n for n in names if n.endswith('RELEASE_MANIFEST.json'))))
        assert len(manifest['sha256']) == 5
    with pytest.raises(FileExistsError):
        build(tmp_path / 'release.zip', tmp_path)


def test_release_file_selection_does_not_include_sensitive_extensions(tmp_path):
    (tmp_path / 'web').mkdir()
    (tmp_path / 'web' / '.env').write_text('private')
    (tmp_path / 'web' / 'key.pem').write_text('private')
    assert not files(tmp_path)


def test_patch_package_has_portable_checksum_timestamp_and_base(tmp_path):
    from datetime import datetime
    import hashlib

    (tmp_path / 'README.md').write_text('Synthetic release metadata fixture')
    archive = tmp_path / 'ReconAI-patch.zip'
    result = build_with_metadata(archive, tmp_path, release_type='UI polish / patch release', base_release='1.0.0')
    assert result['archive'] == archive.name
    assert result['base_release'] == '1.0.0'
    assert result['release_type'] == 'UI polish / patch release'
    assert datetime.fromisoformat(result['built_at']).utcoffset().total_seconds() == 0
    assert result['sha256'] == hashlib.sha256(archive.read_bytes()).hexdigest()
    assert archive.with_suffix('.zip.sha256').read_text().strip() == f"{result['sha256']}  {archive.name}"
    assert json.loads((tmp_path / 'ReconAI-patch-release.json').read_text()) == result
    before = archive.read_bytes()
    with pytest.raises(FileExistsError):
        build_with_metadata(archive, tmp_path)
    assert archive.read_bytes() == before


@pytest.mark.parametrize('existing', ['.zip.sha256', '-release.json'])
def test_patch_package_refuses_existing_metadata_before_build(tmp_path, existing):
    archive = tmp_path / 'release.zip'
    path = tmp_path / ('release' + existing)
    path.write_text('Frozen metadata')
    with pytest.raises(FileExistsError):
        build_with_metadata(archive, tmp_path)
    assert not archive.exists()
    assert path.read_text() == 'Frozen metadata'
