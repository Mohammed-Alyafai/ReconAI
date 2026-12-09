"""Phase 20 cache pressure must preserve active work and durable AI results."""
import importlib

import pytest

from web.analysis_cache import AnalysisCache
from scripts.qualify_phase20 import distribution


def test_terminal_pressure_keeps_pending_and_latest_failure():
    cache = AnalysisCache(2)
    cache[1] = {'status': 'pending', 'task_id': 'active'}
    for scan in range(2, 102):
        cache[scan] = {'status': 'ready'}
    assert set(cache) == {1, 100, 101}
    cache[1] = {'status': 'failed', 'error': 'explicit retry required'}
    assert set(cache) == {1, 101}
    assert cache[1]['status'] == 'failed'


def test_refresh_does_not_evict_an_active_request():
    cache = AnalysisCache(1)
    cache[1] = {'status': 'ready'}
    cache[1] = {'status': 'pending'}
    cache[2] = {'status': 'ready'}
    assert cache[1]['status'] == 'pending'
    cache[1] = {'status': 'ready'}
    assert set(cache) == {1}


def test_evicted_attachment_is_read_from_storage_without_generation(monkeypatch):
    web = importlib.import_module('web.app')
    cache = AnalysisCache(1)
    cache[1] = {'status': 'ready', 'revision': 1}
    cache[2] = {'status': 'ready'}
    monkeypatch.setattr(web, '_ai_cache', cache)
    monkeypatch.setattr(web.database, 'get_scan', lambda _: {'id': 1})
    saved = {'status': 'ready', 'revision': 1, 'source': 'deterministic_fallback', 'scan_id': 1}
    monkeypatch.setattr(web.database, 'get_ai_outcome', lambda *_args, **_kwargs: saved)
    from reconai.core import ai_tasks
    monkeypatch.setattr(ai_tasks, 'latest', lambda _: None)
    def forbidden(*_args, **_kwargs):
        raise AssertionError('Cache eviction must never request generation')
    monkeypatch.setattr(ai_tasks, 'submit', forbidden)
    response = web.app.test_client().get('/api/scan/1/ai-analysis')
    assert response.status_code == 200
    assert response.get_json() == saved


@pytest.mark.parametrize('limit', [0, -1, True, 1.5])
def test_invalid_cache_limit(limit):
    with pytest.raises(ValueError):
        AnalysisCache(limit)


def test_capacity_percentiles_use_nearest_rank():
    summary = distribution(list(range(1, 21)))
    assert summary['p95_ms'] == 19
    assert summary['p50_ms'] == 10.5


def test_operator_inspection_is_read_only_and_contains_no_private_evidence(tmp_path):
    from reconai.core import database
    from scripts.inspect_operations import inspect_database
    from scripts.create_demo import assessment
    import sqlite3
    path = tmp_path/'ops.sqlite3'
    database.init_db(path)
    scan = database.save_scan(assessment(), authorization='private-authorization', db_path=path)
    before = database.get_scan(scan, path)
    with sqlite3.connect(path) as conn:
        version = conn.execute('PRAGMA user_version').fetchone()[0]
    result = inspect_database(path)
    assert result['counts']['scans'] == 1
    assert result['quick_check_ok'] and result['foreign_keys_ok']
    assert 'private-authorization' not in str(result)
    assert 'demo.example.test' not in str(result)
    assert database.get_scan(scan, path) == before
    with sqlite3.connect(path) as conn:
        assert conn.execute('PRAGMA user_version').fetchone()[0] == version
    with pytest.raises(FileNotFoundError):
        inspect_database(tmp_path/'missing.sqlite3')
    assert not (tmp_path/'missing.sqlite3').exists()


def test_real_waitress_restart_and_restored_database(tmp_path):
    """Exercise the real supported entry point on owned loopback processes only."""
    import json
    import os
    from pathlib import Path
    import socket
    import subprocess
    import sys
    import time
    from urllib.request import urlopen
    from urllib.error import URLError
    from reconai.core import database
    from reconai.core.backup import backup_database
    from scripts.create_demo import assessment
    root = Path(__file__).resolve().parents[1]
    source = tmp_path/'service.sqlite3'
    database.init_db(source)
    scan = database.save_scan(assessment(), db_path=source)
    original = database.get_scan(scan, source)
    results = []

    def boot(path, name):
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            port = sock.getsockname()[1]
        env = dict(os.environ, RECON_DB_PATH=str(path), RECON_HOST='127.0.0.1',
            RECON_PORT=str(port), RECON_PUBLIC_URL='', RECON_TRUSTED_PROXY='',
            RECON_SESSION_SECRET='isolated-phase20-service-test-secret',
            RECON_DEBUG='false', FLASK_DEBUG='false')
        started = time.perf_counter()
        with (tmp_path/(name+'.log')).open('w',encoding='utf-8') as log:
            process = subprocess.Popen([sys.executable, '-X', 'utf8', '-m', 'web.serve'],
                cwd=root, env=env, stdout=log, stderr=subprocess.STDOUT,
                creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
            try:
                deadline = time.monotonic()+30
                while True:
                    assert process.poll() is None, (tmp_path/(name+'.log')).read_text(encoding='utf-8')
                    try:
                        with urlopen(f'http://127.0.0.1:{port}/health/ready', timeout=2) as response:
                            assert json.load(response)['status'] == 'ready'
                        break
                    except (URLError, TimeoutError):
                        if time.monotonic() >= deadline:
                            raise AssertionError('Waitress readiness deadline exceeded')
                        time.sleep(.1)
                results.append({'stage': name, 'ready_ms': round((time.perf_counter()-started)*1000, 3)})
                assert database.get_scan(scan, path) == original
            finally:
                if process.poll() is None:
                    process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=10)
    boot(source, 'initial')
    boot(source, 'restart_after_forced_stop')
    snapshot = tmp_path/'backup.sqlite3'
    restored = tmp_path/'restored.sqlite3'
    backup_database(source, snapshot)
    backup_database(snapshot, restored)
    boot(restored, 'restored_copy')
    artifact = root/'test-artifacts/phase20/service-drill.json'
    artifact.write_text(json.dumps({'stages': results, 'saved_assessment_unchanged': True,
        'scope': 'Owned loopback Waitress processes, forced stops, one synthetic saved assessment; no active real scans, HTTPS or OS supervision.'}, indent=2),encoding='utf-8')


def test_operational_tools_are_in_distribution_allowlist():
    from pathlib import Path
    from scripts.build_release import files
    root = Path(__file__).resolve().parents[1]
    selected = {p.relative_to(root).as_posix() for p in files(root)}
    assert {'scripts/inspect_operations.py', 'scripts/qualify_phase20.py', 'web/analysis_cache.py'} <= selected
