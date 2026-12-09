"""Real Waitress startup, clean return, restart and proxy-header boundaries."""

from contextlib import closing
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import sys
import time

import requests

from scripts.create_demo import create


def test_waitress_start_stop_restart_and_restored_database(tmp_path):
    root = Path(__file__).resolve().parents[1]
    database = tmp_path / 'demo.sqlite3'
    create(database)
    # Restore to a separate copy using the real backup API.
    from reconai.core.backup import backup_database
    restored = backup_database(database, tmp_path / 'restored.sqlite3')
    with socket.socket() as reservation:
        reservation.bind(('127.0.0.1', 0))
        port = reservation.getsockname()[1]
    helper = tmp_path / 'bounded_server.py'
    helper.write_text('''import sys
from pathlib import Path
import waitress.server
from web.serve import main
stop = Path(sys.argv[1])
original = waitress.server.create_server
def create(*args, **kwargs):
    server = original(*args, **kwargs)
    def run():
        while not stop.exists():
            server.asyncore.loop(timeout=.05, count=1, map=server._map)
    server.run = run
    return server
waitress.server.create_server = create
raise SystemExit(main([]))
''', encoding='utf-8')
    env = dict(os.environ, PYTHONPATH=str(root), RECON_DB_PATH=str(restored), RECON_PORT=str(port), RECON_HOST='127.0.0.1', RECON_AUTH_MODE='password', AI_PROVIDER='ollama', AI_MODEL='', RECON_SESSION_SECRET='isolated-release-test-secret-1234567890')
    for key in ('RECON_PUBLIC_URL', 'RECON_TRUSTED_PROXY', 'RECON_DEBUG', 'FLASK_DEBUG'):
        env.pop(key, None)
    for number in (1, 2):
        stop = tmp_path / f'stop-{number}'
        with (tmp_path / f'server-{number}.log').open('wb') as logs:
            process = subprocess.Popen([sys.executable, str(helper), str(stop)], cwd=root, env=env,
                                       stdout=logs, stderr=subprocess.STDOUT,
                                       creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0)
            try:
                deadline = time.monotonic() + 15
                while time.monotonic() < deadline:
                    assert process.poll() is None, 'Server exited before readiness'
                    try:
                        response = requests.get(f'http://127.0.0.1:{port}/health/ready', timeout=1)
                        if response.status_code == 200:
                            break
                    except (requests.ConnectionError, requests.Timeout):
                        time.sleep(.05)
                else:
                    raise AssertionError('Startup did not become ready')
                url = f'http://127.0.0.1:{port}'
                response = requests.get(url + '/api/scans', timeout=2)
                assert response.status_code == 401
                response = requests.get(url + '/health/live', headers={'X-Forwarded-Host': 'attacker.test', 'X-Forwarded-Proto': 'https'}, timeout=2)
                assert response.status_code == 200 and 'Strict-Transport-Security' not in response.headers
                assert requests.get(url + '/health/live', headers={'Host': 'attacker.test'}, timeout=2).status_code == 400
                stop.touch()
                assert process.wait(timeout=15) == 0
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait(timeout=5)
        with socket.socket() as released:
            released.bind(('127.0.0.1', port))
        with closing(sqlite3.connect(restored)) as conn:
            assert conn.execute('PRAGMA integrity_check').fetchall() == [('ok',)]
            assert conn.execute('SELECT count(*) FROM scans').fetchone()[0] == 2
