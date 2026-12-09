"""Run from the extracted candidate's fresh production virtual environment."""
from pathlib import Path
import hashlib
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import time

import requests

APP = Path.cwd()
OUT = APP.parents[1]
sys.path.insert(0, str(APP))
from scripts.create_demo import create
from reconai.core.backup import backup_database
from reconai.core import database

db = OUT / 'installation-synthetic.sqlite3'
ids = create(db)
before = database.get_scan(ids[-1], db)
password = secrets.token_urlsafe(30)
env = dict(os.environ, PYTHONPATH=str(APP), RECON_DB_PATH=str(db), RECON_HOST='127.0.0.1', RECON_AUTH_MODE='password', RECON_SESSION_SECRET=secrets.token_urlsafe(48), AI_PROVIDER='ollama', AI_MODEL='')
for key in ('RECON_PUBLIC_URL', 'RECON_TRUSTED_PROXY', 'RECON_DEBUG', 'FLASK_DEBUG'):
    env.pop(key, None)
helper = OUT / 'bounded-install-server.py'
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
result = {'scope': 'Synthetic data, loopback HTTP, fresh production-only environment. Bounded Waitress run-loop hook permits controlled graceful shutdown, as in the startup regression test.', 'checks': []}
subprocess.run([sys.executable, '-m', 'web.serve', '--check'], env=env, check=True)
for n in (1, 2):
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    env['RECON_PORT'] = str(port)
    stop = OUT / f'install-stop-{n}'
    url = f'http://127.0.0.1:{port}'
    with (OUT / f'install-server-{n}.log').open('wb') as log:
        process = subprocess.Popen([sys.executable, str(helper), str(stop)], env=env, stdout=log, stderr=subprocess.STDOUT, creationflags=subprocess.CREATE_NO_WINDOW)
        try:
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                assert process.poll() is None, 'Early server exit'
                try:
                    if requests.get(url + '/health/ready', timeout=1).status_code == 200:
                        break
                except (requests.ConnectionError, requests.Timeout):
                    time.sleep(.1)
            else:
                raise AssertionError('Readiness timeout')
            assert requests.get(url + '/api/scans', timeout=3).status_code == 401
            session = requests.Session()
            html = session.get(url + '/login', timeout=3).text
            csrf = re.search(r'name="csrf_token"\s+value="([^"]+)"', html).group(1)
            response = session.post(url + ('/auth/setup' if n == 1 else '/auth/login'), data={'username': 'phase14-admin', 'password': password, 'csrf_token': csrf}, timeout=10)
            assert response.status_code == 200, response.status_code
            assert session.get(url + '/api/auth/me', timeout=3).json()['user']['role'] == 'admin'
            saved = session.get(url + f'/api/scan/{ids[-1]}', timeout=5)
            assert saved.status_code == 200
            assert saved.json()['scoring_provenance'] == before['scoring_provenance']
            for path in ('/', '/static/css/workspace.css', '/static/js/investigation.js', '/static/vendor/graphs.js'):
                assert session.get(url + path, timeout=10).status_code == 200
            for kind in ('executive', 'technical'):
                pdf = session.get(url + f'/api/scan/{ids[-1]}/report?type={kind}', timeout=20)
                assert pdf.status_code == 200 and pdf.content.startswith(b'%PDF-')
            result['checks'].append({'run': n, 'database': 'fresh synthetic' if n == 1 else 'restored synthetic', 'ready_auth_saved_assessment_assets_reports': 'PASS'})
            stop.touch()
            assert process.wait(timeout=15) == 0
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=5)
    if n == 1:
        original_hash = hashlib.sha256(db.read_bytes()).hexdigest()
        restored = backup_database(db, OUT / 'installation-restored.sqlite3')
        database.init_db(restored)
        database.init_db(restored)
        assert database.get_scan(ids[-1], restored) == before
        assert hashlib.sha256(db.read_bytes()).hexdigest() == original_hash
        env['RECON_DB_PATH'] = str(restored)
result['status'] = 'PASS'
result['saved_snapshot_preserved'] = True
(OUT / 'smoke-results.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
print(json.dumps(result, indent=2))
