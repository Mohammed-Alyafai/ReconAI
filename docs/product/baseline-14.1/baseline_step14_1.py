import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
from datetime import datetime, timezone

ROOT = Path('D:/ReconAI')
OUT = Path(__file__).parent / 'phase14-1-evidence'
OUT.mkdir(exist_ok=True)
spec = importlib.util.spec_from_file_location('release_builder', ROOT / 'scripts/build_release.py')
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)

def manifest():
    paths = set(builder.files(ROOT))
    paths.update(p for p in (ROOT / 'scripts').rglob('*') if p.is_file() and p.suffix in builder.SUFFIXES and '__pycache__' not in p.parts)
    return {p.relative_to(ROOT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(paths) if not p.relative_to(ROOT).as_posix().startswith('docs/product/baseline-14.1/')}

before = manifest()
identity = hashlib.sha256(json.dumps(before, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
(OUT / 'source-manifest.json').write_text(json.dumps({'identity_sha256': identity, 'algorithm': 'SHA256 of UTF-8 canonical JSON file map (sort_keys=True, separators comma/colon)', 'scope': 'Existing release allowlist plus all script source files; excludes generated baseline evidence, local data, secrets, dependencies and runtime artifacts.', 'files': before}, indent=2) + '\n', encoding='utf-8')
env = os.environ.copy()
env['PLAYWRIGHT_BROWSERS_PATH'] = str(ROOT / '.cache/ms-playwright')
commands = [
    ('backend', [sys.executable, '-m', 'pytest', 'tests', '--ignore=tests/browser', '-q', '--cov=reconai', '--cov=web', '--cov-report=term', '--cov-fail-under=70']),
    ('browser', [sys.executable, '-m', 'pytest', 'tests/browser', '-q']),
    ('lint', [sys.executable, '-m', 'ruff', 'check', '--isolated', '--select', 'E4,E7,E9,F', 'reconai', 'web']),
    ('javascript', ['cmd.exe', '/d', '/c', 'npm.cmd run check']),
]
results = {'started_utc': datetime.now(timezone.utc).isoformat(), 'source_identity': identity, 'python': sys.version, 'platform': platform.platform(), 'checks': []}
for name, command in commands:
    print('Starting ' + name, flush=True)
    with (OUT / (name + '.log')).open('w', encoding='utf-8') as log:
        result = subprocess.run(command, cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT)
    results['checks'].append({'name': name, 'command': command, 'exit_code': result.returncode})
    (OUT / 'results.json').write_text(json.dumps(results, indent=2), encoding='utf-8')
    print(name + ' exit=' + str(result.returncode), flush=True)
after = manifest()
results['changed_source_files'] = [p for p in sorted(set(before) | set(after)) if before.get(p) != after.get(p)]
results['finished_utc'] = datetime.now(timezone.utc).isoformat()
(OUT / 'results.json').write_text(json.dumps(results, indent=2) + '\n', encoding='utf-8')
print('Finished; source changes: ' + str(results['changed_source_files']), flush=True)
