"""Isolated same-host installation acceptance; never uses the operator database."""
from pathlib import Path
import hashlib
import importlib.util
import json
import os
import subprocess
import sys
import zipfile

ROOT = Path('D:/ReconAI')
OUT = Path(__file__).parent / 'phase14-1-evidence'
STAGE = OUT / 'clean-install'
STAGE.mkdir(exist_ok=False)
spec = importlib.util.spec_from_file_location('builder', ROOT / 'scripts/build_release.py')
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)
archive = OUT / 'ReconAI-phase14-baseline.zip'
metadata = builder.build_with_metadata(archive, release_type='Phase 14 validation candidate; not published', base_release='1.0.1')
with zipfile.ZipFile(archive) as package:
    package.extractall(STAGE)
APP = STAGE / 'ReconAI-1.0.1'
PYTHON = STAGE / 'venv/Scripts/python.exe'
results = {'scope': 'Fresh extraction and fresh production-only virtual environment on the existing Windows host; not a separate clean machine.', 'archive': metadata, 'checks': []}

def run(name, cmd, cwd=APP):
    print('Starting ' + name, flush=True)
    with (OUT / (name + '.log')).open('w', encoding='utf-8') as log:
        result = subprocess.run(cmd, cwd=cwd, stdout=log, stderr=subprocess.STDOUT)
    results['checks'].append({'name': name, 'exit_code': result.returncode})
    (OUT / 'installation-results.json').write_text(json.dumps(results, indent=2) + '\n', encoding='utf-8')
    if result.returncode:
        raise RuntimeError(name + ' failed; inspect retained log')
    print(name + ' passed', flush=True)

run('create-venv', [sys.executable, '-m', 'venv', str(STAGE / 'venv')])
run('install-production', [str(PYTHON), '-m', 'pip', 'install', '-r', 'requirements.txt'])
run('pip-check', [str(PYTHON), '-m', 'pip', 'check'])
run('installed-packages', [str(PYTHON), '-m', 'pip', 'freeze'])
print('Clean environment installed: ' + str(APP), flush=True)
