"""Build an explicitly unqualified source review archive with portable handoffs."""
import argparse
import hashlib
import html
import json
from pathlib import Path
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.build_release import files  # noqa: E402
from reconai.version import __version__  # noqa: E402


def build_review(destination, handoff_dir, root=ROOT):
    destination = Path(destination)
    if destination.exists():
        raise FileExistsError('Review archive already exists')
    payload = {p.relative_to(root).as_posix(): p.read_bytes() for p in files(root)}
    documents = []
    for path in sorted(Path(handoff_dir).glob('Phase *.md')):
        if path.is_symlink():
            raise ValueError('Handoff symlinks are not permitted')
        name = 'review-docs/'+path.stem+'.html'
        # Plain-text rendering deliberately keeps historical local paths as text,
        # not broken or unsafe active links. The guide supplies portable navigation.
        body = '<!doctype html><meta charset="utf-8"><title>'+html.escape(path.stem)+'</title><style>body{max-width:1000px;margin:48px auto;padding:24px;font:18px/1.6 system-ui;color:#173039;background:#f4f6f5}pre{white-space:pre-wrap;font:inherit}a{color:#096b57}</style><a href="../REVIEW_GUIDE.html">Review guide</a><pre>'+html.escape(path.read_text(encoding='utf-8-sig'))+'</pre>'
        payload[name] = body.encode()
        documents.append(name)
    status = {'build_kind':'UNQUALIFIED REVIEW BUILD','production_approved':False,
        'application_version':__version__, 'phase':21,
        'open_gates':['independent clean installation','human usability and two timed rehearsals',
            'live AI acceptance','larger-workload finalization and report capacity',
            'actual HTTPS, supervision, retention ownership and off-device restore'],
        'demo':'Synthetic offline data; no observed real-world remediation or accepted live AI is implied.'}
    payload['REVIEW_STATUS.json'] = (json.dumps(status,indent=2)+'\n').encode()
    links=''.join('<li><a href="'+html.escape(name,quote=True)+'">'+html.escape(Path(name).stem)+'</a></li>' for name in documents)
    payload['REVIEW_GUIDE.html'] = ('''<!doctype html><meta charset="utf-8"><title>ReconAI review build</title>
<style>body{max-width:980px;margin:48px auto;padding:24px;font:18px/1.65 system-ui;color:#173039;background:#f4f6f5}h1{font-size:42px}a{color:#096b57}pre{white-space:pre-wrap;background:#e6ece9;padding:20px}</style>
<h1>ReconAI - examiner review build</h1><p><strong>Not approved for production.</strong> App version 1.0.1 is retained; use this archive's SHA256 and REVIEW_MANIFEST.json to identify the actual source. Do not confuse it with the earlier 1.0.1 release.</p>
<h2>Install on a separate review copy</h2><p>Windows / Python 3.12 / local SQLite / one Waitress process. Use a new private virtual environment. No database, credentials or dependencies are packaged. Pinned dependencies need an approved package source.</p>
<pre>py -3.12 -m venv .venv
.venv\\Scripts\\python.exe -m pip install -r requirements.txt
.venv\\Scripts\\python.exe -m pip check
.venv\\Scripts\\python.exe -m web.serve --check
$env:RECON_DB_PATH = Join-Path (Get-Location) 'demo.sqlite3'
.venv\\Scripts\\python.exe scripts/create_demo.py --output $env:RECON_DB_PATH
.venv\\Scripts\\python.exe -m web.serve</pre>
<p>Open http://127.0.0.1:5000 and create your own administrator. Demo creation refuses an existing destination. The demo is synthetic and its AI attachment is labeled fallback. Never scan a target without authorization. Follow the operator runbook before shared deployment.</p>
<h2>What the package establishes</h2><p>Traceable saved evidence, conditional paths, independent modeled remediation, history, reports and team handoff. Unknown evidence is not clean; workflow completion is not verified remediation. Existing historical source documents are included for traceability and may contain local paths. Use the portable handoff index below as the current review entry point; those historical paths are displayed as plain text.</p>
<h2>Open acceptance gates</h2><p>Independent installation, human usability/rehearsals, live AI, larger capacity and production operations remain open. Review REVIEW_STATUS.json and the Phase 20/21 handoffs.</p><h2>Current handoffs</h2><ul>'''+links+'</ul>').encode()
    manifest = {name:hashlib.sha256(value).hexdigest() for name,value in sorted(payload.items())}
    payload['REVIEW_MANIFEST.json'] = (json.dumps({'status':status,'sha256':manifest},indent=2)+'\n').encode()
    destination.parent.mkdir(parents=True,exist_ok=True)
    with zipfile.ZipFile(destination,'x',compression=zipfile.ZIP_DEFLATED) as archive:
        for name,data in sorted(payload.items()):
            entry=zipfile.ZipInfo('ReconAI-review/'+name,date_time=(2026,10,21,0,0,0))
            entry.compress_type=zipfile.ZIP_DEFLATED
            archive.writestr(entry,data)
    return {'archive':destination.name,'sha256':hashlib.sha256(destination.read_bytes()).hexdigest(),'files':len(payload),**status}


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--handoff-dir',type=Path,required=True)
    args=parser.parse_args()
    print(json.dumps(build_review(args.output,args.handoff_dir),indent=2))
