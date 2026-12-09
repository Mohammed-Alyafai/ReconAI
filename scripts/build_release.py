"""Create an allowlisted source release; never package local data or credentials."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from reconai.version import __version__  # noqa: E402

ROOT_FILES = ('README.md', '.env.example', '.gitignore', 'requirements.txt', 'requirements-dev.txt',
              'package.json', 'package-lock.json', 'pytest.ini', 'OVERVIEW.md', 'PRODUCT_READINESS_PLAN.md')
TREES = ('reconai', 'web', 'frontend', 'docs', 'tests', 'lab', 'deploy', '.github')
SUFFIXES = {'.py', '.md', '.json', '.yaml', '.yml', '.html', '.css', '.js', '.mjs', '.txt', '.example'}
FONT_FILES = {
    'web/static/fonts/ibm-plex/' + name for name in (
        'IBMPlexSans-Regular.woff2', 'IBMPlexSans-SemiBold.woff2',
        'IBMPlexSans-Bold.woff2', 'IBMPlexMono-Regular.woff2',
    )
}
SCRIPTS = ('build-frontend.mjs', 'create_demo.py', 'build_release.py', 'verify_phase13_release.py',
           'inspect_operations.py', 'qualify_phase20.py', 'build_review_phase21.py',
           'landing-renderer/hero.js', 'landing-renderer/package.json',
           'landing-renderer/package-lock.json')


def files(root=ROOT):
    selected = [root / name for name in ROOT_FILES if (root / name).is_file()]
    selected += [root / 'scripts' / name for name in SCRIPTS if (root / 'scripts' / name).is_file()]
    for directory in TREES:
        selected.extend(p for p in (root / directory).rglob('*')
                        if p.is_file() and (p.suffix in SUFFIXES or p.relative_to(root).as_posix() in FONT_FILES)
                        and not any(part in {'__pycache__', '.cache', 'node_modules', 'test-artifacts'} for part in p.relative_to(root).parts))
    for path in selected:
        if path.is_symlink() or not path.resolve().is_relative_to(root.resolve()):
            raise ValueError('Release cannot include symbolic links or outside files')
    return sorted(set(selected))


def build(destination, root=ROOT):
    entries = files(root)
    destination = Path(destination)
    if destination.exists():
        raise FileExistsError('Release destination already exists')
    destination.parent.mkdir(parents=True, exist_ok=True)
    manifest = {str(p.relative_to(root)).replace('\\', '/'): hashlib.sha256(p.read_bytes()).hexdigest() for p in entries}
    # Fixed ordering and timestamps; compressed bytes may vary with zlib version.
    with zipfile.ZipFile(destination, 'x', compression=zipfile.ZIP_DEFLATED) as archive:
        for path in entries:
            name = path.relative_to(root).as_posix()
            item = zipfile.ZipInfo('ReconAI-' + __version__ + '/' + name, date_time=(2026, 10, 13, 0, 0, 0))
            item.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(item, path.read_bytes())
        archive.writestr('ReconAI-' + __version__ + '/RELEASE_MANIFEST.json', json.dumps({'version': __version__, 'sha256': manifest}, indent=2))
    return {'file': str(destination.resolve()), 'version': __version__, 'files': len(entries),
            'bytes': destination.stat().st_size, 'sha256': hashlib.sha256(destination.read_bytes()).hexdigest()}


def build_with_metadata(destination, root=ROOT, *, release_type='source release', base_release=None):
    """Keep integrity metadata outside the archive and refuse all overwrites."""
    destination = Path(destination)
    checksum = destination.with_suffix(destination.suffix + '.sha256')
    metadata = destination.with_name(destination.stem + '-release.json')
    if any(path.exists() for path in (destination, checksum, metadata)):
        raise FileExistsError('Release archive or metadata already exists')
    result = build(destination, root)
    result.update(archive=destination.name, built_at=datetime.now(timezone.utc).isoformat(),
                  release_type=release_type, base_release=base_release)
    with checksum.open('x', encoding='utf-8', newline='\n') as stream:
        stream.write(f"{result['sha256']}  {destination.name}\n")
    with metadata.open('x', encoding='utf-8', newline='\n') as stream:
        json.dump(result, stream, indent=2)
        stream.write('\n')
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--release-type', default='source release')
    parser.add_argument('--base-release')
    args = parser.parse_args(argv)
    print(json.dumps(build_with_metadata(args.output, release_type=args.release_type, base_release=args.base_release), indent=2))


if __name__ == '__main__':
    main()
