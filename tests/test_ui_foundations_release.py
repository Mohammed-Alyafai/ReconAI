"""Locally hosted fonts must survive the source release allowlist."""
import hashlib
import json
from pathlib import Path

from scripts.build_release import FONT_FILES, files


def test_official_fonts_are_integral_and_packaged():
    root = Path(__file__).resolve().parents[1]
    selected = {p.relative_to(root).as_posix() for p in files(root)}
    assert FONT_FILES <= selected
    provenance = json.loads((root / "web/static/fonts/ibm-plex/PROVENANCE.json").read_text())
    for name, entry in provenance["files"].items():
        path = root / "web/static/fonts/ibm-plex" / name
        assert hashlib.sha256(path.read_bytes()).hexdigest() == entry["sha256"]
        assert path.relative_to(root).as_posix() in selected
    assert "SIL OPEN FONT LICENSE" in (root / "web/static/fonts/ibm-plex/LICENSE.txt").read_text(encoding="utf-8")


def test_font_allowlist_does_not_admit_unrelated_binary_files(tmp_path):
    for name in [*FONT_FILES, "web/static/private.woff2", "web/static/fonts/ibm-plex/private.db"]:
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"fixture")
    assert {p.relative_to(tmp_path).as_posix() for p in files(tmp_path)} == FONT_FILES
