"""The synthetic ministry demo pair is built by the real engine and is clearly labelled."""
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load():
    spec = importlib.util.spec_from_file_location("make_ministry_demo", ROOT / "scripts" / "make_ministry_demo.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_demo_pair_is_fictional_labelled_and_shows_improvement(tmp_path):
    from reconai.core import database
    demo = load()
    before, after = demo.scans()
    database.init_db(tmp_path / "demo.db")
    for scan in (before, after):
        sid = database.save_scan(scan, demo.TAG, db_path=tmp_path / "demo.db")  # builds the graph and paths
        assert database.get_scan(sid, tmp_path / "demo.db")["authorization"].startswith("SYNTHETIC DEMO DATA")
    for scan in (before, after):
        assert scan.domain == "mtt-demo.gov.example" and scan.domain.endswith(".example")
        assert all(f.description.startswith("SYNTHETIC DEMO DATA") for f in scan.findings)
    # The engine, not the script, decides findings and paths; the fixes must reduce both.
    assert len(after.findings) < len(before.findings)
    assert len(after.graph_provenance["paths"]) < len(before.graph_provenance["paths"])
    assert any(c.is_kev for c in before.cves) and not after.cves
