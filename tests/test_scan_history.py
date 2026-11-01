"""Scan history must be deterministic when timestamps have second precision."""

import pytest

from reconai.core import database
from reconai.core.models import ScanResult


@pytest.mark.parametrize("domain", [None, "example.test"])
def test_same_second_scans_are_newest_first_with_stable_pagination(tmp_path, domain):
    path = tmp_path / "history.sqlite3"
    database.init_db(path)
    ids = [database.save_scan(ScanResult(
        domain="example.test", started_at="2026-10-10T10:00:00Z",
    ), db_path=path) for _ in range(3)]

    rows = database.list_scans(domain=domain, db_path=path)
    assert [row["id"] for row in rows] == ids[::-1]
    page = database.list_scans(domain=domain, limit=1, offset=1, db_path=path)
    assert [row["id"] for row in page] == [ids[1]]
