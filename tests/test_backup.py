"""Backups must preserve WAL writes and never replace existing evidence."""

import sqlite3
import os

import pytest

from reconai.core.backup import backup_database


def test_online_backup_includes_wal_and_restores_independently(tmp_path):
    source = tmp_path / "active.sqlite3"
    snapshot = tmp_path / "snapshot.sqlite3"
    live = sqlite3.connect(source)
    try:
        live.execute("PRAGMA journal_mode=WAL")
        live.execute("CREATE TABLE evidence (id INTEGER PRIMARY KEY, fact TEXT)")
        live.execute("INSERT INTO evidence (fact) VALUES ('observed port')")
        live.commit()
        assert source.with_name(source.name + "-wal").exists()
        assert backup_database(source, snapshot) == snapshot
        live.execute("INSERT INTO evidence (fact) VALUES ('later observation')")
        live.commit()
        restored = tmp_path / "restored.sqlite3"
        backup_database(snapshot, restored)
        with sqlite3.connect(restored) as connection:
            assert connection.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
            assert connection.execute("SELECT fact FROM evidence").fetchall() == [("observed port",)]
    finally:
        live.close()
    assert not list(tmp_path.glob(".reconai-backup-*"))


def test_existing_destination_is_never_overwritten(tmp_path):
    source = tmp_path / "source.sqlite3"
    with sqlite3.connect(source) as connection:
        connection.execute("CREATE TABLE evidence (fact TEXT)")
    destination = tmp_path / "existing.sqlite3"
    destination.write_bytes(b"preserve these bytes")
    with pytest.raises(FileExistsError):
        backup_database(source, destination)
    assert destination.read_bytes() == b"preserve these bytes"


@pytest.mark.parametrize("missing", [True, False])
def test_invalid_source_does_not_publish_backup(tmp_path, missing):
    source = tmp_path / "invalid.sqlite3"
    if not missing:
        source.write_bytes(b"this is not a database")
    destination = tmp_path / "backup.sqlite3"
    with pytest.raises((FileNotFoundError, sqlite3.DatabaseError)):
        backup_database(source, destination)
    assert not destination.exists()
    assert not list(tmp_path.glob(".reconai-backup-*"))


def test_destination_race_preserves_other_writers_file(tmp_path, monkeypatch):
    source = tmp_path / "source.sqlite3"
    with sqlite3.connect(source) as connection:
        connection.execute("CREATE TABLE evidence (fact TEXT)")
    destination = tmp_path / "backup.sqlite3"

    def raced_link(_source, target):
        target.write_bytes(b"another backup")
        raise FileExistsError("destination appeared")

    monkeypatch.setattr("reconai.core.backup.os.link", raced_link)
    with pytest.raises(FileExistsError):
        backup_database(source, destination)
    assert destination.read_bytes() == b"another backup"
    assert not list(tmp_path.glob(".reconai-backup-*"))


def test_backup_deadline_cleans_unpublished_snapshot(tmp_path, monkeypatch):
    source = tmp_path / "source.sqlite3"
    with sqlite3.connect(source) as connection:
        connection.execute("CREATE TABLE evidence (fact TEXT)")
    clock = iter([0, 121])
    monkeypatch.setattr("reconai.core.backup.time.monotonic", lambda: next(clock))
    destination = tmp_path / "backup.sqlite3"
    with pytest.raises(TimeoutError, match="deadline"):
        backup_database(source, destination)
    assert not destination.exists()
    assert not list(tmp_path.glob(".reconai-backup-*"))


@pytest.mark.skipif(os.name != 'nt', reason='Windows rename refuses an existing destination')
def test_windows_backup_publishes_when_hardlinks_are_denied(tmp_path, monkeypatch):
    source, destination = tmp_path / 'source.db', tmp_path / 'backup.db'
    with sqlite3.connect(source) as connection:
        connection.execute('CREATE TABLE evidence(value TEXT)')
        connection.execute("INSERT INTO evidence VALUES('preserved')")
    def denied(*_args):
        raise PermissionError('hardlinks denied')
    monkeypatch.setattr('reconai.core.backup.os.link', denied)
    backup_database(source, destination)
    with sqlite3.connect(destination) as connection:
        assert connection.execute('SELECT value FROM evidence').fetchone()[0] == 'preserved'
