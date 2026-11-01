"""Consistent SQLite snapshots, including committed data still in the WAL."""

from __future__ import annotations

import argparse
import os
import sqlite3
import tempfile
import time
from contextlib import closing
from pathlib import Path


def backup_database(source: Path, destination: Path) -> Path:
    """Publish an integrity-checked snapshot without overwriting any file.

    SQLite's online backup API provides a consistent snapshot while the app
    writes. A private temporary file is published only after validation;
    hard-link creation fails atomically if the destination already exists.
    """
    source = source.resolve(strict=True)
    destination = destination.absolute()
    if not source.is_file():
        raise ValueError("Source must be an existing SQLite file")
    if destination.exists() or destination.is_symlink():
        raise FileExistsError("Backup destination already exists")
    descriptor, temporary = tempfile.mkstemp(prefix=".reconai-backup-", suffix=".sqlite3",
                                           dir=destination.parent)
    os.close(descriptor)
    temporary_path = Path(temporary)
    try:
        deadline = time.monotonic() + 120

        def check_deadline(_status, _remaining, _total):
            if time.monotonic() > deadline:
                raise TimeoutError("Backup exceeded its 120-second deadline")

        with closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True, timeout=30)) as reader:
            with closing(sqlite3.connect(temporary_path, timeout=30)) as writer:
                reader.backup(writer, pages=256, sleep=0.1, progress=check_deadline)
                checks = writer.execute("PRAGMA integrity_check").fetchall()
                if checks != [("ok",)]:
                    raise sqlite3.DatabaseError("Snapshot failed SQLite integrity check")
        with temporary_path.open("r+b") as handle:
            os.fsync(handle.fileno())
        try:
            os.link(temporary_path, destination)
        except OSError:
            if os.name != "nt":
                raise
            # CROSS-PHASE DEPENDENCY FIX: Windows may deny hard-link creation
            # even within the same directory. Same-volume rename publishes the
            # already fsynced snapshot atomically and refuses an existing target.
            os.rename(temporary_path, destination)
        return destination
    finally:
        temporary_path.unlink(missing_ok=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="Create a verified SQLite backup without overwriting files")
    parser.add_argument("--source", type=Path, required=True, help="Existing ReconAI database")
    parser.add_argument("--output", type=Path, required=True, help="New backup file in an existing directory")
    args = parser.parse_args()
    try:
        output = backup_database(args.source, args.output)
    except (OSError, ValueError, sqlite3.Error) as error:
        parser.exit(1, f"Backup failed: {error}\n")
    print(f"Verified snapshot created: {output}")


if __name__ == "__main__":
    main()
