"""The lazy SQLite pool is safe under simultaneous first requests."""

import time
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier, Lock

from reconai.core import database


def test_pool_is_initialized_once_when_threads_race(monkeypatch, tmp_path):
    constructed = []
    constructed_lock = Lock()

    class SlowPool:
        def __init__(self, path):
            with constructed_lock:
                constructed.append(path)
            # Release the GIL so concurrent callers exercise initialization.
            time.sleep(0.02)

    barrier = Barrier(8)
    monkeypatch.setattr(database, "_POOL", None)
    monkeypatch.setattr(database, "CONFIG", type("Config", (), {"db_path": tmp_path / "pool.db"})())
    monkeypatch.setattr(database, "ConnectionPool", SlowPool)

    def get_pool(_index):
        barrier.wait()
        return database._get_pool()

    with ThreadPoolExecutor(max_workers=8) as pool:
        pools = list(pool.map(get_pool, range(8)))

    assert len(constructed) == 1
    assert all(item is pools[0] for item in pools)
