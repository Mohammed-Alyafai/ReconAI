"""Offline Phase 20 capacity/recovery experiment; writes only a NEW output directory.

Synthetic workloads measure local persistence/read/report costs, not scanner accuracy,
network throughput, real-user latency, or model generation. No external requests.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import ctypes
from datetime import datetime, timedelta, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import sqlite3
import statistics
import sys
import threading
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def distribution(samples):
    values = sorted(samples)
    return {'samples': len(values), 'p50_ms': round(statistics.median(values), 3),
            'p95_ms': round(values[math.ceil(.95 * len(values))-1], 3),
            'max_ms': round(values[-1], 3), 'raw_ms': [round(v, 3) for v in samples]}


def memory():
    if os.name != 'nt':
        return {'measurement': 'unavailable on this platform'}
    from ctypes import wintypes
    class Counters(ctypes.Structure):
        _fields_ = [('cb', wintypes.DWORD), ('PageFaultCount', wintypes.DWORD)] + [
            (name, ctypes.c_size_t) for name in ('PeakWorkingSetSize', 'WorkingSetSize',
            'QuotaPeakPagedPoolUsage', 'QuotaPagedPoolUsage', 'QuotaPeakNonPagedPoolUsage',
            'QuotaNonPagedPoolUsage', 'PagefileUsage', 'PeakPagefileUsage')]
    counters = Counters()
    counters.cb = ctypes.sizeof(counters)
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    psapi = ctypes.WinDLL('psapi', use_last_error=True)
    psapi.GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(Counters), wintypes.DWORD]
    if not psapi.GetProcessMemoryInfo(kernel.GetCurrentProcess(), ctypes.byref(counters), counters.cb):
        raise ctypes.WinError(ctypes.get_last_error())
    return {'working_set_bytes': counters.WorkingSetSize, 'process_lifetime_peak_bytes': counters.PeakWorkingSetSize}


def measure(fn, repeats):
    times = []
    result = None
    for _ in range(repeats):
        started = time.perf_counter()
        result = fn()
        times.append((time.perf_counter()-started)*1000)
    return distribution(times), result


def fixture(size, sequence):
    from scripts.create_demo import assessment
    from reconai.core import analyzer
    from reconai.core.models import ScanResult
    # Merge independent copies, then run the real analyzer and frozen save pipeline.
    result = ScanResult(domain='capacity.example.test',
        started_at=(datetime(2026, 1, 1, tzinfo=timezone.utc)+timedelta(minutes=sequence)).isoformat(),
        errors=['SYNTHETIC CAPACITY FIXTURE; no collection or live intelligence.'],
        completeness={'hosts': {}}, intelligence_completeness='COMPLETE')
    for n in range(size):
        part = assessment()
        host = f'h{n}.capacity.example.test'
        for collection in ('assets', 'services', 'technologies', 'cves'):
            for record in getattr(part, collection):
                record.hostname = host
        for port in part.ports:
            port.host = host
        # Give each copied endpoint its own observation identity.
        from reconai.core.models import ServiceObservation
        part.services = [ServiceObservation(**{k:v for k,v in service.model_dump().items()
                         if k != 'observation_id'}) for service in part.services]
        part.cves[0].service_observation_id = part.services[0].observation_id
        for collection in ('assets', 'ports', 'services', 'technologies', 'cves'):
            getattr(result, collection).extend(getattr(part, collection))
        result.completeness['hosts'][host] = {'ports': 'COMPLETED', 'technology': 'COMPLETED', 'tls': 'UNKNOWN'}
    result.findings = analyzer.build_findings(result)
    return result


def run(output, sizes, repeats):
    output = output.resolve()
    if not output.is_relative_to(ROOT):
        raise ValueError('Output must be inside the ReconAI project')
    output.mkdir(parents=True, exist_ok=False)
    db = output/'capacity.sqlite3'
    os.environ['RECON_DB_PATH'] = str(db)
    from reconai.core import database, history_store, ai_tasks
    from reconai.core.jobs import JobManager
    from reconai.core.backup import backup_database
    from reconai.reports.snapshot import capture, Options
    from reconai.reports.pdf import render
    from reconai.ai import graph as attack_graph
    database.init_db(db)
    budgets = {'read_p95_ms': 2000, 'pdf_p95_ms': 10000, 'finalize_max_ms': 10000,
               'heartbeat_max_ms': 10000, 'restore_ms': 60000, 'process_peak_bytes': 2*1024**3}
    report = {'schema': 1, 'provenance': 'synthetic offline experiment; not a production SLA',
              'started_utc': datetime.now(timezone.utc).isoformat(),
              'host': {'platform': platform.platform(), 'python': platform.python_version(),
                       'processor': platform.processor(), 'logical_cpus': os.cpu_count()},
              'budgets': budgets, 'budget_status': 'engineering targets selected before run; not operator-agreed RTO/SLA',
              'workloads': []}
    (output/'protocol.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
    original = database.get_conn
    occupancy = []
    @contextmanager
    def timed_connection(path=None):
        stamp = []
        with original(path) as conn:
            def trace(sql):
                if sql.upper().startswith('BEGIN IMMEDIATE') and not stamp:
                    stamp.append(time.perf_counter())
            conn.set_trace_callback(trace)
            try:
                yield conn
            finally:
                conn.set_trace_callback(None)
        if stamp:
            occupancy.append((time.perf_counter()-stamp[0])*1000)
    database.get_conn = timed_connection
    sequence = 0
    try:
        for size in sizes:
            print(f'Starting {size}-asset synthetic workload', flush=True)
            manager = JobManager(db)
            job = manager.create_job('heartbeat.example.test')
            claim = manager.claim('phase20-probe', job_id=job)
            assert manager.start(job, claim['claim_token'])
            stop = threading.Event()
            ready = threading.Event()
            heartbeats, heartbeat_errors = [], []
            def renew():
                while not stop.is_set():
                    started = time.perf_counter()
                    try:
                        if not manager.renew(job, claim['claim_token']):
                            heartbeat_errors.append('lease renewal refused')
                    except Exception as error:
                        heartbeat_errors.append(type(error).__name__)
                    heartbeats.append((time.perf_counter()-started)*1000)
                    ready.set()
                    stop.wait(.05)
            worker = threading.Thread(target=renew, daemon=True)
            worker.start()
            ready.wait(5)
            save_times, ids = [], []
            occupancy.clear()
            try:
                for _ in range(3):
                    sequence += 1
                    result = fixture(size, sequence)
                    started = time.perf_counter()
                    ids.append(database.save_scan(result, 'SYNTHETIC CAPACITY', db_path=db))
                    save_times.append((time.perf_counter()-started)*1000)
            finally:
                stop.set()
                worker.join(35)
            if worker.is_alive():
                raise RuntimeError('Heartbeat probe did not stop')
            writer_intervals = list(occupancy)
            scan = database.get_scan(ids[-1], db)
            item = {'assets': size, 'findings': len(scan['findings']),
                    'graph_nodes': len(scan['graph_provenance']['graph']['nodes']),
                    'graph_edges': len(scan['graph_provenance']['graph']['edges']),
                    'saved_json_bytes': len(json.dumps(scan).encode()),
                    'finalize': distribution(save_times),
                    'begin_to_commit_upper_bound': distribution(writer_intervals),
                    'heartbeat': distribution(heartbeats), 'heartbeat_errors': heartbeat_errors}
            item['read'], _ = measure(lambda: database.get_scan(ids[-1], db), repeats)
            item['graph_projection'], _ = measure(lambda: attack_graph.build_graph(database.dict_to_result(database.get_scan(ids[-1], db))), repeats)
            item['comparison'], _ = measure(lambda: history_store.compare(ids[-2], ids[-1], db), repeats)
            def parallel_reads():
                with ThreadPoolExecutor(max_workers=4) as pool:
                    return list(pool.map(lambda _: database.get_scan(ids[-1], db), range(4)))
            item['four_reader_batch'], _ = measure(parallel_reads, repeats)
            for kind in ('executive', 'technical'):
                started = time.perf_counter()
                try:
                    item[kind+'_pdf'], pdf = measure(lambda: render(capture(ids[-1], Options(report_type=kind), db_path=db)), 3)
                    (output/f'{size}-{kind}.pdf').write_bytes(pdf)
                    item[kind+'_pdf'].update(bytes=len(pdf), status='rendered')
                except ValueError as error:
                    if '120-page rendering bound' not in str(error):
                        raise
                    item[kind+'_pdf'] = {'status': 'refused_page_bound', 'message': str(error),
                        'elapsed_ms': round((time.perf_counter()-started)*1000, 3)}
            item['memory'] = memory()
            item['budget_pass'] = (item['read']['p95_ms'] <= budgets['read_p95_ms']
                and item['finalize']['max_ms'] <= budgets['finalize_max_ms']
                and item['heartbeat']['max_ms'] <= budgets['heartbeat_max_ms'] and not heartbeat_errors
                and all(item[k+'_pdf'].get('p95_ms', float('inf')) <= budgets['pdf_p95_ms'] for k in ('executive','technical'))
                and item['memory'].get('process_lifetime_peak_bytes', 0) <= budgets['process_peak_bytes'])
            report['workloads'].append(item)
            (output/'results.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
            print(f'{size} assets: finalize max {max(save_times):.0f}ms, heartbeat max {max(heartbeats):.0f}ms, budget={item["budget_pass"]}', flush=True)
        for _ in range(200):
            sequence += 1
            latest = database.save_scan(fixture(1, sequence), db_path=db)
        report['long_history'], timeline = measure(lambda: history_store.timeline(latest, db, limit=50), repeats)
        report['history_assessments'] = 200 + 3*len(sizes)
        report['timeline_returned'] = len(timeline['entries'])
        report['timeline_next_offset'] = timeline['next_offset']
        # Saturate durable admission only. Never generate or contact a model.
        scans = database.list_scans(limit=9, db_path=db)
        for scan in scans[:8]:
            ai_tasks.submit(scan['id'])
        try:
            ai_tasks.submit(scans[8]['id'])
        except ValueError:
            report['ai_ninth_receipt_rejected'] = True
        else:
            raise AssertionError('AI admission exceeded eight')
        before = database.get_scan(latest, db)
        report['backup'], _ = measure(lambda: backup_database(db, output/'snapshot.sqlite3'), 1)
        started = time.perf_counter()
        restored = output/'restored.sqlite3'
        backup_database(output/'snapshot.sqlite3', restored)
        database.init_db(restored)
        with sqlite3.connect(restored) as conn:
            assert conn.execute('PRAGMA integrity_check').fetchall() == [('ok',)]
            assert conn.execute('PRAGMA foreign_key_check').fetchall() == []
            report['restored_assessments'] = conn.execute('SELECT count(*) FROM scans').fetchone()[0]
            report['restored_job_events'] = conn.execute('SELECT count(*) FROM job_events').fetchone()[0]
        assert database.get_scan(latest, restored) == before
        report['restore_ms'] = round((time.perf_counter()-started)*1000, 3)
        report['restore_budget_pass'] = report['restore_ms'] <= budgets['restore_ms']
        report['recovery_scope'] = 'Online snapshot -> new database -> integrity/FK check -> exact latest saved assessment equality; excludes service/TLS restart and later writes.'
        report['database_bytes'] = db.stat().st_size
        report['snapshot_bytes'] = (output/'snapshot.sqlite3').stat().st_size
        report['memory'] = memory()
        report['source_sha256'] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
        (output/'results.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
        print('Capacity and recovery report saved.', flush=True)
    finally:
        database.get_conn = original
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--sizes', type=int, nargs='+', default=[10, 25, 50])
    parser.add_argument('--repeats', type=int, default=20)
    args = parser.parse_args()
    if not 1 <= args.repeats <= 100 or any(not 1 <= n <= 500 for n in args.sizes):
        parser.error('Use 1-100 repeats and 1-500 assets')
    run(args.output, args.sizes, args.repeats)
