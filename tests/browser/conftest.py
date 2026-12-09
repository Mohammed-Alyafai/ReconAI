"""Real dashboard/server contracts with isolated persistence and no public scans."""

import asyncio
import errno
import importlib
import os
import secrets
import socket
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest
from playwright.sync_api import sync_playwright
from werkzeug.serving import make_server

from reconai.ai import analysis, llm
from reconai.core import analyzer, config, database, jobs, orchestrator
from reconai.core.models import Asset, CVEMatch, PortFinding, ScanResult, Technology

web = importlib.import_module("web.app")
ROOT = Path(__file__).resolve().parents[2]


def browser_server(application):
    """CROSS-PHASE DEPENDENCY FIX: reserve a dynamic port before Chromium starts.

    Windows can allocate a Chromium-blocked port (observed: 6669) for port=0.
    This only allocates the listener; it never retries a browser test.
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        for _ in range(128):
            port = 49152 + secrets.randbelow(16384)
            try:
                listener.bind(("127.0.0.1", port))
                break
            except OSError as error:
                if error.errno not in {errno.EACCES, errno.EADDRINUSE, 10013, 10048} and getattr(
                    error, "winerror", None
                ) not in {10013, 10048}:
                    raise
        else:
            raise RuntimeError("No available dynamic browser fixture port")
        listener.listen()
        return make_server(
            "127.0.0.1", port, application, threaded=True, fd=listener.fileno()
        )


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    setattr(item, "rep_" + outcome.get_result().when, outcome.get_result())


@pytest.fixture(scope="session")
def browser():
    os.environ.setdefault(
        "PLAYWRIGHT_BROWSERS_PATH", str(ROOT / ".cache" / "ms-playwright")
    )
    with sync_playwright() as driver:
        instance = driver.chromium.launch(args=["--enable-unsafe-swiftshader"])
        yield instance
        instance.close()


@pytest.fixture
def live_app(tmp_path, monkeypatch):
    db_path = tmp_path / "browser.sqlite3"
    original_get_conn = database.get_conn

    def isolated_conn(_path=None):
        return original_get_conn(db_path)

    monkeypatch.setattr(database, "get_conn", isolated_conn)
    monkeypatch.setattr(jobs, "get_conn", isolated_conn)
    database.init_db(db_path)
    manager = jobs.JobManager(db_path)
    monkeypatch.setattr(jobs, "manager", manager)
    monkeypatch.setattr(config, "authorisation_error", lambda *_args, **_kwargs: None)
    monkeypatch.setattr(web, "_ai_cache", {})
    web.build_cached_graph.cache_clear()

    old = ScanResult(domain="example.test", assets=[Asset(hostname="api.example.test")])
    database.save_scan(old, db_path=db_path)
    scan = ScanResult(
        domain="example.test",
        assets=[
            Asset(hostname="api.example.test", ip_addresses=["203.0.113.1"]),
            Asset(hostname="db.example.test", ip_addresses=["203.0.113.1"]),
        ],
        ports=[
            PortFinding(host="api.example.test", port=6379, ip="8.8.8.8"),
            PortFinding(host="api.example.test", port=3306),
            PortFinding(host="db.example.test", port=5432),
        ],
        technologies=[
            Technology(
                hostname="api.example.test",
                name="exposed-dotenv",
                confidence=95,
                evidence='<img src=x onerror="window.__evidenceInjected=true">',
            )
        ],
        cves=[
            CVEMatch(
                cve_id="CVE-2024-1234",
                hostname="api.example.test",
                cvss_score=9.8,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            )
        ],
    )
    scan.findings = analyzer.build_findings(scan)
    scan_id = database.save_scan(scan, db_path=db_path)

    class OfflineProvider:
        name = "test-offline"
        model = "none"

        def available(self):
            return False, "Model intentionally offline in browser test"

    real_generate = analysis.generate_analysis
    monkeypatch.setattr(
        analysis,
        "generate_analysis",
        lambda result: real_generate(result, provider=OfflineProvider()),
    )
    monkeypatch.setattr(
        llm,
        "provider_status",
        lambda: {
            "provider": "ollama",
            "usable": False,
            "reason": "Model intentionally offline in browser test",
        },
    )
    release = threading.Event()

    async def controlled_scan(domain, *, is_cancelled, **_kwargs):
        while not release.is_set() and not is_cancelled():
            await asyncio.sleep(0.01)
        execution = _kwargs["execution_context"]
        result = ScanResult(
            domain=domain,
            status="PARTIAL" if is_cancelled() else "COMPLETED",
            execution_id=execution["execution_id"],
        )
        result.scan_id = database.save_scan(
            result,
            db_path=db_path,
            job_id=execution["job_id"],
            claim_token=execution["claim_token"],
        )
        return result

    monkeypatch.setattr(orchestrator, "scan_and_save", controlled_scan)
    server = browser_server(web.app)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield SimpleNamespace(
            url=f"http://127.0.0.1:{server.port}",
            scan_id=scan_id,
            manager=manager,
            release=release,
        )
    finally:
        release.set()
        web.stop_worker()
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()
        web.build_cached_graph.cache_clear()


@pytest.fixture
def page(browser, live_app, request):
    context = browser.new_context(
        viewport={"width": 1440, "height": 1000}, reduced_motion="reduce"
    )
    context.tracing.start(screenshots=True, snapshots=True, sources=True)
    external_requests = []

    def local_only(route):
        if route.request.url.startswith(live_app.url + "/"):
            route.continue_()
        else:
            external_requests.append(route.request.url)
            route.abort()

    context.route("**/*", local_only)
    instance = context.new_page()
    errors = []
    instance.on("pageerror", lambda error: errors.append(str(error)))
    instance.set_default_timeout(10000)
    try:
        yield instance
    finally:
        failed = getattr(request.node, "rep_call", None)
        if failed and failed.failed:
            artifacts = ROOT / "test-artifacts" / "browser"
            artifacts.mkdir(parents=True, exist_ok=True)
            instance.screenshot(
                path=str(artifacts / f"{request.node.name}.png"), full_page=True
            )
            context.tracing.stop(path=str(artifacts / f"{request.node.name}.zip"))
        else:
            context.tracing.stop()
        context.close()
        if failed and failed.passed:
            assert not errors, f"Unhandled browser errors: {errors}"
            assert not external_requests, (
                f"Dashboard tried external network requests: {external_requests}"
            )
