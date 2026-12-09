"""Supported single-process Waitress entry point; no serving on import."""

from dataclasses import dataclass
import argparse
import ipaddress
import logging
import os
import signal
from urllib.parse import urlsplit

from reconai.core.config import CONFIG, _env_bool, _env_int
from reconai.version import __version__

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class Settings:
    host: str
    port: int
    threads: int
    public_url: str
    trusted_proxy: str | None

    @classmethod
    def load(cls):
        CONFIG.validate()
        host = os.environ.get("RECON_HOST", "127.0.0.1").strip()
        try:
            address = ipaddress.ip_address(host)
        except ValueError as error:
            raise ValueError("RECON_HOST must be a literal bind IP") from error
        port, threads = _env_int("RECON_PORT", 5000), _env_int("RECON_WSGI_THREADS", 4)
        if not 1 <= port <= 65535 or not 1 <= threads <= 16:
            raise ValueError("RECON_PORT must be 1–65535 and RECON_WSGI_THREADS 1–16")
        if _env_bool("FLASK_DEBUG") or _env_bool("RECON_DEBUG"):
            raise ValueError("Debug mode is not supported by the release server")
        public_url = os.environ.get("RECON_PUBLIC_URL", "").strip().rstrip("/")
        proxy = os.environ.get("RECON_TRUSTED_PROXY", "").strip() or None
        if proxy:
            try:
                ipaddress.ip_address(proxy)
            except ValueError as error:
                raise ValueError("RECON_TRUSTED_PROXY must be one exact IP, never a wildcard") from error
        if public_url:
            try:
                parsed = urlsplit(public_url)
                valid = parsed.scheme == "https" and parsed.hostname and not (parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment) and parsed.port != 0
            except ValueError:
                valid = False
            if not valid:
                raise ValueError("RECON_PUBLIC_URL must be an HTTPS origin without a path or credentials")
            if len(os.environ.get("RECON_SESSION_SECRET", "").strip()) < 32:
                raise ValueError("HTTPS deployment requires RECON_SESSION_SECRET of at least 32 random characters")
            if not proxy:
                raise ValueError("HTTPS termination requires one explicit RECON_TRUSTED_PROXY")
        elif proxy or not address.is_loopback:
            raise ValueError("Proxy or external binding requires HTTPS RECON_PUBLIC_URL and a stable session secret")
        return cls(host, port, threads, public_url, proxy)

    def waitress_arguments(self):
        arguments = dict(host=self.host, port=self.port, threads=self.threads,
                         connection_limit=100, channel_timeout=60, max_request_body_size=65536,
                         max_request_header_size=16384, expose_tracebacks=False,
                         clear_untrusted_proxy_headers=True, ident="ReconAI")
        if self.trusted_proxy:
            arguments.update(trusted_proxy=self.trusted_proxy, trusted_proxy_count=1,
                             trusted_proxy_headers={"x-forwarded-for", "x-forwarded-proto", "x-forwarded-host", "x-forwarded-port"})
        return arguments

    def configure(self, application):
        application.config.update(DEBUG=False, TESTING=False, TEMPLATES_AUTO_RELOAD=False)
        if self.public_url:
            hostname = urlsplit(self.public_url).hostname
            application.config.update(SESSION_COOKIE_SECURE=True,
                                      TRUSTED_HOSTS=[hostname, "127.0.0.1", "localhost", "::1"])
        # Forwarded headers are validated by Waitress against the exact peer IP.
        # Do not stack ProxyFix here, which could trust attacker headers twice.


def main(argv=None):
    parser = argparse.ArgumentParser(description="ReconAI single-process release server")
    parser.add_argument("--version", action="version", version=f"ReconAI {__version__}")
    parser.add_argument("--check", action="store_true", help="validate configuration without opening or migrating a database")
    parser.add_argument("--init-only", action="store_true", help="initialize/migrate configured database, then exit without workers")
    args = parser.parse_args(argv)
    try:
        settings = Settings.load()
    except ValueError as error:
        parser.exit(2, f"Configuration error: {error}\n")
    if args.check:
        print(f"ReconAI {__version__}: configuration valid; database not opened")
        return 0
    from waitress.server import create_server
    from web.app import app, initialize_application, stop_worker
    from reconai.core.logging import configure_logging
    configure_logging()
    settings.configure(app)
    server = None
    previous = {}

    def stop(_signum, _frame):
        raise KeyboardInterrupt

    try:
        # Bind before queue admission: a port conflict must not start scans.
        if not args.init_only:
            server = create_server(app, **settings.waitress_arguments())
        initialize_application(with_worker=not args.init_only)
        if args.init_only:
            logger.info("Database initialization complete", extra={"event": "startup_initialized"})
            return 0
        for sig in (signal.SIGINT, signal.SIGTERM):
            previous[sig] = signal.signal(sig, stop)
        logger.info("ReconAI %s ready on %s:%s", __version__, settings.host, settings.port,
                    extra={"event": "startup_ready"})
        server.run()
    except KeyboardInterrupt:
        logger.info("Shutdown requested", extra={"event": "shutdown"})
    except Exception:
        logger.exception("Application startup/serving failed")
        return 1
    finally:
        if server:
            server.close()
            server.task_dispatcher.shutdown(timeout=5)
        stop_worker()
        for sig, handler in previous.items():
            signal.signal(sig, handler)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
