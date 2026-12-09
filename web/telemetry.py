"""HTTP diagnostics with bounded labels and no request bodies or query strings."""

from __future__ import annotations

import json
import logging
import threading
import time
import uuid
from collections import Counter
from datetime import datetime, timezone

from flask import g, has_request_context, request
from werkzeug.exceptions import HTTPException
from reconai.core.logging import redact


class JsonLogFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "timestamp": datetime.fromtimestamp(record.created, timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "event": getattr(record, "event", "application"),
            "message": record.getMessage(),
        }
        for field in ("request_id", "method", "endpoint", "status", "duration_ms"):
            if hasattr(record, field):
                payload[field] = getattr(record, field)
        if "request_id" not in payload and has_request_context():
            payload["request_id"] = getattr(g, "request_id", None)
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps({key: redact(value) if isinstance(value, str) else value
                           for key, value in payload.items()}, ensure_ascii=True)


class RequestMetrics:
    """Process-local counters; never presented as cluster-wide telemetry."""

    def __init__(self):
        self._lock = threading.Lock()
        self._counts = Counter()
        self._duration_ms = 0.0

    def record(self, method: str, endpoint: str, status: int, duration_ms: float) -> None:
        # Endpoint names come from registered routes, not attacker-provided URLs.
        method = method if method in {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"} else "OTHER"
        with self._lock:
            self._counts[(method, endpoint, f"{status // 100}xx")] += 1
            self._duration_ms += max(0, duration_ms)

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "scope": "process",
                "requests": sum(self._counts.values()),
                "total_duration_ms": round(self._duration_ms, 3),
                "series": [{"method": method, "endpoint": endpoint, "status_class": status, "count": count}
                           for (method, endpoint, status), count in sorted(self._counts.items())],
            }


def install_http_diagnostics(app) -> None:
    """Install once per app without changing successful API response shapes."""
    if "request_metrics" in app.extensions:
        return
    metrics = app.extensions["request_metrics"] = RequestMetrics()
    app.logger.setLevel(logging.INFO)
    for handler in app.logger.handlers:
        handler.setFormatter(JsonLogFormatter())

    @app.before_request
    def begin_request():
        # Generate locally: client-supplied IDs cannot inject or impersonate logs.
        g.request_id = uuid.uuid4().hex
        g.request_started = time.perf_counter()

    @app.after_request
    def finish_request(response):
        request_id = getattr(g, "request_id", uuid.uuid4().hex)
        response.headers["X-Request-ID"] = request_id
        if request.path.startswith("/api/"):
            finished = time.perf_counter()
            duration = max(0, (finished - getattr(g, "request_started", finished)) * 1000)
            endpoint = request.endpoint or "unmatched"
            metrics.record(request.method, endpoint, response.status_code, duration)
            app.logger.log(logging.ERROR if response.status_code >= 500 else logging.INFO,
                           "HTTP request completed", extra={
                               "event": "http_request", "request_id": request_id,
                               "method": request.method, "endpoint": endpoint,
                               "status": response.status_code, "duration_ms": round(duration, 3),
                           })
            # Assessment data and errors should not be cached by shared proxies.
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    @app.errorhandler(HTTPException)
    def http_error(error):
        response = error.get_response()
        if request.path.startswith("/api/"):
            messages = {400: "Invalid request.", 404: "API endpoint not found.",
                        405: "HTTP method not allowed.", 413: "Request exceeds the 64 KiB body limit."}
            response.set_data(json.dumps({"error": messages.get(error.code, error.name)}))
            response.content_type = "application/json"
        return response
