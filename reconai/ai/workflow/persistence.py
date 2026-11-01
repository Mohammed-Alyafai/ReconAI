"""Opt-in local durable execution. No background retries or autonomous tools.

A process lock owns each run; a token fences database writes. A committed
provider receipt permits replay. An ambiguous provider call requires a new,
explicit run instead of silently repeating a potentially paid request.
"""
import json
import os
import sqlite3
import uuid
from contextlib import contextmanager
from pathlib import Path

from reconai.ai import investigation
from reconai.ai.analysis import AnalysisOutcome, _projection
from reconai.ai.llm import Unavailable, resolve_provider
from reconai.ai.workflow import comparison, graph
from reconai.core import database
from reconai.core.models import ScanResult, utcnow

VERSION = "durable-ai-1"
REVIEW_VERSION = "durable-ai-2-saved-review"


class RecoveryBlocked(ValueError):
    pass


class JsonState:
    """Explicit data types only: no pickle, dynamic imports or object hooks."""
    def _encode(self, value):
        if isinstance(value, ScanResult):
            return ["assessment", value.model_dump(mode="json")]
        if isinstance(value, investigation.Result):
            return ["result", [value.context, value.rendered, value.provenance]]
        if value is None or type(value) in (str, int, float, bool):
            return ["scalar", value]
        if type(value) is dict and all(type(k) is str for k in value):
            return ["dict", {k: self._encode(v) for k, v in value.items()}]
        if type(value) in (list, tuple):
            return ["tuple" if type(value) is tuple else "list", [self._encode(v) for v in value]]
        raise TypeError("Unsupported checkpoint value")

    def _decode(self, value):
        kind, data = value
        if kind == "assessment":
            return ScanResult.model_validate(data)
        if kind == "result" and len(data) == 3 and all(type(v) is dict for v in data):
            return investigation.Result(*data)
        if kind == "scalar" and (data is None or type(data) in (str, int, float, bool)):
            return data
        if kind == "dict":
            return {k: self._decode(v) for k, v in data.items()}
        if kind in ("tuple", "list"):
            decoded = [self._decode(v) for v in data]
            return tuple(decoded) if kind == "tuple" else decoded
        raise ValueError("Unsupported checkpoint type")

    def dumps_typed(self, obj):
        return VERSION, json.dumps(self._encode(obj), allow_nan=False).encode("utf-8")

    def loads_typed(self, data):
        if data[0] != VERSION:
            raise ValueError("Unsupported checkpoint format")
        return self._decode(json.loads(data[1]))


def _enabled():
    if os.environ.get("AI_WORKFLOW", "legacy").strip().lower() != "langgraph":
        raise ValueError("Durable AI requires AI_WORKFLOW=langgraph")


def _path(db_path):
    with database.get_conn(db_path) as conn:
        path = conn.execute("PRAGMA database_list").fetchone()[2]
    if not path:
        raise ValueError("Durable AI requires a file-backed database")
    return Path(path).resolve()


def _id(run_id):
    if not isinstance(run_id, str) or uuid.UUID(run_id).hex != run_id:
        raise ValueError("Invalid run ID")
    return run_id


def get(run_id, db_path=None):
    with database.get_conn(db_path) as conn:
        row = conn.execute("SELECT * FROM ai_investigation_runs WHERE run_id=?", (_id(run_id),)).fetchone()
    if row is None:
        raise LookupError("AI run not found")
    return dict(row)


def status(run_id, db_path=None):
    row = get(run_id, db_path)
    return {k: row[k] for k in ("run_id", "scan_id", "baseline_id", "version", "status", "attachment_id",
                               "created_at", "updated_at", "provider_started")}


def _provider(provider):
    if provider is None:
        try:
            provider = resolve_provider()
        except Unavailable:
            pass  # Existing investigation owns availability/fallback behavior.
    from reconai.core.config import CONFIG
    identity = {"name": getattr(provider, "name", None), "model": getattr(provider, "model", None),
                "host": getattr(provider, "host", None), "base_url": getattr(provider, "base_url", None),
                "settings": {k: os.environ.get(k) for k in ("AI_PROVIDER", "AI_MODEL", "AI_FALLBACK_PROVIDER",
                                                           "OLLAMA_MODEL", "DEEPSEEK_MODEL")},
                "endpoints": [CONFIG.ollama_host, CONFIG.deepseek_base_url]}
    return provider, comparison.digest(identity)


def _inputs(scan_id, baseline_id, path):
    with database.read_snapshot(path):
        result = database.load_result(scan_id, path)
        if result is None:
            raise LookupError("Saved scan not found")
        evidence = result.model_dump(mode="json", exclude={"observations"})
        history = comparison.load(result, baseline_id, path) if baseline_id is not None else None
    return result, comparison.digest({"evidence": evidence, "history": history,
                                      "versions": investigation.VERSIONS})


def create(scan_id, *, baseline_id=None, provider=None, db_path=None, review_evidence=False):
    _enabled()
    comparison.positive_id(scan_id)
    if type(review_evidence) is not bool:
        raise ValueError("review_evidence must be a boolean")
    path = _path(db_path)
    _, input_digest = _inputs(scan_id, baseline_id, path)
    _, provider_digest = _provider(provider)
    run_id = uuid.uuid4().hex
    now = utcnow()
    with database.get_conn(path) as conn:
        conn.execute("""INSERT INTO ai_investigation_runs
            (run_id,scan_id,baseline_id,version,input_digest,provider_digest,status,created_at,updated_at)
            VALUES (?,?,?,?,?,?,'QUEUED',?,?)""",
                     (run_id, scan_id, baseline_id, REVIEW_VERSION if review_evidence else VERSION, input_digest, provider_digest, now, now))
    return run_id


@contextmanager
def run_lock(path, run_id):
    directory = path.parent / ".ai-run-locks"
    directory.mkdir(exist_ok=True)
    lock = (directory / (path.name + "." + _id(run_id) + ".lock")).open("a+b")
    locked = False
    try:
        lock.seek(0, 2)
        if lock.tell() == 0:
            lock.write(b"0")
            lock.flush()
        lock.seek(0)
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            locked = True
        except OSError as exc:
            raise RecoveryBlocked("AI run is owned by another process") from exc
        yield
    finally:
        if locked:
            lock.seek(0)
            if os.name == "nt":
                msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(lock.fileno(), fcntl.LOCK_UN)
        lock.close()


def _update(path, run_id, token, **values):
    allowed = {"status", "provider_started", "result_json", "outcome_json"}
    if not values.keys() <= allowed:
        raise ValueError("Invalid run update")
    values["updated_at"] = utcnow()
    with database.get_conn(path) as conn:
        changed = conn.execute("UPDATE ai_investigation_runs SET " + ",".join(k + "=?" for k in values)
                               + " WHERE run_id=? AND claim_token=? AND attachment_id IS NULL",
                               (*values.values(), run_id, token)).rowcount
        if changed != 1:
            raise RecoveryBlocked("AI run ownership has changed")


def execute(run_id, *, provider=None, db_path=None):
    """Explicitly run/resume one local run; return its one immutable attachment."""
    _enabled()
    path = _path(db_path)
    with run_lock(path, run_id):
        row = get(run_id, path)
        if row["attachment_id"]:
            return database.save_ai_outcome(row["scan_id"], {}, path, run_id=run_id)
        if row["version"] not in {VERSION, REVIEW_VERSION}:
            raise RecoveryBlocked("Workflow version changed; create a new run")
        result, digest = _inputs(row["scan_id"], row["baseline_id"], path)
        provider, provider_digest = _provider(provider)
        if digest != row["input_digest"] or provider_digest != row["provider_digest"]:
            raise RecoveryBlocked("Evidence or provider configuration changed; create a new run")
        token = uuid.uuid4().hex
        with database.get_conn(path) as conn:
            conn.execute("UPDATE ai_investigation_runs SET claim_token=?,status='RUNNING',updated_at=? WHERE run_id=?",
                         (token, utcnow(), run_id))
        try:
            if row["outcome_json"]:
                outcome = json.loads(row["outcome_json"])
            else:
                from langgraph.checkpoint.sqlite import SqliteSaver
                def gate(call):
                    current = get(run_id, path)
                    if current["result_json"]:
                        return JsonState().loads_typed((VERSION, current["result_json"].encode("utf-8")))
                    if current["provider_started"]:
                        raise RecoveryBlocked("Provider completion is uncertain. No request was repeated; explicitly create a new run.")
                    _update(path, run_id, token, provider_started=1)
                    generated = call()
                    _update(path, run_id, token, result_json=JsonState().dumps_typed(generated)[1].decode("utf-8"))
                    return generated
                conn = sqlite3.connect(path, check_same_thread=False, timeout=30)
                try:
                    saver = SqliteSaver(conn, serde=JsonState())
                    saver.is_setup = True  # Tables are owned by transactional migration 11.
                    config = {"configurable": {"thread_id": run_id}}
                    resume = saver.get_tuple(config) is not None
                    generated = graph.generate(result, provider, baseline_scan_id=row["baseline_id"],
                                               db_path=path, checkpointer=saver, run_id=run_id,
                                               resume=resume, generation_gate=gate,
                                               review_evidence=row["version"] == REVIEW_VERSION)
                finally:
                    conn.close()
                outcome = AnalysisOutcome(_projection(generated.context, generated.rendered),
                                          generated.rendered, generated.provenance).as_dict()
            _update(path, run_id, token, status="READY", outcome_json=json.dumps(outcome))
            return database.save_ai_outcome(row["scan_id"], outcome, path, run_id=run_id, claim_token=token)
        except BaseException:
            current = get(run_id, path)
            if not current["attachment_id"] and current["claim_token"] == token:
                blocked = current["provider_started"] and not current["result_json"]
                _update(path, run_id, token, status="BLOCKED" if blocked else "INTERRUPTED")
            raise
