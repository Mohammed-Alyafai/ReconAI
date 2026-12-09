"""Bounded, opt-in inspection of saved references. No collectors or model tools."""
import os
import time
from copy import deepcopy
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from reconai.ai.workflow.comparison import digest

VERSION = "saved-reference-review-1"
MAX_ROUNDS = 2
MAX_CALLS = 4
BATCH_SIZE = 2
DEADLINE_SECONDS = 10
MAX_RECORD_BYTES = 32768
TOOLS = {"saved_path": ("paths", "path_id"), "saved_finding": ("findings", "finding_id"),
         "saved_vulnerability": ("vulnerabilities", "record_id")}


class Strict(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", allow_inf_nan=False)


class Request(Strict):
    tool: Literal["saved_path", "saved_finding", "saved_vulnerability"]
    assessment_uid: str = Field(min_length=1, max_length=200)
    object_id: str = Field(min_length=1, max_length=200)


class Receipt(Strict):
    request: Request
    result_digest: str = Field(pattern=r"^[0-9a-f]{64}$")
    finding_ids: list[str] = Field(max_length=16)
    omitted_links: int = Field(ge=0)


class Review(Strict):
    version: Literal["saved-reference-review-1"] = VERSION
    assessment_uid: str
    deadline: float
    rounds: int = Field(default=0, ge=0, le=MAX_ROUNDS)
    pending: list[Request] = Field(default_factory=list, max_length=MAX_CALLS)
    receipts: list[Receipt] = Field(default_factory=list, max_length=MAX_CALLS)
    stop: Literal["", "NO_SAVED_CANDIDATES", "REFERENCE_REVIEW_FINISHED", "ROUND_LIMIT",
                  "CALL_LIMIT", "DEADLINE", "NO_PROGRESS", "RECORD_TOO_LARGE"] = ""
    unreviewed_candidates: int = Field(default=0, ge=0)


def authorize():
    # The opt-in run is admitted by the local operator, not a web user or LLM.
    # Recheck the execution switch at every boundary, including resume.
    if os.environ.get("AI_WORKFLOW", "legacy").strip().lower() != "langgraph":
        raise ValueError("Saved evidence review requires AI_WORKFLOW=langgraph")


def _scope(context, assessment_uid):
    if not assessment_uid or context.get("assessment_uid") != assessment_uid:
        raise ValueError("Saved evidence belongs to a different assessment")


def lookup(context, request):
    """Exact ID lookup in one admitted assessment; no dynamic dispatch or I/O."""
    authorize()
    request = Request.model_validate(request)
    _scope(context, request.assessment_uid)
    collection, identity = TOOLS[request.tool]
    matches = [row for row in context[collection] if row.get(identity) == request.object_id]
    if len(matches) != 1:
        raise ValueError("Saved evidence reference is missing or ambiguous")
    row = matches[0]
    import json
    if len(json.dumps(row, ensure_ascii=False).encode("utf-8")) > MAX_RECORD_BYTES:
        raise OverflowError("Saved record exceeds the bounded review size")
    return deepcopy(row)


def plan(state):
    authorize()
    uid = state["assessment"].assessment_uid
    context = state["context"]
    _scope(context, uid)
    # Saved order is preserved; this is not a new ranking/scoring decision.
    candidates = []
    for tool in ("saved_path", "saved_vulnerability", "saved_finding"):
        collection, identity = TOOLS[tool]
        if context[collection]:
            candidates.append(Request(tool=tool, assessment_uid=uid, object_id=context[collection][0][identity]))
    review = Review(assessment_uid=uid, deadline=time.time() + DEADLINE_SECONDS,
                    pending=candidates[:BATCH_SIZE],
                    unreviewed_candidates=sum(len(context[c]) for c, _ in TOOLS.values()))
    if not review.pending:
        review.stop = "NO_SAVED_CANDIDATES"
    return {"controlled_review": review.model_dump()}


def _review(state):
    review = Review.model_validate(state["controlled_review"])
    _scope(state["context"], review.assessment_uid)
    if review.assessment_uid != state["assessment"].assessment_uid:
        raise ValueError("Review assessment identity changed")
    if any(r.assessment_uid != review.assessment_uid for r in review.pending):
        raise ValueError("Cross-assessment tool request")
    if any(r.request.assessment_uid != review.assessment_uid for r in review.receipts):
        raise ValueError("Cross-assessment tool receipt")
    return review


def assess(state):
    authorize()
    review = _review(state)
    if not review.stop:
        if time.time() >= review.deadline:
            review.stop = "DEADLINE"
        elif len(review.receipts) >= MAX_CALLS:
            review.stop = "CALL_LIMIT"
        elif review.rounds >= MAX_ROUNDS:
            review.stop = "ROUND_LIMIT"
        elif not review.pending:
            review.stop = "REFERENCE_REVIEW_FINISHED"
    return {"controlled_review": review.model_dump()}


def route(state):
    return "finish" if _review(state).stop else "inspect"


def inspect(state):
    authorize()
    review = Review.model_validate(assess(state)["controlled_review"])
    if review.stop:
        return {"controlled_review": review.model_dump()}
    seen = {(r.request.tool, r.request.object_id) for r in review.receipts}
    following = []
    before = len(review.receipts)
    batch = review.pending[:BATCH_SIZE]
    review.pending = review.pending[BATCH_SIZE:]
    for request in batch:
        authorize()
        if time.time() >= review.deadline:
            review.stop = "DEADLINE"
            break
        if len(review.receipts) >= MAX_CALLS:
            review.stop = "CALL_LIMIT"
            break
        key = (request.tool, request.object_id)
        if key in seen:
            continue
        try:
            record = lookup(state["context"], request.model_dump())
        except OverflowError:
            review.stop = "RECORD_TOO_LARGE"
            break
        finding_ids = record.get("finding_ids", []) if request.tool == "saved_path" else []
        # Every followed link must resolve inside this exact saved assessment.
        known = {row["finding_id"] for row in state["context"]["findings"]}
        if any(type(fid) is not str or fid not in known for fid in finding_ids):
            raise ValueError("Saved path links to an unknown finding")
        review.receipts.append(Receipt(request=request, result_digest=digest(record),
                                       finding_ids=finding_ids[:16], omitted_links=max(0, len(finding_ids)-16)))
        seen.add(key)
        for fid in finding_ids[:BATCH_SIZE]:
            if ("saved_finding", fid) not in seen:
                following.append(Request(tool="saved_finding", assessment_uid=review.assessment_uid, object_id=fid))
    review.rounds += 1
    unique = {}
    for request in [*review.pending, *following]:
        key = (request.tool, request.object_id)
        if key not in seen:
            unique[key] = request
    review.pending = list(unique.values())[:MAX_CALLS-len(review.receipts)]
    review.unreviewed_candidates = max(0, review.unreviewed_candidates - len(review.receipts) + before)
    if len(review.receipts) == before and not review.stop:
        review.stop = "NO_PROGRESS"
    return {"controlled_review": review.model_dump()}


def summary(state):
    review = _review(state)
    if not review.stop:
        raise ValueError("Cannot finalize an unfinished saved-evidence review")
    return {"version": VERSION, "mode": "READ_ONLY_SAVED_REFERENCES",
            "assessment_uid": review.assessment_uid, "rounds": review.rounds,
            "tool_calls": len(review.receipts), "stop_reason": review.stop,
            "limits": {"rounds": MAX_ROUNDS, "tool_calls": MAX_CALLS, "seconds": DEADLINE_SECONDS},
            "receipts": [r.model_dump() for r in review.receipts],
            "unreviewed_candidates": review.unreviewed_candidates,
            "new_observations": 0, "exploitation_verified": False,
            "evidence_sufficiency": "NOT_ESTABLISHED_BY_REFERENCE_REVIEW",
            "limitation": "Saved-reference inspection does not resolve missing coverage, verify exploitation, or establish current target state."}
