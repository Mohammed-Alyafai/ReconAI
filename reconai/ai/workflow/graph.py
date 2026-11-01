"""Phase 3: saved-evidence review and explicit history before existing generation."""
from typing import NotRequired, TypedDict

from reconai.ai import investigation
from reconai.ai.workflow import comparison, controlled, evidence
from reconai.core.models import ScanResult


class InvestigationState(TypedDict):
    assessment: ScanResult
    context: NotRequired[dict]
    exposure_review: NotRequired[dict]
    vulnerability_review: NotRequired[list]
    finding_links: NotRequired[dict]
    path_review: NotRequired[list]
    generated: NotRequired[investigation.Result]
    controlled_review: NotRequired[dict]


def generate(result: ScanResult, provider=None, max_attempts=2, *, baseline_scan_id=None,
             db_path=None, checkpointer=None, run_id=None, resume=False, generation_gate=None, review_evidence=False) -> investigation.Result:
    try:
        from langgraph.graph import END, START, StateGraph
        from langsmith import tracing_context
    except ImportError as exc:
        raise RuntimeError(
            "LangGraph dependencies are unavailable. Install requirements.txt "
            "or set AI_WORKFLOW=legacy."
        ) from exc

    def attach_comparison(state):
        context = dict(state["context"])
        if baseline_scan_id is not None:
            context["history"] = comparison.load(state["assessment"], baseline_scan_id, db_path)
        return {"context": context}

    def run_existing_investigation(state):
        audit = None
        if review_evidence:
            controlled.authorize()
            audit = controlled.summary(state)
        def call():
            generated = investigation.generate(state["assessment"], provider, max_attempts, state["context"])
            if review_evidence:
                generated.provenance["controlled_review"] = audit
            return generated
        return {"generated": generation_gate(call) if generation_gate else call()}

    with tracing_context(enabled=False):
        builder = StateGraph(InvestigationState)
        nodes = [("prepare_evidence", evidence.prepare), ("review_exposure", evidence.review_exposure),
                 ("review_vulnerabilities", evidence.review_vulnerabilities),
                 ("correlate_findings", evidence.correlate_findings), ("review_paths", evidence.review_paths),
                 ("load_comparison", attach_comparison)]
        if not review_evidence:
            nodes.append(("saved_investigation", run_existing_investigation))
        previous = START
        for name, function in nodes:
            builder.add_node(name, function, retry_policy=None)
            builder.add_edge(previous, name)
            previous = name
        if review_evidence:
            builder.add_node("plan_saved_review", controlled.plan, retry_policy=None)
            builder.add_node("assess_saved_review", controlled.assess, retry_policy=None)
            builder.add_node("inspect_saved_evidence", controlled.inspect, retry_policy=None)
            builder.add_node("saved_investigation", run_existing_investigation, retry_policy=None)
            builder.add_edge(previous, "plan_saved_review")
            builder.add_edge("plan_saved_review", "assess_saved_review")
            builder.add_conditional_edges("assess_saved_review", controlled.route,
                                          {"inspect": "inspect_saved_evidence", "finish": "saved_investigation"})
            builder.add_edge("inspect_saved_evidence", "assess_saved_review")
            builder.add_edge("saved_investigation", END)
        else:
            builder.add_edge(previous, END)
        graph = builder.compile(checkpointer=checkpointer)
        config = {"recursion_limit": 20 if review_evidence else 12, "callbacks": []}
        if checkpointer is not None:
            if not run_id:
                raise ValueError("Checkpoint execution requires a run ID")
            config["configurable"] = {"thread_id": run_id}
        state = graph.invoke(None if resume else {"assessment": result}, config=config)
    return state["generated"]
