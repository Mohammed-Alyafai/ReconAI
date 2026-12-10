"""Ask ReconAI / Explain: answers are shown only when they match the saved evidence."""
import importlib.util
import json
from pathlib import Path

import pytest

from reconai.ai import ask

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="module")
def scan(tmp_path_factory):
    from reconai.core import database
    spec = importlib.util.spec_from_file_location("demo", ROOT / "scripts" / "make_ministry_demo.py")
    demo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(demo)
    db = tmp_path_factory.mktemp("ask") / "demo.db"
    database.init_db(db)
    before, _ = demo.scans()
    return database.get_scan(database.save_scan(before, demo.TAG, db_path=db), db)


class Fake:
    name, model = "fake", "fake-1"

    def __init__(self, *answers):
        self.answers, self.prompts = list(answers), []

    def generate(self, system, user, schema):
        self.prompts.append(user)
        value = self.answers.pop(0)
        if isinstance(value, Exception):
            raise value
        return value if isinstance(value, str) else json.dumps(value)


def test_pack_is_small_grouped_and_labelled(scan):
    pack, ids = ask.evidence_pack(scan)
    assert len(json.dumps(pack)) <= ask.PACK_LIMIT
    assert pack["issues"][0]["id"] == "I1" and "I1" in ids
    assert pack["data_type"].startswith("SYNTHETIC DEMO DATA")
    assert pack["issue_total"] <= pack["finding_total"]


def test_grounded_answer_is_accepted_with_citations(scan):
    pack, _ = ask.evidence_pack(scan)
    first = pack["issues"][0]
    host = first["hosts"][0]
    provider = Fake({"answer": f"Fix {first['issue']} on {host} first. {first['fix']}", "references": ["I1"], "answerable": True})
    result = ask.ask(scan, "What first?", provider)
    assert result["status"] == "answered" and result["cited"][0]["id"] == "I1"
    assert "Evidence pack" in provider.prompts[0] and "What first?" in provider.prompts[0]


@pytest.mark.parametrize("bad, reason", [
    ({"answer": "Patch CVE-2099-0001 now.", "references": [], "answerable": True}, "CVE IDs not in the evidence"),
    ({"answer": "Patch CVE‑2099‑0001 now.", "references": [], "answerable": True}, "CVE IDs not in the evidence"),
    ({"answer": "Check db.other-company.com first.", "references": [], "answerable": True}, "Host names not in the evidence"),
    ({"answer": "There are 4321 open ports.", "references": [], "answerable": True}, "Numbers not in the evidence"),
    ({"answer": "See the routes.", "references": ["P99"], "answerable": True}, "Unknown reference IDs"),
    ({"answer": "Attackers compromised the server.", "references": [], "answerable": True}, "compromise"),
    ("not json at all", "JSON"),
])
def test_ungrounded_answers_are_retried_then_withheld(scan, bad, reason):
    provider = Fake(bad, bad)
    result = ask.ask(scan, "Tell me", provider)
    assert result["status"] == "unanswered" and result["source"] == "none"
    assert len(result["attempts"]) == 2 and not any(a["accepted"] for a in result["attempts"])
    assert reason.lower() in result["attempts"][0]["reason"].lower()
    assert "rejected" in provider.prompts[1]  # the reason is fed back for the retry


def test_retry_can_recover(scan):
    pack, _ = ask.evidence_pack(scan)
    good = {"answer": f"Start with {pack['issues'][0]['issue']}.", "references": ["I1"], "answerable": True}
    result = ask.ask(scan, "Tell me", Fake({"answer": "CVE-2099-0001", "references": [], "answerable": True}, good))
    assert result["status"] == "answered" and [a["accepted"] for a in result["attempts"]] == [False, True]


def test_provider_failure_is_reported_not_raised(scan):
    result = ask.ask(scan, "Tell me", Fake(RuntimeError("down")))
    assert result["status"] == "unanswered" and "could not be reached" in result["attempts"][0]["reason"]


def test_explain_focuses_on_one_issue(scan):
    from reconai.core.issues import group_findings
    key = group_findings(scan)[2]["key"]
    pack, _ = ask.evidence_pack(scan, focus_key=key)
    assert len(pack["issues"]) == 1
    provider = Fake({"answer": f"{pack['issues'][0]['issue']}: {pack['issues'][0]['fix']}", "references": ["I1"], "answerable": True})
    assert ask.explain(scan, key, provider)["status"] == "answered"


def test_empty_question_rejected(scan):
    with pytest.raises(ValueError):
        ask.ask(scan, "   ", Fake())
