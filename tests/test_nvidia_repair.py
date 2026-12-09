"""NVIDIA repair feedback must help correction without relaxing validation."""
from copy import deepcopy
import json
import pytest
from reconai.ai import investigation as ai
from reconai.ai.analysis import generate_analysis
from tests.test_ai_analyst_experience import saved, interpretation


@pytest.mark.parametrize('name', ['nvidia', 'ollama', 'deepseek'])
def test_numeric_repair_feedback_and_provider_isolation(tmp_path, name):
    result = saved(tmp_path)
    context = ai.provider_context(ai.build_context(result), result, cloud=name != 'ollama')
    good = interpretation(context)
    bad = deepcopy(good)
    bad['narrative']['technical_summary'] += ' Two services use port 443.'
    calls = []
    class Provider:
        model = 'fixture'
        def available(self): return True, 'ok'
        def generate(self, system, user, schema):
            calls.append(json.loads(user))
            if len(calls) > 1 and 'fields_to_correct' in calls[-1]:
                return json.dumps({'technical_summary': good['narrative']['technical_summary']})
            return json.dumps(bad if len(calls) == 1 else good)
    provider = Provider(); provider.name = name
    outcome = generate_analysis(result, provider).as_dict()
    assert outcome['source'] == 'llm' and len(calls) == 2
    assert not outcome['attempts'][0]['accepted'] and outcome['attempts'][1]['accepted']
    if name == 'nvidia':
        assert list(calls[1]['fields_to_correct']) == ['technical_summary']
        assert calls[1]['fields_to_correct']['technical_summary']['feedback'][0]['rejected_terms'] == ['Two', '443']
        assert calls[1]['fields_to_correct']['technical_summary']['rejected_text'] == bad['narrative']['technical_summary']
    else:
        assert 'validator_feedback' not in calls[1] and 'rejected_response' not in calls[1]


def test_repair_never_accepts_repeated_invalid_claims(tmp_path):
    result = saved(tmp_path)
    context = ai.provider_context(ai.build_context(result), result, cloud=True)
    bad = interpretation(context)
    bad['narrative']['technical_summary'] += ' Two services use port 443.'
    calls = []
    class Provider:
        name = 'nvidia'; model = 'fixture'
        def available(self): return True, 'ok'
        def generate(self, system, user, schema):
            calls.append(user)
            return json.dumps(bad)
    outcome = generate_analysis(result, Provider(), max_attempts=99).as_dict()
    assert outcome['source'] == 'fallback' and len(calls) == 2
    assert all(not a['accepted'] for a in outcome['attempts'])


@pytest.mark.parametrize('case', ['secret', 'oversized', 'malformed'])
def test_rejected_response_is_redacted_bounded_and_optional(tmp_path, case):
    result = saved(tmp_path)
    context = ai.provider_context(ai.build_context(result), result, cloud=True)
    good = interpretation(context); bad = deepcopy(good)
    bad['narrative']['technical_summary'] = 'password=private-value-987654321' if case == 'secret' else 'x' * 20000
    raw = 'not JSON' if case == 'malformed' else json.dumps(bad)
    calls = []
    class Provider:
        name = 'nvidia'; model = 'fixture'
        def available(self): return True, 'ok'
        def generate(self, system, user, schema):
            calls.append(json.loads(user))
            if len(calls) > 1 and 'fields_to_correct' in calls[-1]:
                return json.dumps({'technical_summary': good['narrative']['technical_summary']})
            return raw if len(calls) == 1 else json.dumps(good)
    outcome = generate_analysis(result, Provider()).as_dict()
    assert outcome['source'] == 'llm'
    assert 'private-value-987654321' not in json.dumps(calls[1])
    if case != 'secret': assert 'rejected_response' not in calls[1]
    assert len(json.dumps(calls[1], ensure_ascii=False).encode()) <= 96 * 1024

@pytest.mark.parametrize('problem', ['claim', 'short', 'repeat'])
def test_feedback_identifies_all_paragraph_failures(tmp_path, problem):
    result = saved(tmp_path)
    context = ai.provider_context(ai.build_context(result), result, cloud=True)
    payload = interpretation(context)
    if problem == 'claim':
        payload['narrative']['technical_summary'] = 'The vulnerability is actually exploitable in this environment, although this assessment is limited.'
    elif problem == 'short':
        payload['narrative']['technical_summary'] = 'Unknown.'
    else:
        payload['narrative']['technical_summary'] = payload['narrative']['executive_summary']
    feedback = ai._repair_feedback(payload, context)
    assert any(item['field'] == 'technical_summary' for item in feedback)
    assert len(feedback) <= 16
    with pytest.raises(ValueError):
        ai.validate_interpretation(payload, context)


def test_schema_feedback_names_wrong_shape_without_echoing_input(tmp_path):
    result = saved(tmp_path)
    context = ai.provider_context(ai.build_context(result), result, cloud=True)
    good = interpretation(context); bad = deepcopy(good)
    bad['narrative']['coverage_notes'] = 'This paragraph is valid prose but has the wrong JSON container type.'
    calls = []
    class Provider:
        name = 'nvidia'; model = 'fixture'
        def available(self): return True, 'ok'
        def generate(self, system, user, schema):
            calls.append(json.loads(user))
            return json.dumps(bad if len(calls) == 1 else good)
    assert generate_analysis(result, Provider()).as_dict()['source'] == 'llm'
    feedback = calls[1]['validator_feedback']
    assert feedback[0]['field'] == 'narrative.coverage_notes'
    assert 'list_type' in feedback[0]['issue']
    assert 'wrong JSON' not in json.dumps(feedback)


def test_targeted_repair_preserves_ids_and_unaffected_prose(tmp_path):
    result = saved(tmp_path)
    context = ai.provider_context(ai.build_context(result), result, cloud=True)
    original = interpretation(context)
    original['narrative']['technical_summary'] += ' Two services are open.'
    plan = ai._targeted_repair(original, ai._repair_feedback(original, context))
    replacement = 'The observed service and product require deployment validation; incomplete checks still limit confidence in this assessment.'
    patched = ai._apply_targeted_repair(plan, {'technical_summary': replacement})
    expected = deepcopy(original); expected['narrative']['technical_summary'] = replacement
    assert patched == expected and original != patched
    ai.validate_interpretation(patched, context)
    for invalid in [{}, {'technical_summary': replacement, 'finding_id': 'invented'}, {'technical_summary': 42}]:
        with pytest.raises(ValueError): ai._apply_targeted_repair(plan, invalid)
    still_bad = ai._apply_targeted_repair(plan, {'technical_summary': replacement + ' Two services are open.'})
    with pytest.raises(ValueError): ai.validate_interpretation(still_bad, context)
