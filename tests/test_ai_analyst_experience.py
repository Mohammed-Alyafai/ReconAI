"""The explanation layer reads saved evidence without becoming an engine."""
from copy import deepcopy
from dataclasses import replace
import json

import pytest

from reconai.ai import investigation as ai
from reconai.ai.analysis import generate_analysis
from reconai.core import database
from scripts.create_demo import assessment, OfflineProvider


def saved(tmp_path):
    path = tmp_path / 'analyst.sqlite3'
    database.init_db(path)
    scan = database.save_scan(assessment(True), db_path=path)
    return database.dict_to_result(database.get_scan(scan, path))


def test_complete_saved_projection_and_no_snapshot_mutation(tmp_path):
    result = saved(tmp_path)
    before = result.model_dump(mode='json')
    context = ai.build_context(result)
    data = ai.provider_context(context, result)
    assert data['context_budget']['fits']
    assert not any(s['omitted'] for s in data['discussion_scope'].values())
    assert data['assessment']['started_at'] == result.started_at
    assert data['assessment']['profile'] == result.scan_policy['profile']
    assert data['services'][0]['exposure_class'] == result.services[0].exposure_class
    assert data['vulnerabilities'][0]['cvss_score'] == 9.8
    assert data['findings'][0]['related_path_ids']
    assert data['findings'][0]['related_remediation_ids']
    assert data['paths'][0]['ordered_route']
    assert data['history']['status'] == 'NOT_SELECTED'
    assert result.model_dump(mode='json') == before


def test_prompt_uses_evidence_instead_of_generic_prose_template(tmp_path):
    result = saved(tmp_path)
    data = ai.provider_context(ai.build_context(result), result)
    envelope = ai.envelope(data)
    assert 'narration_template' not in envelope
    assert envelope['output_role'] == 'INTERPRETATION_ONLY'
    assert 'required_clauses' not in envelope
    assert len(envelope['analyst_questions']) == 9
    assert 'REMEDIATION' in envelope['analyst_questions']['modeled_impact']
    assert envelope['output_shape']['contract'] == 'analyst-interpretation-1'
    assert envelope['output_shape']['narrative']['top_risks'] == [
        {'finding_id': row['finding_id'], 'text': ''} for row in data['findings']]
    assert len(json.dumps(envelope).encode()) <= data['context_budget']['envelope_byte_limit']
    assert 'attacker_perspective' in ai.OUTPUT_SCHEMA['required']
    assert 'analyst_conclusion' in ai.OUTPUT_SCHEMA['required']


@pytest.mark.parametrize('change', ['generic_risk', 'unordered_path', 'missing_action', 'wrong_conclusion', 'unknown_slot', 'unknown_id'])
def test_generic_or_fabricated_report_is_rejected(tmp_path, change):
    result = saved(tmp_path)
    data = ai.provider_context(ai.build_context(result), result)
    report = ai.fallback(data).model_dump()
    if change == 'generic_risk':
        report['top_risks'][0]['text'] = 'Review this finding; requires validation.'
    elif change == 'unordered_path':
        report['attack_path_narratives'][0]['text'] = report['attack_path_narratives'][0]['text'].replace('.route}}', '.risk}}')
    elif change == 'missing_action':
        report['priority_explanations'][0]['text'] = report['priority_explanations'][0]['text'].replace('.action}}', '.title}}')
    elif change == 'wrong_conclusion':
        report['analyst_conclusion'] = 'Everything is fine.'
    elif change == 'unknown_slot':
        report['technical_summary'] += ' {{service.9999.port}}'
    else:
        report['attacker_perspective'] += ' AP-fabricated-123'
    with pytest.raises(ValueError):
        ai.validate(report, data)


def test_evidence_specific_fallback_answers_the_investigation_story(tmp_path):
    result = saved(tmp_path)
    out = generate_analysis(result, OfflineProvider())
    assert out.source == 'fallback'
    rendered = out.investigation
    text = json.dumps(rendered)
    for word in ('api.demo.example.test', 'CVE-2026-1111', 'nginx', '1.24', '443', 'AP-', 'RM-', 'APPLICABLE', '9.8', 'reassess'):
        assert word in text
    assert rendered['modeled_impact'].startswith('MODELED REMEDIATION EFFECT')
    assert rendered['report_evidence']['services'][1]['state'] == 'closed'
    assert rendered['saved_deterministic']['scoring']['security_score'] == result.scoring_provenance['security_score']


def test_budget_discloses_omissions_and_fails_closed_when_minimum_cannot_fit(tmp_path, monkeypatch):
    result = saved(tmp_path)
    result.services = result.services * 40
    monkeypatch.setattr(ai, 'CONFIG', replace(ai.CONFIG, ollama_context_length=4096))
    data = ai.provider_context(ai.build_context(result), result)
    assert not data['context_budget']['fits']
    assert data['discussion_scope']['services']['omitted'] > 0
    assert ai.envelope(data)['omitted_evidence']['services'] == data['discussion_scope']['services']
    class NeverCalled:
        name = 'ollama'
        model = 'fixture'
        def available(self):
            return True, 'ok'
        def generate(self, *_):
            raise AssertionError('Oversized minimum must not be transmitted')
    out = generate_analysis(result, NeverCalled())
    assert out.source == 'fallback'
    assert out.provenance['provider_status'] == 'INPUT_LIMIT'


def test_expanded_slots_redact_secrets_and_cloud_stays_minimized(tmp_path, monkeypatch):
    result = saved(tmp_path)
    monkeypatch.setenv('DEEPSEEK_API_KEY', 'private-analyst-fixture-secret')
    result.findings[0].description = 'private-analyst-fixture-secret'
    full = ai.build_context(result)
    assert 'private-analyst-fixture-secret' not in json.dumps(ai.slots(full))
    cloud = ai.provider_context(full, result, cloud=True)
    assert '8.8.8.8' not in json.dumps(ai.envelope(cloud))
    assert 'untrusted_observation_text' not in cloud


def test_discussion_reordering_keeps_slot_identity(tmp_path):
    result = saved(tmp_path)
    context = ai.build_context(result)
    before = deepcopy(context)
    data = ai.provider_context(context, result)
    for key, value in ai.slots(data).items():
        if key.startswith(('service.', 'technology.', 'cve.', 'asset.')):
            assert ai.slots(context)[key] == value
    assert context == before


def test_compact_slots_expand_to_the_same_canonical_contract(tmp_path):
    result = saved(tmp_path)
    data = ai.provider_context(ai.build_context(result), result)
    report = ai.fallback(data).model_dump()
    reverse = {canonical: alias for alias, canonical in ai.slot_aliases(data).items()}
    compact = ai.map_slot_names(report, reverse)
    assert '{{r0.priority_rank}}' in compact['priority_explanations'][0]['text']
    assert ai.validate(compact, data).model_dump() == report
    compact['top_risks'] = []
    with pytest.raises(ValueError, match='every selected finding'):
        ai.validate(compact, data)
    schema = ai.request_schema(data)
    assert schema['$defs']['Narration']['properties']['top_risks']['minItems'] == len(data['findings'])
    assert schema['$defs']['FindingExplanation']['properties']['finding_id']['enum'] == [f['finding_id'] for f in data['findings']]


def interpretation(data):
    narrative = ai.fallback(data).model_dump()
    narrative.update(
        executive_summary='The saved software association makes validation and patch review the main practical concern, while incomplete checks limit confidence.',
        technical_summary='The saved service observation and product fingerprint identify the endpoint under review; the TLS and email states remain separate coverage gaps.',
        attacker_perspective='An external observer could notice the retained service and reported product; the saved route remains conditional on applicability and access controls.',
        modeled_impact='Removing the retained vulnerability condition could interrupt the modeled route; actual benefit requires deployment and reassessment.',
        analyst_conclusion='Validate the affected product and vendor guidance, deploy the saved action and reassess its applicability and the related route.',
        coverage_notes=['TLS and email coverage remain incomplete; exploitation was not tested and the saved simulation does not verify operational improvement.'],
        mitre_summary=[], analyst_next_steps=[])
    for key in ('top_risks', 'attack_path_narratives', 'priority_explanations'):
        for row in narrative[key]:
            row['text'] = {
                'top_risks': 'The detected product association requires deployment validation; its saved applicability supports investigating the exposed service before assuming exploitability.',
                'attack_path_narratives': 'The retained route connects the exposed service and reported software to a conditional vulnerability opportunity; its prerequisites remain unverified.',
                'priority_explanations': 'The saved action targets the software condition supporting the retained route, so validating and removing that condition addresses the saved modeled exposure.',
            }[key]
    return {'contract': 'analyst-interpretation-1', 'narrative': narrative}


def test_interpretation_assembly_preserves_strict_claim_validation(tmp_path):
    result = saved(tmp_path)
    data = ai.provider_context(ai.build_context(result), result)
    before = deepcopy(data)
    wire = interpretation(data)
    report = ai.validate_interpretation(wire, data)
    rendered = ai.render(report, data)
    assert '89.794375' in rendered['top_risks'][0]['text']
    assert 'nginx / version 1.24' in rendered['top_risks'][0]['text']
    assert 'CVE-2026-1111' in rendered['top_risks'][0]['text']
    assert wire['narrative']['top_risks'][0]['text'] in rendered['top_risks'][0]['text']
    assert data == before
    schema = ai.request_schema(data)
    assert schema['properties']['contract']['const'] == 'analyst-interpretation-1'
    assert 'maxLength' not in schema['$defs']['Narration']['properties']['executive_summary']
    bad = deepcopy(wire)
    bad['narrative']['executive_summary'] = 'A' * 701
    with pytest.raises(ValueError, match='paragraph length'):
        ai.validate_interpretation(bad, data)
    bad = deepcopy(wire)
    bad['narrative']['executive_summary'] += ' Security Score 100.'
    with pytest.raises(ValueError, match='Numeric claims'):
        ai.validate_interpretation(bad, data)
    bad = deepcopy(wire)
    bad['narrative']['technical_summary'] += ' CVSS score {{f0.cve_id}}.'
    with pytest.raises(ValueError, match='numeric facts or value slots'):
        ai.validate_interpretation(bad, data)
    bad = deepcopy(wire)
    bad['narrative']['technical_summary'] = 'The saved service requires validation before drawing any conclusion. ' * 3
    with pytest.raises(ValueError, match='Repeated interpretation'):
        ai.validate_interpretation(bad, data)
    bad = deepcopy(wire)
    bad['narrative']['technical_summary'] = bad['narrative']['executive_summary']
    with pytest.raises(ValueError, match='Repeated interpretation sections'):
        ai.validate_interpretation(bad, data)
    for field, text in [('top_risks', data['findings'][0]['title']),
                        ('attack_path_narratives', data['paths'][0]['objectives'][0]),
                        ('priority_explanations', data['remediations'][0]['action'])]:
        bad = deepcopy(wire)
        bad['narrative'][field][0]['text'] = text
        with pytest.raises(ValueError, match='Copied evidence'):
            ai.validate_interpretation(bad, data)
    legacy = ai.fallback(data).model_dump()
    legacy['technical_summary'] += ' CVSS score {{finding.'+data['findings'][0]['finding_id']+'.cve_id}}.'
    with pytest.raises(ValueError, match='label/slot mismatch'):
        ai.validate(legacy, data)


def test_compact_evidence_transport_preserves_facts_and_canonical_snapshot(tmp_path):
    result = saved(tmp_path)
    data = ai.provider_context(ai.build_context(result), result)
    before = deepcopy(data)
    transport = ai.envelope(data)
    assert data == before
    assert transport['evidence']['findings'][0]['slot_prefix'] == 'f0'
    assert transport['evidence']['findings'][0]['vulnerability'] == data['findings'][0]['vulnerability']
    assert transport['evidence']['paths'][0]['ordered_route'] == data['paths'][0]['ordered_route']
    assert transport['evidence']['remediations'][0]['action'] == data['remediations'][0]['action']
    assert transport['evidence']['completeness'] == data['completeness']
    assert 'node_ids' not in transport['evidence']['paths'][0]
    assert data['paths'][0]['node_ids']
    assert 'saved_value_slots' not in transport
    assert 'explanation' not in transport['evidence']['remediations'][0]
    assert data['remediations'][0]['explanation']
    coverage = ai.request_schema(data)['$defs']['Narration']['properties']['coverage_notes']
    assert coverage['minItems'] == 1
    assert coverage['maxItems'] == 2


def test_partial_saved_path_metrics_remain_unavailable_without_regeneration(tmp_path):
    result = saved(tmp_path)
    data = ai.provider_context(ai.build_context(result), result)
    data['paths'][0].pop('risk')
    data['paths'][0].pop('confidence')
    before = deepcopy(data)
    report = ai.validate(ai.fallback(data).model_dump(), data)
    rendered = ai.render(report, data)
    assert 'Saved risk UNAVAILABLE; confidence UNAVAILABLE' in rendered['attack_path_narratives'][0]['text']
    assert 'risk' not in rendered['saved_deterministic']['paths'][0]
    assert data == before


@pytest.mark.parametrize('invalid', [False, True])
def test_interpretation_wire_contract_runs_through_generation_and_fails_closed(tmp_path, invalid):
    result = saved(tmp_path)
    before = result.model_dump(mode='json')
    data = ai.provider_context(ai.build_context(result), result)
    wire = interpretation(data)
    if invalid:
        wire['narrative']['technical_summary'] += ' Security Score 100.'
    class FixtureProvider:
        name = 'fixture'
        model = 'synthetic-interpretation'
        def available(self):
            return True, 'ok'
        def generate(self, *_):
            return json.dumps(wire)
    out = generate_analysis(result, FixtureProvider())
    assert out.source == ('fallback' if invalid else 'llm')
    assert len(out.attempts) == (2 if invalid else 1)
    assert out.provenance['validation']['wire_contract'] == (None if invalid else 'analyst-interpretation-1')
    assert result.model_dump(mode='json') == before


def test_bounded_discussion_keeps_saved_reference_validation_without_transmitting_full_allowlist(tmp_path):
    result = saved(tmp_path)
    context = ai.build_context(result)
    data = ai.provider_context(context, result)
    path_id = data['paths'][0]['path_id']
    data['paths'] = []
    report = ai.fallback(data).model_dump()
    report['executive_summary'] += ' Related saved reference '+path_id+'.'
    assert ai.validate(report, data)
    assert '_saved_reference_ids' not in ai.envelope(data)['evidence']
    assert '_saved_hostnames' not in ai.envelope(data)['evidence']
    report['executive_summary'] += ' AP-fabricated-999.'
    with pytest.raises(ValueError, match='Ungrounded identifier'):
        ai.validate(report, data)


def test_linked_fixes_displace_unrelated_rows_and_keep_saved_order(tmp_path):
    result = saved(tmp_path)
    context = ai.build_context(result)
    fix = context["remediations"][0]
    fillers = [dict(fix, remediation_id=f"unrelated-{n}", finding_ids=[], finding_id=None) for n in range(12)]
    context["remediations"] = fillers + context["remediations"]
    before = deepcopy(context)
    data = ai.provider_context(context, result)
    retained = [r["remediation_id"] for r in data["remediations"]]
    assert fix["remediation_id"] in retained
    assert retained == [r["remediation_id"] for r in context["remediations"] if r["remediation_id"] in retained]
    assert context == before


def test_first_finding_with_too_many_saved_fixes_blocks_dispatch(tmp_path):
    result = saved(tmp_path)
    context = ai.build_context(result)
    fid = context["scoring"]["top_contributors"][0]["finding_id"]
    finding = next(f for f in context["findings"] if f["finding_id"] == fid)
    fix = context["remediations"][0]
    context["remediations"] = [dict(fix, remediation_id=f"linked-{n}", finding_id=fid, finding_ids=[fid]) for n in range(9)]
    finding["related_remediation_ids"] = [r["remediation_id"] for r in context["remediations"]]
    data = ai.provider_context(context, result)
    assert not data["context_budget"]["fits"]
    assert "linked records" in data["context_budget"]["reason"]
