"""Prove the Phase 16 measurement harness fails for wrong or missing evidence."""
import asyncio
import copy
import json

import pytest

from lab.evaluate_phase16 import CORPUS, evaluate, observe, summarize, validate_corpus


def corpus():
    return json.loads(CORPUS.read_text(encoding='utf-8'))


def row(truth, prediction, error=None):
    return dict(category='fixture', mode='seeded', truth=truth, prediction=prediction,
                error=error, passed=truth == prediction and not error)


def test_confusion_counts_unknowns_and_abstentions_are_separate():
    values = [row('positive','positive'), row('positive','negative'), row('negative','positive'),
              row('negative','negative'), row('unknown','unknown'), row('unknown','positive'),
              row('positive','unknown'), row('negative','unknown')]
    g = summarize(values)['fixture/seeded']
    assert (g['TP'],g['FP'],g['FN'],g['TN']) == (1,1,1,1)
    assert g['precision'] == .5
    assert g['recall'] == pytest.approx(1/3)  # Positive abstention counts against recall.
    assert g['unknown_expected'] == 2 and g['unknown_preserved'] == 1 and g['unknown_overclaims'] == 1
    assert g['binary_abstentions'] == 2
    assert g['binary_decision_coverage'] == pytest.approx(4/6)


def test_undefined_metrics_are_not_invented_perfection():
    g = summarize([row('negative','negative'),row('unknown','unknown')])['fixture/seeded']
    assert g['precision'] is None and g['recall'] is None


def test_harness_errors_do_not_count_as_correct_abstention():
    g = summarize([row('unknown','unknown','adapter crashed')])['fixture/seeded']
    assert g['errors'] == 1 and g['unknown_preserved'] == 0 and g['passed'] == 0


@pytest.mark.parametrize('mutation', ['miss','false-positive','unknown-as-clean','crash','redirect','extra-finding'])
def test_deliberate_bad_observer_fails_acceptance(mutation):
    original = corpus()
    selection = {'miss':'port-rule-6379-open','false-positive':'port-rule-6379-closed',
                 'unknown-as-clean':'port-rule-6379-unknown','crash':'dns-timeout',
                 'redirect':'http-redirect','extra-finding':'http-marker'}[mutation]
    original['cases'] = [c for c in original['cases'] if c['id'] == selection]
    async def broken(case):
        if mutation == 'crash':
            raise RuntimeError('Deliberate measurement failure')
        if mutation in {'redirect','extra-finding'}:
            return case['expected'], {'redirect_followed': mutation=='redirect',
                                      'unexpected_findings':['bogus'] if mutation=='extra-finding' else []}
        return ('positive' if mutation=='false-positive' else 'negative'), {}
    result = asyncio.run(evaluate(original, broken))
    assert result['status'] == 'FAIL' and result['passed'] == 0


@pytest.mark.parametrize('mutation', ['duplicate','empty','class','threshold'])
def test_invalid_ground_truth_is_rejected(mutation):
    value = copy.deepcopy(corpus())
    if mutation == 'duplicate':
        value['cases'].append(value['cases'][0])
    elif mutation == 'empty':
        value['cases'] = []
    elif mutation == 'class':
        value['cases'][0]['truth'] = 'negative'
    else:
        value['thresholds']['exact_case_pass_fraction'] = .5
    with pytest.raises(ValueError):
        validate_corpus(value)


def test_seeded_and_injected_cases_hold_without_external_collectors():
    value = corpus()
    value['cases'] = [c for c in value['cases'] if c['mode'] != 'loopback']
    result = asyncio.run(evaluate(value, observe))
    assert result['status'] == 'PASS', [c for c in result['cases'] if not c['passed']]
    assert result['case_count'] == 32
