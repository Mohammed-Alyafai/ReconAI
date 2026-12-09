"""Explicit provider choice must not alter global settings or reuse saved output."""
import os
import pytest
from reconai.core import database
from scripts.create_demo import assessment
from tests.test_access_control import secured, signed_in, account, web
from reconai.ai import llm
pytestmark = pytest.mark.real_identity

@pytest.mark.parametrize("provider,confirmed,status", [("unknown",True,400),("deepseek",False,400),("nvidia",False,400),("nvidia_mistral",False,400),(["ollama"],True,400)])
def test_invalid_selection_never_starts_work(secured, monkeypatch, provider, confirmed, status):
    client, headers = signed_in(secured, account())
    monkeypatch.setattr(web.threading, "Thread", lambda **kw: pytest.fail("must not start work"))
    response=client.post('/api/scan/1/ai-analysis', headers=headers, json={"provider":provider,"cloud_confirmed":confirmed})
    assert response.status_code == status

@pytest.mark.parametrize("name", ["ollama", "deepseek", "nvidia", "nvidia_mistral"])
def test_selected_provider_is_captured_for_generation(secured, monkeypatch, name):
    from reconai.ai import analysis
    scan=database.save_scan(assessment())
    client, headers=signed_in(secured, account())
    selected=object(); calls=[]; saved=[]
    monkeypatch.setattr(llm,'resolve_selection',lambda value: selected if value==name else pytest.fail('wrong choice'))
    class Outcome:
        def as_dict(self): return {"source":"deterministic", "provider":name, "model":"isolated"}
    def generate(result, **options):
        calls.append(options);return Outcome()
    monkeypatch.setattr(analysis,'generate_analysis',generate)
    monkeypatch.setattr(database,'save_ai_outcome',lambda scan, payload: saved.append(payload) or payload)
    class Inline:
        def __init__(self, target, **kw):self.target=target
        def start(self):self.target()
    monkeypatch.setattr(web.threading,'Thread',Inline)
    before=os.environ.get('AI_PROVIDER')
    response=client.post(f'/api/scan/{scan}/ai-analysis',headers=headers,json={"provider":name,"cloud_confirmed":True})
    assert response.status_code==202
    assert calls==[{"provider":selected}]
    assert saved[0]['provider']==name
    assert os.environ.get('AI_PROVIDER')==before


def test_selection_resolver_uses_specific_model_without_global_mutation(monkeypatch):
    monkeypatch.setenv('AI_MODEL','ollama/legacy-model')
    monkeypatch.setenv('DEEPSEEK_MODEL','cloud-model')
    monkeypatch.setenv('OLLAMA_MODEL','local-model')
    monkeypatch.setitem(llm._PROVIDERS,'ollama',lambda model: ('ollama',model))
    monkeypatch.setitem(llm._PROVIDERS,'deepseek',lambda model: ('deepseek',model))
    assert llm.resolve_selection('deepseek')==('deepseek','cloud-model')
    assert llm.resolve_selection('ollama')==('ollama','local-model')
    assert os.environ['AI_MODEL']=='ollama/legacy-model'


def test_explicit_switch_cannot_reuse_active_task(secured, monkeypatch):
    scan=database.save_scan(assessment())
    client, headers=signed_in(secured,account())
    monkeypatch.setattr(llm,'resolve_selection',lambda name:object())
    web._ai_cache[scan]={"status":"pending", "provider":"ollama"}
    response=client.post(f'/api/scan/{scan}/ai-analysis',headers=headers,json={"provider":"deepseek","cloud_confirmed":True})
    assert response.status_code==409
    assert web._ai_cache[scan]['provider']=='ollama'


def test_status_selection_is_read_only_and_rejects_unknown(secured, monkeypatch):
    client,_=signed_in(secured,account())
    class Fake:
        name='deepseek';model='test-cloud'
        def available(self):return False,'Missing test key'
    monkeypatch.setattr(llm,'resolve_selection',lambda name:Fake())
    assert client.get('/api/ai/status?provider=unknown').status_code==400
    result=client.get('/api/ai/status?provider=deepseek').get_json()
    assert result['provider']=='deepseek' and result['usable'] is False
