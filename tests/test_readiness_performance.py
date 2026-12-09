from reconai.core import risk_engine, remediation
from scripts.qualify_phase20 import fixture
from reconai.core.attack_graph import build_snapshot


def test_cached_host_normalization_preserves_score_and_simulation(monkeypatch):
    result=fixture(10,1)
    result.graph_provenance=build_snapshot(result)
    before=result.model_dump(mode='json')
    cached=risk_engine.score_result(result)
    fast=remediation.build_snapshot(result)
    monkeypatch.setattr(risk_engine,'_host',risk_engine._host.__wrapped__)
    assert risk_engine.score_result(result)==cached
    reference=remediation.build_snapshot(result)
    fast.pop('calculated_at',None);reference.pop('calculated_at',None)
    assert fast==reference
    assert result.model_dump(mode='json')==before


def test_unreachable_network_remains_incomplete(monkeypatch):
    import asyncio
    from reconai.scanners import ports
    async def unreachable(*args,**kwargs):raise OSError(10051,'untrusted OS detail')
    monkeypatch.setattr(ports.asyncio,'open_connection',unreachable)
    observations=[];errors=[]
    result=asyncio.run(ports.scan_host('example.test',ports=(80,),addresses=('2606:4700:4700::1111',),observations=observations,errors=errors))
    assert result==[] and observations[0].state=='error'
    assert 'IPv6 network unreachable' in observations[0].error
    assert 'untrusted OS detail' not in str(errors)
