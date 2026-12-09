import asyncio
import pytest
from reconai.scanners import email_security as e
from reconai.core.models import DNSQueryOutcome as O

ABSENT=e.DNSQueryResult(O.ABSENT,[])
def record(text):return e.DNSQueryResult(O.EXISTS,[text])

def discover(monkeypatch,domain,records):
    calls=[]
    async def lookup(resolver,name):
        calls.append(name)
        return records.get(name,ABSENT)
    monkeypatch.setattr(e,'_resolve_txt',lookup)
    result=asyncio.run(e._discover_dmarc(None,domain,records.get('_dmarc.'+domain,ABSENT)))
    return result,calls

@pytest.mark.parametrize('records,expected',[
 ({'_dmarc.a.example.com':record('v=DMARC1; p=none'),'_dmarc.example.com':record('v=DMARC1; p=reject')},'a.example.com'),
 ({'_dmarc.example.com':record('v=DMARC1; p=reject')},'example.com'),
 ({'_dmarc.example.com':record('v=DMARC1; p=reject; psd=n'),'_dmarc.com':record('v=DMARC1; p=none; psd=y')},'example.com'),
 ({'_dmarc.com':record('v=DMARC1; p=reject; psd=y')},'com'),
])
def test_policy_selection(monkeypatch,records,expected):
    (query,domain,trace),calls=discover(monkeypatch,'a.example.com',records)
    assert domain==expected and query.outcome==O.EXISTS
    assert trace[0]['domain']=='a.example.com'

def test_highest_policy_without_psd_and_psd_boundary(monkeypatch):
    rows={'_dmarc.b.example.com':record('v=DMARC1; p=none'),'_dmarc.example.com':record('v=DMARC1; p=reject')}
    assert discover(monkeypatch,'a.b.example.com',rows)[0][1]=='example.com'
    rows['_dmarc.example.com']=record('v=DMARC1; p=reject; psd=y')
    assert discover(monkeypatch,'a.b.example.com',rows)[0][1]=='b.example.com'

def test_timeout_never_becomes_absence(monkeypatch):
    rows={'_dmarc.example.com':e.DNSQueryResult(O.TIMEOUT,[],'timeout')}
    (query,domain,trace),_=discover(monkeypatch,'a.example.com',rows)
    assert query.outcome==O.TIMEOUT and domain is None

def test_deep_name_bounded_and_unrelated_txt_ignored(monkeypatch):
    domain='a.b.c.d.e.f.g.h.i.j.example.com'
    (query,_,trace),calls=discover(monkeypatch,domain,{'_dmarc.example.com':record('verification=unrelated')})
    assert len(trace)==8 and len(calls)==7 and query.outcome==O.ABSENT

@pytest.mark.parametrize('exists,expected',[(True,'quarantine'),(False,'reject')])
def test_inherited_sp_np_and_provenance(monkeypatch,exists,expected):
    import dns.resolver
    async def txt(resolver,name):
        return record('v=DMARC1; p=none; sp=quarantine; np=reject') if name=='_dmarc.example.com' else ABSENT
    async def mx(*args):return ABSENT
    async def resolve(*args):
        if not exists:raise dns.resolver.NXDOMAIN()
        return []
    monkeypatch.setattr(e,'_resolve_txt',txt);monkeypatch.setattr(e,'_resolve_mx',mx)
    monkeypatch.setattr(e.dns.asyncresolver.Resolver,'resolve',resolve)
    result=asyncio.run(e.analyse_email_security('a.example.com'))
    assert result.dmarc_policy_domain=='example.com'
    assert result.dmarc_effective_policy==expected
    assert len(result.dmarc_discovery)==3


def test_invalid_direct_policy_can_use_valid_parent(monkeypatch):
    rows={'_dmarc.a.example.com':record('v=DMARC1; p=invalid'), '_dmarc.example.com':record('v=DMARC1; p=reject')}
    assert discover(monkeypatch,'a.example.com',rows)[0][1]=='example.com'


def test_missing_policy_messages_do_not_claim_delivery():
    assert 'spoofable' not in str(e._parse_dmarc(''))
    assert 'spoofing is permitted' not in str(e._parse_spf('v=spf1 a'))
