"""Phase 19 ownership, audit, immutable evidence and durable event contracts."""
import importlib
import json
import sqlite3
import time

import pytest

from reconai.core import database, governance, jobs, migrations, team
from reconai.core.backup import backup_database
from scripts.create_demo import assessment

web=importlib.import_module('web.app')
pytestmark=pytest.mark.real_identity


@pytest.fixture
def setup(tmp_path,monkeypatch):
    path=tmp_path/'team.sqlite3'
    database.init_db(path)
    original=database.get_conn
    monkeypatch.setattr(database,'get_conn',lambda *_:original(path))
    monkeypatch.setattr(jobs,'get_conn',lambda *_:original(path))
    admin=governance.create_user('team-admin','long-synthetic-password','admin')
    analyst=governance.create_user('team-analyst','long-synthetic-password','analyst')
    viewer=governance.create_user('team-viewer','long-synthetic-password','viewer')
    scan=database.save_scan(assessment())
    snapshot=database.get_scan(scan)
    rid=snapshot['remediation_provenance']['remediations'][0]['remediation_id']
    return dict(path=path,admin=admin,analyst=analyst,viewer=viewer,scan=scan,rid=rid,snapshot=snapshot)


def client(uid):
    c=web.app.test_client()
    with c.session_transaction() as session:
        session['sid']=governance.new_session(uid,28800)
    token=c.get('/api/auth/me').get_json()['csrf_token']
    return c,{'X-CSRF-Token':token}


def form(s,**values):
    return dict(assessment=s['scan'],remediation_id=s['rid'],target='demo.example.test',revision=0,state='ASSIGNED',owner=s['analyst'],due='2026-11-01',note='Please validate deployment.',**values)


def test_two_accounts_handoff_and_saved_evidence_unchanged(setup):
    s=setup
    a,headers=client(s['admin'])
    b,bheaders=client(s['analyst'])
    response=a.post('/team/actions',data=form(s),headers=headers)
    assert response.status_code==303
    update=form(s)
    update.update(revision=1,state='READY_FOR_REASSESSMENT',note='Change prepared; reassessment still required.')
    assert b.post('/team/actions',data=update,headers=bheaders).status_code==303
    with database.get_conn() as conn:
        action=dict(conn.execute('SELECT * FROM team_actions').fetchone())
        events=conn.execute('SELECT * FROM team_action_events ORDER BY id').fetchall()
        assert [e['actor_id'] for e in events]==[s['admin'],s['analyst']]
        assert json.loads(events[1]['before_json'])['state']=='ASSIGNED'
        assert json.loads(events[1]['after_json'])['state']=='READY_FOR_REASSESSMENT'
        assert conn.execute("SELECT count(*) FROM audit_events WHERE action='team.action.updated'").fetchone()[0]==2
    assert action['revision']==2
    assert database.get_scan(s['scan'])==s['snapshot']
    assert b.get('/team?target=demo.example.test').status_code==302


@pytest.mark.parametrize('role,allowed',[('admin',True),('analyst',True),('viewer',False)])
def test_role_csrf_and_origin_controls(setup,role,allowed):
    c,h=client(setup[role])
    assert c.get('/team?target=demo.example.test').status_code==302
    assert c.post('/team/actions',data=form(setup)).status_code==403
    assert c.post('/team/actions',data=form(setup),headers={**h,'Origin':'https://attacker.test'}).status_code==403
    assert c.post('/team/actions',data=form(setup),headers=h).status_code==(303 if allowed else 403)


def test_anonymous_denied(setup):
    c=web.app.test_client()
    assert c.get('/team').status_code==302
    assert c.get('/api/jobs/1/events').status_code==401
    assert c.post('/team/actions',data=form(setup)).status_code==401


def test_conflicting_update_preserves_note_and_latest_state(setup):
    c,h=client(setup['admin'])
    assert c.post('/team/actions',data=form(setup),headers=h).status_code==303
    stale=form(setup)
    stale['note']='<script>window.injected=true</script>'
    response=c.post('/team/actions',data=stale,headers=h)
    assert response.status_code==409
    assert b'&lt;script&gt;' in response.data and b'<script>window.injected' not in response.data
    with database.get_conn() as conn:
        assert conn.execute('SELECT revision FROM team_actions').fetchone()[0]==1
        assert conn.execute('SELECT count(*) FROM team_action_events').fetchone()[0]==1


@pytest.mark.parametrize('change',[{'state':'RESOLVED'},{'owner':None,'state':'ASSIGNED'},{'owner':999},
 {'due':'2026-02-30'},{'note':'x'*2001},{'revision':True},{'owner':True}])
def test_invalid_changes_rejected_atomically(setup,change):
    args=dict(owner=setup['analyst'],state='ASSIGNED')
    args.update(change)
    with pytest.raises((ValueError,PermissionError)):
        team.update_action(setup['scan'],setup['rid'],setup['admin'],**args)
    with database.get_conn() as conn:
        assert conn.execute('SELECT count(*) FROM team_actions').fetchone()[0]==0


def test_inactive_owner_and_actor_rejected(setup):
    with database.get_conn() as conn:
        conn.execute('UPDATE users SET active=0 WHERE id=?',(setup['analyst'],))
    with pytest.raises(PermissionError):
        team.update_action(setup['scan'],setup['rid'],setup['admin'],owner=setup['analyst'],state='ASSIGNED')
    with pytest.raises(PermissionError):
        team.update_action(setup['scan'],setup['rid'],setup['analyst'])


def test_remediation_must_belong_to_saved_assessment(setup):
    with pytest.raises(ValueError):
        team.update_action(setup['scan'],'RM-invented',setup['admin'])
    assert database.get_scan(setup['scan'])==setup['snapshot']


def test_views_are_personal_and_cannot_delete_another_accounts_view(setup):
    team.save_view(setup['admin'],'Weekly','demo.example.test')
    assert len(team.workspace(setup['admin'])['views'])==1
    assert team.workspace(setup['analyst'])['views']==[]
    view=team.workspace(setup['admin'])['views'][0]['id']
    with pytest.raises(LookupError):
        team.remove_view(setup['analyst'],view)
    team.remove_view(setup['admin'],view)
    assert team.workspace(setup['admin'])['views']==[]


def test_review_queue_uses_existing_history_and_no_first_run_claim(setup):
    assert team.workspace(setup['admin'],'demo.example.test')['comparison'] is None
    newer=assessment(True)
    newer.findings[0].confidence=70
    database.save_scan(newer)
    space=team.workspace(setup['admin'],'demo.example.test')
    assert space['comparison']
    assert space['queue']
    assert all(row['state'] in {'NEW','CHANGED'} for row in space['queue'])


def test_events_survive_new_manager_recovery_and_exclude_claim_tokens(setup):
    manager=jobs.JobManager(setup['path'])
    jid=manager.create_job('demo.example.test',payload={'secret':'do-not-expose'})
    claim=manager.claim('worker',job_id=jid)
    assert manager.start(jid,claim['claim_token'])
    manager.update_status(jid,'RUNNING',20,'[discover] fixture hosts',token=claim['claim_token'])
    manager.renew(jid,claim['claim_token'])
    assert not manager.update_status(jid,'RUNNING',50,'bad worker',token='wrong')
    before=team.job_events(jid)['events']
    assert [e['state'] for e in before]==['QUEUED','CLAIMED','RUNNING','RUNNING']
    assert before[-1]['stage']=='discover'
    assert claim['claim_token'] not in json.dumps(before)
    assert 'do-not-expose' not in json.dumps(before)
    assert jobs.JobManager(setup['path']).recover(now=time.time()+100)==1
    events=team.job_events(jid)['events']
    assert events[-1]['state']=='FAILED' and events[-1]['outcome']=='ERROR'
    with database.get_conn() as conn:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute('DELETE FROM job_events WHERE job_id=?',(jid,))


def test_cancel_and_pagination(setup):
    m=jobs.JobManager(setup['path'])
    jid=m.create_job('demo.example.test')
    for i in range(205):
        m.update_status(jid,'QUEUED',0,f'fixture {i}')
    first=team.job_events(jid)
    assert len(first['events'])==200 and first['has_more']
    second=team.job_events(jid,first['next_after'])
    assert len(second['events'])==6 and not second['has_more']
    m.request_cancel(jid)
    m.recover()
    assert team.job_events(jid,second['next_after'])['events'][-1]['outcome']=='CANCELLED'
    c,h=client(setup['viewer'])
    assert c.get(f'/api/jobs/{jid}/events').status_code==200
    assert c.get(f'/team/jobs/{jid}').status_code==200
    assert c.get(f'/api/jobs/{jid}/events?after=-1').status_code==400


def test_atomic_assessment_completion_journals_success(setup):
    m=jobs.JobManager(setup['path'])
    jid=m.create_job('demo.example.test')
    m.mark_completed(jid,setup['scan'],status=setup['snapshot']['status'])
    rows=team.job_events(jid)['events']
    assert rows[-1]['state']==setup['snapshot']['status']
    assert rows[-1]['outcome'] in {'SUCCESS','WARNING'}


def test_backup_restores_workflow_and_ledger(setup,tmp_path):
    team.update_action(setup['scan'],setup['rid'],setup['admin'],note='Retain this handoff')
    jid=jobs.JobManager(setup['path']).create_job('demo.example.test')
    restored=backup_database(setup['path'],tmp_path/'restored.sqlite3')
    with sqlite3.connect(restored) as conn:
        assert conn.execute('SELECT note FROM team_action_events').fetchone()[0]=='Retain this handoff'
        assert conn.execute('SELECT job_id FROM job_events').fetchone()[0]==jid
        assert conn.execute('PRAGMA integrity_check').fetchone()[0]=='ok'
        assert conn.execute('PRAGMA foreign_key_check').fetchall()==[]


def test_migration9_to10_preserves_payload_and_marks_legacy_history(tmp_path):
    path=tmp_path/'upgrade.sqlite3'
    with database._connect(path) as conn:
        migrations.migrate(conn,migrations.MIGRATIONS[:9])
        conn.execute("INSERT INTO scans(domain,started_at,graph_provenance) VALUES('fixture.test','2026-01-01','{\"sentinel\":true}')")
        conn.execute("INSERT INTO jobs(domain,status,created_at,updated_at) VALUES('fixture.test','FAILED','then','then')")
    database.init_db(path)
    database.init_db(path)
    with database.get_conn(path) as conn:
        assert conn.execute('SELECT graph_provenance FROM scans').fetchone()[0]=='{"sentinel":true}'
        rows=conn.execute('SELECT * FROM job_events').fetchall()
        assert len(rows)==1 and rows[0]['event_type']=='MIGRATION_SNAPSHOT'
        assert rows[0]['outcome']=='UNKNOWN'


def test_fenced_commit_event_is_atomic_and_stale_writer_cannot_publish(setup):
    from reconai.core.execution import LostOwnership
    m=jobs.JobManager(setup['path'])
    jid=m.create_job('demo.example.test',payload={'actor_id':setup['admin']})
    claim=m.claim('worker',job_id=jid)
    assert m.start(jid,claim['claim_token'])
    result=assessment(True)
    result.execution_id=claim['job_uid']
    count=len(team.job_events(jid)['events'])
    with pytest.raises(LostOwnership):
        database.save_scan(result,job_id=jid,claim_token='stale')
    assert len(team.job_events(jid)['events'])==count
    sid=database.save_scan(result,job_id=jid,claim_token=claim['claim_token'])
    assert m.get_job(jid)['result_id']==sid
    assert team.job_events(jid)['events'][-1]['message']=='Assessment committed'
    database.save_scan(result)
    assert len(team.job_events(jid)['events'])==count+1


def test_journal_failure_rolls_back_workflow_and_job_transition(setup):
    with database.get_conn() as conn:
        conn.execute("CREATE TRIGGER fail_workflow BEFORE INSERT ON team_action_events BEGIN SELECT RAISE(ABORT,'fixture'); END")
    with pytest.raises(sqlite3.IntegrityError):
        team.update_action(setup['scan'],setup['rid'],setup['admin'])
    with database.get_conn() as conn:
        assert conn.execute('SELECT count(*) FROM team_actions').fetchone()[0]==0
    m=jobs.JobManager(setup['path'])
    jid=m.create_job('demo.example.test')
    with database.get_conn() as conn:
        conn.execute("CREATE TRIGGER fail_ledger BEFORE INSERT ON job_events BEGIN SELECT RAISE(ABORT,'fixture'); END")
    with pytest.raises(sqlite3.IntegrityError):
        m.request_cancel(jid)
    assert m.get_job(jid)['status']=='QUEUED'


def test_fresh_process_reads_committed_event_history(setup):
    import subprocess
    import sys
    jid=jobs.JobManager(setup['path']).create_job('demo.example.test')
    code="from pathlib import Path; from reconai.core.team import job_events; import sys,json; print(json.dumps(job_events(int(sys.argv[2]),db_path=Path(sys.argv[1]))))"
    result=subprocess.run([sys.executable,'-X','utf8','-c',code,str(setup['path']),str(jid)],capture_output=True,text=True,encoding='utf-8',check=True,timeout=30)
    assert json.loads(result.stdout)['events']==team.job_events(jid)['events']
