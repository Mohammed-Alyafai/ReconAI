"""Team workflow is human coordination, never assessment resolution or rescoring."""
import json
from datetime import date
from reconai.core import database, governance, history_store
from reconai.core.models import utcnow

STATES = ("OPEN", "ASSIGNED", "IN_PROGRESS", "READY_FOR_REASSESSMENT")

class Conflict(ValueError):
    pass


def upgrade(conn):
    from reconai.core.migrations import statements
    for sql in statements(SCHEMA):
        conn.execute(sql)


SCHEMA = """
CREATE TABLE team_actions (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 scan_id INTEGER NOT NULL REFERENCES scans(id), remediation_id TEXT NOT NULL,
 owner_id INTEGER REFERENCES users(id), due_date TEXT,
 state TEXT NOT NULL CHECK(state IN ('OPEN','ASSIGNED','IN_PROGRESS','READY_FOR_REASSESSMENT')),
 revision INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
 UNIQUE(scan_id,remediation_id)
);
CREATE TABLE team_action_events (
 id INTEGER PRIMARY KEY AUTOINCREMENT, action_id INTEGER NOT NULL REFERENCES team_actions(id),
 actor_id INTEGER NOT NULL REFERENCES users(id), occurred_at TEXT NOT NULL,
 revision INTEGER NOT NULL, before_json TEXT, after_json TEXT NOT NULL, note TEXT NOT NULL,
 UNIQUE(action_id,revision)
);
CREATE INDEX team_action_events_action ON team_action_events(action_id,id);
CREATE TABLE team_views (
 id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL REFERENCES users(id),
 name TEXT NOT NULL, target TEXT NOT NULL, created_at TEXT NOT NULL,
 UNIQUE(user_id,name)
);
CREATE TABLE job_events (
 id INTEGER PRIMARY KEY AUTOINCREMENT, job_id INTEGER NOT NULL REFERENCES jobs(id),
 occurred_at TEXT NOT NULL, event_type TEXT NOT NULL, state TEXT NOT NULL,
 stage TEXT NOT NULL, progress INTEGER NOT NULL, message TEXT NOT NULL, attempt INTEGER NOT NULL,
 outcome TEXT NOT NULL
);
CREATE INDEX job_events_job ON job_events(job_id,id);
CREATE TRIGGER team_events_no_update BEFORE UPDATE ON team_action_events
 BEGIN SELECT RAISE(ABORT,'Workflow events are append-only'); END;
CREATE TRIGGER team_events_no_delete BEFORE DELETE ON team_action_events
 BEGIN SELECT RAISE(ABORT,'Workflow events are append-only'); END;
CREATE TRIGGER job_events_no_update BEFORE UPDATE ON job_events
 BEGIN SELECT RAISE(ABORT,'Job events are append-only'); END;
CREATE TRIGGER job_events_no_delete BEFORE DELETE ON job_events
 BEGIN SELECT RAISE(ABORT,'Job events are append-only'); END;
CREATE TRIGGER job_events_insert AFTER INSERT ON jobs
 BEGIN
 INSERT INTO job_events(job_id,occurred_at,event_type,state,stage,progress,message,attempt,outcome)
 VALUES(NEW.id,strftime('%Y-%m-%dT%H:%M:%fZ','now'),'CREATED',NEW.status,'queue',NEW.progress,substr(coalesce(NEW.message,''),1,1000),NEW.attempts,'PENDING');
 END;
CREATE TRIGGER job_events_transition AFTER UPDATE OF status,progress,message,error ON jobs
 WHEN OLD.status IS NOT NEW.status OR OLD.progress IS NOT NEW.progress OR OLD.message IS NOT NEW.message OR OLD.error IS NOT NEW.error
 BEGIN
 INSERT INTO job_events(job_id,occurred_at,event_type,state,stage,progress,message,attempt,outcome)
 VALUES(NEW.id,strftime('%Y-%m-%dT%H:%M:%fZ','now'),
 CASE WHEN OLD.status IS NOT NEW.status THEN 'STATE_CHANGED' ELSE 'PROGRESS' END,NEW.status,
 CASE WHEN substr(NEW.message,1,1)='[' AND instr(NEW.message,']') BETWEEN 2 AND 40
 THEN substr(NEW.message,2,instr(NEW.message,']')-2) ELSE 'lifecycle' END,
 NEW.progress,substr(coalesce(NEW.message,''),1,1000),NEW.attempts,
 CASE WHEN NEW.status='PARTIAL' THEN 'WARNING' WHEN NEW.status='FAILED' THEN 'ERROR'
 WHEN NEW.status='COMPLETED' THEN 'SUCCESS' WHEN NEW.status='CANCELLED' THEN 'CANCELLED'
 WHEN NEW.status='RECOVERABLE' THEN 'RETRY_PENDING' ELSE 'PENDING' END);
 END;
INSERT INTO job_events(job_id,occurred_at,event_type,state,stage,progress,message,attempt,outcome)
 SELECT id,strftime('%Y-%m-%dT%H:%M:%fZ','now'),'MIGRATION_SNAPSHOT',status,'legacy',progress,
 'Current state at ledger installation; earlier stages are unavailable.',attempts,'UNKNOWN' FROM jobs;
"""


def _writer(conn, actor):
    user = conn.execute('SELECT role,active FROM users WHERE id=?',(actor,)).fetchone()
    if not user or not user['active'] or user['role'] not in {'admin','analyst'}:
        raise PermissionError('An active analyst or administrator is required.')


def update_action(scan_id, remediation_id, actor, *, owner=None, due=None, state='OPEN', note='', revision=0, request_id=None, db_path=None):
    if state not in STATES or not isinstance(note,str) or len(note)>2000:
        raise ValueError('Choose a workflow state and a note of at most 2000 characters.')
    if type(revision) is not int or revision<0 or (owner is not None and type(owner) is not int):
        raise ValueError('Invalid revision or owner.')
    if due:
        if not isinstance(due,str) or len(due)!=10 or date.fromisoformat(due).isoformat()!=due:
            raise ValueError('Use a YYYY-MM-DD due date.')
    else:
        due=None
    if state!='OPEN' and owner is None:
        raise ValueError('Assign an owner before moving this action forward.')
    if state=='OPEN' and owner is not None:
        raise ValueError('Choose Assigned or a later state when setting an owner.')
    with database.get_conn(db_path) as conn:
        conn.execute('BEGIN IMMEDIATE')
        _writer(conn,actor)
        if owner is not None:
            _writer(conn,owner)
        scan=conn.execute('SELECT remediation_provenance FROM scans WHERE id=?',(scan_id,)).fetchone()
        if not scan:
            raise LookupError('Assessment not found.')
        fixes=json.loads(scan[0] or '{}').get('remediations',[])
        if remediation_id not in {r['remediation_id'] for r in fixes}:
            raise ValueError('Choose a remediation from this saved assessment.')
        old=conn.execute('SELECT * FROM team_actions WHERE scan_id=? AND remediation_id=?',(scan_id,remediation_id)).fetchone()
        if (old['revision'] if old else 0)!=revision:
            raise Conflict('This action changed. Reload and review the latest update before saving.')
        now=utcnow()
        if old:
            aid=old['id']
            conn.execute('UPDATE team_actions SET owner_id=?,due_date=?,state=?,revision=revision+1,updated_at=? WHERE id=?',
                (owner,due,state,now,aid))
        else:
            aid=conn.execute('INSERT INTO team_actions(scan_id,remediation_id,owner_id,due_date,state,created_at,updated_at) VALUES(?,?,?,?,?,?,?)',
                (scan_id,remediation_id,owner,due,state,now,now)).lastrowid
        after=dict(conn.execute('SELECT * FROM team_actions WHERE id=?',(aid,)).fetchone())
        conn.execute('INSERT INTO team_action_events(action_id,actor_id,occurred_at,revision,before_json,after_json,note) VALUES(?,?,?,?,?,?,?)',
            (aid,actor,now,after['revision'],json.dumps(dict(old)) if old else None,json.dumps(after),note.strip()))
        governance.audit(conn,actor,'team.action.updated',aid,request_id,scan_id=scan_id,revision=after['revision'],state=state)
        return after


def save_view(actor,name,target,db_path=None):
    if not isinstance(name,str) or not 1<=len(name.strip())<=80 or not isinstance(target,str):
        raise ValueError('Use a view name of 1 to 80 characters and a saved target.')
    with database.get_conn(db_path) as conn:
        conn.execute('BEGIN IMMEDIATE')
        _writer(conn,actor)
        if not conn.execute('SELECT 1 FROM scans WHERE domain=? LIMIT 1',(target,)).fetchone():
            raise ValueError('Choose a saved assessment target.')
        exists=conn.execute('SELECT 1 FROM team_views WHERE user_id=? AND name=?',(actor,name.strip())).fetchone()
        if not exists and conn.execute('SELECT count(*) FROM team_views WHERE user_id=?',(actor,)).fetchone()[0]>=30:
            raise ValueError('Keep at most 30 saved views; remove one before adding another.')
        conn.execute('INSERT INTO team_views(user_id,name,target,created_at) VALUES(?,?,?,?) ON CONFLICT(user_id,name) DO UPDATE SET target=excluded.target',
            (actor,name.strip(),target,utcnow()))
        governance.audit(conn,actor,'team.view.saved',name.strip())


def remove_view(actor,view_id,db_path=None):
    with database.get_conn(db_path) as conn:
        conn.execute('BEGIN IMMEDIATE')
        _writer(conn,actor)
        if conn.execute('DELETE FROM team_views WHERE id=? AND user_id=?',(view_id,actor)).rowcount!=1:
            raise LookupError('Saved view not found for this account.')
        governance.audit(conn,actor,'team.view.removed',view_id)


def job_events(job_id,after=0,db_path=None):
    with database.get_conn(db_path) as conn:
        if not conn.execute('SELECT 1 FROM jobs WHERE id=?',(job_id,)).fetchone():
            raise LookupError('Job not found.')
        rows=[dict(r) for r in conn.execute('SELECT * FROM job_events WHERE job_id=? AND id>? ORDER BY id LIMIT 201',(job_id,after))]
        return {'events':rows[:200], 'has_more':len(rows)>200,'next_after':rows[min(len(rows),200)-1]['id'] if rows else after}


def workspace(actor,target='',scan_id=None,db_path=None):
    with database.get_conn(db_path) as conn:
        targets=[r[0] for r in conn.execute('SELECT DISTINCT domain FROM scans ORDER BY domain LIMIT 201')]
        views=[dict(r) for r in conn.execute('SELECT * FROM team_views WHERE user_id=? ORDER BY name',(actor,))]
        users=[dict(r) for r in conn.execute("SELECT id,display_name,role,active FROM users WHERE role IN ('admin','analyst') ORDER BY display_name")]
        scans=[dict(r) for r in conn.execute('SELECT id,domain,started_at,status FROM scans WHERE domain=? ORDER BY started_at DESC,id DESC LIMIT 51',(target,))] if target else []
        if scan_id is None and scans:
            scan_id=scans[0]['id']
        activity=[dict(r) for r in conn.execute('''SELECT e.id,e.occurred_at,e.note,e.actor_id,e.revision,a.scan_id,a.remediation_id,u.display_name
            FROM team_action_events e JOIN team_actions a ON a.id=e.action_id JOIN users u ON u.id=e.actor_id ORDER BY e.id DESC LIMIT 51''')]
        jobs=[dict(r) for r in conn.execute('SELECT id,domain,status,progress,message,updated_at FROM jobs ORDER BY id DESC LIMIT 51')]
        actions={r['remediation_id']:dict(r) for r in conn.execute('SELECT * FROM team_actions WHERE scan_id=?',(scan_id,))}
        for row in actions.values():
            events=[dict(e) for e in conn.execute('''SELECT e.*,u.display_name FROM team_action_events e JOIN users u ON u.id=e.actor_id
                WHERE action_id=? ORDER BY e.id DESC LIMIT 51''',(row['id'],))]
            row['history_more']=len(events)>50
            row['events']=events[:50]
    scan=database.get_scan(scan_id,db_path) if scan_id else None
    if scan_id and (not scan or scan['domain']!=target):
        raise ValueError('Select an assessment belonging to this target.')
    fixes=(scan.get('remediation_provenance') or {}).get('remediations',[]) if scan else []
    baseline=None
    if scan:
        with database.get_conn(db_path) as conn:
            baseline=conn.execute('SELECT id FROM scans WHERE domain=? AND (started_at<? OR (started_at=? AND id<?)) ORDER BY started_at DESC,id DESC LIMIT 1',
                (target,scan['started_at'],scan['started_at'],scan_id)).fetchone()
    comparison=history_store.compare(baseline[0],scan_id,db_path) if baseline else None
    queue=[r for r in comparison['findings']['records'] if r['state'] in {'NEW','CHANGED'}] if comparison else []
    return dict(targets=targets[:200],targets_more=len(targets)>200,views=views,users=users,scans=scans[:50],scans_more=len(scans)>50,
        target=target,scan=scan,fixes=fixes,actions=actions,states=STATES,activity=activity[:50],activity_more=len(activity)>50,
        jobs=jobs[:50],jobs_more=len(jobs)>50,comparison=comparison,queue=queue[:100],queue_more=len(queue)>100)
