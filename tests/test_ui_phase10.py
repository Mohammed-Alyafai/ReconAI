"""Pure frontend projections preserve saved security contracts and references."""
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def javascript(source):
    module = (ROOT / 'web/static/js/investigation.js').as_uri()
    completed = subprocess.run(['node', '--input-type=module', '-e',
        f"import {{mapSavedGraph,impactMembership,esc,searchIndex}} from {json.dumps(module)};\n" + source],
        cwd=ROOT, text=True, capture_output=True, timeout=20, check=True)
    return json.loads(completed.stdout)


def test_typed_graph_mapping_copies_identity_order_and_metrics():
    data = javascript("""
        const saved={available:true,graph:{nodes:[{node_id:'N-x',type:'SERVICE',label:'TLS',risk_score:7.125}],
            edges:[{edge_id:'E-x',source:'N-x',target:'N-y',type:'HAS_FINDING'}]},
            paths:[{path_id:'AP-x',node_ids:['N-x','N-y'],edge_ids:['E-x'],risk:39.7375,confidence:0,steps:[]}],
            completeness:{partial:true,truncated:true}};
        const before=JSON.stringify(saved), graph=mapSavedGraph(saved);
        console.log(JSON.stringify({unchanged:JSON.stringify(saved)===before,node:graph.nodes[0],
            link:graph.links[0],path:graph.paths[0],completeness:graph.completeness}));
    """)
    assert data['unchanged']
    assert data['node']['id'] == 'N-x'
    assert data['node']['risk_score'] == 7.125
    assert data['link']['edge_id'] == 'E-x'
    assert data['path']['nodes'] == ['N-x', 'N-y']
    assert data['path']['risk'] == 39.7375 and data['path']['confidence'] == 0
    assert data['completeness'] == {'partial': True, 'truncated': True}


def test_missing_graph_never_fabricates_paths():
    data = javascript("console.log(JSON.stringify(mapSavedGraph({available:false,completeness:{historical_paths_absent:true}})))")
    assert data['nodes'] == [] and data['links'] == [] and data['paths'] == []
    assert data['completeness']['historical_paths_absent']


def test_shared_edge_keeps_every_saved_remediation_effect():
    data = javascript("""
        const paths=['a','b','c'].map(id=>({path_id:id,node_ids:['N-shared',id],edge_ids:['E-shared',id]}));
        const fix={path_effects:[{path_id:'a',status:'BROKEN'},{path_id:'b',status:'WEAKENED'},{path_id:'c',status:'UNAFFECTED'}]};
        const before=JSON.stringify(fix);const map=impactMembership(paths,fix);
        console.log(JSON.stringify({shared:[...map.edges.get('E-shared')],node:[...map.nodes.get('N-shared')],unchanged:before===JSON.stringify(fix)}));
    """)
    assert data['shared'] == ['BROKEN', 'WEAKENED', 'UNAFFECTED']
    assert data['node'] == data['shared'] and data['unchanged']


def test_html_escaping_and_search_types_use_existing_ids():
    data = javascript("""
        const state={data:{nodes:[{id:'N-port',name:'443',type:'PORT'}],paths:[{path_id:'AP-real'}]},
            scanRecord:{findings:[{finding_id:'F-real',title:'<img src=x onerror=alert(1)>'}],services:[],cves:[]},
            savedFixes:[{remediation_id:'RM-real',title:'Fix'}]};
        console.log(JSON.stringify({escaped:esc('<script>"&'),rows:searchIndex(state).map(r=>[r.kind,r.id])}));
    """)
    assert data['escaped'] == '&lt;script&gt;&quot;&amp;'
    assert data['rows'] == [['node', 'N-port'], ['finding', 'F-real'], ['path', 'AP-real'], ['fix', 'RM-real']]


def test_search_never_serializes_renderer_scene_objects():
    data = javascript("""
        const state={data:{nodes:[{id:'N-safe',name:'Host',type:'DOMAIN',__group:{toJSON(){throw Error('Renderer serialization forbidden')}}}],paths:[]},scanRecord:{},savedFixes:[]};
        console.log(JSON.stringify(searchIndex(state).map(r=>r.id)));
    """)
    assert data == ['N-safe']
