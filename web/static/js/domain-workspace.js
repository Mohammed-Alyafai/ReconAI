import { apiFetch } from "./session.js";
import { esc } from "./investigation.js";
const normalize = value => String(value || "").trim().toLowerCase().replace(/\.$/, "");
const date = value => { const d=new Date(value);return value && Number.isFinite(d.getTime()) ? d.toLocaleString() : "Time unavailable"; };
export function groupDomains(scans) {
  const groups=new Map();
  for(const scan of scans) {const key=normalize(scan.domain);if(!key)continue;if(!groups.has(key))groups.set(key,[]);groups.get(key).push(scan);}
  return [...groups].map(([domain,rows])=>{rows.sort((a,b)=>String(b.started_at).localeCompare(String(a.started_at))||b.id-a.id);return {domain,scans:rows,latest:rows[0],completed:rows.find(r=>r.status==="COMPLETED")||null};});
}
export const aiLabel = ai => !ai ? "Checking" : ai.status==="unavailable" ? "AI status unavailable" : ai.status==="ready" ? ai.source==="llm" ? "AI ready" : "Engine fallback" : ai.status==="pending" ? "Analyzing" : ai.status==="not_generated" ? "Not requested" : "Failed";
export function createDomainWorkspace({state,navigate,selectScan,selectNode,refreshGraph,openRecord,renderAI}) {
  const home=document.getElementById("domain-portfolio"), header=document.getElementById("domain-workspace-header");
  let scans=[],jobs=[],analyses=new Map(),query="",sort="risk",busy=false,error=null,epoch=0;
  let lastLoaded = null;
  let theme="dark";
  try {theme=localStorage.getItem("reconai:appearance")||theme;}catch{}
  const applyTheme=()=>{document.documentElement.dataset.investigationTheme=theme;document.getElementById("workspace-theme").textContent=theme==="dark"?"Light theme":"Dark theme";};
  applyTheme();
  document.getElementById("workspace-theme").onclick=()=>{theme=theme==="dark"?"light":"dark";applyTheme();try{localStorage.setItem("reconai:appearance",theme);}catch{}};
  document.getElementById("all-domains").onclick=()=>navigate("portfolio");
  header.addEventListener("click",event=>{
    const nav=event.target.closest("[data-domain-nav]");if(nav){if(nav.dataset.domainNav==="explorer")document.body.dataset.mobilePanel="map";navigate(nav.dataset.domainNav);header.querySelector("details").open=false;}
    const tab=event.target.closest("button[data-mobile-panel]");if(tab){document.body.dataset.mobilePanel=tab.dataset.mobilePanel;header.querySelectorAll("[data-mobile-panel]").forEach(b=>b.setAttribute("aria-pressed",String(b===tab)));}
  });
  header.querySelector("select").onchange=event=>{const id=Number(event.target.value);if(scans.some(s=>s.id===id&&normalize(s.domain)===normalize(state.scanRecord?.domain)))selectScan(id);};
  home.addEventListener("input",event=>{if(event.target.id==="domain-search"){query=event.target.value;drawRows();}});
  home.addEventListener("change",event=>{if(event.target.id==="domain-sort"){sort=event.target.value;drawRows();}});
  home.addEventListener("click",async event=>{
    if(event.target.closest("[data-portfolio-refresh]")){load();return;}
    if(event.target.closest("[data-portfolio-new]")){document.getElementById("btn-start-scan").click();return;}
    const button=event.target.closest("[data-domain-scan]");if(!button)return;
    const section = button.dataset.domainView === "explorer" ? "explorer" : "overview";
    const id = Number(button.dataset.domainScan);
    state.dashboardTab = section;
    if (section === "explorer") {
      state.viewMode = "3d";
      state.graphMode = "surface";
    }
    await selectScan(id);

  });
  async function json(url){const res=await apiFetch(url),value=await res.json();if(!res.ok)throw new Error(value.error||"Unable to read saved data.");return value;}
  async function load(){
    if(busy)return;const token=++epoch;busy=true;error=null;draw();
    try {
      const rows=[];
      for(let offset=0;;offset+=200){const page=await json("/api/scans?limit=200&offset="+offset);if(!Array.isArray(page))throw new Error("Unexpected scan list response.");rows.push(...page);if(page.length<200)break;}
      if(token!==epoch)return;scans=[...new Map(rows.map(r=>[r.id,r])).values()];
      try{jobs=await json("/api/jobs?limit=100");}catch{jobs=null;}
      lastLoaded = new Date();
      busy=false;draw();sync();
      const queue=groupDomains(scans).map(g=>g.completed||g.latest);
      async function readNextStatus() {
        while (queue.length && token === epoch) {
          const scan = queue.shift();
          let result;
          try {
            result = await json("/api/scan/" + scan.id + "/ai-analysis");
          } catch {
            result = {status: "unavailable"};
          }
          if (token !== epoch) return;
          analyses.set(scan.id, result);
          const cell = home.querySelector('[data-domain-ai="' + scan.id + '"]');
          if (cell) cell.innerHTML = analysisCell(result);
        }
      }
      await Promise.all(Array.from({length: Math.min(4, queue.length)}, readNextStatus));
    }catch(e){if(token===epoch){error=e.message || "Request failed";busy=false;draw();}}
  }
  const scanAction = document.getElementById("btn-start-scan");

  function portfolioScanButton(label, className = "") {
    const permission = scanAction.disabled ? 'disabled aria-describedby="portfolio-scan-permission"' : '';
    return `<button type="button" class="${className}" data-portfolio-new ${permission}>${label}</button>`;
  }
  function draw(){
    const heading='<header class="portfolio-heading"><div><h1>Domains</h1><p>'+(scanAction.disabled?'Open a saved assessment to review its evidence.':'Select a domain to view its saved assessment, or start a new scan.')+'</p></div>'+portfolioScanButton('+ New scan','btn-primary')+'</header>'+(scanAction.disabled?'<p id="portfolio-scan-permission">'+esc(scanAction.title)+'</p>':'');
    const notice = error ? `<section class="portfolio-notice" role="alert">
      <div><h2>${lastLoaded ? "Couldn’t refresh assessments" : "Saved assessments unavailable"}</h2>
      <p>${lastLoaded ? "Showing the list from " + esc(lastLoaded.toLocaleTimeString([], {hour:"numeric", minute:"2-digit"})) + "." : "ReconAI couldn’t load the domain list. Retry to load your saved assessments."}</p></div>
      <button type="button" data-portfolio-refresh>Retry</button>
    </section>` : "";
    if (!lastLoaded) {
      const title = '<header class="portfolio-heading"><h1>Domains</h1></header>';
      home.innerHTML = title + (notice || '<p class="portfolio-loading" role="status">Loading saved assessments…</p>');
      return;
    }
    home.innerHTML = heading + notice + '<div class="portfolio-metrics"><div><b>'+groupDomains(scans).length+'</b><span>Scanned targets</span></div><div><b>'+scans.length+'</b><span>Saved assessments</span></div><div><b>'+(jobs?jobs.filter(j=>["QUEUED","CLAIMED","RUNNING","RECOVERABLE","CANCEL_REQUESTED"].includes(j.status)).length:"—")+'</b><span>Active jobs in recent queue</span></div></div><div class="portfolio-controls"><label>Find a domain<input id="domain-search" type="search" placeholder="Search scanned domains" value="'+esc(query)+'"></label><label>Sort by<select id="domain-sort"><option value="risk">Highest saved risk</option><option value="latest">Latest scan</option><option value="name">Domain name</option></select></label><button data-portfolio-refresh>Refresh</button></div><p class="portfolio-definition">Each target shows its latest completed assessment when available. Newer scan activity appears separately.</p>' + '<div id="domain-rows" aria-live="polite"></div>';
    home.querySelector("select").value=sort;drawRows();
  }
  function analysisCell(ai) {
    const summary = ai?.status === "ready" && ai.analysis?.executive_summary;
    const preview = typeof summary === "string" && summary.length
      ? "<p>" + esc(summary.slice(0, 200) + (summary.length > 200 ? "…" : "")) + "</p>"
      : "";
    return '<span class="analysis-state">' + esc(aiLabel(ai)) + '</span>' + preview;
  }
  function drawRows(){
    const out=home.querySelector("#domain-rows");if(!out)return;
    if(error && !scans.length){out.replaceChildren();return;}
    const groups=groupDomains(scans).filter(g=>g.domain.includes(query.toLowerCase().trim()));
    groups.sort((a,b)=>sort==="name"?a.domain.localeCompare(b.domain):sort==="latest"?String(b.latest.started_at).localeCompare(String(a.latest.started_at)):(b.completed?.risk_score??-1)-(a.completed?.risk_score??-1));
    out.innerHTML=groups.map(g=>{
      const s=g.completed||g.latest,ai=analyses.get(s.id);
      const running=(jobs||[]).find(j=>normalize(j.domain)===g.domain&&["QUEUED","CLAIMED","RUNNING","RECOVERABLE","CANCEL_REQUESTED"].includes(j.status));
      return '<article class="domain-row"><div class="domain-identity"><div><h2><button data-domain-scan="'+s.id+'">'+esc(g.domain)+'</button></h2><p>'+(g.completed?'Completed':'No completed scan · '+esc(s.status))+' #'+s.id+' · '+esc(date(s.started_at))+'</p>'+(g.latest.id!==s.id?'<p class="activity-note"><button type="button" data-domain-scan="'+g.latest.id+'">Open newer assessment #'+g.latest.id+'</button> · '+esc(g.latest.status)+'</p>':'')+(running?'<p class="activity-note">'+esc(running.status)+' · '+esc(running.progress)+'% · '+esc(running.message||'')+'</p>':'')+'</div></div><div class="domain-stat"><b>'+esc(g.completed?.risk_score??'Unavailable')+'</b><span>Saved risk / 100</span></div><div class="domain-stat"><b>'+esc(s.asset_count??'Unavailable')+'</b><span>Host observations</span></div><div class="domain-stat"><b>'+esc(s.critical_count??'—')+' / '+esc(s.high_count??'—')+'</b><span>Critical / high findings</span></div><div class="domain-ai" data-domain-ai="'+s.id+'">'+analysisCell(ai)+'</div><button data-domain-scan="'+s.id+'" data-domain-view="explorer" aria-label="Open map for '+esc(g.domain)+'">Open map</button></article>';
    }).join('')||'<div class="domain-empty"><h2>'+(scans.length?'No domains match this search.':(scanAction.disabled?'No saved assessments yet.':'Start with a domain you are authorized to assess.'))+'</h2>'+(!scans.length&&!error?(scanAction.disabled?'<p>Assessments appear here after an analyst saves a scan.</p>':'<p>Your saved domains, maps and findings will appear here.</p>')+portfolioScanButton('Start your first scan')+'':'')+'</div>';
  }
  function sync(){
    const mobilePanel = document.body.dataset.mobilePanel || "map";
    header.querySelectorAll("[data-mobile-panel]").forEach(button => button.setAttribute("aria-pressed", String(button.dataset.mobilePanel === mobilePanel)));
    const portfolio=state.dashboardTab==="portfolio";home.hidden=!portfolio;header.hidden=portfolio;document.body.dataset.domainHome=String(portfolio);
    const scan=state.scanRecord;document.getElementById("domain-workspace-title").textContent=state.loading?"Loading assessment…":scan?.domain||"Choose a domain";
    document.getElementById("domain-workspace-status").textContent=(scan?.status||"No assessment")+" · "+aiLabel(state.aiAnalysis);
    const select=header.querySelector("select"),rows=scans.filter(r=>normalize(r.domain)===normalize(scan?.domain));if(scan&&!rows.some(r=>r.id===scan.id))rows.unshift(scan);
    select.innerHTML=rows.map(r=>'<option value="'+r.id+'">#'+r.id+' · '+esc(date(r.started_at))+' · '+esc(r.status)+'</option>').join('');select.value=String(state.currentScanId||'');select.disabled=state.loading||!rows.length;
    header.querySelectorAll("[data-domain-nav]").forEach(b=>b.setAttribute("aria-current",b.dataset.domainNav===state.dashboardTab?"page":"false"));
    const findingsTab = header.querySelector('[data-domain-nav="findings"]');
    findingsTab.textContent = state.dashboardTab === "explorer" && state.mapOrigin ? "Back to finding" : "Findings";
    document.getElementById("show-domain-paths").setAttribute("aria-pressed",String(state.graphMode==="path"));
  }
  function contextual(){
    const node=state.data?.nodes?.find(n=>n.id===state.selectedNode),path=state.graphMode==="path"?state.data?.paths?.[state.activePathIndex]:null;
    const findings=(state.scanRecord?.findings||[]).filter(f=>path?(path.finding_ids||[]).includes(f.finding_id):!node||f.finding_id===node.finding_id||normalize(f.hostname)===normalize(node.name));
    const ai=state.aiAnalysis,risks=ai?.investigation?.top_risks||[],analysis=ai?.analysis||{};
    const narrative=path?analysis.path_narratives?.find(n=>n.path_id===path.path_id):null;
    const text=path?narrative?.attacker_narrative:node?risks.filter(r=>findings.some(f=>f.finding_id===r.finding_id)).map(r=>r.text).join(' '):analysis.executive_summary;
    const record=(kind,id,title)=>'<button data-context-record="'+kind+'" data-record-id="'+esc(id)+'">'+esc(title)+'</button>';
    const origin = state.mapOrigin;
    const sourceFinding = origin && node?.id === origin.nodeId && state.scanRecord.findings?.find(f => f.finding_id === origin.findingId);
    const selectedFindings = sourceFinding ? [sourceFinding] : findings;
    const fixes = (state.savedFixes || []).filter(fix => (!node && !path) ||
      selectedFindings.some(f => (fix.finding_ids || []).includes(f.finding_id) || fix.finding_id === f.finding_id));
    const html='<section class="context-intelligence"><div class="context-label"><span class="intelligence-mark">AI</span><span>RECONAI / INVESTIGATION</span><span class="analysis-state">'+esc(aiLabel(ai))+'</span></div><h1>'+esc(path?.path_id||node?.name||state.scanRecord.domain)+'</h1><p class="context-kind">'+esc(path?'Potential attack path · unverified':node?node.type:'Domain overview · scan #'+state.currentScanId)+'</p>'+(sourceFinding ? '<div class="overview-observation"><strong>Selected finding</strong><p>' + record('finding', sourceFinding.finding_id, sourceFinding.title || sourceFinding.finding_id) + '</p></div>' : '')+(node||path?'<button data-context-clear>← Whole domain</button>':'')+'<label class="context-asset-picker">Select an asset<select id="context-asset-select"><option value="">Whole domain</option>'+(state.data?.nodes||[]).filter(n=>['TARGET','DOMAIN','SUBDOMAIN','IP_ADDRESS'].includes(n.type)).map(n=>'<option value="'+esc(n.id)+'" '+(n.id===node?.id?'selected':'')+'>'+esc(n.name)+'</option>').join('')+'</select></label><h2>'+(ai?.source==='llm'?'Saved AI inference':ai?.status==='ready'?'Saved deterministic explanation':'Analysis status')+'</h2><p>'+esc(text||(node?'No asset-specific AI explanation was saved. Review the observations below.':path?'No AI narrative was saved for this path. Its evidence and prerequisites remain available.':ai?.error||'No saved explanation is available. The map and findings remain usable.'))+'</p><h2>Supporting records</h2><p>'+findings.length+' linked finding(s). Inferred relationships and CVE applicability still require validation.</p><div class="context-records">'+findings.slice(0,3).map(f=>record('finding',f.finding_id,f.severity+' · '+f.title)).join('')+'</div><h2>Recommended next action</h2>'+(fixes[0]?record('fix',fixes[0].remediation_id,fixes[0].title||fixes[0].remediation_id)+'<p>Saved priority '+esc(fixes[0].priority_rank)+'. Path Impact is a modeled estimate, not a verified deployed fix.</p>':'<p>Inspect coverage and evidence before deciding that exposure is resolved.</p>')+'<details><summary>Evidence and limitations</summary><p>External reconnaissance does not prove successful exploitation, credentials, or internal access.</p><p>Scan #'+state.currentScanId+' · '+esc(ai?.provider||'No provider recorded')+' · revision '+esc(ai?.revision||'not saved')+'</p>'+findings.map(f=>record('finding',f.finding_id,f.finding_id+' · '+(f.fact_kind||'Not classified'))).join('')+'</details><section class="context-questions"><h2>Ask ReconAI</h2><p>Answers from this saved context; no new model call.</p>'+['Why is this important?','What evidence supports this?','What should I fix first?','What remains uncertain?','What changed since the previous scan?'].map((q,i)=>'<button data-context-question="'+i+'">'+q+'</button>').join('')+'<p id="context-answer" role="status"></p></section><details class="context-provider" '+(state.contextProviderOpen?'open':'')+'><summary>AI provider and analysis controls</summary>'+renderAI()+'</details></section>';
    return {html, findings:selectedFindings, fix:fixes[0]};
  }
  document.addEventListener("toggle",e=>{if(e.target.matches('.context-provider'))state.contextProviderOpen=e.target.open;},true);
  function enhance(){
    sync();if(!['explorer','paths'].includes(state.dashboardTab)||state.loading||state.graphPending||!state.scanRecord)return;
    const content=document.getElementById('dashboard-content');if(content.querySelector('.context-intelligence'))return;
    const advanced=document.createElement('details');advanced.className='investigation-advanced';advanced.innerHTML='<summary>Paths, evidence and advanced map controls</summary>';
    while(content.firstChild)advanced.append(content.firstChild);
    const {html,findings,fix}=contextual();content.insertAdjacentHTML('afterbegin',html);content.append(advanced);
    const mapNotice = advanced.querySelector(':scope > .empty-state');
    if (mapNotice) content.prepend(mapNotice);
    advanced.open=state.dashboardTab==='paths'||state.graphMode==='path'||!state.data?.available||!!state.loadErrors?.length;
    const clear=()=>{state.selectedNode=null;state.graphMode='surface';state.activePathIndex=-1;refreshGraph();navigate('explorer');};
    content.querySelector('[data-context-clear]')?.addEventListener('click',clear);
    content.querySelector('#context-asset-select').onchange=e=>{const node=state.data?.nodes.find(n=>n.id===e.target.value);if(node)selectNode(node);else clear();};
    content.querySelectorAll('[data-context-record]').forEach(b=>b.onclick=()=>openRecord(b.dataset.contextRecord,b.dataset.recordId));
    content.querySelectorAll('[data-context-question]').forEach(b=>b.onclick=()=>{const i=Number(b.dataset.contextQuestion);const answers=['This selection has '+findings.length+' saved findings. Inspect severity and saved priority; exposure is not proof of exploitation.','Supporting records: '+(findings.map(f=>f.finding_id).join(', ')||'No linked finding IDs were retained.')+'. Use the evidence links above.',fix ? (fix.title || fix.remediation_id) + (fix.priority_rank != null ? ' · Saved priority ' + fix.priority_rank : '') : 'No remediation was saved for this selection.','Coverage, CVE applicability, credentials and path prerequisites may remain unverified. Review saved evidence and limitations.','Open Compare to inspect deterministic differences and coverage for this domain.'];const answer = content.querySelector('#context-answer');
      answer.textContent = answers[i];
      if (i === 2 && fix) {
        const link = document.createElement('button');
        link.type = 'button';
        link.textContent = 'View saved remediation';
        link.dataset.answerFix = fix.remediation_id;
        link.onclick = () => {
          openRecord('fix', fix.remediation_id);
          document.getElementById('details-panel')._returnFocus = link;
          document.getElementById('close-details').focus();
        };
        answer.append(' ', link);
      }
      if(i===4)navigate('changes');});
  }
  document.addEventListener('visibilitychange',()=>{if(document.hidden){state.graph3d?.pauseAnimation();state.graph2d?.pauseAnimation();}});
  draw();return {load,enhance,refresh:()=>{if(state.dashboardTab==='portfolio'&&!busy)load();}};
}
