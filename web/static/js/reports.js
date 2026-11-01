/* Report controls select saved snapshots; the server owns all report semantics. */
import {esc} from './investigation.js';
import {apiFetch} from './session.js';

export function createReports({state,content,fetchJson}) {
  let id,selection,epoch=0,options=null,error=null,loading=false,history=null,controller=null;
  const active=()=>state.dashboardTab==='reports' && id===state.currentScanId;
  async function load() {
    id=state.currentScanId;selection=state.scanRequest;
    const request=++epoch;
    controller?.abort();controller=null;loading=true;error=null;options=null;history=null;draw();
    try {
      const result=await fetchJson(`/api/scan/${id}/report-options`);
      if(request!==epoch || selection!==state.scanRequest)return;
      options=result;
    } catch(e){if(request===epoch)error=e.message;}
    if(request===epoch){loading=false;if(active())draw();}
  }
  function draw() {
    if(!active())return;
    content.innerHTML=`<header class="view-heading"><span class="eyebrow">Share / saved assessment #${esc(id)}</span><h1>Reports</h1><p>Evidence-backed PDFs for management and technical teams. Reports preserve saved scores, paths, priorities and uncertainty.</p></header>${loading?'<p role="status">Loading saved report options…</p>':error?`<div role="alert" class="load-error">${esc(error)} <button id="report-retry">Retry report options</button></div>`:options?`<form id="report-form" class="report-form"><div class="report-audiences" role="group" aria-label="Choose report audience"><button type="button" data-report-audience="executive" aria-pressed="true"><span class="eyebrow">01 / LEADERSHIP</span><strong>Executive briefing</strong><span>Exposure, major risks and priority decisions. A concise view for management.</span><small>Posture · Business context · Actions</small></button><button type="button" data-report-audience="technical" aria-pressed="false"><span class="eyebrow">02 / SECURITY TEAM</span><strong>Technical assessment</strong><span>Inspect assets, vulnerabilities, modeled paths and the evidence behind each recommendation.</span><small>Assets · Evidence · Remediation</small></button></div><label>Report type<select id="report-type"><option value="executive">Executive — posture and decisions</option><option value="technical">Technical — evidence and relationships</option></select></label><label>Classification<select id="report-classification"><option>CONFIDENTIAL</option><option>INTERNAL USE</option></select></label><section><h2>Optional saved context</h2><label class="check-row"><input type="checkbox" id="report-ai" ${options.ai_revisions.length?'':'disabled'}> Include a saved explanatory attachment</label><label>AI attachment revision<select id="report-ai-revision" disabled><option value="">Select an explicit saved revision</option>${options.ai_revisions.map(r=>`<option value="${r.revision}">Revision ${r.revision} · ${esc(r.source)} · ${esc(r.provider || 'Not recorded')} / ${esc(r.model || 'Not recorded')}</option>`).join('')}</select></label><p class="muted">${options.ai_revisions.length?'AI is explanatory and non-authoritative. No generation is triggered.':'No saved AI attachment is available. Reports work without AI.'}</p><label class="check-row"><input type="checkbox" id="report-history"> Include historical comparison</label><label>History baseline<select id="report-baseline" disabled><option value="">Select an earlier saved assessment</option></select></label></section><aside class="assessment-note">Downloads describe assessment #${esc(id)} (${esc(options.target)}). Missing checks remain unknown. Modeled remediation effects are not deployed changes. Long evidence and large object collections use explicit, documented bounds.</aside><button id="report-download" class="btn-primary" type="submit">Download PDF</button><p id="report-message" role="status" aria-live="polite"></p></form>`:''}`;
    const syncAudience = () => {
      const type = content.querySelector('#report-type')?.value;
      content.querySelectorAll('[data-report-audience]').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.reportAudience===type)));
      const download = content.querySelector('#report-download');
      if(download) download.textContent = `Download ${type} PDF`;
    };
    content.querySelectorAll('[data-report-audience]').forEach(b=>b.onclick=()=>{content.querySelector('#report-type').value=b.dataset.reportAudience;syncAudience();});
    content.querySelector('#report-type')?.addEventListener('change',syncAudience);
    syncAudience();
    content.querySelector('#report-retry')?.addEventListener('click',load);
    content.querySelector('#report-ai')?.addEventListener('change',e=>{content.querySelector('#report-ai-revision').disabled=!e.target.checked;});
    content.querySelector('#report-history')?.addEventListener('change',async e=>{
      const picker=content.querySelector('#report-baseline'),message=content.querySelector('#report-message');
      picker.disabled=!e.target.checked;
      if(!e.target.checked||history)return;
      const request=epoch,scan=id,selected=selection;message.textContent='Loading earlier saved assessments…';
      try {
        const data=await fetchJson(`/api/scan/${scan}/history`);
        if(request!==epoch || selected!==state.scanRequest || !active())return;
        history=data;
        picker.innerHTML='<option value="">Select an earlier saved assessment</option>'+data.entries.filter(r=>r.id!==scan).map(r=>`<option value="${r.id}">#${r.id} · ${esc(r.started_at)} · ${esc(r.status)}</option>`).join('');
        message.textContent=data.entries.length>1?'Select a baseline. Comparison confidence will be included in the PDF.':'No earlier assessment is available; uncheck history to continue.';
      }catch(e){if(request===epoch && active())message.textContent=e.message;}
    });
    content.querySelector('#report-form')?.addEventListener('submit',async e=>{
      e.preventDefault();
      const current=id,request=epoch,selected=selection,message=content.querySelector('#report-message');
      const params=new URLSearchParams({type:content.querySelector('#report-type').value,classification:content.querySelector('#report-classification').value});
      const ai=content.querySelector('#report-ai').checked,includeHistory=content.querySelector('#report-history').checked;
      if(ai&&!content.querySelector('#report-ai-revision').value){message.textContent='Select a saved AI revision.';return;}
      if(includeHistory&&!content.querySelector('#report-baseline').value){message.textContent='Select an earlier saved history baseline.';return;}
      if(ai){params.set('include_ai','1');params.set('ai_revision',content.querySelector('#report-ai-revision').value);}
      if(includeHistory){params.set('include_history','1');params.set('baseline',content.querySelector('#report-baseline').value);}
      const button=content.querySelector('#report-download');button.disabled=true;message.textContent=`Generating PDF from saved assessment #${current}…`;
      controller?.abort();controller=new AbortController();
      try {
        const response=await apiFetch(`/api/scan/${current}/report?${params}`,{signal:controller.signal});
        if(!response.ok){const data=await response.json();throw new Error(data.error||'Report generation failed');}
        const blob=await response.blob();
        if(request!==epoch||selected!==state.scanRequest||!active())return;
        const name=response.headers.get('Content-Disposition')?.match(/filename="?([^";]+)"?/)?.[1] || `ReconAI_assessment_${current}.pdf`;
        const url=URL.createObjectURL(blob),a=document.createElement('a');a.href=url;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
        message.textContent=`PDF downloaded for saved assessment #${current}.`;
      }catch(e){if(request===epoch&&active())message.textContent=e.name==='AbortError'?'Report download cancelled.':e.message;}
      finally{if(request===epoch&&active())button.disabled=false;}
    });
  }
  return {render(){if(id!==state.currentScanId||selection!==state.scanRequest)load();else if(!content.querySelector('#report-form'))draw();}};
}
