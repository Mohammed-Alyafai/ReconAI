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
    content.innerHTML=`<header class="view-heading"><h1>Reports</h1><p>Assessment #${esc(id)}${options?.target ? " · " + esc(options.target) : ""}</p></header>${loading?'<p role="status">Loading saved report options…</p>':error?`<div role="alert" class="load-error">${esc(error)} <button id="report-retry">Retry report options</button></div>`:options?`<form id="report-form" class="report-form"><label>Report type<select id="report-type" aria-describedby="report-description"><option value="executive">Executive briefing</option><option value="technical">Technical assessment</option></select></label><p class="muted" id="report-description"></p><label>Classification<select id="report-classification"><option>CONFIDENTIAL</option><option>INTERNAL USE</option></select></label><section><h2>Include in the PDF</h2><label class="check-row"><input type="checkbox" id="report-ai" ${options.ai_revisions.length?'':'disabled'}> Include a saved AI explanation</label><label>AI attachment revision<select id="report-ai-revision" disabled><option value="">Choose a saved version</option>${options.ai_revisions.map(r=>`<option value="${r.revision}">Revision ${r.revision} · ${esc(r.source)} · ${esc(r.provider || 'Not recorded')} / ${esc(r.model || 'Not recorded')}</option>`).join('')}</select></label><p class="muted">${options.ai_revisions.length?'Uses an existing explanation from this assessment.':'No saved AI attachment is available. Reports work without AI.'}</p><label class="check-row"><input type="checkbox" id="report-history"> Compare with an earlier assessment</label><label>Earlier assessment<select id="report-baseline" disabled><option value="">Select an earlier saved assessment</option></select></label></section><button id="report-download" class="btn-primary" type="submit">Download PDF</button><p id="report-message" role="status" aria-live="polite"></p></form>`:''}`;
    const syncAudience = () => {
      const type = content.querySelector('#report-type')?.value;
      const description = content.querySelector('#report-description');
      if (description) description.textContent = type === 'technical'
        ? 'Includes assets, findings and the evidence behind each recommendation.'
        : 'Summarizes the main risks and recommended actions for management.';
      const download = content.querySelector('#report-download');
      if(download) download.textContent = `Download ${type} PDF`;
    };
    content.querySelector('#report-type')?.addEventListener('change',syncAudience);
    syncAudience();
    content.querySelector('#report-retry')?.addEventListener('click',load);
    content.querySelector('#report-ai')?.addEventListener('change',e=>{content.querySelector('#report-ai-revision').disabled=!e.target.checked;});
    let historyRequest = 0;
    content.querySelector('#report-history')?.addEventListener('change', async event => {
      const toggle = event.currentTarget;
      const picker = content.querySelector('#report-baseline');
      const message = content.querySelector('#report-message');
      const revision = ++historyRequest;
      const current = () => revision === historyRequest && toggle.isConnected && toggle.checked && active();
      picker.disabled = true;
      message.textContent = '';
      if (!toggle.checked) return;
      try {
        if (!history) {
          message.textContent = 'Loading earlier assessments…';
          const data = await fetchJson(`/api/scan/${id}/history`);
          if (!current()) return;
          history = data;
        }
        const earlier = history.entries.filter(row => row.id !== id);
        const previous = picker.value;
        picker.replaceChildren(new Option('Choose an earlier assessment', ''));
        for (const row of earlier) {
          picker.add(new Option(`#${row.id} · ${row.started_at} · ${row.status}`, row.id));
        }
        picker.value = previous;
        picker.disabled = !earlier.length;
        message.textContent = earlier.length ? '' : 'No earlier assessment is available. Turn off comparison to download this report.';
      } catch (error) {
        if (current()) message.textContent = error.message;
      }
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
