import { esc } from "./investigation.js";
export function setupScanJourney() {
 const modal=document.getElementById("scan-modal"),confirm=document.getElementById("btn-confirm-scan"),body=modal.querySelector(".modal-body"),target=document.getElementById("modal-domains"),mode=document.getElementById("modal-mode");
 const nmapLabel=document.getElementById("scan-policy-options").dataset.nmapAvailable==="1"
   ? "Available: Nmap re-checks every port ReconAI measures on in-scope hosts."
   : "Unavailable on this server. The native port check will still run.";
 const subfinderLabel=document.getElementById("scan-policy-options").dataset.subfinderAvailable==="1"
   ? "subfinder runs as a second, passive source and is compared with ReconAI's results."
   : "subfinder is not installed. ReconAI's own discovery still runs.";
 const tlsLabel=document.getElementById("scan-policy-options").dataset.sslyzePresent==="1"
   ? "ReconAI system trust and SSLyze Mozilla trust, when a peer chain is available."
   : "ReconAI system trust. The optional SSLyze environment is missing.";
 const groups=[...body.querySelectorAll(":scope > .input-group")],profiles=JSON.parse(document.getElementById("scan-policy-options").textContent);
 let step=0;
 const steps=document.createElement("nav");steps.className="scan-journey-steps";steps.setAttribute("aria-label","New scan steps");steps.innerHTML='<span>1 · Target</span><span>2 · Options</span><span>3 · Review & start</span>';body.prepend(steps);
 const review=document.createElement("section");review.id="scan-scope-review";body.append(review);
 const back=document.createElement("button");back.type="button";back.id="scan-journey-back";back.textContent="Back";back.className="btn-secondary";confirm.before(back);
 const targets=()=>[...new Set(target.value.split(/[\n,;]+/).map(v=>v.trim().toLowerCase()).filter(Boolean))];
 const error=document.getElementById("scan-form-error");
 function show(){
   groups.forEach(g=>g.hidden=step===2||(g.contains(mode)?step!==1:step!==0));review.hidden=step!==2;back.hidden=step===0;confirm.textContent=step===2?"Start scan":"Continue";
   steps.querySelectorAll("span").forEach((el,i)=>el.setAttribute("aria-current",i===step?"step":"false"));
   if(step===2){const policy=profiles[mode.value];review.innerHTML='<h3>Review the assessment scope</h3><h4>Submitted targets</h4><ul>'+targets().map(t=>'<li>'+esc(t)+'</li>').join('')+'</ul><dl><dt>Profile</dt><dd>'+esc(mode.options[mode.selectedIndex].text)+'</dd><dt>Host limit per target</dt><dd>'+policy.max_hosts+'</dd><dt>Port scanner</dt><dd>ReconAI TCP scanner</dd><dt>Nmap TCP comparison</dt><dd>'+nmapLabel+'</dd><dt>Subdomain cross-check</dt><dd>'+subfinderLabel+'</dd><dt>TLS certificate checks</dt><dd>'+tlsLabel+'</dd><dt>TCP ports</dt><dd>'+policy.ports.map(esc).join(', ')+'</dd><dt>Subdomain discovery</dt><dd>'+(policy.discover_subdomains?'Enabled within the submitted target boundary':'Disabled; submitted host only')+'</dd><dt>DNS brute force</dt><dd>'+(policy.use_bruteforce?'Enabled':'Disabled')+'</dd><dt>HTTP technology checks</dt><dd>'+(policy.probe_http?'Enabled':'Disabled')+'</dd><dt>CVE intelligence</dt><dd>'+(policy.enrich_cves?'Enabled':'Disabled')+'</dd></dl><h4>Safety limits</h4><p>Only names inside the submitted domains are probed. Private, loopback, link-local and metadata addresses remain blocked by the engine.</p><p>Failed or skipped checks remain incomplete evidence. Scan completion is separate from AI analysis completion.</p>';}
 }
 confirm.addEventListener("click",event=>{
  if(step===2)return;event.preventDefault();event.stopImmediatePropagation();
  if(step===0){let message='';if(!targets().length||targets().length>20)message='Enter between 1 and 20 domain targets.';if(message){error.textContent=message;error.classList.remove('hidden');return;}}
  error.classList.add('hidden');step++;show();(step===1?mode:confirm).focus();
 },true);
 back.onclick=()=>{step=Math.max(0,step-1);show();(step===0?target:mode).focus();};
 for(const id of ['btn-start-scan','nav-new-scan'])document.getElementById(id).addEventListener('click',()=>{if(!document.getElementById('scan-progress').classList.contains('hidden'))return;step=0;show();});
 show();
}
