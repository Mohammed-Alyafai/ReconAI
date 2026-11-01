/** Tab-local, authenticated-session-scoped presentation preferences; never evidence. */
export async function createPreferences(state) {
  const prefix = 'reconai:workspace:v1:';
  const sections = ['overview','assets','findings','services','vulnerabilities','paths','fixes','ai','explorer','changes','history','reports','footprint','impact'];
  const fields = ['viewQuery','viewFilter','viewSort','findingQuery','findingSeverity','findingAsset','findingCategory','graphQuery','graphSeverity','nodeType'];
  let key, data = {version:1, assessments:{}};
  try {
    const token = document.querySelector('meta[name="csrf-token"]')?.content;
    if (!token) throw new Error('No session');
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(token));
    key = prefix + Array.from(new Uint8Array(digest), b=>b.toString(16).padStart(2,'0')).join('');
    for (const stored of Object.keys(sessionStorage)) if (stored.startsWith(prefix) && stored !== key) sessionStorage.removeItem(stored);
    const saved = JSON.parse(sessionStorage.getItem(key) || 'null');
    if (saved?.version === 1 && saved.expires > Date.now() && saved.assessments && typeof saved.assessments === 'object') data = saved;
  } catch { key = null; }
  const clean = row => {
    const out = {};
    for (const field of fields) out[field] = typeof row?.[field] === 'string' ? row[field].slice(0,300) : '';
    out.viewSort = out.viewSort === 'name' ? 'name' : 'saved';
    out.pathMembersOnly = row?.pathMembersOnly === true;
    return out;
  };
  function save() {
    if (!state.scanRecord || state.loading || !Number.isSafeInteger(Number(state.currentScanId)) || !sections.includes(state.dashboardTab)) return;
    const id = String(state.currentScanId), previous = data.assessments[id] || {};
    const views = {...previous.views, [state.dashboardTab]: clean(state)};
    data.assessments[id] = {views, section:state.dashboardTab, dimension:state.viewMode === '2d' ? '2d' : '3d',
      context: state.investigationContext?.assessment === state.currentScanId ? state.investigationContext : null};
    data.last = id;
    const keys = Object.keys(data.assessments).filter(k=>k!==id);
    while (keys.length >= 20) delete data.assessments[keys.shift()];
    data.expires = Date.now() + 8*60*60*1000;
    try { if (key) sessionStorage.setItem(key, JSON.stringify(data)); } catch { /* Storage-disabled mode remains usable. */ }
  }
  function restore() { Object.assign(state, clean(data.assessments[String(state.currentScanId)]?.views?.[state.dashboardTab])); }
  return {save, restore,
    last: () => {
      const id=Number(data.last), row=data.assessments[data.last];
      return Number.isSafeInteger(id) && id>0 && sections.includes(row?.section) ? {id, section:row.section, dimension:row.dimension === '2d' ? '2d' : '3d'} : null;
    },
    context: () => data.assessments[String(state.currentScanId)]?.context,
    clear: () => { data = {version:1, assessments:{}}; try { if(key) sessionStorage.removeItem(key); } catch {} }
  };
}
