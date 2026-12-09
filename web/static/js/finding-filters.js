/** Shared list/export filtering of saved findings; no derived security state. */
export function filterFindings(rows, state, query = state.findingQuery || "") {
  const text = query.toLowerCase();
  return rows.filter(f => (!state.findingSeverity || (f.severity || "unknown").toLowerCase() === state.findingSeverity)
    && (!state.findingAsset || (f.hostname || "Not saved") === state.findingAsset)
    && (!state.findingCategory || (f.category || "Not saved") === state.findingCategory)
    && (!text || JSON.stringify(f).toLowerCase().includes(text)));
}
