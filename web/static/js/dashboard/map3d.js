/* ReconAI attack map: 3D force graph of the SAVED assessment graph (never re-derived here).
 *
 * Presentation only. Node colour = node type; halo colour = the severity of saved findings on
 * that node or (marked "inherited") on the findings/vulnerabilities directly attached to it.
 * The synthetic "Internet" node only links to services the scan observed as public entry points.
 */
import { NODE_ROLES, drawRoleIcon, iconSvg } from "../node-icons.js";
import { esc, SEV_COLOR, sevKey, sevRank } from "./core.js";

let lib;
const loadLib = () => (lib ||= import("../../vendor/graphs.js"));

export const TYPE_STYLE = {
  internet:         { label: "Internet",          color: "#8f9cff", size: 13, tier: 290 },
  TARGET:           { label: "Target",            color: "#5dc9b0", size: 14, tier: 200 },
  DOMAIN:           { label: "Domain",            color: "#5dc9b0", size: 11, tier: 200 },
  SUBDOMAIN:        { label: "Subdomain",         color: "#46b3d8", size: 9,  tier: 120 },
  host:             { label: "Host",              color: "#46b3d8", size: 9,  tier: 120 },
  IP_ADDRESS:       { label: "IP address",        color: "#8a7cf0", size: 6.5, tier: 45 },
  SERVICE:          { label: "Service",           color: "#4f8cf0", size: 6.5, tier: -30 },
  PORT:             { label: "Port",              color: "#6f7f96", size: 4.5, tier: -30 },
  TECHNOLOGY:       { label: "Technology",        color: "#b07cf0", size: 6,  tier: -105 },
  VULNERABILITY:    { label: "Vulnerability",     color: "#f0506e", size: 7.5, tier: -185 },
  SECURITY_FINDING: { label: "Security finding",  color: "#f5894a", size: 6,  tier: -185 },
  MITRE_TECHNIQUE:  { label: "MITRE technique",   color: "#e05fb0", size: 7.5, tier: -265 },
};
const ICON_FOR = { host: "SUBDOMAIN", internet: "internet" };
const STRUCTURAL = new Set(["SUBDOMAIN_OF", "RESOLVES_TO", "HOSTS", "RELATED_TO", "shared_host"]);
const RISK_EDGES = new Set(["HAS_FINDING", "AFFECTED_BY", "USES", "RUNS", "EXPOSES"]);
const style = (t) => TYPE_STYLE[t] || TYPE_STYLE.host;
/** Simple view hides the plumbing (IPs, services, ports, techniques) and joins what is left directly. */
export const SIMPLE_HIDDEN = new Set(["IP_ADDRESS", "SERVICE", "PORT", "MITRE_TECHNIQUE"]);
const HOST_TYPES = new Set(["SUBDOMAIN", "host", "TARGET", "DOMAIN"]);
const endpointId = (v) => (typeof v === "object" && v ? v.id : v);

/** Links for the simple view: every pair of kept nodes joined through hidden nodes only. */
export function contractedLinks(nodes, links, keepNode = (n) => !SIMPLE_HIDDEN.has(n.type)) {
  const byId = new Map(nodes.map((n) => [n.id, n]));
  const keep = (n) => n && keepNode(n);
  // A weakness already wired directly to a kept node (e.g. its software) needs no extra shortcut.
  const anchored = new Set();
  for (const l of links) {
    const a = byId.get(endpointId(l.source)), b = byId.get(endpointId(l.target));
    if (keep(a) && keep(b)) for (const x of [a, b]) if (["VULNERABILITY", "SECURITY_FINDING"].includes(x.type)) anchored.add(x.id);
  }
  const allowed = (hi, lo) => {
    if (hi.type === "internet") return HOST_TYPES.has(lo.type);              // internet -> hosts only
    if (!HOST_TYPES.has(hi.type)) return false;                              // shortcuts always start at a host
    if (["VULNERABILITY", "SECURITY_FINDING"].includes(lo.type)) return !anchored.has(lo.id);
    return lo.type === "TECHNOLOGY" || HOST_TYPES.has(lo.type);
  };
  const adj = new Map();
  for (const l of links) {
    const a = endpointId(l.source), b = endpointId(l.target);
    (adj.get(a) || adj.set(a, []).get(a)).push(b);
    (adj.get(b) || adj.set(b, []).get(b)).push(a);
  }
  const out = new Map();
  for (const n of nodes) {
    if (!keep(n)) continue;
    const seen = new Set([n.id]), queue = (adj.get(n.id) || []).map((id) => [id, 1]);
    while (queue.length) {
      const [id, depth] = queue.shift();
      if (seen.has(id)) continue;
      seen.add(id);
      const m = byId.get(id);
      if (!m) continue;
      if (keep(m)) {
        if (depth === 1) continue; // a real direct link already exists
        const sameTier = style(n.type).tier === style(m.type).tier;
        if (sameTier && !(HOST_TYPES.has(n.type) && HOST_TYPES.has(m.type))) continue; // avoid tech-tech noise
        const [hi, lo] = style(n.type).tier >= style(m.type).tier ? [n, m] : [m, n];
        if (!allowed(hi, lo)) continue;
        const key = `${hi.id}|${lo.id}`;
        if (out.has(key) || out.has(`${lo.id}|${hi.id}`)) continue;
        const type = hi.type === "internet" ? "PUBLIC_ENTRY" : ["VULNERABILITY", "SECURITY_FINDING"].includes(lo.type) ? "HAS_FINDING"
          : lo.type === "TECHNOLOGY" ? "RUNS" : sameTier ? "shared_host" : "RELATED_TO";
        out.set(key, { id: `C:${key}`, source: hi.id, target: lo.id, type, contracted: true, structural: type === "shared_host" || type === "RELATED_TO",
          reason: type === "shared_host" ? "Both names point to the same server." : "Joined through hidden IP / service / port nodes." });
      } else if (depth < 4) for (const next of adj.get(id) || []) if (!seen.has(next)) queue.push([next, depth + 1]);
    }
  }
  return [...out.values()];
}

/** Convert the saved /graph payload into nodes + links for the renderer. */
export function buildMapData(payload, scan) {
  const findings = scan?.findings || [];
  const byFinding = new Map(findings.map((f) => [f.finding_id, f]));
  const byCve = new Map();
  for (const f of findings) if (f.cve_id) byCve.set(`${f.cve_id}|${f.hostname}`, f);
  let nodes, links;
  const typed = payload?.available && payload.graph?.nodes?.length;
  if (typed) {
    nodes = payload.graph.nodes.map((n) => {
      const finding = byFinding.get(n.finding_id) || (n.type === "VULNERABILITY" ? findings.find((f) => f.cve_id === n.label) : null);
      return { id: n.node_id, name: n.label, type: n.type, raw: n, finding, own: finding ? sevKey(finding.severity) : null, entry: !!n.is_entry_point };
    });
    links = payload.graph.edges.map((e) => ({ id: e.edge_id, source: e.source, target: e.target, type: e.type, reason: e.reason, structural: STRUCTURAL.has(e.type) }));
  } else {
    // Older saves: host-level nodes only. Link hosts to their root so the map is still readable.
    nodes = (payload?.nodes || []).map((n) => ({
      id: n.id, name: n.name, type: n.id === "internet" ? "internet" : n.group === "root" ? "TARGET" : "host",
      raw: n, own: n.findings_count ? sevKey(n.severity) : null, entry: !!n.is_entry_point,
    }));
    links = (payload?.links || []).map((l, i) => ({ id: `L${i}`, source: l.source, target: l.target, type: l.label, reason: l.reason, structural: !!l.structural }));
    const root = nodes.find((n) => n.id === "internet") || nodes.find((n) => n.type === "TARGET");
    if (root && !links.length) for (const n of nodes) if (n !== root) links.push({ id: `S-${n.id}`, source: root.id, target: n.id, type: "observed", structural: true });
  }
  // Severity: own saved finding first, then carry it up along risk edges (marked inherited).
  const index = new Map(nodes.map((n) => [n.id, n]));
  for (const n of nodes) n.sev = n.own;
  for (let pass = 0; pass < 3; pass++) {
    for (const l of links) {
      if (!RISK_EDGES.has(l.type)) continue;
      const s = index.get(l.source), t = index.get(l.target);
      if (s && t && t.sev && (!s.sev || sevRank(t.sev) < sevRank(s.sev))) { s.sev = t.sev; s.inherited = !s.own; }
    }
  }
  if (typed && !nodes.some((n) => n.type === "internet")) {
    const entries = nodes.filter((n) => n.entry);
    if (entries.length) {
      nodes.push({ id: "__internet__", name: "Internet", type: "internet", synthetic: true });
      for (const n of entries) links.push({ id: `I-${n.id}`, source: "__internet__", target: n.id, type: "PUBLIC_ENTRY", reason: "Service observed open to the internet (public entry point).", structural: false });
    }
  }
  const paths = (payload?.paths || []).map((p, i) => ({
    id: p.path_id || `P${i}`, risk: p.risk, nodes: p.node_ids || p.nodes || [], edges: p.edge_ids || [],
    steps: p.ordered_steps || [], objective: (p.objectives || [])[0] || p.hostname || "", techniques: p.mitre_techniques || [], kev: p.kev,
    hostname: p.hostname || p.entry?.hostname,
  }));
  // Port checks that never got an answer are not findings; hide them unless asked.
  const UNANSWERED = new Set(["unknown", "error"]);
  for (const n of nodes) if (n.type === "PORT" && UNANSWERED.has(String(n.raw?.state || "").toLowerCase())) n.unanswered = true;
  const portLinks = new Map();
  for (const l of links) for (const [a, b] of [[l.source, l.target], [l.target, l.source]]) {
    const other = index.get(b);
    if (index.get(a)?.type === "SERVICE" && other?.type === "PORT") (portLinks.get(a) || portLinks.set(a, []).get(a)).push(other);
  }
  for (const [id, ports] of portLinks) if (ports.length && ports.every((p) => p.unanswered)) { const n = index.get(id); if (!n.sev) n.unanswered = true; }
  for (const n of nodes) { n.degree = 0; n.paths = 0; }
  for (const l of links) { const s = index.get(l.source), t = index.get(l.target); if (s) s.degree++; if (t) t.degree++; }
  for (const p of paths) for (const id of p.nodes) { const n = index.get(id); if (n) n.paths++; }
  return { nodes, links, paths, typed: !!typed };
}

/* ---------- textures (cached) ---------- */
const textures = new Map();
function iconTexture(THREE, type, sev, focused) {
  const key = `${type}|${sev}|${focused}`;
  if (textures.has(key)) return textures.get(key);
  const size = 128, c = document.createElement("canvas");
  c.width = c.height = size;
  const ctx = c.getContext("2d"), s = style(type), mid = size / 2;
  const ring = sev ? SEV_COLOR[sev] : s.color;
  ctx.beginPath(); ctx.arc(mid, mid, 54, 0, Math.PI * 2);
  const grad = ctx.createRadialGradient(mid, mid - 18, 6, mid, mid, 56);
  grad.addColorStop(0, shade(s.color, 0.45)); grad.addColorStop(1, shade(s.color, 0.12));
  ctx.fillStyle = grad; ctx.fill();
  ctx.lineWidth = sev ? 8 : 5; ctx.strokeStyle = ring; ctx.stroke();
  if (focused) { ctx.beginPath(); ctx.arc(mid, mid, 61, 0, Math.PI * 2); ctx.lineWidth = 4; ctx.strokeStyle = "#ffffff"; ctx.stroke(); }
  const role = ICON_FOR[type] || (NODE_ROLES[type] ? type : "server");
  drawRoleIcon(ctx, role, mid, mid, 58, "#f4f7fb");
  const tex = new THREE.CanvasTexture(c);
  tex.colorSpace = THREE.SRGBColorSpace;
  textures.set(key, tex);
  return tex;
}
let glowTex;
function glowTexture(THREE) {
  if (glowTex) return glowTex;
  const c = document.createElement("canvas"); c.width = c.height = 128;
  const ctx = c.getContext("2d"), g = ctx.createRadialGradient(64, 64, 0, 64, 64, 64);
  g.addColorStop(0, "rgba(255,255,255,1)"); g.addColorStop(0.25, "rgba(255,255,255,.55)"); g.addColorStop(1, "rgba(255,255,255,0)");
  ctx.fillStyle = g; ctx.fillRect(0, 0, 128, 128);
  return (glowTex = new THREE.CanvasTexture(c));
}
function textSprite(THREE, text, bold) {
  const font = `${bold ? 600 : 500} 28px "Segoe UI", system-ui, sans-serif`;
  const c = document.createElement("canvas"), ctx = c.getContext("2d");
  ctx.font = font;
  const label = text.length > 34 ? text.slice(0, 32) + "…" : text;
  const w = Math.ceil(ctx.measureText(label).width) + 20, h = 40;
  c.width = w; c.height = h;
  ctx.font = font;
  ctx.fillStyle = "rgba(8,12,18,.78)"; roundRect(ctx, 0, 0, w, h, 8); ctx.fill();
  ctx.fillStyle = "#e9eef5"; ctx.textBaseline = "middle"; ctx.fillText(label, 10, h / 2 + 1);
  const tex = new THREE.CanvasTexture(c); tex.colorSpace = THREE.SRGBColorSpace;
  const sprite = new THREE.Sprite(new THREE.SpriteMaterial({ map: tex, depthWrite: false, transparent: true }));
  sprite.scale.set(w / 4.4, h / 4.4, 1);
  return sprite;
}
function roundRect(ctx, x, y, w, h, r) { ctx.beginPath(); ctx.moveTo(x + r, y); ctx.arcTo(x + w, y, x + w, y + h, r); ctx.arcTo(x + w, y + h, x, y + h, r); ctx.arcTo(x, y + h, x, y, r); ctx.arcTo(x, y, x + w, y, r); ctx.closePath(); }
function shade(hex, f) {
  const n = parseInt(hex.slice(1), 16), r = (n >> 16) & 255, g = (n >> 8) & 255, b = n & 255;
  return `rgb(${Math.round(r * f)},${Math.round(g * f)},${Math.round(b * f)})`;
}
const labelled = (n) => ["internet", "TARGET", "DOMAIN", "SUBDOMAIN", "host"].includes(n.type)
  || (!n.inherited && n.sev && sevRank(n.sev) <= 1 && ["VULNERABILITY", "SECURITY_FINDING"].includes(n.type));

/* ---------- the map ---------- */
export async function createAttackMap(container, data, { mini = false, onSelect = () => {}, onOpen } = {}) {
  const { THREE, ForceGraph3D, ForceGraph2D } = await loadLib();
  const state = {
    mode3d: true, layered: !mini, labels: true, rotate: mini, minSev: 5, pathsOnly: false, showUnanswered: false, hidden: new Set(),
    simple: data.typed && data.nodes.some((n) => SIMPLE_HIDDEN.has(n.type)),
    focus: null, highlightNodes: new Set(), highlightLinks: new Set(), pathIndex: -1, step: -1, playing: null,
  };
  const nodeById = new Map(data.nodes.map((n) => [n.id, n]));
  const pathNodeSet = new Set(data.paths.flatMap((p) => p.nodes));
  const pathEdgeSet = new Set(data.paths.flatMap((p) => p.edges));
  const endpoint = endpointId;
  // Short labels: "ci" instead of "ci.example.org" (the target name is shown in the header).
  const root = data.nodes.find((n) => n.type === "TARGET" || n.type === "DOMAIN")?.name || "";
  const short = (name) => (root && name !== root && name.endsWith("." + root) ? name.slice(0, -root.length - 1) : name);
  const vulnCount = data.nodes.filter((n) => n.type === "VULNERABILITY").length;
  const keepSimple = (n) => !SIMPLE_HIDDEN.has(n.type)
    && !(n.type === "SECURITY_FINDING" && n.finding?.category === "cve") // the CVE node already stands for it
    && (n.type !== "VULNERABILITY" || vulnCount <= 40 || pathNodeSet.has(n.id) || n.finding?.is_kev || n.raw?.is_kev || n.raw?.kev);
  const contracted = contractedLinks(data.nodes, data.links, keepSimple);
  const simpleNodes = data.nodes.filter(keepSimple);
  const simpleIds = new Set(simpleNodes.map((n) => n.id));
  const simpleLinks = [...data.links.filter((l) => simpleIds.has(endpoint(l.source)) && simpleIds.has(endpoint(l.target))), ...contracted];
  const current = () => (state.simple ? { nodes: simpleNodes, links: simpleLinks } : { nodes: data.nodes, links: data.links });
  const pairLink = () => {
    const m = new Map();
    for (const l of current().links) { const a = endpoint(l.source), b = endpoint(l.target); m.set(`${a}|${b}`, l.id); m.set(`${b}|${a}`, l.id); }
    return m;
  };

  container.innerHTML = mini ? `<div class="map-canvas"></div>` : `
    <div class="map-canvas" data-canvas></div>
    <div class="map-panel map-filters" data-filters>
      <div class="map-search"><input type="search" placeholder="Search hosts, CVEs, services…" aria-label="Search the map" data-search autocomplete="off"><div class="map-results" data-results hidden></div></div>
      <div><h4>Show types</h4><div class="legend-list" data-legend></div></div>
      <div><h4>Minimum severity</h4><div class="legend-list" data-sev></div></div>
      <div class="stack" style="gap:8px">
        <label class="map-toggle">Attack paths only <input type="checkbox" data-paths-only></label>
        <label class="map-toggle">Labels <input type="checkbox" data-labels checked></label>
        ${data.nodes.some((n) => n.unanswered) ? `<label class="map-toggle" title="Ports that timed out or could not be reached. They are not findings.">Unanswered port checks (${data.nodes.filter((n) => n.unanswered && n.type === "PORT").length}) <input type="checkbox" data-unanswered></label>` : ""}
      </div>
      <p class="muted small" style="margin:0">Glow = a critical or high finding saved on that node. Click a node for details; Esc or empty space to reset.</p>
    </div>
    <div class="map-panel map-toolbar" role="toolbar" aria-label="Map controls">
      <button class="btn is-on" data-act="panel" title="Show or hide the filter panel">☰ Filters</button>
      ${data.typed ? `<button class="btn ${state.simple ? "" : "is-on"}" data-act="detail" title="Simple: hosts, software and weaknesses only. Detailed: also IP addresses, services and ports.">${state.simple ? "Simple view" : "Detailed view"}</button>` : ""}
      <button class="btn is-on" data-act="layered" title="Arrange by layer: internet → hosts → services → weaknesses">Layered</button>
      <button class="btn" data-act="dim" title="Switch between 3D and 2D">2D</button>
      <button class="btn" data-act="rotate" title="Slowly orbit the camera">Orbit</button>
      <button class="btn" data-act="fit" title="Fit everything in view">Fit</button>
      <button class="btn" data-act="shot" title="Download a PNG of the map">Snapshot</button>
      <button class="btn" data-act="expand" title="Use the whole window for the map (hides the side bar and header)">⤢ Expand</button>
      <button class="btn" data-act="full" title="Full screen">⛶</button>
    </div>
    <div class="map-panel map-stats" data-stats></div>
    <div class="path-caption" data-caption></div>
    ${data.paths.length ? `<div class="map-panel path-player">
      <button class="btn btn-sm" data-act="play" title="Play the attack path step by step">▶ Play</button>
      <select data-path aria-label="Attack path"><option value="-1">Choose an attack path to replay…</option>${data.paths.map((p, i) => `<option value="${i}">#${i + 1} · risk ${Math.round(p.risk ?? 0)} · ${esc(p.objective).slice(0, 90)}</option>`).join("")}</select>
      <button class="btn btn-sm" data-act="prev" title="Previous step">‹</button><button class="btn btn-sm" data-act="next" title="Next step">›</button>
      <span class="step-label" data-step></span>
    </div>` : ""}`;
  const canvasHost = container.querySelector(".map-canvas");
  const $ = (sel) => container.querySelector(sel);

  /* ----- visibility ----- */
  const nodeVisible = (n) => {
    if (state.hidden.has(n.type)) return false;
    if (n.unanswered && !state.showUnanswered) return false;
    if (state.minSev < 5 && n.type !== "internet" && !(n.sev && sevRank(n.sev) <= state.minSev) && !["TARGET", "DOMAIN"].includes(n.type)) return false;
    if (state.pathsOnly && !pathNodeSet.has(n.id) && n.type !== "internet") return false;
    return true;
  };
  const linkVisible = (l) => {
    const s = nodeById.get(endpoint(l.source)), t = nodeById.get(endpoint(l.target));
    if (!s || !t || !nodeVisible(s) || !nodeVisible(t)) return false;
    if (state.pathsOnly && l.type !== "PUBLIC_ENTRY" && !pathEdgeSet.has(l.id) && !(l.contracted && pathNodeSet.has(s.id) && pathNodeSet.has(t.id))) return false;
    return true;
  };
  const dimmed = (n) => state.highlightNodes.size > 0 && !state.highlightNodes.has(n.id);

  /* ----- 3D renderer ----- */
  let graph3d, graph2d;
  function nodeObject(n) {
    const group = new THREE.Group();
    const s = style(n.type), size = s.size * (n.type === "SUBDOMAIN" || n.type === "host" ? 1 + Math.min(n.degree, 12) / 30 : 1);
    if (n.sev && sevRank(n.sev) <= 1 && !n.inherited) {
      const glow = new THREE.Sprite(new THREE.SpriteMaterial({ map: glowTexture(THREE), color: SEV_COLOR[n.sev], blending: THREE.AdditiveBlending, transparent: true, depthWrite: false, opacity: n.sev === "critical" ? 0.85 : 0.6 }));
      glow.scale.set(size * 4.2, size * 4.2, 1);
      glow.userData.pulse = n.sev === "critical";
      group.add(glow); n.__glow = glow;
    }
    const icon = new THREE.Sprite(new THREE.SpriteMaterial({ map: iconTexture(THREE, n.type, n.sev && !n.inherited ? n.sev : null, false), transparent: true, depthWrite: false }));
    icon.scale.set(size * 2, size * 2, 1);
    group.add(icon); n.__icon = icon; n.__size = size;
    if (!mini || n.type === "TARGET") {
      const label = textSprite(THREE, short(n.name), labelled(n));
      label.position.set(0, -size * 1.55, 0);
      label.visible = state.labels && labelled(n);
      group.add(label); n.__label = label;
    }
    return group;
  }
  function refreshStyles() {
    for (const n of data.nodes) {
      const d = dimmed(n), focused = state.focus === n.id;
      if (n.__icon) {
        n.__icon.material.opacity = d ? 0.14 : 1;
        n.__icon.material.map = iconTexture(THREE, n.type, n.sev && !n.inherited ? n.sev : null, focused);
        n.__icon.material.needsUpdate = true;
      }
      if (n.__glow) n.__glow.material.opacity = d ? 0.05 : n.sev === "critical" ? 0.85 : 0.6;
      if (n.__label) n.__label.visible = !d && (state.highlightNodes.has(n.id) || (state.labels && labelled(n)));
    }
    const g = state.mode3d ? graph3d : graph2d;
    g?.linkColor(g.linkColor()).linkWidth(g.linkWidth()).linkDirectionalParticles(g.linkDirectionalParticles());
  }
  const linkColor = (l) => {
    if (state.highlightLinks.size) return state.highlightLinks.has(l.id) ? "#7ff0d4" : "rgba(120,135,160,0.05)";
    if (l.type === "PUBLIC_ENTRY") return "rgba(143,156,255,0.55)";
    if (l.type === "HAS_FINDING" || l.type === "AFFECTED_BY") { const t = nodeById.get(endpoint(l.target)); return t?.sev ? hexA(SEV_COLOR[t.sev], 0.55) : "rgba(240,80,110,0.4)"; }
    if (l.type === "MAPS_TO_TECHNIQUE") return "rgba(224,95,176,0.5)";
    return l.structural ? "rgba(140,155,180,0.22)" : "rgba(160,175,200,0.35)";
  };
  const linkWidth = (l) => (state.highlightLinks.has(l.id) ? 2.2 : l.type === "PUBLIC_ENTRY" ? 0.8 : l.structural ? 0.25 : 0.5);
  const particles = (l) => (state.highlightLinks.has(l.id) ? 4 : l.type === "PUBLIC_ENTRY" && !mini ? 2 : 0);
  const tooltip = (n) => `<div style="font:12px Segoe UI,system-ui;padding:2px 2px"><b style="font-size:12.5px">${esc(n.name)}</b><br>${esc(style(n.type).label)}${n.sev ? ` · <span style="color:${SEV_COLOR[n.sev]}">${esc(n.sev)}${n.inherited ? " (attached)" : ""}</span>` : ""}${n.paths ? ` · on ${n.paths} path${n.paths > 1 ? "s" : ""}` : ""}</div>`;

  function tierForce() {
    let nodes = [];
    const force = (alpha) => {
      if (!state.layered) return;
      for (const n of nodes) n.vy += ((style(n.type).tier) - n.y) * 0.35 * alpha;
    };
    force.initialize = (n) => { nodes = n; };
    return force;
  }

  function init3d() {
    graph3d = new ForceGraph3D(canvasHost, { controlType: "orbit", rendererConfig: { antialias: true, alpha: true, preserveDrawingBuffer: true } });
    graph3d.backgroundColor("rgba(0,0,0,0)").showNavInfo(false)
      .width(canvasHost.clientWidth).height(canvasHost.clientHeight)
      .nodeId("id").nodeThreeObject(nodeObject).nodeLabel(mini ? () => "" : tooltip)
      .nodeVisibility(nodeVisible).linkVisibility(linkVisible)
      .linkColor(linkColor).linkWidth(linkWidth).linkOpacity(1).linkCurvature((l) => (l.type === "PUBLIC_ENTRY" ? 0.15 : 0))
      .linkDirectionalParticles(particles).linkDirectionalParticleWidth(2.2).linkDirectionalParticleSpeed(0.006)
      .linkDirectionalParticleColor(() => "#9ff5df")
      .onNodeClick((n) => (mini ? onOpen?.() : focusNode(n, true)))
      .onBackgroundClick(() => { if (!mini) clearFocus(); else onOpen?.(); })
      .onNodeHover((n) => { canvasHost.style.cursor = n ? "pointer" : ""; })
      .cooldownTicks(mini ? 120 : 220).d3VelocityDecay(0.32)
      .graphData(current());
    graph3d.d3Force("charge").strength(mini ? -45 : state.simple ? -110 : -70);
    graph3d.d3Force("link").distance((l) => (l.type === "PUBLIC_ENTRY" ? 70 : l.structural ? 34 : state.simple ? 55 : 42));
    graph3d.d3Force("tier", tierForce());
    const scene = graph3d.scene();
    scene.fog = new THREE.FogExp2(0x070a10, mini ? 0.0011 : 0.0007);
    scene.add(starfield(THREE));
    const controls = graph3d.controls();
    controls.autoRotate = state.rotate; controls.autoRotateSpeed = mini ? 0.9 : 0.5;
    controls.enableDamping = true;
    let fitted = false;
    graph3d.onEngineStop(() => { if (!fitted) { fitted = true; graph3d.zoomToFit(700, mini ? 10 : 40, nodeVisible); } });
    setTimeout(() => { if (graph3d && !fitted) graph3d.zoomToFit(600, mini ? 10 : 40, nodeVisible); }, 1600);
    // Pulse critical halos.
    const tick = () => {
      if (!graph3d) return;
      const t = performance.now() / 1000;
      for (const n of data.nodes) if (n.__glow?.userData.pulse) { const k = 1 + Math.sin(t * 2.4) * 0.12; n.__glow.scale.set(n.__size * 4.2 * k, n.__size * 4.2 * k, 1); }
      raf = requestAnimationFrame(tick);
    };
    let raf = requestAnimationFrame(tick);
    graph3d.__stopPulse = () => cancelAnimationFrame(raf);
  }

  function init2d() {
    const el = document.createElement("div");
    el.className = "map-canvas"; el.dataset.canvas2d = "";
    container.insertBefore(el, canvasHost.nextSibling);
    graph2d = ForceGraph2D()(el)
      .width(canvasHost.clientWidth).height(canvasHost.clientHeight).backgroundColor("rgba(0,0,0,0)")
      .nodeId("id").nodeVisibility(nodeVisible).linkVisibility(linkVisible).nodeLabel(tooltip)
      .linkColor(linkColor).linkWidth((l) => linkWidth(l) * 2).linkDirectionalParticles(particles).linkDirectionalParticleWidth(3)
      .nodeCanvasObject((n, ctx, scale) => {
        const s = style(n.type), r = s.size * 0.75, d = dimmed(n);
        ctx.globalAlpha = d ? 0.15 : 1;
        if (n.sev && !n.inherited && sevRank(n.sev) <= 1) { ctx.beginPath(); ctx.arc(n.x, n.y, r * 1.9, 0, 2 * Math.PI); ctx.fillStyle = hexA(SEV_COLOR[n.sev], 0.22); ctx.fill(); }
        ctx.beginPath(); ctx.arc(n.x, n.y, r, 0, 2 * Math.PI); ctx.fillStyle = shade(s.color, 0.35); ctx.fill();
        ctx.lineWidth = n.sev ? 1.6 : 1; ctx.strokeStyle = n.sev && !n.inherited ? SEV_COLOR[n.sev] : s.color; ctx.stroke();
        drawRoleIcon(ctx, ICON_FOR[n.type] || (NODE_ROLES[n.type] ? n.type : "server"), n.x, n.y, r * 1.15, "#f4f7fb");
        if ((state.labels && labelled(n) && scale > 0.8) || state.highlightNodes.has(n.id)) {
          ctx.font = `${10 / Math.max(scale, 0.8)}px Segoe UI, system-ui`; ctx.textAlign = "center"; ctx.fillStyle = "#dfe6ef";
          const t = short(n.name); ctx.fillText(t.length > 30 ? t.slice(0, 28) + "…" : t, n.x, n.y + r + 9 / Math.max(scale, 0.8));
        }
        ctx.globalAlpha = 1;
      })
      .nodePointerAreaPaint((n, color, ctx) => { ctx.fillStyle = color; ctx.beginPath(); ctx.arc(n.x, n.y, style(n.type).size, 0, 2 * Math.PI); ctx.fill(); })
      .onNodeClick((n) => focusNode(n, true)).onBackgroundClick(clearFocus)
      .cooldownTicks(200).graphData(current());
    graph2d.d3Force("charge").strength(-70);
    graph2d.d3Force("tier", tierForce());
    graph2d.onEngineStop(() => graph2d.zoomToFit(500, 40, nodeVisible));
  }

  /* ----- focus & highlight ----- */
  function neighbours(id) {
    const nodes = new Set([id]), links = new Set();
    for (const l of current().links) {
      const s = endpoint(l.source), t = endpoint(l.target);
      if (s === id || t === id) { nodes.add(s); nodes.add(t); links.add(l.id); }
    }
    return { nodes, links };
  }
  function focusNode(n, notify) {
    if (!n) return;
    stopPlay();
    state.focus = n.id;
    const nb = neighbours(n.id);
    state.highlightNodes = nb.nodes; state.highlightLinks = nb.links;
    refreshStyles();
    flyTo(n);
    if (notify) onSelect(n, data);
  }
  function clearFocus() {
    stopPlay();
    state.focus = null; state.pathIndex = -1; state.highlightNodes = new Set(); state.highlightLinks = new Set();
    if ($("[data-caption]")) $("[data-caption]").textContent = "";
    if ($("[data-step]")) $("[data-step]").textContent = "";
    refreshStyles();
  }
  function flyTo(n, distance = 120) {
    if (state.mode3d && graph3d) {
      const len = Math.hypot(n.x || 0, n.y || 0, n.z || 0) || 1, k = 1 + distance / len;
      graph3d.cameraPosition({ x: (n.x || 0) * k, y: (n.y || 0) * k, z: (n.z || 0) * k + (len < 1 ? distance : 0) }, { x: n.x, y: n.y, z: n.z }, 1100);
    } else if (graph2d) { graph2d.centerAt(n.x, n.y, 800); graph2d.zoom(3, 800); }
  }

  /* ----- attack-path playback ----- */
  function showPath(index, step) {
    const p = data.paths[index];
    if (!p) return clearFocus();
    state.pathIndex = index;
    const order = [];
    for (const s of p.steps) { for (const id of [s.from || s.source, s.to || s.target]) if (id && !order.includes(id)) order.push(id); }
    if (!order.length) order.push(...p.nodes);
    if (state.simple) { const keep = order.filter((id) => simpleIds.has(id)); order.length = 0; order.push(...keep); }
    if (nodeById.has("__internet__") && order.length && order[0] !== "__internet__") order.unshift("__internet__");
    const last = step == null ? order.length - 1 : Math.max(0, Math.min(step, order.length - 1));
    state.step = last;
    state.highlightNodes = new Set(order.slice(0, last + 1));
    const pairs = pairLink();
    state.highlightLinks = new Set(state.simple ? [] : p.edges.filter((e, i) => i < last));
    for (let i = 0; i < last; i++) { const id = pairs.get(`${order[i]}|${order[i + 1]}`); if (id) state.highlightLinks.add(id); }
    state.focus = order[last];
    refreshStyles();
    const n = nodeById.get(order[last]);
    if (n) flyTo(n, 150);
    const stepInfo = p.steps.find((s) => (s.to || s.target) === order[last]) || p.steps[Math.max(0, last - (order[0] === "__internet__" ? 1 : 0) - 1)];
    $("[data-step]").textContent = `Step ${last + 1} / ${order.length}`;
    $("[data-caption]").innerHTML = last === 0 ? `<b>Start:</b> ${esc(nodeById.get(order[0])?.name || "")}` : `<b>${esc(n?.name || "")}</b> — ${esc(stepInfo?.reason || stepInfo?.type || style(n?.type).label)}` + (last === order.length - 1 ? `<br><span class="muted">Objective: ${esc(p.objective)} · modelled, not verified exploitation</span>` : "");
    return order.length;
  }
  function stopPlay() { if (state.playing) { clearInterval(state.playing); state.playing = null; const b = $('[data-act="play"]'); if (b) b.textContent = "▶ Play"; } }
  function play() {
    if (state.playing) return stopPlay();
    let index = state.pathIndex;
    if (index < 0) { index = 0; $("[data-path]").value = "0"; }
    let step = 0;
    const total = showPath(index, step);
    $('[data-act="play"]').textContent = "❚❚ Pause";
    state.playing = setInterval(() => { step++; if (step >= total) return stopPlay(); showPath(index, step); }, 1700);
  }

  /* ----- panels ----- */
  function renderLegend() {
    const counts = {};
    for (const n of current().nodes) counts[n.type] = (counts[n.type] || 0) + 1;
    $("[data-legend]").innerHTML = Object.keys(TYPE_STYLE).filter((t) => counts[t]).map((t) =>
      `<button class="legend-item" data-type="${t}" aria-pressed="${!state.hidden.has(t)}"><span class="sw" style="background:${TYPE_STYLE[t].color}"></span><span class="ic">${iconSvg(ICON_FOR[t] || (NODE_ROLES[t] ? t : "server"))}</span>${esc(TYPE_STYLE[t].label)}<span class="n">${counts[t]}</span></button>`).join("");
    const sevCounts = {};
    for (const n of data.nodes) if (n.sev && !n.inherited) sevCounts[n.sev] = (sevCounts[n.sev] || 0) + 1;
    $("[data-sev]").innerHTML = [["all", 5, "All nodes"], ["critical", 0], ["high", 1], ["medium", 2], ["low", 3]].map(([k, r, label]) =>
      `<button class="legend-item legend-radio" data-min="${r}" aria-pressed="${state.minSev === r}"><span class="sw" style="background:${k === "all" ? "#5dc9b0" : SEV_COLOR[k]}"></span>${esc(label || k[0].toUpperCase() + k.slice(1) + (r < 3 ? " +" : ""))}${k !== "all" ? `<span class="n">${sevCounts[k] || 0}</span>` : ""}</button>`).join("");
  }
  function renderStats() {
    const el = $("[data-stats]");
    if (!el) return;
    const vn = current().nodes.filter(nodeVisible).length, vl = current().links.filter(linkVisible).length;
    el.innerHTML = `<span><b>${vn}</b> nodes</span><span><b>${vl}</b> links</span><span><b>${data.paths.length}</b> attack paths</span>${!state.showUnanswered && data.nodes.some((n) => n.unanswered) ? `<span title="Ports that never answered; switch them on in the panel">${data.nodes.filter((n) => n.unanswered).length} unanswered hidden</span>` : ""}${data.typed ? "" : '<span title="Saved before the typed graph existed">host-level graph</span>'}${state.simple ? '<span title="IP addresses, services and ports are hidden; switch to Detailed view to see them">simple view</span>' : ""}`;
  }
  function applyFilters() {
    const g = state.mode3d ? graph3d : graph2d;
    g?.nodeVisibility(nodeVisible).linkVisibility(linkVisible);
    renderLegend(); renderStats();
  }
  function search(q) {
    const box = $("[data-results]");
    q = q.trim().toLowerCase();
    if (!q) { box.hidden = true; return; }
    const hits = data.nodes.filter((n) => n.name.toLowerCase().includes(q)).sort((a, b) => (labelled(b) - labelled(a)) || a.name.length - b.name.length).slice(0, 12);
    box.innerHTML = hits.length ? hits.map((n, i) => `<button data-id="${esc(n.id)}" class="${i === 0 ? "active" : ""}">${esc(n.name)}<small>${esc(style(n.type).label)}</small></button>`).join("") : `<button disabled>No match</button>`;
    box.hidden = false;
  }

  function wire() {
    if (mini) return;
    container.addEventListener("click", (e) => {
      const t = e.target.closest("button");
      if (!t || !container.contains(t)) return;
      if (t.dataset.type) { state.hidden.has(t.dataset.type) ? state.hidden.delete(t.dataset.type) : state.hidden.add(t.dataset.type); applyFilters(); }
      else if (t.dataset.min) { state.minSev = Number(t.dataset.min); applyFilters(); }
      else if (t.dataset.id) { const n = nodeById.get(t.dataset.id); $("[data-results]").hidden = true; $("[data-search]").value = n.name; if (state.hidden.has(n.type)) { state.hidden.delete(n.type); applyFilters(); } focusNode(n, true); }
      else if (t.dataset.act) action(t.dataset.act, t);
    });
    $("[data-search]").addEventListener("input", (e) => search(e.target.value));
    $("[data-search]").addEventListener("keydown", (e) => {
      if (e.key === "Enter") { const first = $("[data-results] button[data-id]"); first?.click(); }
      if (e.key === "Escape") { e.target.value = ""; search(""); }
    });
    $("[data-paths-only]").addEventListener("change", (e) => { state.pathsOnly = e.target.checked; applyFilters(); });
    $("[data-unanswered]")?.addEventListener("change", (e) => { state.showUnanswered = e.target.checked; applyFilters(); (state.mode3d ? graph3d : graph2d)?.d3ReheatSimulation(); });
    $("[data-labels]").addEventListener("change", (e) => { state.labels = e.target.checked; refreshStyles(); });
    $("[data-path]")?.addEventListener("change", (e) => { stopPlay(); const i = Number(e.target.value); i < 0 ? clearFocus() : showPath(i); });
  }
  function setSimple(on) {
    if (on === state.simple) return;
    clearFocus();
    state.simple = on;
    for (const g of [graph3d, graph2d]) if (g) { g.graphData(current()); g.d3Force("charge").strength(on ? -110 : -70); g.d3ReheatSimulation(); }
    const b = $('[data-act="detail"]');
    if (b) { b.textContent = on ? "Simple view" : "Detailed view"; b.classList.toggle("is-on", !on); }
    applyFilters();
    setTimeout(() => (state.mode3d ? graph3d : graph2d)?.zoomToFit(700, 40, nodeVisible), 1500);
  }
  function action(name, button) {
    const g = state.mode3d ? graph3d : graph2d;
    if (name === "fit") g.zoomToFit(700, 50, nodeVisible);
    if (name === "panel") { const p = $("[data-filters]"); p.hidden = !p.hidden; button.classList.toggle("is-on", !p.hidden); }
    if (name === "detail") setSimple(!state.simple);
    if (name === "expand") {
      const on = !document.body.classList.contains("map-focus");
      document.body.classList.toggle("map-focus", on);
      localStorage.setItem("reconai.mapFocus", on ? "1" : "0");
      button.classList.toggle("is-on", on);
    }
    if (name === "rotate") { state.rotate = !state.rotate; if (graph3d) graph3d.controls().autoRotate = state.rotate; button.classList.toggle("is-on", state.rotate); }
    if (name === "layered") { state.layered = !state.layered; button.classList.toggle("is-on", state.layered); g.d3ReheatSimulation(); }
    if (name === "dim") {
      state.mode3d = !state.mode3d;
      button.textContent = state.mode3d ? "2D" : "3D";
      if (!state.mode3d && !graph2d) init2d();
      canvasHost.style.display = state.mode3d ? "" : "none";
      const c2 = container.querySelector("[data-canvas2d]"); if (c2) c2.style.display = state.mode3d ? "none" : "";
      state.mode3d ? (graph2d?.pauseAnimation(), graph3d.resumeAnimation()) : (graph3d.pauseAnimation(), graph2d.resumeAnimation(), graph2d.nodeVisibility(nodeVisible).linkVisibility(linkVisible));
      $('[data-act="rotate"]').disabled = !state.mode3d;
    }
    if (name === "shot") {
      const canvas = state.mode3d ? canvasHost.querySelector("canvas") : container.querySelector("[data-canvas2d] canvas");
      if (state.mode3d) graph3d.renderer().render(graph3d.scene(), graph3d.camera());
      const out = document.createElement("canvas"); out.width = canvas.width; out.height = canvas.height;
      const ctx = out.getContext("2d"); ctx.fillStyle = "#070a10"; ctx.fillRect(0, 0, out.width, out.height); ctx.drawImage(canvas, 0, 0);
      const a = document.createElement("a"); a.href = out.toDataURL("image/png"); a.download = "reconai-attack-map.png"; a.click();
    }
    if (name === "full") { document.fullscreenElement ? document.exitFullscreen() : container.requestFullscreen?.(); }
    if (name === "play") play();
    if (name === "next" || name === "prev") {
      stopPlay();
      const i = state.pathIndex < 0 ? 0 : state.pathIndex;
      $("[data-path]").value = String(i);
      showPath(i, state.pathIndex < 0 ? 0 : state.step + (name === "next" ? 1 : -1));
    }
  }

  init3d();
  if (!mini) {
    renderLegend(); renderStats(); wire();
    // Small windows: start with the filter panel folded away so the map gets the space.
    if (container.clientWidth < 1200) { $("[data-filters]").hidden = true; $('[data-act="panel"]').classList.remove("is-on"); }
    $('[data-act="expand"]').classList.toggle("is-on", document.body.classList.contains("map-focus"));
  }
  const resize = new ResizeObserver(() => {
    const w = canvasHost.clientWidth || container.clientWidth, h = canvasHost.clientHeight || container.clientHeight;
    if (!w || !h) return;
    graph3d?.width(w).height(h); graph2d?.width(w).height(h);
    clearTimeout(refit);
    refit = setTimeout(() => { if (!state.focus && state.pathIndex < 0) (state.mode3d ? graph3d : graph2d)?.zoomToFit(500, mini ? 10 : 40, nodeVisible); }, 350);
  });
  let refit;
  resize.observe(container);

  return {
    focusId(id, notify = false) { const n = nodeById.get(id); if (n) { if (state.simple && SIMPLE_HIDDEN.has(n.type)) setSimple(false); if (state.hidden.has(n.type)) { state.hidden.delete(n.type); applyFilters(); } setTimeout(() => focusNode(n, notify), state.mode3d && n.x === undefined ? 900 : 0); } },
    showPath(index) {
      if (!data.paths[index]) return;
      const select = $("[data-path]"); if (select) select.value = String(index);
      stopPlay();
      // Wait for the first layout so the camera has real coordinates to fly to.
      setTimeout(() => showPath(index), data.nodes[0]?.x === undefined ? 1200 : 0);
    },
    clearFocus,
    pause() { graph3d?.pauseAnimation(); graph2d?.pauseAnimation(); },
    resume() { (state.mode3d ? graph3d : graph2d)?.resumeAnimation(); },
    destroy() {
      stopPlay(); resize.disconnect(); graph3d?.__stopPulse?.();
      graph3d?._destructor?.(); graph2d?._destructor?.();
      for (const n of data.nodes) { delete n.__icon; delete n.__glow; delete n.__label; delete n.__threeObj; }
      container.innerHTML = "";
    },
  };
}

function hexA(hex, a) { const n = parseInt(hex.slice(1), 16); return `rgba(${(n >> 16) & 255},${(n >> 8) & 255},${n & 255},${a})`; }
function starfield(THREE) {
  const count = 900, pos = new Float32Array(count * 3);
  for (let i = 0; i < count; i++) {
    const r = 900 + Math.random() * 900, th = Math.random() * Math.PI * 2, ph = Math.acos(2 * Math.random() - 1);
    pos[i * 3] = r * Math.sin(ph) * Math.cos(th); pos[i * 3 + 1] = r * Math.sin(ph) * Math.sin(th); pos[i * 3 + 2] = r * Math.cos(ph);
  }
  const geo = new THREE.BufferGeometry(); geo.setAttribute("position", new THREE.BufferAttribute(pos, 3));
  return new THREE.Points(geo, new THREE.PointsMaterial({ color: 0x6f86a8, size: 1.6, sizeAttenuation: true, transparent: true, opacity: 0.55, fog: false }));
}
