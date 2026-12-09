import { setupScanJourney } from "./scan-journey.js";
import { filterFindings } from "./finding-filters.js";
/* Phase 10: saved evidence presentation; backend security contracts remain authoritative. */
import { createDomainWorkspace } from "./domain-workspace.js";
let THREE, ForceGraph3D, ForceGraph2D, graphLibrary, domainUI;
async function loadGraphLibrary() {
  graphLibrary ||= import("../vendor/graphs.js");
  ({THREE, ForceGraph3D, ForceGraph2D} = await graphLibrary);
}
import { NODE_ROLES, roleOf, iconSvg, drawRoleIcon } from "./node-icons.js";
import { apiFetch as fetch } from "./session.js";
import { createInvestigation, mapSavedGraph, impactMembership } from "./investigation.js";
import { createHistory } from "./history.js";
import { createReports } from "./reports.js";
import { providerGroup, providerGroups, renderAnalystReport, renderAIConnection } from "./analyst-report.js";
import { createPreferences } from "./preferences.js";
let preferences;
let findingListScroll = 0;
const state = {
  currentScanId: null,
  loading: false,
  graphMode: "surface",
  selectedFix: null,
  savedFixes: [],
  loadErrors: [],
  viewMode: "3d",
  layout: "force",
  // force | dag-lr | dag-td
  showLabels: false,
  particles: false,
  autoRotate: false,
  entryOnly: false,
  hideStructural: false,
  severities: /* @__PURE__ */ new Set(["critical", "high", "medium", "low", "info", "unknown"]),
  query: "",
  graph3d: null,
  graph2d: null,
  data: null,
  // raw {nodes, links, paths}
  enriched: null,
  // derived maps/sets
  hoverNode: null,
  selectedNode: null,
  aiScanId: null,
  aiAnalysis: null,
  activePathIndex: -1,
  isAnimating: false,
  animationStep: 0,
  animationTimer: null,
  scans: [],
  scanRecord: null,
  summary: null,
  remediation: null,
  dashboardTab: "portfolio",
  surfaceOverview: true,
  scanLimit: 25,
  scansHasMore: false,
  scanRequest: 0,
  findingQuery: "",
  findingAsset: "",
  findingCategory: "",
  findingSelected: null,
  mapOrigin: null,
  comparison: null,
  comparisonKey: "",
  aiProviderStatus: null
};
const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
const COLORS = {
  critical: "#ff4d4d",
  high: "#ff944d",
  medium: "#ffdb4d",
  low: "#4dff88",
  info: "#4d94ff",
  unknown: "#94a3b8",
  root: "#e2e8f0",
  link: "rgba(148,163,184,0.55)",
  linkDim: "rgba(51,65,85,0.35)",
  linkHighlight: "#60a5fa",
  linkPath: "#ff4d4d"
};
const SEV_NAME = ["info", "low", "medium", "high", "critical"];
function wakeGraph(delay = 900) {
  if (!["paths", "explorer", "impact"].includes(state.dashboardTab)) return;
  const graph = state.viewMode === "3d" ? state.graph3d : state.graph2d;
  graph?.resumeAnimation?.();
  clearTimeout(state.idleTimer);
  state.idleTimer = setTimeout(() => {
    const settled = state.viewMode === "3d" ? state.settled3d : state.settled2d;
    if (settled && !state.graphInteracting && !state.autoRotate && !state.particles && !state.isAnimating) graph?.pauseAnimation?.();
  }, delay);
}
const elements = {
  scanList: document.getElementById("scan-list"),
  scanInfo: document.getElementById("scan-info"),
  btn3d: document.getElementById("btn-3d"),
  btn2d: document.getElementById("btn-2d"),
  btnReset: document.getElementById("btn-reset"),
  btnFit: document.getElementById("btn-fit"),
  graph3d: document.getElementById("graph-3d"),
  graph2d: document.getElementById("graph-2d"),
  loading: document.getElementById("loading-overlay"),
  details: document.getElementById("details-panel"),
  detailsContent: document.getElementById("details-content"),
  closeDetails: document.getElementById("close-details"),
  pathControls: document.getElementById("path-controls"),
  pathDetail: document.getElementById("path-detail"),
  pathIndex: document.getElementById("path-index"),
  pathRisk: document.getElementById("path-risk"),
  pathPlay: document.getElementById("path-play"),
  pathPause: document.getElementById("path-pause"),
  pathPrev: document.getElementById("path-prev"),
  pathNext: document.getElementById("path-next"),
  pathRestart: document.getElementById("path-restart"),
  pathSpeed: document.getElementById("path-speed"),
  filterRisk: document.getElementById("filter-risk"),
  riskVal: document.getElementById("risk-val"),
  typeFilters: document.getElementById("type-filters"),
  legendContent: document.getElementById("legend-content"),
  graphSearch: document.getElementById("graph-search"),
  layoutSelect: document.getElementById("layout-select"),
  cameraPanel: document.getElementById("camera-panel"),
  interactionHint: document.getElementById("hud-hint"),
  scanCount: document.getElementById("scan-count"),
  dashboardDomain: document.getElementById("dashboard-domain"),
  dashboardStatus: document.getElementById("dashboard-status"),
  dashboardKpis: document.getElementById("dashboard-kpis"),
  dashboardTabs: document.getElementById("dashboard-tabs"),
  dashboardContent: document.getElementById("dashboard-content")
};
function showToast(message, type = "error") {
  const toast = document.createElement("div");
  toast.className = "toast";
  toast.setAttribute("role", "status");
  toast.innerText = message;
  const colorMap = { critical: "var(--critical)", high: "var(--high)", medium: "var(--medium)", low: "var(--low)", info: "var(--info)", error: "var(--critical)", success: "var(--low)" };
  toast.style.borderLeftColor = colorMap[type] || colorMap.error;
  toast.style.bottom = `${32 + document.querySelectorAll(".toast").length * 64}px`;
  document.body.appendChild(toast);
  setTimeout(() => toast.classList.add("out"), 4600);
  setTimeout(() => toast.remove(), 5e3);
}
function escapeHtml(s) {
  return String(s == null ? "" : s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}
if (typeof CanvasRenderingContext2D !== "undefined" && !CanvasRenderingContext2D.prototype.roundRect) {
  CanvasRenderingContext2D.prototype.roundRect = function(x, y, w, h) {
    this.rect(x, y, w, h);
    return this;
  };
}
const endId = (e) => e && typeof e === "object" ? e.id : e;
function enrichData(data) {
  const nodes = data.nodes || [];
  const links = data.links || [];
  const byId = new Map(nodes.map((n) => [n.id, n]));
  nodes.forEach((n) => {
    n.__short = String(n.id === "internet" ? "Internet" : n.name || n.id) || n.id;
    n.__rank = SEV_RANK[n.severity] ?? 0;
    n.__isRoot = n.id === "internet" || n.type === "TARGET";
    n.__isEntry = !!n.is_entry_point;
    n.__isCritical = n.severity === "critical" || n.type === "Critical Asset";
    n.__r = n.__isRoot ? 10 : (n.__isCritical ? 8 : n.__isEntry ? 7 : 5) + Math.min(n.findings_count || 0, 10) * 0.3;
  });
  const neighbors = /* @__PURE__ */ new Map();
  links.forEach((l) => {
    const s = typeof l.source === "object" ? l.source.id : l.source;
    const t = typeof l.target === "object" ? l.target.id : l.target;
    if (!neighbors.has(s)) neighbors.set(s, /* @__PURE__ */ new Set());
    if (!neighbors.has(t)) neighbors.set(t, /* @__PURE__ */ new Set());
    neighbors.get(s).add(t);
    neighbors.get(t).add(s);
  });
  return { nodes, links, byId, neighbors, paths: data.paths || [] };
}
let _pathEdgeCache = { index: -2, paths: null, set: /* @__PURE__ */ new Set() };
function activePathEdgeSet() {
  const paths = state.enriched && state.enriched.paths || [];
  if (_pathEdgeCache.index === state.activePathIndex && _pathEdgeCache.paths === paths && _pathEdgeCache.mode === state.graphMode) {
    return _pathEdgeCache.set;
  }
  const set = /* @__PURE__ */ new Set();
  const p = paths[state.activePathIndex];
  if (p && state.graphMode === "path") (p.edge_ids || []).forEach((id) => set.add(id));
  _pathEdgeCache = { index: state.activePathIndex, paths, set, mode: state.graphMode };
  return set;
}
function linkKey(l) {
  return l.edge_id || `${endId(l.source)}\u2192${endId(l.target)}`;
}
const LINK_W = { critical: 2.6, high: 1.9, medium: 1.3, low: 0.8, info: 0.6 };
function graphEffect(id, kind = "edges") {
  if (state.graphMode !== "impact") return null;
  const fix = state.savedFixes.find((r) => r.remediation_id === state.selectedFix);
  if (!state._impact || state._impact.fix !== fix || state._impact.paths !== state.enriched.paths)
    state._impact = { fix, paths: state.enriched.paths, ...impactMembership(state.enriched.paths, fix) };
  const effects = state._impact[kind].get(id);
  return effects ? [...effects].sort().join(" / ") : null;
}
function baseLinkColor(l) {
  const effect = graphEffect(l.edge_id);
  if (effect?.includes(" / ")) return "#70dce4";
  if (effect === "BROKEN") return "#ff786e";
  if (effect === "WEAKENED") return "#ecd16e";
  if (effect === "UNAFFECTED") return "#94a3b8";
  if (state.graphMode === "impact") return "rgba(100,116,139,0.15)";
  if (state.graphMode === "path" && activePathEdgeSet().size && !activePathEdgeSet().has(linkKey(l))) return "rgba(100,116,139,0.12)";
  if (l.structural) return "rgba(100,116,139,0.5)";
  return COLORS[l.severity] || COLORS.link;
}
function visibleNodes() {
  const { nodes, links } = state.enriched;
  const q = state.query.trim().toLowerCase();
  const keep = /* @__PURE__ */ new Set();
  const evidenceQuery = (state.graphQuery || "").trim().toLowerCase();
  const pathMembers = new Set(state.enriched.paths.flatMap(p => p.node_ids || []));
  const focusContext = new Set(state.selectedNode ? [state.selectedNode, ...state.enriched.neighbors.get(state.selectedNode) || []] : []);
  if (state.graphMode === "path") for (const id of state.enriched.paths[state.activePathIndex]?.node_ids || []) focusContext.add(id);
  if (state.graphMode === "impact") {
    for (const n of nodes) if (graphEffect(n.id, "nodes")) focusContext.add(n.id);
  }
  nodes.forEach((n) => {
    const focused = focusContext.has(n.id);
    if (!focused && state.graphSeverity && n.severity !== state.graphSeverity) return;
    if (!focused && state.pathMembersOnly && !pathMembers.has(n.id)) return;
    if (!focused && evidenceQuery && !String(n.__evidenceSearch || "").includes(evidenceQuery)) return;
    if (!focused && state.nodeType && n.type !== state.nodeType) return;
    if (!focused && !state.severities.has(n.severity || "info")) return;
    if (!focused && state.entryOnly && !n.__isEntry && !n.__isRoot) return;
    if (!focused && q && !(String(n.name || "").toLowerCase().includes(q) || (n.ip_addresses || []).some((ip) => String(ip).includes(q)) || (n.__search || "").includes(q))) return;
    keep.add(n.id);
  });
  if (state.surfaceOverview && state.graphMode === "surface" && !q && !evidenceQuery && !state.nodeType && !state.graphSeverity) {
    const overview=nodes.filter(n=>["TARGET","DOMAIN","SUBDOMAIN","IP_ADDRESS"].includes(n.type)).sort((a,b)=>a.type==="TARGET"?-1:b.type==="TARGET"?1:String(a.name).localeCompare(String(b.name)));
    const allowed=new Set(overview.slice(0,80).map(n=>n.id));
    for(const id of focusContext)allowed.add(id);
    for(const id of keep)if(!allowed.has(id))keep.delete(id);
  }
  if (state.focusConnections && state.selectedNode && state.graphMode === "surface") {
    for (const id of keep) if (!focusContext.has(id)) keep.delete(id);
  }
  const fnodes = nodes.filter((n) => keep.has(n.id));
  const fids = new Set(fnodes.map((n) => n.id));
  const flinks = links.filter((l) => {
    if (state.hideStructural && l.structural) return false;
    return fids.has(endId(l.source)) && fids.has(endId(l.target));
  });
  return { nodes: fnodes, links: flinks };
}
function three() {
  return THREE || null;
}
let _hoverRaf3D = 0;
let _hoverPending3D = void 0;
function makeLabelSprite(T, text, color) {
  const pad = 10;
  const fs = 42;
  const cv = document.createElement("canvas");
  const ctx = cv.getContext("2d");
  ctx.font = `600 ${fs}px 'IBM Plex Sans', sans-serif`;
  const w = Math.ceil(ctx.measureText(text).width) + pad * 2;
  cv.width = w;
  cv.height = fs + pad * 2;
  const c2 = cv.getContext("2d");
  const r = 18;
  c2.fillStyle = "rgba(7,13,24,0.85)";
  c2.strokeStyle = color;
  c2.lineWidth = 2;
  c2.beginPath();
  c2.roundRect(1, 1, cv.width - 2, cv.height - 2, r);
  c2.fill();
  c2.stroke();
  c2.font = `600 ${fs}px "IBM Plex Sans", sans-serif`;
  c2.fillStyle = "#e2e8f0";
  c2.textBaseline = "middle";
  c2.fillText(text, pad, cv.height / 2 + 2);
  const tex = new T.CanvasTexture(cv);
  tex.minFilter = T.LinearFilter;
  const mat = new T.SpriteMaterial({ map: tex, transparent: true, depthWrite: false, depthTest: false });
  const sp = new T.Sprite(mat);
  const h = 12;
  sp.scale.set(h * cv.width / cv.height, h, 1);
  sp.renderOrder = 11;
  return sp;
}
function hexA(hex, alpha) {
  const h = String(hex || "#4d94ff").replace("#", "");
  const n = parseInt(h.length === 3 ? h.split("").map((c) => c + c).join("") : h, 16);
  return `rgba(${n >> 16 & 255},${n >> 8 & 255},${n & 255},${alpha})`;
}
function makeGlowSprite(T, hexColor, worldSize) {
  const S = 128;
  const cv = document.createElement("canvas");
  cv.width = S;
  cv.height = S;
  const ctx = cv.getContext("2d");
  const grad = ctx.createRadialGradient(64, 64, 4, 64, 64, 62);
  grad.addColorStop(0, hexA(hexColor, 0.55));
  grad.addColorStop(0.55, hexA(hexColor, 0.18));
  grad.addColorStop(1, hexA(hexColor, 0));
  ctx.fillStyle = grad;
  ctx.fillRect(0, 0, S, S);
  const tex = new T.CanvasTexture(cv);
  tex.minFilter = T.LinearFilter;
  const sp = new T.Sprite(new T.SpriteMaterial({ map: tex, transparent: true, depthWrite: false }));
  sp.scale.set(worldSize, worldSize, 1);
  sp.renderOrder = 0;
  sp.userData.keepAlways = true;
  return sp;
}
const iconTextures = /* @__PURE__ */ new Map();
const geometries = /* @__PURE__ */ new Map();
function geometry(key, create) {
  if (!geometries.has(key)) geometries.set(key, create());
  return geometries.get(key);
}
function makeIconSprite(T, role, worldSize) {
  const S = 128;
  const cv = document.createElement("canvas");
  cv.width = S;
  cv.height = S;
  const ctx = cv.getContext("2d");
  ctx.fillStyle = "#111d2b";
  ctx.beginPath();
  ctx.arc(64, 64, 60, 0, Math.PI * 2);
  ctx.fill();
  drawRoleIcon(ctx, role, 64, 64, 84);
  const tex = iconTextures.get(role) || new T.CanvasTexture(cv);
  iconTextures.set(role, tex);
  tex.minFilter = T.LinearFilter;
  const mat = new T.SpriteMaterial({ map: tex, transparent: true, depthWrite: false, depthTest: false });
  const sp = new T.Sprite(mat);
  sp.scale.set(worldSize, worldSize, 1);
  sp.renderOrder = 10;
  return sp;
}
function nodeObject3D(node) {
  const T = three();
  if (!T) return void 0;
  if (node.__group) {
    node.__group.traverse((o) => {
      if (o.isSprite && !o.userData.keepAlways) o.visible = shouldShowNodeLabel(node);
    });
    return node.__group;
  }
  const color = new T.Color(COLORS[node.severity] || COLORS.info);
  const g = new T.Group();
  let mesh;
  const s = node.__r || 5;
  if (node.__isRoot) {
    mesh = new T.Mesh(
      geometry("root", () => new T.SphereGeometry(9, 16, 12)),
      new T.MeshBasicMaterial({ color: 14870768, wireframe: true, transparent: true, opacity: 0.55 })
    );
    const core = new T.Mesh(
      geometry("core", () => new T.SphereGeometry(3, 12, 8)),
      new T.MeshBasicMaterial({ color: 16777215 })
    );
    g.add(core);
  } else if (roleOf(node) === "database") {
    mesh = new T.Mesh(
      geometry(`cylinder-${s}`, () => new T.CylinderGeometry(s * 0.8, s * 0.8, s * 1.5, 12)),
      new T.MeshStandardMaterial({ color, emissive: color, emissiveIntensity: 0.3, roughness: 0.4 })
    );
  } else if (node.__isCritical) {
    mesh = new T.Mesh(
      geometry(`octa-${s}`, () => new T.OctahedronGeometry(s * 0.85)),
      new T.MeshStandardMaterial({ color, emissive: color, emissiveIntensity: 0.55, metalness: 0.35, roughness: 0.35 })
    );
  } else if (node.__isEntry) {
    mesh = new T.Mesh(
      geometry(`box-${s}`, () => new T.BoxGeometry(s, s, s)),
      new T.MeshStandardMaterial({ color, emissive: color, emissiveIntensity: 0.35, metalness: 0.2, roughness: 0.5 })
    );
  } else {
    mesh = new T.Mesh(
      geometry(`sphere-${s}`, () => new T.SphereGeometry(s * 0.7, 12, 8)),
      new T.MeshStandardMaterial({ color, emissive: color, emissiveIntensity: 0.12, metalness: 0.1, roughness: 0.6 })
    );
  }
  if (state.enriched.nodes.length <= 120 || node.__isRoot) g.add(mesh);
  const ring = new T.Mesh(
    geometry(`ring-${s}`, () => new T.TorusGeometry(s * 1.1, 0.28, 6, 24)),
    new T.MeshBasicMaterial({ color: 16777215, transparent: true, opacity: 0 })
  );
  ring.name = "__ring";
  ring.visible = false;
  g.add(ring);
  try {
    const icon = makeIconSprite(T, roleOf(node), node.__isRoot ? 17 : 14);
    icon.position.z = s + 1;
    icon.userData.keepAlways = true;
    g.add(icon);
  } catch (e) {
  }
  try {
    if (shouldShowNodeLabel(node)) {
      const short = String(node.__short || node.id).slice(0, 26);
      const text = (node.findings_count || 0) > 0 && !node.__isRoot ? `${short} \xB7 ${node.findings_count}` : short;
      const label = makeLabelSprite(T, text, "#" + color.getHexString());
      label.position.y = s + 11.5;
      label.userData.graphLabel = true;
      label.visible = shouldShowNodeLabel(node);
      g.add(label);
    }
  } catch (e) {
  }
  node.__group = g;
  node.__ring = ring;
  return g;
}
function shouldShowNodeLabel(node) {
  const path = state.enriched?.paths?.[state.activePathIndex];
  const important = node.__isRoot || node.__isEntry && state.enriched.nodes.length < 80 || state.selectedNode === node.id || state.hoverNode === node.id || state.graphMode === "path" && (path?.node_ids || []).includes(node.id);
  return important || state.showLabels && (state.enriched?.nodes.length || 0) <= 45;
}
function markSelection3D() {
  if (!state.graph3d || !state.enriched) return;
  wakeGraph();
  state.enriched.nodes.forEach((n) => {
    const selectedPath = state.enriched.paths[state.activePathIndex];
    const dimmed = state.selectedNode !== n.id && (state.graphMode === "path" && selectedPath && !selectedPath.node_ids.includes(n.id) || state.graphMode === "impact" && !graphEffect(n.id, "nodes"));
    if (n.__group) n.__group.traverse((o) => {
      if (o.isSprite && o.userData.keepAlways) o.material.opacity = dimmed ? 0.14 : 1;
    });
    if (n.__group && shouldShowNodeLabel(n) && !n.__group.children.some((o) => o.userData.graphLabel)) {
      const label = makeLabelSprite(three(), String(n.name || n.id).slice(0, 32), "#d9e8df");
      label.userData.graphLabel = true;
      label.position.y = (n.__r || 5) + 12;
      n.__group.add(label);
    }
    if (n.__group) n.__group.traverse((o) => {
      if (o.material && !o.isSprite && o.name !== "__ring") {
        o.material.transparent = true;
        const path = state.enriched.paths[state.activePathIndex];
        o.material.opacity = state.graphMode === "path" && path && !path.node_ids.includes(n.id) ? 0.16 : state.graphMode === "impact" && !graphEffect(n.id, "nodes") ? 0.16 : 1;
      }
    });
    if (n.__ring) {
      n.__ring.visible = state.selectedNode === n.id || state.hoverNode === n.id;
      n.__ring.material.opacity = 0.9;
    }
    if (n.__group) n.__group.traverse((o) => {
      if (o.isSprite && !o.userData.keepAlways) o.visible = shouldShowNodeLabel(n);
    });
  });
}
function dressStage(G) {
  const T = three();
  if (!T) return;
  const scene = G.scene();
  if (scene.__reconaiDressed) return;
  scene.__reconaiDressed = true;
  try {
    const grid = new T.GridHelper(1500, 46, 1920728, 988970);
    grid.position.y = -95;
    grid.material.transparent = true;
    grid.material.opacity = 0.2;
    scene.add(grid);
  } catch (e) {
  }
}
function initGraph3D() {
  if (!ForceGraph3D) return;
  state.graph3d = new ForceGraph3D(elements.graph3d, { controlType: "orbit" });
  const G = state.graph3d;
  try {
    G.renderer().setPixelRatio(Math.min(window.devicePixelRatio || 1, 1.75));
  } catch (e) {
  }
  G.backgroundColor("rgba(0,0,0,0)").showNavInfo(false).cooldownTicks(150).cooldownTime(6e3).nodeLabel((n) => `<div><b>${escapeHtml(n.name)}</b><br>${escapeHtml(NODE_ROLES[roleOf(n)].label)} \xB7 ${escapeHtml(n.id)}<br>Evidence confidence ${escapeHtml(n.confidence ?? "Not saved")} (${escapeHtml(n.confidence_value ?? "Not saved")})${n.risk_score != null ? "<br>Finding Risk " + escapeHtml(n.risk_score) : ""}</div>`).nodeColor((n) => COLORS[n.severity] || COLORS.info).nodeVal((n) => n.__r || 5).nodeOpacity(1).nodeThreeObject((n) => nodeObject3D(n)).nodeThreeObjectExtend(false).linkThreeObject((l) => {
    if (!graphEffect(l.edge_id)?.includes("BROKEN")) return null;
    if (!l.__impactLine) {
      const geometry2 = new THREE.BufferGeometry();
      geometry2.setAttribute("position", new THREE.BufferAttribute(new Float32Array(6), 3));
      l.__impactLine = new THREE.Line(geometry2, new THREE.LineDashedMaterial({ color: 16742510, dashSize: 4, gapSize: 3 }));
      l.__impactLine.userData.impactLine = true;
    }
    l.__impactLine.material.color.set(graphEffect(l.edge_id).includes(" / ") ? 7396580 : 16742510);
    return l.__impactLine;
  }).linkPositionUpdate((object, { start, end }) => {
    if (!object.userData.impactLine) return false;
    object.geometry.attributes.position.array.set([start.x, start.y, start.z, end.x, end.y, end.z]);
    object.geometry.attributes.position.needsUpdate = true;
    object.computeLineDistances();
    return true;
  }).linkLabel((l) => `<div style="font-family:Inter,sans-serif"><b>${escapeHtml((graphEffect(l.edge_id) ? graphEffect(l.edge_id) + " \xB7 " : "") + (l.label || l.pivot || ""))}</b><br/>${escapeHtml(l.technique || "")} \xB7 ${escapeHtml(l.severity || "")}<br/>${escapeHtml(l.reason || "")}</div>`).linkColor((l) => {
    const edgeSet = activePathEdgeSet();
    if (edgeSet.has(linkKey(l))) return COLORS.linkPath;
    if (state.hoverNode && (endId(l.source) === state.hoverNode || endId(l.target) === state.hoverNode)) return COLORS.linkHighlight;
    return baseLinkColor(l);
  }).linkWidth((l) => {
    const edgeSet = activePathEdgeSet();
    if (edgeSet.has(linkKey(l))) return 3;
    if (l.structural) return 0.5;
    return LINK_W[l.severity] || 0.8;
  }).linkOpacity(0.9).linkDirectionalArrowLength((l) => l.structural ? 0 : 5).linkDirectionalArrowRelPos(1).linkDirectionalArrowColor((l) => baseLinkColor(l)).linkCurvature(0.12).linkDirectionalParticles((l) => {
    if (!state.particles) return 0;
    if (activePathEdgeSet().has(linkKey(l))) return 4;
    return 0;
  }).linkDirectionalParticleWidth(2.4).linkDirectionalParticleSpeed(6e-3).linkDirectionalParticleColor(() => COLORS.linkPath).onNodeHover((n) => {
    _hoverPending3D = n || null;
    if (_hoverRaf3D) return;
    _hoverRaf3D = requestAnimationFrame(() => {
      _hoverRaf3D = 0;
      const node = _hoverPending3D;
      _hoverPending3D = void 0;
      state.hoverNode = node ? node.id : null;
      elements.graph3d.style.cursor = node ? "pointer" : null;
      G.nodeOpacity(G.nodeOpacity());
      G.linkColor(G.linkColor());
      markSelection3D();
    });
  }).onNodeClick((n) => handleNodeSelection(n, "3d")).onLinkClick((l) => showEdge(l)).onEngineStop(() => {
    state.settled3d = true;
    if (!state._fitted3d && state.viewMode === "3d" && state.graph3d) {
      state._fitted3d = true;
      try {
        if (state.graphMode === "path") fitSelectedPath();
        else centerView(500);
      } catch (e) {
      }
    }
    wakeGraph();
  }).onBackgroundClick(clearGraphSelection).onDagError(() => {
    showToast("Cycle in graph - attack flow unavailable, using Orbit layout");
    setLayout("force");
  }).enableNodeDrag(false);
  try {
    const T = three();
    if (T) {
      const scene = G.scene();
      scene.add(new T.AmbientLight(8952251, 1.4));
      const key = new T.DirectionalLight(16777215, 1.6);
      key.position.set(60, 120, 80);
      scene.add(key);
      const rim = new T.DirectionalLight(3900150, 0.9);
      rim.position.set(-80, -40, -60);
      scene.add(rim);
      scene.fog = new T.FogExp2(725006, 55e-5);
      dressStage(G);
    }
  } catch (e) {
  }
  try {
    G.d3Force("link").distance((l) => 55);
    G.d3Force("charge").strength(-300).distanceMax(700);
    G.d3AlphaDecay(0.02);
    G.d3VelocityDecay(0.3);
  } catch (e) {
  }
  const calm = () => {
    try {
      const c = G.controls();
      if (c) {
        c.enableDamping = true;
        c.dampingFactor = 0.08;
        c.zoomSpeed = 0.85;
        c.rotateSpeed = 0.72;
        c.panSpeed = 0.8;
        c.minDistance = 55;
        c.maxDistance = 4200;
        c.autoRotate = state.autoRotate;
        c.autoRotateSpeed = 0.42;
        c.addEventListener("start", () => {
          state._fitted3d = true;
        });
        return true;
      }
    } catch (e) {
    }
    return false;
  };
  if (!calm()) setTimeout(calm, 600);
}
function paintNode2D(node, ctx, globalScale) {
  const st = state;
  const x = node.x, y = node.y;
  const color = COLORS[node.severity] || COLORS.info;
  const selectedPath = st.enriched.paths[st.activePathIndex];
  const dimmed = st.graphMode === "path" && selectedPath && !selectedPath.node_ids.includes(node.id) || st.graphMode === "impact" && !graphEffect(node.id, "nodes") || st.hoverNode && !(node.id === st.hoverNode || (st.enriched.neighbors.get(st.hoverNode) || /* @__PURE__ */ new Set()).has(node.id));
  const inPath = (() => {
    const p = st.enriched.paths[st.activePathIndex];
    return p && p.nodes && p.nodes.includes(node.id);
  })();
  const r = node.__r || 5;
  ctx.save();
  ctx.globalAlpha = dimmed ? 0.15 : 1;
  if (node.__isCritical || node.__isEntry || inPath || st.selectedNode === node.id) {
    ctx.shadowColor = color;
    ctx.shadowBlur = 22;
  }
  ctx.lineWidth = st.selectedNode === node.id ? 3 : 2;
  ctx.strokeStyle = st.selectedNode === node.id || st.hoverNode === node.id ? "#ffffff" : color;
  ctx.fillStyle = "#0b0f17";
  const iconRadius = Math.max(r, 13);
  ctx.beginPath();
  ctx.arc(x, y, iconRadius, 0, 2 * Math.PI);
  ctx.fill();
  ctx.stroke();
  ctx.shadowBlur = 0;
  drawRoleIcon(ctx, roleOf(node), x, y, iconRadius * 1.45);
  if ((node.findings_count || 0) > 0 && !node.__isRoot) {
    const t = String(node.findings_count);
    ctx.font = "700 9px 'IBM Plex Sans', sans-serif";
    const tw = ctx.measureText(t).width;
    ctx.fillStyle = color;
    ctx.beginPath();
    ctx.arc(x + r + 3, y - r - 3, 8, 0, 2 * Math.PI);
    ctx.fill();
    ctx.fillStyle = "#050506";
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText(tw > 12 ? "9+" : t, x + r + 3, y - r - 2.5);
  }
  const showLabel = node.__isRoot || node.__isEntry || node.__isCritical || st.selectedNode === node.id || st.hoverNode === node.id || inPath || st.showLabels && st.enriched.nodes.length <= 45 || globalScale > 2.2;
  if (showLabel) {
    const label = String(node.__short || node.id).slice(0, 30);
    ctx.font = `${node.__isCritical || node.__isEntry ? "700" : "500"} ${Math.max(11 / Math.sqrt(globalScale), 4)}px 'IBM Plex Sans', sans-serif`;
    const lw = ctx.measureText(label).width;
    const ly = y + r + 12;
    ctx.fillStyle = "rgba(7,13,24,0.85)";
    ctx.strokeStyle = color;
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.roundRect(x - lw / 2 - 6, ly - 9, lw + 12, 18, 5);
    ctx.fill();
    ctx.stroke();
    ctx.fillStyle = "#e2e8f0";
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText(label, x, ly + 0.5);
    if (node.__isEntry && !node.__isRoot) {
      ctx.font = "700 8px 'IBM Plex Sans', sans-serif";
      ctx.fillStyle = "#ff944d";
      ctx.fillText("ENTRY", x, ly + 13);
    }
  }
  ctx.restore();
}
function paintLink2D(link, ctx, globalScale) {
  const st = state;
  const s = link.source, t = link.target;
  if (!s || !t || typeof s.x !== "number" || typeof t.x !== "number") return;
  const edgeSet = activePathEdgeSet();
  const isPath = edgeSet.has(linkKey(link));
  const isHover = st.hoverNode && (endId(s) === st.hoverNode || endId(t) === st.hoverNode);
  const dim = edgeSet.size > 0 && !isPath || st.hoverNode && !isHover;
  ctx.save();
  ctx.globalAlpha = dim ? 0.12 : link.structural ? 0.5 : 0.9;
  ctx.strokeStyle = isPath ? COLORS.linkPath : isHover ? COLORS.linkHighlight : baseLinkColor(link);
  ctx.lineWidth = (isPath ? 3 : LINK_W[link.severity] || 0.8) / Math.sqrt(globalScale);
  if (link.structural || graphEffect(link.edge_id)?.includes("BROKEN")) ctx.setLineDash([6 / Math.sqrt(globalScale), 4 / Math.sqrt(globalScale)]);
  ctx.beginPath();
  ctx.moveTo(s.x, s.y);
  ctx.lineTo(t.x, t.y);
  ctx.stroke();
  ctx.setLineDash([]);
  if ((isPath || isHover || graphEffect(link.edge_id)) && (link.label || link.technique)) {
    const mx = (s.x + t.x) / 2, my = (s.y + t.y) / 2;
    ctx.font = `700 ${Math.max(11 / Math.sqrt(globalScale), 4)}px "JetBrains Mono", monospace`;
    const tag = graphEffect(link.edge_id) || link.label || link.technique;
    const tw = ctx.measureText(tag).width;
    ctx.fillStyle = "rgba(7,13,24,0.9)";
    ctx.strokeStyle = isPath ? COLORS.linkPath : COLORS.linkHighlight;
    ctx.lineWidth = 1;
    ctx.beginPath();
    ctx.roundRect(mx - tw / 2 - 5, my - 16, tw + 10, 15, 4);
    ctx.fill();
    ctx.stroke();
    ctx.fillStyle = "#fff";
    ctx.textAlign = "center";
    ctx.textBaseline = "middle";
    ctx.fillText(tag, mx, my - 8);
  }
  ctx.restore();
}
function initGraph2D() {
  state.graph2d = ForceGraph2D()(elements.graph2d);
  const G = state.graph2d;
  G.backgroundColor("rgba(0,0,0,0)").minZoom(0.05).maxZoom(5).nodeLabel((n) => `${n.name} \xB7 ${NODE_ROLES[roleOf(n)].label} \xB7 ${n.id}`).nodeVal((n) => Math.max(2, (n.__r || 5) / 3)).nodeCanvasObject((n, ctx, s) => paintNode2D(n, ctx, s)).nodeCanvasObjectMode(() => "replace").nodePointerAreaPaint((n, color, ctx) => {
    const r = Math.max(n.__r || 5, 13) + 6;
    ctx.fillStyle = color;
    ctx.beginPath();
    ctx.arc(n.x, n.y, r, 0, 2 * Math.PI);
    ctx.fill();
  }).linkCanvasObject((l, ctx, s) => paintLink2D(l, ctx, s)).linkDirectionalArrowLength((l) => l.structural ? 0 : 5).linkDirectionalArrowRelPos(1).linkDirectionalArrowColor((l) => baseLinkColor(l)).linkDirectionalParticles((l) => {
    if (!state.particles) return 0;
    if (activePathEdgeSet().has(linkKey(l))) return 3;
    return 0;
  }).linkDirectionalParticleWidth(2.2).linkDirectionalParticleSpeed(6e-3).linkDirectionalParticleColor(() => COLORS.linkPath).onNodeHover((n) => {
    state.hoverNode = n ? n.id : null;
    elements.graph2d.style.cursor = n ? "pointer" : null;
  }).onNodeClick((n) => handleNodeSelection(n, "2d")).onLinkClick((l) => showEdge(l)).onBackgroundClick(clearGraphSelection).onDagError(() => {
    showToast("Cycle in graph - attack flow unavailable, using Orbit layout");
    setLayout("force");
  }).enableNodeDrag(false);
  G.onEngineStop(() => {
    state.settled2d = true;
    if (!state._fitted2d && state.viewMode === "2d") {
      state._fitted2d = true;
      if (state.graphMode === "path") fitSelectedPath();
      else centerView(300);
    }
    wakeGraph();
  });
  try {
    G.d3Force("link").distance(() => 60);
    G.d3Force("charge").strength(-260).distanceMax(500);
    G.d3AlphaDecay(0.02);
    G.d3VelocityDecay(0.3);
    G.cooldownTicks(150);
  } catch (e) {
  }
}
function applyGraphData(G, nodes, links) {
  try {
    const prev = /* @__PURE__ */ new Map();
    (G.graphData().nodes || []).forEach((n) => {
      if (n && typeof n.x === "number") prev.set(n.id, n);
    });
    nodes.forEach((n) => {
      const o = prev.get(n.id);
      if (o) {
        n.x = o.x;
        n.y = o.y;
        if (typeof o.z === "number") n.z = o.z;
        n.vx = 0;
        n.vy = 0;
        n.vz = 0;
      }
    });
  } catch (e) {
  }
  const signature = nodes.map((n) => n.id).join("|") + "::" + links.map((l) => l.edge_id || linkKey(l)).join("|");
  if (G.__topology === signature && G.__source === state.data) return;
  G.__topology = signature;
  G.__source = state.data;
  G.__submissions = (G.__submissions || 0) + 1;
  G.graphData({ nodes, links: links.map((l) => ({ ...l, source: endId(l.source), target: endId(l.target) })) });
}
function pushDataToGraphs() {
  state.settled3d = false;
  state.settled2d = false;
  for (const graph of [state.graph3d, state.graph2d]) {
    graph?.nodeVisibility(() => true);
    graph?.linkVisibility(() => true);
  }
  const { nodes, links } = state.enriched;
  if (state.graph3d) applyGraphData(state.graph3d, nodes, links);
  if (state.graph2d) applyGraphData(state.graph2d, nodes, links);
  applyLayout(true, false);
}
function applyLayout(keepPositions, refit = true) {
  state.settled3d = false;
  state.settled2d = false;
  const mode = state.layout === "force" ? null : state.layout === "dag-lr" ? "lr" : "td";
  ["graph3d", "graph2d"].forEach((k) => {
    const G = state[k];
    if (!G) return;
    try {
      G.dagMode(mode);
      if (!keepPositions) {
        G.graphData(G.graphData());
      }
      G.d3ReheatSimulation();
    } catch (e) {
    }
  });
  if (refit) setTimeout(() => centerView(), 450);
}
function setLayout(mode) {
  state.layout = mode;
  if (elements.layoutSelect) elements.layoutSelect.value = mode;
  if (!state.data) return;
  applyLayout(false);
  showToast(`Layout: ${mode === "force" ? "Orbit layout" : mode === "dag-lr" ? "Attack flow (left to right)" : "Attack flow (top to bottom)"}`, "success");
}
function renderGraph() {
  state.enriched = enrichData(state.data);
  state._fitted3d = false;
  state.hoverNode = null;
  state.selectedNode = null;
  if (!state.graph3d) {
    try {
      initGraph3D();
    } catch (error) {
      try {
        state.graph3d?._destructor();
      } catch (_) {
      }
      state.graph3d = null;
      elements.graph3d.replaceChildren();
      console.warn("3D renderer unavailable; using 2D.", error);
    }
  }
  state.rendererError = null;
  if (!state.graph2d) {
    try { initGraph2D(); }
    catch (error) {
      state.graph2d = null;
      console.warn("2D renderer unavailable.", error);
    }
  }
  if (!state.graph2d && !state.graph3d) {
    state.rendererError = "The graph renderer could not start. Saved findings and attack path records remain available below. Try reloading or another browser.";
    return;
  }
  const fallback = document.getElementById("renderer-fallback");
  if (!state.graph3d) {
    state.viewMode = "2d";
    if (fallback) {
      fallback.textContent = "3D renderer unavailable. Showing the interactive 2D graph instead.";
      fallback.classList.remove("hidden");
    }
    showToast("3D renderer could not load; switched to 2D view.", "medium");
  } else if (fallback) {
    fallback.classList.add("hidden");
    fallback.textContent = "";
  }
  pushDataToGraphs();
  refreshVisible();
  updateViewMode(true);
  try {
    if (state.viewMode === "3d" && state.graph3d) {
      state.graph3d.cameraPosition({ x: -60, y: 170, z: 640 }, null, 0);
    }
  } catch (e) {
  }
  setTimeout(() => centerView(1400), 140);
  updateHud();
  const hint = document.getElementById("hud-hint");
  if (hint) hint.classList.remove("hidden");
  initPathControls(state.enriched.paths);
}
function updateHud() {
  const hud = document.getElementById("hud-stats");
  if (!hud || !state.enriched) return;
  hud.classList.remove("hidden");
  const entry = state.enriched.nodes.filter((n) => n.__isEntry).length;
  const paths = (state.enriched.paths || []).length;
  const roles = {};
  state.enriched.nodes.forEach((n) => {
    if (!n.__isRoot) roles[n.role || "server"] = (roles[n.role || "server"] || 0) + 1;
  });
  const roleBits = "";
  hud.innerHTML = `<span class="hud-item"><b>${state.enriched.nodes.length}</b> nodes</span><span class="hud-item"><b>${state.enriched.links.length}</b> edges</span><span class="hud-item"><b>${paths}</b> paths</span><span class="hud-item hud-entry"><b>${entry}</b> entries</span>` + (roleBits ? `<span class="hud-item hud-roles">${escapeHtml(roleBits)}</span>` : "");
}
function handleNodeSelection(node, mode) {
  state.selectedNode = node.id;
  markSelection3D();
  if (mode === "3d") fitGraphNodes(new Set([node.id]), 400);
  else state.graph2d?.centerAt(node.x, node.y, 800);
  showDetails(node);
}
function nodePaths(id) {
  const out = [];
  (state.enriched.paths || []).forEach((p, i) => {
    if ((p.nodes || []).includes(id)) out.push(i);
  });
  return out;
}
function showDetails(node) {
  if (["explorer","paths"].includes(state.dashboardTab)) {
    state.selectedNode=node.id;state.graphMode="surface";state.activePathIndex=-1;document.body.dataset.mobilePanel="intelligence";
    refreshVisible();renderDashboard();
  } else workspace.panel("node",node.id);
}
function whyRed(node, pathCount) {
  const bits = [];
  const sev = (node.severity || "info").toUpperCase();
  bits.push(`${node.name} is graded ${sev}${node.confidence != null ? ` (confidence ${node.confidence})` : ""}.`);
  const ev = node.evidence || {};
  if (ev.vector) bits.push(`CVSS vector ${ev.vector} marks it as remotely reachable.`);
  if (ev.kev || node.is_kev) bits.push(`It is in CISA's Known Exploited catalogue \xE2\u20AC\u201D exploited in the wild right now.`);
  if (node.is_entry_point) bits.push(`It is an internet-reachable entry point: an attacker needs no foothold to start here.`);
  if (pathCount > 0) bits.push(`It sits on ${pathCount} attack path${pathCount > 1 ? "s" : ""} to a critical objective \xE2\u20AC\u201D fixing it collapses those chains.`);
  else bits.push(`It is not on a chained path, but still needs remediation on its own merit.`);
  if (node.remediation) bits.push(node.remediation);
  return bits.join(" ");
}
function renderLlmSection(node) {
  const out = document.getElementById("llm-out");
  if (!out) return;
  const ai = state.aiAnalysis;
  if (ai?.status === "not_generated") {
    out.innerHTML = `<p class="muted">${escapeHtml(ai.message)}</p>`;
    return;
  }
  if (!ai || ai.status === "pending") {
    out.innerHTML = '<p class="muted">Asking the local model\xE2\u20AC\xA6 (CPU inference takes a few minutes on first load; deterministic analysis below is already complete)</p>';
    return;
  }
  if (ai.status === "failed") {
    out.innerHTML = `<p class="muted">Model unavailable (${escapeHtml(ai.error || "")}) \xE2\u20AC\u201D deterministic reasoning shown instead.</p>`;
    return;
  }
  const mine = (ai.analysis.path_narratives || []).filter((n) => {
    const p = (state.enriched.paths || [])[n.path_index];
    return p && (p.nodes || []).includes(node.id);
  });
  const src = ai.source === "llm" ? `LLM (${escapeHtml(ai.model || ai.provider || "")})` : "deterministic fallback (model unavailable)";
  if (!mine.length) {
    out.innerHTML = `<p class="muted">Source: ${src}. No narrated path touches this node.</p>`;
    return;
  }
  out.innerHTML = `<p class="muted">Source: ${src}.</p>` + mine.map(
    (n) => `<div class="explain"><p><b>${escapeHtml(n.headline || "")}</b></p><p>${escapeHtml(n.attacker_narrative || "")}</p></div>`
  ).join("");
}
async function ensureAiAnalysis(scanId, tries = 420) {
  if (state.currentScanId !== scanId) return;
  if (state.aiViewingRevision) return;
  if (state.aiScanId !== scanId) {
    state.aiScanId = scanId;
    state.aiAnalysis = { status: "pending" };
  } else if (state.aiAnalysis && state.aiAnalysis.status !== "pending") {
    return;
  }
  if (tries <= 0) {
    state.aiAnalysis = { status: "failed", error: "The configured AI did not finish within the polling window. Check provider status and retry explicitly." };
    renderBriefing();
    renderDashboard();
    return;
  }
  try {
    let res = await fetch(`/api/scan/${scanId}/ai-analysis`);
    let d = await res.json();
    if (state.currentScanId !== scanId || state.aiScanId !== scanId || state.aiViewingRevision) return;
    if (!res.ok) {
      state.aiAnalysis = { status: "failed", error: d.error || `Request failed (${res.status})` };
    } else {
      const previousStatus = state.aiAnalysis?.analysis_status;
      state.aiAnalysis = d;
      if (d.status === "pending") {
        if (previousStatus !== d.analysis_status) renderDashboard();
        await new Promise((r) => setTimeout(r, 5e3));
        return ensureAiAnalysis(scanId, tries - 1);
      }
    }
  } catch (e) {
    if (state.currentScanId !== scanId || state.aiScanId !== scanId || state.aiViewingRevision) return;
    state.aiAnalysis = { status: "failed", error: String(e.message || e) };
  }
  if (state.selectedNode && document.getElementById("llm-out")) {
    const n = state.enriched.byId.get(state.selectedNode);
    if (n) renderLlmSection(n);
  }
  renderBriefing();
  renderDashboard();
}
let providerStatusRequest = 0;
async function refreshAiProviderStatus() {
  const opener = document.activeElement?.closest('[data-ai-check]');
  const focusSelector = opener ? (opener.closest('.provider-studio') ? '.provider-studio [data-ai-check]' : '.ai-provenance [data-ai-check]') : null;
  const requestedSection = state.dashboardTab;
  const request = ++providerStatusRequest;
  const scanRequest = state.scanRequest;
  const selection = state.aiSelectedProvider;
  let status;
  try {
    const response = await fetch("/api/ai/status" + (selection ? `?provider=${encodeURIComponent(selection)}` : ""));
    status = await response.json();
    if (!response.ok) throw new Error(status.error || status.reason || `Provider status check failed (HTTP ${response.status}).`);
  } catch (error) {
    status = { provider: selection, usable: false, reason: error.message || "Cannot reach the ReconAI service." };
  }
  if (request !== providerStatusRequest || scanRequest !== state.scanRequest || selection !== state.aiSelectedProvider) return;
  state.aiProviderStatus = status;
  if (!selection && providerGroup(status.provider)) state.aiSelectedProvider = status.provider;
  if (state.scanRecord) renderDashboard();
  if (focusSelector && state.dashboardTab === requestedSection && (document.activeElement === document.body || document.activeElement === opener)) {
    document.querySelector(focusSelector)?.focus({preventScroll:true});
  }
}
function renderBriefing() {
  const el = document.getElementById("ai-briefing");
  if (!el) return;
  const ai = state.aiAnalysis;
  if (ai?.status === "not_generated") {
    el.textContent = ai.message;
    return;
  }
  if (!ai || ai.status === "pending") {
    el.innerHTML = '<span class="muted">Analyzing\xE2\u20AC\xA6 (deterministic results already in the graph)</span>';
    return;
  }
  if (ai.status === "failed") {
    el.innerHTML = `<span class="muted">Model unavailable \xE2\u20AC\u201D graph shows deterministic analysis.</span>`;
    return;
  }
  const a = ai.analysis || {};
  const src = ai.source === "llm" ? `LLM (${escapeHtml(ai.model || ai.provider || "")})` : "deterministic";
  const fixes = (a.remediation_plan || []).slice(0, 3).map(
    (r) => `<li><b>P${r.priority}</b> ${escapeHtml(r.finding_title || "")}` + (r.paths_severed_count ? ` <span class="tech-chip">\xE2\u02C6\u2019${r.paths_severed_count} paths</span>` : "") + "</li>"
  ).join("");
  el.innerHTML = `
        <div class="brief-src">Source: ${src} \xB7 risk <b>${escapeHtml(a.overall_risk || "")}</b></div>
        <p>${escapeHtml(a.executive_summary || "")}</p>
        ${fixes ? `<div class="section-label" style="margin:8px 0 4px">Fix first</div><ul class="brief-fixes">${fixes}</ul>` : ""}`;
}
async function fetchExplain(node) {
  const out = document.getElementById("explain-out");
  if (out) out.innerHTML = '<p class="muted">Loading explanation\xE2\u20AC\xA6</p>';
  try {
    const identifier = node.finding_id || node.title;
    if (!identifier) throw new Error("This finding has no explanation identifier.");
    const res = await fetch(`/api/scan/${state.currentScanId}/explain/${encodeURIComponent(identifier)}`);
    const d = await res.json();
    if (d.error) throw new Error(d.error);
    const cf = d.counterfactual || {};
    if (out) out.innerHTML = `
            <div class="explain">
                <p><b>Why dangerous:</b> ${escapeHtml(d.why_dangerous || "")}</p>
                <p><b>Assessment:</b> ${escapeHtml(d.attacker_capability || "")}</p>
                <p><b>Affects ${d.path_count_affected || 0} path(s).</b>
                Fixing removes ${cf.paths_removed ?? "?"} path(s); residual risk ${cf.residual_risk ?? "?"};
                alternatives remain: ${cf.alternative_paths_remain ? "yes" : "no"}.</p>
            </div>`;
  } catch (e) {
    if (out) out.innerHTML = `<p class="muted">Explanation unavailable: ${escapeHtml(e.message)}</p>`;
  }
}
function initPathControls(paths) {
  if (!paths || paths.length === 0) {
    elements.pathControls.classList.add("hidden");
    return;
  }
  elements.pathControls.classList.remove("hidden");
  state.activePathIndex = -1;
  state.animationStep = 0;
  updatePathUI();
  repaintPathLinks();
}
function jumpToPath(i) {
  if (!state.enriched?.paths?.[i]) return;
  pausePathPlayback();
  playbackPath = null;
  state.activePathIndex = i;
  state.graphMode = "path";
  refreshVisible();
  elements.pathControls.classList.remove("hidden");
  state.animationStep = 0;
  updatePathUI();
  repaintPathLinks();
  renderDashboard();
}
function showEdge(edge) {
  elements.details.classList.remove("hidden");
  elements.detailsContent.innerHTML = `<h2>${escapeHtml(edge.type || edge.label)}</h2><p>${escapeHtml(graphEffect(edge.edge_id) || "")}</p><pre>${escapeHtml(JSON.stringify({ ...edge, source: endId(edge.source), target: endId(edge.target) }, null, 2))}</pre>`;
}
function updatePathUI() {
  const paths = state.enriched.paths;
  const path = paths[state.activePathIndex];
  if (!path) return;
  elements.pathIndex.innerText = `${path.path_id} \xB7 Path ${state.activePathIndex + 1} / ${paths.length}`;
  elements.pathRisk.innerText = `Modeled risk ${path.risk}`;
  elements.pathRisk.className = "risk-pill " + (path.risk >= 70 ? "rk-crit" : path.risk >= 40 ? "rk-high" : "rk-med");
  const stages = path.stages && path.stages.length ? path.stages : path.steps.map((s) => s.stage).filter(Boolean);
  const techniques = [...new Set((path.steps || []).map((s) => s.technique).filter(Boolean))];
  if (elements.pathDetail) {
    elements.pathDetail.innerHTML = `
            <span class="hypothesis-label">Hypothesis \xB7 verification required</span>
            <div class="stage-row">${(stages.length ? stages : ["n/a"]).map((s) => `<span class="stage-chip">${escapeHtml(s)}</span>`).join(`<span class="stage-arrow">&rarr;</span>`)}</div>
            <div class="tech-row">${techniques.map((t) => `<span class="tech-chip">${escapeHtml(t)}</span>`).join("")}
            <span class="obj">${escapeHtml((path.objectives || []).join(" \xB7 ") || "")}</span></div>`;
  }
}
function repaintPathLinks() {
  if (!state.enriched) return;
  if (state.graph3d) {
    state.graph3d.linkThreeObject(state.graph3d.linkThreeObject());
    state.graph3d.linkColor(state.graph3d.linkColor());
    state.graph3d.linkWidth(state.graph3d.linkWidth());
    state.graph3d.linkDirectionalParticles(state.graph3d.linkDirectionalParticles());
  }
  markSelection3D();
}
function emitStepParticles(step) {
  const edgeSet = (s) => s === `${step.from}\u2192${step.to}`;
  [state.graph3d, state.graph2d].forEach((G) => {
    if (!G || !G.emitParticle) return;
    try {
      const gd = G.graphData();
      const link = gd.links.find((l) => edgeSet(`${endId(l.source)}\u2192${endId(l.target)}`));
      if (link) {
        G.emitParticle(link);
        G.emitParticle(link);
      }
    } catch (e) {
    }
  });
}
let playbackPath = null;

function pausePathPlayback() {
  clearTimeout(state.animationTimer);
  state.animationTimer = null;
  state.isAnimating = false;
  elements.pathPlay.classList.remove("hidden");
  elements.pathPause.classList.add("hidden");
}

function animatePath() {
  if (!state.isAnimating || !playbackPath) return;
  const steps = playbackPath.steps;
  const step = steps[state.animationStep];
  const node = state.enriched.byId.get(step.to);
  const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  if (!reducedMotion) emitStepParticles(step);
  if (node) {
    state.selectedNode = node.id;
    markSelection3D();
    wakeGraph();
    if (!reducedMotion) fitGraphNodes(new Set([node.id]), 400);
  }
  state.animationStep++;
  const progress = document.getElementById("path-progress");
  progress.textContent = `Step ${state.animationStep} of ${steps.length} · ${node?.name || step.to || "Saved relationship"}`;
  if (state.animationStep >= steps.length) {
    pausePathPlayback();
    return;
  }
  state.animationTimer = setTimeout(animatePath, 2200 / Number(elements.pathSpeed.value || 2));
}
function formatSeverity(value) {
  return String(value || "info").toUpperCase();
}
function renderAiPanel() {
  const notice=state.aiBaselineRequested ? `<aside class="assessment-note">Comparison request: scan #${Number(state.currentScanId)} against baseline #${Number(state.aiBaselineRequested)}. Requires LangGraph. Choose the provider and explicitly generate below. <button id="clear-ai-baseline">Use current scan only</button></aside>` : "";
  return notice + renderAiPanelBody();
}
function renderAiPanelBody() {
  const ai = state.aiAnalysis;
  const provider = state.aiProviderStatus;
  if (ai?.status === "ready" && ai.investigation?.report_evidence) {
    return renderAnalystReport(ai, provider, document.body.dataset.userRole);
  }
  const generated = ai?.source === "llm";
  const ready = ai?.status === "ready";
  const failed = ai?.status === "failed";
  const notGenerated = ai?.status === "not_generated";
  const title = generated ? "AI explanation" : ready ? "Engine summary" : notGenerated ? "No saved AI analysis" : failed ? "AI unavailable" : "Generating AI explanation";
  const analysis = ai?.analysis || {};
  const noPaths = (ai?.attempts || []).some((attempt) => attempt.reason === "no attack paths to narrate");
  const reason = ai?.error || ai?.attempts?.find((attempt) => !attempt.accepted)?.reason;
  const description = generated ? "Model-generated interpretation of this assessment. Validate its conclusions against the findings." : ready ? `This response was produced by the deterministic engine, not an LLM. ${noPaths ? "No modeled paths needed narration." : reason || "A usable model response was unavailable."}` : failed ? ai.error || "Check the configured AI provider and try again." : ai?.message || "Waiting for the configured AI provider. Findings and evidence are already available.";
  const retry = document.body.dataset.userRole !== "viewer" && ai?.status !== "pending";
  const saved = ai?.investigation?.saved_deterministic || {};
  const investigation = ai?.investigation || {};
  const pending = ai?.status === "pending";
  const liveProvider = renderAIConnection(provider);
  const progress = pending ? `<div class="ai-progress" role="status"><span class="ai-progress-mark" aria-hidden="true"></span><div><b>${ai.analysis_status === "QUEUED" ? "Waiting for the model" : "Generating explanation"}</b><p>${ai.analysis_status === "QUEUED" ? "Another analysis may be using the provider. This request is queued." : "Generation time depends on the configured provider. You can continue investigating; saved findings remain available."}</p></div></div>` : "";
  const diagnostics = (ai?.attempts?.length || ai?.provider_message) ? `<details class="ai-diagnostics"><summary>Generation &amp; validation details</summary><p>${escapeHtml(ai.provider_message || "")}</p>${(ai.attempts || []).map(a => `<p>Attempt ${escapeHtml(a.attempt)} · ${a.accepted ? "Accepted" : "Not accepted"} · ${escapeHtml(a.reason)}</p>`).join("")}<p>Rejected or unavailable model output uses a clearly labeled engine summary. Saved findings and scores remain authoritative.</p></details>` : "";
  const showValue = (value) => value === void 0 || value === null ? "Not saved" : escapeHtml(typeof value === "object" ? JSON.stringify(value) : String(value));
  const savedMetrics = saved.scoring || saved.paths?.length || saved.remediations?.length || saved.findings?.length ? `<section class="ai-response-section saved-deterministic"><h3>Saved deterministic results</h3><p>These values come from the saved assessment snapshots. The AI explains them but cannot change them.</p>
            <h4>Assessment scores</h4><dl>${[["risk_score", "Overall Risk"], ["security_score", "Security Score"], ["rating", "Rating"]].map(([key, label]) => `<div><dt>${label}</dt><dd>${showValue(saved.scoring?.[key])}</dd></div>`).join("")}</dl>
            ${(saved.findings || []).length ? `<h4>Finding Risk</h4><ul>${saved.findings.map((row) => `<li><b>${showValue(row.finding_id)}</b> \xB7 Risk ${showValue(row.risk_score)} \xB7 Applicability ${showValue(row.applicability)}</li>`).join("")}</ul>` : ""}
            ${(saved.paths || []).length ? `<h4>Saved attack paths</h4><ul>${saved.paths.map((row) => `<li><b>${showValue(row.path_id)}</b> \xB7 Risk ${showValue(row.risk)} \xB7 Confidence ${showValue(row.confidence ?? row.confidence_level)} \xB7 Findings ${showValue(row.finding_ids)}</li>`).join("")}</ul>` : ""}
            ${(saved.remediations || []).length ? `<h4>Saved remediation priorities</h4><ul>${saved.remediations.map((row) => `<li><b>${showValue(row.remediation_id)}</b> \xB7 Priority ${showValue(row.priority_rank)} \xB7 Priority Score ${showValue(row.priority_score)} \xB7 Path Impact ${showValue(row.path_impact_score)} \xB7 Finding Risk ${showValue(row.finding_risk)} \xB7 Security Score ${showValue(row.security_score_before)} \u2192 ${showValue(row.security_score_after)}</li>`).join("")}</ul>` : ""}
            <h4>Assessment completeness</h4><pre>${showValue(ai?.investigation?.completeness)}</pre></section>` : "";
  return `${ready ? '<aside class="assessment-note">Earlier saved AI format. This revision is preserved as generated. Regenerate explicitly to create the analyst report.</aside>' : ""}${liveProvider}<section class="llm-response" aria-label="AI analysis and source">
        <span class="ai-source-badge">${generated ? "AI-ASSISTED EXPLANATION" : ready ? "SAVED ENGINE SUMMARY" : pending ? "GENERATION IN PROGRESS" : "NO MODEL RESPONSE"}</span>${progress}
        <div class="panel-intro"><span class="eyebrow">INTERPRETATION / ${escapeHtml(ai?.data_boundary || "BOUNDARY NOT RECORDED")}</span><h3>${title}</h3><p>${escapeHtml(description)}</p></div>
        <details class="ai-provenance"><summary>Provider, model &amp; response provenance</summary><dl class="ai-source-record"><div><dt>Response source</dt><dd>${generated ? "LLM" : ready ? "Deterministic engine" : notGenerated ? "Not generated" : failed ? "No response" : "Pending"}</dd></div><div><dt>${ready ? 'Recorded model' : 'Configured model'}</dt><dd>${escapeHtml(ready ? ai?.model || 'Not recorded' : provider?.model || 'Not reported')}</dd></div><div><dt>${ready ? 'Recorded provider' : 'Configured provider'}</dt><dd>${escapeHtml(ready ? ai?.provider || 'Not recorded' : provider?.provider || 'Checking')}</dd></div></dl>
        ${ai?.revision ? `<dl class="ai-attachment-record"><div><dt>Saved revision</dt><dd>${showValue(ai.revision)}</dd></div><div><dt>Analysis state</dt><dd>${showValue(ai.analysis_status || "LEGACY_ATTACHMENT")}</dd></div><div><dt>${ai.saved_at ? "Saved at" : "Response timestamp"}</dt><dd>${showValue(ai.saved_at || ai.response_timestamp)}</dd></div><div><dt>Analysis version</dt><dd>${showValue(ai.analysis_version)}</dd></div></dl>` : ""}
        </details>
        ${diagnostics}${retry ? `<button class="ai-retry" type="button" data-ai-retry>${notGenerated ? "Generate AI explanation" : "Regenerate AI explanation"}</button>` : ""}
        ${analysis.executive_summary ? `<section class="ai-response-section"><h3>Assessment summary</h3><p>${escapeHtml(analysis.executive_summary)}</p></section>` : ""}
        ${analysis.technical_summary ? `<section class="ai-response-section"><h3>Technical assessment</h3><p>${escapeHtml(analysis.technical_summary)}</p></section>` : ""}
        ${savedMetrics ? `<details><summary>Authoritative saved results explained by this analysis</summary>${savedMetrics}</details>` : ""}
        ${(investigation.top_risks || []).length ? `<section class="ai-response-section"><h3>Finding explanations</h3>${investigation.top_risks.map((row) => `<p><b>${escapeHtml(row.finding_id)}</b> ${escapeHtml(row.text)}</p>`).join("")}</section>` : ""}
        ${analysis.attack_chain_summary ? `<section class="ai-response-section"><h3>Path interpretation</h3><p>${escapeHtml(analysis.attack_chain_summary)}</p></section>` : ""}
        ${(analysis.path_narratives || []).map((n) => `<section class="ai-response-section"><span class="eyebrow">PATH ${Number(n.path_index) + 1} / HYPOTHESIS</span><h3>${escapeHtml(n.headline)}</h3><p>${escapeHtml(n.attacker_narrative)}</p>${n.business_impact ? `<p><b>Potential impact:</b> ${escapeHtml(n.business_impact)}</p>` : ""}<button class="export-button" data-path-index="${Number(n.path_index)}">Show this path on the map</button></section>`).join("")}
        ${(analysis.remediation_plan || []).length ? `<section class="ai-response-section"><h3>Suggested actions</h3><ol>${analysis.remediation_plan.map((item) => `<li><b>${escapeHtml(item.finding_title)}</b><p>${escapeHtml(item.action)}</p></li>`).join("")}</ol></section>` : ""}
        ${(investigation.priority_explanations || []).length ? `<section class="ai-response-section"><h3>Why these fixes are prioritized</h3>${investigation.priority_explanations.map((row) => `<p>${escapeHtml(row.text)}</p>`).join("")}</section>` : ""}
        ${(investigation.mitre_summary || []).length ? `<section class="ai-response-section"><h3>Saved MITRE mappings</h3>${investigation.mitre_summary.map((row) => `<p><b>${escapeHtml(row.technique_id)} / ${escapeHtml(row.path_id)}</b> ${escapeHtml(row.text)}</p>`).join("")}</section>` : ""}
        ${(analysis.coverage_notes || []).length ? `<details class="ai-response-section"><summary>Coverage and uncertainty</summary>${analysis.coverage_notes.map((note) => `<p>${escapeHtml(note)}</p>`).join("")}</details>` : ""}
        ${(investigation.analyst_next_steps || []).length ? `<section class="ai-response-section"><h3>Analyst next steps</h3><ul>${investigation.analyst_next_steps.map((step) => `<li>${escapeHtml(evidenceLabel(step.action))} \xB7 ${escapeHtml(step.reference?.id)}</li>`).join("")}</ul></section>` : ""}
        <div class="assessment-note">Model interpretation is separate from observed evidence. CVE applicability, credentials and access permissions still require verification.</div>
        <button class="btn-secondary" data-review="findings">Open findings &amp; evidence</button>
    </section>`;
}
function renderDashboard() {
  const focusedFinding = elements.dashboardContent.contains(document.activeElement)
    && document.activeElement.closest('.finding-card [data-object="finding"]')?.dataset.id;
  workspace.render();
  syncWorkspace();
  domainUI?.enhance();
  if (focusedFinding && state.dashboardTab === "findings" && document.activeElement === document.body) {
    elements.dashboardContent.querySelector(`.finding-card [data-id="${CSS.escape(focusedFinding)}"]`)?.focus({preventScroll:true});
  }
}
function syncWorkspace() {
  const graphView = ["paths", "explorer", "impact"].includes(state.dashboardTab);
  const pendingMap = graphView && state.graphPending;
  document.body.classList.toggle("graph-unavailable", graphView && (pendingMap || !state.data?.available || Boolean(state.rendererError)));
  document.getElementById("workbench").classList.toggle("hidden", !graphView || pendingMap || !state.data?.available || Boolean(state.rendererError));
  document.getElementById("workbench").setAttribute("aria-hidden", String(!graphView));
  const path = graphView && state.graphMode === "path" && state.data?.available && !state.rendererError
    ? state.enriched?.paths[state.activePathIndex] : null;
  if ((path || null) !== playbackPath) {
    pausePathPlayback();
    playbackPath = path || null;
    state.animationStep = 0;
    if (path) {
      updatePathUI();
      document.getElementById("path-progress").textContent = `${path.steps.length} saved steps`;
    }
  }
  elements.pathControls.classList.toggle("hidden", !path?.steps.length);
  if (!graphView) {
    state.graph3d?.pauseAnimation();
    state.graph2d?.pauseAnimation();
  } else if (!pendingMap && state.data?.available && !state.rendererError) {
    updateViewMode(true);
    if (!state._workspaceGraphSeen) {
      state._workspaceGraphSeen = true;
      setTimeout(() => centerView(400), 150);
    }
  }
}
function restoreFindingPosition(origin) {
  if (!origin || origin.scanId !== state.currentScanId || state.dashboardTab !== "findings") return;
  const row = [...elements.dashboardContent.querySelectorAll(".finding-card")].find(el => el.dataset.findingId === origin.findingId);
  if (!row) return;
  elements.dashboardContent.scrollTop = origin.scroll;
  row.querySelector('[data-object="finding"]')?.focus({preventScroll:true});
}
function navigate(section, writeURL = true) {
  if (section === "paths" && state.dashboardTab !== "paths") document.body.dataset.mobilePanel = "intelligence";
  const origin = state.mapOrigin;
  if (section !== "explorer") state.mapOrigin = null;
  if (section === "findings" && origin) state.findingSelected = origin.findingId;
  if (section === "history" || section === "changes") historicalWorkspace.enter(section);
  preferences?.save();
  state.dashboardTab = section;
  if(section === "portfolio") domainUI?.refresh();
  if (section === "impact") state.graphMode = "impact";
  state.viewQuery = "";
  state.viewFilter = "";
  state.viewSort = "saved";
  state.findingSeverity = "";
  preferences?.restore();
  if (state.enriched) refreshVisible();
  elements.details.classList.add("hidden");
  if (writeURL) {
    const params = new URLSearchParams({ assessment: state.currentScanId || "", section, dimension: state.viewMode, mode: state.graphMode });
    if (state.selectedFix) params.set("rm", state.selectedFix);
    const path = state.enriched?.paths?.[state.activePathIndex];
    if (path) params.set("ap", path.path_id);
    history.pushState(null, "", "#" + params);
  }
  renderDashboard();
  elements.dashboardContent.scrollTop = 0;
  restoreFindingPosition(origin);
}
function selectSavedPath(id) {
  const index = state.enriched?.paths.findIndex((p) => p.path_id === id);
  if (index < 0 || index == null) return;
  workspace.remember("path", id);
  state.graphMode = "path";
  jumpToPath(index);
  navigate("paths");
  fitSelectedPath();
}
function selectSavedFix(id) {
  if (!state.savedFixes.some((r) => r.remediation_id === id)) return;
  workspace.remember("fix", id);
  state.selectedFix = id;
  state.graphMode = "impact";
  state.activePathIndex = -1;
  repaintPathLinks();
  markSelection3D();
  navigate("impact");
}
function fitSelectedPath() {
  const ids = new Set(state.enriched?.paths[state.activePathIndex]?.node_ids || []);
  if (!ids.size) return;
  fitGraphNodes(ids, 500);
}
function fitGraphNodes(ids, duration = 400) {
  const nodes = (state.enriched?.nodes || []).filter((n) => (!ids || ids.has(n.id)) && Number.isFinite(n.x) && Number.isFinite(n.y));
  if (!nodes.length) return;
  wakeGraph(duration + 500);
  const bounds = (axis) => [Math.min(...nodes.map((n) => n[axis] || 0)), Math.max(...nodes.map((n) => n[axis] || 0))];
  const x = bounds("x"), y = bounds("y"), z = bounds("z");
  const target = { x: (x[0] + x[1]) / 2, y: (y[0] + y[1]) / 2, z: (z[0] + z[1]) / 2 };
  if (state.viewMode === "2d") {
    const zoom = Math.max(0.05, Math.min(1.6, (elements.graph2d.clientWidth - 180) / Math.max(160, x[1] - x[0] + 100), (elements.graph2d.clientHeight - 280) / Math.max(160, y[1] - y[0] + 100)));
    state.graph2d?.centerAt(target.x, target.y, duration);
    state.graph2d?.zoom(zoom, duration);
  } else if (state.graph3d) {
    const graph = state.graph3d, camera = graph.camera();
    const tangent = Math.tan(camera.fov * Math.PI / 360), aspect = Math.max(0.4, elements.graph3d.clientWidth / Math.max(1, elements.graph3d.clientHeight));
    const span = Math.max(70, x[1] - x[0], y[1] - y[0], z[1] - z[0]);
    const distance = Math.max(span / (2 * tangent), span / (2 * tangent * aspect)) * 1.7 + 55;
    const direction = camera.position.clone().sub(graph.controls().target).normalize().multiplyScalar(distance);
    graph.cameraPosition({ x: target.x + direction.x, y: target.y + direction.y, z: target.z + direction.z }, target, duration);
  }
}
async function fetchJson(url, options) {
  const response = await fetch(url, options);
  const result = await response.json();
  if (!response.ok || result.error) throw new Error(result.error || `Request failed (${response.status})`);
  return result;
}
const aiSubmissions = new Set();
async function requestAI() {
  const id = state.currentScanId;
  if (!id || aiSubmissions.has(id) || state.aiAnalysis?.status === "pending") return;
  let buttons = [];
  state.aiViewingRevision = null;
  try {
    const provider = state.aiSelectedProvider || state.aiProviderStatus?.provider;
    const cloudConfirmed = document.querySelector('[data-cloud-confirm]')?.checked === true;
    if (providerGroup(provider) === "cloud" && !cloudConfirmed) {
      showToast("Confirm cloud processing before generating an explanation.");
      return;
    }
    aiSubmissions.add(id);
    buttons = [...document.querySelectorAll("[data-ai-retry]")];
    buttons.forEach(button => { button.disabled = true; });
    const result = await fetchJson(`/api/scan/${id}/ai-analysis?refresh=1${state.aiBaselineRequested ? "&baseline="+Number(state.aiBaselineRequested) : ""}`, { method: "POST", headers: {"Content-Type":"application/json"}, body: JSON.stringify({provider, cloud_confirmed:cloudConfirmed}) });
    if (id !== state.currentScanId) return;
    state.aiAnalysis = result;
    renderDashboard();
    if (result.status === "pending") ensureAiAnalysis(id);
  } catch (error) {
    if (id === state.currentScanId) {
      state.aiAnalysis = { status: "failed", error: error.message };
      renderDashboard();
    }
  } finally {
    aiSubmissions.delete(id);
    buttons.forEach(button => { if (button.isConnected) button.disabled = false; });
  }
}
const workspace = createInvestigation({
  evidenceValue,
  state,
  elements,
  navigate,
  onRender: () => domainUI?.enhance(),
  selectNode: (node) => {
    if (node) {
      focusGraphNode(node);
      showDetails(node);
    }
  },
  selectPath: selectSavedPath,
  selectFix: selectSavedFix,
  showFinding: focusFinding,
  renderAI: renderAiPanel,
  refreshAI: requestAI,
  pollAI: ensureAiAnalysis,
  renderComparison,
  renderHistory: () => historicalWorkspace.render(),
  renderReports: () => reportWorkspace.render(),
  checkAI: refreshAiProviderStatus,
  fetchJson,
  refreshGraph: () => {
    refreshVisible();
    repaintPathLinks();
    markSelection3D();
    syncWorkspace();
    if (state.graphMode === "path" && state.activePathIndex >= 0) updatePathUI();
  }
});
const historicalWorkspace = createHistory({
  state, content: elements.dashboardContent, fetchJson,
  details: elements.details, detailContent: elements.detailsContent,
  openObject: async (id, section, row) => {
    await selectScan(Number(id));
    if (Number(state.currentScanId) !== Number(id) || state.loading || !state.scanRecord) return;
    if (!row) { navigate('overview'); return; }
    if (section === 'attack_paths') { selectSavedPath(row.path_id); return; }
    if (section === 'remediations') { selectSavedFix(row.remediation_id); return; }
    const kind = {findings:'finding', vulnerabilities:'cve', exposure:'service'}[section];
    if (kind) {
      navigate({findings:'findings',vulnerabilities:'vulnerabilities',exposure:'services'}[section]);
      workspace.panel(kind, row.finding_id || row.record_id || row.observation_id || `${row.cve_id}@${row.hostname}:${row.ip}:${row.port}`);
    } else {
      navigate('assets');
      const node = state.data?.nodes.find(n => n.asset_id === row.asset_id || n.name === row.hostname || n.name === row.value);
      if (node) workspace.panel('node', node.id);
    }
  }
});
const reportWorkspace = createReports({ state, content: elements.dashboardContent, fetchJson });
window.addEventListener("reconai-compare-ai",event=>{
  if(event.detail.scan!==state.currentScanId || !Number.isSafeInteger(event.detail.baseline))return;
  state.aiBaselineRequested=event.detail.baseline;navigate("ai");
});
document.addEventListener("click",event=>{if(event.target.closest("#clear-ai-baseline")){state.aiBaselineRequested=null;renderDashboard();}});
window.addEventListener("reconai-export", (e) => exportDashboardData(e.detail));
window.addEventListener("reconai-fit-path", fitSelectedPath);
window.addEventListener("reconai-reload", () => selectScan(state.currentScanId));
window.addEventListener("popstate", restoreLocation);
function restoreLocation() {
  if(!location.hash || new URLSearchParams(location.hash.slice(1)).get("section")==="portfolio") {navigate("portfolio",false);return;}
  preferences?.save();
  const params = new URLSearchParams(location.hash.slice(1));
  const section = params.get("section");
  const origin = state.mapOrigin;
  if (section !== "explorer") state.mapOrigin = null;
  if (section === "findings" && origin?.scanId === Number(params.get("assessment"))) state.findingSelected = origin.findingId;
  if (["overview", "assets", "findings", "services", "vulnerabilities", "paths", "fixes", "ai", "explorer", "changes", "history", "reports", "footprint", "impact"].includes(section)) state.dashboardTab = section;
  if (["2d", "3d"].includes(params.get("dimension"))) state.viewMode = params.get("dimension");
  if (["surface", "path", "impact"].includes(params.get("mode"))) state.graphMode = params.get("mode");
  const apply = () => {
    preferences?.restore();
    const i = state.enriched?.paths.findIndex((p) => p.path_id === params.get("ap"));
    state.activePathIndex = i >= 0 ? i : -1;
    state.selectedFix = state.savedFixes.some((r) => r.remediation_id === params.get("rm")) ? params.get("rm") : null;
    renderDashboard();
    repaintPathLinks();
    restoreFindingPosition(origin);
  };
  const id = Number(params.get("assessment"));
  if (id && id !== Number(state.currentScanId)) selectScan(id, { remember: false }).then(apply);
  else apply();
}
function renderComparison(delta, previous, current) {
  const riskDelta = Number(delta.risk_score_delta || 0);
  const riskComparable = delta.risk_comparable !== false;
  const change = riskDelta > 0 ? "risk-up" : riskDelta < 0 ? "risk-down" : "risk-flat";
  const list = (title, entries, tone, empty) => `<section class="change-section"><div class="change-section-title"><h3>${title}</h3><span class="change-count ${tone}">${entries.length}</span></div>${entries.length ? `<ul>${entries.map((item) => `<li>${escapeHtml(String(item).replace(/\|/g, " \xB7 "))}</li>`).join("")}</ul>` : `<p class="change-empty">${empty}</p>`}</section>`;
  return `<div class="comparison-report"><div class="comparison-period"><span class="eyebrow">RUN-TO-RUN CHANGE</span><b>${escapeHtml(current.domain || "Target")}</b><span>Scan #${escapeHtml(current.id)} compared with #${escapeHtml(previous.id)}</span></div><section class="comparison-score ${change}"><span>Risk score change</span><b>${riskComparable ? `${riskDelta > 0 ? "+" : ""}${riskDelta}` : "Not comparable"}</b><small>${riskComparable ? `${Number(previous.risk_score || 0)} \u2192 ${Number(current.risk_score || 0)}` : "Different risk engine versions"}</small></section><div class="comparison-counts"><div><b>${delta.asset_count?.new ?? 0}</b><span>assets now</span></div><div><b>${delta.persistent_findings ?? 0}</b><span>findings persist</span></div><div><b>${delta.new_findings?.length ?? 0}</b><span>new findings</span></div><div><b>${delta.resolved_findings?.length ?? 0}</b><span>resolved</span></div></div>${list("New findings", delta.new_findings || [], "count-new", "No new findings detected.")}${list("Resolved findings", delta.resolved_findings || [], "count-clear", "No findings proven resolved between these runs.")}${list("Unknown / not proven resolved", delta.unknown_findings || [], "count-neutral", "No unverified disappearances.")}<p class="change-empty">Disappearance is not resolution. Limited or failed checks may not reassess previous findings.</p>${list("Newly observed assets", delta.new_assets || [], "count-neutral", "No new assets observed.")}${list("Assets no longer observed", delta.removed_assets || [], "count-neutral", "All previous assets were observed again.")}</div>`;
}
function filteredFindings(findings, query = state.findingQuery.toLowerCase()) {
  return filterFindings(findings, state, query);
}
function csvCell(value) {
  let text = String(value == null ? "" : value);
  if (/^[\s\u0000-\u001f]*[=+@-]/.test(text)) text = `'${text}`;
  return `"${text.replace(/"/g, '""')}"`;
}
function downloadCsv(filename, rows) {
  if (!rows.length) {
    showToast("There is no data to export.", "info");
    return;
  }
  const csv = "\uFEFF" + rows.map((row) => row.map(csvCell).join(",")).join("\r\n");
  downloadFile(filename, csv, "text/csv;charset=utf-8");
}
function downloadFile(filename, content, type) {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.hidden = true;
  document.body.appendChild(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1e3);
}
function exportDashboardData(kind) {
  const domain = String(state.scanRecord?.domain || "scan").replace(/[^a-z0-9.-]+/gi, "-");
  const prefix = `reconai-${domain}-${state.currentScanId}`;
  if (kind === "findings") {
    const findings = filteredFindings(state.scanRecord?.findings || []);
    downloadCsv(`${prefix}-findings.csv`, [["Finding ID", "Severity", "Title", "Host", "Category", "CVE", "CVSS", "Evidence", "Remediation"], ...findings.map((f) => [f.finding_id, f.severity, f.title, f.hostname, f.category, f.cve_id, f.cvss_score, typeof f.evidence === "string" ? f.evidence : JSON.stringify(f.evidence || {}), f.remediation])]);
  } else if (kind === "fixes") {
    const ranking = state.remediation?.ranking || [];
    downloadCsv(`${prefix}-remediation.csv`, [["Priority", "Finding ID", "Title", "Severity", "Host", "Risk reduction", "Paths removed", "Remediation priority", "Action"], ...ranking.map((f, i) => [i + 1, f.finding_id, f.title, f.severity, f.hostname, f.risk_reduction, f.paths_removed, f.remediation_value, f.action])]);
  } else if (kind === "brief") {
    const summary = state.summary || {};
    const path = summary.most_dangerous_path;
    const issue = summary.most_dangerous_issue;
    const fix = summary.fix_first;
    const narrative = state.aiAnalysis?.analysis?.executive_summary || "AI narrative unavailable; findings and path data below are deterministic.";
    const lines = [
      `# ReconAI scan briefing: ${state.scanRecord?.domain || "Unknown target"}`,
      "",
      `- Scan: ${state.currentScanId}`,
      `- Status: ${state.scanRecord?.status || "unknown"}`,
      `- Generated: ${(/* @__PURE__ */ new Date()).toISOString()}`,
      `- Risk score: ${summary.risk_score ?? state.scanRecord?.risk_score ?? "unknown"}/100`,
      `- Assets: ${(state.scanRecord?.assets || []).length}`,
      `- Findings: ${summary.finding_count ?? (state.scanRecord?.findings || []).length}`,
      `- Attack paths: ${summary.path_count ?? (state.enriched?.paths || []).length}`,
      "",
      "## Analyst briefing",
      narrative,
      "",
      "## Highest risk issue",
      issue ? `${issue.severity || "unknown"}: ${issue.title}${issue.hostname ? ` on ${issue.hostname}` : ""}` : "No issue available",
      "",
      "## Highest risk path",
      path ? (path.nodes || path.objectives || []).join(" -> ") : "No path identified",
      path?.objectives?.length ? `Impact: ${path.objectives.join("; ")}` : "",
      "",
      "## Fix first",
      fix?.title || "No remediation recommendation available",
      fix ? `Risk reduction: ${fix.risk_reduction ?? 0}; paths removed: ${fix.paths_removed ?? 0}` : "",
      fix?.action || ""
    ];
    downloadFile(`${prefix}-briefing.md`, lines.join("\n"), "text/markdown;charset=utf-8");
  }
}
function clearGraphSelection() {
  state.selectedNode = null;
  elements.details.classList.add("hidden");
  markSelection3D();
  refreshVisible();
}
function safeParse(value, fallback) {
  try {
    return JSON.parse(value);
  } catch (_) {
    return fallback;
  }
}
function evidenceValue(value) {
  if (typeof value !== "string") return value;
  const parsed = safeParse(value, null);
  return parsed == null ? value : parsed;
}
function evidenceLabel(value) {
  return String(value).replace(/_/g, " ").replace(/\b\w/g, (letter) => letter.toUpperCase());
}
function evidenceValueText(value) {
  if (value === true) return "Yes";
  if (value === false) return "No";
  if (value == null || value === "") return "Not recorded";
  if (typeof value === "object") return JSON.stringify(value, null, 2);
  return String(value);
}
function renderEvidenceFields(evidence) {
  if (evidence == null || evidence === "") return '<div class="evidence-empty">No direct evidence payload was recorded for this finding.</div>';
  if (typeof evidence === "object" && !Array.isArray(evidence)) {
    const fields = Object.entries(evidence);
    if (!fields.length) return '<div class="evidence-empty">No direct evidence payload was recorded for this finding.</div>';
    return `<dl class="evidence-facts">${fields.map(([key, value]) => `<div class="evidence-fact"><dt>${escapeHtml(evidenceLabel(key))}</dt><dd>${typeof value === "object" && value !== null ? `<details><summary>Advanced record</summary><pre>${escapeHtml(evidenceValueText(value))}</pre></details>` : escapeHtml(evidenceValueText(value))}</dd></div>`).join("")}</dl>`;
  }
  return `<p class="evidence-raw">${escapeHtml(evidenceValueText(evidence))}</p>`;
}
function focusGraphNode(node) {
  const changed = state.selectedNode !== node.id;
  state.selectedNode = node.id;
  if (changed) markSelection3D();
  requestAnimationFrame(() => {
    markSelection3D();
    if (state.selectedNode === node.id && ["explorer", "paths", "impact"].includes(state.dashboardTab)) {
      fitGraphNodes(new Set([node.id]), 180);
    }
  });
}
function focusFinding(finding) {
  if (state.dashboardTab === "ai" && !elements.details.contains(document.activeElement)) elements.details._returnFocus = document.activeElement;
  if (state.dashboardTab === "findings") findingListScroll = elements.dashboardContent.scrollTop;
  state.findingSelected = finding.finding_id;
  document.querySelectorAll('.finding-card').forEach(row => {
    const selected = row.dataset.findingId === finding.finding_id;
    row.classList.toggle('selected', selected);
    row.querySelector('[data-object="finding"]')?.setAttribute('aria-pressed', String(selected));
  });
  workspace.remember("finding", finding.finding_id);
  const node = state.enriched?.nodes.find((n) => n.finding_id === finding.finding_id);
  state.selectedNode = node?.id || null;
  if (node) focusGraphNode(node);
  const severity = formatSeverity(finding.severity);
  const evidence = evidenceValue(finding.evidence);
  const facts = [
    ["Affected host", finding.hostname],
    ["Port", finding.port],
    ["Category", finding.category],
    ["CVE", finding.cve_id],
    ["CVSS score", finding.cvss_score],
    ["MITRE technique", finding.mitre_technique],
    ["Detected", finding.detected_at ? String(finding.detected_at).replace("T", " ").replace(/\+00:00$/, " UTC") : null]
  ].filter(([, value]) => value !== null && value !== void 0 && value !== "");
  const confidence = typeof finding.confidence === "number" ? finding.confidence : null;
  const factKind = finding.category === "cve" ? "inference" : finding.fact_kind || "fact";
  elements.details.classList.remove("hidden");
  elements.detailsContent.innerHTML = `
        <nav class="context-breadcrumb" aria-label="Investigation breadcrumb"><button id="finding-exposure">Attack Surface</button><span>› ${escapeHtml(finding.hostname || "Host not saved")} › Finding</span></nav>
        <header class="evidence-record-header">
            <div class="evidence-badges"><span class="severity-tag sev-${escapeHtml(String(finding.severity || "info").toLowerCase())}">${severity}</span><span class="evidence-kind kind-${escapeHtml(String(factKind).toLowerCase())}">${escapeHtml(evidenceLabel(factKind))}</span></div>
            <h2>${escapeHtml(finding.title || finding.cve_id || "Finding")}</h2>
            <p>${escapeHtml(finding.description || "No analyst summary is available for this finding.")}</p>
        </header>
        <button type="button" id="finding-locate-map">Locate affected asset on map</button>
        <section id="explain-out" class="evidence-record-section explain-record"></section>
        ${finding.category === "cve" ? '<aside class="assessment-note" role="note"><b>Candidate vulnerability match</b><p>Validate the affected product, version and configuration. This scan has not confirmed exploitation.</p></aside>' : ""}
        <section class="evidence-record-section"><div class="evidence-section-heading"><div><span class="eyebrow">OBSERVATION</span><h3>${factKind === "inference" ? "Supporting observations" : "Recorded facts"}</h3></div><span class="confidence-score">${confidence === null ? "UNKNOWN evidence confidence" : `${confidence}% evidence confidence`}</span></div>
            ${confidence === null ? '<p>Confidence: UNKNOWN — no confidence value saved.</p>' : `<div class="confidence-track" role="img" aria-label="Confidence ${confidence} percent"><span style="width:${Math.max(0, Math.min(100, confidence))}%"></span></div>`}
            <dl class="evidence-meta"><div><dt>Assessment</dt><dd>${escapeHtml(state.currentScanId)}</dd></div><div><dt>Observed state</dt><dd>${escapeHtml(evidence?.state || evidence?.applicability || "Not saved")}</dd></div></dl>
            <dl class="evidence-meta">${facts.map(([label, value]) => `<div><dt>${escapeHtml(label)}</dt><dd>${escapeHtml(value)}</dd></div>`).join("")}${finding.is_kev ? '<div class="evidence-kev"><dt>Known exploited</dt><dd>Listed in CISA KEV</dd></div>' : ""}${finding.evidence_source ? `<div><dt>Evidence source</dt><dd>${escapeHtml(evidenceLabel(finding.evidence_source))}</dd></div>` : ""}</dl>
        </section>
        <section class="evidence-record-section"><div class="evidence-section-heading"><div><span class="eyebrow">SOURCE DATA</span><h3>Evidence details</h3></div></div>${renderEvidenceFields(evidence)}</section>
        <section class="evidence-record-section remediation-record"><div class="evidence-section-heading"><div><span class="eyebrow">NEXT STEP</span><h3>Recommended action</h3></div></div><p>${escapeHtml(finding.remediation || "Review the evidence and validate an appropriate remediation.")}</p></section>
        `;
  const explanation = document.getElementById('explain-out');
  elements.detailsContent.insertBefore(explanation, elements.detailsContent.querySelector('.remediation-record'));
  if (state.dashboardTab === 'findings') { elements.closeDetails.focus({preventScroll:true}); elements.dashboardContent.scrollTop = findingListScroll; }
  if (state.dashboardTab === "ai") elements.closeDetails.focus({preventScroll:true});
  const relatedPaths = (state.enriched?.paths || []).filter((p) => p.finding_ids.includes(finding.finding_id));
  const locate=document.getElementById("finding-locate-map");
  if(locate) {
    const nodes = state.enriched?.nodes || [];
    const host = String(finding.hostname || "").toLowerCase().replace(/\.$/, "");
    const asset = nodes.find(n => host && ["TARGET","DOMAIN","SUBDOMAIN","IP_ADDRESS"].includes(n.type)
      && String(n.name).toLowerCase().replace(/\.$/, "") === host)
      || nodes.find(n => finding.finding_id && n.finding_id === finding.finding_id);
    const reason = state.loadErrors?.some(msg => msg.startsWith("Graph:")) ? "Map data could not be loaded."
      : !state.data?.available ? "No map snapshot was saved for this assessment."
      : state.rendererError ? "The map could not be displayed." : !asset ? "No saved map entity matches this finding." : "";
    locate.disabled = Boolean(reason);
    if (reason) {
      const note = document.createElement("p");
      note.id = "finding-map-status";
      note.textContent = reason;
      locate.after(note);
      locate.setAttribute("aria-describedby", note.id);
    }
    locate.onclick = () => {
      state.mapOrigin = state.dashboardTab === "findings"
        ? {scanId: state.currentScanId, findingId: finding.finding_id, nodeId: asset.id, scroll: findingListScroll} : null;
      state.graphMode = "surface";
      state.activePathIndex = -1;
      navigate("explorer");
      focusGraphNode(asset);
      showDetails(asset);
      document.querySelector('[data-mobile-panel="map"]').click();
      document.querySelector('[data-domain-nav="findings"]').focus({preventScroll:true});
    };
  }
  const relatedFixes = state.savedFixes.filter((r) => r.finding_ids.includes(finding.finding_id));
  document.getElementById("finding-exposure").onclick = () => navigate("findings");
  const explain = document.getElementById("explain-out");
  explain.innerHTML = `<section class="why-matters"><h3>Why this matters</h3><p>Saved severity ${escapeHtml(severity)}. This finding participates in ${relatedPaths.length} retained modeled path(s) and ${relatedFixes.length} saved remediation option(s). Validate the evidence and prerequisites before treating a modeled route as exploitable.</p></section><h3>Connected investigation</h3>` + relatedPaths.map((p) => `<button data-open-ap="${escapeHtml(p.path_id)}">View attack path · ${escapeHtml(p.path_id)}</button>`).join("") + relatedFixes.map((r) => `<button data-open-rm="${escapeHtml(r.remediation_id)}">View remediation · ${escapeHtml(r.remediation_id)}</button>`).join("");
  explain.querySelectorAll("[data-open-ap]").forEach((b) => b.onclick = () => selectSavedPath(b.dataset.openAp));
  explain.querySelectorAll("[data-open-rm]").forEach((b) => b.onclick = () => selectSavedFix(b.dataset.openRm));
  markSelection3D();
}
async function loadScans({ append = false } = {}) {
  try {
    state.scanListError = null;
    const offset = append ? state.scans.length : 0;
    const res = await fetch(`/api/scans?limit=${state.scanLimit}&offset=${offset}`);
    const scans = await res.json();
    if (!res.ok || scans.error) throw new Error(scans.error || `Request failed (${res.status})`);
    const page = Array.isArray(scans) ? scans : [];
    state.scans = append ? [...state.scans, ...page] : page;
    state.scansHasMore = page.length === state.scanLimit;
    if (!append) elements.scanList.innerHTML = "";
    if (elements.scanCount) elements.scanCount.textContent = String(state.scans.length);
    const drawerScanCount = document.getElementById("scan-count-drawer");
    if (drawerScanCount) drawerScanCount.textContent = String(state.scans.length);
    const loadMore = document.getElementById("load-more-scans");
    if (loadMore) loadMore.classList.toggle("hidden", !state.scansHasMore);
    if (!state.scans.length) {
      elements.scanList.innerHTML = '<div class="empty-state">No assessments yet. Follow the workspace setup steps to begin.</div>';
      return [];
    }
    page.forEach((scan) => {
      const item = document.createElement("button");
      item.type = "button";
      item.className = "scan-item";
      item.dataset.id = scan.id;
      item.setAttribute("aria-pressed", "false");
      const risk = Number(scan.risk_score || 0);
      item.innerHTML = `<span class="scan-item-top"><b>${escapeHtml(scan.domain || "Unknown target")}</b><span class="risk-pill ${risk >= 70 ? "rk-crit" : risk >= 40 ? "rk-high" : "rk-med"}">${risk}</span></span><span class="meta">Scan #${escapeHtml(scan.id)} | ${escapeHtml(String(scan.started_at || "").split("T")[0] || "Date unavailable")}</span>`;
      item.onclick = () => selectScan(scan.id);
      const row = document.createElement("article");
      row.className = "assessment-shortcuts";
      row.appendChild(item);
      const actions = document.createElement("nav");
      actions.setAttribute("aria-label", `Open views for assessment #${scan.id}`);
      actions.innerHTML = [ ["overview", "Open assessment"], ["explorer", "View map"], ["paths", "View attack paths"] ].map(([section, label]) => `<a href="#assessment=${Number(scan.id)}&section=${section}" data-assessment-view="${section}">${label}</a>`).join("");
      actions.addEventListener("click", () => {
        const drawer = document.getElementById("sidebar");
        drawer.classList.remove("drawer-open");
        drawer.setAttribute("aria-hidden", "true");
        document.getElementById("btn-open-assessments")?.setAttribute("aria-expanded", "false");
      });
      row.appendChild(actions);
      elements.scanList.appendChild(row);
    });
    return state.scans;
  } catch (e) {
    state.scanListError = e.message;
    if (!append) elements.scanList.innerHTML = `<div class="error">Failed to load scans: ${escapeHtml(e.message)}</div>`;
    showToast(`Failed to load scans: ${e.message}`);
    return [];
  }
}
async function refreshJobQueue() {
  const section = document.getElementById("queue-section");
  const list = document.getElementById("job-queue-list");
  const count = document.getElementById("queue-count");
  if (!section || !list) return;
  try {
    const response = await fetch("/api/jobs?limit=100");
    const jobs = await response.json();
    if (!response.ok || !Array.isArray(jobs)) throw new Error(jobs.error || "Unable to load scan queue");
    const active = jobs.filter((job) => ["QUEUED", "CLAIMED", "RUNNING", "RECOVERABLE", "CANCEL_REQUESTED"].includes(job.status));
    section.classList.toggle("hidden", jobs.length === 0);
    if (count) count.textContent = String(active.length);
    list.innerHTML = active.map((job) => `<article class="queue-job"><div class="queue-job-heading"><b>${escapeHtml(job.domain)}</b><button type="button" class="queue-cancel" data-cancel-job="${job.id}" aria-label="Cancel scan for ${escapeHtml(job.domain)}">Cancel</button></div><div class="queue-job-state"><span>${escapeHtml(job.status === "RUNNING" ? job.message || "Running" : job.status === "CANCEL_REQUESTED" ? "Cancelling\u2026" : "Waiting for an engine slot")}</span><b>${Math.max(0, Math.min(100, Number(job.progress) || 0))}%</b></div><div class="queue-track"><span style="width:${Math.max(0, Math.min(100, Number(job.progress) || 0))}%"></span></div></article>`).join("");
    const recent = jobs.filter((job) => !["QUEUED", "CLAIMED", "RUNNING", "RECOVERABLE", "CANCEL_REQUESTED"].includes(job.status)).slice(0, 4);
    list.insertAdjacentHTML("beforeend", recent.map((job) => `<article class="recent-job"><div class="queue-job-heading"><b>${escapeHtml(job.domain)}</b><span class="severity-tag">${escapeHtml(job.status)}</span></div><p>${escapeHtml(job.error || job.message || "")}</p>${["FAILED", "CANCELLED"].includes(job.status) ? "<p>Review the failure details and approved scope before starting a new assessment. A failed or cancelled scan does not establish a clean result.</p>" : job.status === "PARTIAL" ? "<p>Open results and inspect collection coverage before drawing conclusions.</p>" : ""}${job.result_id ? `<button class="export-button" data-open-result="${Number(job.result_id)}">Open results</button>` : ""}</article>`).join(""));
  } catch (error) {
    section.classList.remove("hidden");
    if (count) count.textContent = "?";
    list.innerHTML = `<p role="status">Scan queue unavailable: ${escapeHtml(error.message)}. Status will refresh automatically; do not assume an active scan has finished.</p>`;
  }
}
function cameraFocusPoint(useCurrentTarget = false) {
  const controls = state.graph3d?.controls?.();
  if (useCurrentTarget && controls?.target) return { x: controls.target.x, y: controls.target.y, z: controls.target.z };
  const selected = state.selectedNode && state.enriched?.byId.get(state.selectedNode);
  if (selected && [selected.x, selected.y, selected.z].every(Number.isFinite)) return { x: selected.x, y: selected.y, z: selected.z };
  const nodes = (state.graph3d?.graphData?.().nodes || state.enriched?.nodes || []).filter((n) => Number.isFinite(n.x) && Number.isFinite(n.y) && Number.isFinite(n.z));
  if (!nodes.length) return { x: 0, y: 0, z: 0 };
  const total = nodes.reduce((sum, n) => ({ x: sum.x + n.x, y: sum.y + n.y, z: sum.z + n.z }), { x: 0, y: 0, z: 0 });
  return { x: total.x / nodes.length, y: total.y / nodes.length, z: total.z / nodes.length };
}
function cameraFitDistance(target) {
  const nodes = state.graph3d?.graphData?.().nodes || state.enriched?.nodes || [];
  const radius = nodes.reduce((max, n) => {
    if (![n.x, n.y, n.z].every(Number.isFinite)) return max;
    return Math.max(max, Math.hypot(n.x - target.x, n.y - target.y, n.z - target.z));
  }, 0);
  return Math.max(100, radius * 3.25);
}
function setCameraView(view) {
  wakeGraph(1500);
  const presetViews = ["front", "side", "top", "iso"];
  if (presetViews.includes(view)) {
    document.querySelectorAll(".camera-presets [data-camera]").forEach((button) => button.classList.toggle("active", button.dataset.camera === view));
  }
  if (view === "fit") {
    centerView(650);
    return;
  }
  if (state.viewMode !== "3d" || !state.graph3d) {
    if (view === "zoom-in" || view === "zoom-out") {
      try {
        const graph2 = state.graph2d;
        const scale2 = graph2.zoom();
        graph2.zoom(scale2 * (view === "zoom-in" ? 1.22 : 0.82), 180);
      } catch (_) {
      }
    } else centerView(650);
    return;
  }
  const graph = state.graph3d;
  const controls = graph.controls();
  const target = cameraFocusPoint(view === "zoom-in" || view === "zoom-out");
  const position = graph.cameraPosition();
  if (view === "zoom-in" || view === "zoom-out") {
    const factor = view === "zoom-in" ? 0.78 : 1.28;
    const dx = position.x - target.x, dy = position.y - target.y, dz = position.z - target.z;
    const scale2 = Math.max(0.08, Math.min(12, factor));
    graph.cameraPosition({ x: target.x + dx * scale2, y: target.y + dy * scale2, z: target.z + dz * scale2 }, target, 180);
    return;
  }
  if (controls?.object?.up?.set) {
    if (view === "top") controls.object.up.set(0, 0, -1);
    else controls.object.up.set(0, 1, 0);
    controls.update?.();
  }
  const distance = cameraFitDistance(target);
  const directions = {
    front: [0, 0, 1],
    side: [1, 0, 0],
    top: [0, 1, 1e-3],
    iso: [0.72, 0.58, 1]
  };
  const direction = directions[view] || directions.iso;
  const magnitude = Math.hypot(...direction);
  const scale = distance / magnitude;
  graph.cameraPosition({ x: target.x + direction[0] * scale, y: target.y + direction[1] * scale, z: target.z + direction[2] * scale }, target, 550);
}
function centerView(duration = 900) {
  try {
    fitGraphNodes(state.visibleNodeIds, duration);
  } catch (_) {
  }
}
async function selectScan(id, { remember = true } = {}) {
  if (remember) preferences?.save();
  state.graphPending = false;
  state.mapOrigin = null;
  const request = ++state.scanRequest;
  state.aiAnalysis = null;
  state.aiScanId = null;
  state.currentScanId = id;
  state.aiBaselineRequested=null;
  state.focusConnections=false;
  if(state.dashboardTab === "portfolio")state.dashboardTab="explorer";
  state.selectedNode=null;
  state.aiSelectedProvider = null;
  state.aiProviderStatus = null;
  state.loading = true;
  state.loadError = null;
  state.loadErrors = [];
  state.visibleNodeIds = null;
  state.inventoryError = null;
  state.inventory = null;
  state.scanRecord = null;
  state.summary = null;
  state.remediation = null;
  state.savedFixes = [];
  state.selectedFix = null;
  state.nodeType = "";
  state.graphQuery = "";
  state.pathMembersOnly = false;
  state.graphSeverity = "";
  state.latestAiRevision = null;
  state.data = null;
  state.rendererError = null;
  state.enriched = null;
  state._workspaceGraphSeen = false;
  state._fitted2d = false;
  if (state.graph3d) state.graph3d.graphData({ nodes: [], links: [] });
  if (state.graph2d) state.graph2d.graphData({ nodes: [], links: [] });
  renderDashboard();
  state.aiAnalysis = null;
  state.aiScanId = null;
  state.aiViewingRevision = null;
  state.isAnimating = false;
  clearTimeout(state.animationTimer);
  state.activePathIndex = -1;
  state.selectedNode = null;
  state.hoverNode = null;
  state.investigationContext = null;
  elements.details.classList.add("hidden");
  elements.pathControls.classList.add("hidden");
  document.querySelectorAll(".scan-item").forEach((el) => {
    const active = el.dataset.id == id;
    el.classList.toggle("active", active);
    el.setAttribute("aria-pressed", String(active));
  });
  elements.loading.classList.remove("hidden");
  const json = async (url) => {
    const res = await fetch(url);
    const d = await res.json();
    if (!res.ok || d.error) throw new Error(d.error || `Request failed (${res.status})`);
    return d;
  };
  // Start secondary reads together, handling rejection even if the primary read fails.
  const readPanel = suffix => json(`/api/scan/${id}/${suffix}`).then(value => ({value}), error => ({error}));
  const graphRead = readPanel("graph");
  const summaryRead = readPanel("summary");
  const remediationRead = readPanel("remediation");
  try {
    const record = await json(`/api/scan/${id}`);
    if (request !== state.scanRequest) return;
    state.scanRecord = record;
    state.loading = false;
    state.graphPending = true;
    state.data = mapSavedGraph(record.graph_provenance, record.findings);
    state.savedFixes = record.remediation_provenance?.remediations || [];
    state.findingQuery = "";
    state.findingAsset = state.findingCategory = "";
    state.findingSelected = null;
    state.comparison = null;
    state.comparisonKey = "";
    const findingSearch = document.getElementById("finding-search");
    if (findingSearch) findingSearch.value = "";
    const findingsByHost = /* @__PURE__ */ new Map();
    (state.scanRecord?.findings || []).forEach((f) => {
      const key = String(f.hostname || "").toLowerCase();
      if (!findingsByHost.has(key)) findingsByHost.set(key, []);
      findingsByHost.get(key).push(f);
    });
    const evidenceById = new Map((state.data.evidence || []).map(e=>[e.evidence_id,e]));
    (state.data.nodes || []).forEach((n) => {
      const related = findingsByHost.get(String(n.name || n.id || "").toLowerCase()) || findingsByHost.get(String(n.id || "").toLowerCase()) || [];
      n.__findings = related;
      // Build once per loaded snapshot, before the renderer adds coordinates.
      n.__evidenceSearch = JSON.stringify([n, ...(n.evidence_refs || []).map(id=>evidenceById.get(id)).filter(Boolean)]).toLowerCase();
      n.__search = related.map((f) => [f.title, f.cve_id, f.description, f.finding_id].join(" ")).join(" ").toLowerCase();
    });
    preferences?.restore();
    const savedContext = preferences?.context();
    if (savedContext?.assessment === state.currentScanId) workspace.remember(savedContext.kind, savedContext.id);
    const currentLocation = new URLSearchParams(location.hash.slice(1));
    if (currentLocation.get('assessment') !== String(id)) {
      currentLocation.delete('ap'); currentLocation.delete('rm');
    }
    currentLocation.set('assessment', id);
    currentLocation.set('section', state.dashboardTab);
    history.replaceState(null, '', '#' + currentLocation);
    elements.scanInfo.innerText = `Attack surface | Scan #${id}`;
    state.enriched = enrichData(state.data);
    elements.loading.classList.add("hidden");
    renderDashboard();
    for (const [key, label, pending] of [["summary", "Summary", summaryRead], ["remediation", "Remediation", remediationRead]]) {
      pending.then(({value, error}) => {
        if (request !== state.scanRequest) return;
        if (error) state.loadErrors.push(`${label}: ${error.message}`);
        else state[key] = value;
        renderDashboard();
      });
    }
    refreshAiProviderStatus();
    ensureAiAnalysis(id);
    fetchJson("/api/footprint/targets").then((targets) => {
      if (request !== state.scanRequest) return null;
      const target = targets.find((t) => t.root === record.domain);
      return target ? fetchJson(`/api/footprint/${target.target_id}`) : null;
    }).then((inventory) => {
      if (request === state.scanRequest) {
        state.inventory = inventory;
        renderDashboard();
      }
    }).catch((error) => {
      if (request === state.scanRequest) {
        state.inventoryError = error.message;
        renderDashboard();
      }
    });
    const {error: graphError} = await graphRead;
    if (request !== state.scanRequest) return;
    if (graphError) {
      state.loadErrors.push("Graph: " + graphError.message);
      state.rendererError = "The saved map could not be loaded.";
    } else if (state.data.available) {
      try { await loadGraphLibrary(); }
      catch (error) {
        if (request !== state.scanRequest) return;
        graphLibrary = null;
        state.loadErrors.push("Visualization library: " + error.message);
      }
      if (request !== state.scanRequest) return;
      const selected = state.selectedNode;
      renderGraph();
      if (selected) state.selectedNode = selected;
    }
    state.graphPending = false;
    renderDashboard();
  } catch (e) {
    if (request !== state.scanRequest) return;
    state.graphPending = false;
    state.loading = false;
    state.loadError = e.message;
    renderDashboard();
    showToast(`Error loading assessment: ${e.message}`);
  } finally {
    if (request === state.scanRequest) elements.loading.classList.add("hidden");
  }
}
const SEV_LABEL = ["info+", "low+", "medium+", "high+", "critical"];
function setupFilters() {
  if (elements.filterRisk) {
    elements.filterRisk.min = "0";
    elements.filterRisk.max = "4";
    elements.filterRisk.step = "1";
    elements.filterRisk.value = "0";
  }
  if (elements.riskVal) elements.riskVal.innerText = "info+";
  const sevBox = document.getElementById("sev-filters");
  if (sevBox) {
    sevBox.innerHTML = "";
    ["critical", "high", "medium", "low", "info", "unknown"].forEach((sev) => {
      const lab = document.createElement("label");
      lab.className = "checkbox-item";
      const cb = document.createElement("input");
      cb.type = "checkbox";
      cb.checked = true;
      cb.dataset.sev = sev;
      cb.setAttribute("aria-label", `${sev} severity filter`);
      cb.onchange = () => {
        if (cb.checked) state.severities.add(sev);
        else state.severities.delete(sev);
        refreshVisible();
      };
      const dot = document.createElement("span");
      dot.className = "legend-dot";
      dot.style.background = COLORS[sev];
      lab.append(cb, dot, document.createTextNode(" " + sev));
      sevBox.appendChild(lab);
    });
  }
  const wire = (id, fn) => {
    const el = document.getElementById(id);
    if (el) el.onchange = () => fn(el.checked);
  };
  wire("flt-entry", (v) => {
    state.entryOnly = v;
    refreshVisible();
  });
  wire("flt-structural", (v) => {
    state.hideStructural = !v;
    refreshVisible();
  });
  wire("tgl-labels", (v) => {
    state.showLabels = v;
    markSelection3D();
    if (state.graph3d) state.graph3d.refresh();
  });
  wire("tgl-particles", (v) => {
    state.particles = v;
    wakeGraph();
    repaintPathLinks();
  });
  wire("tgl-rotate", (v) => {
    state.autoRotate = v;
    wakeGraph();
    try {
      const c = state.graph3d && state.graph3d.controls();
      if (c) c.autoRotate = v;
    } catch (e) {
    }
  });
  if (elements.filterRisk) {
    elements.filterRisk.oninput = (e) => {
      const rank = parseInt(e.target.value, 10) || 0;
      if (elements.riskVal) elements.riskVal.innerText = SEV_LABEL[rank];
      state.severities = new Set(SEV_NAME.filter((s) => SEV_RANK[s] >= rank));
      document.querySelectorAll("#sev-filters input").forEach((cb) => {
        cb.checked = state.severities.has(cb.dataset.sev);
      });
      refreshVisible();
    };
  }
  if (elements.graphSearch) {
    let timer;
    const suggestions = document.getElementById("investigation-search-results");
    const dismissSuggestions = () => { clearTimeout(timer); suggestions.hidden = true; elements.graphSearch.setAttribute("aria-expanded", "false"); };
    elements.graphSearch.setAttribute("aria-controls", suggestions.id);
    elements.graphSearch.setAttribute("aria-expanded", "false");
    const searchKeys = (event) => {
      if (suggestions.hidden) return;
      const buttons = [...suggestions.querySelectorAll("[data-hit]")];
      const index = buttons.indexOf(document.activeElement);
      if (["ArrowDown", "ArrowUp", "Home", "End"].includes(event.key) && buttons.length) {
        event.preventDefault();
        const next = event.key === "Home" ? 0 : event.key === "End" ? buttons.length - 1 : event.key === "ArrowDown" ? (index + 1) % buttons.length : (index - 1 + buttons.length) % buttons.length;
        buttons[next].focus();
      }
      if (event.key === "Escape") { dismissSuggestions(); elements.graphSearch.focus(); }
    };
    elements.graphSearch.addEventListener("keydown", searchKeys);
    suggestions.addEventListener("keydown", searchKeys);
    document.addEventListener("pointerdown", (event) => {
      if (!suggestions.contains(event.target) && !elements.graphSearch.closest("label").contains(event.target)) dismissSuggestions();
    });
    elements.graphSearch.addEventListener("blur", (event) => {
      if (!suggestions.contains(event.relatedTarget)) dismissSuggestions();
    });
    window.addEventListener("resize", dismissSuggestions);
    elements.graphSearch.oninput = (e) => {
      clearTimeout(timer);
      const query = e.target.value.toLowerCase().trim();
      timer = setTimeout(() => {
        const out = document.getElementById("investigation-search-results");
        if (!query) {
          dismissSuggestions();
          return;
        }
        const groups = [["assessment-asset", "Assets"], ["service", "Services"], ["cve", "Vulnerabilities"], ["finding", "Findings"], ["path", "Attack Paths"], ["fix", "Remediation"], ["node", "Graph entities"]];
        const matches = workspace.searchIndex().filter((r) => r.text.includes(query));
        const hits = groups.flatMap(([kind]) => matches.filter(r => r.kind === kind).slice(0, 5));
        // Anchor suggestions to the search field, keeping graph tools reachable.
        const bounds = elements.graphSearch.closest("label").getBoundingClientRect();
        const width = Math.min(bounds.width, window.innerWidth - 24);
        let left = Math.max(12, Math.min(bounds.left, window.innerWidth - width - 12));
        let top = bounds.bottom + 8;
        const tools = document.querySelector(".toolbar-actions");
        if (document.getElementById("workbench").getAttribute("aria-hidden") === "false" && tools?.getClientRects().length) {
          const controls = tools.getBoundingClientRect();
          if (left < controls.right && left + width > controls.left && top < controls.bottom) {
            if (controls.left >= width + 24) left = Math.min(left, controls.left - width - 12);
            else top = controls.bottom + 12;
          }
        }
        Object.assign(out.style, { position: "fixed", left: `${left}px`, right: "auto", top: `${top}px`, width: `${width}px` });
        out.hidden = false;
        elements.graphSearch.setAttribute("aria-expanded", "true");
        out.innerHTML = hits.length ? '<p class="search-help">Saved assessment objects · ↑ ↓ to move · Enter to open · Esc to close · up to 5 per group</p>' + groups.map(([kind, label]) => {
          const rows = hits.filter(r => r.kind === kind);
          return rows.length ? `<section aria-label="${label}"><h2>${label}</h2>${rows.map(r => `<button data-hit="${hits.indexOf(r)}"><span>${escapeHtml(r.type.replace(/_/g, " "))}</span><b>${escapeHtml(r.label)}</b></button>`).join("")}</section>` : "";
        }).join("") : '<p role="status">No saved objects match. Try a hostname, port, CVE, finding, AP ID or RM ID from this assessment.</p>';
        out.querySelectorAll("[data-hit]").forEach((b) => b.onclick = () => {
          const hit = hits[Number(b.dataset.hit)];
          dismissSuggestions();
          if (hit.kind === "path") selectSavedPath(hit.id);
          else if (hit.kind === "fix") selectSavedFix(hit.id);
          else { navigate(({finding:"findings",service:"services",cve:"vulnerabilities"})[hit.kind] || "assets"); workspace.panel(hit.kind, hit.id); }
        });
      }, 180);
    };
  }
}
let _refreshRaf = 0;
function refreshVisible() {
  wakeGraph();
  if (_refreshRaf) return;
  _refreshRaf = requestAnimationFrame(() => {
    _refreshRaf = 0;
    if (!state.data || !state.enriched) return;
    const { nodes, links } = visibleNodes();
    state.visibleNodeIds = new Set(nodes.map((n) => n.id));
    document.getElementById("graph-empty")?.classList.toggle("hidden", nodes.length > 0 || !state.data.available);
    const visibleCount=document.getElementById("graph-visible-count");
    if(visibleCount) visibleCount.textContent=`${nodes.length} of ${state.enriched.nodes.length} shown`;
    const connections=document.getElementById("map-connection-count");
    if(connections)connections.textContent=`${links.length} saved connections`;
    const focus=document.getElementById("map-focus-connections");
    if(focus){
      focus.disabled=!state.selectedNode || state.graphMode!=="surface";
      focus.setAttribute("aria-pressed",String(Boolean(state.focusConnections && state.selectedNode && state.graphMode==="surface")));
      focus.textContent=state.focusConnections && state.selectedNode?"Show surrounding map":"Focus connections";
      focus.title=state.selectedNode?"Show only this asset and its direct saved connections":"Select an asset to focus its saved connections";
    }
    const linkIds = new Set(links.map((l) => l.edge_id || linkKey(l)));
    for (const graph of [state.graph3d, state.graph2d]) {
      graph?.nodeVisibility((n) => state.visibleNodeIds.has(n.id));
      graph?.linkVisibility((l) => linkIds.has(l.edge_id || linkKey(l)));
    }
  });
}
function setupLegend() {
  if (!elements.legendContent) return;
  const severity = ["critical", "high", "medium", "low", "info"].map((level) => `<div class="legend-item"><span class="legend-dot" style="background:${COLORS[level]}"></span><span>${level}</span></div>`).join("");
  const roles = Object.entries(NODE_ROLES).map(([role, spec]) => `<div class="node-key-item" data-node-role="${role}">${iconSvg(role)}<span>${spec.label}</span></div>`).join("");
  elements.legendContent.innerHTML = `<div class="role-key">${roles}</div>${severity}
        <div class="legend-item"><span class="legend-link solid"></span><span>Modeled step (requires validation)</span></div>
        <div class="legend-item"><span class="legend-link dashed"></span><span>Shared IP observation</span></div>`;
  document.getElementById("map-icon-key-content").innerHTML = roles;
}
function setupEventListeners() {
  const lastProvider = {};
  function selectProvider(name) {
    const group = providerGroup(name);
    if (!group || name === state.aiSelectedProvider) return;
    const previous = state.aiSelectedProvider;
    if (providerGroup(previous)) lastProvider[providerGroup(previous)] = previous;
    lastProvider[group] = name;
    state.aiSelectedProvider = name;
    state.aiProviderStatus = {provider: name, checking: true, usable: false};
    renderDashboard();
    refreshAiProviderStatus();
  }
  document.addEventListener("click", event => {
    const button = event.target.closest("button[data-provider-group]");
    if (!button || button.getAttribute("aria-pressed") === "true") return;
    const group = button.dataset.providerGroup;
    selectProvider(lastProvider[group] || providerGroups[group][0].id);
  });
  document.addEventListener("change", event => {
    if (event.target.matches("[data-ai-provider]")) selectProvider(event.target.value);
  });
  const sidebar = document.getElementById("sidebar");
  const inspector = document.getElementById("inspector");
  const drawerButtons = [
    [sidebar, document.getElementById("btn-open-assessments"), document.getElementById("drawer-close-assessments")],
    [inspector, document.getElementById("btn-open-insights"), document.getElementById("drawer-close-insights")]
  ];
  const setDrawer = (drawer, open) => {
    if (drawer === inspector) {
      drawer.setAttribute("aria-hidden", "false");
      return;
    }
    if (!drawer) return;
    drawer.classList.toggle("drawer-open", open);
    drawer.setAttribute("aria-hidden", String(!open));
    const entry = drawerButtons.find(([panel]) => panel === drawer);
    entry?.[1]?.setAttribute("aria-expanded", String(open));
    if (open) {
      drawerButtons.forEach(([other]) => {
        if (other && other !== drawer && other !== inspector) {
          other.classList.remove("drawer-open");
          other.setAttribute("aria-hidden", "true");
          drawerButtons.find(([panel]) => panel === other)?.[1]?.setAttribute("aria-expanded", "false");
        }
      });
    }
  };
  drawerButtons.forEach(([drawer, button, close]) => {
    button?.addEventListener("click", () => setDrawer(drawer, !drawer.classList.contains("drawer-open")));
    close?.addEventListener("click", () => setDrawer(drawer, false));
  });
  document.getElementById("btn-open-insights")?.addEventListener("click", () => navigate("overview"));
  document.getElementById("compare-assessments")?.addEventListener("click", () => {
    setDrawer(sidebar, false);
    navigate("changes");
  });
  document.querySelectorAll("[data-section]").forEach((button) => button.addEventListener("click", () => {
    navigate(button.dataset.section);
    elements.details.classList.add("hidden");
    setDrawer(inspector, true);
    renderDashboard();
    elements.dashboardContent.scrollTop = 0;
  }));
  if (window.innerWidth > 1100) setDrawer(inspector, true);
  document.getElementById("rail-assessments")?.addEventListener("click", () => setDrawer(sidebar, true));
  document.getElementById("rail-insights")?.addEventListener("click", () => setDrawer(inspector, true));
  document.getElementById("rail-legend")?.addEventListener("click", () => {
    setDrawer(sidebar, true);
    requestAnimationFrame(() => document.querySelector(".legend-section")?.scrollIntoView({ behavior: "smooth", block: "center" }));
  });
  document.getElementById("load-more-scans")?.addEventListener("click", (event) => {
    const button = event.currentTarget;
    button.disabled = true;
    loadScans({ append: true }).finally(() => {
      button.disabled = false;
    });
  });
  document.getElementById("job-queue-list")?.addEventListener("click", async (event) => {
    const result = event.target.closest("[data-open-result]");
    if (result) {
      await loadScans();
      await selectScan(Number(result.dataset.openResult));
      setDrawer(sidebar, false);
      setDrawer(inspector, true);
      return;
    }
    const button = event.target.closest("[data-cancel-job]");
    if (!button) return;
    button.disabled = true;
    try {
      const response = await fetch(`/api/jobs/${button.dataset.cancelJob}/cancel`, { method: "POST" });
      const result2 = await response.json();
      if (!response.ok) throw new Error(result2.error || "Cancellation failed");
      await refreshJobQueue();
    } catch (error) {
      showToast(error.message);
      button.disabled = false;
    }
  });
  document.querySelectorAll("[data-workspace-view]").forEach(button => button.addEventListener("click", () => navigate(button.dataset.workspaceView)));
  document.querySelectorAll("[data-global]").forEach(button => button.addEventListener("click", () => navigate("portfolio")));
  document.querySelectorAll("[data-utility]").forEach(button => button.addEventListener("click", () => navigate(button.dataset.utility)));
  elements.dashboardTabs?.addEventListener("click", (e) => {
    const tab = e.target.closest("[data-tab]");
    if (!tab) return;
    if (tab.dataset.dimension) state.viewMode = tab.dataset.dimension;
    navigate(tab.dataset.tab);
  });
  elements.dashboardTabs?.addEventListener("keydown", (e) => {
    if (!["ArrowLeft", "ArrowRight"].includes(e.key)) return;
    const tabs = [...elements.dashboardTabs.querySelectorAll("[data-tab]")].filter(tab => !tab.hidden);
    const current = tabs.indexOf(document.activeElement);
    const next = (current + (e.key === "ArrowRight" ? 1 : tabs.length - 1)) % tabs.length;
    tabs[next].focus();
    tabs[next].click();
    e.preventDefault();
  });
  const switchDimension = (dimension) => {
    state.viewMode = dimension;
    updateViewMode();
    const params = new URLSearchParams(location.hash.slice(1));
    params.set("dimension", dimension);
    history.replaceState(null, "", "#" + params);
    workspace.render();
    setTimeout(() => state.graphMode === "path" ? fitSelectedPath() : centerView(300), 120);
  };
  elements.btn3d.onclick = () => switchDimension("3d");
  elements.btn2d.onclick = () => switchDimension("2d");
  elements.btnReset.onclick = () => setCameraView("iso");
  elements.btnFit.onclick = () => setCameraView("fit");
  document.getElementById("camera-fullscreen").onclick = async () => {
    try {
      if (document.fullscreenElement) await document.exitFullscreen();
      else await document.getElementById("graph-container").requestFullscreen();
    } catch {
      showToast("Fullscreen is unavailable in this browser.", "info");
    }
  };
  document.querySelectorAll("[data-camera]").forEach((button) => {
    button.addEventListener("click", () => setCameraView(button.dataset.camera));
  });
  if (elements.layoutSelect) elements.layoutSelect.onchange = (e) => setLayout(e.target.value);
  const closeAnswerRecord = () => {
    const opener = elements.details._returnFocus;
    if (elements.details.classList.contains("hidden") || !opener?.isConnected || !opener.matches("[data-answer-fix]")) return false;
    elements.details.classList.add("hidden");
    elements.details._returnFocus = null;
    opener.focus({preventScroll:true});
    return true;
  };
  elements.closeDetails.onclick = () => {
    if (closeAnswerRecord()) return;
    clearGraphSelection();
    if(["explorer","paths"].includes(state.dashboardTab))renderDashboard();
    if (state.dashboardTab === "findings") elements.dashboardContent.scrollTop = findingListScroll;
    if (state.dashboardTab === "ai" && elements.details._returnFocus?.isConnected) elements.details._returnFocus.focus({preventScroll:true});
    const selected = [...document.querySelectorAll('.finding-card')].find(row => row.dataset.findingId === state.findingSelected);
    (state.dashboardTab === 'findings' ? selected?.querySelector('[data-object]') : state.dashboardTab === 'ai' ? elements.details._returnFocus : document.querySelector('#investigation-context [data-object]'))?.focus({preventScroll:true});
  };
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      if (closeAnswerRecord()) return;
      const restoreAiFocus = state.dashboardTab === "ai" && !elements.details.classList.contains("hidden");
      const restoreFindingScroll = state.dashboardTab === "findings" && !elements.details.classList.contains("hidden");
      drawerButtons.forEach(([drawer]) => setDrawer(drawer, false));
      document.getElementById("investigation-search-results").hidden = true;
      elements.graphSearch.setAttribute("aria-expanded", "false");
      clearGraphSelection();
      if (restoreAiFocus && elements.details._returnFocus?.isConnected) elements.details._returnFocus.focus({preventScroll:true});
      if (state.dashboardTab === 'findings') {
        if (restoreFindingScroll) elements.dashboardContent.scrollTop = findingListScroll;
        const row = [...document.querySelectorAll('.finding-card')].find(row => row.dataset.findingId === state.findingSelected);
        row?.querySelector('[data-object]')?.focus({preventScroll:true});
      }
    }
    if (e.target.matches("input,select,textarea,[contenteditable=true]")) return;
    if (e.key === "/") {
      e.preventDefault();
      elements.graphSearch.focus();
      return;
    }
    if (e.key.toLowerCase() === "f") setCameraView("fit");
    if (e.key.toLowerCase() === "h") setCameraView("iso");
    if (e.key === "+" || e.key === "=") setCameraView("zoom-in");
    if (e.key === "-") setCameraView("zoom-out");
    if (e.key === "1") {
      state.viewMode = "3d";
      updateViewMode();
    }
    if (e.key === "2") {
      state.viewMode = "2d";
      updateViewMode();
    }
  });
  wireScanModal();
  elements.pathPlay.onclick = () => {
    if (!playbackPath?.steps.length || state.isAnimating) return;
    if (state.animationStep >= playbackPath.steps.length) state.animationStep = 0;
    state.isAnimating = true;
    elements.pathPlay.classList.add("hidden");
    elements.pathPause.classList.remove("hidden");
    animatePath();
  };
  elements.pathPause.onclick = pausePathPlayback;
  elements.pathNext.onclick = () => jumpToPath((state.activePathIndex + 1) % state.enriched.paths.length);
  elements.pathPrev.onclick = () => jumpToPath((state.activePathIndex - 1 + state.enriched.paths.length) % state.enriched.paths.length);
  elements.pathRestart.onclick = () => {
    if (!playbackPath?.steps.length) return;
    pausePathPlayback();
    state.animationStep = 0;
    elements.pathPlay.click();
  };
}
function updateViewMode(skipRefresh = false) {
  if (state.viewMode === "3d" && !state.graph3d) {
    state.viewMode = "2d";
    const fallback = document.getElementById("renderer-fallback");
    if (fallback) {
      fallback.textContent = "3D renderer unavailable. Showing the interactive 2D graph instead.";
      fallback.classList.remove("hidden");
    }
  }
  const is3d = state.viewMode === "3d";
  elements.btn3d.classList.toggle("active", is3d);
  elements.btn2d.classList.toggle("active", !is3d);
  elements.btn3d.setAttribute("aria-pressed", String(is3d));
  elements.btn2d.setAttribute("aria-pressed", String(!is3d));
  elements.graph3d.classList.toggle("hidden", !is3d);
  elements.graph2d.classList.toggle("hidden", is3d);
  elements.cameraPanel?.classList.toggle("is-2d", !is3d);
  const cameraState = document.querySelector(".camera-state");
  if (cameraState) cameraState.textContent = is3d ? state.autoRotate ? "AUTO ORBIT" : "MANUAL" : "2D NAVIGATION";
  if (elements.interactionHint) elements.interactionHint.innerHTML = is3d ? '<span class="hint-icon">i</span><span>Left drag <b>orbit</b></span><span class="hint-separator">/</span><span>Right drag <b>pan</b></span><span class="hint-separator">/</span><span>Scroll <b>zoom</b></span>' : '<span class="hint-icon">i</span><span>Drag <b>pan</b></span><span class="hint-separator">/</span><span>Scroll <b>zoom</b></span><span class="hint-separator">/</span><span>Click asset <b>inspect</b></span>';
  const cameraHelp = document.querySelector(".camera-help");
  if (cameraHelp) cameraHelp.innerHTML = is3d ? "Drag to orbit <i>|</i> right-drag to pan <i>|</i> wheel to zoom" : "Drag to pan <i>|</i> wheel or +/- to zoom";
  try {
    if (state.graph3d && !is3d) state.graph3d.pauseAnimation();
    if (state.graph2d && is3d) state.graph2d.pauseAnimation();
  } catch (e) {
  }
  requestAnimationFrame(() => requestAnimationFrame(() => {
    const active = is3d ? state.graph3d : state.graph2d;
    const host = is3d ? elements.graph3d : elements.graph2d;
    if (active && host?.clientWidth && host?.clientHeight) {
      try {
        active.width(host.clientWidth).height(host.clientHeight);
        // A reader may spend longer than the layout budget in Overview. Start
        // the existing simulation when this renderer first becomes visible.
        if (state.data?.available && active.__layoutSource !== state.data && ["paths", "explorer", "impact"].includes(state.dashboardTab)) {
          active.__layoutSource = state.data;
          state[is3d ? "settled3d" : "settled2d"] = false;
          state[is3d ? "_fitted3d" : "_fitted2d"] = false;
          active.d3ReheatSimulation();
        }
        active.resumeAnimation?.();
        active.refresh?.();
        if (state.focusConnections && state.selectedNode) centerView(0);
      } catch (_) {
      }
    }
  }));
  if (!skipRefresh) refreshVisible();
}
function wireScanModal() {
  const openBtn = document.getElementById("btn-start-scan");
  const modal = document.getElementById("scan-modal");
  const closeBtn = document.getElementById("close-scan-modal");
  const cancelBtn = document.getElementById("btn-cancel-scan");
  const stopBtn = document.getElementById("btn-stop-scan");
  const confirmBtn = document.getElementById("btn-confirm-scan");
  const progress = document.getElementById("scan-progress");
  const progressBar = document.getElementById("scan-progress-bar");
  const progressText = document.getElementById("scan-progress-text");
  const jobList = document.getElementById("scan-job-list");
  const domainsInput = document.getElementById("modal-domains");
  const targetCount = document.getElementById("batch-target-count");
  if (!openBtn || !modal || !confirmBtn) return;
  let activeJobs = [];
  const parseDomains = () => [...new Set((domainsInput?.value || "").split(/[\n,;]+/).map((value) => value.trim().toLowerCase()).filter(Boolean))];
  const updateTargetCount = () => {
    const count = parseDomains().length;
    if (targetCount) {
      targetCount.textContent = `${count} target${count === 1 ? "" : "s"} · max 20 per batch`;
      targetCount.classList.toggle("over-limit", count > 20);
    }
  };
  const setScanning = (on) => {
    confirmBtn.classList.toggle("hidden", on);
    if (stopBtn) stopBtn.classList.toggle("hidden", !on);
    if (cancelBtn) cancelBtn.innerText = on ? "Hide" : "Close";
    if (progress) progress.classList.toggle("hidden", !on);
  };
  const formError = document.getElementById("scan-form-error");
  let scanOpener = openBtn;
  const close = () => {
    if (modal.dataset.jobView === "results") delete modal.dataset.jobView;
    modal.classList.add("hidden");
    (scanOpener.getClientRects().length ? scanOpener : document.getElementById("shell-nav-toggle")).focus();
  };
  modal.addEventListener("keydown", e => {
    if(e.key === "Escape") { e.preventDefault(); e.stopPropagation(); close(); }
    if(e.key !== "Tab") return;
    const controls = [...modal.querySelectorAll('button:not(:disabled),input:not(:disabled),select:not(:disabled),textarea:not(:disabled),[tabindex="0"]')].filter(el=>el.getClientRects().length);
    const first=controls[0], last=controls.at(-1);
    if(e.shiftKey && document.activeElement === first) {e.preventDefault();last?.focus();}
    if(!e.shiftKey && document.activeElement === last) {e.preventDefault();first?.focus();}
  });
  const openScanDialog = (event) => {
    scanOpener = event.currentTarget;
    const hasResults = modal.dataset.jobView === "results";
    if (!hasResults) {
      setScanning(activeJobs.length > 0);
      document.getElementById("scan-modal-title").textContent = activeJobs.length ? "Scan progress" : "New assessment";
    }
    modal.classList.remove("hidden");
    (activeJobs.length || hasResults ? cancelBtn : domainsInput)?.focus();
  };
  openBtn.onclick = openScanDialog;
  const navScan = document.getElementById("nav-new-scan");
  navScan.onclick = openScanDialog;
  openBtn.disabled = document.body.dataset.userRole === "viewer";
  navScan.disabled = openBtn.disabled;
  openBtn.title = openBtn.disabled ? "Analyst access is required to start scans" : "Start an assessment for targets you are authorized to scan";
  navScan.title = openBtn.title;
  if (closeBtn) closeBtn.onclick = close;
  if (cancelBtn) cancelBtn.onclick = close;
  domainsInput?.addEventListener("input", updateTargetCount);
  updateTargetCount();
  modal.addEventListener("click", (e) => {
    if (e.target === modal) close();
  });
  if (stopBtn) stopBtn.onclick = async () => {
    if (!activeJobs.length) return;
    const jobs = activeJobs;
    stopBtn.disabled = true;
    try {
      const responses = await Promise.allSettled(jobs.map(job => fetch(`/api/jobs/${job.job_id}/cancel`, { method: "POST" })));
      if (jobs !== activeJobs) return;
      const accepted = responses.filter(result => result.status === "fulfilled" && result.value.ok).length;
      const message = accepted === jobs.length
        ? "Cancellation requested for " + (jobs.length === 1 ? "this target." : "all " + jobs.length + " targets.")
        : accepted === 0 ? "No cancellation requests were confirmed. Check each target's status."
        : `Cancellation requested for ${accepted} of ${jobs.length} targets.`;
      if (progressText) progressText.innerText = message;
      if (accepted < jobs.length) showToast(message);
    } finally {
      stopBtn.disabled = false;
    }
  };
  confirmBtn.onclick = async () => {
    formError?.classList.add("hidden");
    const domains = parseDomains();
    const mode = (document.getElementById("modal-mode") || {}).value || "safe";
    if (!domains.length) {
      showToast("Enter at least one target domain");
      return;
    }
    if (domains.length > 20) {
      showToast("A batch can include at most 20 unique targets");
      return;
    }
    confirmBtn.disabled = true;
    confirmBtn.innerText = `Queue ${domains.length} scan${domains.length === 1 ? "" : "s"}`;
    try {
      const res = await fetch("/api/scan/start", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ domains, mode })
      });
      const data = await res.json();
      if (!res.ok || data.error) throw new Error(data.error || `Request failed (${res.status})`);
      activeJobs = data.jobs || [{ job_id: data.job_id, domain: domains[0] }];
      const submittedJobs = activeJobs;
      document.getElementById("scan-modal-title").textContent = "Scan progress";
      modal.dataset.jobView = "progress";
      setScanning(true);
      refreshJobQueue();
      showToast(`Scan accepted: ${activeJobs.length} target(s). Progress appears here and in Assessments.`, "info");
      if (progressBar) { progressBar.style.width = "0%"; progressBar.parentElement.setAttribute("aria-valuenow","0"); }
      if (progressText) progressText.innerText = `${activeJobs.length} target${activeJobs.length === 1 ? "" : "s"} queued · at most 2 scans run at once`;
      if (jobList) jobList.innerHTML = activeJobs.map((job) => `<div class="scan-job-row" data-job-row="${job.job_id}"><div class="scan-job-copy"><b>${escapeHtml(job.domain || "Target")}</b><span class="scan-job-status">Queued</span></div><div class="scan-job-track" role="progressbar" aria-label="Target scan progress" aria-valuemin="0" aria-valuemax="100" aria-valuenow="0"><span></span></div><div class="scan-stage-list" aria-label="Reported scan stages"></div><small class="scan-job-timing"></small></div>`).join("");
      const jobs = await Promise.all(activeJobs.map((job) => pollJob(job.job_id, 720, (current) => {
        const row = jobList?.querySelector(`[data-job-row="${job.job_id}"]`);
        if (row) {
          row.querySelector(".scan-job-status").textContent = current.error || current.message || current.status;
          const stageNames = {discover:"Asset discovery & DNS",scan:"Service & TLS checks",cve:"Vulnerability matching",email:"Email security",analyse:"Findings & analysis"};
          const stage = String(current.message || "").match(/^\[([^\]]+)\]/)?.[1];
          // Only stages observed from the worker are shown. No fabricated completed steps.
          if(stage && stageNames[stage]) {
            const list=row.querySelector(".scan-stage-list");
            list.querySelectorAll('[aria-current="step"]').forEach(el=>{el.removeAttribute("aria-current");el.dataset.stageState="observed";});
            let item=list.querySelector(`[data-stage="${stage}"]`);
            if(!item) {item=document.createElement("span");item.dataset.stage=stage;item.textContent=stageNames[stage];list.append(item);}
            item.setAttribute("aria-current","step");
          }
          const terminal=["COMPLETED","PARTIAL","FAILED","CANCELLED"].includes(current.status);
          if(terminal) row.querySelectorAll('[aria-current="step"]').forEach(el=>el.removeAttribute("aria-current"));
          const created=Date.parse(current.created_at), updated=Date.parse(current.updated_at);
          row.querySelector(".scan-job-timing").textContent=Number.isFinite(created) && Number.isFinite(updated) ? `Time since queued: ${Math.max(0,Math.floor((updated-created)/60000))}m ${Math.max(0,Math.floor((updated-created)/1000)%60)}s · ${current.status}` : current.status;
          row.querySelector('.scan-job-track').setAttribute('aria-valuenow',String(Math.max(0,Math.min(100,Number(current.progress)||0))));
          row.querySelector(".scan-job-track span").style.width = `${Math.max(0, Math.min(100, Number(current.progress) || 0))}%`;
          row.classList.toggle("job-failed", current.status === "FAILED" || current.status === "CANCELLED");
          row.classList.toggle("job-complete", current.status === "COMPLETED" || current.status === "PARTIAL");
        }
        const finished = jobList?.querySelectorAll(".job-complete,.job-failed").length || 0;
        if (progressText) progressText.innerText = `${finished} of ${activeJobs.length} targets finished`;
        if (progressBar) { const percent=Math.round(finished / activeJobs.length * 100); progressBar.style.width = `${percent}%`; progressBar.parentElement.setAttribute("aria-valuenow",String(percent)); }
      })));
      activeJobs = [];
      setScanning(false);
      modal.dataset.jobView = "results";
      const labels = { COMPLETED: "complete", PARTIAL: "partial", FAILED: "failed", CANCELLED: "cancelled" };
      const counts = new Map();
      const openResult = id => {
        close();
        state.dashboardTab = "overview";
        selectScan(id);
      };
      jobs.forEach((job, index) => {
        const outcome = labels[job?.status] || "status unknown";
        counts.set(outcome, (counts.get(outcome) || 0) + 1);
        const row = jobList.children[index];
        const status = row.querySelector(".scan-job-status");
        const reason = job?.error || job?.message;
        status.textContent = outcome.charAt(0).toUpperCase() + outcome.slice(1);
        if (reason && reason.toLowerCase() !== outcome) status.textContent += " · " + reason;
        if (!job) status.textContent += " · Check Assessments for the latest job status.";
        if (Number.isSafeInteger(job?.result_id) && job.result_id > 0) {
          const button = document.createElement("button");
          button.type = "button";
          button.textContent = "View assessment";
          button.setAttribute("aria-label", "View assessment for " + submittedJobs[index].domain);
          button.onclick = () => openResult(job.result_id);
          row.append(button);
        }
      });
      const summary = Array.from(counts, ([label, count]) => count + " " + label).join(" · ");
      progress.classList.remove("hidden");
      progressText.textContent = summary;
      document.getElementById("scan-modal-title").textContent = "Scan results";
      const single = jobs.length === 1 && jobs[0];
      if (single && ["COMPLETED", "PARTIAL"].includes(single.status) && Number.isSafeInteger(single.result_id) && single.result_id > 0 && !modal.classList.contains("hidden")) {
        openResult(single.result_id);
      } else if (!modal.classList.contains("hidden")) {
        (jobList.querySelector("button") || cancelBtn).focus();
      }
      loadScans();
      domainUI?.refresh();
      showToast(summary, counts.size === 1 && counts.has("complete") ? "success" : "info");
    } catch (e) {
      delete modal.dataset.jobView;
      activeJobs = [];
      setScanning(false);
      if (formError) {
        formError.textContent = e.message;
        formError.classList.remove("hidden");
      }
      showToast(`Scan start failed: ${e.message}`);
    } finally {
      confirmBtn.disabled = false;
      confirmBtn.innerText = "Start scan batch";
    }
  };
}
async function pollJob(jobId, attempts = 720, onTick = null) {
  for (let i = 0; i < attempts; i++) {
    await new Promise((r) => setTimeout(r, 3e3));
    try {
      const res = await fetch(`/api/jobs/${jobId}`);
      const job = await res.json();
      if (!res.ok) throw new Error(job.error || `Cannot read job (${res.status})`);
      if (onTick) onTick(job);
      if (job.status === "COMPLETED" || job.status === "PARTIAL") return job;
      if (job.status === "FAILED" || job.status === "CANCELLED") {
        showToast(`Scan ${String(job.status).toLowerCase()}: ${job.error || job.message || "see history"}`);
        return job;
      }
    } catch (e) {
      if (onTick) onTick({ status: "RECONNECTING", progress: 0, message: `Reconnecting to job status: ${e.message}` });
    }
  }
  showToast("Scan still running \xE2\u20AC\u201D check history later");
  return null;
}
domainUI=createDomainWorkspace({state,navigate,selectScan,
  selectNode:node=>{focusGraphNode(node);showDetails(node);},
  refreshGraph:()=>{refreshVisible();markSelection3D();},
  openRecord:(kind,id)=>workspace.panel(kind,id),renderAI:renderAiPanel});
document.getElementById("show-domain-paths").onclick=()=>{
  state.graphMode=state.graphMode==="path"?"surface":"path";
  state.activePathIndex=state.graphMode==="path"&&state.data?.paths?.length?0:-1;
  navigate("explorer");repaintPathLinks();markSelection3D();
};
document.getElementById("map-focus-connections").onclick=()=>{
  if(!state.selectedNode || state.graphMode!=="surface")return;
  state.focusConnections=!state.focusConnections;
  refreshVisible();
  requestAnimationFrame(()=>centerView(window.matchMedia("(prefers-reduced-motion: reduce)").matches?0:650));
};
document.getElementById("surface-detail-toggle").onclick=event=>{
  state.surfaceOverview=!state.surfaceOverview;
  event.currentTarget.setAttribute("aria-pressed",String(!state.surfaceOverview));
  event.currentTarget.textContent=state.surfaceOverview?"More entities":"Asset overview";
  refreshVisible();
};
const overviewNote=document.createElement("div");overviewNote.className="map-overview-note";
overviewNote.append(document.getElementById("graph-visible-count"));
const overviewLabel=document.createElement("span");overviewLabel.textContent=" · Overview: up to 80 identities. More entities expands the saved model.";
overviewNote.append(overviewLabel);
const connectionCount=document.createElement("span");connectionCount.id="map-connection-count";connectionCount.className="map-connection-count";overviewNote.append(connectionCount);document.querySelector(".map-toolbar").append(overviewNote);
async function init() {
  preferences = await createPreferences(state);
  // Root entry always opens the domain portfolio. Explicit scan URLs retain their context.
  for (const event of ['input','change','click']) document.addEventListener(event, () => setTimeout(() => preferences.save(), 0));
  window.addEventListener('pagehide', () => preferences.save());
  window.addEventListener('reconai-retry-scans', async () => { const scans = await loadScans(); if(scans.length) await selectScan(scans[0].id); else renderDashboard(); });
  window.addEventListener('reconai-new-scan', () => document.getElementById('btn-start-scan')?.click());
  document.getElementById('forget-workspace')?.addEventListener('click', () => {
    preferences.clear();
    state.investigationContext = null;
    preferences.restore();
    if (state.enriched) refreshVisible();
    elements.details.classList.add('hidden');
    renderDashboard();
    showToast('Saved tab preferences cleared.', 'success');
  });
  try {
    if (window.matchMedia && matchMedia("(prefers-reduced-motion: reduce)").matches) {
      state.particles = false;
      const p = document.getElementById("tgl-particles");
      if (p) p.checked = false;
    }
  } catch (e) {
  }
  setupEventListeners();
  setupScanJourney();
  const graphHost = document.getElementById("graph-container");
  for (const event of ["pointermove", "wheel", "keydown"]) graphHost.addEventListener(event, () => wakeGraph(), { passive: true });
  graphHost.addEventListener("pointerdown", () => {
    state.graphInteracting = true;
    if (state.viewMode === "2d") state._fitted2d = true;
    wakeGraph();
  });
  window.addEventListener("pointerup", () => {
    state.graphInteracting = false;
    wakeGraph();
  });
  document.querySelectorAll("[data-section], [data-tab], [data-utility], [data-global], [data-workspace-view]").forEach((button) => {
    button.disabled = false;
  });
  setupFilters();
  setupLegend();
  new ResizeObserver(() => {
    const host = state.viewMode === "3d" ? elements.graph3d : elements.graph2d;
    const graph = state.viewMode === "3d" ? state.graph3d : state.graph2d;
    if (graph && host.clientWidth && host.clientHeight) {
      graph.width(host.clientWidth).height(host.clientHeight);
    }
  }).observe(document.getElementById("graph-container"));
  refreshAiProviderStatus();
  const labelsToggle = document.getElementById("tgl-labels");
  const particlesToggle = document.getElementById("tgl-particles");
  if (labelsToggle) labelsToggle.checked = state.showLabels;
  if (particlesToggle) particlesToggle.checked = state.particles;
  elements.scanList.innerHTML = '<div class="skeleton"></div><div class="skeleton"></div><div class="skeleton"></div>';
  const scans = await loadScans();
  renderDashboard();
  refreshJobQueue();
  setInterval(refreshJobQueue, 5e3);
  domainUI.load();
  setInterval(()=>domainUI.refresh(),30000);
  if (scans && scans.length && new URLSearchParams(location.hash.slice(1)).get("assessment") && new URLSearchParams(location.hash.slice(1)).get("section")!=="portfolio") {
    const params = new URLSearchParams(location.hash.slice(1));
    state.dashboardTab = ["overview", "assets", "findings", "services", "vulnerabilities", "paths", "fixes", "ai", "explorer", "changes", "history", "reports", "footprint", "impact"].includes(params.get("section")) ? params.get("section") : "overview";
    await selectScan(Number(params.get("assessment")) || scans[0].id);
    restoreLocation();
  }
}
init();
export {
  state
};
