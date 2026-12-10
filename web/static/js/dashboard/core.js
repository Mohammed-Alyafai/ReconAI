/* Shared helpers for the ReconAI dashboard. No framework; every value from the API is escaped. */
import { apiFetch } from "../session.js";

export const SEVERITIES = ["critical", "high", "medium", "low", "info"];
export const SEV_COLOR = { critical: "#f0506e", high: "#f5894a", medium: "#e9c046", low: "#5b9cf5", info: "#7e8a9b", unknown: "#7e8a9b" };
export const sevRank = (s) => { const i = SEVERITIES.indexOf(String(s || "").toLowerCase()); return i < 0 ? 5 : i; };
export const sevKey = (s) => (SEVERITIES.includes(String(s || "").toLowerCase()) ? String(s).toLowerCase() : "info");

export function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}
export const sevBadge = (s) => `<span class="badge sev sev-${sevKey(s)}">${esc(sevKey(s))}</span>`;
export const stateBadge = (text, tone = "neutral") => `<span class="badge state-${tone}">${esc(text)}</span>`;

export function fmtDate(iso) {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return esc(iso);
  return d.toLocaleString(undefined, { day: "numeric", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit" });
}
export function timeAgo(iso) {
  const t = new Date(iso).getTime();
  if (!t) return "";
  const s = Math.max(0, (Date.now() - t) / 1000);
  for (const [n, u] of [[86400 * 30, "mo"], [86400, "d"], [3600, "h"], [60, "m"]]) if (s >= n) return `${Math.floor(s / n)}${u} ago`;
  return "just now";
}
export function scoreTone(score) {
  if (score == null) return "neutral";
  return score >= 80 ? "ok" : score >= 50 ? "warn" : "bad";
}
export function scoreColor(score) {
  return { ok: "var(--ok)", warn: "var(--warn)", bad: "var(--bad)", neutral: "var(--muted)" }[scoreTone(score)];
}
/** Health strings are free text from the pipeline ("ok", "completed: …", "unavailable: …"). */
export function healthTone(value) {
  const t = String(value || "").toLowerCase();
  if (!t) return "neutral";
  if (/^(ok|completed|complete|success)/.test(t) && !/disagree:? [1-9]|incomplete [1-9]/.test(t)) return "ok";
  if (/skipped|not installed|not run|disabled|n\/a/.test(t)) return "neutral";
  if (/error|fail|unavailable|timeout|timed out/.test(t)) return "bad";
  return "warn";
}

const cache = new Map();
export async function api(url, { fresh = false } = {}) {
  if (!fresh && cache.has(url)) return cache.get(url);
  const promise = (async () => {
    const response = await apiFetch(url);
    let body = null;
    try { body = await response.json(); } catch { /* non-JSON */ }
    if (!response.ok) throw new Error(body?.error || `Request failed (${response.status})`);
    return body;
  })();
  cache.set(url, promise);
  promise.catch(() => cache.delete(url));
  return promise;
}
export async function apiSend(url, method, payload) {
  const response = await apiFetch(url, { method, headers: { "Content-Type": "application/json" }, body: payload === undefined ? undefined : JSON.stringify(payload) });
  let body = null;
  try { body = await response.json(); } catch { /* empty */ }
  if (!response.ok) throw new Error(body?.error || `Request failed (${response.status})`);
  return { status: response.status, body };
}
export const forget = (prefix) => { for (const k of [...cache.keys()]) if (k.startsWith(prefix)) cache.delete(k); };

let toastTimer;
export function toast(message) {
  const el = document.getElementById("toast");
  el.textContent = message;
  el.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.remove("show"), 3200);
}

const drawer = () => document.getElementById("drawer");
export function openDrawer(title, html) {
  document.getElementById("drawer-title").textContent = title;
  document.getElementById("drawer-body").innerHTML = html;
  drawer().classList.add("open");
  drawer().setAttribute("aria-hidden", "false");
}
export function closeDrawer() {
  drawer().classList.remove("open");
  drawer().setAttribute("aria-hidden", "true");
  window.dispatchEvent(new CustomEvent("drawer-closed"));
}
export const isDrawerOpen = () => drawer().classList.contains("open");

export function kv(rows) {
  const body = rows.filter(([, v]) => v !== undefined && v !== null && v !== "").map(([k, v]) => `<dt>${esc(k)}</dt><dd>${v}</dd>`).join("");
  return body ? `<dl class="kv">${body}</dl>` : "";
}
export function parseMaybe(value) {
  if (typeof value !== "string") return value;
  try { return JSON.parse(value); } catch { return value; }
}
export const plural = (n, word, many = word + "s") => `${n} ${n === 1 ? word : many}`;
/** Saved policies keep the depth in `profile` (older saves may use `mode`). */
export const scanDepth = (scan) => { const p = parseMaybe(scan?.scan_policy) || {}; return typeof p.profile === "string" ? p.profile : p.mode || ""; };
