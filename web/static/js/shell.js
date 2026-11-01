/* Responsive shell disclosure; no assessment state, API calls or routing. */
const toggle = document.getElementById("shell-nav-toggle");
const nav = document.getElementById("shell-navigation");
const close = document.getElementById("shell-nav-close");
const compact = window.matchMedia("(max-width: 950px)");

function setOpen(open, restoreFocus = false) {
  nav.hidden = compact.matches && !open;
  toggle.setAttribute("aria-expanded", String(compact.matches && open));
  toggle.setAttribute("aria-label", open && compact.matches ? "Close workspace menu" : "Open workspace menu");
  if (restoreFocus && compact.matches) toggle.focus();
}
function syncViewport() {
  const focusInNav = nav.contains(document.activeElement);
  toggle.hidden = !compact.matches;
  close.hidden = !compact.matches;
  setOpen(false, focusInNav && compact.matches);
}
document.body.dataset.shellReady = "true";
syncViewport();
compact.addEventListener("change", syncViewport);
toggle.addEventListener("click", () => {
  const open = toggle.getAttribute("aria-expanded") !== "true";
  setOpen(open);
  if (open) nav.querySelector("button:not(:disabled),a[href]")?.focus();
});
close.addEventListener("click", () => setOpen(false, true));
document.addEventListener("keydown", event => {
  if (event.key === "Escape" && compact.matches && !nav.hidden) {
    event.preventDefault();
    setOpen(false, true);
  }
});
document.addEventListener("pointerdown", event => {
  if (compact.matches && !nav.hidden && !nav.contains(event.target) && !toggle.contains(event.target)) setOpen(false);
});
nav.addEventListener("click", event => {
  if (event.target.closest("[data-primary],[data-utility],[data-global],[data-workspace-view]")) setOpen(false, true);
});
document.getElementById("nav-new-scan").addEventListener("click", () => setOpen(false));
nav.addEventListener("focusout", () => {
  setTimeout(() => {
    if (compact.matches && !nav.hidden && !nav.contains(document.activeElement) && document.activeElement !== toggle) setOpen(false);
  });
});

