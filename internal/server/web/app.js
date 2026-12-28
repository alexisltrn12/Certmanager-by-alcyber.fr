"use strict";

// ---- Outils ----
// Tout texte passe par des nœuds texte : rien n'est interprété comme du HTML.
function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "vars") for (const [n, x] of Object.entries(v)) el.style.setProperty(n, x);
    else if (k === "value") el.value = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  el.append(...kids.flat(Infinity).filter((k) => k != null && k !== false));
  return el;
}
function svg(tag, props, ...kids) {
  const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(props)) el.setAttribute(k, v);
  el.append(...kids.flat());
  return el;
}
// Logo tracé dans la page, pour suivre les couleurs du thème clair ou sombre. Même dessin que icon.svg.
const RING = "M194.49 42.89A108 108 0 1 0 213.11 194.49L187.89 174.79A76 76 0 1 1 174.79 68.11ZM202.25 24.84L159.15 80.01L221.92 92.25Z";
const KEYHOLE = "M128 88a24 24 0 0 1 12 44.8L147 168H109L116 132.8A24 24 0 0 1 128 88Z";
const logo = () => svg("svg", { class: "logo", viewBox: "16 16 210 224", "aria-hidden": "true" },
  svg("path", { class: "ring", d: RING }), svg("path", { class: "key", d: KEYHOLE }));

// Icônes au trait, sur une grille de 24.
const ICONS = {
  cert: "M12 3l7 3v5c0 4.6-2.9 8-7 10-4.1-2-7-5.4-7-10V6zM9 11.8l2.2 2.2L15.2 10",
  alert: "M12 4L2.8 20h18.4zM12 10v4.5M12 17.3v.1",
  clock: "M12 3a9 9 0 1 0 0 18a9 9 0 0 0 0-18M12 7.5V12l3 2",
  server: "M4 4h16v7H4zM4 13h16v7H4zM7.5 7.5h.1M7.5 16.5h.1M11 7.5h5.5M11 16.5h5.5",
  radar: "M12 3a9 9 0 1 0 9 9M12 7.5a4.5 4.5 0 1 0 4.5 4.5M12 12l7-7",
  deploy: "M12 3v11M7.5 9.8L12 14.3l4.5-4.5M4 16v4.5h16V16",
  log: "M9 6h11M9 12h11M9 18h11M4.5 6h.1M4.5 12h.1M4.5 18h.1",
  settings: "M4 7h9M17 7h3M4 17h3M11 17h9M15 4.8a2.2 2.2 0 1 0 0 4.4a2.2 2.2 0 0 0 0-4.4M9 14.8a2.2 2.2 0 1 0 0 4.4a2.2 2.2 0 0 0 0-4.4",
  network: "M12 3a9 9 0 1 0 0 18a9 9 0 0 0 0-18M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18",
  mail: "M3 5.5h18v13H3zM3.5 6.5L12 13l8.5-6.5",
  users: "M9 5a3.5 3.5 0 1 0 0 7a3.5 3.5 0 0 0 0-7M2.5 20c0-3.5 2.8-5.5 6.5-5.5s6.5 2 6.5 5.5M16 5.3a3.5 3.5 0 0 1 0 6.4M18.5 15c2 .8 3 2.5 3 5",
  file: "M6 3h8l5 5v13H6zM14 3v5h5M9.5 14h5M9.5 17h5",
  phone: "M7 2.5h10v19H7zM11 18.5h2",
  key: "M8 11.5a4.5 4.5 0 1 0 0 9a4.5 4.5 0 0 0 0-9M11.3 12.7L20 4M16 8l3 3",
  book: "M12 6.5C10 5 7.5 4.5 3.5 4.5v14c4 0 6.5.5 8.5 2c2-1.5 4.5-2 8.5-2v-14c-4 0-6.5.5-8.5 2zM12 6.5v14",
  look: "M12 3a9 9 0 1 0 0 18c2 0 2-1.5 1.5-2.5c-.6-1.5.3-2.5 2-2.5H18a3 3 0 0 0 3-3c0-5.5-4-10-9-10M7.5 12h.1M9.5 7.8h.1M14.5 7.8h.1",
  sun: "M12 8a4 4 0 1 0 0 8a4 4 0 0 0 0-8M12 2.5v2M12 19.5v2M2.5 12h2M19.5 12h2M5.3 5.3l1.4 1.4M17.3 17.3l1.4 1.4M5.3 18.7l1.4-1.4M17.3 6.7l1.4-1.4",
  moon: "M20 14.5A8.5 8.5 0 1 1 9.5 4a7 7 0 0 0 10.5 10.5z",
  trash: "M4 6.5h16M9 6.5V3.5h6v3M6 6.5l1 14h10l1-14M10 10.5v6M14 10.5v6",
  safe: "M4 4h16v14H4zM6.5 18v2.5M17.5 18v2.5M12 8a3 3 0 1 0 0 6a3 3 0 0 0 0-6M12 11h.1M17 9.5v3",
  out: "M10 4H4v16h6M9.5 12H20M16 8l4 4-4 4",
  search: "M10.5 4a6.5 6.5 0 1 0 0 13a6.5 6.5 0 0 0 0-13M15.2 15.2L20.5 20.5",
  plus: "M12 5v14M5 12h14", arrow: "M4 12h16M14 6l6 6-6 6", close: "M6 6l12 12M18 6L6 18", check: "M5 12.5l4.5 4.5L19 7.5",
};
const icon = (name, cls = "") => svg("svg", { class: "icon " + cls, viewBox: "0 0 24 24", "aria-hidden": "true" }, svg("path", { d: ICONS[name] }));
const tile = (name, cls = "") => h("span", { class: "tile " + cls }, icon(name));
const osLogo = (win) => h("span", { class: "tile os" }, h("img", { src: win ? "windows.svg" : "tux.svg", alt: "" }));
// Logo de Let's Encrypt, tel quel (marque de l'ISRG). Toujours à côté du nom écrit « Let's Encrypt ».
const leLogo = () => h("span", { class: "tile le" }, h("img", { src: "lets-encrypt.svg", alt: "" }));
const isLE = (name) => S.issuers.some((i) => i.name === name && i.letsEncrypt);
const leName = (name) => (isLE(name) && !/let.?s encrypt/i.test(name) ? `${name} (Let's Encrypt)` : name);
const $app = document.getElementById("app");
const DAY = 864e5;
const fmtDate = (d) => new Date(d).toLocaleDateString(LOCALE, { day: "numeric", month: "long", year: "numeric" });
const fmtTime = (d) => shortDate(new Date(d), { hour: "2-digit", minute: "2-digit" });
// Zéro est au singulier en français seulement.
const plural = (n, one, many) => `${n} ${(LANG === "fr" ? n < 2 : n === 1) ? one : many}`;

let S = null; // dernier état reçu
// Le serveur contrôle chaque action ; ici, on évite seulement de proposer un bouton qui serait refusé.
const ROLES = { reader: T`Lecture seule`, operator: T`Opérateur`, admin: T`Administrateur` };
const isAdmin = () => S.role === "admin";
const canOperate = () => S.role !== "reader";
let toastTimer;
function toast(msg) {
  const t = document.getElementById("toast");
  t.textContent = msg;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (t.textContent = ""), 5000);
}

// auto : demande faite par la page elle-même, qui ne prolonge pas la session.
async function api(method, path, body, auto) {
  let r;
  try {
    r = await fetch(path, {
      method,
      headers: { "Content-Type": "application/json", "X-Certmanager": "1", ...(auto && { "X-Certmanager-Auto": "1" }) },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new Error(T`Le serveur ne répond pas. Vérifiez qu'il est démarré.`);
  }
  const j = await r.json().catch(() => ({}));
  if (r.status === 401 && path !== "/api/login") {
    const note = idleOver() && T`Vous avez été déconnecté après ${S.idle} minutes sans activité.`;
    S = null;
    renderLogin(note);
  }
  if (!r.ok) throw new Error(capital(j.error ? fromServer(j.error) : T`Erreur ${r.status}`));
  return j;
}
const capital = (s) => s.charAt(0).toUpperCase() + s.slice(1);

async function refresh(auto) {
  const x = await api("GET", statePath(), undefined, auto);
  if (x.mustChange) { S = null; renderFirst(x.chooseCa); return; }
  if (x.mustEnroll) { S = null; await renderEnroll(x.login || "admin"); return; }
  S = x;
  if (outdated() && !document.querySelector("dialog")) location.reload(); else { render(); updateResult(); }
}
// Après une mise à jour du serveur, une page restée ouverte est rechargée.
let version;
function outdated() {
  version ??= S.agentFiles.version;
  return version !== S.agentFiles.version;
}
const onDiscovery = () => location.hash === "#discovery";
const statePath = () => "/api/state" + (onDiscovery() ? "?discovery" : "");

// ---- Fenêtres et formulaires ----
function openDialog(title, ...content) {
  const d = h("dialog", { "aria-label": title, onclose: () => { d.remove(); if (S) render(); } },
    h("div", { class: "title" }, h("h2", null, title),
      h("button", { class: "btn plain close", type: "button", "aria-label": T`Fermer`, title: T`Fermer`, onclick: () => d.close() }, icon("close"))),
    ...content);
  document.body.append(d);
  d.showModal();
  return d;
}

// form(fields, label, submit) : l'erreur s'affiche dans le formulaire, la saisie est gardée.
function form(fields, label, submit, danger) {
  const err = h("p", { class: "notice error", role: "alert" });
  const btn = h("button", { class: "btn " + (danger ? "danger" : "main") }, label);
  const f = h("form", {
    onsubmit: async (e) => {
      e.preventDefault();
      btn.disabled = true;
      err.textContent = "";
      try { await submit(new FormData(f), f); } catch (x) { err.textContent = x.message; }
      btn.disabled = false;
    },
  }, fields, err, h("div", { class: "foot" }, btn));
  return f;
}
const field = (label, name, attrs = {}, hint) =>
  h("label", null, label, h("input", { name, autocomplete: "off", ...attrs }), hint && h("small", null, hint));
const area = (label, name, attrs = {}, hint) =>
  h("label", null, label, h("textarea", { name, spellcheck: "false", ...attrs }), hint && h("small", null, hint));
const select = (label, name, opts, attrs = {}, hint) =>
  h("label", null, label, h("select", { name, ...attrs }, opts.map(([v, t]) => h("option", { value: v }, t))), hint && h("small", null, hint));

// Avertissement affiché dans un formulaire : le même bouton permet alors de continuer, sauf si la saisie change.
function warning() {
  const box = h("div", { class: "stack", role: "alert" });
  let btn, label;
  box.reset = () => { if (!box.force) return; box.force = false; box.replaceChildren(); btn.textContent = label; };
  box.show = (f, text, ...content) => {
    btn = f.querySelector(":scope > .foot button"); label ??= btn.textContent;
    box.replaceChildren(...content.flat()); btn.textContent = text; box.force = true;
    f.oninput = box.reset;
    box.scrollIntoView({ block: "nearest" });
  };
  return box;
}
const unknownNote = (names) => h("p", { class: "notice" }, h("b", null, T`Le DNS ne connaît pas ${names.join(", ")}.`), " ",
  T`Vérifiez l'orthographe. Si le nom est juste, ajoutez-le dans votre DNS, sinon personne ne pourra l'ouvrir.`);

function confirmDialog(title, text, label, fn) {
  const d = openDialog(title, form(h("p", null, text), label, async () => { await fn(); d.close(); }, true));
}
function copyBlock(text) {
  const btn = h("button", { class: "btn", type: "button", onclick: async () => {
    try { await navigator.clipboard.writeText(text); toast(T`Copié`); }
    catch { toast(T`Copie impossible : sélectionnez le texte à la main`); }
  } }, T`Copier`);
  return h("div", { class: "stack" }, h("pre", null, text), h("div", { class: "foot" }, btn));
}
function download(name, data, type = "application/x-pem-file") {
  const u = URL.createObjectURL(new Blob([data], { type }));
  h("a", { href: u, download: name }).click();
  setTimeout(() => URL.revokeObjectURL(u), 1000);
}
const safeName = (s) => s.replace(/[^\p{L}\p{N}._-]+/gu, "_");
async function pickFile(input) { return input.files[0] ? input.files[0].text() : ""; }
async function fileB64(file) {
  const b = new Uint8Array(await file.arrayBuffer());
  let s = "";
  for (const x of b) s += String.fromCharCode(x);
  return btoa(s);
}

const fromB64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

// ---- Certificats ----
const daysLeft = (c) => (new Date(c.current.notAfter) - new Date(S.now)) / DAY;
// À surveiller dès 30 jours, mais jamais avant la moitié de la validité : un certificat de 45 jours le serait presque toujours.
const isSoon = (c) => daysLeft(c) <= Math.min(30, (new Date(c.current.notAfter) - new Date(c.current.notBefore)) / DAY / 2);
function certState(c) {
  if (!c.current) return c.busy ? ["muted", T`Demande en cours`] : c.csr ? ["muted", T`Attend la réponse`] : ["bad", T`Échec`];
  if (c.current.revoked) return ["bad", T`Révoqué`];
  const d = daysLeft(c);
  if (d <= 0) return ["bad", T`Expiré`];
  const n = Math.floor(d), txt = n < 1 ? T`Moins d'un jour` : plural(n, T`jour`, T`jours`);
  if (c.renewAt && !c.lastError) return ["good", txt];
  return [d <= 7 ? "bad" : isSoon(c) || c.lastError ? "soon" : "good", txt];
}
function sourceText(c) {
  if (c.source === "issuer") return c.issuer;
  return c.source === "csr" ? T`CSR signée par une autorité externe` : T`Importé`;
}

// Pleine quand le certificat est neuf, vide à sa date de fin, quelle que soit sa durée.
// Le point est à une place fixe : le renouvellement part quand la barre l'atteint.
function track(c, cls) {
  if (!c.current) return h("div", { class: "track" });
  const end = new Date(c.current.notAfter), life = end - new Date(c.current.notBefore);
  const left = (at) => Math.max(0, Math.min(100, (end - new Date(at)) / life * 100)) + "%";
  return h("div", { class: "track", "aria-hidden": "true" },
    h("div", { class: "bar " + cls, vars: { "--w": left(S.now) } }),
    c.renewAt && h("div", { class: "mark", vars: { "--x": left(c.renewAt) } }));
}

// Filtre et recherche de la page Certificats, gardés pendant l'actualisation.
let certFilter = "", certSearch = "";
let agentSearch = "", deploySearch = "", logSearch = "";
// searchBox : barre de recherche identique partout (Certificats, Serveurs, Déploiements, Journal).
const searchBox = (id, placeholder, get, set) => h("div", { class: "tools" }, h("div", { class: "search" }, icon("search"),
  h("input", { type: "search", id, value: get(), autocomplete: "off", placeholder, "aria-label": placeholder,
    oninput: (e) => set(e.target.value) })));
// moreMenu : menu discret « … » pour les actions secondaires (par exemple Retirer).
const moreMenu = (...actions) => {
  const items = actions.filter(Boolean);
  if (!items.length) return null;
  // La carte a « isolation: isolate » et « overflow: hidden » : chaque carte forme
  // son propre contexte d'empilement, donc un simple position:fixed reste rogné et
  // passe derrière la carte suivante. On rend le menu dans la « top layer » du
  // navigateur (attribut popover), qui échappe à tout rognage et empilement.
  const id = "menu-" + Math.random().toString(36).slice(2, 9);
  const pop = h("div", { class: "pop", id, popover: "auto" }, items);
  const btn = h("button", { class: "btn dots", type: "button", popovertarget: id, "aria-label": T`Plus d'actions`, title: T`Plus d'actions` }, "…");
  const place = () => {
    const r = btn.getBoundingClientRect(), w = pop.offsetWidth, ht = pop.offsetHeight;
    let top = r.bottom + 4;
    if (top + ht > innerHeight - 8 && r.top - 4 - ht > 8) top = r.top - 4 - ht; // pas de place en dessous : on remonte
    pop.style.left = Math.max(8, Math.min(r.right - w, innerWidth - 8 - w)) + "px";
    pop.style.top = Math.max(8, top) + "px";
  };
  const follow = () => { if (pop.matches(":popover-open")) place(); };
  pop.addEventListener("toggle", (e) => {
    if (e.newState === "open") { place(); addEventListener("scroll", follow, true); addEventListener("resize", follow); }
    else { removeEventListener("scroll", follow, true); removeEventListener("resize", follow); }
  });
  pop.addEventListener("click", () => pop.hidePopover());
  return h("span", { class: "menu" }, btn, pop);
};
// tag : range une carte de réglages dans un onglet (ignoré si la carte est absente).
const tag = (name, el) => { if (el) el.dataset.tab = name; return el; };
const certStates = [["good", T`En ordre`], ["soon", T`À surveiller`], ["bad", T`Urgent`], ["wait", T`En attente`]];
const stateOf = (c) => { const [cls] = certState(c); return cls === "muted" ? "wait" : cls; };
const manualCerts = () => S.certs.filter((c) => c.current && (c.current.revoked ? !c.replacing : !c.renewAt && isSoon(c))).length;
const failedCerts = () => S.certs.filter((c) => c.lastError).length;
const failedDeploys = () => S.deployments.filter((d) => d.status === "failed").length;

// L'anneau du logo, avec une part par état.
function dial(counts, total) {
  const gap = Object.values(counts).filter(Boolean).length > 1 ? 1.6 : 0;
  let at = 0;
  return svg("svg", { class: "dial", viewBox: "0 0 200 200", role: "img", "aria-label": T`État des certificats` + " : " + certStates.filter(([k]) => counts[k]).map(([k, t]) => `${t} ${counts[k]}`).join(", ") },
    svg("circle", { class: "rest", cx: 100, cy: 100, r: 84 }),
    certStates.filter(([k]) => counts[k]).map(([k]) => {
      const part = counts[k] / total * 100;
      const el = svg("circle", { class: k, cx: 100, cy: 100, r: 84, pathLength: 100, transform: "rotate(-90 100 100)",
        "stroke-dasharray": `${Math.max(part - gap, .8)} 100`, "stroke-dashoffset": -at });
      at += part;
      return el;
    }),
    svg("path", { d: KEYHOLE, transform: "translate(-28 -28)" }));
}
function statusPanel(rows) {
  const counts = Object.fromEntries(certStates.map(([k]) => [k, rows.filter((c) => stateOf(c) === k).length]));
  const manual = manualCerts(), failed = failedCerts() + failedDeploys();
  const todo = [manual && plural(manual, T`certificat à renouveler à la main`, T`certificats à renouveler à la main`),
    failed && plural(failed, T`échec à corriger`, T`échecs à corriger`)].filter(Boolean);
  if (certFilter && !counts[certFilter]) certFilter = "";
  return h("section", { class: "status" }, dial(counts, rows.length), h("div", null,
    h("h2", null, todo.length ? capital(todo.length > 1 ? T`${todo[0]} et ${todo[1]}` : todo[0]) + "." : T`Tout est en ordre.`),
    h("div", { class: "stats" },
      certStates.filter(([k]) => k !== "wait" || counts.wait).map(([k, t]) =>
        h("button", { class: "stat " + k, id: "stat-" + k, "aria-pressed": String(certFilter === k), disabled: !counts[k], onclick: () => { certFilter = certFilter === k ? "" : k; render(); } },
          h("b", null, String(counts[k])), h("span", null, h("i"), t))),
      S.agents.length > 0 && h("a", { class: "stat", href: "#serveurs" }, h("b", null, `${S.agents.filter((a) => a.online).length}/${S.agents.length}`), h("span", null, T`Serveurs connectés`)))));
}
const stateIcon = { good: "cert", soon: "clock", bad: "alert", muted: "clock" };

function firstSteps() {
  const step = (name, text, done, btn, fn) => h("div", { class: "sheet step " + (done ? "done" : "") }, tile(done ? "check" : name), h("h3", null, text),
    h("button", { class: "btn" + (done ? "" : " main"), onclick: fn }, btn));
  return isAdmin() && h("div", { class: "steps" },
    step("network", T`Sources de certificats`, S.issuers.length > 0, T`Ajouter une source`, dlgSource),
    step("cert", T`Certificat`, false, T`Demander un certificat`, dlgIssue),
    step("server", T`Serveur`, S.agents.length > 0, T`Ajouter un serveur`, dlgEnroll));
}

// Affiché tant que la sauvegarde n'est ni réglée, ni déclarée faite autrement.
function backupReminder() {
  return S.backupReminder && h("section", { class: "notice remind", "aria-label": T`Sauvegarde automatique` },
    h("p", null, T`Aucune sauvegarde automatique. Si ce serveur est perdu, toutes vos clés privées le sont aussi.`),
    h("div", { class: "actions" },
      h("button", { class: "btn main", onclick: () => dlgBackup() }, T`Régler la sauvegarde`),
      h("button", { class: "btn", onclick: async () => { try { await api("DELETE", "/api/backup/reminder"); await refresh(); toast(T`Rappel masqué. La sauvegarde se règle toujours dans « Réglages ».`); } catch (x) { toast(x.message); } } }, T`J'ai déjà une sauvegarde`)));
}

function pageCerts() {
  const rows = [...S.certs].sort((a, b) => (a.current ? daysLeft(a) : -1) - (b.current ? daysLeft(b) : -1) || a.name.localeCompare(b.name));
  const none = h("p", { class: "none" }, T`Aucun certificat ne correspond à votre recherche.`);
  const panel = rows.length > 0 && statusPanel(rows);
  const items = rows.map((c) => {
    const [cls, txt] = certState(c);
    return [c, h("button", { class: "row", onclick: () => dlgCert(c.id) },
      h("div", { class: "who" }, tile(stateIcon[cls], cls), h("div", null, h("b", null, c.name), h("small", null, h("span", null, c.domains.join(", "))))),
      track(c, cls), h("span", { class: "when " + cls }, txt, c.current && h("small", null, fmtDate(c.current.notAfter))))];
  });
  const sift = () => {
    const q = certSearch.trim().toLowerCase();
    for (const [c, el] of items) el.hidden = !!certFilter && stateOf(c) !== certFilter || ![c.name, ...c.domains].some((x) => x.toLowerCase().includes(q));
    none.hidden = items.some(([, el]) => !el.hidden);
  };
  sift();
  return [
    h("div", { class: "head" },
      h("div", null, h("h1", null, T`Certificats`)),
      canOperate() && h("div", { class: "actions" },
        h("button", { class: "btn", onclick: () => dlgImport() }, T`Importer`),
        h("button", { class: "btn", onclick: dlgCSR }, T`Créer une CSR`),
        h("button", { class: "btn main", onclick: dlgIssue }, icon("plus"), T`Demander un certificat`))),
    backupReminder(),
    rows.length === 0
      ? h("div", null, h("div", { class: "sheet empty" }, h("h2", null, T`Aucun certificat pour l'instant`),
          canOperate() && h("p", null, T`Demandez-en un auprès d'une source configurée, importez un fichier PFX ou PEM que vous avez déjà, ou créez une CSR à faire signer.`)), firstSteps())
      : h("div", null,
          panel,
          h("div", { class: "tools" }, h("div", { class: "search" }, icon("search"),
            h("input", { type: "search", id: "cert-search", value: certSearch, autocomplete: "off", placeholder: T`Rechercher un nom ou un domaine`, "aria-label": T`Rechercher un nom ou un domaine`,
              oninput: (e) => { certSearch = e.target.value; sift(); } }))),
          h("div", { class: "sheet" },
            h("div", { class: "row axis" }, h("span", null, T`Certificat`),
              h("span", null, T`Durée de vie`),
              h("span", { class: "when" }, T`Validité restante`)),
            items.map(([, el]) => el), none),
          rows.some((c) => c.renewAt) && h("p", { class: "legend" }, h("i"), T`Renouvellement automatique prévu`)),
  ];
}

const keyTypes = [["rsa2048", T`RSA 2048 (compatible partout)`], ["ecdsa", T`ECDSA P-256 (plus rapide)`], ["rsa4096", "RSA 4096"]];
const domainsField = () => area(T`Noms de domaine`, "domains", { required: true, placeholder: T`www.exemple.fr\nexemple.fr` }, T`Un par ligne. Le premier devient le nom principal. *.exemple.fr est possible avec une source reliée à votre DNS.`);
const splitDomains = (f) => f.get("domains").split(/[\s,;]+/).filter(Boolean);

function dlgIssue() {
  if (!S.issuers.length && !isAdmin()) { toast(T`Aucune source n'est configurée. Demandez à un administrateur d'en ajouter une.`); return; }
  if (!S.issuers.length) {
    openDialog(T`Demander un certificat`, h("div", { class: "stack" }, h("p", null, T`Aucune source n'est configurée. La plus simple : Let's Encrypt, avec votre compte Cloudflare, OVHcloud, Gandi ou IONOS.`), h("div", { class: "foot" }, h("button", { class: "btn main", onclick: () => { document.querySelector("dialog").close(); dlgSource(); } }, T`Ajouter une source`))));
    return;
  }
  const warn = warning(), mark = leLogo(), only = h("small");
  const showMark = (name) => {
    mark.hidden = !isLE(name);
    const domains = S.issuers.find((i) => i.name === name).ca?.domains;
    only.hidden = !domains?.length;
    only.textContent = domains?.length ? T`Autorité interne, limitée à : ${domains.join(", ")}` : "";
  };
  showMark(S.issuers[0].name);
  const d = openDialog(T`Demander un certificat`, form([
    h("label", null, T`Source`, h("span", { class: "le-row" }, mark,
      h("select", { name: "issuer", onchange: (e) => showMark(e.target.value) }, S.issuers.map((i) => h("option", { value: i.name }, leName(i.name))))), only),
    domainsField(),
    h("div", { class: "two" }, field(T`Nom affiché`, "name", {}, T`Par défaut, le premier domaine.`), select(T`Type de clé`, "keyType", keyTypes)), warn,
  ], T`Demander le certificat`, async (f, el) => {
    const r = await api("POST", "/api/certs/issue", { force: !!warn.force, name: f.get("name"), issuer: f.get("issuer"), domains: splitDomains(f), keyType: f.get("keyType") });
    if (r.unknown) { warn.show(el, T`Demander quand même`, unknownNote(r.unknown)); return; }
    d.close(); toast(T`Demande envoyée`); await refresh();
    setTimeout(() => S && refresh().catch(() => {}), 3000);
  }));
}

function dlgCSR() {
  const d = openDialog(T`Créer une CSR`, form([
    h("p", { class: "muted" }, T`La clé privée est créée et gardée sur ce serveur. Vous transmettez la CSR à votre autorité, puis vous collez ici le certificat reçu.`),
    domainsField(),
    h("div", { class: "two" }, field(T`Nom affiché`, "name", {}, T`Par défaut, le premier domaine.`), select(T`Type de clé`, "keyType", keyTypes),
      field(T`Organisation (facultatif)`, "org"), field(T`Pays (facultatif)`, "country", { maxlength: 2, placeholder: "FR" })),
  ], T`Créer la CSR`, async (f) => {
    const r = await api("POST", "/api/certs/csr", { name: f.get("name"), domains: splitDomains(f), keyType: f.get("keyType"), org: f.get("org"), country: f.get("country") });
    await refresh(); d.close(); dlgCert(r.id);
  }));
}

function dlgImport(cert) {
  const pfxPart = h("div", { class: "two" }, field(T`Fichier PFX ou P12`, "pfx", { type: "file", accept: ".pfx,.p12" }), field(T`Mot de passe du fichier`, "password", { type: "password", autocomplete: "new-password" }));
  const pemPart = h("div", { class: "two" }, field(T`Certificat et chaîne`, "pem", { type: "file", accept: ".pem,.crt,.cer" }), field(T`Clé privée`, "key", { type: "file", accept: ".pem,.key" }, T`Inutile si elle est dans le même fichier.`));
  pemPart.hidden = true;
  const fmt = select(T`Format`, "fmt", [["pfx", "PFX / P12"], ["pem", "PEM"]], { onchange: (e) => { pfxPart.hidden = e.target.value !== "pfx"; pemPart.hidden = !pfxPart.hidden; } });
  const d = openDialog(cert ? T`Nouvelle version de ${cert.name}` : T`Importer un certificat`, form([
    cert && h("p", { class: "muted" }, T`Elle sera installée automatiquement sur tous les serveurs qui utilisent ce certificat.`),
    !cert && field(T`Nom affiché`, "name", {}, T`Par défaut, le premier domaine du certificat.`), fmt, pfxPart, pemPart,
  ], T`Importer`, async (f, el) => {
    const body = { certId: cert ? cert.id : "", name: f.get("name") || "" };
    if (f.get("fmt") === "pfx") {
      if (!el.pfx.files[0]) throw new Error(T`Choisissez un fichier PFX.`);
      body.pfx = await fileB64(el.pfx.files[0]);
      body.password = f.get("password");
    } else {
      body.pem = await pickFile(el.pem);
      body.key = await pickFile(el.key);
      if (!body.pem) throw new Error(T`Choisissez le fichier du certificat.`);
    }
    await api("POST", "/api/certs/import", body);
    d.close(); toast(T`Certificat importé`); await refresh();
  }));
}

// renewTimeline : les étapes du renouvellement dans la fiche (demandé, reçu, installé et vérifié).
// Un déploiement passe à « ok » seulement après l'écriture, le rechargement du service et le contrôle du certificat servi ;
// le détail par serveur reste dans « Installé sur ».
function renewTimeline(c, v, deps) {
  if (c.source !== "issuer") return null; // renouvellement automatique : sources reliées à une autorité
  const issued = !!v, failed = !!c.lastError && !issued;
  let inst;
  if (deps.length === 0) inst = ["wait", T`pas encore sur un serveur`];
  else if (deps.some((x) => x.status === "failed")) inst = ["bad", T`un déploiement a échoué`];
  else if (deps.every((x) => x.status === "ok")) inst = ["done", T`vérifié, ${plural(deps.length, T`serveur`, T`serveurs`)}`];
  else inst = ["now", T`en cours`];
  const steps = [
    [T`Demandé`, issued ? "done" : failed ? "bad" : c.busy ? "now" : "wait", ""],
    [T`Reçu`, issued ? "done" : failed ? "bad" : c.busy ? "now" : "wait", issued && v.createdAt ? fmtDate(v.createdAt) : ""],
    [T`Installé et vérifié`, issued ? inst[0] : "wait", issued ? inst[1] : ""],
  ];
  const mark = (state) => state === "done" ? icon("check") : state === "bad" ? icon("alert") : state === "now" ? icon("clock") : "";
  return h("div", { class: "stack section" }, h("h3", null, T`Suivi du renouvellement`),
    h("ol", { class: "steps", "aria-label": T`Suivi du renouvellement` },
      steps.map(([label, state, sub]) => h("li", { class: "step " + state },
        h("span", { class: "mark", "aria-hidden": "true" }, mark(state)),
        h("span", { class: "grow" }, h("b", null, label), sub && h("small", null, sub))))),
    c.busy && h("p", { class: "muted" }, T`Renouvellement en cours…`));
}
function dlgCert(id) {
  const c = S.certs.find((x) => x.id === id);
  if (!c) return;
  const v = c.current, deps = S.deployments.filter((x) => x.certId === id);
  const act = (label, fn, cls = "") => h("button", { class: "btn " + cls, type: "button", onclick: async (e) => {
    e.target.disabled = true;
    try { await fn(); } catch (x) { toast(x.message); }
    e.target.disabled = false;
  } }, label);
  // Prévient d'un délai trop long pour ce certificat, ou qui le ferait renouveler très souvent. Même règle que RenewAt, côté serveur.
  const pace = h("p", { class: "notice", role: "status", hidden: true });
  const showPace = (days) => {
    const life = (new Date(v.notAfter) - new Date(v.notBefore)) / DAY, every = life - days;
    pace.hidden = !(days > 0) || every >= life / 2;
    pace.textContent = pace.hidden ? "" : every < 1.5
      ? T`Délai trop long pour ce certificat, valable ${Math.round(life)} jours : il sera renouvelé au dernier tiers de sa validité.`
      : T`Avec ce délai, ce certificat sera renouvelé tous les ${Math.round(every)} jours environ.`;
  };
  if (v) showPace(c.renewDays);
  const d = openDialog(c.name, h("div", { class: "stack" },
    v && h("div", { class: "life" }, h("p", null, h("b", { class: certState(c)[0] }, certState(c)[1]), h("span", { class: "muted" }, T`Expire le ${fmtDate(v.notAfter)}`)), track(c, certState(c)[0])),
    c.lastError && h("p", { class: "notice" }, capital(fromServer(c.lastError))),
    v?.revoked && h("p", { class: "notice" }, c.replacing ? T`Ce certificat est révoqué. Son remplaçant est demandé puis installé automatiquement.` : T`Ce certificat est révoqué : les navigateurs finiront par le refuser. Renouvelez-le, ou retirez-le de vos serveurs.`),
    renewTimeline(c, v, deps),
    h("dl", null,
      h("dt", null, T`Domaines`), h("dd", null, c.domains.join(", ")),
      h("dt", null, T`Source`), c.source === "issuer" && isLE(c.issuer) ? h("dd", { class: "le-row" }, leLogo(), leName(c.issuer)) : h("dd", null, sourceText(c)),
      v && [h("dt", null, T`Émis par`), h("dd", null, v.issuerCn),
        h("dt", null, T`Valable`), h("dd", null, T`du ${fmtDate(v.notBefore)} au ${fmtDate(v.notAfter)}`),
        c.renewAt && [h("dt", null, T`Renouvellement`), h("dd", null, T`automatique, le ${fmtDate(c.renewAt)}`)],
        h("dt", null, T`Empreinte SHA-256`), h("dd", null, v.fingerprint),
        h("dt", null, T`Empreinte Windows`), h("dd", null, v.thumbprint)]),
    c.csr && h("div", { class: "stack section" }, h("h3", null, T`CSR à faire signer`), copyBlock(c.csr),
      canOperate() && form(area(T`Certificat reçu`, "pem", { required: true, placeholder: "-----BEGIN CERTIFICATE-----" }, T`Collez aussi les certificats intermédiaires fournis.`), T`Enregistrer le certificat`, async (f) => {
        await api("POST", `/api/certs/${id}/complete`, { pem: f.get("pem") });
        d.close(); toast(T`Certificat enregistré`); await refresh();
      })),
    canOperate() && c.source === "issuer" && v && h("div", { class: "section" }, form([h("div", { class: "two" },
      h("label", { class: "check" }, h("input", { type: "checkbox", name: "auto", checked: c.autoRenew }), T`Renouveler automatiquement`),
      field(T`Jours avant l'expiration`, "days", { type: "number", min: 0, max: 365, value: String(c.renewDays), oninput: (e) => showPace(e.target.value) }, T`0 : au dernier tiers de la validité, conseillé.`)), pace],
    T`Enregistrer les réglages`, async (f) => {
      await api("POST", `/api/certs/${id}/settings`, { autoRenew: f.has("auto"), renewDays: Number(f.get("days")) });
      await refresh(); d.close(); toast(T`Réglages enregistrés`);
    })),
    v && h("div", { class: "stack section" }, h("h3", null, T`Installé sur`),
      deps.length ? h("ul", { class: "list" }, deps.map((x) => deployItem(x, false))) : h("p", { class: "muted" }, T`Aucun serveur pour l'instant.`)),
    h("div", { class: "foot" },
      isAdmin() && act(T`Supprimer`, () => { d.close(); confirmDialog(T`Supprimer le certificat`, T`${c.name} ira dans la corbeille des certificats, dans « Réglages ». Vous pourrez l'y restaurer, mais il ne sera plus renouvelé d'ici là.`, T`Mettre à la corbeille`, async () => { await api("DELETE", `/api/certs/${id}`); toast(T`Certificat mis à la corbeille`); await refresh(); }); }, "danger"),
      c.canRevoke && !v.revoked && act(T`Révoquer`, () => { d.close(); dlgRevoke(c); }, "danger"),
      v && act(T`Exporter`, () => { d.close(); dlgExport(c); }),
      canOperate() && c.source === "import" && act(T`Importer la nouvelle version`, () => { d.close(); dlgImport(c); }),
      canOperate() && c.source === "csr" && !c.csr && act(T`Créer la CSR de renouvellement`, async () => { await api("POST", `/api/certs/${id}/renew`); await refresh(); d.close(); dlgCert(id); }),
      canOperate() && c.source === "issuer" && act(v ? T`Renouveler maintenant` : T`Réessayer`, async () => { await api("POST", `/api/certs/${id}/renew`); d.close(); toast(T`Demande envoyée`); setTimeout(() => refresh().catch(() => {}), 2000); }),
      canOperate() && v && act(T`Installer sur un serveur`, () => { d.close(); dlgDeploy(id); }, "main"))));
}

function dlgRevoke(c) {
  const used = S.deployments.filter((x) => x.certId === c.id).length;
  const again = h("label", { class: "check" }, h("input", { type: "checkbox", name: "replace", checked: true }), T`Demander aussitôt un certificat de remplacement`);
  const d = openDialog(T`Révoquer ${c.name}`, form([
    h("p", null, T`L'autorité annoncera que ce certificat n'est plus valable. Toutes ses versions encore valables sont annulées, avec leurs clés.`),
    h("p", { class: "notice" }, T`Une révocation ne s'annule pas.` + " " + (used ? T`D'ici l'arrivée du remplaçant, en général quelques minutes, un navigateur peut refuser les sites qui l'utilisent.` : "")),
    select(T`Raison`, "reason", [["stolen", T`Sa clé privée a été volée ou exposée`], ["replaced", T`Il est remplacé par un autre`], ["unused", T`Il ne sert plus`]],
      { onchange: (e) => { again.querySelector("input").checked = e.target.value === "stolen"; } }),
    again, h("p", { class: "muted" }, T`Si une machine a été piratée, sécurisez-la d'abord : sinon, la nouvelle clé pourrait être volée aussi.`),
    confirmField(),
  ], T`Révoquer définitivement`, async (f) => {
    const replace = f.has("replace");
    try { await api("POST", `/api/certs/${c.id}/revoke`, { reason: f.get("reason"), replace, confirm: f.get("confirm") }); }
    finally { await refresh().catch(() => {}); }
    d.close(); toast(replace ? T`Certificat révoqué, son remplaçant est demandé` : T`Certificat révoqué`);
  }, true));
}

const confirmField = () => field(S.login ? T`Votre mot de passe (${S.login})` : T`Votre mot de passe administrateur`, "confirm", { type: "password", required: true, autocomplete: "current-password" }, T`Redemandé par sécurité.`);
const exportFormats = [["pfx", T`PFX, avec la clé privée (Windows, Java)`], ["pfx-legacy", T`PFX pour anciens systèmes, avec la clé privée`],
  ["zip", T`ZIP : certificat, chaîne et clé privée séparés`], ["pem", T`PEM : tout dans un seul fichier, avec la clé privée`], ["public", T`Certificat et chaîne seulement, sans clé privée`]];
const exportHints = {
  pfx: T`Chiffré en AES-256. Lisible par Windows Server 2019, Windows 10 et plus récents.`,
  "pfx-legacy": T`Pour Windows Server 2016 et plus anciens. Son chiffrement est ancien : effacez le fichier après l'import.`,
  zip: T`Pour Nginx, Apache et la plupart des équipements. La clé privée n'est pas chiffrée dans ce fichier : effacez-le après usage.`,
  pem: T`Pour HAProxy, par exemple. La clé privée n'est pas chiffrée dans ce fichier : effacez-le après usage.`,
  public: T`Ce fichier peut être partagé sans risque.`,
};
function dlgExport(c) {
  if (!isAdmin()) {
    const d = openDialog(T`Exporter ${c.name}`, form([
      h("p", null, T`Certificat et chaîne seulement, sans clé privée`), h("p", { class: "muted" }, T`Seul un administrateur peut exporter la clé privée.`),
    ], T`Télécharger`, async () => { download(safeName(c.name) + ".crt", c.current.pem); d.close(); }));
    return;
  }
  const hint = h("p", { class: "muted" });
  const pfx = h("div", { class: "two" }, field(T`Mot de passe du fichier PFX`, "password", { type: "password", autocomplete: "new-password" }, T`8 caractères au minimum. Il sera demandé à l'import.`),
    field(T`Encore une fois`, "again", { type: "password", autocomplete: "new-password" }));
  const keep = h("label", { class: "check" }, h("input", { type: "checkbox", name: "keep" }), S.pfxDefault ? T`En faire le nouveau mot de passe par défaut` : T`Garder comme mot de passe par défaut pour les prochains PFX`);
  const which = select(T`Mot de passe du fichier PFX`, "which", [["default", T`Mot de passe par défaut`], ["new", T`En créer un autre`]], { onchange: () => sync() });
  if (!S.pfxDefault) which.lastChild.value = "new";
  const mine = h("div", null, confirmField());
  const fmt = select(T`Format`, "format", exportFormats, { onchange: () => sync() });
  function sync() {
    const v = fmt.lastChild.value, isPfx = v.startsWith("pfx"), own = isPfx && which.lastChild.value === "new";
    hint.textContent = exportHints[v];
    which.hidden = !isPfx || !S.pfxDefault;
    pfx.hidden = keep.hidden = !own;
    mine.hidden = v === "public";
    pfx.querySelectorAll("input").forEach((i) => { i.required = own; });
    mine.querySelector("input").required = v !== "public";
  }
  const d = openDialog(T`Exporter ${c.name}`, form([fmt, hint, which, pfx, keep, mine], T`Télécharger`, async (f) => {
    const format = f.get("format"), name = safeName(c.name);
    if (format === "public") download(name + ".crt", c.current.pem);
    else {
      const own = format.startsWith("pfx") && f.get("which") === "new";
      if (own && f.get("password") !== f.get("again")) throw new Error(T`Les deux mots de passe du fichier sont différents.`);
      const x = await api("POST", `/api/certs/${c.id}/export`, { format, password: own ? f.get("password") : "", useDefault: !own, saveDefault: own && f.has("keep"), confirm: f.get("confirm") });
      download(name + x.ext, fromB64(x.data), "application/octet-stream");
    }
    d.close(); toast(T`Certificat exporté`); await refresh();
  }));
  sync();
}

function dlgPfxPassword() {
  const d = openDialog(T`Mot de passe PFX par défaut`, form([
    h("p", { class: "muted" }, T`Il sera proposé à chaque export PFX. Il est chiffré ici et ne sera plus affiché : notez-le dans votre gestionnaire de mots de passe.`),
    S.pfxDefault && h("p", { class: "muted" }, T`Les fichiers déjà exportés gardent l'ancien mot de passe.`),
    h("div", { class: "two" }, field(T`Mot de passe`, "password", { type: "password", required: true, minlength: 8, autocomplete: "new-password" }, T`8 caractères au minimum.`),
      field(T`Encore une fois`, "again", { type: "password", required: true, autocomplete: "new-password" })),
    confirmField(),
  ], T`Enregistrer`, async (f) => {
    if (f.get("password") !== f.get("again")) throw new Error(T`Les deux mots de passe sont différents.`);
    await api("POST", "/api/pfx-password", { password: f.get("password"), confirm: f.get("confirm") });
    await refresh(); d.close(); toast(T`Mot de passe PFX par défaut enregistré`);
  }));
}

// ---- Serveurs ----
async function updateAgents(ids) {
  try { await api("POST", "/api/agents/update", { ids }); toast(T`Mise à jour au prochain passage de l'agent (moins d'une minute)`); await refresh(); } catch (x) { toast(x.message); }
}
// Agents d'avant la 1.9.0, ou serveur compilé sans signature : la commande est à lancer sur la machine.
function dlgUpdateByHand(a) {
  const win = a.os === "windows", cmd = shellText(S.agentFiles.files[`${a.os}-${a.arch}`].update);
  openDialog(T`Mettre à jour ${a.name}`, h("div", { class: "stack" },
    h("p", null, T`Cet agent ne sait pas encore se mettre à jour seul. Lancez cette commande sur la machine : elle reste reliée, et ses réglages sont gardés.`),
    h("p", { class: "muted" }, T`Les prochaines mises à jour se feront d'ici, avec un bouton.`),
    h("h3", null, win ? T`À coller dans PowerShell, en administrateur` : T`À coller dans le terminal de la machine`),
    copyBlock(cmd)));
}
function updateNote(a) {
  const u = a.update;
  if (!a.upgrade) return null;
  if (u?.failed) return h("p", { class: "notice" }, T`Mise à jour en version ${u.version} échouée, l'agent ${a.version} reste en service. ${capital(fromServer(u.message))}`);
  if (u) return h("p", { class: "muted" }, a.online ? T`Mise à jour en version ${S.agentFiles.version} en cours…` : T`Mise à jour en version ${S.agentFiles.version} dès que la machine répondra.`);
  return h("p", { class: "muted" }, T`Version ${S.agentFiles.version} de l'agent disponible.`);
}
function updateButton(a) {
  if (!a.upgrade || a.update && !a.update.failed) return null;
  const auto = a.upgrade === "auto";
  return h("button", { class: "btn", onclick: () => auto ? updateAgents([a.id]) : dlgUpdateByHand(a) }, a.update && auto ? T`Réessayer la mise à jour` : T`Mettre à jour`);
}
function addressNote(a) {
  if (!a.newAddresses?.length) return null;
  const ips = a.newAddresses.map((x) => x.ip);
  return h("div", { class: "notice stack" },
    h("p", null, T`Nouvelle adresse depuis le ${fmtTime(a.newAddresses[0].since)} : ${ips.join(", ")}. Si vous n'avez pas changé l'adresse de cette machine, son accès a peut-être été copié : retirez ce serveur, puis remplacez ses certificats.`),
    isAdmin() && h("div", { class: "actions" }, h("button", { class: "btn", onclick: async () => { try { await api("POST", `/api/agents/${a.id}/address`, { ips }); toast(T`Adresse confirmée`); await refresh(); } catch (x) { toast(x.message); } } }, T`C'est normal`)));
}
function suspendedNote(a) {
  return a.suspended && h("p", { class: "notice" }, T`Accès suspendu : l'autorité interne a été remplacée après un vol. Les certificats installés fonctionnent encore, mais ne seront plus renouvelés tant que cette machine n'est pas reliée à nouveau.`);
}
function cloneNotes(a) {
  return (a.clones || []).map((c) => {
    const host = c.host || "?";
    if (c.waiting) return h("p", { class: "muted" }, T`Une machine identique (${host}, ${c.ip}) s'est présentée, sans doute un instantané restauré. Si elle est seule, elle sera admise d'elle-même dans une dizaine de minutes.`);
    return h("div", { class: "notice stack" },
      h("p", null, T`Copie bloquée : ${host} (${c.ip}) utilise l'accès de ce serveur. Elle ne reçoit aucun certificat. Dernier essai le ${fmtTime(c.seen)}.`),
      h("p", null, T`Si vous avez cloné ce serveur, cliquez sur « Ajouter un serveur » et collez la commande sur la copie. Si vous ne connaissez pas cette machine, retirez ce serveur, puis remplacez ses certificats.`),
      isAdmin() && h("div", { class: "actions" }, h("button", { class: "btn", onclick: () => confirmDialog(T`Admettre ${host} comme ${a.name}`, T`À faire si c'est bien la même machine, par exemple avec une nouvelle carte réseau ou restaurée ailleurs. Elle recevra les certificats de ce serveur, et l'autre machine sera bloquée si elle se connecte encore.`, T`Admettre`, async () => { await api("POST", `/api/agents/${a.id}/machine`, { clone: c.id }); toast(T`Machine admise`); await refresh(); }) }, T`C'est la même machine`)));
  });
}
function agentCard(a) {
  const deps = S.deployments.filter((d) => d.agentId === a.id), win = a.os === "windows";
  return h("article", { class: "sheet card" },
    h("div", { class: "who" }, osLogo(win), h("div", null, h("h2", null, a.name),
      h("p", null, T`${win ? "Windows" : "Linux"}, agent ${a.version}, ${plural(deps.length, T`certificat installé`, T`certificats installés`)}`), a.address && h("p", null, a.outside ? T`Adresse ${a.address}, par le port réservé aux agents` : T`Adresse ${a.address}`))),
    h("span", { class: "pill " + (a.online && !a.suspended ? "good" : "bad") }, a.suspended ? T`À relier à nouveau` : a.online ? T`Connecté` : T`Vu le ${fmtTime(a.lastSeen)}`),
    deps.length > 0 && h("ul", { class: "held" }, deps.map((d) => h("li", null, icon(statusIcon[d.status], statusText[d.status][0]),
      h("span", { title: statusText[d.status][1] }, `${S.certs.find((c) => c.id === d.certId)?.name}, ${kinds[d.kind][0]}`)))),
    suspendedNote(a),
    cloneNotes(a),
    addressNote(a),
    updateNote(a),
    a.sites > 0 && h("p", null, h("a", { href: "#discovery" }, plural(a.sites, T`site web peut être géré par Certmanager`, T`sites web peuvent être gérés par Certmanager`))),
    isAdmin() && h("div", { class: "foot" }, a.suspended ? h("button", { class: "btn main", onclick: dlgRelink }, T`Relier à nouveau`) : updateButton(a), moreMenu(h("button", { class: "btn danger", onclick: () => confirmDialog(T`Retirer le serveur`, T`L'accès de ${a.name} sera révoqué et ses déploiements effacés. Les certificats déjà installés restent en place sur la machine.`, T`Retirer`, async () => { await api("DELETE", `/api/agents/${a.id}`); toast(T`Serveur retiré`); await refresh(); }) }, T`Retirer`))));
}
function pageAgents() {
  const rows = [...S.agents].sort((a, b) => a.name.localeCompare(b.name));
  const due = rows.filter((a) => a.upgrade === "auto" && (!a.update || a.update.failed));
  const add = isAdmin() && h("div", { class: "actions" }, due.length > 1 && h("button", { class: "btn", onclick: () => updateAgents(due.map((a) => a.id)) }, T`Mettre à jour ${due.length} agents`),
    h("button", { class: "btn", onclick: dlgAgents }, T`Télécharger l'agent`),
    h("button", { class: "btn main", onclick: dlgEnroll }, icon("plus"), T`Ajouter un serveur`));
  const items = rows.map((a) => [a, agentCard(a)]);
  const none = h("p", { class: "none" }, T`Aucun serveur ne correspond à votre recherche.`);
  const sift = () => {
    const q = agentSearch.trim().toLowerCase();
    for (const [a, el] of items) el.hidden = ![a.name, a.os, a.address, a.version].some((x) => x && String(x).toLowerCase().includes(q));
    none.hidden = items.some(([, el]) => !el.hidden);
  };
  sift();
  return [
    h("div", { class: "head" }, h("div", null, h("h1", null, T`Serveurs`), h("p", null, T`Les machines Windows et Linux où l'agent installe vos certificats.`)), rows.length > 0 && add),
    rows.length === 0
      ? h("div", { class: "sheet empty" }, h("h2", null, T`Aucun serveur relié`), isAdmin() && h("p", null, T`« Ajouter un serveur » donne une commande à coller sur la machine : elle télécharge l'agent, l'installe et relie la machine.`), add)
      : h("div", null,
          rows.length > 1 && searchBox("agent-search", T`Rechercher un serveur`, () => agentSearch, (v) => { agentSearch = v; sift(); }),
          h("div", { class: "cards" }, items.map(([, el]) => el)), none),
  ];
}
const platforms = [["linux-amd64", "Linux", T`Processeur Intel ou AMD, le cas le plus courant`], ["linux-arm64", "Linux ARM", T`Raspberry Pi, serveurs ARM`], ["windows-amd64", "Windows", T`Windows et Windows Server, 64 bits`]];
const choices = (label, name, opts, onchange) => h("fieldset", { class: "choices", "aria-label": label }, opts.map(([v, t], i) =>
  h("label", null, h("input", { type: "radio", name, value: v, checked: i === 0, onchange: () => onchange(v) }), t)));
const agentLink = (f, text, cls = "btn") => h("a", { class: cls, href: f.path, download: f.file }, text);
const githubLink = () => h("a", { class: "btn", href: S.agentFiles.github, target: "_blank", rel: "noreferrer" }, T`Ouvrir la page GitHub`);
const mega = (n) => T`${(n / 1e6).toLocaleString(LOCALE, { maximumFractionDigits: 1 })} Mo`;

function dlgAgents() {
  const A = S.agentFiles;
  const here = platforms.filter(([id]) => A.files[id]);
  openDialog(T`Télécharger l'agent`, h("div", { class: "stack" },
    here.length
      ? h("div", { class: "section" }, h("ul", { class: "list" }, here.map(([id, name, who]) => h("li", null,
          h("div", { class: "grow" }, h("b", null, name), h("p", null, `${who}. ${mega(A.files[id].size)}`),
            h("details", null, h("summary", null, T`Empreinte SHA-256`), h("p", null, A.files[id].sha256))),
          agentLink(A.files[id], T`Télécharger`)))))
      : h("p", null, T`Ce serveur a été compilé sans les agents. Prenez-les sur GitHub.`),
    h("div", { class: "stack section" }, h("h3", null, T`Depuis GitHub`),
      h("p", { class: "muted" }, T`Les archives de la version ${A.version} contiennent aussi l'agent.`), h("div", null, githubLink())),
    h("div", { class: "stack section" }, h("h3", null, T`Que faire du fichier ?`),
      h("p", { class: "muted" }, T`Nouvelle machine : passez par « Ajouter un serveur », qui donne la commande à lancer.`),
      h("p", { class: "muted" }, T`Machine déjà reliée : pour mettre son agent à jour, lancez ceci dans le dossier du fichier. Elle reste reliée.`),
      h("p", null, "Linux"), copyBlock("chmod +x certagent && sudo ./certagent install"),
      h("p", null, T`Windows, dans PowerShell en administrateur`), copyBlock(".\\certagent.exe install"))));
}

// Seul texte français contenu dans une commande ; l'apostrophe est doublée dans PowerShell.
const shellText = (cmd) => cmd?.replace("Fichier incomplet ou modifié : rien n''a été lancé.", () => T`Fichier incomplet ou modifié : rien n'a été lancé.`.replaceAll("'", "''"));

const dlgEnroll = () => dlgCommand("/api/tokens", T`Ajouter un serveur`, T`Le code contenu dans la commande sert une seule fois et expire dans une heure.`);
const dlgRelink = () => dlgCommand("/api/server-ca/relink", T`Relier à nouveau`, T`Lancez cette commande sur chaque machine à relier : la même sert pour toutes, pendant 7 jours. Les réglages, les sites et les certificats installés sont gardés.`);
async function dlgCommand(path, title, intro) {
  let r;
  try { r = await api("POST", path); } catch (x) { toast(x.message); return; }
  const A = S.agentFiles;
  let os = platforms[0][0], where = "inside";
  const ways = [["server", T`Depuis ce serveur`], ["github", T`Depuis GitHub`], ["file", T`J'ai déjà le fichier`]].filter(([w]) => w !== "server" || Object.keys(A.files).length);
  let way = ways[0][0];
  const out = h("div", { class: "stack" });
  const show = () => {
    const win = os.startsWith("windows"), f = A.files[os];
    const cmd = shellText(r[where][os][way]);
    out.replaceChildren(
      h("p", { class: "muted" }, {
        server: T`La machine télécharge l'agent ici, vérifie son empreinte, puis se relie.`,
        github: win ? T`La machine doit avoir accès à Internet.` : T`La machine doit avoir accès à Internet, et le programme unzip.`,
        file: T`Copiez l'agent sur la machine et ouvrez un terminal dans son dossier.`,
      }[way]),
      ...(way === "file" ? [h("div", { class: "actions" }, f && agentLink(f, T`Télécharger l'agent`), githubLink())] : []),
      h("h3", null, win ? T`À coller dans PowerShell, en administrateur` : T`À coller dans le terminal de la machine`),
      ...(cmd ? [copyBlock(cmd)] : [h("p", null, T`Cet agent n'est pas disponible sur ce serveur. Choisissez GitHub.`)]),
      ...(win && way !== "file" ? [h("p", { class: "muted" }, T`Avant Windows Server 2019, la commande curl.exe n'existe pas : choisissez « J'ai déjà le fichier ».`)] : []));
  };
  show();
  openDialog(title, h("div", { class: "stack" },
    h("p", null, intro),
    r.outside
      ? [h("h3", null, T`Où est la machine ?`), choices(T`Où est la machine ?`, "where", [["inside", T`Sur votre réseau`], ["outside", T`Hors de votre réseau`]], (v) => { where = v; show(); })]
      : h("p", { class: "muted" }, T`Machine hors de votre réseau ? Ouvrez d'abord le port des agents dans « Réglages », « Machines extérieures ».`),
    h("h3", null, T`Système de la machine`), choices(T`Système de la machine`, "os", platforms, (v) => { os = v; show(); }),
    h("h3", null, T`Où prendre l'agent`), choices(T`Où prendre l'agent`, "way", ways, (v) => { way = v; show(); }),
    out));
}

// Filtres sous forme de boutons : [clé, texte, nombre].
const chips = (label, id, opts, current, pick) => h("div", { class: "chips", role: "group", "aria-label": label }, opts.map(([k, t, n]) =>
  h("button", { class: "chip", id: `${id}-${k}`, "aria-pressed": String(k === current), onclick: () => { pick(k); render(); } }, t, h("small", null, String(n)))));

// ---- SSL Discovery ----
let foundFilter = "all";
const foundDays = (c) => (new Date(c.notAfter) - new Date(S.now)) / DAY;
const foundFilters = { all: [T`Tous`, () => true], out: [T`Non gérés par Certmanager`, (c) => !c.certId && !c.own],
  soon: [T`Expirés ou à moins de 30 jours`, (c) => foundDays(c) <= 30] };
// Mêmes couleurs que dans « Certificats » : un certificat renouvelé à temps est en ordre, même s'il dure peu.
function foundState(c) {
  const d = foundDays(c), n = Math.floor(d), mine = !c.outdated && S.certs.find((x) => x.id === c.certId);
  const fine = c.own || mine?.renewAt && !mine.lastError, soon = Math.min(30, (new Date(c.notAfter) - new Date(c.notBefore)) / DAY / 2);
  return d <= 0 ? ["bad", T`Expiré`] : [fine ? "good" : d <= 7 ? "bad" : d <= soon ? "soon" : "good", n < 1 ? T`Moins d'un jour` : plural(n, T`jour`, T`jours`)];
}
const foundName = (c) => (c.name === T`Sans nom` ? T`Sans nom` : c.name); // nom donné par le serveur
const foundOrigin = (c) => (c.selfSigned ? T`Autosigné` : c.issuerCn);
const foundManaged = (c) => (c.own ? T`géré automatiquement par Certmanager` : !c.certId ? T`non géré` : c.outdated ? T`ancienne version d'un certificat géré` : T`géré par Certmanager`);
const stores = { My: T`Magasin Windows « Personnel »`, WebHosting: T`Magasin Windows « Hébergement Web »`, "Remote Desktop": T`Magasin Windows « Bureau à distance »` };
const placeText = (p) => (p.kind === "store" ? stores[p.where] || p.where : p.where) + (p.detail ? ` (${p.detail})` : "");

function dlgFound(c) {
  const mine = S.certs.find((x) => x.id === c.certId);
  const d = openDialog(foundName(c), h("div", { class: "stack" },
    c.outdated && h("p", { class: "notice" }, T`Une version plus récente existe dans Certmanager. Vérifiez que le service a bien été rechargé.`),
    h("dl", null,
      h("dt", null, T`Domaines`), h("dd", null, c.domains.join(", ") || T`Aucun`),
      h("dt", null, T`Émis par`), h("dd", null, c.selfSigned ? T`${c.issuerCn} (autosigné)` : c.issuerCn),
      h("dt", null, T`Valable`), h("dd", null, T`du ${fmtDate(c.notBefore)} au ${fmtDate(c.notAfter)}`),
      h("dt", null, T`Gestion`), h("dd", null, capital(foundManaged(c))),
      h("dt", null, T`Empreinte SHA-256`), h("dd", null, c.fingerprint)),
    h("div", { class: "stack section" }, h("h3", null, T`Trouvé à ces emplacements`),
      h("ul", { class: "list" }, c.places.map((p) => h("li", null, h("span", { class: "grow" }, placeText(p)))))),
    mine && h("div", { class: "foot" }, h("button", { class: "btn main", onclick: () => { d.close(); dlgCert(mine.id); } }, T`Ouvrir le certificat`))));
}
function foundRows(list) {
  return [...list].sort((a, b) => foundDays(a) - foundDays(b) || a.name.localeCompare(b.name)).map((c) => {
    const [cls, txt] = foundState(c);
    // Un port ouvert en dit plus qu'un fichier : c'est ce que voient les visiteurs.
    const ps = [...c.places].sort((a, b) => (b.kind === "port") - (a.kind === "port"));
    return h("button", { class: "row", onclick: () => dlgFound(c) },
      h("div", { class: "who" }, tile(stateIcon[cls], cls), h("div", null, h("b", null, foundName(c)), h("small", null, h("span", null, c.own ? capital(foundManaged(c)) : `${foundOrigin(c)}, ${foundManaged(c)}`)))),
      h("div", null, h("span", null, placeText(ps[0])), ps.length > 1 && h("small", null, h("span", null, T`et ${plural(ps.length - 1, T`autre emplacement`, T`autres emplacements`)}`))),
      h("span", { class: "when " + cls }, txt, h("small", null, fmtDate(c.notAfter))));
  });
}

// ---- Gérer un site existant ----
const siteKinds = { nginx: "Nginx", apache: "Apache" };
const siteService = (kind, container) => siteKinds[kind] + (container ? ` (${T`conteneur ${container}`})` : "");
const siteTitle = (x) => x.names[0] || x.cert;
// Même règle que les navigateurs : *.exemple.fr couvre un seul niveau.
const covered = (c, name) => c.domains.some((d) => d === name || d.startsWith("*.") && !name.startsWith("*.") && name.split(".").slice(1).join(".") === d.slice(2));
function siteRow(a, x) {
  const dep = S.deployments.find((d) => d.id === x.deployId), stuck = dep?.status === "failed" && !dep.appliedId;
  const [cls, txt] = dep && !stuck ? statusText[dep.status] : [x.current ? foundState(x.current)[0] : "muted", ""];
  const where = [siteService(x.kind, x.container), ...new Set(x.listen.map((l) => T`port ${l.replace(/^.*:/, "")}`))].join(", ");
  return h("li", null, tile(dep && !stuck ? statusIcon[dep.status] : "network", cls),
    h("div", { class: "grow" }, h("b", null, x.names.join(", ") || x.cert),
      h("p", null, x.current ? `${where}. ${T`Émetteur : ${x.current.selfSigned ? T`Autosigné` : x.current.issuerCn}, expire le ${fmtDate(x.current.notAfter)}`}` : where),
      stuck && h("p", { class: "notice" }, capital(fromServer(dep.message))),
      !dep && x.problem && h("p", { class: "muted" }, T`À gérer à la main : ${fromServer(x.problem)}`)),
    dep && !stuck ? h("span", { class: "pill " + cls }, dep.status === "ok" ? T`Géré par Certmanager` : txt)
      : x.id && isAdmin() && h("button", { class: "btn main", onclick: () => dlgSite(a, x) }, T`Gérer ce site`));
}
function sitesSection(a, src) {
  if (!src.sites?.length && !src.siteNotes?.length) return null;
  return h("div", { class: "sheet sites" }, h("h3", null, T`Sites web`),
    src.sites?.length > 0 && h("ul", { class: "list" }, src.sites.map((x) => siteRow(a, x))),
    src.siteNotes?.map((n) => h("p", { class: "muted" }, fromServer(n))));
}
function dlgSite(a, x) {
  const usable = S.issuers.filter((i) => !i.staging && canSign(i, x.names)), test = S.issuers.filter((i) => i.staging).map((i) => i.name);
  const mine = S.certs.filter((c) => c.current && !c.current.revoked && daysLeft(c) > 0 && !test.includes(c.issuer) && x.names.every((n) => covered(c, n)))
    .sort((p, q) => !!q.renewAt - !!p.renewAt || p.domains.length - q.domains.length);
  const opts = [...mine.map((c) => ["c:" + c.id, T`Déjà dans Certmanager : ${c.name}`]), ...usable.map((i) => ["i:" + i.name, T`Nouveau certificat, demandé à ${i.name}`])];
  const files = [...new Set((x.edits || []).map((e) => e.file))];
  const about = h("div", { class: "stack" },
    h("dl", null, h("dt", null, T`Site`), h("dd", null, x.names.join(", ")),
      h("dt", null, T`Serveur`), h("dd", null, `${a.name}, ${siteService(x.kind, x.container)}`),
      h("dt", null, T`Certificat actuel`), h("dd", null, T`${x.current.issuerCn}, jusqu'au ${fmtDate(x.current.notAfter)}`)),
    x.extra?.length > 0 && h("p", { class: "notice" }, T`Le certificat actuel ne couvre pas ${x.extra.join(", ")}, pourtant dans la configuration. Le nouveau ne le couvrira pas non plus.`));
  const plan = h("div", { class: "stack section" }, h("h3", null, T`Ce qui va changer`),
    files.map((f) => h("div", null, h("p", null, f), h("pre", { class: "diff" }, x.edits.filter((e) => e.file === f).map((e) => [
      h("span", { class: "del" }, `${e.line} - ${e.before}\n`), h("span", { class: "ins" }, `${e.line} + ${e.after}\n`)])))),
    h("p", { class: "muted" }, T`Rien d'autre n'est modifié dans la configuration. L'ancien certificat reste sur la machine.`),
    h("p", { class: "muted" }, T`L'agent teste la configuration, la recharge, puis vérifie que le site répond avec le nouveau certificat. Au moindre problème, il remet tout comme avant et vous prévient.`));
  if (!opts.length) {
    openDialog(T`Gérer ${siteTitle(x)}`, about, h("div", { class: "stack section" }, h("p", null, T`Il manque un certificat pour ce site : ajoutez d'abord une source, ou importez-en un qui couvre ces noms.`),
      h("div", { class: "foot" }, h("button", { class: "btn main", onclick: () => { document.querySelector("dialog").close(); dlgSource(); } }, T`Ajouter une source`))));
    return;
  }
  const d = openDialog(T`Gérer ${siteTitle(x)}`, about, form([select(T`Certificat à installer`, "source", opts), plan], T`Installer et vérifier`, async (f) => {
    const v = f.get("source");
    await api("POST", "/api/sites/manage", { agentId: a.id, siteId: x.id, [v.startsWith("c:") ? "certId" : "issuer"]: v.slice(2) });
    d.close(); location.hash = "#deploiements"; toast(T`Installation dès que le certificat est prêt, en général en quelques minutes`); await refresh();
  }));
}
// Une fois le site géré, l'ancien certificat de Certbot ne sert plus. Sa suppression ne s'annule pas : elle reste à lancer sur la machine.
const lineage = (d) => d.params.old_cert?.match(/^\/etc\/letsencrypt\/live\/([^/]+)\//)?.[1];
function dlgCertbot(d) {
  const name = lineage(d), a = S.agents.find((x) => x.id === d.agentId), info = S.discovery?.agents.find((x) => x.agent === d.agentId);
  const c = info?.certbot?.find((x) => x.name === name);
  openDialog(T`Ancien certificat Certbot`, h("div", { class: "stack" },
    !c ? h("p", null, T`Certbot ne suit plus ${name} sur ${a.name}, selon la dernière analyse. Il n'y a rien à faire.`)
      : c.usedBy.length ? [h("p", null, T`Ne supprimez pas encore ${name} : ces fichiers de ${a.name} s'en servent toujours.`), h("ul", { class: "list" }, c.usedBy.map((u) => h("li", null, u))),
        h("p", { class: "muted" }, T`Relancez l'analyse après les avoir changés.`)]
      : [h("p", null, T`Dans la configuration de ${a.name}, plus rien n'utilise ${name}. Tant qu'il existe, Certbot continue de le renouveler pour rien.`),
        h("p", { class: "notice" }, T`Cette suppression ne s'annule pas, et « Remettre comme avant » ne sera plus possible. Attendez quelques jours, et vérifiez qu'un conteneur Docker ou un autre programme ne s'en sert pas.`),
        h("h3", null, T`À coller dans le terminal de la machine`), copyBlock(`sudo certbot delete --cert-name ${/^[\w.-]+$/.test(name) ? name : `'${name.replaceAll("'", "'\\''")}'`}`),
        h("p", { class: "muted" }, T`Ne désinstallez pas Certbot : la configuration du site peut encore utiliser ses réglages TLS.`)]));
}

function foundSection(title, src, emptyText, action, before) {
  const list = src.certs.filter(foundFilters[foundFilter][1]);
  const when = src.pending ? T`Analyse en cours…` : src.at ? T`Analysé le ${fmtTime(src.at)}` : "";
  return h("section", { class: "found" },
    h("div", { class: "head" }, h("div", null, h("h2", null, title), when && h("p", null, when)), action),
    before,
    h("div", { class: "sheet" }, list.length ? foundRows(list)
      : h("p", { class: "none" }, emptyText || (src.certs.length ? T`Aucun certificat ne correspond à ce filtre.` : src.at ? T`Aucun certificat trouvé.` : T`Le résultat arrive d'ici quelques minutes.`))),
    src.notes?.length > 0 && h("details", { class: "notes" }, h("summary", null, plural(src.notes.length, T`remarque`, T`remarques`)),
      h("ul", null, src.notes.map((n) => h("li", null, fromServer(n))))));
}
function pageDiscovery() {
  const D = S.discovery;
  const head = (...actions) => h("div", { class: "head" }, h("div", null, h("h1", null, "SSL Discovery"),
    h("p", null, T`Tous les certificats présents sur vos serveurs, même ceux que Certmanager ne gère pas.`)), h("div", { class: "actions" }, actions));
  if (!D) return [head(), h("p", { class: "muted" }, T`Chargement…`)];
  const agent = (x) => S.agents.find((a) => a.id === x.agent);
  const agents = D.agents.filter(agent).sort((a, b) => agent(a).name.localeCompare(agent(b).name));
  const all = [...agents, D.network];
  const uniq = [...new Map(all.flatMap((x) => x.certs).map((c) => [c.fingerprint, c])).values()];
  const count = (k) => uniq.filter(foundFilters[k][1]).length;
  const filter = chips(T`Afficher`, "found", Object.entries(foundFilters).map(([k, [t]]) => [k, t, count(k)]), foundFilter, (k) => { foundFilter = k; });
  const busy = all.some((x) => x.pending);
  return [
    head(isAdmin() && h("button", { class: "btn", onclick: dlgNetwork }, D.scan ? T`Régler l'analyse du réseau` : T`Analyser le réseau`),
      canOperate() && h("button", { class: "btn main", disabled: busy || !D.scan && !agents.some((x) => x.supported), onclick: async () => {
        try { await api("POST", "/api/discovery/run"); toast(T`Analyse demandée, résultat d'ici quelques minutes`); await refresh(); } catch (x) { toast(x.message); }
      } }, busy ? T`Analyse en cours…` : T`Tout analyser`)),
    uniq.length > 0 && h("div", { class: "tools" }, filter),
    !agents.length && !D.scan && h("div", { class: "sheet empty" }, h("h2", null, T`Rien à analyser pour l'instant`),
      isAdmin() && h("p", null, T`Reliez une machine dans « Serveurs » : l'agent y cherche les certificats. Pour les machines sans agent, utilisez « Analyser le réseau ».`)),
    agents.map((x) => {
      const a = agent(x);
      const old = !x.supported && T`L'agent ${a.version} ne sait pas encore analyser cette machine. Mettez-le à jour en version 1.2.0 ou plus récente.`;
      return foundSection(a.name, x, old || (!x.at && !a.online && T`Cette machine n'est pas connectée.`), null, sitesSection(a, x));
    }),
    D.scan && foundSection(T`Réseau`, D.network),
  ];
}
function dlgNetwork() {
  const n = S.discovery.scan;
  const d = openDialog(T`Analyser le réseau`, form([
    h("p", { class: "muted" }, T`Pour les machines sans agent. Ce serveur se connecte à chaque adresse et lit le certificat présenté, sans rien modifier. L'analyse est refaite chaque jour.`),
    area(T`Adresses`, "targets", { value: n ? n.targets.join("\n") : "", placeholder: T`192.168.1.0/24\nwww.exemple.fr\n192.168.1.10:8443` }, T`Une par ligne : nom, adresse IP ou plage. N'indiquez que des machines qui vous appartiennent. Videz ce champ pour arrêter l'analyse.`),
    field(T`Ports`, "ports", { value: n ? n.ports.join(", ") : "443, 8443, 636, 3389" }, T`10 au plus. Un port écrit après une adresse remplace cette liste.`),
  ], T`Enregistrer et analyser`, async (f) => {
    await api("POST", "/api/discovery/network", { targets: f.get("targets"), ports: f.get("ports") });
    await refresh(); d.close(); toast(f.get("targets").trim() ? T`Analyse du réseau lancée` : T`Analyse du réseau arrêtée`);
  }));
}

// ---- Déploiements ----
const kinds = {
  nginx: ["Nginx", "file"], apache: ["Apache", "file"], haproxy: ["HAProxy", "file"], files: [T`Fichiers (Tomcat, autre service)`, "file"],
  iis: ["IIS", "win"], rdp: [T`Bureau à distance (RDP)`, "win"], winstore: [T`Magasin de certificats Windows`, "win"],
};
const statusIcon = { pending: "clock", ok: "check", failed: "alert" };
const statusText = { pending: ["soon", T`En attente`], ok: ["good", T`Installé`], failed: ["bad", T`Échec`] };

function deployItem(d, withCert = true) {
  const a = S.agents.find((x) => x.id === d.agentId), c = S.certs.find((x) => x.id === d.certId);
  const [cls, txt] = statusText[d.status];
  const p = d.params, where = p.site || p.site_name ? T`site ${p.site || p.site_name}` : p.cert_path || p.combined_path || p.p12_path || "";
  return h("li", null,
    withCert && tile(statusIcon[d.status], cls),
    h("div", { class: "grow" }, h("div", { class: "route" }, withCert && [h("b", null, c?.name), icon("arrow")], h("b", null, a?.name)),
      h("p", null, [p.container ? siteService(d.kind, p.container) : kinds[d.kind][0], where].filter(Boolean).join(", ")),
      d.message && h("p", { class: d.status === "failed" ? "notice" : "" }, capital(fromServer(d.message)))),
    h("span", { class: "pill " + cls }, txt),
    canOperate() && h("div", { class: "actions" },
      withCert && lineage(d) && d.appliedId && !d.oldGone && !p.undo && isAdmin() && h("button", { class: "btn", type: "button", onclick: async () => {
        try { S = await api("GET", "/api/state?discovery"); dlgCertbot(d); } catch (x) { toast(x.message); }
      } }, T`Ancien certificat Certbot`),
      withCert && p.site_id && d.appliedId && !d.oldGone && !p.undo && isAdmin() && h("button", { class: "btn", type: "button", onclick: () => confirmDialog(T`Remettre comme avant`, T`Le site ${p.site_name} reprendra son ancien certificat, et Certmanager ne le gérera plus. Vérifiez que l'ancien certificat est encore renouvelé.`, T`Remettre comme avant`, async () => { await api("POST", `/api/deployments/${d.id}/undo`); toast(T`Retour en arrière au prochain passage de l'agent (moins d'une minute)`); await refresh(); }) }, T`Remettre comme avant`),
      !p.undo && (!p.site_id || d.appliedId || isAdmin()) && h("button", { class: "btn", type: "button", onclick: async () => { try { await api("POST", `/api/deployments/${d.id}/redeploy`); toast(T`Réinstallation au prochain passage de l'agent`); await refresh(); } catch (x) { toast(x.message); } } }, T`Réinstaller`),
      withCert && moreMenu(h("button", { class: "btn danger", type: "button", onclick: () => confirmDialog(T`Retirer le déploiement`, T`L'agent n'installera plus les prochaines versions. Le certificat en place n'est pas supprimé.`, T`Retirer`, async () => { await api("DELETE", `/api/deployments/${d.id}`); toast(T`Déploiement retiré`); await refresh(); }) }, T`Retirer`))));
}
function pageDeploy() {
  const order = { failed: 0, pending: 1, ok: 2 };
  const rows = [...S.deployments].sort((a, b) => order[a.status] - order[b.status] || a.id.localeCompare(b.id));
  const ready = S.agents.length && S.certs.some((c) => c.current && !c.current.revoked);
  const add = canOperate() && h("button", { class: "btn main", disabled: !ready, onclick: () => dlgDeploy() }, icon("plus"), T`Installer un certificat`);
  const items = rows.map((d) => {
    const a = S.agents.find((x) => x.id === d.agentId), c = S.certs.find((x) => x.id === d.certId), p = d.params || {};
    const key = [c?.name, a?.name, kinds[d.kind] && kinds[d.kind][0], p.site, p.site_name, p.cert_path, p.combined_path, p.p12_path, d.message].filter(Boolean).join(" ").toLowerCase();
    return [key, deployItem(d)];
  });
  const none = h("li", { class: "none" }, T`Aucun déploiement ne correspond à votre recherche.`);
  const sift = () => {
    const q = deploySearch.trim().toLowerCase();
    for (const [key, el] of items) el.hidden = !key.includes(q);
    none.hidden = items.some(([, el]) => !el.hidden);
  };
  sift();
  return [
    h("div", { class: "head" }, h("div", null, h("h1", null, T`Déploiements`), h("p", null, T`Quel certificat va sur quel serveur. Chaque nouvelle version est installée automatiquement.`)), rows.length > 0 && add),
    rows.length > 1 && searchBox("deploy-search", T`Rechercher un déploiement`, () => deploySearch, (v) => { deploySearch = v; sift(); }),
    h("div", { class: "sheet" }, rows.length === 0
      ? h("div", { class: "empty" }, h("h2", null, T`Rien n'est encore installé`), h("p", null, ready ? T`Choisissez un certificat et un serveur : l'agent s'occupe du reste.` : T`Il faut d'abord un certificat et un serveur relié.`), add)
      : h("ul", { class: "list" }, items.map(([, el]) => el), none)),
  ];
}

function dlgDeploy(certId) {
  const certs = S.certs.filter((c) => c.current && !c.current.revoked).sort((a, b) => a.name.localeCompare(b.name));
  if (!S.agents.length) { toast(T`Ajoutez d'abord un serveur`); location.hash = "#serveurs"; return; }
  const selAgent = select(T`Serveur`, "agentId", S.agents.map((a) => [a.id, a.name]), { onchange: () => sync(true) });
  const selKind = select(T`Service`, "kind", [], { onchange: () => sync(false) });
  const box = h("div", { class: "stack" });
  const agent = () => S.agents.find((a) => a.id === selAgent.lastChild.value);
  function sync(kindsToo) {
    const win = agent().os === "windows", ks = selKind.lastChild;
    if (kindsToo) ks.replaceChildren(...Object.entries(kinds).filter(([, v]) => v[1] === "file" || win).sort((a, b) => (win ? (b[1][1] === "win") - (a[1][1] === "win") : 0)).map(([k, v]) => h("option", { value: k }, v[0])));
    const k = ks.value, hooks = agent().hooks || [];
    const hook = select(T`Action après l'installation`, "hook", [["", k === "files" || k === "winstore" || win ? T`Aucune` : T`Rechargement habituel du service`], ...hooks.map((x) => [x, x])]);
    const verify = field(T`Contrôle (facultatif)`, "verify", { placeholder: "127.0.0.1:443" }, T`L'agent s'y connecte pour vérifier le certificat servi. En cas d'écart, il revient à l'ancien (sauf RDP et magasin Windows).`);
    const base = { nginx: "/etc/nginx/ssl/site", apache: "/etc/ssl/site" }[k] || "";
    const ex = (e) => ({ value: base && !win ? base + e : "", placeholder: win ? "C:\\ProgramData\\CertAgent\\certs\\site" + e : "/etc/ssl/site" + e });
    const files = {
      haproxy: () => [field(T`Fichier combiné (certificat, chaîne et clé)`, "combined_path", { value: win ? "" : "/etc/haproxy/certs/site.pem" })],
      files: () => [h("div", { class: "two" }, field(T`Certificat et chaîne`, "cert_path", ex(".crt")), field(T`Clé privée`, "key_path", ex(".key")),
        field(T`Chaîne seule`, "chain_path"), field(T`Fichier combiné`, "combined_path"), field(T`Fichier PKCS#12 (Java, Tomcat)`, "p12_path", {}, T`Son mot de passe est dans agent.json, sur le serveur.`))],
    };
    if (k === "iis") box.replaceChildren(h("div", { class: "two" }, field(T`Site IIS`, "site", { required: true, value: "Default Web Site" }), field(T`Port`, "port", { type: "number", min: 1, max: 65535, value: "443" }), field(T`Nom d'hôte (SNI, facultatif)`, "host")), verify);
    else if (k === "rdp") box.replaceChildren(h("p", { class: "muted" }, T`Aucun réglage : l'agent change le certificat du Bureau à distance.`));
    else if (k === "winstore") box.replaceChildren(hook, verify);
    else {
      const paths = files[k] ? files[k]() : [h("div", { class: "two" }, field(T`Certificat et chaîne`, "cert_path", ex(".crt")), field(T`Clé privée`, "key_path", ex(".key")))];
      const owner = win || !isAdmin() ? [] : [h("div", { class: "two" }, field(T`Propriétaire (facultatif)`, "owner"), field(T`Groupe (facultatif)`, "group", {}, T`Ce groupe pourra lire la clé.`))];
      box.replaceChildren(...paths, ...owner, hook, verify);
    }
  }
  const warn = warning();
  const again = (f) => h("button", { class: "btn", type: "button", onclick: () => { warn.reset(); f.requestSubmit(); } }, T`Vérifier de nouveau`);
  const d = openDialog(T`Installer un certificat`, form([
    h("div", { class: "two" }, select(T`Certificat`, "certId", certs.map((c) => [c.id, c.name])), selAgent), selKind, box, warn,
  ], T`Installer`, async (f, el) => {
    const params = {};
    for (const [k, v] of f) if (!["certId", "agentId", "kind"].includes(k) && v) params[k] = v;
    const r = await api("POST", "/api/deployments", { certId: f.get("certId"), agentId: f.get("agentId"), kind: f.get("kind"), params, force: !!warn.force });
    if (r.problems) {
      warn.show(el, T`Installer quand même`, h("h3", null, T`Cette machine n'est pas prête`),
        r.problems.map((p) => h("div", { class: "stack" }, h("p", { class: "notice" }, capital(fromServer(p.text)) + "."),
          p.command && [h("p", null, agent().os === "windows" ? T`À coller dans PowerShell, en administrateur` : T`À coller dans le terminal de la machine`), copyBlock(p.command)])),
        h("p", { class: "muted" }, T`Une fois fait, attendez une minute, le temps que l'agent l'annonce.`), h("div", { class: "actions" }, again(el)));
      return;
    }
    d.close(); location.hash = "#deploiements"; toast(T`Installation au prochain passage de l'agent (moins d'une minute)`); await refresh();
  }));
  if (certId) d.querySelector("[name=certId]").value = certId;
  sync(true);
}

// ---- Sources ACME ----
// Où créer la clé chez chaque fournisseur DNS, et avec quels droits.
const DNS = {
  cloudflare: ["Cloudflare", "https://dash.cloudflare.com/profile/api-tokens", T`Créez un jeton API avec le modèle « Edit zone DNS ». N'utilisez pas la clé API globale.`],
  ovh: ["OVHcloud", "https://api.eu.ovhcloud.com/createToken/?GET=/domain/zone&POST=/domain/zone/*&DELETE=/domain/zone/*", T`Le lien ouvre une page OVHcloud où les droits sont déjà remplis. Choisissez la validité « Unlimited », puis collez ici les trois clés. Comptes européens seulement.`],
  gandi: ["Gandi", "https://admin.gandi.net/", T`Dans « Organisations », ouvrez la vôtre, puis l'onglet « Partage » : créez un jeton d'accès personnel qui peut modifier le DNS de vos domaines. Il expire au bout d'un an au plus : changez-le ici avant.`],
  ionos: ["IONOS", "https://developer.hosting.ionos.com/", T`Créez une clé API. Collez ses deux parties avec un point entre les deux : préfixe.secret.`],
};
const secretField = (label, name) => field(label, name, { type: "password", required: true, autocomplete: "new-password" });
const keyFields = (p) => [
  h("p", { class: "muted keyhelp" }, DNS[p][2], " ", h("a", { href: DNS[p][1], target: "_blank", rel: "noreferrer" }, T`Ouvrir la page de ${DNS[p][0]}`), ". ", T`La clé est chiffrée ici et ne sera plus affichée.`),
  p === "ovh" ? [secretField("Application Key", "appKey"), secretField("Application Secret", "appSecret"), secretField("Consumer Key", "consumerKey")]
    : secretField(p === "ionos" ? T`Clé API ${DNS[p][0]}` : T`Jeton API ${DNS[p][0]}`, "token"),
].flat();
const keyValues = (f) => Object.fromEntries(["token", "appKey", "appSecret", "consumerKey"].map((k) => [k, f.get(k) || ""]));
const zonesText = (z) => !z?.length ? T`Clé acceptée, mais aucun domaine n'est listé. Demandez un certificat pour vérifier.`
  : z.length > 4 ? T`Clé acceptée pour ${z.slice(0, 4).join(", ")} et ${z.length - 4} de plus` : T`Clé acceptée pour ${z.join(", ")}`;
function dlgSource() {
  const keys = h("div", { class: "stack" }), other = h("div", { class: "stack" }), le = h("div", { class: "stack" });
  const provider = select(T`Où se règle le DNS de vos domaines ?`, "provider", Object.entries(DNS).map(([k, [name]]) => [k, name]), { onchange: () => { keys.replaceChildren(...keyFields(value(provider))); rename(); } });
  const authority = select(T`Autorité qui délivre les certificats`, "authority", [["", T`Let's Encrypt (gratuit)`], ["other", T`Une autre, avec son adresse (ZeroSSL, DigiCert…)`]], { onchange: () => sync() });
  const name = field(T`Nom de la source`, "name", { required: true, maxlength: 100 });
  const value = (label) => label.querySelector("select").value;
  let auto = "";
  const rename = () => { // suit les choix, tant que la personne n'a pas écrit le sien
    const box = name.querySelector("input");
    if (box.value !== auto) return;
    let host = "";
    try { host = new URL(other.querySelector("input").value).host; } catch { /* pas encore d'adresse */ }
    box.value = auto = `${value(authority) ? host || T`Autre autorité` : "Let's Encrypt"} (${DNS[value(provider)][0]})`;
  };
  const sync = () => {
    const custom = !!value(authority);
    other.replaceChildren(...(custom ? [
      field(T`Adresse ACME de l'autorité`, "directory", { type: "url", required: true, placeholder: "https://acme.zerossl.com/v2/DV90", oninput: rename }, T`Votre autorité la donne avec les codes EAB. Pour une autorité de votre réseau, passez par server.json.`),
      h("div", { class: "two" }, field(T`Identifiant EAB (KID)`, "eabKid"), secretField(T`Clé EAB (HMAC)`, "eabHmac")),
      h("p", { class: "muted" }, T`Laissez ces deux cases vides si votre autorité ne donne pas de codes EAB.`)] : []));
    if (custom) other.querySelector("[name=eabHmac]").required = false;
    le.replaceChildren(...(custom ? [h("p", { class: "muted" }, T`En ajoutant cette source, vous acceptez les conditions d'utilisation de cette autorité, qui peut facturer ses certificats.`)] : [
      h("label", { class: "check" }, h("input", { type: "checkbox", name: "staging" }), T`Mode essai : certificats non reconnus par les navigateurs`),
      h("p", { class: "muted" }, T`En ajoutant cette source, vous acceptez les conditions d'utilisation de Let's Encrypt.`)]));
    rename();
  };
  keys.replaceChildren(...keyFields("cloudflare"));
  sync();
  const d = openDialog(T`Ajouter une source`, form([provider, keys, authority, other,
    h("div", { class: "two" }, field(T`Votre e-mail`, "email", { type: "email", required: true }, T`Transmis à l'autorité pour votre compte.`), name), le,
  ], T`Vérifier et ajouter`, async (f) => {
    const r = await api("POST", "/api/sources", { name: f.get("name"), email: f.get("email"), provider: f.get("provider"), ...keyValues(f), staging: f.has("staging"),
      directory: f.get("directory") || "", eabKid: f.get("eabKid") || "", eabHmac: f.get("eabHmac") || "" });
    await refresh(); d.close(); toast(zonesText(r.zones));
  }));
}

// ---- Autorité interne, pour les certificats des noms internes ----
// Une autorité interne ne signe que certains domaines : inutile de la proposer pour les autres noms.
const canSign = (i, names) => !i.ca?.domains?.length || names.every((n) => /^[\d.]+$|:/.test(n) || i.ca.domains.some((d) => ("." + n.replace(/^\*\./, "")).endsWith("." + d)));
const daysUntil = (end) => Math.max(0, Math.floor((new Date(end) - new Date(S.now)) / DAY));
// Un certificat ne dépasse jamais la fin de son autorité : left donne les jours qu'il lui reste.
function shortNote(left) {
  const note = h("p", { class: "notice", role: "status", hidden: true });
  note.check = (days) => {
    note.hidden = !(left() > 0 && days > left());
    note.textContent = note.hidden ? "" : T`L'autorité finit avant : ces certificats dureront au plus ${plural(left(), T`jour`, T`jours`)}.`;
  };
  return note;
}
const certDaysField = (days, note) => field(T`Durée des certificats, en jours`, "days", { type: "number", min: 1, max: 36500, required: true, value: String(days), oninput: (e) => note.check(e.target.value) },
  T`90 convient si un agent les installe, 365 si vous le faites à la main. Au-delà de 825 jours, Safari et les appareils Apple les refusent.`);
function dlgCertDays({ name, ca }) {
  const note = shortNote(() => daysUntil(ca.until));
  note.check(ca.days);
  const d = openDialog(T`Durée des certificats`, form([
    h("p", { class: "muted" }, T`Ce choix vaut pour les prochains certificats de ${name}. Pour ceux déjà signés, renouvelez-les. Rien ne change sur vos postes.`),
    certDaysField(ca.days, note), note,
  ], T`Enregistrer`, async (f) => {
    await api("POST", "/api/sources/authority/days", { name, days: Number(f.get("days")) });
    await refresh(); d.close(); toast(T`Durée enregistrée`);
  }));
}
function dlgNewAuthority() {
  const warn = warning();
  let years = 10;
  const note = shortNote(() => daysUntil(new Date(S.now).setFullYear(new Date(S.now).getFullYear() + years)));
  const d = openDialog(T`Créer une autorité interne`, form([
    h("p", { class: "muted" }, T`Certmanager signera lui-même les certificats de vos noms internes. Vos postes les accepteront une fois le certificat de l'autorité installé dessus. Elle n'a aucun lien avec vos agents.`),
    area(T`Domaines internes`, "domains", { required: true, placeholder: "exemple.lan\nexemple.local" }, T`Un par ligne, sous-domaines compris. Elle ne pourra rien signer d'autre, sauf des adresses IP privées : si sa clé est volée, le reste d'Internet n'est pas concerné. Cette liste ne se change plus ensuite.`),
    field(T`Nom de l'autorité`, "name", { required: true, maxlength: 50, value: T`Autorité interne` }, T`Il sera visible sur vos postes.`),
    h("div", { class: "two" }, field(T`Durée de l'autorité, en années`, "years", { type: "number", min: 1, max: 100, required: true, value: String(years), oninput: (e) => { years = Number(e.target.value); note.check(e.target.form.days.value); } }, T`De 1 à 100. À la fin, il faudra installer la suivante sur tous vos postes.`),
      certDaysField(90, note)), note, warn,
  ], T`Créer l'autorité`, async (f, el) => {
    const name = f.get("name").trim();
    if (!warn.force) { // une faute de frappe obligerait à tout refaire, jusque sur les postes
      warn.show(el, T`Créer pour ces domaines`, h("p", { class: "notice" }, T`Relisez les domaines, ils ne changeront plus :`, " ", h("b", null, splitDomains(f).join(", "))));
      return;
    }
    await api("POST", "/api/sources/authority", { name, domains: splitDomains(f), years: Number(f.get("years")), days: Number(f.get("days")) });
    await refresh(); d.close(); toast(T`Autorité créée`);
    dlgAuthority(S.issuers.find((i) => i.name === name));
  }));
}
function dlgAuthority({ name, ca }) {
  const left = daysUntil(ca.until);
  const file = name.normalize("NFD").replace(/\p{M}/gu, "").replace(/[^a-zA-Z0-9]+/g, " ").trim().replace(/ +/g, "-").toLowerCase().replace(/^$/, "autorite") + ".crt";
  openDialog(name, h("div", { class: "stack" }, h("div", { class: "stack" },
    h("p", null, T`Installez ce certificat une seule fois sur chaque poste. Il n'est pas secret : la clé de l'autorité, elle, reste chiffrée sur ce serveur.`),
    h("div", { class: "actions" }, h("button", { class: "btn main", onclick: () => download(file, ca.pem) }, T`Télécharger le certificat`)),
    h("dl", null,
      h("dt", null, T`Nom sur les postes`), h("dd", null, ca.cn),
      h("dt", null, T`Domaines`), h("dd", null, ca.domains?.length ? ca.domains.join(", ") : T`Sans limite`),
      h("dt", null, T`Valable`), h("dd", null, T`jusqu'au ${fmtDate(ca.until)}`),
      h("dt", null, T`Certificats signés`), h("dd", null, ca.days > left ? T`${plural(left, T`jour`, T`jours`)} au plus, jusqu'à la fin de l'autorité` : plural(ca.days, T`jour`, T`jours`)),
      h("dt", null, T`Empreinte SHA-256`), h("dd", null, ca.fingerprint),
      h("dt", null, T`Empreinte Windows`), h("dd", null, ca.thumbprint))),
    h("div", { class: "stack section" }, h("h3", null, T`L'installer sur vos postes`),
      h("details", { open: true }, h("summary", null, T`Windows, tout le domaine (GPO)`), h("div", { class: "stack" },
        h("p", null, T`Dans l'éditeur de stratégie de groupe : Configuration ordinateur, Stratégies, Paramètres Windows, Paramètres de sécurité, Stratégies de clé publique, Autorités de certification racines de confiance. Clic droit, « Importer », puis choisissez le fichier.`),
        h("p", null, T`Les postes la reçoivent à leur prochaine actualisation. Pour ne pas attendre :`), copyBlock("gpupdate /force"))),
      h("details", null, h("summary", null, T`Windows, un seul poste`), h("div", { class: "stack" },
        h("p", null, T`Dans PowerShell en administrateur, dans le dossier du fichier :`), copyBlock(`certutil -addstore -f Root ${file}`))),
      h("details", null, h("summary", null, "Linux"), h("div", { class: "stack" },
        h("p", null, "Debian, Ubuntu"), copyBlock(`sudo cp ${file} /usr/local/share/ca-certificates/ && sudo update-ca-certificates`),
        h("p", null, "Red Hat, Rocky, Fedora"), copyBlock(`sudo cp ${file} /etc/pki/ca-trust/source/anchors/ && sudo update-ca-trust`),
        h("p", null, T`Firefox et Chrome ont leur propre liste sous Linux : importez-y aussi le fichier, dans les réglages des certificats.`))))));
}
function dlgRenameSource(name) {
  const d = openDialog(T`Renommer la source`, form(
    field(T`Nom de la source`, "name", { required: true, maxlength: 100, value: name }, T`Ses certificats suivent le nouveau nom. Rien n'est redemandé et les clés ne changent pas.`),
    T`Renommer`, async (f) => {
      await api("POST", "/api/sources/rename", { name, newName: f.get("name") });
      await refresh(); d.close(); toast(T`Source renommée`);
    }));
}
function dlgKeys({ name, provider }) {
  const d = openDialog(T`Changer la clé de ${name}`, form(keyFields(provider), T`Vérifier et remplacer`, async (f) => {
    const r = await api("POST", "/api/sources/keys", { name, ...keyValues(f) });
    await refresh(); d.close(); toast(zonesText(r.zones));
  }));
}

// ---- E-mail et annuaire ----
const caField = (v) => h("details", { open: !!v }, h("summary", null, T`Autorité interne (facultatif)`),
  area(T`Certificat de l'autorité`, "ca", { value: v || "", placeholder: "-----BEGIN CERTIFICATE-----" }, T`À coller si le certificat de ce serveur vient d'une autorité interne, par exemple AD CS.`));
// Change le port habituel avec le chiffrement, sauf si un autre port a été saisi.
function linkPort(sec, port, ports) {
  const s = sec.querySelector("select"), p = port.querySelector("input");
  s.addEventListener("change", () => { if (Object.values(ports).includes(Number(p.value))) p.value = ports[s.value]; });
}

function dlgMail() {
  const m = S.mail || { port: 587, security: "starttls" };
  const sec = select(T`Chiffrement`, "security", [["starttls", T`STARTTLS (port 587)`], ["tls", T`TLS direct (port 465)`], ["none", T`Aucun (relais interne, port 25)`]]);
  sec.querySelector("select").value = m.security === "auto" ? "starttls" : m.security;
  const port = field(T`Port`, "port", { type: "number", min: 1, max: 65535, required: true, value: String(m.port) });
  linkPort(sec, port, { starttls: 587, tls: 465, none: 25 });
  const d = openDialog(T`Notifications par e-mail`, form([
    field(T`Serveur SMTP`, "host", { required: true, value: m.host || "", placeholder: T`smtp.exemple.fr` }),
    h("div", { class: "two" }, sec, port),
    h("div", { class: "two" }, field(T`Identifiant`, "user", { value: m.user || "" }, T`Vide si le serveur n'en demande pas.`),
      field(T`Mot de passe`, "password", { type: "password", autocomplete: "new-password" }, m.hasPassword ? T`Laissez vide pour garder l'actuel.` : T`Il est chiffré ici et ne sera plus affiché.`)),
    h("div", { class: "two" }, field(T`Nom de l'expéditeur`, "fromName", { value: m.fromName || "", maxlength: 100, placeholder: T`Certmanager EXEMPLE.FR` }, T`Affiché à la place de l'adresse, pour tous les e-mails.`),
      field(T`Adresse de l'expéditeur`, "from", { required: true, value: m.from || "", placeholder: T`certificats@exemple.fr` })),
    field(T`Destinataires`, "to", { required: true, value: m.to || "" }, T`Séparez plusieurs adresses par des virgules.`),
    caField(m.ca),
  ], T`Envoyer un test et enregistrer`, async (f) => {
    await api("POST", "/api/mail", { host: f.get("host"), port: Number(f.get("port")), security: f.get("security"), user: f.get("user"), password: f.get("password"),
      from: f.get("from"), fromName: f.get("fromName"), to: f.get("to"), ca: f.get("ca") });
    await refresh(); d.close(); toast(T`Réglages enregistrés, un e-mail de test est parti`);
  }));
}

const notifyTopics = [
  [T`Certificats`, [["renew", T`Un renouvellement échoue`], ["install", T`Une installation échoue sur un serveur`], ["expiry", T`Un certificat géré va expirer`], ["found", T`Un certificat non géré, trouvé par SSL Discovery, va expirer`]]],
  [T`Serveurs`, [["offline", T`Un serveur ne répond plus depuis une heure`], ["address", T`Un serveur se connecte depuis une nouvelle adresse`], ["clone", T`Une autre machine utilise l'accès d'un serveur`]]],
  ["Certmanager", [["backup", T`La sauvegarde automatique échoue`], ["update", T`Une mise à jour échoue`], ["system", T`Un autre problème : autorité interne, SIEM, port des machines extérieures`]]],
  [T`Quand tout va bien`, [["renewed", T`Un certificat est renouvelé`], ["installed", T`Un certificat est installé sur un serveur`], ["updated", T`Certmanager est mis à jour`]]],
];
function dlgNotify() {
  const d = openDialog(T`Choisir les notifications`, form([
    h("p", { class: "muted" }, T`Cochez ce qui doit vous être envoyé. Tout reste noté dans le Journal.`),
    notifyTopics.map(([title, list]) => h("div", { class: "stack section" }, h("h3", null, title),
      list.map(([k, t]) => h("div", { class: "topic" }, h("label", { class: "check" }, h("input", { type: "checkbox", name: k, checked: S.notify[k] }), t),
        S.mailTexts && h("button", { class: "btn plain", type: "button", "aria-label": T`Modèle : ${t}`, onclick: () => dlgMailTexts(k) }, T`Modèle`))))),
    h("div", { class: "section" }, field(T`Rappels avant l'expiration, en jours`, "days", { required: true, value: S.alertDays.join(", ") }, T`Un envoi à chaque rappel. Pour en recevoir moins, gardez par exemple 14, 3.`)),
  ], T`Enregistrer`, async (f) => {
    const days = f.get("days").split(/[\s,;]+/).filter(Boolean).map(Number);
    if (days.some((x) => !Number.isInteger(x))) throw new Error(T`Écrivez les rappels en jours, par exemple 30, 14, 7.`);
    await api("POST", "/api/notify", { topics: Object.fromEntries(Object.keys(S.notify).map((k) => [k, f.has(k)])), days });
    await refresh(); d.close(); toast(T`Choix enregistré`);
  }));
}

const mailMarks = {
  message: T`ce qui s'est passé`, lien: T`adresse de Certmanager`, date: T`date et heure d'envoi`, certificat: T`nom du certificat`, serveur: T`nom du serveur`,
  raison: T`cause de l'échec`, essai: T`prochain essai`, expiration: T`date d'expiration`, jours: T`jours restants`, adresse: T`adresse IP`,
  ancienne_adresse: T`adresse précédente`, machine: T`machine bloquée`, version: T`version concernée`,
};
function dlgMailTexts(kind) {
  const all = S.mailTexts, edited = {};
  const which = h("label", null, T`Notification`, h("select", { name: "kind", onchange: (e) => { kind = e.target.value; show(); } },
    [...notifyTopics, [T`Réglages`, [["test", T`E-mail de test`]]]].map(([title, list]) => h("optgroup", { label: title }, list.map(([k, t]) => h("option", { value: k }, t))))));
  const subject = field(T`Objet`, "subject", { required: true, maxlength: 200, oninput: () => keep() });
  const body = area(T`Texte`, "body", { required: true, maxlength: 5000, rows: 7, spellcheck: "true", oninput: () => keep() });
  const [si, bi] = [subject.querySelector("input"), body.querySelector("textarea")];
  let last = bi;
  for (const i of [si, bi]) i.addEventListener("focus", () => { last = i; });
  const off = h("p", { class: "muted" }), marks = h("div", { class: "chips" }), seen = h("pre", null), sent = h("p", { role: "status" });
  const fill = (text) => {
    const x = all[kind], v = { ...x.values, message: T`Exemple :` + " " + x.sample, lien: location.origin, date: new Date().toLocaleString("fr-FR", { dateStyle: "short", timeStyle: "short" }).replace(" ", " à ") };
    return text.replace(/\{(\w+)\}/g, (m, k) => v[k] ?? m);
  };
  const preview = () => { seen.replaceChildren(h("b", null, fill(si.value)), "\n\n" + fill(bi.value)); };
  const keep = () => { edited[kind] = { subject: si.value, body: bi.value }; preview(); };
  const put = ({ subject, body }) => { si.value = subject; bi.value = body; };
  const show = () => {
    put(edited[kind] || all[kind]);
    off.hidden = S.notify[kind] !== false;
    sent.textContent = "";
    marks.replaceChildren(...["message", ...all[kind].marks, "lien", "date"].map((k) => h("button", { class: "chip", type: "button", onclick: () => {
      last.setRangeText(`{${k}}`, last.selectionStart, last.selectionEnd, "end"); last.focus(); keep();
    } }, `{${k}}`, h("small", null, mailMarks[k]))));
    preview();
  };
  off.textContent = T`Cette notification est décochée : elle n'est pas envoyée pour le moment.`;
  const sample = h("button", { class: "btn", type: "button", onclick: async () => {
    sample.disabled = true; sent.textContent = "";
    try { await api("POST", "/api/mail/texts", { texts: { [kind]: { subject: si.value, body: bi.value } }, sample: kind }); sent.textContent = T`Exemple envoyé à ${S.mail.to}. Rien n'est encore enregistré.`; }
    catch (x) { sent.textContent = x.message; }
    sample.disabled = false;
  } }, T`Recevoir un exemple`);
  const el = form([
    which, off, subject, body,
    h("div", { class: "stack", role: "group", "aria-label": T`Repères` }, marks,
      h("small", null, T`Cliquez sur un repère pour l'ajouter. S'il n'a pas de valeur pour une alerte, le texte d'origine est envoyé à la place.`)),
    h("div", { class: "stack section" }, h("h3", null, T`Aperçu`), seen),
    h("div", { class: "actions" }, sample, h("button", { class: "btn", type: "button", onclick: () => { put(all[kind].default); keep(); } }, T`Remettre le texte d'origine`)),
    sent,
  ], T`Enregistrer`, async () => {
    await api("POST", "/api/mail/texts", { texts: edited });
    await refresh(); d.close(); toast(T`Modèles enregistrés`);
  });
  kind ||= notifyTopics[0][1][0][0];
  which.querySelector("select").value = kind;
  show();
  const d = openDialog(T`Modèles des e-mails`, el);
}

function dlgLDAP() {
  const l = S.ldap || { kind: "ad", port: 636, security: "ldaps" };
  const kind = select(T`Type d'annuaire`, "kind", [["ad", "Active Directory"], ["ldap", T`OpenLDAP ou autre`]], { onchange: () => sync() });
  kind.querySelector("select").value = l.kind;
  const sec = select(T`Chiffrement`, "security", [["ldaps", T`LDAPS (port 636)`], ["starttls", T`STARTTLS (port 389)`], ["none", T`Aucun (déconseillé)`]], { onchange: () => sync() });
  sec.querySelector("select").value = l.security;
  const port = field(T`Port`, "port", { type: "number", min: 1, max: 65535, required: true, value: String(l.port) });
  linkPort(sec, port, { ldaps: 636, starttls: 389, none: 389 });
  const bind = field(T`Compte de lecture`, "bindUser", { value: l.bindUser || "" }, " ");
  const warn = h("p", { class: "notice" }, T`Sans chiffrement, les mots de passe de l'annuaire circulent en clair sur le réseau.`);
  function sync() {
    const ad = kind.querySelector("select").value === "ad";
    bind.querySelector("input").required = ad;
    bind.querySelector("input").placeholder = ad ? T`lecture@exemple.local` : T`cn=lecture,dc=exemple,dc=fr`;
    bind.querySelector("small").textContent = ad ? T`Un compte ordinaire suffit, sans droit d'administration.` : T`DN complet. Vide si l'annuaire se lit sans compte.`;
    warn.hidden = sec.querySelector("select").value !== "none";
  }
  sync();
  const d = openDialog(T`Connexion par annuaire (LDAP)`, form([
    h("p", { class: "muted" }, T`Les membres des groupes choisis se connectent avec leur compte habituel. À leur première connexion, ils activent la double authentification. Le compte administrateur local reste utilisable.`),
    h("div", { class: "two" }, kind, field(T`Serveur`, "host", { required: true, value: l.host || "", placeholder: T`dc1.exemple.local` }, T`Le nom inscrit dans son certificat.`), sec, port),
    warn,
    field(T`Base de recherche`, "baseDn", { required: true, value: l.baseDn || "", placeholder: T`DC=exemple,DC=local` }),
    h("div", { class: "two" }, bind,
      field(T`Mot de passe du compte de lecture`, "bindPassword", { type: "password", autocomplete: "new-password" }, S.ldap && l.bindUser ? T`Laissez vide pour garder l'actuel.` : T`Il est chiffré ici et ne sera plus affiché.`)),
    h("h3", null, T`Groupes et droits`),
    h("p", { class: "muted" }, T`Donnez un nom de groupe ou son DN complet, et un groupe différent pour chaque rôle. Le rôle le plus fort l'emporte.`),
    field(T`Administrateurs`, "group", { required: true, value: l.groupDn || "", placeholder: T`Certificats-Admins` }, T`Tous les droits, dont l'export des clés privées et les réglages.`),
    field(T`Opérateurs (facultatif)`, "operatorGroup", { value: l.operatorDn || "", placeholder: T`Certificats-Operateurs` }, T`Demandent, importent, renouvellent et installent les certificats sur les serveurs déjà reliés, sans pouvoir exporter de clé privée.`),
    field(T`Lecture seule (facultatif)`, "readerGroup", { value: l.readerDn || "", placeholder: T`Certificats-Lecture` }, T`Voient les certificats, les serveurs et le journal, sans rien pouvoir changer.`),
    caField(l.ca), confirmField(),
  ], T`Vérifier et enregistrer`, async (f) => {
    const o = Object.fromEntries(f);
    const wasLDAP = !!S.login;
    await api("POST", "/api/ldap", { ...o, port: Number(o.port) });
    d.close(); toast(T`Annuaire relié`);
    if (wasLDAP) { S = null; renderLogin(); } else await refresh();
  }));
}

// ---- Envoi du journal vers un SIEM ----
function dlgSIEM() {
  const m = S.siem || { port: 6514, proto: "tls", format: "json", header: "rfc3164", framing: "lf" };
  const pick = (label, name, opts, attrs) => { const el = select(label, name, opts, attrs); el.querySelector("select").value = m[name]; return el; };
  const proto = pick(T`Transport`, "proto", [["tls", T`TLS, chiffré (port 6514)`], ["tcp", T`TCP, en clair (port 514)`], ["udp", T`UDP, en clair et sans garantie (port 514)`]], { onchange: () => sync() });
  const port = field(T`Port`, "port", { type: "number", min: 1, max: 65535, required: true, value: String(m.port) });
  linkPort(proto, port, { tls: 6514, tcp: 514, udp: 514 });
  const framing = pick(T`Séparation des messages`, "framing", [["lf", T`Retour à la ligne (le plus courant)`], ["octets", T`Longueur en tête (RFC 5425)`]]);
  const ca = caField(m.ca), warn = h("p", { class: "notice" });
  function sync() {
    const p = proto.querySelector("select").value;
    ca.hidden = p !== "tls"; framing.hidden = p === "udp"; warn.hidden = p === "tls";
    warn.textContent = p === "udp" ? T`Le journal circule en clair, et un événement perdu en route n'est pas renvoyé. Préférez TLS en production.` : T`Le journal circule en clair sur le réseau. Préférez TLS en production.`;
  }
  sync();
  const d = openDialog(T`Envoi du journal vers un SIEM`, form([
    h("p", { class: "muted" }, T`Chaque nouvel événement du journal est envoyé en syslog. Il contient les noms de vos serveurs, domaines et comptes, jamais de clé privée ni de mot de passe.`),
    field(T`Adresse du SIEM`, "host", { required: true, value: m.host || "", placeholder: T`siem.exemple.local` }, T`En TLS, le nom inscrit dans son certificat.`),
    h("div", { class: "two" }, proto, port), warn,
    pick(T`Format`, "format", [["json", T`JSON (Wazuh, Elastic, Splunk, Graylog)`], ["cef", T`CEF (Microsoft Sentinel, QRadar, ArcSight)`], ["text", T`Texte simple`]]),
    ca,
    h("details", { open: m.header !== "rfc3164" || m.framing !== "lf" }, h("summary", null, T`Options avancées`),
      h("div", { class: "two" }, pick(T`En-tête syslog`, "header", [["rfc3164", T`RFC 3164 (accepté partout)`], ["rfc5424", T`RFC 5424 (plus récent)`]]), framing)),
  ], T`Envoyer un essai et enregistrer`, async (f) => {
    const r = await api("POST", "/api/siem", { ...Object.fromEntries(f), port: Number(f.get("port")) });
    await refresh(); d.close();
    toast(r.confirmed ? T`Réglages enregistrés, le SIEM a reçu l'événement d'essai` : T`Réglages enregistrés. Vérifiez dans le SIEM que l'événement d'essai est arrivé`);
  }));
}
function siemSection() {
  const x = S.siem;
  return [
    h("p", null, x ? T`Le journal est envoyé à ${x.host}, port ${x.port} (${x.proto.toUpperCase()}).` : T`Envoyez chaque événement du journal à l'outil où votre entreprise centralise ses traces de sécurité.`),
    x?.error && h("p", { class: "notice error" }, T`En panne depuis le ${fmtTime(x.since)} : ${fromServer(x.error)}`),
    x?.error && h("p", null, T`Événements en attente : ${x.waiting}. Ils partiront dès que le SIEM répondra.`),
    x && !x.error && x.lastSent && h("p", null, T`Dernier envoi le ${fmtTime(x.lastSent)}.`),
    x && !x.confirms && h("p", null, T`Ce récepteur ne confirme pas la réception : un événement peut se perdre sans que Certmanager le sache.`),
    h("div", { class: "actions" },
      h("button", { class: x ? "btn" : "btn main", onclick: dlgSIEM }, x ? T`Modifier` : T`Relier un SIEM`),
      x && h("button", { class: "btn danger", onclick: () => confirmDialog(T`Désactiver l'envoi vers le SIEM`, T`Le SIEM ne recevra plus le journal. Il en est prévenu par un dernier événement. Le journal reste complet dans audit.log.`, T`Désactiver`, async () => { await api("DELETE", "/api/siem"); toast(T`Envoi vers le SIEM désactivé`); await refresh(); }) }, T`Désactiver`)),
  ];
}

// ---- Sauvegarde ----
const RESTORE = "curl -fsSL https://github.com/alexisltrn12/Certmanager-by-alcyber.fr/releases/latest/download/install.sh | sh -s -- restore";
const backupKeyText = (k) => T`Clé de restauration Certmanager ${k.keyId} (${location.host})\n\n${k.key}\n\nSans elle, les sauvegardes sont illisibles. Gardez-la hors du serveur, par exemple dans un coffre de mots de passe.\nAvec elle et une sauvegarde, on obtient toutes vos clés privées.\n\nPour restaurer avec Docker, sur une machine neuve, en root :\n${RESTORE}\nPour un simple essai, effacé à la fin :\n${RESTORE} --test\n`;

// Première étape : la destination. draft garde la saisie quand on revient de la seconde.
async function dlgBackup(draft) {
  let prep;
  try { prep = draft?.prep || await api("POST", "/api/backup/prepare"); } catch (x) { toast(x.message); return; }
  const m = draft || S.backup || { kind: "sftp", port: 22, auth: "password", hour: 2, keep: 30 };
  const pick = (label, name, opts) => { const el = select(label, name, opts, { onchange: () => sync() }); el.querySelector("select").value = m[name] || opts[0][0]; return el; };
  const kind = pick(T`Destination`, "kind", [["sftp", T`Autre serveur ou NAS, en SFTP`], ["smb", T`Partage Windows ou Samba`], ["folder", T`Dossier monté sur ce serveur`]]);
  const auth = pick(T`Connexion`, "auth", [["password", T`Mot de passe`], ["key", T`Clé SSH de Certmanager`]]);
  const host = field(T`Serveur`, "host", { value: m.host || "", placeholder: "nas.exemple.local" });
  const port = field(T`Port`, "port", { type: "number", min: 1, max: 65535, value: String(m.port || 22) });
  const user = field(T`Utilisateur`, "user", { value: m.user || "" }, T`De préférence un compte réservé aux sauvegardes.`);
  const pass = field(T`Mot de passe`, "password", { type: "password", autocomplete: "new-password", value: m.password || "" }, S.backup?.auth === "password" ? T`Laissez vide pour garder l'actuel.` : T`Il est chiffré ici et ne sera plus affiché.`);
  const sshKey = h("div", { class: "stack" }, h("p", null, T`Ajoutez cette ligne aux clés autorisées de cet utilisateur (fichier authorized_keys) :`), copyBlock(prep.sshKey));
  const address = field(T`Adresse du partage`, "address", { value: m.address ?? (m.kind === "smb" ? m.where : ""), placeholder: "\\\\nas\\sauvegardes\\certmanager", spellcheck: "false" }, T`Le partage et le dossier doivent déjà exister.`);
  const remote = h("div", { class: "stack" }, address, h("div", { class: "two" }, host, port, user, auth), pass, sshKey);
  const dir = field(T`Dossier`, "dir", { required: true, value: m.dir || "" }, " ");
  function sync() {
    const v = kind.querySelector("select").value, isSFTP = v === "sftp", isSMB = v === "smb", byKey = isSFTP && auth.querySelector("select").value === "key";
    remote.hidden = !isSFTP && !isSMB; pass.hidden = byKey; sshKey.hidden = !byKey;
    host.hidden = port.hidden = auth.hidden = !isSFTP; address.hidden = !isSMB; dir.hidden = isSMB;
    for (const f of [host, port]) f.querySelector("input").required = isSFTP;
    user.querySelector("input").required = isSFTP || isSMB;
    user.querySelector("input").placeholder = isSMB ? "AD\\backup" : "";
    address.querySelector("input").required = isSMB; dir.querySelector("input").required = !isSMB;
    dir.querySelector("input").placeholder = isSFTP ? "/sauvegardes/certmanager" : "/sauvegardes";
    dir.querySelector("small").textContent = isSFTP ? T`Il doit déjà exister sur l'autre machine.` : T`Un partage réseau déjà monté, pas un disque de ce serveur. Avec Docker, ajoutez-le aussi dans « volumes » (compose.yaml).`;
  }
  sync();
  const d = openDialog(T`Sauvegarde automatique`, form([
    h("p", { class: "muted" }, T`Chaque jour, une copie chiffrée de tout Certmanager part sur une autre machine : base, clés privées, autorités internes, configuration et journal.`),
    kind, remote, dir,
    h("div", { class: "two" },
      select(T`Heure (celle du serveur)`, "hour", Array.from({ length: 24 }, (_, i) => [String(i), `${String(i).padStart(2, "0")}:00`])),
      field(T`Jours de sauvegarde à garder`, "keep", { type: "number", min: 2, max: 3650, required: true, value: String(m.keep) }, T`Les plus anciennes sont effacées ensuite.`)),
    S.backup && h("label", { class: "check" }, h("input", { type: "checkbox", name: "renew", checked: !!m.renew }), T`Créer une nouvelle clé de restauration`),
  ], T`Continuer`, async (f) => {
    const o = { ...Object.fromEntries(f), port: Number(f.get("port")), hour: Number(f.get("hour")), keep: Number(f.get("keep")), renew: !S.backup || f.has("renew"), prep };
    if (o.kind === "sftp") Object.assign(o, await api("POST", "/api/backup/host", { host: o.host, port: o.port }));
    d.close(); dlgBackupKey(o);
  }));
  d.querySelector("select[name=hour]").value = String(m.hour);
}
// Seconde étape : l'empreinte de la machine et la clé de restauration.
function dlgBackupKey(o) {
  const known = o.kind === "sftp" && S.backup?.hostKey === o.hostKey, k = o.prep;
  const d = openDialog(T`Vérifier et enregistrer`, form([
    o.kind === "sftp" && !known && h("div", { class: "stack" }, h("h3", null, T`Empreinte de ${o.host}`),
      h("p", null, T`Comparez-la avec celle affichée par cette machine, pour être sûr de parler à la bonne :`), h("pre", null, o.fingerprint),
      h("p", null, T`Sous Linux, lancez-y :`), h("pre", null, `ssh-keygen -lf ${o.file}`),
      h("label", { class: "check" }, h("input", { type: "checkbox", required: true }), T`C'est la même empreinte`)),
    o.renew && h("div", { class: "stack" }, h("h3", null, T`Clé de restauration ${k.keyId}`),
      h("p", { class: "notice" }, T`Gardez cette clé hors de ce serveur, par exemple dans votre coffre de mots de passe. Certmanager ne la garde pas : si vous la perdez, les sauvegardes sont inutilisables.`),
      S.backup && h("p", null, T`Gardez aussi l'ancienne : elle reste nécessaire pour les sauvegardes déjà faites.`),
      copyBlock(k.key),
      h("div", { class: "foot" }, h("button", { class: "btn", type: "button", onclick: () => download(`certmanager-cle-de-restauration-${k.keyId}.txt`, backupKeyText(k), "text/plain") }, T`Télécharger`)),
      field(T`Recollez la clé depuis l'endroit où vous l'avez gardée`, "recoveryKey", { required: true, spellcheck: "false" }, T`Pour vérifier qu'elle est bien gardée.`)),
    confirmField(),
    h("button", { class: "btn plain", type: "button", onclick: () => { d.close(); dlgBackup(o); } }, T`Revenir à la destination`),
  ], T`Essayer et enregistrer`, async (f) => {
    const { prep, renew, fingerprint, file, ...body } = o;
    await api("POST", "/api/backup", { ...body, recoveryKey: f.get("recoveryKey") || "", confirm: f.get("confirm") });
    await refresh(); d.close(); toast(T`Réglages enregistrés, la première sauvegarde est en cours`);
  }));
}
function dlgBackupCheck() {
  const d = openDialog(T`Tester la restauration`, form([
    h("p", null, T`Certmanager reprend la dernière sauvegarde à destination, l'ouvre avec votre clé et vérifie chaque clé privée. Vos données actuelles ne changent pas.`),
    field(T`Clé de restauration ${S.backup.keyId}`, "key", { type: "password", required: true, autocomplete: "off" }, T`Elle sert à ce test, puis elle est oubliée.`),
  ], T`Lancer le test`, async (f) => {
    await api("POST", "/api/backup/check", { key: f.get("key") });
    await refresh(); d.close();
  }));
}
let backupTimer;
function backupSection() {
  const b = S.backup;
  if (!b) return [
    h("p", { class: "notice error" }, T`Aucune sauvegarde automatique. Si ce serveur est perdu, toutes vos clés privées le sont aussi.`),
    h("div", { class: "actions" }, h("button", { class: "btn main", onclick: () => dlgBackup() }, T`Régler la sauvegarde`)),
  ];
  const x = b.state || {}, has = (t) => t && new Date(t).getFullYear() > 2000;
  clearTimeout(backupTimer);
  if (b.running) backupTimer = setTimeout(() => { if (S && !document.querySelector("dialog")) refresh(true).catch(() => {}); }, 2000);
  const size = (n) => n < 1e6 ? T`${Math.ceil(n / 1e3)} Ko` : T`${(n / 1e6).toLocaleString(LOCALE, { maximumFractionDigits: 1 })} Mo`;
  return [
    h("p", null, T`Chaque jour à ${String(b.hour).padStart(2, "0")}:00 vers ${b.where}, avec ${b.keep} jours gardés.`),
    b.running ? h("p", { role: "status" }, b.running === "check" ? T`Test de restauration en cours…` : T`Sauvegarde en cours…`) : null,
    x.error && h("p", { class: "notice error" }, T`Dernier essai en échec, le ${fmtTime(x.lastTry)} : ${fromServer(x.error)}`),
    h("p", null, has(x.lastOk) ? T`Dernière sauvegarde le ${fmtTime(x.lastOk)} (${size(x.size)}), relue et vérifiée à destination.` : T`Aucune sauvegarde réussie pour l'instant.`,
      !b.running && [" ", T`Prochaine le ${fmtTime(b.next)}.`]),
    x.checkErr && h("p", { class: "notice error" }, T`Le dernier test de restauration a échoué : ${fromServer(x.checkErr)}`),
    has(x.checkedAt) ? h("p", null, T`Restauration testée avec votre clé le ${fmtTime(x.checkedAt)} : ${x.certs} certificat(s), ${x.agents} serveur(s).`)
      : h("p", null, T`Restauration jamais testée avec votre clé ${b.keyId}. Faites-le une fois, puis de temps en temps.`),
    b.compose === "yes" && h("p", null, T`Les fichiers compose.yaml et .env sont sauvegardés aussi.`),
    b.compose === "shared" && h("p", { class: "notice" }, T`compose.yaml n'est pas sauvegardé, car il décrit aussi d'autres services, dont les mots de passe ne doivent pas arriver ici. Gardez-en une copie.`),
    b.compose === "no" && h("p", { class: "notice" }, T`compose.yaml n'est pas sauvegardé : gardez-en une copie. Si le bouton de mise à jour est activé, il s'ajoutera de lui-même en quelques minutes.`),
    !S.alerts && h("p", { class: "notice" }, T`Aucune alerte n'est réglée : personne ne sera prévenu si une sauvegarde échoue. Réglez l'e-mail dans « Notifications ».`),
    h("div", { class: "actions" },
      h("button", { class: "btn", disabled: !!b.running, onclick: async () => { try { await api("POST", "/api/backup/run"); await refresh(); } catch (e) { toast(e.message); } } }, T`Sauvegarder maintenant`),
      h("button", { class: "btn", disabled: !!b.running || !has(x.lastOk), onclick: dlgBackupCheck }, T`Tester la restauration`),
      h("button", { class: "btn", onclick: () => dlgBackup() }, T`Modifier`),
      h("button", { class: "btn danger", onclick: () => confirmDialog(T`Désactiver la sauvegarde`, T`Certmanager ne sera plus sauvegardé. Les sauvegardes déjà faites restent à destination.`, T`Désactiver`, async () => { await api("DELETE", "/api/backup"); toast(T`Sauvegarde désactivée`); await refresh(); }) }, T`Désactiver`)),
    h("details", null, h("summary", null, T`Restaurer, ou essayer une sauvegarde pour de vrai`), h("div", { class: "stack" },
      h("p", null, T`Pour un essai, sur n'importe quelle machine Linux avec Docker, en root. La copie démarre à part, sans réseau, et tout est effacé à la fin :`), copyBlock(RESTORE + " --test"),
      h("p", null, T`Pour remplacer un serveur perdu, sur la nouvelle machine :`), copyBlock(RESTORE))),
  ];
}

// ---- Double authentification ----
const codeField = (label = T`Code de l'application, ou code de secours`) => field(label, "code", { required: true, autocomplete: "one-time-code", maxlength: 24 });
function qrCode(size, path) {
  const ns = "http://www.w3.org/2000/svg", svg = document.createElementNS(ns, "svg"), p = document.createElementNS(ns, "path");
  svg.setAttribute("class", "qr"); svg.setAttribute("viewBox", `-4 -4 ${size + 8} ${size + 8}`);
  svg.setAttribute("role", "img"); svg.setAttribute("aria-label", T`QR code à scanner`);
  p.setAttribute("d", path); svg.append(p);
  return svg;
}
function dlgRecovery(codes) {
  const text = codes.join("\n");
  openDialog(T`Codes de secours`, h("div", { class: "stack" },
    h("p", null, T`Si vous perdez votre téléphone, chacun de ces codes remplace une fois celui de l'application. Gardez-les ailleurs que sur ce téléphone.`),
    h("p", { class: "notice" }, T`Ils ne seront plus jamais affichés.`),
    copyBlock(text),
    h("div", { class: "foot" }, h("button", { class: "btn main", onclick: () => download("certmanager-codes-de-secours.txt", T`Codes de secours Certmanager (${location.host})\n\n${text}\n`, "text/plain") }, T`Télécharger`))));
}
function dlgTotp() {
  const d = openDialog(T`Activer la double authentification`, form([
    h("p", { class: "muted" }, T`Il vous faut une application comme Google Authenticator, Microsoft Authenticator, Aegis ou Bitwarden.`), confirmField(),
  ], T`Continuer`, async (f) => {
    const r = await api("POST", "/api/totp/setup", { confirm: f.get("confirm") });
    d.close(); dlgTotpScan(r);
  }));
}
const scanFields = (r) => [
  h("p", null, T`Scannez ce QR code avec l'application, puis saisissez le code à 6 chiffres qu'elle affiche.`),
  qrCode(r.size, r.path),
  h("details", null, h("summary", null, T`Impossible de scanner ?`), h("div", { class: "stack" },
    h("p", { class: "muted" }, T`Saisissez cette clé dans l'application, avec le type « basé sur le temps ».`), copyBlock(r.secret.match(/.{1,4}/g).join(" ")))),
  codeField(T`Code à 6 chiffres`),
];
function dlgTotpScan(r) {
  const d = openDialog(T`Activer la double authentification`, form(scanFields(r), T`Activer`, async (f) => {
    const x = await api("POST", "/api/totp/enable", { code: f.get("code") });
    await refresh(); d.close(); toast(T`Double authentification activée`); dlgRecovery(x.codes);
  }));
  d.querySelector("input[name=code]").focus();
}
function dlgNewRecovery() {
  const d = openDialog(T`Nouveaux codes de secours`, form([
    h("p", { class: "muted" }, T`Les anciens codes ne marcheront plus.`), confirmField(), codeField(),
  ], T`Créer les codes`, async (f) => {
    const x = await api("POST", "/api/totp/recovery", { confirm: f.get("confirm"), code: f.get("code") });
    await refresh(); d.close(); dlgRecovery(x.codes);
  }));
}
function dlgTotpOff() {
  const d = openDialog(T`Désactiver la double authentification`, form([
    h("p", null, T`Le mot de passe seul suffira pour se connecter. Les codes de secours seront effacés.`), confirmField(), codeField(),
  ], T`Désactiver`, async (f) => {
    await api("POST", "/api/totp/disable", { confirm: f.get("confirm"), code: f.get("code") });
    await refresh(); d.close(); toast(T`Double authentification désactivée`);
  }, true));
}
// Un compte de l'annuaire ne peut pas s'en passer, mais il peut la refaire sur un autre téléphone.
function dlgTotpMove() {
  const d = openDialog(T`Changer de téléphone`, form([
    h("p", null, T`L'application actuelle et ses codes de secours ne marcheront plus. Vous scannerez aussitôt un nouveau QR code.`), confirmField(), codeField(),
  ], T`Continuer`, async (f) => {
    await api("POST", "/api/totp/disable", { confirm: f.get("confirm"), code: f.get("code") });
    await refresh();
  }));
}
function totpSection() {
  const t = S.totp, left = t && (t.recovery ? T`Il reste ${plural(t.recovery, T`code de secours`, T`codes de secours`)}.` : T`Il ne reste aucun code de secours.`);
  if (S.login) return [
    h("p", null, T`Exigée pour les comptes de l'annuaire : un code vous est demandé à chaque connexion.` + " " + left),
    h("div", { class: "actions" }, h("button", { class: "btn", onclick: dlgNewRecovery }, T`Créer de nouveaux codes de secours`), h("button", { class: "btn", onclick: dlgTotpMove }, T`Changer de téléphone`)),
  ];
  return [
    h("p", null, t ? T`Active : un code est demandé à chaque connexion du compte administrateur local.` + " " + left
      : T`Demandez, en plus du mot de passe administrateur local, un code donné par une application de votre téléphone.`),
    h("div", { class: "actions" }, t
      ? [h("button", { class: "btn", onclick: dlgNewRecovery }, T`Créer de nouveaux codes de secours`), h("button", { class: "btn danger", onclick: dlgTotpOff }, T`Désactiver`)]
      : h("button", { class: "btn main", onclick: dlgTotp }, T`Activer`)),
  ];
}
function dlgAccountReset(a) {
  const d = openDialog(T`Réinitialiser ${a.name}`, form([
    h("p", null, T`À faire si cette personne a perdu son téléphone et ses codes de secours. Elle sera déconnectée, puis activera une nouvelle double authentification à sa prochaine connexion.`), confirmField(),
  ], T`Réinitialiser`, async (f) => {
    await api("DELETE", `/api/accounts/${a.id}`, { confirm: f.get("confirm") });
    d.close(); toast(T`Double authentification réinitialisée`); await refresh();
  }, true));
}
function accountsSection() {
  if (!S.accounts.length) return h("p", null, T`Aucun compte de l'annuaire ne s'est encore connecté.`);
  return [
    h("p", null, T`Comptes de l'annuaire ayant activé la double authentification. Leurs droits viennent de leurs groupes et sont relus toutes les cinq minutes.`),
    h("ul", { class: "list" }, S.accounts.map((a) => h("li", null,
      h("div", { class: "grow" }, h("b", null, a.name), h("p", null, T`${ROLES[a.role]}, dernière connexion le ${fmtTime(a.lastSeen)}`)),
      h("div", { class: "actions" }, h("button", { class: "btn", onclick: () => dlgAccountReset(a) }, T`Réinitialiser la double authentification`))))),
  ];
}

// ---- Accès pour une IA (MCP) ----
const mcpURL = () => location.origin + "/mcp";
const KEY_ROLES = { reader: T`Lecture seule : tout consulter, sans rien changer`, operator: T`Opérateur : aussi demander, renouveler et relancer une installation`, admin: T`Administrateur : aussi la corbeille et la mise à jour des agents` };
const FOREVER = ["0", T`Sans expiration`]; // en dernier : jamais choisi par défaut
const keyLife = (f) => f.get("days") === "0" ? { forever: true } : { days: Number(f.get("days")) };
const endless = (k) => new Date(k.expiresAt).getFullYear() < 2000;
const keyExpired = (k) => !endless(k) && new Date(k.expiresAt) < new Date(S.now);
function dlgKey() {
  const d = openDialog(T`Créer une clé API`, form([
    field(T`Nom de la clé`, "name", { required: true, maxlength: 60, placeholder: T`Claude d'Alexis` }, T`Il apparaît dans le journal à chaque action. Utilisez une clé par personne ou par IA.`),
    select(T`Droits`, "role", ["admin", "operator", "reader"].map((r) => [r, KEY_ROLES[r]])),
    select(T`Durée`, "days", [["30", T`30 jours`], ["90", T`90 jours`], ["365", T`1 an`], FOREVER]),
    h("p", { class: "notice" }, T`Les noms de vos serveurs et de vos domaines, et les messages du journal, seront envoyés au fournisseur de l'IA. Les clés privées et les mots de passe ne sortent jamais par cet accès.`),
    confirmField(),
  ], T`Créer la clé`, async (f) => {
    const r = await api("POST", "/api/keys", { name: f.get("name"), role: f.get("role"), ...keyLife(f), confirm: f.get("confirm") });
    d.close(); await refresh(); dlgKeyReady(r.key);
  }));
}
function dlgKeyReady(key) {
  openDialog(T`Clé API créée`, h("div", { class: "stack" },
    h("p", { class: "notice" }, T`Copiez cette clé maintenant : elle ne sera plus jamais affichée. Qui la possède a ses droits sur Certmanager.`),
    copyBlock(key),
    h("h3", null, T`Avec Claude Code`),
    h("p", null, T`Sur l'ordinateur où Claude Code est installé :`),
    copyBlock(`claude mcp add --transport http --scope user certmanager ${mcpURL()} --header "Authorization: Bearer ${key}"`),
    h("h3", null, T`Avec une autre IA`),
    h("p", null, T`Ajoutez un serveur MCP de type « Streamable HTTP » avec cette adresse et cet en-tête :`),
    copyBlock(`${mcpURL()}\nAuthorization: Bearer ${key}`),
    h("p", { class: "muted" }, T`L'IA doit pouvoir joindre cette adresse. N'ouvrez pas Certmanager sur Internet pour cela.`)));
}
const appKey = (k) => !!APP_ROLES[k.role]; // les autres clés sont celles d'une IA
const keysOn = (keys) => keys.some((k) => !keyExpired(k));
function keyList(keys, rights, lost) {
  const state = (k) => endless(k) ? T`Sans expiration` : keyExpired(k) ? T`Expirée depuis le ${fmtDate(k.expiresAt)}` : T`Valable jusqu'au ${fmtDate(k.expiresAt)}`;
  const never = (k) => new Date(k.lastUsed).getFullYear() < 2000;
  return keys.length > 0 && h("ul", { class: "list" }, keys.map((k) => h("li", null,
    h("div", { class: "grow" }, h("b", null, k.name),
      h("p", null, `${rights(k)}. ${state(k)}.`),
      h("p", null, T`Créée par ${k.login || T`Administrateur local`}.` + " " + (never(k) ? T`Jamais utilisée.` : T`Dernière utilisation le ${fmtTime(k.lastUsed)} depuis ${k.lastIp}.`))),
    h("div", { class: "actions" }, h("button", { class: "btn danger", onclick: () => confirmDialog(T`Supprimer la clé API`, lost(k), T`Supprimer`, async () => { await api("DELETE", `/api/keys/${k.id}`); toast(T`Clé API supprimée`); await refresh(); }) }, T`Supprimer`)))));
}
function keysSection(keys) {
  return [
    h("p", null, T`Une IA qui prend en charge MCP, comme Claude Code, peut consulter Certmanager et agir avec les droits de sa clé. Cet accès est fermé tant qu'aucune clé n'existe.`),
    keyList(keys, (k) => ROLES[k.role], (k) => T`L'IA qui utilise ${k.name} perdra aussitôt l'accès à Certmanager.`),
    h("div", { class: "actions" }, h("button", { class: "btn main", onclick: dlgKey }, icon("plus"), T`Créer une clé API`)),
  ];
}

// ---- API en lecture, pour une application ou la supervision ----
const API_DOC = "https://github.com/alexisltrn12/Certmanager-by-alcyber.fr#api-en-lecture-pour-vos-applications-et-votre-supervision";
const APP_ROLES = { status: T`État seulement`, read: T`Lecture complète` };
const appURL = (path) => `${location.origin}/api/v1/${path}`;
function dlgAppKey() {
  const days = select(T`Durée`, "days", []), info = h("p", { class: "notice" });
  const fill = (role) => {
    days.querySelector("select").replaceChildren(...(role === "status" ? [["365", T`1 an`], ["1825", T`${5} ans`]] : [["90", T`90 jours`], ["365", T`1 an`]]).concat([FOREVER]).map(([v, t]) => h("option", { value: v }, t)));
    info.className = role === "status" ? "muted" : "notice";
    info.textContent = role === "status" ? T`Cette clé ne donne que des nombres et des dates : aucun nom de serveur ni de domaine.`
      : T`Cette clé donne les noms de vos serveurs et de vos domaines, et les messages du journal. Les clés privées et les mots de passe ne sortent jamais par cet accès.`;
  };
  const d = openDialog(T`Créer une clé pour une application`, form([
    field(T`Nom de la clé`, "name", { required: true, maxlength: 60, placeholder: "Zabbix" }, T`Utilisez une clé par application : vous pourrez en supprimer une sans couper les autres.`),
    select(T`Droits`, "role", [["status", T`État seulement : pour un outil de supervision`], ["read", T`Lecture complète : pour une application interne`]], { onchange: (e) => fill(e.target.value) }),
    days, info, confirmField(),
  ], T`Créer la clé`, async (f) => {
    const role = f.get("role"), r = await api("POST", "/api/keys", { name: f.get("name"), role, ...keyLife(f), confirm: f.get("confirm") });
    d.close(); await refresh(); dlgAppKeyReady(r.key, role);
  }));
  fill("status");
}
function dlgAppKeyReady(key, role) {
  openDialog(T`Clé API créée`, h("div", { class: "stack" },
    h("p", { class: "notice" }, T`Copiez cette clé maintenant : elle ne sera plus jamais affichée. Qui la possède a ses droits sur Certmanager.`),
    copyBlock(key),
    h("h3", null, T`Pour essayer`),
    copyBlock(`curl -H "Authorization: Bearer ${key}" ${appURL(role === "status" ? "status" : "certificates")}`),
    h("p", { class: "muted" }, T`La réponse est en JSON. Si curl refuse le certificat de Certmanager, faites-lui reconnaître son autorité au lieu de désactiver la vérification.`),
    h("p", null, h("a", { href: API_DOC, target: "_blank", rel: "noreferrer" }, T`Voir toutes les adresses de l'API`))));
}
function appKeysSection(keys) {
  return [
    h("p", null, T`Une application interne ou un outil de supervision, comme Zabbix, Centreon ou PRTG, peut lire l'état de Certmanager. Rien ne peut être modifié par cet accès, fermé tant qu'aucune clé n'existe.`),
    keyList(keys, (k) => APP_ROLES[k.role], (k) => T`L'application qui utilise ${k.name} perdra aussitôt l'accès à Certmanager.`),
    h("p", null, h("a", { href: API_DOC, target: "_blank", rel: "noreferrer" }, T`Voir toutes les adresses de l'API`)),
    h("div", { class: "actions" }, h("button", { class: "btn main", onclick: dlgAppKey }, icon("plus"), T`Créer une clé pour une application`)),
  ];
}

// ---- Journal et réglages ----
let logFilter = "all";
function pageLog() {
  const cls = { info: "", warn: "soon", error: "bad" };
  const count = (l) => S.events.filter((e) => l === "all" || e.level === l).length;
  const today = new Date(S.now), yesterday = new Date(S.now);
  yesterday.setDate(today.getDate() - 1);
  const dayName = (d) => d === today.toDateString() ? T`Aujourd'hui` : d === yesterday.toDateString() ? T`Hier` : fmtDate(d);
  const days = new Map();
  for (const e of S.events.filter((e) => logFilter === "all" || e.level === logFilter)) {
    const d = new Date(e.at).toDateString();
    if (!days.has(d)) days.set(d, []);
    days.get(d).push(e);
  }
  const none = h("div", { class: "sheet" }, h("p", { class: "none" }, T`Aucun événement ne correspond à votre recherche.`));
  const sections = [...days].map(([d, list]) => {
    const lines = list.map((e) => [String(e.message || "").toLowerCase(), h("li", null,
      h("time", { datetime: e.at }, new Date(e.at).toLocaleTimeString(LOCALE, { hour: "2-digit", minute: "2-digit" })), h("span", { class: "dot " + cls[e.level] }), h("span", { class: "grow " + cls[e.level] }, fromServer(e.message)))]);
    const sec = h("section", { class: "day" }, h("h2", null, dayName(d)), h("ul", { class: "sheet list log" }, lines.map(([, el]) => el)));
    return [sec, lines];
  });
  const sift = () => {
    const q = logSearch.trim().toLowerCase();
    let any = false;
    for (const [sec, lines] of sections) {
      let shown = 0;
      for (const [key, el] of lines) { el.hidden = !key.includes(q); if (!el.hidden) shown++; }
      sec.hidden = shown === 0;
      any = any || shown > 0;
    }
    none.hidden = any || days.size === 0;
  };
  sift();
  return [
    h("div", { class: "head" }, h("div", null, h("h1", null, T`Journal`), h("p", null, T`Les 200 derniers événements. L'historique complet est dans audit.log.`))),
    h("div", { class: "tools" }, chips(T`Afficher`, "log", [["all", T`Tous`], ["warn", T`Avertissements`], ["error", T`Erreurs`]].map(([k, t]) => [k, t, count(k)]), logFilter, (k) => { logFilter = k; }),
      S.events.length > 0 && searchBox("log-search", T`Rechercher dans le journal`, () => logSearch, (v) => { logSearch = v; sift(); })),
    days.size === 0 && h("div", { class: "sheet" }, h("p", { class: "none" }, T`Aucun événement de ce type.`)),
    sections.map(([sec]) => sec), days.size > 0 && none,
  ];
}
const themes = [["light", T`Clair`], ["dark", T`Sombre`], ["auto", T`Comme l'appareil`]];
const themeChoice = () => h("fieldset", { class: "choices looks", "aria-label": T`Thème` }, themes.map(([v, t]) =>
  h("label", null, h("span", { class: "look " + v }, h("i")), h("span", { class: "pick" }, h("input", { type: "radio", name: "theme", value: v, checked: v === theme.get(), onchange: () => {
    if (!theme.set(v)) toast(T`Ce navigateur ne garde pas les réglages : le thème reviendra à celui de l'appareil`);
  } }), t))));

const langChoice = () => h("fieldset", { class: "choices", "aria-label": T`Langue` }, Object.entries(LANGS).map(([v, t]) =>
  h("label", { lang: v }, h("input", { type: "radio", name: "lang", value: v, checked: v === LANG, onchange: (e) => {
    if (setLang(v)) return;
    toast(T`Ce navigateur ne garde pas les réglages : la langue ne peut pas être changée`);
  } }), t)));

function trashSection() {
  const act = (fn) => async (e) => {
    e.target.disabled = true;
    try { await fn(); } catch (x) { toast(x.message); }
    e.target.disabled = false;
  };
  const when = (c) => !c.notAfter ? T`Supprimé le ${fmtDate(c.deletedAt)}`
    : new Date(c.notAfter) < new Date(S.now) ? T`Supprimé le ${fmtDate(c.deletedAt)}, expiré depuis le ${fmtDate(c.notAfter)}` : T`Supprimé le ${fmtDate(c.deletedAt)}, expire le ${fmtDate(c.notAfter)}`;
  if (!S.trash.length) return h("p", null, T`La corbeille est vide. Un certificat supprimé arrive ici, d'où vous pouvez le restaurer.`);
  return [
    h("p", null, T`Les certificats supprimés restent ici, avec leur clé privée, jusqu'à ce que vous les effaciez. Ils ne sont plus renouvelés.`),
    h("ul", { class: "list" }, S.trash.map((c) => h("li", null,
      h("div", { class: "grow" }, h("b", null, c.name), h("p", null, c.domains.join(", ")), h("p", null, when(c))),
      h("div", { class: "actions" },
        h("button", { class: "btn", onclick: act(async () => { const r = await api("POST", `/api/trash/${c.id}/restore`); toast(r.renamed ? T`Certificat restauré sous le nom ${r.name}` : T`Certificat restauré`); await refresh(); }) }, T`Restaurer`),
        h("button", { class: "btn danger", onclick: () => confirmDialog(T`Supprimer définitivement`, T`${c.name} et sa clé privée seront effacés de ce serveur, sans retour possible.`, T`Supprimer définitivement`, async () => { await api("DELETE", `/api/trash/${c.id}`); toast(T`Certificat supprimé`); await refresh(); }) }, T`Supprimer définitivement`))))),
    h("div", { class: "actions" }, h("button", { class: "btn danger", onclick: () => confirmDialog(T`Vider la corbeille`, T`Tous les certificats de la corbeille et leurs clés privées seront effacés de ce serveur, sans retour possible.`, T`Vider la corbeille`, async () => { await api("DELETE", "/api/trash"); toast(T`Corbeille vidée`); await refresh(); }) }, T`Vider la corbeille`)),
  ];
}

// on : true ou false affiche l'état du réglage, un texte le remplace, null n'affiche rien.
const card = (name, title, cls, on, ...body) => h("section", { class: "sheet card " + cls },
  h("div", { class: "who" }, tile(name), h("h2", null, title), on != null && h("span", { class: "pill " + (on === true ? "good" : on ? "soon" : "muted") }, typeof on === "string" ? on : on ? T`Activé` : T`Désactivé`)), body);
let settingsTab = "general";
function pageSettings() {
  const appKeys = S.keys.filter(appKey), aiKeys = S.keys.filter((k) => !appKey(k));
  const pw = form([
    h("div", { class: "three" }, field(T`Mot de passe actuel`, "current", { type: "password", required: true, autocomplete: "current-password" }),
    field(T`Nouveau mot de passe`, "next", { type: "password", required: true, minlength: 12, autocomplete: "new-password" }, T`12 caractères au minimum.`),
    field(T`Nouveau mot de passe, encore une fois`, "again", { type: "password", required: true, autocomplete: "new-password" })),
  ], T`Changer le mot de passe`, async (f, el) => {
    if (f.get("next") !== f.get("again")) throw new Error(T`Les deux nouveaux mots de passe sont différents.`);
    await api("POST", "/api/password", { current: f.get("current"), next: f.get("next") });
    el.reset(); toast(T`Mot de passe changé`);
  });
  const look = card("look", T`Apparence`, "wide", null,
    h("p", null, T`Ce choix vaut pour ce navigateur seulement.`),
    h("h3", null, T`Langue`),
    langChoice(),
    h("h3", null, T`Thème`),
    themeChoice());
  if (!isAdmin()) return [
    h("div", { class: "head" }, h("h1", null, T`Réglages`)),
    h("div", { class: "settings" }, look, card("phone", T`Double authentification (TOTP)`, "wide", !!S.totp, totpSection())),
  ];
  const types = { acme: "ACME", command: T`commande externe`, local_ca: T`autorité interne` };
  const typeName = (i) => (i.type === "managed" ? T`${i.authority || "Let's Encrypt"} avec ${DNS[i.provider][0]}` : i.type === "acme" && i.letsEncrypt ? "Let's Encrypt (ACME)" : types[i.type]);
  const cards = [
    look,
      card("network", T`Adresse de l'interface`, "wide", !!S.web, webSection()),
      card("clock", T`Déconnexion automatique`, "wide", S.idle > 0, idleSection()),
      card("server", T`Machines extérieures`, "wide", outsideOn(), outsideSection()),
      card("cert", T`Sources de certificats`, "wide", null,
        S.issuers.length ? h("ul", { class: "list" }, S.issuers.map((i) => h("li", null, i.letsEncrypt && leLogo(),
          h("div", { class: "grow" }, h("b", null, i.name), h("p", null, i.staging ? T`${typeName(i)}, mode essai` : typeName(i)),
            (i.zones || i.ca?.domains)?.length > 0 && h("p", null, T`Domaines : ${(i.zones || i.ca.domains).join(", ")}`),
            i.ca && h("p", null, T`Autorité valable jusqu'au ${fmtDate(i.ca.until)}`)),
          i.ca && h("div", { class: "actions" },
            h("button", { class: "btn", onclick: () => dlgAuthority(i) }, T`Installer sur les postes`),
            i.editable && h("button", { class: "btn", onclick: () => dlgCertDays(i) }, T`Durée des certificats`),
            i.editable && h("button", { class: "btn", onclick: () => dlgRenameSource(i.name) }, T`Renommer`),
            i.editable && h("button", { class: "btn danger", onclick: () => confirmDialog(T`Supprimer l'autorité`, T`La clé de ${i.name} sera effacée de ce serveur, sans retour possible. Retirez ensuite son certificat de vos postes.`, T`Supprimer`, async () => { await api("POST", "/api/sources/delete", { name: i.name }); toast(T`Autorité supprimée`); await refresh(); }) }, T`Supprimer`)),
          i.type === "managed" && h("div", { class: "actions" },
            h("button", { class: "btn", onclick: () => dlgRenameSource(i.name) }, T`Renommer`),
            h("button", { class: "btn", onclick: () => dlgKeys(i) }, T`Changer la clé`),
            h("button", { class: "btn danger", onclick: () => confirmDialog(T`Supprimer la source`, T`${i.name} et ses clés d'accès au DNS seront effacés de ce serveur.`, T`Supprimer`, async () => { await api("POST", "/api/sources/delete", { name: i.name }); toast(T`Source supprimée`); await refresh(); }) }, T`Supprimer`))))) : null,
        S.issuers.some((i) => i.letsEncrypt) && h("p", null, T`Let's Encrypt™ est une marque de l'Internet Security Research Group. Tous droits réservés. Certmanager n'y est pas affilié.`),
        h("p", null, T`Les autres sources se règlent dans server.json, pour que personne ne puisse faire exécuter une commande depuis cette page.`),
        h("div", { class: "actions" }, h("button", { class: "btn main", onclick: dlgSource }, icon("plus"), T`Ajouter une source`),
          h("button", { class: "btn", onclick: dlgNewAuthority }, T`Créer une autorité interne`))),
      card("safe", T`Sauvegarde automatique`, "wide", !!S.backup, backupSection()),
      card("deploy", T`Mise à jour de Certmanager`, "wide", S.serverUpdate.ready, updaterSection()),
      S.serverCa && card("server", T`Autorité interne des agents`, "wide", null, serverCASection()),
      card("trash", T`Corbeille des certificats`, "wide", null, trashSection()),
      card("mail", T`Notifications`, "", S.alerts,
        h("p", null, S.mail ? T`Les e-mails sont envoyés à ${S.mail.to}.` : T`Recevez un e-mail en cas d'échec ou d'expiration proche.`),
        S.mail?.fromFile && h("p", null, T`Ce réglage vient de server.json. S'il est modifié ici, c'est celui d'ici qui compte.`),
        S.alerts && h("p", null, T`Notifications choisies : ${Object.values(S.notify).filter(Boolean).length} sur ${Object.keys(S.notify).length}.`),
        S.webhook && h("p", null, T`Les alertes partent aussi vers le webhook de server.json.`),
        h("div", { class: "actions" },
          h("button", { class: S.mail ? "btn" : "btn main", onclick: dlgMail }, S.mail ? T`Modifier` : T`Configurer l'e-mail (SMTP)`),
          S.alerts && h("button", { class: "btn", onclick: dlgNotify }, T`Choisir les notifications`),
          S.mailTexts && h("button", { class: "btn", onclick: () => dlgMailTexts() }, T`Modèles des e-mails`),
          S.alerts && h("button", { class: "btn", onclick: async () => { try { await api("POST", "/api/alerts/test"); toast(T`Alerte de test envoyée`); } catch (x) { toast(x.message); } } }, T`Envoyer une alerte de test`),
          S.mail && h("button", { class: "btn danger", onclick: () => confirmDialog(T`Désactiver l'e-mail`, T`Vous ne recevrez plus de notification par e-mail. Le réglage et son mot de passe seront effacés.`, T`Désactiver`, async () => { await api("DELETE", "/api/mail"); toast(T`E-mail désactivé`); await refresh(); }) }, T`Désactiver`))),
      card("log", T`Envoi du journal vers un SIEM`, "", !!S.siem, siemSection()),
      card("users", T`Connexion par annuaire (LDAP)`, "", !!S.ldap,
        h("p", null, S.ldap ? T`Relié à ${S.ldap.host}.` : T`Connectez-vous à Certmanager avec un compte Active Directory ou LDAP.`),
        S.ldap && h("dl", null, [[T`Administrateurs`, S.ldap.groupDn], [T`Opérateurs`, S.ldap.operatorDn], [T`Lecture seule`, S.ldap.readerDn]].map(([t, g]) => [h("dt", null, t), h("dd", null, g || T`Aucun groupe`)])),
        h("div", { class: "actions" },
          h("button", { class: S.ldap ? "btn" : "btn main", onclick: dlgLDAP }, S.ldap ? T`Modifier` : T`Relier un annuaire`),
          S.ldap && h("button", { class: "btn danger", onclick: () => confirmDialog(T`Désactiver l'annuaire`, T`Les comptes de l'annuaire seront déconnectés. Il faudra le mot de passe administrateur local pour revenir.`, T`Désactiver`, async () => {
            const wasLDAP = !!S.login;
            await api("DELETE", "/api/ldap"); toast(T`Annuaire désactivé`);
            if (wasLDAP) { S = null; renderLogin(); } else await refresh();
          }) }, T`Désactiver`))),
      (S.ldap || S.accounts.length > 0) && card("users", T`Comptes de l'annuaire`, "wide", null, accountsSection()),
      card("file", T`Export PFX`, "", !!S.pfxDefault,
        h("p", null, S.pfxDefault ? T`Un mot de passe par défaut est proposé à chaque export PFX.` : T`Définissez un mot de passe par défaut pour ne plus en saisir un à chaque export PFX.`),
        h("div", { class: "actions" },
          h("button", { class: S.pfxDefault ? "btn" : "btn main", onclick: dlgPfxPassword }, S.pfxDefault ? T`Changer le mot de passe PFX` : T`Définir le mot de passe PFX`),
          S.pfxDefault && h("button", { class: "btn danger", onclick: () => confirmDialog(T`Supprimer le mot de passe PFX par défaut`, T`Il faudra en saisir un à chaque export. Les fichiers déjà exportés gardent le leur.`, T`Supprimer`, async () => { await api("DELETE", "/api/pfx-password"); toast(T`Mot de passe PFX supprimé`); await refresh(); }) }, T`Supprimer`))),
      card("phone", T`Double authentification (TOTP)`, "", !!S.totp, totpSection()),
      card("network", T`API pour vos applications et votre supervision`, "wide", keysOn(appKeys), appKeysSection(appKeys)),
      card("key", T`Accès pour une IA (MCP)`, "wide", keysOn(aiKeys), keysSection(aiKeys)),
      card("key", T`Mot de passe administrateur local`, "wide", null, pw),
  ];
  // Un onglet par carte, dans l'ordre ci-dessus. Les cartes absentes (array falsy) sont ignorées par tag().
  const tabOf = ["general", "general", "general", "general", "certificats", "sauvegarde", "sauvegarde", "certificats", "certificats", "alertes", "alertes", "securite", "securite", "certificats", "securite", "securite", "securite", "securite"];
  cards.forEach((el, i) => tag(tabOf[i], el));
  const order = ["general", "certificats", "securite", "alertes", "sauvegarde"];
  const labels = { general: T`Général`, certificats: T`Certificats`, securite: T`Sécurité`, alertes: T`Alertes`, sauvegarde: T`Sauvegarde et mises à jour` };
  const present = order.filter((id) => cards.some((el) => el && el.dataset.tab === id));
  if (!present.includes(settingsTab)) settingsTab = present[0];
  return [
    h("div", { class: "head" }, h("h1", null, T`Réglages`)),
    h("div", { class: "subtabs", role: "tablist", "aria-label": T`Réglages` },
      present.map((id) => h("button", { class: "subtab" + (id === settingsTab ? " on" : ""), type: "button", role: "tab", "aria-selected": String(id === settingsTab), onclick: () => { settingsTab = id; render(); } }, labels[id]))),
    h("div", { class: "settings" }, cards.filter((el) => el && el.dataset.tab === settingsTab)),
  ];
}

// ---- Adresse de l'interface ----
function dlgWeb() {
  const w = S.web, port = w?.port || Number(location.port) || 443;
  const name = field(T`Nom`, "name", { required: true, value: w?.name || "", placeholder: T`certmanager.exemple.fr`, spellcheck: "false", oninput: () => fillSources() }, T`Dans votre DNS, il doit mener à ce serveur.`);
  let chosen = w && "c:" + w.certId;
  const source = select(T`Certificat`, "source", [], { onchange: (e) => { chosen = e.target.value; } }), none = h("p", { class: "notice" }), warn = warning();
  function fillSources() {
    const n = name.querySelector("input").value.trim().toLowerCase(), el = source.querySelector("select");
    const test = S.issuers.filter((i) => i.staging).map((i) => i.name);
    // Une autorité interne n'évite l'alerte que sur les machines qui la connaissent : elle vient en dernier.
    const local = (name) => S.issuers.some((i) => i.name === name && i.type === "local_ca"), last = (a, b) => local(a) - local(b);
    const opts = [...S.certs.filter((c) => c.current && !c.current.revoked && daysLeft(c) > 0 && !test.includes(c.issuer) && covered(c, n)).sort((a, b) => last(a.issuer, b.issuer)).map((c) => ["c:" + c.id, T`Déjà dans Certmanager : ${c.name}`]),
      ...S.issuers.filter((i) => !i.staging && canSign(i, [n])).sort((a, b) => last(a.name, b.name)).map((i) => ["i:" + i.name, T`Nouveau certificat, demandé à ${i.name}`])];
    el.replaceChildren(...opts.map(([v, t]) => h("option", { value: v }, t)));
    if (opts.some(([v]) => v === chosen)) el.value = chosen;
    source.hidden = !opts.length; el.required = opts.length > 0;
    none.hidden = opts.length > 0;
    none.textContent = T`Aucun certificat ne couvre ce nom. Ajoutez d'abord une source ou importez un certificat.`;
  }
  fillSources();
  const d = openDialog(T`Adresse de l'interface`, form([
    h("p", { class: "muted" }, T`Les navigateurs verront ce certificat, et ses renouvellements seront pris en compte tout seuls. Vos agents gardent leur adresse et leur certificat actuels.`),
    name, source, none,
    field(T`Port`, "port", { type: "number", min: 1, max: 65535, required: true, value: String(port) }, T`Celui que vous tapez dans le navigateur. Avec 443, l'adresse n'a pas de numéro : ce port doit d'abord être ouvert, comme expliqué dans « Ouvrir sans numéro de port ».`),
    warn,
  ], T`Enregistrer`, async (f, el) => {
    const v = f.get("source");
    if (!v) throw new Error(none.textContent);
    const r = await api("POST", "/api/web", { name: f.get("name"), port: Number(f.get("port")), [v.startsWith("c:") ? "certId" : "issuer"]: v.slice(2), force: !!warn.force });
    if (r.unknown) { warn.show(el, T`Enregistrer quand même`, unknownNote(r.unknown)); return; }
    await refresh(); d.close(); toast(v.startsWith("c:") ? T`Adresse enregistrée` : T`Adresse enregistrée, le certificat arrive dans quelques minutes`);
  }));
}
function webSection() {
  const w = S.web, c = w && S.certs.find((x) => x.id === w.certId);
  return [
    h("p", null, w ? (w.ready ? T`Ouvrez Certmanager à cette adresse :` : T`Le certificat est en cours de demande. En attendant, gardez l'adresse actuelle.`)
      : T`Donnez un vrai nom à Certmanager, comme https://certmanager.exemple.fr, pour l'ouvrir sans alerte du navigateur. Il n'y a rien d'autre à installer.`),
    w && h("p", null, h("a", { href: w.url }, w.url)),
    c && h("p", null, T`Certificat : ${c.name}` + (c.current ? ` (${certState(c)[1]})` : "")),
    h("details", null, h("summary", null, T`Ouvrir sans numéro de port`), h("div", { class: "stack" },
      h("p", null, T`Le port 443 doit être libre sur cette machine. Si Nginx ou un autre programme l'utilise déjà, gardez :8443.`),
      h("p", null, T`Dans compose.yaml, ajoutez ces lignes sous « ports ». La seconde renvoie http:// vers https://.`), copyBlock('      - "443:8443"\n      - "80:8443"'),
      h("p", null, T`Puis, dans le même dossier :`), copyBlock("docker compose up -d --wait"),
      h("p", null, T`Gardez le port 8443 : vos agents l'utilisent. Indiquez ensuite 443 comme port de l'adresse.`))),
    h("div", { class: "actions" },
      h("button", { class: w ? "btn" : "btn main", onclick: dlgWeb }, w ? T`Modifier` : T`Choisir une adresse`),
      w && h("button", { class: "btn danger", onclick: () => confirmDialog(T`Retirer l'adresse de l'interface`, T`Les navigateurs qui ont déjà ouvert ${w.url} pourront refuser cette adresse, sans possibilité de continuer. Vérifiez d'abord que vous pouvez ouvrir Certmanager par son adresse IP.`, T`Retirer`, async () => { await api("DELETE", "/api/web"); toast(T`Adresse de l'interface retirée`); await refresh(); }) }, T`Retirer`)),
  ];
}

// ---- Déconnexion après une période sans activité ----
const idleText = (n) => (n === 0 ? T`Pas de limite` : n % 60 ? T`${n} minutes` : plural(n / 60, T`heure`, T`heures`));
function idleSection() {
  return [
    h("p", null, S.idle ? T`Une personne qui n'utilise plus Certmanager est déconnectée après ${idleText(S.idle)}.` : T`Une page laissée ouverte reste connectée jusqu'à 8 heures.`),
    h("p", null, T`Dans tous les cas, il faut se reconnecter 8 heures après la connexion.`),
    h("div", { class: "actions" }, h("button", { class: S.idle ? "btn" : "btn main", onclick: dlgIdle }, T`Modifier`)),
  ];
}
function dlgIdle() {
  const list = [...new Set([5, 15, 30, 60, 120, 240, S.idle || 30])].sort((a, b) => a - b);
  const d = openDialog(T`Déconnexion automatique`, form([
    select(T`Durée sans activité`, "minutes", [...list, 0].map((n) => [n, idleText(n)]), {}, T`Sans souris ni clavier dans Certmanager. Ce choix vaut pour tous les comptes. Vos agents et vos clés API ne sont pas concernés.`),
  ], T`Enregistrer`, async (f) => {
    await api("POST", "/api/idle", { minutes: Number(f.get("minutes")) });
    await refresh(); d.close(); toast(T`Réglage enregistré`);
  }));
  d.querySelector("select").value = String(S.idle);
}

// ---- Port réservé aux agents, pour les machines extérieures ----
function dlgOutside() {
  const o = S.outside, warn = warning();
  const d = openDialog(T`Machines extérieures`, form([
    field(T`Nom`, "name", { required: true, value: o?.name || "", placeholder: T`agents.exemple.fr`, spellcheck: "false" }, T`Le nom public de ce serveur, ou son adresse IP publique si elle est fixe.`),
    field(T`Port`, "port", { type: "number", min: 1, max: 65535, required: true, value: String(o?.port || 8444) }, T`Celui que vous ouvrez sur votre box ou votre pare-feu.`),
    warn,
  ], T`Enregistrer`, async (f, el) => {
    const r = await api("POST", "/api/outside", { name: f.get("name"), port: Number(f.get("port")), force: !!warn.force });
    if (!r.url) {
      warn.show(el, T`Enregistrer quand même`, r.unknown ? unknownNote(r.unknown) : [],
        r.machines ? h("p", { class: "notice" }, T`Ces machines utilisent l'adresse actuelle et seront coupées : ${r.machines.join(", ")}. Lancez ensuite sur chacune la commande « move » affichée dans cette page.`) : []);
      return;
    }
    await refresh(); d.close(); toast(T`Port des agents réglé`);
  }));
}
const outsideOn = () => {
  const o = S.outside;
  if (!o?.open) return false;
  return o.status === "closed" ? T`Reste à ouvrir` : o.status === "unknown" ? T`À vérifier` : true;
};
function outsideSection() {
  const o = S.outside, ready = o?.status === "open" || o?.status === "direct";
  return [
    h("p", null, T`Pour relier des machines situées hors de votre réseau : un port réservé aux agents, qui n'affiche aucune page. Votre page de connexion reste sur votre réseau.`),
    o && !o.open && h("p", { class: "notice error" }, T`Le port 8444 ne s'est pas ouvert. La raison est dans « Journal ».`),
    o?.open && o.status === "closed" && h("p", { class: "notice error" }, h("b", null, T`Le port est encore fermé sur cette machine.`), " ", T`Tant que compose.yaml n'est pas modifié, aucune machine extérieure ne peut se connecter. Suivez l'étape 1 ci-dessous.`),
    o?.open && o.status === "unknown" && h("p", { class: "notice" }, T`Certmanager n'a pas pu vérifier si le port est ouvert sur cette machine. Suivez les étapes ci-dessous. Cet avertissement disparaît dès qu'une machine se connecte par ce port.`),
    o && h("p", null, T`Adresse donnée à ces machines : ${o.url}`),
    o && h("details", { open: !o.machines.length || o.status === "closed" }, h("summary", null, T`Ce qu'il faut régler chez vous`), h("div", { class: "stack" },
      ready ? h("p", null, o.status === "direct" ? T`1. Rien à changer dans compose.yaml : Certmanager utilise directement le réseau de cette machine.` : T`1. C'est fait : le port est ouvert sur cette machine.`)
        : [h("p", null, T`1. Dans compose.yaml, ajoutez cette ligne sous « ports ». Si elle y est déjà avec un # devant, retirez le #.`), copyBlock(`      - "${o.hostPort}:8444"`),
          h("p", null, T`Le premier nombre est le port ouvert sur cette machine. Le second reste toujours 8444. Si compose.yaml contient « network_mode: host », n'ajoutez rien.`),
          h("p", null, T`Puis, dans le même dossier :`), copyBlock("docker compose up -d --wait")],
      h("p", null, T`2. Dans votre DNS public, faites mener ${o.name} à votre adresse IP publique. Avec Cloudflare, laissez le nuage gris (« DNS only »).`),
      h("p", null, T`3. Sur votre box ou votre pare-feu, redirigez le port ${o.port} vers ce serveur, port ${o.hostPort}. Ne redirigez jamais le port 8443 : il affiche la page de connexion.`),
      h("p", null, T`4. Vérifiez depuis un téléphone, sans Wi-Fi ni VPN : après l'alerte du navigateur, l'adresse doit seulement répondre « 404 page not found ».`),
      h("p", null, T`5. Dans « Serveurs », cliquez sur « Ajouter un serveur », puis choisissez « Hors de votre réseau ».`))),
    o && h("details", null, h("summary", null, T`Faire passer une machine déjà reliée par cette adresse`), h("div", { class: "stack" },
      h("p", null, T`Mettez d'abord son agent à jour en 1.26, puis lancez cette commande sur la machine. Si l'adresse ne répond pas, rien n'est changé. Depuis votre réseau, ${o.url} doit aussi mener à ce serveur.`),
      h("p", null, "Linux"), copyBlock(`sudo certagent move --server ${o.url}`),
      h("p", null, T`Windows, dans PowerShell en administrateur`), copyBlock(`& "$env:ProgramFiles\\Certmanager\\certagent.exe" move --server ${o.url}`))),
    h("div", { class: "actions" },
      h("button", { class: o ? "btn" : "btn main", onclick: dlgOutside }, o ? T`Modifier` : T`Ouvrir un port pour les agents`),
      o && h("button", { class: "btn danger", onclick: () => confirmDialog(T`Fermer le port des agents`, T`Les machines extérieures ne pourront plus joindre ce serveur. Leurs certificats restent en place, mais ne seront plus renouvelés.` + (o.machines.length ? " " + T`Machines concernées : ${o.machines.join(", ")}.` : ""), T`Fermer le port`, async () => { await api("DELETE", "/api/outside"); toast(T`Port des agents fermé`); await refresh(); }) }, T`Fermer le port`)),
  ];
}

// ---- Autorité interne, reconnue par les agents ----
const lateWhy = {
  suspended: T`accès suspendu, à relier à nouveau`, offline: T`ne répond pas`,
  version: T`agent trop ancien, à mettre à jour en 1.21 ou plus récent`, wait: T`au prochain passage de l'agent`,
};
function serverCASection() {
  const c = S.serverCa, stuck = c.late.some((a) => a.why === "suspended" || a.why === "offline");
  return [
    h("p", null, T`Elle prouve à vos agents qu'ils parlent bien à ce serveur. Elle est valable jusqu'au ${fmtDate(c.until)}.`),
    c.phase === "ok" && h("p", null, T`Certmanager la remplacera tout seul à partir du ${fmtDate(c.renew)}, sans couper vos sites ni relier vos machines à nouveau.`),
    c.phase === "sending" && h("p", { role: "status" }, T`Remplacement en cours : les agents reçoivent la nouvelle. Le serveur change quand tous la connaissent, au plus tard le ${fmtDate(c.switchBy)}.`),
    c.phase === "after" && h("p", { role: "status" }, c.late.length ? T`Elle vient d'être remplacée. Les machines ci-dessous utilisent encore l'ancienne, valable jusqu'au ${fmtDate(c.oldUntil)}.` : T`Elle vient d'être remplacée, et tous les agents la connaissent. L'ancienne sera oubliée 90 jours après le changement.`),
    c.late.length > 0 && h("ul", { class: "list" }, c.late.map((a) => h("li", null, h("div", { class: "grow" }, h("b", null, a.name), h("p", null, lateWhy[a.why]))))),
    h("div", { class: "actions" },
      stuck && h("button", { class: "btn main", onclick: dlgRelink }, T`Relier à nouveau`),
      h("button", { class: "btn", onclick: dlgServerCA }, T`Remplacer maintenant`)),
  ];
}
function caYearsField(years, hint) {
  const f = select(T`Durée de l'autorité interne`, "years", [10, 20, 50].map((n) => [n, T`${n} ans`]), {}, hint);
  f.querySelector("select").value = years;
  return f;
}
function dlgServerCA() {
  const busy = S.serverCa.phase !== "ok", n = S.agents.length;
  const text = h("div", { class: "stack" });
  const show = (why) => text.replaceChildren(...(why === "stolen" ? [
    h("p", { class: "notice error" }, T`L'accès de tous vos serveurs est suspendu tout de suite (${n}). Il faudra lancer une commande sur chaque machine, la même pour toutes.`),
    h("p", null, T`C'est nécessaire : le voleur peut se faire passer pour Certmanager auprès de vos agents, donc rien ne peut leur être envoyé de façon sûre.`),
    h("p", null, T`Vos sites continuent de fonctionner, mais leurs certificats ne sont plus renouvelés tant que leur machine n'est pas reliée.`),
    h("p", null, T`Sécurisez d'abord ce serveur. Ensuite, remplacez aussi les certificats de vos sites : leurs clés ont pu être lues.`),
  ] : [
    h("p", null, T`Vos agents reçoivent la nouvelle autorité, puis le serveur change. Rien à faire sur vos machines, et aucune coupure.`),
    h("p", { class: "muted" }, T`Si vous avez ajouté l'ancienne autorité dans un navigateur ou un autre programme, ajoutez-y aussi la nouvelle avant la fin de l'ancienne.`),
  ]));
  show(busy ? "stolen" : "normal");
  const why = [["normal", T`Remplacement normal`], ["stolen", T`Elle a été volée, ou je le crains`]];
  const d = openDialog(T`Remplacer l'autorité interne`, form([
    choices(T`Raison`, "why", busy ? why.slice(1) : why, show), text,
    caYearsField(S.serverCa.years, T`Plus elle dure, plus longtemps un voleur de sa clé pourrait s'en servir. La suivante durera autant.`), confirmField(),
  ], T`Remplacer`, async (f) => {
    const stolen = f.get("why") === "stolen";
    await api("POST", "/api/server-ca/replace", { stolen, years: Number(f.get("years")), confirm: f.get("confirm") });
    await refresh(); d.close();
    if (stolen && S.agents.length) dlgRelink(); else toast(stolen ? T`Autorité interne remplacée` : T`Remplacement commencé`);
  }, true));
}

// ---- Nouvelle version du serveur ----
const GUIDE = "https://github.com/alexisltrn12/Certmanager-by-alcyber.fr#mettre-à-jour-le-serveur";
function serverUpdateButton() {
  const u = S.update;
  if (S.serverUpdate?.running) return h("button", { id: "update", class: "new", onclick: () => dlgUpdating(S.serverUpdate.version) }, icon("deploy"), h("span", null, T`Mise à jour en cours…`));
  if (!u || !u.version && !u.failed) return null;
  const text = u.version ? T`Version ${u.version} disponible` : T`Mises à jour non vérifiées`;
  return h("button", { id: "update", class: u.version ? "new" : "unknown", title: text, "aria-label": text, onclick: dlgUpdate }, icon(u.version ? "deploy" : "alert"), h("span", null, text));
}
function dlgUpdate() {
  const u = S.update, link = (cls, href, text) => h("a", { class: "btn " + cls, href, target: "_blank", rel: "noopener" }, text);
  if (!u.version) {
    openDialog(T`Mises à jour non vérifiées`, h("div", { class: "stack" },
      h("p", null, T`Ce serveur n'arrive pas à joindre GitHub : il ne peut pas savoir si une nouvelle version existe. Un nouvel essai a lieu toutes les cinq minutes.`),
      h("p", null, T`Certmanager continue de fonctionner. Sans Internet, seules les demandes et les renouvellements auprès d'une autorité en ligne, comme Let's Encrypt, échouent.`),
      h("p", null, T`Vous utilisez la version ${S.agentFiles.version}. Comparez-la avec la dernière version publiée, depuis un appareil relié à Internet.`),
      h("div", { class: "foot" }, link("", GUIDE, T`Mettre à jour sans Internet`), link("main", u.url, T`Voir les versions publiées`))));
    return;
  }
  const x = S.serverUpdate, news = link("", u.url, T`Voir les nouveautés`);
  const about = h("p", null, T`Publiée le ${fmtDate(u.published)}. Vous utilisez la version ${S.agentFiles.version}.`);
  if (x.ready) {
    const d = openDialog(T`Version ${u.version} disponible`, h("div", { class: "stack" }, about,
      x.error && h("p", { class: "notice" }, h("b", null, T`Le dernier essai a échoué, la version ${S.agentFiles.version} reste en service.`), "\n", capital(fromServer(x.error))),
      h("p", null, T`Certmanager s'arrête une minute environ. Vos sites continuent de fonctionner pendant ce temps.`),
      h("p", null, T`Vos données sont copiées juste avant. Si la nouvelle version ne démarre pas, l'ancienne revient toute seule.`)),
    form([], x.error ? T`Réessayer la mise à jour` : T`Mettre à jour maintenant`, async () => {
      await api("POST", "/api/server-update", { version: u.version });
      d.close(); dlgUpdating(u.version);
    }));
    d.querySelector("form .foot").prepend(news);
    return;
  }
  openDialog(T`Version ${u.version} disponible`, h("div", { class: "stack" }, about,
    h("details", null, h("summary", null, T`Mettre à jour d'ici, avec un bouton`), h("div", { class: "stack" }, updaterSetup())),
    h("p", null, T`Sauvegardez d'abord les données de Certmanager.`),
    h("p", null, T`Ensuite, sur la machine qui héberge Docker, dans le dossier de compose.yaml :`), copyBlock("docker compose pull && docker compose up -d --wait"),
    h("p", { class: "muted" }, T`Cette page se recharge seule une fois le serveur à jour. Les agents se mettent à jour après, dans « Serveurs ».`),
    h("div", { class: "foot" }, link("", GUIDE, T`Mode d'emploi`), news)));
}
// Installation du programme de mise à jour : une seule fois, sur la machine du serveur.
function updaterSetup() {
  const v = S.agentFiles.version, image = `ghcr.io/alexisltrn12/certmanager:${v}`, bin = "/usr/local/bin/certupdater";
  return [
    h("p", null, T`Une commande à lancer une seule fois installe un petit programme à côté de Certmanager. Lui seul a le droit de le remplacer, et il n'accepte que les versions officielles, signées.`),
    h("p", null, T`Sur la machine qui héberge Docker, connecté en root :`),
    copyBlock(`docker run --rm --entrypoint cat ${image} ${bin} > ${bin}.new && chmod 755 ${bin}.new && mv ${bin}.new ${bin} && certupdater install`),
  ];
}
function updaterSection() {
  const x = S.serverUpdate, u = S.update;
  return x.ready ? [
    h("p", null, T`Certmanager ${S.agentFiles.version} se met à jour d'ici, avec un bouton.`),
    !u && h("p", null, T`La recherche de nouvelles versions est désactivée dans la configuration du serveur : le bouton ne peut pas s'afficher.`),
    u && h("p", { class: "muted" }, u.version ? T`Version ${u.version} disponible` : u.failed ? T`Mises à jour non vérifiées` : T`Vous serez prévenu dans le menu dès qu'une nouvelle version sort.`),
    u?.version && h("div", { class: "actions" }, h("button", { class: "btn main", onclick: dlgUpdate }, T`Mettre à jour`)),
  ] : updaterSetup();
}
// Suivi : le serveur s'arrête en route, et la session avec lui.
const UPDATED_KEY = "certmanager-update";
const updateSteps = [["download", T`Télécharger et vérifier la nouvelle version`], ["install", T`Copier les données, puis démarrer la nouvelle version`]];
function dlgUpdating(target) {
  const box = h("div", { class: "stack", role: "status" });
  const d = openDialog(T`Mise à jour en version ${target}`, box);
  let step = "download";
  const show = () => {
    const at = updateSteps.findIndex(([k]) => k === step);
    box.replaceChildren(h("ul", { class: "list" }, updateSteps.map(([, text], i) => h("li", { "aria-current": i === at && "step" }, icon(i < at ? "check" : i === at ? "clock" : "arrow", i > at ? "muted" : ""), h("div", { class: "grow" }, i === at ? h("b", null, text) : h("span", { class: i > at && "muted" }, text))))),
      h("p", { class: "muted" }, T`Vous pouvez fermer cette fenêtre : la mise à jour continue. Il faudra vous connecter de nouveau à la fin.`));
  };
  show();
  try { sessionStorage.setItem(UPDATED_KEY, target); } catch { /* stockage refusé : pas de message à la fin */ }
  const poll = async () => {
    if (!d.isConnected) return;
    let r, x;
    try { r = await fetch("/api/state", { headers: { "X-Certmanager": "1" } }); x = await r.json(); } catch { /* arrêté */ }
    if (r?.status === 401) { location.reload(); return; } // il a redémarré
    if (!r?.ok) { step = "install"; }
    else if (x.serverUpdate?.running) step = !x.serverUpdate.step || x.serverUpdate.step === "download" ? "download" : "install";
    else { S = x; d.close(); updateResult(); return; } // refusée avant l'arrêt
    show();
    setTimeout(poll, 1500);
  };
  setTimeout(poll, 1500);
}
// Après la reconnexion, dit comment la mise à jour demandée depuis cet onglet s'est terminée.
function updateResult() {
  let target = null;
  try { target = sessionStorage.getItem(UPDATED_KEY); } catch { /* stockage refusé */ }
  if (!target || !isAdmin() || S.serverUpdate.running) return;
  sessionStorage.removeItem(UPDATED_KEY);
  if (S.agentFiles.version === target) toast(T`Certmanager est à jour, en version ${target}`);
  else if (S.update?.version) dlgUpdate();
}

// ---- Cadre ----
const DOCS = "https://certmanager.fr/documentation/";
const pages = { certificats: [T`Certificats`, pageCerts], serveurs: [T`Serveurs`, pageAgents], discovery: ["SSL Discovery", pageDiscovery], deploiements: [T`Déploiements`, pageDeploy], journal: [T`Journal`, pageLog], reglages: [T`Réglages`, pageSettings] };
const pageIcons = { certificats: "cert", serveurs: "server", discovery: "radar", deploiements: "deploy", journal: "log", reglages: "settings" };
let shown = "";
function render() {
  if (!S) return;
  const key = pages[location.hash.slice(1)] ? location.hash.slice(1) : "certificats";
  const alerts = { certificats: manualCerts() + failedCerts(), serveurs: S.agents.filter((a) => !a.online || a.suspended || a.newAddresses?.length || a.clones?.some((c) => !c.waiting)).length, deploiements: failedDeploys() };
  const nav = h("header", { class: "side" },
    h("a", { class: "brand", href: "#certificats", "aria-label": T`Certmanager, accueil` }, logo(), h("span", null, "Certmanager")),
    h("nav", { "aria-label": T`Pages` }, Object.entries(pages).map(([k, [t]]) => h("a", { class: "item", id: "nav-" + k, href: "#" + k, title: t, "aria-label": alerts[k] ? `${t} (${alerts[k]})` : t, "aria-current": k === key && "page" },
      icon(pageIcons[k]), h("span", null, t), alerts[k] > 0 && h("span", { class: "badge" }, String(alerts[k]))))),
    h("div", { class: "account" },
      h("p", null, h("b", null, S.login || T`Administrateur local`), S.login && [ROLES[S.role], h("br")], `Certmanager ${S.agentFiles.version}`),
      serverUpdateButton(),
      h("a", { class: "item", id: "docs", href: DOCS, target: "_blank", rel: "noreferrer", title: T`Documentation`, "aria-label": T`Documentation` }, icon("book"), h("span", null, T`Documentation`)),
      h("button", { id: "theme", title: T`Changer de thème`, "aria-label": T`Changer de thème`, onclick: () => {
        theme.set(document.documentElement.dataset.theme === "dark" ? "light" : "dark"); render();
      } }, icon("moon", "to-dark"), icon("sun", "to-light"), h("span", null, T`Changer de thème`)),
      h("button", { title: T`Se déconnecter`, "aria-label": T`Se déconnecter`, onclick: async () => { try { await api("POST", "/api/logout"); } catch { /* session déjà fermée */ } S = null; renderLogin(); } }, icon("out"), h("span", null, T`Se déconnecter`))));
  // La page est redessinée en entier : le champ ou le bouton utilisé garde sa place.
  const used = document.activeElement?.id, caret = used && document.activeElement.selectionStart;
  $app.replaceChildren(nav, h("main", { class: shown !== key && "enter" },
    S.trial && h("p", { class: "notice trial", role: "status" }, h("b", null, T`Essai de restauration.`), " ", T`Cette copie n'a pas de réseau et sera effacée. On peut tout consulter et exporter une clé, mais rien changer. Vos serveurs y sont affichés absents : c'est normal.`),
    pages[key][1]()));
  const again = used && document.getElementById(used);
  if (again) { again.focus({ preventScroll: true }); if (caret != null) again.setSelectionRange(caret, caret); }
  document.title = `${pages[key][0]} - Certmanager`;
  if (shown && shown !== key) window.scrollTo(0, 0);
  shown = key;
}
// Un cadran de 90 jours autour du logo, et les machines qui reçoivent leurs certificats.
function scene() {
  const ticks = Array.from({ length: 90 }, (_, i) => svg("path", { class: "tick" + (i % 30 ? "" : " long"), d: `M400 ${i % 30 ? 122 : 108}V140`, transform: `rotate(${i * 4} 400 400)` }));
  const machine = (x, y, ok) => svg("g", { class: "machine", transform: `translate(${x} ${y})` },
    svg("rect", { class: "shade", x: -48, y: -38, width: 112, height: 96, rx: 14 }),
    svg("rect", { class: "box", x: -56, y: -48, width: 112, height: 96, rx: 14 }),
    [-34, 6].map((t) => [svg("rect", { class: "lid", x: -44, y: t, width: 88, height: 30, rx: 7 }), svg("rect", { class: "slot", x: -34, y: t + 12, width: 38, height: 6, rx: 3 }), svg("circle", { class: "slot", cx: 30, cy: t + 15, r: 4 })]).flat(),
    svg("circle", { class: ok ? "ok" : "late", cx: 54, cy: -46, r: 21 }),
    svg("path", { class: "tock", d: ok ? "M45 -46l6.5 7L63 -53" : "M54 -56v10l7 5" }));
  const spots = [[118, 214, true], [690, 196, true], [92, 560, false], [716, 540, true]];
  return h("div", { class: "scene" }, svg("svg", { viewBox: "0 0 800 800", "aria-hidden": "true" },
    svg("circle", { class: "halo", cx: 400, cy: 400, r: 390 }), svg("circle", { class: "halo", cx: 400, cy: 400, r: 300 }), svg("circle", { class: "halo", cx: 400, cy: 400, r: 215 }),
    ticks, svg("g", { class: "hand" }, svg("circle", { class: "late", cx: 400, cy: 124, r: 11 })),
    spots.map(([x, y]) => svg("path", { class: "wire", d: `M${x} ${y}L400 400` })),
    svg("circle", { class: "box", cx: 400, cy: 400, r: 172 }),
    svg("g", { transform: "translate(400 400) scale(1.18) translate(-124 -128)" }, svg("path", { class: "ring", d: RING }), svg("path", { class: "key", d: KEYHOLE })),
    spots.map((p) => machine(...p))),
    h("p", null, T`Obtient, installe et renouvelle vos certificats TLS.`));
}
function openGate() {
  document.querySelectorAll("dialog").forEach((d) => d.remove());
  shown = "";
  document.title = "Certmanager";
  $app.replaceChildren(h("div", { class: "login" }, scene(), h("div", { class: "gate" })));
}
async function renderLogin(note) {
  openGate();
  const o = await api("GET", "/api/login").catch(() => ({}));
  if (S) return;
  $app.querySelector(".gate").replaceChildren(form([
    h("h1", { class: "brand" }, logo(), "Certmanager"),
    note && h("p", { class: "notice", role: "status" }, note),
    field(T`Identifiant`, "login", { required: true, autocomplete: "username", autocapitalize: "none", spellcheck: "false" }, o.ldap && T`Celui de l'annuaire, ou « admin » pour le compte administrateur local.`),
    field(T`Mot de passe`, "password", { type: "password", required: true, autocomplete: "current-password" }),
  ], T`Se connecter`, async (f) => { 
    const body = { login: f.get("login"), password: f.get("password") };
    const r = await api("POST", "/api/login", body);
    if (r.totp) renderCode(body); else await refresh();
  }), h("select", { class: "lang", "aria-label": T`Langue`, onchange: (e) => {
    if (!setLang(e.target.value)) toast(T`Ce navigateur ne garde pas les réglages : la langue ne peut pas être changée`);
  } }, Object.entries(LANGS).map(([v, t]) => h("option", { value: v, lang: v, selected: v === LANG }, t))),
  h("a", { href: DOCS, target: "_blank", rel: "noreferrer" }, T`Documentation`));
  $app.querySelector("input").focus();
}
// Première connexion : le mot de passe de départ doit être remplacé avant d'aller plus loin.
function renderFirst(chooseCa) {
  openGate();
  $app.querySelector(".gate").replaceChildren(form([
    h("h1", { class: "brand" }, logo(), "Certmanager"),
    h("p", null, T`Première connexion : remplacez le mot de passe de départ par le vôtre.`),
    h("input", { name: "login", value: "admin", autocomplete: "username", hidden: true }), // pour les gestionnaires de mots de passe
    field(T`Nouveau mot de passe`, "next", { type: "password", required: true, minlength: 12, autocomplete: "new-password" }, T`12 caractères au minimum.`),
    field(T`Nouveau mot de passe, encore une fois`, "again", { type: "password", required: true, autocomplete: "new-password" }),
    chooseCa && caYearsField(10, T`Certmanager a sa propre autorité, qui prouve à vos serveurs qu'ils parlent bien à lui. Il la remplace tout seul un an avant la fin : dans le doute, gardez 10 ans.`),
  ], T`Enregistrer et continuer`, async (f) => {
    if (f.get("next") !== f.get("again")) throw new Error(T`Les deux nouveaux mots de passe sont différents.`);
    await api("POST", "/api/password", { next: f.get("next"), caYears: Number(f.get("years")) });
    await refresh(); toast(T`Mot de passe changé`);
  }));
  $app.querySelector("input:not([hidden])").focus();
}
// Première connexion d'un compte de l'annuaire : la double authentification est exigée avant d'aller plus loin.
async function renderEnroll(login) {
  const r = await api("POST", "/api/totp/setup", {});
  openGate();
  const gate = $app.querySelector(".gate");
  gate.replaceChildren(form([
    h("h1", { class: "brand" }, logo(), "Certmanager"),
    h("p", null, T`Bonjour ${login}. Activez la double authentification pour continuer : un code vous sera demandé à chaque connexion.`),
    h("p", { class: "muted" }, T`Il vous faut une application comme Google Authenticator, Microsoft Authenticator, Aegis ou Bitwarden.`),
    ...scanFields(r),
  ], T`Activer et continuer`, async (f) => {
    const x = await api("POST", "/api/totp/enable", { code: f.get("code") });
    await refresh(); dlgRecovery(x.codes);
  }));
  gate.querySelector("input[name=code]").focus();
}
// Deuxième étape de la connexion, quand la double authentification est active.
function renderCode(body) {
  let backup = false;
  const show = () => {
    const f = form([
      h("h1", { class: "brand" }, logo(), "Certmanager"),
      backup ? field(T`Code de secours`, "code", { required: true, maxlength: 24, placeholder: "XXXX-XXXX-XXXX-XXXX" }, T`Chaque code ne sert qu'une fois.`)
        : field(T`Code à 6 chiffres`, "code", { required: true, inputmode: "numeric", autocomplete: "one-time-code", maxlength: 7 }, T`Celui affiché par votre application d'authentification.`),
      h("button", { class: "btn plain", type: "button", onclick: () => { backup = !backup; show(); } }, backup ? T`Utiliser l'application` : T`Utiliser un code de secours`),
      backup && h("p", { class: "muted" }, body.login.trim().toLowerCase() === "admin" ? T`Plus aucun code ? Voir « Double authentification (TOTP) » dans la documentation.`
        : T`Plus aucun code ? Demandez à un administrateur de réinitialiser votre double authentification, dans « Réglages ».`),
    ], T`Se connecter`, async (x) => { await api("POST", "/api/login", { ...body, code: x.get("code") }); await refresh(); });
    $app.querySelector(".gate").replaceChildren(f);
    f.querySelector("input").focus();
  };
  show();
}
window.addEventListener("hashchange", () => { document.querySelectorAll("dialog").forEach((d) => d.close()); render(); if (S && onDiscovery()) refresh().catch((e) => toast(e.message)); });
// ---- Inactivité ----
// Le serveur ferme la session ; la page lui signale seulement que la personne est là, même si elle ne fait que lire ou écrire.
let lastInput = Date.now(), lastSignal = 0, checking = false, pointer = "";
const idleOver = () => !!S?.idle && Date.now() - lastInput >= S.idle * 60e3;
async function stillOpen() { // sinon, api affiche la page de connexion
  if (checking) return false;
  checking = true;
  try { await api("POST", "/api/activity", undefined, true); return true; } catch { return false; } finally { checking = false; }
}
async function onInput(e) {
  if (e.type === "pointermove") { // un navigateur en envoie aussi quand la page bouge sous une souris immobile
    const at = e.screenX + "," + e.screenY;
    if (at === pointer) return;
    pointer = at;
  }
  if (!idleOver() || await stillOpen()) lastInput = Date.now(); // encore ouverte : un autre onglet a servi entre-temps
}
["pointerdown", "pointermove", "keydown", "wheel", "touchmove"].forEach((t) => addEventListener(t, onInput, { capture: true, passive: true }));
setInterval(() => {
  if (!S) return;
  if (idleOver()) stillOpen();
  else if (lastInput > lastSignal) { lastSignal = Date.now(); api("POST", "/api/activity").catch(() => {}); }
}, 20000);

// Actualisation discrète : jamais pendant une saisie.
setInterval(async () => {
  if (!S || document.hidden || document.querySelector("dialog") || $app.contains(document.activeElement) && document.activeElement.matches("input:not([id]), select, button:not([id])")) return;
  try { const x = await api("GET", statePath(), undefined, true); if (x.mustChange || x.mustEnroll) { await refresh(); return; } S = x; if (document.querySelector("dialog")) return; if (outdated()) location.reload(); else { render(); updateResult(); } } catch { /* prochain essai dans 10 s */ }
}, 10000);

refresh().catch((e) => { if (!document.querySelector(".login")) { renderLogin(); toast(e.message); } });
