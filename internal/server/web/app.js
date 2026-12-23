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
// Logo tracé dans la page, pour suivre les couleurs du thème clair ou sombre. Même dessin que icon.svg.
function logo() {
  const svg = (tag, props, ...kids) => {
    const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
    for (const [k, v] of Object.entries(props)) el.setAttribute(k, v);
    el.append(...kids);
    return el;
  };
  return svg("svg", { class: "logo", viewBox: "16 16 210 224", "aria-hidden": "true" },
    svg("path", { class: "ring", d: "M194.49 42.89A108 108 0 1 0 213.11 194.49L187.89 174.79A76 76 0 1 1 174.79 68.11ZM202.25 24.84L159.15 80.01L221.92 92.25Z" }),
    svg("path", { class: "key", d: "M128 88a24 24 0 0 1 12 44.8L147 168H109L116 132.8A24 24 0 0 1 128 88Z" }));
}
const $app = document.getElementById("app");
const DAY = 864e5;
const fmtDate = (d) => new Date(d).toLocaleDateString("fr-FR", { day: "numeric", month: "long", year: "numeric" });
const fmtTime = (d) => new Date(d).toLocaleString("fr-FR", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" });
const plural = (n, one, many) => `${n} ${n > 1 ? many : one}`;

let S = null; // dernier état reçu
let toastTimer;
function toast(msg) {
  const t = document.getElementById("toast");
  t.textContent = msg;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (t.textContent = ""), 5000);
}

async function api(method, path, body) {
  let r;
  try {
    r = await fetch(path, {
      method,
      headers: { "Content-Type": "application/json", "X-Certmanager": "1" },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw new Error("Le serveur ne répond pas. Vérifiez qu'il est démarré.");
  }
  const j = await r.json().catch(() => ({}));
  if (r.status === 401 && path !== "/api/login") {
    S = null;
    renderLogin();
  }
  if (!r.ok) throw new Error(capital(j.error || `Erreur ${r.status}`));
  return j;
}
const capital = (s) => s.charAt(0).toUpperCase() + s.slice(1);

async function refresh() {
  S = await api("GET", statePath());
  render();
}
const onDiscovery = () => location.hash === "#discovery";
const statePath = () => "/api/state" + (onDiscovery() ? "?discovery" : "");

// ---- Fenêtres et formulaires ----
function openDialog(title, ...content) {
  const d = h("dialog", { "aria-label": title, onclose: () => { d.remove(); if (S) render(); } },
    h("div", { class: "title" }, h("h2", null, title),
      h("button", { class: "btn plain", type: "button", onclick: () => d.close() }, "Fermer")),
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
const select = (label, name, opts, attrs = {}) =>
  h("label", null, label, h("select", { name, ...attrs }, opts.map(([v, t]) => h("option", { value: v }, t))));

function confirmDialog(title, text, label, fn) {
  const d = openDialog(title, form(h("p", null, text), label, async () => { await fn(); d.close(); }, true));
}
function copyBlock(text) {
  const btn = h("button", { class: "btn", type: "button", onclick: async () => {
    try { await navigator.clipboard.writeText(text); toast("Copié"); }
    catch { toast("Copie impossible : sélectionnez le texte à la main"); }
  } }, "Copier");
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
function certState(c) {
  if (!c.current) return c.busy ? ["muted", "Demande en cours"] : c.csr ? ["muted", "Attend la réponse"] : ["bad", "Échec"];
  const d = daysLeft(c);
  if (d <= 0) return ["bad", "Expiré"];
  const n = Math.floor(d), txt = n < 1 ? "Moins d'un jour" : plural(n, "jour", "jours");
  if (c.renewAt && !c.lastError) return ["good", txt];
  return [d <= 7 ? "bad" : d <= 30 || c.lastError ? "soon" : "good", txt];
}
function sourceText(c) {
  if (c.source === "issuer") return c.issuer;
  return c.source === "csr" ? "CSR signée par une autorité externe" : "Importé";
}

function track(c, cls) {
  if (!c.current) return h("div", { class: "track" });
  const pct = (d) => Math.max(0, Math.min(100, (d / 90) * 100)) + "%";
  const d = daysLeft(c), ren = c.renewAt && (new Date(c.renewAt) - new Date(S.now)) / DAY;
  return h("div", { class: "track", "aria-hidden": "true" },
    h("div", { class: `bar ${cls} ${d > 90 ? "over" : ""}`, vars: { "--w": pct(d) } }),
    ren != null && ren >= 0 && ren <= 90 && h("div", { class: "mark", vars: { "--x": pct(ren) } }));
}

function pageCerts() {
  const rows = [...S.certs].sort((a, b) => (a.current ? daysLeft(a) : -1) - (b.current ? daysLeft(b) : -1) || a.name.localeCompare(b.name));
  const manual = rows.filter((c) => c.current && !c.renewAt && daysLeft(c) <= 30).length;
  const failed = rows.filter((c) => c.lastError).length + S.deployments.filter((d) => d.status === "failed").length;
  const todo = [manual && plural(manual, "certificat à renouveler à la main", "certificats à renouveler à la main"),
    failed && plural(failed, "échec à corriger", "échecs à corriger")].filter(Boolean).join(" et ");
  return [
    h("div", { class: "head" },
      h("div", null, h("h1", null, "Certificats"), rows.length > 0 && h("p", null, todo ? capital(todo) + "." : "Tout est en ordre.")),
      h("div", { class: "actions" },
        h("button", { class: "btn", onclick: () => dlgImport() }, "Importer"),
        h("button", { class: "btn", onclick: dlgCSR }, "Créer une CSR"),
        h("button", { class: "btn main", onclick: dlgIssue }, "Demander un certificat"))),
    rows.length === 0
      ? h("div", { class: "sheet empty" }, h("h2", null, "Aucun certificat pour l'instant"),
          h("p", null, "Demandez-en un auprès d'une source configurée, importez un fichier PFX ou PEM que vous avez déjà, ou créez une CSR à faire signer."))
      : h("div", null,
          h("div", { class: "sheet" },
            h("div", { class: "row axis" }, h("span", null, "Certificat"),
              h("div", { class: "scale" }, [["Aujourd'hui", 0], ["30 jours", 33.33], ["60 jours", 66.67], ["90 jours", 100]].map(([t, x]) => {
                const s = h("span", null, t); s.style.left = x + "%"; return s;
              })),
              h("span", { class: "when" }, "Validité restante")),
            rows.map((c) => {
              const [cls, txt] = certState(c);
              return h("button", { class: "row", onclick: () => dlgCert(c.id) },
                h("div", null, h("b", null, c.name), h("small", null, h("span", null, c.domains.join(", ")))),
                track(c, cls), h("span", { class: "when " + cls }, txt));
            })),
          rows.some((c) => c.renewAt) && h("p", { class: "legend" }, h("i"), "Renouvellement automatique prévu")),
  ];
}

const keyTypes = [["rsa2048", "RSA 2048 (compatible partout)"], ["ecdsa", "ECDSA P-256 (plus rapide)"], ["rsa4096", "RSA 4096"]];
const domainsField = () => area("Noms de domaine", "domains", { required: true, placeholder: "www.exemple.fr\nexemple.fr" }, "Un par ligne. Le premier devient le nom principal. Avec Cloudflare, *.exemple.fr est possible.");
const splitDomains = (f) => f.get("domains").split(/[\s,;]+/).filter(Boolean);

function dlgIssue() {
  if (!S.issuers.length) {
    openDialog("Demander un certificat", h("div", { class: "stack" }, h("p", null, "Aucune source n'est configurée. La plus simple : Let's Encrypt avec votre compte Cloudflare."), h("div", { class: "foot" }, h("button", { class: "btn main", onclick: () => { document.querySelector("dialog").close(); dlgCloudflare(); } }, "Ajouter Cloudflare"))));
    return;
  }
  const d = openDialog("Demander un certificat", form([
    select("Source", "issuer", S.issuers.map((i) => [i.name, i.name])),
    domainsField(),
    h("div", { class: "two" }, field("Nom affiché", "name", {}, "Par défaut, le premier domaine."), select("Type de clé", "keyType", keyTypes)),
  ], "Demander le certificat", async (f) => {
    await api("POST", "/api/certs/issue", { name: f.get("name"), issuer: f.get("issuer"), domains: splitDomains(f), keyType: f.get("keyType") });
    d.close(); toast("Demande envoyée"); await refresh();
    setTimeout(() => S && refresh().catch(() => {}), 3000);
  }));
}

function dlgCSR() {
  const d = openDialog("Créer une CSR", form([
    h("p", { class: "muted" }, "La clé privée est créée et gardée sur ce serveur. Vous transmettez la CSR à votre autorité, puis vous collez ici le certificat reçu."),
    domainsField(),
    h("div", { class: "two" }, field("Nom affiché", "name", {}, "Par défaut, le premier domaine."), select("Type de clé", "keyType", keyTypes),
      field("Organisation (facultatif)", "org"), field("Pays (facultatif)", "country", { maxlength: 2, placeholder: "FR" })),
  ], "Créer la CSR", async (f) => {
    const r = await api("POST", "/api/certs/csr", { name: f.get("name"), domains: splitDomains(f), keyType: f.get("keyType"), org: f.get("org"), country: f.get("country") });
    await refresh(); d.close(); dlgCert(r.id);
  }));
}

function dlgImport(cert) {
  const pfxPart = h("div", { class: "two" }, field("Fichier PFX ou P12", "pfx", { type: "file", accept: ".pfx,.p12" }), field("Mot de passe du fichier", "password", { type: "password", autocomplete: "new-password" }));
  const pemPart = h("div", { class: "two" }, field("Certificat et chaîne", "pem", { type: "file", accept: ".pem,.crt,.cer" }), field("Clé privée", "key", { type: "file", accept: ".pem,.key" }, "Inutile si elle est dans le même fichier."));
  pemPart.hidden = true;
  const fmt = select("Format", "fmt", [["pfx", "PFX / P12"], ["pem", "PEM"]], { onchange: (e) => { pfxPart.hidden = e.target.value !== "pfx"; pemPart.hidden = !pfxPart.hidden; } });
  const d = openDialog(cert ? `Nouvelle version de ${cert.name}` : "Importer un certificat", form([
    cert && h("p", { class: "muted" }, "Elle sera installée automatiquement sur tous les serveurs qui utilisent ce certificat."),
    !cert && field("Nom affiché", "name", {}, "Par défaut, le premier domaine du certificat."), fmt, pfxPart, pemPart,
  ], "Importer", async (f, el) => {
    const body = { certId: cert ? cert.id : "", name: f.get("name") || "" };
    if (f.get("fmt") === "pfx") {
      if (!el.pfx.files[0]) throw new Error("Choisissez un fichier PFX.");
      body.pfx = await fileB64(el.pfx.files[0]);
      body.password = f.get("password");
    } else {
      body.pem = await pickFile(el.pem);
      body.key = await pickFile(el.key);
      if (!body.pem) throw new Error("Choisissez le fichier du certificat.");
    }
    await api("POST", "/api/certs/import", body);
    d.close(); toast("Certificat importé"); await refresh();
  }));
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
  const d = openDialog(c.name, h("div", { class: "stack" },
    c.lastError && h("p", { class: "notice" }, c.lastError),
    h("dl", null,
      h("dt", null, "Domaines"), h("dd", null, c.domains.join(", ")),
      h("dt", null, "Source"), h("dd", null, sourceText(c)),
      v && [h("dt", null, "Émis par"), h("dd", null, v.issuerCn),
        h("dt", null, "Valable"), h("dd", null, `du ${fmtDate(v.notBefore)} au ${fmtDate(v.notAfter)}`),
        c.renewAt && [h("dt", null, "Renouvellement"), h("dd", null, `automatique, le ${fmtDate(c.renewAt)}`)],
        h("dt", null, "Empreinte SHA-256"), h("dd", null, v.fingerprint),
        h("dt", null, "Empreinte Windows"), h("dd", null, v.thumbprint)]),
    c.csr && h("div", { class: "stack section" }, h("h3", null, "CSR à faire signer"), copyBlock(c.csr),
      form(area("Certificat reçu", "pem", { required: true, placeholder: "-----BEGIN CERTIFICATE-----" }, "Collez aussi les certificats intermédiaires fournis."), "Enregistrer le certificat", async (f) => {
        await api("POST", `/api/certs/${id}/complete`, { pem: f.get("pem") });
        d.close(); toast("Certificat enregistré"); await refresh();
      })),
    c.source === "issuer" && v && h("div", { class: "section" }, form(h("div", { class: "two" },
      h("label", { class: "check" }, h("input", { type: "checkbox", name: "auto", checked: c.autoRenew }), "Renouveler automatiquement"),
      field("Jours avant l'expiration", "days", { type: "number", min: 0, max: 365, value: String(c.renewDays) }, "0 : au dernier tiers de la validité.")),
    "Enregistrer les réglages", async (f) => {
      await api("POST", `/api/certs/${id}/settings`, { autoRenew: f.has("auto"), renewDays: Number(f.get("days")) });
      await refresh(); d.close(); toast("Réglages enregistrés");
    })),
    v && h("div", { class: "stack section" }, h("h3", null, "Installé sur"),
      deps.length ? h("ul", { class: "list" }, deps.map((x) => deployItem(x, false))) : h("p", { class: "muted" }, "Aucun serveur pour l'instant.")),
    h("div", { class: "foot" },
      act("Supprimer", () => { d.close(); confirmDialog("Supprimer le certificat", `${c.name} et sa clé privée seront effacés de ce serveur, sans retour possible.`, "Supprimer", async () => { await api("DELETE", `/api/certs/${id}`); toast("Certificat supprimé"); await refresh(); }); }, "danger"),
      v && act("Exporter", () => { d.close(); dlgExport(c); }),
      c.source === "import" && act("Importer la nouvelle version", () => { d.close(); dlgImport(c); }),
      c.source === "csr" && !c.csr && act("Créer la CSR de renouvellement", async () => { await api("POST", `/api/certs/${id}/renew`); await refresh(); d.close(); dlgCert(id); }),
      c.source === "issuer" && act(v ? "Renouveler maintenant" : "Réessayer", async () => { await api("POST", `/api/certs/${id}/renew`); d.close(); toast("Demande envoyée"); setTimeout(() => refresh().catch(() => {}), 2000); }),
      v && act("Installer sur un serveur", () => { d.close(); dlgDeploy(id); }, "main"))));
}

const confirmField = () => field(S.login ? `Votre mot de passe (${S.login})` : "Votre mot de passe administrateur", "confirm", { type: "password", required: true, autocomplete: "current-password" }, "Redemandé par sécurité.");
const exportFormats = [["pfx", "PFX, avec la clé privée (Windows, Java)"], ["pfx-legacy", "PFX pour anciens systèmes, avec la clé privée"],
  ["zip", "ZIP : certificat, chaîne et clé privée séparés"], ["pem", "PEM : tout dans un seul fichier, avec la clé privée"], ["public", "Certificat et chaîne seulement, sans clé privée"]];
const exportHints = {
  pfx: "Chiffré en AES-256. Lisible par Windows Server 2019, Windows 10 et plus récents.",
  "pfx-legacy": "Pour Windows Server 2016 et plus anciens. Son chiffrement est ancien : effacez le fichier après l'import.",
  zip: "Pour Nginx, Apache et la plupart des équipements. La clé privée n'est pas chiffrée dans ce fichier : effacez-le après usage.",
  pem: "Pour HAProxy, par exemple. La clé privée n'est pas chiffrée dans ce fichier : effacez-le après usage.",
  public: "Ce fichier peut être partagé sans risque.",
};
function dlgExport(c) {
  const hint = h("p", { class: "muted" });
  const pfx = h("div", { class: "two" }, field("Mot de passe du fichier PFX", "password", { type: "password", autocomplete: "new-password" }, "8 caractères au minimum. Il sera demandé à l'import."),
    field("Encore une fois", "again", { type: "password", autocomplete: "new-password" }));
  const keep = h("label", { class: "check" }, h("input", { type: "checkbox", name: "keep" }), S.pfxDefault ? "En faire le nouveau mot de passe par défaut" : "Garder comme mot de passe par défaut pour les prochains PFX");
  const which = select("Mot de passe du fichier PFX", "which", [["default", "Mot de passe par défaut"], ["new", "En créer un autre"]], { onchange: () => sync() });
  if (!S.pfxDefault) which.lastChild.value = "new";
  const mine = h("div", null, confirmField());
  const fmt = select("Format", "format", exportFormats, { onchange: () => sync() });
  function sync() {
    const v = fmt.lastChild.value, isPfx = v.startsWith("pfx"), own = isPfx && which.lastChild.value === "new";
    hint.textContent = exportHints[v];
    which.hidden = !isPfx || !S.pfxDefault;
    pfx.hidden = keep.hidden = !own;
    mine.hidden = v === "public";
    pfx.querySelectorAll("input").forEach((i) => { i.required = own; });
    mine.querySelector("input").required = v !== "public";
  }
  const d = openDialog(`Exporter ${c.name}`, form([fmt, hint, which, pfx, keep, mine], "Télécharger", async (f) => {
    const format = f.get("format"), name = safeName(c.name);
    if (format === "public") download(name + ".crt", c.current.pem);
    else {
      const own = format.startsWith("pfx") && f.get("which") === "new";
      if (own && f.get("password") !== f.get("again")) throw new Error("Les deux mots de passe du fichier sont différents.");
      const x = await api("POST", `/api/certs/${c.id}/export`, { format, password: own ? f.get("password") : "", useDefault: !own, saveDefault: own && f.has("keep"), confirm: f.get("confirm") });
      download(name + x.ext, fromB64(x.data), "application/octet-stream");
    }
    d.close(); toast("Certificat exporté"); await refresh();
  }));
  sync();
}

function dlgPfxPassword() {
  const d = openDialog("Mot de passe PFX par défaut", form([
    h("p", { class: "muted" }, "Il sera proposé à chaque export PFX. Il est chiffré ici et ne sera plus affiché : notez-le dans votre gestionnaire de mots de passe."),
    S.pfxDefault && h("p", { class: "muted" }, "Les fichiers déjà exportés gardent l'ancien mot de passe."),
    h("div", { class: "two" }, field("Mot de passe", "password", { type: "password", required: true, minlength: 8, autocomplete: "new-password" }, "8 caractères au minimum."),
      field("Encore une fois", "again", { type: "password", required: true, autocomplete: "new-password" })),
    confirmField(),
  ], "Enregistrer", async (f) => {
    if (f.get("password") !== f.get("again")) throw new Error("Les deux mots de passe sont différents.");
    await api("POST", "/api/pfx-password", { password: f.get("password"), confirm: f.get("confirm") });
    await refresh(); d.close(); toast("Mot de passe PFX par défaut enregistré");
  }));
}

// ---- Serveurs ----
function pageAgents() {
  const rows = [...S.agents].sort((a, b) => a.name.localeCompare(b.name));
  const add = h("div", { class: "actions" }, h("button", { class: "btn", onclick: dlgAgents }, "Télécharger l'agent"),
    h("button", { class: "btn main", onclick: dlgEnroll }, "Ajouter un serveur"));
  return [
    h("div", { class: "head" }, h("div", null, h("h1", null, "Serveurs"), h("p", null, "Les machines Windows et Linux où l'agent installe vos certificats.")), rows.length > 0 && add),
    h("div", { class: "sheet" }, rows.length === 0
      ? h("div", { class: "empty" }, h("h2", null, "Aucun serveur relié"), h("p", null, "« Ajouter un serveur » donne une commande à coller sur la machine : elle télécharge l'agent, l'installe et relie la machine."), add)
      : h("ul", { class: "list" }, rows.map((a) => h("li", null,
          h("div", { class: "grow" }, h("b", null, a.name),
            h("p", null, `${a.os === "windows" ? "Windows" : "Linux"}, agent ${a.version}, ${plural(S.deployments.filter((d) => d.agentId === a.id).length, "certificat installé", "certificats installés")}`)),
          h("span", { class: "state " + (a.online ? "good" : "bad") }, a.online ? "Connecté" : `Vu le ${fmtTime(a.lastSeen)}`),
          h("button", { class: "btn danger", onclick: () => confirmDialog("Retirer le serveur", `L'accès de ${a.name} sera révoqué et ses déploiements effacés. Les certificats déjà installés restent en place sur la machine.`, "Retirer", async () => { await api("DELETE", `/api/agents/${a.id}`); toast("Serveur retiré"); await refresh(); }) }, "Retirer"))))),
  ];
}
const platforms = [["linux-amd64", "Linux", "Processeur Intel ou AMD, le cas le plus courant"], ["linux-arm64", "Linux ARM", "Raspberry Pi, serveurs ARM"], ["windows-amd64", "Windows", "Windows et Windows Server, 64 bits"]];
const choices = (label, name, opts, onchange) => h("fieldset", { class: "choices", "aria-label": label }, opts.map(([v, t], i) =>
  h("label", null, h("input", { type: "radio", name, value: v, checked: i === 0, onchange: () => onchange(v) }), t)));
const agentLink = (f, text, cls = "btn") => h("a", { class: cls, href: f.path, download: f.file }, text);
const githubLink = () => h("a", { class: "btn", href: S.agentFiles.github, target: "_blank", rel: "noreferrer" }, "Ouvrir la page GitHub");
const mega = (n) => (n / 1e6).toLocaleString("fr-FR", { maximumFractionDigits: 1 }) + " Mo";

function dlgAgents() {
  const A = S.agentFiles;
  const here = platforms.filter(([id]) => A.files[id]);
  openDialog("Télécharger l'agent", h("div", { class: "stack" },
    here.length
      ? h("div", { class: "section" }, h("ul", { class: "list" }, here.map(([id, name, who]) => h("li", null,
          h("div", { class: "grow" }, h("b", null, name), h("p", null, `${who}. ${mega(A.files[id].size)}`),
            h("details", null, h("summary", null, "Empreinte SHA-256"), h("p", null, A.files[id].sha256))),
          agentLink(A.files[id], "Télécharger")))))
      : h("p", null, "Ce serveur a été compilé sans les agents. Prenez-les sur GitHub."),
    h("div", { class: "stack section" }, h("h3", null, "Depuis GitHub"),
      h("p", { class: "muted" }, `Les archives de la version ${A.version} contiennent aussi l'agent.`), h("div", null, githubLink())),
    h("div", { class: "stack section" }, h("h3", null, "Que faire du fichier ?"),
      h("p", { class: "muted" }, "Nouvelle machine : passez par « Ajouter un serveur », qui donne la commande à lancer."),
      h("p", { class: "muted" }, "Machine déjà reliée : pour mettre son agent à jour, lancez ceci dans le dossier du fichier. Elle reste reliée."),
      h("p", null, "Linux"), copyBlock("chmod +x certagent && sudo ./certagent install"),
      h("p", null, "Windows, dans PowerShell en administrateur"), copyBlock(".\\certagent.exe install"))));
}

async function dlgEnroll() {
  let r;
  try { r = await api("POST", "/api/tokens"); } catch (x) { toast(x.message); return; }
  const A = S.agentFiles;
  let os = platforms[0][0];
  const ways = [["server", "Depuis ce serveur"], ["github", "Depuis GitHub"], ["file", "J'ai déjà le fichier"]].filter(([w]) => w !== "server" || Object.keys(A.files).length);
  let way = ways[0][0];
  const out = h("div", { class: "stack" });
  const show = () => {
    const win = os.startsWith("windows"), cmd = r[os][way], f = A.files[os];
    out.replaceChildren(
      h("p", { class: "muted" }, {
        server: "La machine télécharge l'agent ici, vérifie son empreinte, puis se relie.",
        github: "La machine doit avoir accès à Internet" + (win ? "." : ", et le programme unzip."),
        file: "Copiez l'agent sur la machine et ouvrez un terminal dans son dossier.",
      }[way]),
      ...(way === "file" ? [h("div", { class: "actions" }, f && agentLink(f, "Télécharger l'agent"), githubLink())] : []),
      h("h3", null, win ? "À coller dans PowerShell, en administrateur" : "À coller dans le terminal de la machine"),
      ...(cmd ? [copyBlock(cmd)] : [h("p", null, "Cet agent n'est pas disponible sur ce serveur. Choisissez GitHub.")]),
      ...(win && way !== "file" ? [h("p", { class: "muted" }, "Avant Windows Server 2019, la commande curl.exe n'existe pas : choisissez « J'ai déjà le fichier ».")] : []));
  };
  show();
  openDialog("Ajouter un serveur", h("div", { class: "stack" },
    h("p", null, "Le code contenu dans la commande sert une seule fois et expire dans une heure."),
    h("h3", null, "Système de la machine"), choices("Système de la machine", "os", platforms, (v) => { os = v; show(); }),
    h("h3", null, "Où prendre l'agent"), choices("Où prendre l'agent", "way", ways, (v) => { way = v; show(); }),
    out));
}

// ---- SSL Discovery ----
let foundFilter = "all";
const foundDays = (c) => (new Date(c.notAfter) - new Date(S.now)) / DAY;
const foundFilters = { all: ["Tous", () => true], out: ["Non gérés par Certmanager", (c) => !c.certId && !c.own],
  soon: ["Expirés ou à moins de 30 jours", (c) => foundDays(c) <= 30] };
function foundState(c) {
  const d = foundDays(c), n = Math.floor(d);
  return d <= 0 ? ["bad", "Expiré"] : [d <= 7 ? "bad" : d <= 30 ? "soon" : "good", n < 1 ? "Moins d'un jour" : plural(n, "jour", "jours")];
}
const foundOrigin = (c) => (c.selfSigned ? "Autosigné" : c.issuerCn);
const foundManaged = (c) => (c.own ? "propre à Certmanager" : !c.certId ? "non géré" : c.outdated ? "ancienne version d'un certificat géré" : "géré par Certmanager");
const stores = { My: "Magasin Windows « Personnel »", WebHosting: "Magasin Windows « Hébergement Web »", "Remote Desktop": "Magasin Windows « Bureau à distance »" };
const placeText = (p) => (p.kind === "store" ? stores[p.where] || p.where : p.where) + (p.detail ? ` (${p.detail})` : "");

function dlgFound(c) {
  const mine = S.certs.find((x) => x.id === c.certId);
  const d = openDialog(c.name, h("div", { class: "stack" },
    c.outdated && h("p", { class: "notice" }, "Une version plus récente existe dans Certmanager. Vérifiez que le service a bien été rechargé."),
    h("dl", null,
      h("dt", null, "Domaines"), h("dd", null, c.domains.join(", ") || "Aucun"),
      h("dt", null, "Émis par"), h("dd", null, c.selfSigned ? `${c.issuerCn} (autosigné)` : c.issuerCn),
      h("dt", null, "Valable"), h("dd", null, `du ${fmtDate(c.notBefore)} au ${fmtDate(c.notAfter)}`),
      h("dt", null, "Gestion"), h("dd", null, capital(foundManaged(c))),
      h("dt", null, "Empreinte SHA-256"), h("dd", null, c.fingerprint)),
    h("div", { class: "stack section" }, h("h3", null, "Trouvé à ces emplacements"),
      h("ul", { class: "list" }, c.places.map((p) => h("li", null, h("span", { class: "grow" }, placeText(p)))))),
    mine && h("div", { class: "foot" }, h("button", { class: "btn main", onclick: () => { d.close(); dlgCert(mine.id); } }, "Ouvrir le certificat"))));
}
function foundRows(list) {
  return [...list].sort((a, b) => foundDays(a) - foundDays(b) || a.name.localeCompare(b.name)).map((c) => {
    const [cls, txt] = foundState(c);
    // Un port ouvert en dit plus qu'un fichier : c'est ce que voient les visiteurs.
    const ps = [...c.places].sort((a, b) => (b.kind === "port") - (a.kind === "port"));
    return h("button", { class: "row", onclick: () => dlgFound(c) },
      h("div", null, h("b", null, c.name), h("small", null, h("span", null, `${foundOrigin(c)}, ${foundManaged(c)}`))),
      h("div", null, h("span", null, placeText(ps[0])), ps.length > 1 && h("small", null, h("span", null, `et ${plural(ps.length - 1, "autre emplacement", "autres emplacements")}`))),
      h("span", { class: "when " + cls }, txt));
  });
}
function foundSection(title, src, emptyText, action) {
  const list = src.certs.filter(foundFilters[foundFilter][1]);
  const when = src.pending ? "Analyse en cours…" : src.at ? `Analysé le ${fmtTime(src.at)}` : "";
  return h("section", { class: "found" },
    h("div", { class: "head" }, h("div", null, h("h2", null, title), when && h("p", null, when)), action),
    h("div", { class: "sheet" }, list.length ? foundRows(list)
      : h("p", { class: "none" }, emptyText || (src.certs.length ? "Aucun certificat ne correspond à ce filtre." : src.at ? "Aucun certificat trouvé." : "Le résultat arrive d'ici quelques minutes."))),
    src.notes?.length > 0 && h("details", { class: "notes" }, h("summary", null, plural(src.notes.length, "remarque", "remarques")),
      h("ul", null, src.notes.map((n) => h("li", null, n)))));
}
function pageDiscovery() {
  const D = S.discovery;
  const head = (...actions) => h("div", { class: "head" }, h("div", null, h("h1", null, "SSL Discovery"),
    h("p", null, "Tous les certificats présents sur vos serveurs, même ceux que Certmanager ne gère pas.")), h("div", { class: "actions" }, actions));
  if (!D) return [head(), h("p", { class: "muted" }, "Chargement…")];
  const agent = (x) => S.agents.find((a) => a.id === x.agent);
  const agents = D.agents.filter(agent).sort((a, b) => agent(a).name.localeCompare(agent(b).name));
  const all = [...agents, D.network];
  const uniq = [...new Map(all.flatMap((x) => x.certs).map((c) => [c.fingerprint, c])).values()];
  const count = (k) => uniq.filter(foundFilters[k][1]).length;
  const filter = h("select", { "aria-label": "Afficher", onchange: (e) => { foundFilter = e.target.value; render(); } },
    Object.entries(foundFilters).map(([k, [t]]) => h("option", { value: k }, `${t} (${count(k)})`)));
  filter.value = foundFilter;
  const busy = all.some((x) => x.pending);
  return [
    head(h("button", { class: "btn", onclick: dlgNetwork }, D.scan ? "Régler l'analyse du réseau" : "Analyser le réseau"),
      h("button", { class: "btn main", disabled: busy || !D.scan && !agents.some((x) => x.supported), onclick: async () => {
        try { await api("POST", "/api/discovery/run"); toast("Analyse demandée, résultat d'ici quelques minutes"); await refresh(); } catch (x) { toast(x.message); }
      } }, busy ? "Analyse en cours…" : "Tout analyser")),
    uniq.length > 0 && h("div", { class: "filter" }, filter),
    !agents.length && !D.scan && h("div", { class: "sheet empty" }, h("h2", null, "Rien à analyser pour l'instant"),
      h("p", null, "Reliez une machine dans « Serveurs » : l'agent y cherche les certificats. Pour les machines sans agent, utilisez « Analyser le réseau ».")),
    agents.map((x) => {
      const a = agent(x);
      const old = !x.supported && `L'agent ${a.version} ne sait pas encore analyser cette machine. Mettez-le à jour en version 1.2.0 ou plus récente.`;
      return foundSection(a.name, x, old || (!x.at && !a.online && "Cette machine n'est pas connectée."));
    }),
    D.scan && foundSection("Réseau", D.network),
  ];
}
function dlgNetwork() {
  const n = S.discovery.scan;
  const d = openDialog("Analyser le réseau", form([
    h("p", { class: "muted" }, "Pour les machines sans agent. Ce serveur se connecte à chaque adresse et lit le certificat présenté, sans rien modifier. L'analyse est refaite chaque jour."),
    area("Adresses", "targets", { value: n ? n.targets.join("\n") : "", placeholder: "192.168.1.0/24\nwww.exemple.fr\n192.168.1.10:8443" }, "Une par ligne : nom, adresse IP ou plage. N'indiquez que des machines qui vous appartiennent. Videz ce champ pour arrêter l'analyse."),
    field("Ports", "ports", { value: n ? n.ports.join(", ") : "443, 8443, 636, 3389" }, "10 au plus. Un port écrit après une adresse remplace cette liste."),
  ], "Enregistrer et analyser", async (f) => {
    await api("POST", "/api/discovery/network", { targets: f.get("targets"), ports: f.get("ports") });
    await refresh(); d.close(); toast(f.get("targets").trim() ? "Analyse du réseau lancée" : "Analyse du réseau arrêtée");
  }));
}

// ---- Déploiements ----
const kinds = {
  nginx: ["Nginx", "file"], apache: ["Apache", "file"], haproxy: ["HAProxy", "file"], files: ["Fichiers (Tomcat, autre service)", "file"],
  iis: ["IIS", "win"], rdp: ["Bureau à distance (RDP)", "win"], winstore: ["Magasin de certificats Windows", "win"],
};
const statusText = { pending: ["soon", "En attente"], ok: ["good", "Installé"], failed: ["bad", "Échec"] };

function deployItem(d, withCert = true) {
  const a = S.agents.find((x) => x.id === d.agentId), c = S.certs.find((x) => x.id === d.certId);
  const [cls, txt] = statusText[d.status];
  const p = d.params, where = p.site ? `site ${p.site}` : p.cert_path || p.combined_path || p.p12_path || "";
  return h("li", null,
    h("div", { class: "grow" }, h("b", null, withCert ? `${c?.name} sur ${a?.name}` : a?.name),
      h("p", null, [kinds[d.kind][0], where].filter(Boolean).join(", ")),
      d.message && h("p", { class: d.status === "failed" ? "notice" : "" }, d.message)),
    h("span", { class: "state " + cls }, txt),
    h("div", { class: "actions" },
      h("button", { class: "btn", type: "button", onclick: async () => { try { await api("POST", `/api/deployments/${d.id}/redeploy`); toast("Réinstallation au prochain passage de l'agent"); await refresh(); } catch (x) { toast(x.message); } } }, "Réinstaller"),
      withCert && h("button", { class: "btn danger", type: "button", onclick: () => confirmDialog("Retirer le déploiement", "L'agent n'installera plus les prochaines versions. Le certificat en place n'est pas supprimé.", "Retirer", async () => { await api("DELETE", `/api/deployments/${d.id}`); toast("Déploiement retiré"); await refresh(); }) }, "Retirer")));
}
function pageDeploy() {
  const order = { failed: 0, pending: 1, ok: 2 };
  const rows = [...S.deployments].sort((a, b) => order[a.status] - order[b.status] || a.id.localeCompare(b.id));
  const ready = S.agents.length && S.certs.some((c) => c.current);
  const add = h("button", { class: "btn main", disabled: !ready, onclick: () => dlgDeploy() }, "Installer un certificat");
  return [
    h("div", { class: "head" }, h("div", null, h("h1", null, "Déploiements"), h("p", null, "Quel certificat va sur quel serveur. Chaque nouvelle version est installée automatiquement.")), rows.length > 0 && add),
    h("div", { class: "sheet" }, rows.length === 0
      ? h("div", { class: "empty" }, h("h2", null, "Rien n'est encore installé"), h("p", null, ready ? "Choisissez un certificat et un serveur : l'agent s'occupe du reste." : "Il faut d'abord un certificat et un serveur relié."), add)
      : h("ul", { class: "list" }, rows.map((d) => deployItem(d)))),
  ];
}

function dlgDeploy(certId) {
  const certs = S.certs.filter((c) => c.current).sort((a, b) => a.name.localeCompare(b.name));
  if (!S.agents.length) { toast("Ajoutez d'abord un serveur"); location.hash = "#serveurs"; return; }
  const selAgent = select("Serveur", "agentId", S.agents.map((a) => [a.id, a.name]), { onchange: () => sync(true) });
  const selKind = select("Service", "kind", [], { onchange: () => sync(false) });
  const box = h("div", { class: "stack" });
  const agent = () => S.agents.find((a) => a.id === selAgent.lastChild.value);
  function sync(kindsToo) {
    const win = agent().os === "windows", ks = selKind.lastChild;
    if (kindsToo) ks.replaceChildren(...Object.entries(kinds).filter(([, v]) => v[1] === "file" || win).sort((a, b) => (win ? (b[1][1] === "win") - (a[1][1] === "win") : 0)).map(([k, v]) => h("option", { value: k }, v[0])));
    const k = ks.value, hooks = agent().hooks || [];
    const hook = select("Action après l'installation", "hook", [["", k === "files" || k === "winstore" || win ? "Aucune" : "Rechargement habituel du service"], ...hooks.map((x) => [x, x])]);
    const verify = field("Contrôle (facultatif)", "verify", { placeholder: "127.0.0.1:443" }, "L'agent s'y connecte pour vérifier le certificat servi. En cas d'écart, il revient à l'ancien (sauf RDP et magasin Windows).");
    const base = { nginx: "/etc/nginx/ssl/site", apache: "/etc/ssl/site" }[k] || "";
    const ex = (e) => ({ value: base && !win ? base + e : "", placeholder: win ? "C:\\ProgramData\\CertAgent\\certs\\site" + e : "/etc/ssl/site" + e });
    const files = {
      haproxy: () => [field("Fichier combiné (certificat, chaîne et clé)", "combined_path", { value: win ? "" : "/etc/haproxy/certs/site.pem" })],
      files: () => [h("div", { class: "two" }, field("Certificat et chaîne", "cert_path", ex(".crt")), field("Clé privée", "key_path", ex(".key")),
        field("Chaîne seule", "chain_path"), field("Fichier combiné", "combined_path"), field("Fichier PKCS#12 (Java, Tomcat)", "p12_path", {}, "Son mot de passe est dans agent.json, sur le serveur."))],
    };
    if (k === "iis") box.replaceChildren(h("div", { class: "two" }, field("Site IIS", "site", { required: true, value: "Default Web Site" }), field("Port", "port", { type: "number", min: 1, max: 65535, value: "443" }), field("Nom d'hôte (SNI, facultatif)", "host")), verify);
    else if (k === "rdp") box.replaceChildren(h("p", { class: "muted" }, "Aucun réglage : l'agent change le certificat du Bureau à distance."));
    else if (k === "winstore") box.replaceChildren(hook, verify);
    else {
      const paths = files[k] ? files[k]() : [h("div", { class: "two" }, field("Certificat et chaîne", "cert_path", ex(".crt")), field("Clé privée", "key_path", ex(".key")))];
      const owner = win ? [] : [h("div", { class: "two" }, field("Propriétaire (facultatif)", "owner"), field("Groupe (facultatif)", "group", {}, "Ce groupe pourra lire la clé."))];
      box.replaceChildren(...paths, ...owner, hook, verify);
    }
  }
  const d = openDialog("Installer un certificat", form([
    h("div", { class: "two" }, select("Certificat", "certId", certs.map((c) => [c.id, c.name])), selAgent), selKind, box,
  ], "Installer", async (f) => {
    const params = {};
    for (const [k, v] of f) if (!["certId", "agentId", "kind"].includes(k) && v) params[k] = v;
    await api("POST", "/api/deployments", { certId: f.get("certId"), agentId: f.get("agentId"), kind: f.get("kind"), params });
    d.close(); location.hash = "#deploiements"; toast("Installation au prochain passage de l'agent (moins d'une minute)"); await refresh();
  }));
  if (certId) d.querySelector("[name=certId]").value = certId;
  sync(true);
}

// ---- Cloudflare ----
const tokenField = () => field("Jeton API Cloudflare", "token", { type: "password", required: true, autocomplete: "new-password" },
  "À créer dans Cloudflare, page « API Tokens », avec le modèle « Edit zone DNS ». Il est chiffré ici et ne sera plus affiché. N'utilisez pas la clé API globale.");
const zonesText = (z) => "Jeton accepté pour " + (z.length > 4 ? `${z.slice(0, 4).join(", ")} et ${z.length - 4} de plus` : z.join(", "));
function dlgCloudflare() {
  const d = openDialog("Let's Encrypt avec Cloudflare", form([
    tokenField(),
    h("div", { class: "two" }, field("Votre e-mail", "email", { type: "email", required: true }, "Transmis à Let's Encrypt pour votre compte."),
      field("Nom de la source", "name", { required: true, value: "Let's Encrypt (Cloudflare)" })),
    h("label", { class: "check" }, h("input", { type: "checkbox", name: "staging" }), "Mode essai : certificats non reconnus par les navigateurs"),
    h("p", { class: "muted" }, "En ajoutant cette source, vous acceptez les conditions d'utilisation de Let's Encrypt."),
  ], "Vérifier et ajouter", async (f) => {
    const r = await api("POST", "/api/cloudflare", { name: f.get("name"), email: f.get("email"), token: f.get("token"), staging: f.has("staging") });
    await refresh(); d.close(); toast(zonesText(r.zones));
  }));
}
function dlgToken(name) {
  const d = openDialog(`Changer le jeton de ${name}`, form(tokenField(), "Vérifier et remplacer", async (f) => {
    const r = await api("POST", "/api/cloudflare/token", { name, token: f.get("token") });
    d.close(); toast(zonesText(r.zones));
  }));
}

// ---- E-mail et annuaire ----
const caField = (v) => h("details", { open: !!v }, h("summary", null, "Autorité interne (facultatif)"),
  area("Certificat de l'autorité", "ca", { value: v || "", placeholder: "-----BEGIN CERTIFICATE-----" }, "À coller si le certificat de ce serveur vient d'une autorité interne, par exemple AD CS."));
// Change le port habituel avec le chiffrement, sauf si un autre port a été saisi.
function linkPort(sec, port, ports) {
  const s = sec.querySelector("select"), p = port.querySelector("input");
  s.addEventListener("change", () => { if (Object.values(ports).includes(Number(p.value))) p.value = ports[s.value]; });
}

function dlgMail() {
  const m = S.mail || { port: 587, security: "starttls", successes: false };
  const sec = select("Chiffrement", "security", [["starttls", "STARTTLS (port 587)"], ["tls", "TLS direct (port 465)"], ["none", "Aucun (relais interne, port 25)"]]);
  sec.querySelector("select").value = m.security === "auto" ? "starttls" : m.security;
  const port = field("Port", "port", { type: "number", min: 1, max: 65535, required: true, value: String(m.port) });
  linkPort(sec, port, { starttls: 587, tls: 465, none: 25 });
  const d = openDialog("Notifications par e-mail", form([
    field("Serveur SMTP", "host", { required: true, value: m.host || "", placeholder: "smtp.exemple.fr" }),
    h("div", { class: "two" }, sec, port),
    h("div", { class: "two" }, field("Identifiant", "user", { value: m.user || "" }, "Vide si le serveur n'en demande pas."),
      field("Mot de passe", "password", { type: "password", autocomplete: "new-password" }, m.hasPassword ? "Laissez vide pour garder l'actuel." : "Il est chiffré ici et ne sera plus affiché.")),
    h("div", { class: "two" }, field("Expéditeur", "from", { required: true, value: m.from || "", placeholder: "certificats@exemple.fr" }),
      field("Destinataires", "to", { required: true, value: m.to || "" }, "Séparez plusieurs adresses par des virgules.")),
    field("Rappels avant l'expiration, en jours", "days", { required: true, value: S.alertDays.join(", ") }, "Pour les certificats qui ne se renouvellent pas tout seuls."),
    h("label", { class: "check" }, h("input", { type: "checkbox", name: "successes", checked: m.successes }), "Prévenir aussi quand un certificat est renouvelé ou installé"),
    caField(m.ca),
  ], "Envoyer un test et enregistrer", async (f) => {
    const days = f.get("days").split(/[\s,;]+/).filter(Boolean).map(Number);
    if (days.some((x) => !Number.isInteger(x))) throw new Error("Écrivez les rappels en jours, par exemple 30, 14, 7.");
    await api("POST", "/api/mail", { host: f.get("host"), port: Number(f.get("port")), security: f.get("security"), user: f.get("user"), password: f.get("password"),
      from: f.get("from"), to: f.get("to"), ca: f.get("ca"), successes: f.has("successes"), days });
    await refresh(); d.close(); toast("Réglages enregistrés, un e-mail de test est parti");
  }));
}

function dlgLDAP() {
  const l = S.ldap || { kind: "ad", port: 636, security: "ldaps" };
  const kind = select("Type d'annuaire", "kind", [["ad", "Active Directory"], ["ldap", "OpenLDAP ou autre"]], { onchange: () => sync() });
  kind.querySelector("select").value = l.kind;
  const sec = select("Chiffrement", "security", [["ldaps", "LDAPS (port 636)"], ["starttls", "STARTTLS (port 389)"], ["none", "Aucun (déconseillé)"]], { onchange: () => sync() });
  sec.querySelector("select").value = l.security;
  const port = field("Port", "port", { type: "number", min: 1, max: 65535, required: true, value: String(l.port) });
  linkPort(sec, port, { ldaps: 636, starttls: 389, none: 389 });
  const bind = field("Compte de lecture", "bindUser", { value: l.bindUser || "" }, " ");
  const warn = h("p", { class: "notice" }, "Sans chiffrement, les mots de passe de l'annuaire circulent en clair sur le réseau.");
  function sync() {
    const ad = kind.querySelector("select").value === "ad";
    bind.querySelector("input").required = ad;
    bind.querySelector("input").placeholder = ad ? "lecture@exemple.local" : "cn=lecture,dc=exemple,dc=fr";
    bind.querySelector("small").textContent = ad ? "Un compte ordinaire suffit, sans droit d'administration." : "DN complet. Vide si l'annuaire se lit sans compte.";
    warn.hidden = sec.querySelector("select").value !== "none";
  }
  sync();
  const d = openDialog("Connexion par annuaire (LDAP)", form([
    h("p", { class: "muted" }, "Les membres du groupe choisi se connectent avec leur compte habituel et ont tous les droits ici. Le compte administrateur local reste utilisable."),
    h("div", { class: "two" }, kind, field("Serveur", "host", { required: true, value: l.host || "", placeholder: "dc1.exemple.local" }, "Le nom inscrit dans son certificat."), sec, port),
    warn,
    field("Base de recherche", "baseDn", { required: true, value: l.baseDn || "", placeholder: "DC=exemple,DC=local" }),
    h("div", { class: "two" }, bind,
      field("Mot de passe du compte de lecture", "bindPassword", { type: "password", autocomplete: "new-password" }, S.ldap && l.bindUser ? "Laissez vide pour garder l'actuel." : "Il est chiffré ici et ne sera plus affiché.")),
    field("Groupe autorisé", "group", { required: true, value: l.groupDn || "", placeholder: "Admins-Certificats" }, "Son nom ou son DN complet. Réservez-lui un groupe dédié : ses membres peuvent exporter vos clés privées."),
    caField(l.ca), confirmField(),
  ], "Vérifier et enregistrer", async (f) => {
    const o = Object.fromEntries(f);
    const wasLDAP = !!S.login;
    const r = await api("POST", "/api/ldap", { ...o, port: Number(o.port) });
    d.close(); toast("Annuaire relié, groupe trouvé : " + r.group);
    if (wasLDAP) { S = null; renderLogin(); } else await refresh();
  }));
}

// ---- Double authentification ----
const codeField = (label = "Code de l'application, ou code de secours") => field(label, "code", { required: true, autocomplete: "one-time-code", maxlength: 24 });
function qrCode(size, path) {
  const ns = "http://www.w3.org/2000/svg", svg = document.createElementNS(ns, "svg"), p = document.createElementNS(ns, "path");
  svg.setAttribute("class", "qr"); svg.setAttribute("viewBox", `-4 -4 ${size + 8} ${size + 8}`);
  svg.setAttribute("role", "img"); svg.setAttribute("aria-label", "QR code à scanner");
  p.setAttribute("d", path); svg.append(p);
  return svg;
}
function dlgRecovery(codes) {
  const text = codes.join("\n");
  openDialog("Codes de secours", h("div", { class: "stack" },
    h("p", null, "Si vous perdez votre téléphone, chacun de ces codes remplace une fois celui de l'application. Gardez-les ailleurs que sur ce téléphone."),
    h("p", { class: "notice" }, "Ils ne seront plus jamais affichés."),
    copyBlock(text),
    h("div", { class: "foot" }, h("button", { class: "btn main", onclick: () => download("certmanager-codes-de-secours.txt", `Codes de secours Certmanager (${location.host})\n\n${text}\n`, "text/plain") }, "Télécharger"))));
}
function dlgTotp() {
  const d = openDialog("Activer la double authentification", form([
    h("p", { class: "muted" }, "Il vous faut une application comme Google Authenticator, Microsoft Authenticator, Aegis ou Bitwarden."), confirmField(),
  ], "Continuer", async (f) => {
    const r = await api("POST", "/api/totp/setup", { confirm: f.get("confirm") });
    d.close(); dlgTotpScan(r);
  }));
}
function dlgTotpScan(r) {
  const d = openDialog("Activer la double authentification", form([
    h("p", null, "Scannez ce QR code avec l'application, puis saisissez le code à 6 chiffres qu'elle affiche."),
    qrCode(r.size, r.path),
    h("details", null, h("summary", null, "Impossible de scanner ?"), h("div", { class: "stack" },
      h("p", { class: "muted" }, "Saisissez cette clé dans l'application, avec le type « basé sur le temps »."), copyBlock(r.secret.match(/.{1,4}/g).join(" ")))),
    codeField("Code à 6 chiffres"),
  ], "Activer", async (f) => {
    const x = await api("POST", "/api/totp/enable", { code: f.get("code") });
    await refresh(); d.close(); toast("Double authentification activée"); dlgRecovery(x.codes);
  }));
  d.querySelector("input[name=code]").focus();
}
function dlgNewRecovery() {
  const d = openDialog("Nouveaux codes de secours", form([
    h("p", { class: "muted" }, "Les anciens codes ne marcheront plus."), confirmField(), codeField(),
  ], "Créer les codes", async (f) => {
    const x = await api("POST", "/api/totp/recovery", { confirm: f.get("confirm"), code: f.get("code") });
    await refresh(); d.close(); dlgRecovery(x.codes);
  }));
}
function dlgTotpOff() {
  const d = openDialog("Désactiver la double authentification", form([
    h("p", null, "Le mot de passe seul suffira pour se connecter. Les codes de secours seront effacés."), confirmField(), codeField(),
  ], "Désactiver", async (f) => {
    await api("POST", "/api/totp/disable", { confirm: f.get("confirm"), code: f.get("code") });
    await refresh(); d.close(); toast("Double authentification désactivée");
  }, true));
}
function totpSection() {
  const t = S.totp;
  return [
    h("h2", null, "Double authentification (TOTP)"),
    h("p", null, t ? `Active : un code est demandé à chaque connexion du compte administrateur local. ${t.recovery ? "Il reste " + plural(t.recovery, "code de secours", "codes de secours") : "Il ne reste aucun code de secours"}.`
      : "Demandez, en plus du mot de passe administrateur local, un code donné par une application de votre téléphone."),
    S.ldap && h("p", null, "Les comptes de l'annuaire ne sont pas concernés : ils se connectent sans ce code."),
    S.login ? h("p", null, "Connectez-vous avec le compte administrateur local pour changer ce réglage.")
      : h("div", { class: "actions" }, t
        ? [h("button", { class: "btn", onclick: dlgNewRecovery }, "Créer de nouveaux codes de secours"), h("button", { class: "btn danger", onclick: dlgTotpOff }, "Désactiver")]
        : h("button", { class: "btn main", onclick: dlgTotp }, "Activer")),
  ];
}

// ---- Journal et réglages ----
function pageLog() {
  const cls = { info: "", warn: "soon", error: "bad" };
  return [
    h("div", { class: "head" }, h("div", null, h("h1", null, "Journal"), h("p", null, "Les 200 derniers événements. L'historique complet est dans audit.log."))),
    h("div", { class: "sheet" }, h("ul", { class: "list log" }, S.events.map((e) => h("li", null, h("time", { datetime: e.at }, fmtTime(e.at)), h("span", { class: "grow " + cls[e.level] }, e.message))))),
  ];
}
const themes = [["light", "Clair"], ["dark", "Sombre"], ["auto", "Comme l'appareil"]];
const themeChoice = () => h("fieldset", { class: "choices", "aria-label": "Thème" }, themes.map(([v, t]) =>
  h("label", null, h("input", { type: "radio", name: "theme", value: v, checked: v === theme.get(), onchange: () => {
    if (!theme.set(v)) toast("Ce navigateur ne garde pas les réglages : le thème reviendra à celui de l'appareil");
  } }), t)));

function pageSettings() {
  const pw = form([
    field("Mot de passe actuel", "current", { type: "password", required: true, autocomplete: "current-password" }),
    field("Nouveau mot de passe", "next", { type: "password", required: true, minlength: 12, autocomplete: "new-password" }, "12 caractères au minimum."),
    field("Nouveau mot de passe, encore une fois", "again", { type: "password", required: true, autocomplete: "new-password" }),
  ], "Changer le mot de passe", async (f, el) => {
    if (f.get("next") !== f.get("again")) throw new Error("Les deux nouveaux mots de passe sont différents.");
    await api("POST", "/api/password", { current: f.get("current"), next: f.get("next") });
    el.reset(); toast("Mot de passe changé");
  });
  const types = { cloudflare: "Let's Encrypt avec Cloudflare", acme: "ACME", command: "commande externe", local_ca: "autorité interne" };
  return [
    h("div", { class: "head" }, h("h1", null, "Réglages")),
    h("div", { class: "sheet" }, h("div", { class: "empty" },
      h("h2", null, "Thème"),
      h("p", null, "Ce choix vaut pour ce navigateur seulement."),
      themeChoice(),
      h("h2", null, "Sources de certificats"),
      S.issuers.length ? h("ul", { class: "list" }, S.issuers.map((i) => h("li", null,
        h("div", { class: "grow" }, h("b", null, i.name), h("p", null, types[i.type] + (i.staging ? ", mode essai" : ""))),
        i.type === "cloudflare" && h("div", { class: "actions" },
          h("button", { class: "btn", onclick: () => dlgToken(i.name) }, "Changer le jeton"),
          h("button", { class: "btn danger", onclick: () => confirmDialog("Supprimer la source", `${i.name} et son jeton Cloudflare seront effacés de ce serveur.`, "Supprimer", async () => { await api("POST", "/api/cloudflare/delete", { name: i.name }); toast("Source supprimée"); await refresh(); }) }, "Supprimer"))))) : null,
      h("button", { class: "btn main", onclick: dlgCloudflare }, "Ajouter Cloudflare"),
      h("p", null, "Les autres sources se règlent dans server.json, pour que personne ne puisse faire exécuter une commande depuis cette page."),
      h("h2", null, "Notifications"),
      h("p", null, S.mail ? `Les échecs et les expirations proches sont envoyés à ${S.mail.to}${S.mail.successes ? ", ainsi que les renouvellements et installations réussis" : ""}.` : "Recevez un e-mail en cas d'échec ou d'expiration proche."),
      S.mail?.fromFile && h("p", null, "Ce réglage vient de server.json. S'il est modifié ici, c'est celui d'ici qui compte."),
      S.webhook && h("p", null, "Les alertes partent aussi vers le webhook de server.json."),
      h("div", { class: "actions" },
        h("button", { class: S.mail ? "btn" : "btn main", onclick: dlgMail }, S.mail ? "Modifier" : "Configurer l'e-mail (SMTP)"),
        S.alerts && h("button", { class: "btn", onclick: async () => { try { await api("POST", "/api/alerts/test"); toast("Alerte de test envoyée"); } catch (x) { toast(x.message); } } }, "Envoyer une alerte de test"),
        S.mail && h("button", { class: "btn danger", onclick: () => confirmDialog("Désactiver l'e-mail", "Vous ne recevrez plus de notification par e-mail. Le réglage et son mot de passe seront effacés.", "Désactiver", async () => { await api("DELETE", "/api/mail"); toast("E-mail désactivé"); await refresh(); }) }, "Désactiver")),
      h("h2", null, "Connexion par annuaire (LDAP)"),
      h("p", null, S.ldap ? `Relié à ${S.ldap.host}. Accès réservé au groupe ${S.ldap.groupDn}.` : "Connectez-vous à Certmanager avec un compte Active Directory ou LDAP."),
      h("div", { class: "actions" },
        h("button", { class: S.ldap ? "btn" : "btn main", onclick: dlgLDAP }, S.ldap ? "Modifier" : "Relier un annuaire"),
        S.ldap && h("button", { class: "btn danger", onclick: () => confirmDialog("Désactiver l'annuaire", "Les comptes de l'annuaire seront déconnectés. Il faudra le mot de passe administrateur local pour revenir.", "Désactiver", async () => {
          const wasLDAP = !!S.login;
          await api("DELETE", "/api/ldap"); toast("Annuaire désactivé");
          if (wasLDAP) { S = null; renderLogin(); } else await refresh();
        }) }, "Désactiver")),
      h("h2", null, "Export PFX"),
      h("p", null, S.pfxDefault ? "Un mot de passe par défaut est proposé à chaque export PFX." : "Définissez un mot de passe par défaut pour ne plus en saisir un à chaque export PFX."),
      h("div", { class: "actions" },
        h("button", { class: S.pfxDefault ? "btn" : "btn main", onclick: dlgPfxPassword }, S.pfxDefault ? "Changer le mot de passe PFX" : "Définir le mot de passe PFX"),
        S.pfxDefault && h("button", { class: "btn danger", onclick: () => confirmDialog("Supprimer le mot de passe PFX par défaut", "Il faudra en saisir un à chaque export. Les fichiers déjà exportés gardent le leur.", "Supprimer", async () => { await api("DELETE", "/api/pfx-password"); toast("Mot de passe PFX supprimé"); await refresh(); }) }, "Supprimer")),
      totpSection().flat().filter(Boolean),
      h("h2", null, "Mot de passe administrateur local"), pw)),
  ];
}

// ---- Cadre ----
const pages = { certificats: ["Certificats", pageCerts], serveurs: ["Serveurs", pageAgents], discovery: ["SSL Discovery", pageDiscovery], deploiements: ["Déploiements", pageDeploy], journal: ["Journal", pageLog], reglages: ["Réglages", pageSettings] };
let shown = "";
function render() {
  if (!S) return;
  const key = pages[location.hash.slice(1)] ? location.hash.slice(1) : "certificats";
  const nav = h("header", { class: "top" }, h("div", null,
    h("a", { class: "brand", href: "#certificats", "aria-label": "Certmanager, accueil" }, logo(), h("span", null, "Certmanager")),
    h("nav", { "aria-label": "Pages" }, Object.entries(pages).map(([k, [t]]) => h("a", { href: "#" + k, "aria-current": k === key && "page" }, t))),
    h("button", { class: "btn plain", onclick: async () => { try { await api("POST", "/api/logout"); } catch { /* session déjà fermée */ } S = null; renderLogin(); } }, "Se déconnecter")));
  const x = document.querySelector("nav")?.scrollLeft || 0;
  $app.replaceChildren(nav, h("main", null, pages[key][1]()));
  document.querySelector("nav").scrollLeft = x;
  if (shown && shown !== key) window.scrollTo(0, 0);
  shown = key;
}
async function renderLogin() {
  document.querySelectorAll("dialog").forEach((d) => d.remove());
  $app.replaceChildren(h("div", { class: "login" }));
  const o = await api("GET", "/api/login").catch(() => ({}));
  if (S) return;
  const local = "Au premier démarrage, il est dans initial-password.txt, sur le serveur.";
  $app.replaceChildren(h("div", { class: "login" }, form([
    h("h1", { class: "brand" }, logo(), "Certmanager"),
    o.ldap && field("Identifiant", "login", { autocomplete: "username" }, "Celui de l'annuaire. Laissez vide pour le compte administrateur local."),
    field(o.ldap ? "Mot de passe" : "Mot de passe administrateur", "password", { type: "password", required: true, autocomplete: "current-password" }, !o.ldap && local),
  ], "Se connecter", async (f) => { 
    const body = { login: f.get("login") || "", password: f.get("password") };
    const r = await api("POST", "/api/login", body);
    if (r.totp) renderCode(body); else await refresh();
  })));
  $app.querySelector("input").focus();
}
// Deuxième étape de la connexion, quand la double authentification est active.
function renderCode(body) {
  let backup = false;
  const show = () => {
    const f = form([
      h("h1", { class: "brand" }, logo(), "Certmanager"),
      backup ? field("Code de secours", "code", { required: true, maxlength: 24, placeholder: "XXXX-XXXX-XXXX-XXXX" }, "Chaque code ne sert qu'une fois.")
        : field("Code à 6 chiffres", "code", { required: true, inputmode: "numeric", autocomplete: "one-time-code", maxlength: 7 }, "Celui affiché par votre application d'authentification."),
      h("button", { class: "btn plain", type: "button", onclick: () => { backup = !backup; show(); } }, backup ? "Utiliser l'application" : "Utiliser un code de secours"),
      backup && h("p", { class: "muted" }, "Plus aucun code ? Sur le serveur, lancez « sudo certserver reset-totp »."),
    ], "Se connecter", async (x) => { await api("POST", "/api/login", { ...body, code: x.get("code") }); await refresh(); });
    $app.replaceChildren(h("div", { class: "login" }, f));
    f.querySelector("input").focus();
  };
  show();
}
window.addEventListener("hashchange", () => { document.querySelectorAll("dialog").forEach((d) => d.close()); render(); if (S && onDiscovery()) refresh().catch((e) => toast(e.message)); });
// Actualisation discrète : jamais pendant une saisie.
setInterval(async () => {
  if (!S || document.hidden || document.querySelector("dialog") || $app.contains(document.activeElement) && document.activeElement.matches("input, select, button")) return;
  try { S = await api("GET", statePath()); if (!document.querySelector("dialog")) render(); } catch { /* prochain essai dans 10 s */ }
}, 10000);

refresh().catch((e) => { if (!document.querySelector(".login")) { renderLogin(); toast(e.message); } });
