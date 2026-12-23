"use strict";

// Langue de l'interface. Le français est écrit dans app.js ; lang/xx.js donne les autres langues :
// "ui" pour les textes de l'interface, "server" pour les messages écrits par le serveur et les agents.
// {0}, {1}… sont remplacés par les valeurs. Un texte absent reste en français.
const LANGS = { fr: "Français", en: "English", es: "Español", it: "Italiano", pt: "Português", de: "Deutsch" };
const LANG_KEY = "certmanager-lang";
const LANG = (() => {
  let saved = null;
  try { saved = localStorage.getItem(LANG_KEY); } catch { /* stockage refusé par le navigateur */ }
  if (Object.hasOwn(LANGS, saved)) return saved;
  // Sans choix enregistré : la première langue du navigateur que l'interface connaît, sinon l'anglais.
  return navigator.languages.map((l) => l.slice(0, 2).toLowerCase()).find((l) => Object.hasOwn(LANGS, l)) || "en";
})();
const LOCALE = { fr: "fr-FR", en: "en-GB", es: "es-ES", it: "it-IT", pt: "pt-PT", de: "de-DE" }[LANG];
document.documentElement.lang = LANG;

// Renvoie false si le navigateur refuse de garder le choix.
function setLang(l) {
  try { localStorage.setItem(LANG_KEY, l); } catch { return false; }
  location.reload();
  return true;
}

let catalog = { ui: {}, server: {} };
let templates = [];
function loadCatalog(c) {
  catalog = c;
  // Les modèles les plus précis d'abord, pour qu'un modèle général ne prenne pas leur place.
  const fixed = (k) => k.replace(/\{\d\}/g, "").length;
  templates = Object.keys(c.server).filter((k) => k.includes("{0}")).sort((a, b) => fixed(b) - fixed(a)).map((k) => [
    new RegExp("^" + k.split(/\{\d\}/).map((s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("([^]+?)") + "$"), c.server[k]]);
}
const fill = (text, values) => text.replace(/\{(\d)\}/g, (_, i) => values[i]);

// T`Bonjour ${nom}` cherche « Bonjour {0} » dans la langue choisie.
function T(parts, ...values) {
  const key = parts.reduce((s, p, i) => s + `{${i - 1}}` + p);
  return fill(catalog.ui[key] ?? key, values);
}

const shortDate = (d, options) => d.toLocaleString(LOCALE, { day: "2-digit", month: LANG === "en" ? "short" : "2-digit", ...options });
// Dates écrites par le serveur : 31/12/2026, ou 31/12 à 08:30.
function serverDate(s) {
  const m = s.match(/^(\d\d)\/(\d\d)(?:\/(\d{4})| à (\d\d):(\d\d))$/);
  if (!m) return null;
  const d = new Date(m[3] || 2000, m[2] - 1, m[1], m[4] || 0, m[5] || 0);
  return shortDate(d, m[3] ? { year: "numeric" } : { hour: "2-digit", minute: "2-digit" });
}
// Le serveur écrit en français, journal compris : ses messages sont reconnus puis traduits à l'affichage.
function fromServer(msg, depth = 0) {
  if (LANG === "fr" || !msg || depth > 4) return msg;
  // Plusieurs erreurs à la suite : une par ligne. Sinon, c'est une seule erreur avec la sortie d'une commande.
  const lines = msg.includes("\n") ? msg.split("\n") : [];
  const done = lines.map((l) => fromServer(l, depth + 1));
  if (lines.length && done.every((l, i) => l !== lines[i])) return done.join("\n");
  if (Object.hasOwn(catalog.server, msg)) return catalog.server[msg];
  for (const [re, text] of templates) {
    const m = msg.match(re);
    if (m) return fill(text, m.slice(1).map((v) => serverDate(v) ?? fromServer(v, depth + 1)));
  }
  return lines.length ? done.join("\n") : msg;
}

// Un script chargé après l'autre : app.js trouve la langue prête, ou reste en français si elle manque.
addEventListener("DOMContentLoaded", () => {
  for (const src of [LANG !== "fr" && `lang/${LANG}.js`, "app.js"]) {
    if (src) document.head.append(Object.assign(document.createElement("script"), { src, async: false }));
  }
});
