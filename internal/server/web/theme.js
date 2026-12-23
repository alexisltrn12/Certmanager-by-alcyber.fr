"use strict";

// Chargé avant l'affichage, pour que la page ne s'ouvre pas dans le mauvais thème.
// Le choix est propre à chaque navigateur : "light", "dark", ou "auto" pour suivre l'appareil.
const theme = (() => {
  const KEY = "certmanager-theme";
  const device = matchMedia("(prefers-color-scheme: dark)");
  const valid = (v) => (v === "light" || v === "dark" ? v : "auto");
  const read = () => { try { return valid(localStorage.getItem(KEY)); } catch { return "auto"; } };
  let choice = read();
  const apply = () => { document.documentElement.dataset.theme = choice === "auto" ? (device.matches ? "dark" : "light") : choice; };
  apply();
  device.addEventListener("change", apply);
  // Choix fait dans un autre onglet.
  addEventListener("storage", (e) => {
    if (e.key !== KEY && e.key !== null) return;
    choice = read();
    apply();
    const input = document.querySelector(`input[name=theme][value=${choice}]`);
    if (input) input.checked = true;
  });
  return {
    get: () => choice,
    // Renvoie false si le navigateur refuse de garder le choix.
    set(v) {
      choice = valid(v);
      apply();
      try { localStorage.setItem(KEY, choice); return true; } catch { return false; }
    },
  };
})();
