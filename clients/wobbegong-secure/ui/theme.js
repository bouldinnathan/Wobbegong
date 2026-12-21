"use strict";

// Run in <head> before the stylesheet, including on the one-use handoff.
// Only this origin's display preferences are needed, even before pairing.
(() => {
  const themeKey = "wbg_ui_pref_theme";
  const accentKey = "wbg_ui_pref_accent";
  const themes = [
    { id: "system", short: "System", label: "System appearance" },
    { id: "midnight-oled", short: "OLED", label: "Midnight OLED" },
    { id: "bioluminescent-reef", short: "Reef", label: "Bioluminescent Reef" },
    { id: "abyssal-slate", short: "Slate", label: "Abyssal Slate" },
    { id: "daylight", short: "Light", label: "Daylight" },
  ];
  // Imported preferences can only select a palette defined in styles.css.
  const accents = [
    { id: "default", label: "Theme default" },
    { id: "iris", label: "Iris" },
    { id: "teal", label: "Teal" },
    { id: "sky", label: "Sky blue" },
  ];
  const root = document.documentElement;
  const light = window.matchMedia("(prefers-color-scheme: light)");
  // A private phone session changes ports on restart. Use its own validated
  // choices before painting, even if a different WebView once used this port.
  let phone = null;
  if (root.dataset.phoneDisplay) {
    try { phone = JSON.parse(window.atob(root.dataset.phoneDisplay)); } catch {}
    delete root.dataset.phoneDisplay;
  }
  function read(key, choices) {
    try {
      const saved = phone ? (key === themeKey ? phone.theme : phone.accent) : window.localStorage.getItem(key);
      return choices.find(item => item.id === saved) || choices[0];
    } catch {
      return choices[0];
    }
  }
  let selected = read(themeKey, themes);
  let accent = read(accentKey, accents);

  function apply() {
    root.dataset.theme = selected.id === "system"
      ? (light.matches ? "daylight" : "abyssal-slate")
      : selected.id;
    if (accent.id === "default") delete root.dataset.accent;
    else root.dataset.accent = accent.id;
  }
  apply();
  light.addEventListener?.("change", apply);

  function save(key, id) {
    apply();
    if (phone) return true; // The private app saves the whole selection together.
    try {
      window.localStorage.setItem(key, id);
      return window.localStorage.getItem(key) === id;
    } catch {
      // Still apply the selection for this page.
      return false;
    }
  }

  function select(id) {
    const theme = themes.find(item => item.id === id);
    if (!theme) return false;
    selected = theme;
    return save(themeKey, id);
  }

  window.wbgTheme = {
    themes, accents, phone,
    get current() { return selected; },
    get accent() { return accent; },
    labelFor(id) { return themes.find(item => item.id === id)?.label; },
    accentLabelFor(id) { return accents.find(item => item.id === id)?.label; },
    select,
    selectAccent(id) {
      const choice = accents.find(item => item.id === id);
      if (!choice) return false;
      accent = choice;
      return save(accentKey, id);
    },
    cycle() { return select(themes[(themes.indexOf(selected) + 1) % themes.length].id); },
  };
})();
