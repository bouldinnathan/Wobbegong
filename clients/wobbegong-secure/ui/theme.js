"use strict";

// Run in <head> before the stylesheet, including on the one-use handoff.
// Only this origin's display preference is needed, even before pairing.
(() => {
  const key = "wbg_ui_pref_theme";
  const themes = [
    { id: "system", short: "System", label: "System appearance" },
    { id: "midnight-oled", short: "OLED", label: "Midnight OLED" },
    { id: "bioluminescent-reef", short: "Reef", label: "Bioluminescent Reef" },
    { id: "abyssal-slate", short: "Slate", label: "Abyssal Slate" },
    { id: "daylight", short: "Light", label: "Daylight" },
  ];
  const root = document.documentElement;
  const light = window.matchMedia("(prefers-color-scheme: light)");
  let selected = themes[0];
  try {
    const saved = window.localStorage.getItem(key);
    selected = themes.find((theme) => theme.id === saved) || themes[0];
  } catch {
    // Private browsing may block site storage. Follow the system until changed.
  }

  function apply() {
    root.dataset.theme = selected.id === "system"
      ? (light.matches ? "daylight" : "abyssal-slate")
      : selected.id;
  }
  apply();
  light.addEventListener?.("change", apply);

  function select(id) {
    const theme = themes.find(item => item.id === id);
    if (!theme) return false;
    selected = theme;
    apply();
    try {
      window.localStorage.setItem(key, id);
      return window.localStorage.getItem(key) === id;
    } catch {
      // Still apply the selection for this page.
      return false;
    }
  }

  window.wbgTheme = {
    get current() { return selected; },
    labelFor(id) { return themes.find(item => item.id === id)?.label; },
    select,
    cycle() { select(themes[(themes.indexOf(selected) + 1) % themes.length].id); },
  };
})();
