"use strict";
// Applies the theme chosen in this browser before the page is painted. It is light unless the reader chooses.
(() => {
  const root = document.documentElement;
  let theme;

  function saved() {
    try {
      return localStorage.getItem("theme");
    } catch {
      return null; // a file may have no storage
    }
  }

  function apply(name) {
    theme = ["dark", "system"].includes(name) ? name : "light";
    root.dataset.theme = theme;
    const select = document.getElementById("theme");
    if (select) select.value = theme;
  }

  apply(saved());
  document.addEventListener("DOMContentLoaded", () => {
    const select = document.getElementById("theme");
    apply(theme);
    select.parentElement.hidden = false;
    select.addEventListener("change", () => {
      apply(select.value);
      try {
        localStorage.setItem("theme", theme);
      } catch {
        // The choice lasts as long as the page.
      }
    });
  });
  addEventListener("storage", (e) => { if (e.key === "theme") apply(e.newValue); });
  addEventListener("pageshow", () => apply(saved() ?? theme));
})();
