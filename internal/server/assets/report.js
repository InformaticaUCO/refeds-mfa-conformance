"use strict";
// Adds filters, search, order and copy. The page is complete without it, and text from the IdP is only ever read as text.
(() => {
  const all = (selector, root = document) => [...root.querySelectorAll(selector)];
  const state = { outcomes: new Set(), q: "", order: "severity" };
  const folds = new Map(); // by data-key, so that they outlive a change of the content
  const home = new WeakMap(); // list of each row when ordered by severity

  function readURL() {
    const p = new URLSearchParams(location.search);
    state.outcomes = new Set(p.getAll("outcome"));
    state.q = p.get("q") ?? "";
    state.order = p.get("order") === "profile" ? "profile" : "severity";
  }

  function writeURL() {
    const url = new URL(location.href);
    for (const name of ["outcome", "q", "order"]) url.searchParams.delete(name);
    for (const o of state.outcomes) url.searchParams.append("outcome", o);
    if (state.q.trim()) url.searchParams.set("q", state.q);
    if (state.order !== "severity") url.searchParams.set("order", state.order);
    try {
      history.replaceState(null, "", url);
    } catch {
      // Some browsers refuse it for a file; the filters still work.
    }
  }

  function sort() {
    const target = document.querySelector("[data-by-profile]");
    const byProfile = state.order === "profile";
    const rows = all("[data-index]").filter((row) => !row.closest("#manual"));
    for (const row of rows) if (!home.has(row)) home.set(row, row.parentElement);
    rows.sort((a, b) => a.dataset.index - b.dataset.index);
    for (const row of rows) (byProfile ? target.firstElementChild : home.get(row)).append(row);
    target.hidden = !byProfile;
    for (const row of rows) home.get(row).closest(".group").hidden = byProfile;
  }

  function filter() {
    const words = state.q.toLowerCase().split(/\s+/).filter(Boolean);
    const active = words.length > 0 || state.outcomes.size > 0;
    for (const row of all(".row")) {
      const text = words.length ? row.textContent.toLowerCase() : "";
      const outcome = !state.outcomes.size || row.dataset.outcomes.split(" ").some((o) => state.outcomes.has(o));
      row.classList.toggle("filtered", !outcome || !words.every((w) => text.includes(w)));
    }
    for (const group of all(".group")) group.classList.toggle("filtered", active && !group.querySelector(".row:not(.filtered)"));
    for (const button of all("[data-filter]")) button.setAttribute("aria-pressed", state.outcomes.has(button.dataset.filter));
    for (const button of all("[data-clear]")) button.disabled = !active;

    const count = (rows, name) => `${rows.filter((r) => !r.matches(".filtered")).length} of ${rows.length} ${name}`;
    const status = document.querySelector(".status");
    status.value = !active ? "" : "Showing " + [
      count(all("[data-index]").filter((r) => !r.closest("#manual")), "requirements"),
      count(all("#manual .row"), "manual checks"),
      count(all(".scenarios .row"), "scenarios"),
    ].join(", ");
    document.querySelector(".empty").hidden = Boolean(document.querySelector(".scenarios .row:not(.filtered)"));
  }

  function update() {
    writeURL();
    filter();
  }

  // Opens what a link points to, also if it was filtered out.
  function reveal(hash) {
    const target = hash.length > 1 && document.getElementById(decodeURIComponent(hash.slice(1)));
    if (!target) return;
    for (let el = target; el; el = el.parentElement) {
      el.classList.remove("filtered");
      if (el.matches("details")) el.open = true;
    }
    return target;
  }

  async function copy(button) {
    const pre = button.parentElement.querySelector("pre");
    let done = true;
    try {
      await navigator.clipboard.writeText(pre.textContent);
    } catch {
      getSelection().selectAllChildren(pre); // no clipboard without a secure context
      done = document.execCommand("copy");
    }
    button.dataset.label ??= button.textContent;
    button.textContent = done ? "Copied" : "Selected: press Ctrl+C";
    setTimeout(() => { button.textContent = button.dataset.label; }, 2000);
  }

  function toggleOutcome(name) {
    if (!state.outcomes.delete(name)) state.outcomes.add(name);
    update();
  }

  document.addEventListener("click", (e) => {
    const el = e.target.closest("a, button");
    if (!el) return;
    if (el.matches("[data-filter]")) {
      e.preventDefault();
      toggleOutcome(el.dataset.filter);
    } else if (el.matches("a[href^='#']")) {
      reveal(el.hash);
    } else if (el.matches("[data-copy]")) {
      copy(el);
    } else if (el.matches("[data-fold]")) {
      for (const d of all(".row:not(.filtered) > details")) d.open = el.dataset.fold === "open";
    } else if (el.matches("[data-clear]")) {
      state.outcomes.clear();
      state.q = "";
      document.querySelector(".tools").elements.q.value = "";
      update();
      document.querySelector(".tools").elements.q.focus();
    }
  });
  document.addEventListener("keydown", (e) => {
    if (e.key === " " && e.target.matches("[data-filter]")) {
      e.preventDefault();
      toggleOutcome(e.target.dataset.filter);
    }
  });
  document.addEventListener("input", (e) => {
    if (e.target.name === "q" && e.target.closest(".tools")) {
      state.q = e.target.value;
      update();
    }
  });
  document.addEventListener("change", (e) => {
    if (e.target.name === "order" && e.target.closest(".tools")) {
      state.order = e.target.value;
      sort();
      update();
    }
  });
  document.addEventListener("submit", (e) => {
    if (e.target.matches(".tools")) e.preventDefault();
  });
  document.addEventListener("toggle", (e) => {
    if (e.target.dataset?.key) folds.set(e.target.dataset.key, e.target.open);
  }, true);

  addEventListener("hashchange", () => reveal(location.hash)?.scrollIntoView());
  let closed = [];
  addEventListener("beforeprint", () => {
    closed = all("details:not([open])");
    for (const d of closed) d.open = true;
  });
  addEventListener("afterprint", () => {
    for (const d of closed) d.open = false;
    closed = [];
  });

  // Call it after replacing the content of the page: it applies the filters, the order and what was open to the new one.
  function init() {
    for (const d of all("details[data-key]")) if (folds.has(d.dataset.key)) d.open = folds.get(d.dataset.key);
    for (const el of all(".tools, [data-copy]")) el.hidden = false;
    for (const el of all("[data-filter]")) el.setAttribute("role", "button");
    const tools = document.querySelector(".tools");
    tools.elements.q.value = state.q;
    tools.elements.order.value = state.order;
    sort();
    filter();
  }

  readURL();
  init();
  reveal(location.hash)?.scrollIntoView();
  window.reportPage = { init };
})();
