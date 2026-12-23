"use strict";
// Adds tabs, filters, search, order and copy. The page is complete without it, and text from the IdP is only ever read as text.
(() => {
  const all = (selector, root = document) => [...root.querySelectorAll(selector)];
  const byID = (hash) => (hash.length > 1 ? document.getElementById(decodeURIComponent(hash.slice(1))) : null);
  // The filters of each list, with their names in the address.
  const lists = {
    requirements: { outcomes: new Set(), q: "", order: "severity", param: { outcomes: "outcome", q: "q", order: "order" } },
    scenarios: { outcomes: new Set(), q: "", order: "", param: { outcomes: "state", q: "find" } },
  };
  const folds = new Map(); // by data-key, so that they outlive a change of the content
  let current = "summary";

  // The address.
  function readURL() {
    const p = new URLSearchParams(location.search);
    for (const list of Object.values(lists)) {
      list.outcomes = new Set(p.getAll(list.param.outcomes));
      list.q = p.get(list.param.q) ?? "";
    }
    lists.requirements.order = p.get("order") === "profile" ? "profile" : "severity";
    if (lists.requirements.outcomes.delete("manual")) current = "manual"; // it has its own tab
    else if (lists.requirements.outcomes.size || lists.requirements.q) current = "requirements";
    else if (lists.scenarios.outcomes.size || lists.scenarios.q) current = "scenarios";
  }

  function go(url, push) {
    try {
      history[push ? "pushState" : "replaceState"](null, "", url);
    } catch {
      // Some browsers refuse it for a file; everything else still works.
    }
  }

  function writeURL() {
    const url = new URL(location.href);
    for (const { param, ...list } of Object.values(lists)) {
      for (const name of Object.values(param)) url.searchParams.delete(name);
      for (const o of list.outcomes) url.searchParams.append(param.outcomes, o);
      if (list.q.trim()) url.searchParams.set(param.q, list.q);
      if (list.order === "profile") url.searchParams.set(param.order, list.order);
    }
    go(url, false);
  }

  // The tabs.
  function show(name) {
    current = name;
    for (const tab of all("[data-tab]")) {
      const on = tab.hash === "#" + name;
      tab.setAttribute("aria-selected", on);
      tab.tabIndex = on ? 0 : -1;
    }
    for (const panel of all("[data-panel]")) panel.hidden = panel.id !== name;
  }

  function choose(tab, push) {
    go(tab.hash, push);
    show(tab.hash.slice(1));
    tab.focus({ preventScroll: true });
    const bar = document.querySelector(".tabs");
    if (bar.getBoundingClientRect().top <= 0) document.querySelector("[data-panel]:not([hidden])").scrollIntoView();
  }

  // Opens what a link points to, also if it is in another tab or filtered out.
  function reveal(hash) {
    const target = byID(hash);
    const panel = target?.closest("[data-panel]");
    if (!panel) return;
    show(panel.id);
    if (target === panel) return panel;
    for (let el = target; el; el = el.parentElement) {
      el.classList.remove("filtered");
      if (el.matches("details")) el.open = true;
    }
    const own = target.querySelector(":scope > details");
    if (own) own.open = true;
    return target;
  }

  function visit(hash) {
    const target = reveal(hash || "#summary");
    if (!target) return;
    target.scrollIntoView();
    let to = target.querySelector(":scope > details > summary");
    if (!to) {
      to = target;
      to.tabIndex = -1;
    }
    to.focus({ preventScroll: true });
  }

  // The lists.
  const formOf = (name) => document.querySelector(`.tools[data-list=${name}]`);
  const rowsOf = (name) => all(`#${name} > .rows > .row`);

  function sort() {
    const by = lists.requirements.order === "profile" ? "index" : "rank";
    const rows = rowsOf("requirements");
    rows.forEach((row, i) => { row.dataset.rank ??= i; });
    rows.sort((a, b) => a.dataset[by] - b.dataset[by]);
    for (const row of rows) row.parentElement.append(row);
  }

  function filter(name) {
    const list = lists[name];
    const words = list.q.toLowerCase().split(/\s+/).filter(Boolean);
    const active = words.length > 0 || list.outcomes.size > 0;
    const rows = rowsOf(name);
    let shown = 0;
    for (const row of rows) {
      const text = words.length ? row.textContent.toLowerCase() : "";
      const match = (!list.outcomes.size || list.outcomes.has(row.dataset.outcomes)) && words.every((w) => text.includes(w));
      row.classList.toggle("filtered", !match);
      if (match) shown++;
    }
    const form = formOf(name);
    for (const button of all("[data-filter]", form)) button.setAttribute("aria-pressed", list.outcomes.has(button.dataset.filter));
    form.querySelector("[data-clear]").disabled = !active;
    form.querySelector(".status").value = active ? `Showing ${shown} of ${rows.length}` : "";
    document.querySelector(`#${name} .empty`).hidden = shown > 0;
  }

  function update(name) {
    writeURL();
    filter(name);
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

  document.addEventListener("click", (e) => {
    const el = e.target.closest("a, button");
    if (!el || e.ctrlKey || e.metaKey || e.shiftKey) return;
    const name = el.closest(".tools")?.dataset.list;
    if (el.matches("[data-tab]")) {
      e.preventDefault();
      choose(el, el.hash.slice(1) !== current);
    } else if (el.matches("a[href^='#']")) {
      e.preventDefault();
      const from = el.closest("[data-panel] .row[id]");
      if (from) go("#" + from.id, false); // the back button returns to the row of the link
      if (el.dataset.pick) {
        lists.requirements.outcomes = new Set([el.dataset.pick]);
        lists.requirements.q = formOf("requirements").elements.q.value = "";
        update("requirements");
      }
      go(el.hash, true);
      visit(el.hash);
    } else if (el.matches("[data-filter]")) {
      const { outcomes } = lists[name];
      if (!outcomes.delete(el.dataset.filter)) outcomes.add(el.dataset.filter);
      update(name);
    } else if (el.matches("[data-clear]")) {
      const input = el.form.querySelector("[type=search]");
      lists[name].outcomes.clear();
      lists[name].q = input.value = "";
      update(name);
      input.focus();
    } else if (el.matches("[data-copy]")) {
      copy(el);
    }
  });
  document.addEventListener("keydown", (e) => {
    if (!e.target.matches("[data-tab]") || e.ctrlKey || e.metaKey || e.altKey) return;
    const tabs = all("[data-tab]");
    const i = tabs.indexOf(e.target);
    const to = { ArrowRight: i + 1, ArrowLeft: i - 1 + tabs.length, Home: 0, End: tabs.length - 1, " ": i }[e.key];
    if (to === undefined) return;
    e.preventDefault();
    choose(tabs[to % tabs.length], false);
  });
  document.addEventListener("input", (e) => {
    const name = e.target.closest(".tools")?.dataset.list;
    if (!name || e.target.type !== "search") return;
    lists[name].q = e.target.value;
    update(name);
  });
  document.addEventListener("change", (e) => {
    if (e.target.name !== "order") return;
    lists.requirements.order = e.target.value;
    sort();
    update("requirements");
  });
  document.addEventListener("submit", (e) => {
    if (e.target.matches(".tools")) e.preventDefault();
  });
  document.addEventListener("toggle", (e) => {
    if (e.target.dataset?.key) folds.set(e.target.dataset.key, e.target.open);
  }, true);

  addEventListener("hashchange", () => visit(location.hash));
  let closed = [];
  addEventListener("beforeprint", () => {
    closed = all("details:not([open])");
    for (const d of closed) d.open = true;
  });
  addEventListener("afterprint", () => {
    for (const d of closed) d.open = false;
    closed = [];
  });

  // Call it after replacing the content of the page: it applies the tab, the filters, the order and what was open to the new one.
  function init() {
    for (const d of all("details[data-key]")) if (folds.has(d.dataset.key)) d.open = folds.get(d.dataset.key);
    for (const el of all(".tools, [data-copy]")) el.hidden = false;
    const tabs = document.querySelector("[data-tabs]");
    tabs.setAttribute("role", "tablist");
    tabs.setAttribute("aria-label", "Sections of the report");
    tabs.parentElement.setAttribute("role", "presentation");
    for (const li of tabs.children) li.setAttribute("role", "presentation");
    for (const tab of all("[data-tab]")) {
      const panel = byID(tab.hash);
      tab.id = "tab-" + panel.id;
      tab.setAttribute("role", "tab");
      tab.setAttribute("aria-controls", panel.id);
      panel.setAttribute("role", "tabpanel");
      panel.setAttribute("aria-labelledby", tab.id);
    }
    for (const [name, list] of Object.entries(lists)) {
      const { elements } = formOf(name);
      elements[list.param.q].value = list.q;
      if (list.param.order) elements.order.value = list.order;
      filter(name);
    }
    sort();
    show(current);
  }

  readURL();
  init();
  if (byID(location.hash)) {
    visit(location.hash);
    addEventListener("load", () => { // the browser goes to the fragment by itself and drops the focus
      if (document.activeElement === document.body) visit(location.hash);
    });
  }
  window.reportPage = { init };
})();
