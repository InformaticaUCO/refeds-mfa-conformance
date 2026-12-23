"use strict";
// Follows the run. When the suite says that something changed, this asks for the same page again and shows the content of
// its <main>: the server makes all the content, and what comes from the IdP arrives escaped.
(() => {
  const all = (selector, root = document) => [...root.querySelectorAll(selector)];
  const page = () => document.querySelector("main[data-version]");
  const notice = (name, on) => { document.querySelector(`.live [data-${name}]`).hidden = !on; };

  let shown = page().dataset.version; // empty if the page may be out of date
  let folds = defaults(page());
  let leaving = false; // a form was sent, so another page is on its way

  function defaults(root) {
    return new Map(all("details[data-key]", root).map((d) => [d.dataset.key, d.open]));
  }

  // The connection. Only the visible pages have one, because a browser opens few to the same server.
  let source, retry, watchdog, alarm;

  function hangUp() {
    source?.close();
    clearTimeout(retry);
    clearTimeout(watchdog);
  }

  function connect() {
    hangUp();
    source = new EventSource("/events");
    watch();
    source.onmessage = (e) => {
      watch();
      clearTimeout(alarm);
      alarm = undefined;
      notice("lost", false);
      if (e.data !== shown) refresh();
    };
    source.onerror = lost;
  }

  function watch() {
    clearTimeout(watchdog);
    watchdog = setTimeout(lost, 40_000); // the server says something every 15 s
  }

  function lost() {
    hangUp();
    retry = setTimeout(connect, 1000);
    alarm ??= setTimeout(notice, 1500, "lost", true);
  }

  document.addEventListener("visibilitychange", () => {
    if (document.hidden) hangUp();
    else connect();
  });

  // The content.
  let loading = false;
  let again = false;
  let held = false;

  function dirty(forms = "form:not(.tools)") {
    return all(`main ${forms} :is(input:not([type=hidden]), textarea)`).some((el) =>
      ["checkbox", "radio"].includes(el.type) ? el.checked !== el.defaultChecked : el.value !== el.defaultValue);
  }

  function hold() {
    held = dirty();
    notice("held", held && !leaving);
    return held || leaving;
  }

  async function refresh() {
    again = true;
    if (loading) return;
    loading = true;
    try {
      while (again && !hold()) {
        again = false;
        const response = await fetch(location.href, { cache: "no-store" });
        // A parsed document runs no script, not even once its nodes are here.
        const next = new DOMParser().parseFromString(await response.text(), "text/html").querySelector("main[data-version]");
        if (!next) throw new Error("not a page of the suite");
        if (hold()) return;
        swap(next);
      }
    } catch {
      shown = ""; // so the next message asks for it again
    } finally {
      loading = false;
    }
  }

  // What tells an element in the next version of the page.
  function mark(el) {
    return [
      el.localName, el.id, el.name, el.getAttribute("value"), el.getAttribute("href"), el.localName === "button" && el.textContent,
      el.closest("form")?.getAttribute("action"), el.closest("[data-key]")?.dataset.key,
    ].join("\n");
  }

  const twin = (el, root) => all(el.localName, root).find((e) => mark(e) === mark(el));

  function swap(next) {
    const main = page();
    const active = main.contains(document.activeElement) ? document.activeElement : null;
    const caret = active?.type === "search" || active?.type === "text" ? [active.selectionStart, active.selectionEnd] : null;
    const anchor = scrollY > 0 ? all("[id], [data-key]", main).find((el) => el.getClientRects().length && el.getBoundingClientRect().top >= 0) : null;
    const top = anchor?.getBoundingClientRect().top;
    const [x, y] = [scrollX, scrollY];
    const scrolled = all("pre", main).filter((pre) => pre.scrollTop > 0).map((pre) => [pre, pre.scrollTop]);
    const toggled = all("details[data-key]", main).filter((d) => folds.has(d.dataset.key) && d.open !== folds.get(d.dataset.key));

    folds = defaults(next);
    for (const d of toggled) {
      const same = twin(d, next);
      if (same) same.open = d.open;
    }
    main.replaceChildren(...next.childNodes);
    shown = main.dataset.version = next.dataset.version;
    window.reportPage?.init();
    start();

    if (active) {
      const same = twin(active, main);
      (same ?? main.querySelector("[tabindex='-1']")).focus({ preventScroll: true });
      if (same && caret) same.setSelectionRange(...caret);
    }
    for (const [pre, at] of scrolled) {
      const same = twin(pre, main);
      if (same) same.scrollTop = at;
    }
    scrollTo(x, y);
    const same = anchor && twin(anchor, main);
    if (same?.getClientRects().length) scrollBy(0, same.getBoundingClientRect().top - top);
  }

  // The wait between two exchanges.
  let clock;

  function countDown() {
    clearInterval(clock);
    const out = page().querySelector("[data-left]");
    if (!out) return;
    const end = Date.now() + out.dataset.left * 1000;
    const tick = () => {
      const left = Math.max(0, Math.ceil((end - Date.now()) / 1000));
      out.textContent = `${Math.floor(left / 60)}:${String(left % 60).padStart(2, "0")}`;
      if (left > 0) return;
      clearInterval(clock);
      refresh();
    };
    clock = setInterval(tick, 250);
    tick();
  }

  function start() {
    for (const button of all("[data-copy-address]")) button.hidden = false;
    countDown();
  }

  async function copy(button) {
    const address = document.getElementById("address");
    let done = true;
    try {
      await navigator.clipboard.writeText(address.textContent);
    } catch {
      getSelection().selectAllChildren(address); // no clipboard without a secure context
      done = document.execCommand("copy");
    }
    button.textContent = done ? "Copied" : "Selected: press Ctrl+C";
    setTimeout(() => { button.textContent = "Copy the address"; }, 2000);
  }

  document.addEventListener("click", (e) => {
    const button = e.target.closest("button");
    if (button?.matches("[data-copy-address]")) copy(button);
    if (button?.matches("[data-discard]")) {
      for (const form of all("main form:not(.tools)")) form.reset();
      refresh();
    }
  });
  document.addEventListener("input", (e) => {
    const { name, value, checked, form } = e.target;
    const other = { completed: checked && "asked", asked: !checked && "completed" }[name]; // what was completed was asked for
    if (other) for (const el of all(`[name=${other}]`, form)) if (el.value === value) el.checked = checked;
    if (name === "answer") form.elements.note.required = value === "no";
    if (held && !dirty()) refresh();
  });
  document.addEventListener("submit", (e) => {
    if (e.defaultPrevented) return;
    if (dirty(`form.answer:not([action="${e.target.getAttribute("action")}"])`) && !confirm("Another answer is not saved yet, and it will be lost. Go on?")) {
      e.preventDefault();
      return;
    }
    leaving = true;
    setTimeout(() => { leaving = false; }, 10_000); // if the browser stayed here after all
  });
  addEventListener("pageshow", () => { leaving = false; });

  start();
  if (!document.hidden) connect();
})();
