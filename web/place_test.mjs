// Runs static/app.js with a small stand-in for a page with a list. place_test.go starts it.
import fs from "node:fs";
import vm from "node:vm";

const code = fs.readFileSync(new URL("static/app.js", import.meta.url), "utf8");
const kept = new Map(); // what this tab keeps from page to page
const sessionStorage = { getItem: (k) => kept.get(k) ?? null, setItem: (k, v) => kept.set(k, v), removeItem: (k) => kept.delete(k) };

// open loads a page with these rows. Each is 100 high, below a head of 50.
function open({ user = "ann", path = "/users", rows = [], undone = false, menu = null, parts = {} } = {}) {
  const listeners = {};
  const page = { at: null, scrolled: 0, rows: [] };
  const target = (name) => ({ focus: (how) => ((page.at = name), (page.ring = how?.focusVisible)), scrollIntoView: () => (page.shown = name), getBoundingClientRect: () => ({ top: 0, bottom: 20 }) });
  const h1 = target("h1");
  for (const [i, id] of rows.entries()) {
    const name = { ...target(id), getBoundingClientRect: () => ({ top: 60 + 100 * i - page.scrolled, bottom: 80 + 100 * i - page.scrolled }) };
    const row = { dataset: { item: id }, getBoundingClientRect: () => ({ top: 50 + 100 * i - page.scrolled }), querySelector: () => name };
    row.form = { method: "post", elements: [], dataset: {}, hasAttribute: () => false, getAttribute: () => "/", closest: () => row };
    page.rows.push(row);
  }
  const document = {
    addEventListener: (type, f) => (listeners[type] ??= []).push(f),
    querySelectorAll: (q) => ({ "[data-item]": page.rows, "details[data-menu]": menu ? [menu] : [] })[q] ?? [],
    querySelector: (q) => (q === "h1" ? h1 : null),
    getElementById: (id) => (id === "undone" && undone ? { focus() {}, remove() {}, querySelector: () => ({}) } : (parts[id] ?? null)),
    createElement: () => ({ setAttribute() {} }), body: { append() {}, closest: () => null, getBoundingClientRect: () => ({ top: 0, bottom: 400 }), dataset: user ? { user } : {} }, forms: [],
  };
  document.activeElement = document.body;
  vm.runInNewContext(code, {
    document, sessionStorage, location: { pathname: path }, performance: { getEntriesByType: () => [] }, DOMParser: class { parseFromString = () => ({ querySelector: () => null }); }, scrollBy: (x, y) => (page.scrolled += y),
    innerHeight: 400, navigator: {}, window: {}, history: { length: 1 }, addEventListener() {}, setTimeout, clearTimeout, Intl, Date,
  });
  page.document = document;
  page.fire = (type, e) => (listeners[type] ?? []).forEach((f) => f(e));
  page.press = (form, keys = true) => {
    document.activeElement = { matches: () => keys };
    page.fire("submit", { target: form, preventDefault() {} });
  };
  return page;
}
const all = ["a", "b", "c", "d"];
// after presses the button in a row of a page that was scrolled by 100, and opens the next page.
function after(row, next, keys = true) {
  kept.clear();
  const page = open({ rows: all });
  page.scrolled = 100;
  page.press(page.rows[row].form, keys);
  const then = open(next);
  return [then.at, then.scrolled, kept.has("besfort-place")];
}
const out = {
  same: after(2, { rows: all }),
  moved: after(2, { rows: ["c", "a", "b", "d"] }),
  gone: after(2, { rows: ["a", "b", "d"] }),
  theLast: after(3, { rows: ["a", "b", "c"] }),
  theOnly: after(0, { rows: [] }),
  otherPage: after(2, { rows: all, path: "/" }),
  somebodyElse: after(2, { rows: all, user: "bob" }),
  signedOut: after(2, { user: "", path: "/signin" }),
  notDone: after(2, { rows: all, undone: true }),
};
out.ring = [true, false].map((keys) => {
  kept.clear();
  const page = open({ rows: all });
  page.press(page.rows[1].form, keys);
  return open({ rows: all }).ring;
});
// A form with a page of its own names the list that comes after it.
kept.clear();
let page = open({ path: "/clients/b/devices", rows: ["b"] });
page.rows[0].dataset.list = "/clients";
page.press(page.rows[0].form);
page = open({ path: "/clients", rows: all });
out.ownPage = [page.at, page.shown];
// The menu closes when Tab leaves it, and not on the way through it or when the whole window is left.
out.menu = ["inside", "outside", null].map((to) => {
  const menu = { open: true, on: {}, addEventListener: (t, f) => (menu.on[t] = f), contains: (x) => x === "inside", removeAttribute: () => (menu.open = false) };
  open({ menu });
  menu.on.focusout({ relatedTarget: to });
  return menu.open;
});
// The row was high while its form was open, so its top was far above the screen. Now it is low, and its name comes on the screen.
kept.clear();
page = open({ rows: all });
page.scrolled = 700;
page.press(page.rows[1].form);
page = open({ rows: all });
out.longForm = [page.at, page.shown];
// Two parts of the page come new. Whoever was in one goes on at its start when their link is gone, and nothing scrolls when
// they were at its start already.
const at = (id, parentElement = null) => ({ id, parentElement, isConnected: false, closest(q) { return q === "li" ? null : this; }, querySelectorAll: () => [], getBoundingClientRect: () => ({ top: 0, bottom: 20 }) });
out.part = [at("", at("devices")), at("to-relay", at("devices")), at("devices"), at("", at("elsewhere")), { ...at("", at("devices")), isConnected: true }, null].map((was) => {
  const did = [];
  const part = (id) => ({ id, focus: (how) => did.push(id, how.preventScroll), scrollIntoView: () => did.push("shown") });
  const p = open({ parts: { devices: part("devices"), "without-device": part("without-device") } });
  if (was) p.document.activeElement = was;
  p.fire("htmx:beforeSwap", { detail: {} });
  p.document.activeElement = p.document.body;
  p.fire("htmx:afterSettle", { detail: { elt: { id: "without-device" } } });
  return did;
});
// The list of devices comes new. Each device has a link and a button in its row. refresh says where somebody goes on who was
// at one of them, and whether the page moved there. left are the ids that are still there.
function refresh(from, left, { onScreen = true, focused = false } = {}) {
  const did = [];
  const links = [];
  const list = { id: "devices", parentElement: null, closest: (q) => (q === "li" ? null : list), querySelectorAll: () => links };
  for (const name of all) {
    const row = { querySelector: () => links.find((x) => x.id === "device-" + name) };
    for (const [id, tagName] of [["device-" + name, "A"], ["review-" + name, "BUTTON"]]) {
      const top = onScreen ? 100 : -700;
      links.push({ id, tagName, parentElement: list, isConnected: false, closest: (q) => (q === "li" ? row : list), getBoundingClientRect: () => ({ top, bottom: top + 20 }) });
    }
  }
  const target = (id) => ({ id, tagName: "A", focus: (how) => did.push(id, how?.preventScroll), scrollIntoView: () => did.push("shown") });
  const p = open({ parts: Object.fromEntries(["devices", ...left].map((id) => [id, target(id)])) });
  p.document.activeElement = links.find((x) => x.id === from);
  p.fire("htmx:beforeSwap", { detail: {} });
  p.document.activeElement = focused ? { id: from } : p.document.body; // htmx gives the focus to the new copy
  p.fire("htmx:afterSettle", { detail: {} });
  return did;
}
const ids = (...names) => names.flatMap((n) => ["device-" + n, "review-" + n]);
out.row = {
  middle: refresh("device-b", ids("a", "c", "d")),
  last: refresh("device-d", ids("a", "b", "c")),
  several: refresh("device-b", ids("a")),
  none: refresh("device-b", []),
  button: refresh("review-b", ids("a", "c", "d")),
  onlyTheButton: refresh("review-b", ["device-b", ...ids("a", "c", "d")]),
  scrolledOn: refresh("device-b", ids("a", "c", "d"), { onScreen: false }),
  stillThere: refresh("device-b", ids(...all), { focused: true }),
};
// A search, and a form that is only a part of the page, load no page to come back to.
out.noPlace = [{ method: "get" }, { hasAttribute: (x) => x === "hx-post" }].map((other) => {
  kept.clear();
  const p = open({ rows: all });
  p.press({ ...p.rows[1].form, ...other });
  return kept.has("besfort-place");
});
// A button that was off for a moment lost the focus. The message why nothing came of it takes it.
out.wrong = [true, false].map((lost) => {
  let focused = false;
  const p = open();
  if (!lost) p.document.activeElement = {};
  p.fire("htmx:sendError", { detail: { elt: { querySelector: () => ({ focus: () => (focused = true) }) }, xhr: { responseText: "" } } });
  return focused;
});
console.log(JSON.stringify(out));
