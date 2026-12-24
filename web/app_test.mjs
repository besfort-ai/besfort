// Runs static/app.js with a small stand-in for the page. app_test.go starts it, once for each time zone.
import fs from "node:fs";
import vm from "node:vm";

const listeners = {};
const on = (type, f) => (listeners[type] ??= []).push(f);
const time = (style, at, children = []) => ({ dataset: { time: style }, dateTime: at, title: "24 December 2026, 18:45:07.123 UTC", textContent: "", children });
const page = {
  "time[data-time]": ["words", "clock", "seconds", "exact"].map((s) => time(s, "2026-12-24T18:45:07.123Z")),
  "[data-zone]": [{ textContent: "" }],
};
page["time[data-time]"].push(time("row", "2026-12-24T18:45:07Z", [{}, {}]), time("words", "no time"));
const label = { textContent: "Day (UTC)" };
const chosen = process.argv[2]; // the day in the address, or nothing
const day = { value: chosen, on: {}, addEventListener: (t, f) => (day.on[t] = f) };
day.form = { elements: { zone: { value: chosen ? "Asia/Tokyo" : "" } }, querySelector: () => label };
const document = {
  addEventListener: on,
  querySelectorAll: (q) => page[q] ?? [],
  querySelector: (q) => (q === "input[name=day]" ? day : null),
  createElement: () => ({ setAttribute() {} }),
  body: { append() {}, dataset: {} },
  getElementById: () => null,
};
// Enough of the browser's own to find the title of a page and the text after it.
class DOMParser {
  parseFromString(html) {
    const text = (tag) => html.match(new RegExp(`<${tag}>([^<]*)<`))?.[1];
    return { querySelector: (q) => ({ textContent: text(q === "h1" ? "h1" : "p") }) };
  }
}
vm.runInNewContext(fs.readFileSync(new URL("static/app.js", import.meta.url), "utf8"), {
  document, DOMParser, navigator: {}, window: {}, addEventListener() {}, setTimeout, clearTimeout, Intl, Date,
});
const shown = () => page["time[data-time]"].map((e) => e.textContent || e.children.map((c) => c.textContent).join(" "));
const out = { first: shown(), said: page["[data-zone]"][0].textContent, zone: day.form.elements.zone.value, label: label.textContent };
page["time[data-time]"] = [time("words", "2026-07-01T23:30:00Z")]; // htmx puts a new part into the page
for (const f of listeners["htmx:afterSwap"] ?? []) f({});
out.swapped = shown();
day.on.change?.();
out.changed = [day.form.elements.zone.value, label.textContent];
// A form that is a part of the page says why nothing came of it.
const wrong = { textContent: "" };
const form = { querySelector: (q) => (q === "[data-wrong]" ? wrong : null) };
out.failed = [["htmx:responseError", "<h1>Only an admin</h1><p>Ask one.</p>"], ["htmx:sendError", ""]].map(([type, responseText]) => {
  for (const f of listeners[type]) {
    f({ detail: { elt: form, xhr: { responseText } } });
    f({ detail: { elt: { querySelector: () => null }, xhr: { responseText: "<h1>of another part</h1>" } } });
  }
  return wrong.textContent;
});
// A click elsewhere closes a menu, but not a form with text in it.
const open = () => ({ contains: () => false, removeAttribute() { this.closed = true; }, closed: false });
const [menu, withText] = [open(), open()];
page["details[open]:not([data-keep])"] = [menu];
page["details[open]"] = [menu, withText];
for (const f of listeners.click) f({ target: { closest: () => null } });
out.closed = [menu.closed, withText.closed];
console.log(JSON.stringify(out));
