// Runs static/app.js on one page after the other, with a small stand-in for the browser. typed_test.go starts it.
import fs from "node:fs";
import vm from "node:vm";

const code = fs.readFileSync(new URL("static/app.js", import.meta.url), "utf8");
const kept = new Map(); // what this tab keeps from page to page
const sessionStorage = { getItem: (k) => kept.get(k) ?? null, setItem: (k, v) => kept.set(k, v), removeItem: (k) => kept.delete(k) };

const field = (name, type, value, checked = false) => ({ name, type, value, checked });
const names = () => [field("name", "text", "laptop"), field("request", "hidden", "from the page"), field("", "submit", "")];
const choice = () => [field("which", "radio", "all", true), field("which", "radio", "some"), field("device", "checkbox", "fw1", true), field("device", "checkbox", "fw2")];

// open loads a page. user is nobody on the pages of the sign-in.
function open({ user, undone = false, back = false, forms = {}, way = null, pages = 1 }) {
  const listeners = {};
  const notice = undone ? { text: { hidden: true }, focused: false, gone: false, remove: () => (notice.gone = true), querySelector: () => notice.text, focus: () => (notice.focused = true) } : null;
  const page = { notice, forms: [] };
  for (const [action, elements] of Object.entries(forms)) {
    const details = { open: false };
    const form = { method: action.startsWith("get ") ? "get" : "post", elements, dataset: {}, details, seen: false };
    form.getAttribute = () => action.replace("get ", "");
    form.hasAttribute = (name) => name === "hx-post" && action.startsWith("/part/");
    form.closest = () => details;
    form.before = (x) => (form.has = x);
    form.scrollIntoView = () => (form.seen = true);
    page.forms.push(form);
  }
  const document = {
    addEventListener: (type, f) => (listeners[type] ??= []).push(f),
    querySelectorAll: (q) => (q === "a[data-back]" && way ? [way] : []), querySelector: () => null,
    getElementById: (id) => (id === "undone" && !notice?.gone ? notice : null),
    createElement: () => ({ setAttribute() {} }), body: { append() {}, dataset: user ? { user } : {} }, forms: page.forms,
  };
  const performance = { getEntriesByType: () => [{ type: back ? "back_forward" : "navigate" }] };
  vm.runInNewContext(code, { document, sessionStorage, performance, navigator: {}, window: {}, history: { length: pages, back: () => (page.wentBack = true) }, addEventListener() {}, setTimeout, clearTimeout, Intl, Date });
  page.submit = (i = 0) => listeners.submit.forEach((f) => f({ target: page.forms[i], preventDefault() {} }));
  return page;
}
const first = (page) => page.forms[0].elements.map((x) => (x.type === "radio" || x.type === "checkbox" ? `${x.value}:${x.checked}` : x.value)).join(" ");
const type = (elements, forms = { "/a/rename": elements }) => {
  kept.clear();
  const page = open({ user: "ann", forms });
  if (elements[0].type === "text") elements[0].value = "typed";
  else [elements[0].checked, elements[1].checked, elements[2].checked, elements[3].checked] = [false, true, false, true];
  page.submit();
};
const signIn = () => open({ forms: { "/dev/signin": [field("email", "text", "ann")] } }).submit();
// The page comes new from the server, so its hidden field can have another value.
const later = () => names().map((x) => (x.type === "hidden" ? { ...x, value: "from the new page" } : x));
const again = (more = {}, form = later()) => open({ user: "ann", undone: true, forms: { "/a/rename": form }, ...more });
const out = {};

type(names());
signIn();
let page = again();
out.comesBack = [first(page), page.forms[0].details.open, page.forms[0].has === page.notice, page.notice.text.hidden, page.notice.focused, kept.size];
type(choice());
signIn();
page = again({}, choice());
out.choices = first(page);
type(names());
page = again({ undone: false, back: true });
out.goesBack = [first(page), page.forms[0].seen];
type(names());
page = again({ undone: false });
out.wasSaved = [first(page), kept.size];
type(names());
signIn();
page = again({ user: "bob" });
out.somebodyElse = [first(page), page.notice.gone, page.notice.focused, kept.size];
type(names());
signIn();
page = again({ forms: { "/b/rename": later() } });
out.anotherForm = [first(page), page.notice.text.hidden, kept.size];
// A button without a field, and a form that is only a part of the page: only who pressed it is kept.
for (const [name, forms] of [["aPart", { "/part/accept": names() }], ["aButton", { "/pause": [field("", "submit", "")] }]]) {
  type(names(), forms);
  const text = [...kept.values()].join().includes("laptop");
  signIn();
  page = open({ user: "ann", undone: true, forms });
  const same = [first(page), page.notice.gone, page.notice.text.hidden, page.notice.focused, kept.size];
  type(names(), forms);
  signIn();
  page = open({ user: "bob", undone: true, forms });
  out[name] = [text, same, page.notice.gone, page.notice.focused, kept.size];
}
type(names(), { "get /audit": names() });
out.aFilter = kept.size;
kept.clear();
type([field("name", "text", "laptop"), field("secret", "password", "never kept"), { ...field("code", "text", "never kept"), autocomplete: "one-time-code" }, field("", "submit", "")]);
out.keptAnyway = [...kept.values()].join().includes("never kept");
// The link "Go back" of a page about a problem. Without an earlier page in this tab it is a link like any other.
out.theLink = [2, 1].map((pages) => {
  const way = { addEventListener: (type, f) => type === "click" && (way.click = f) };
  let stopped = false;
  const problem = open({ user: "ann", way, pages });
  way.click({ preventDefault: () => (stopped = true) });
  return [problem.wentBack === true, stopped];
});
console.log(JSON.stringify(out));
