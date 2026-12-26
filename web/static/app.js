// Small portal script. No inline scripts anywhere (strict Content-Security-Policy).
// Close an open menu when someone clicks elsewhere or presses Escape. A form with text in it stays open at a click.
document.addEventListener("click", (e) => {
  for (const d of document.querySelectorAll("details[open]:not([data-keep])")) {
    if (!d.contains(e.target)) d.removeAttribute("open");
  }
});
document.addEventListener("keydown", (e) => {
  if (e.key !== "Escape" || e.isComposing) return; // while composing, it only ends the word
  for (const d of document.querySelectorAll("details[open]")) {
    // Somebody with a keyboard stays where they opened it.
    if (d.contains(document.activeElement)) d.querySelector("summary").focus();
    d.removeAttribute("open");
  }
});
// The menu covers a part of the page, so it closes for somebody who leaves it with Tab.
for (const d of document.querySelectorAll("details[data-menu]")) {
  d.addEventListener("focusout", (e) => {
    if (e.relatedTarget && !d.contains(e.relatedTarget)) d.removeAttribute("open");
  });
}
// Buttons that copy the text of another element. They are hidden without this script. What came of it
// stands on the button, and a screen reader says it.
const said = document.createElement("p");
said.className = "sr-only";
said.setAttribute("role", "status");
document.body.append(said);
for (const b of document.querySelectorAll("button[data-copy]")) {
  const text = document.getElementById(b.dataset.copy);
  if (!text || !navigator.clipboard) continue;
  b.hidden = false;
  b.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(text.textContent);
      b.textContent = "Copied";
    } catch {
      b.textContent = "Select the line and copy it";
    }
    said.textContent = "";
    setTimeout(() => (said.textContent = b.textContent), 100); // the same words twice are said twice
  });
}
// The server writes every time in UTC and says so. Here they become the time of this browser, in the same
// words. The exact time in UTC stays in the title.
const zone = Intl.DateTimeFormat().resolvedOptions().timeZone;
const local = new Intl.DateTimeFormat("en-GB", {
  day: "numeric", month: "long", year: "numeric",
  hour: "2-digit", minute: "2-digit", second: "2-digit", fractionalSecondDigits: 3, hourCycle: "h23",
});
function localTimes() {
  for (const e of document.querySelectorAll("time[data-time]")) {
    const at = new Date(e.dateTime);
    if (isNaN(at)) continue;
    const p = Object.fromEntries(local.formatToParts(at).map((x) => [x.type, x.value]));
    const clock = `${p.hour}:${p.minute}`;
    const day = `${p.day} ${p.month} ${p.year}`;
    if (e.dataset.time === "words") e.textContent = `${day} at ${clock}`;
    if (e.dataset.time === "clock") e.textContent = clock;
    if (e.dataset.time === "seconds") e.textContent = `${clock}:${p.second}`;
    if (e.dataset.time === "exact") e.textContent = `${day}, ${clock}:${p.second}.${p.fractionalSecond} (${e.title})`;
    if (e.dataset.time === "row") {
      e.children[0].textContent = `${p.day} ${p.month.slice(0, 3)}`;
      e.children[1].textContent = `${clock}:${p.second}`;
    }
  }
  for (const e of document.querySelectorAll("[data-zone]")) e.textContent = `Times are in the time zone of your browser, ${zone}.`;
}
if (zone) {
  localTimes();
  document.addEventListener("htmx:afterSwap", localTimes); // a part of the page came new
  // The filter for a day means a day here. One that is chosen already keeps its time zone until it is changed.
  const day = document.querySelector("input[name=day]");
  const here = () => {
    day.form.elements.zone.value = zone;
    day.form.querySelector("[data-zone-label]").textContent = `Day (${zone})`;
  };
  if (day?.value) day.addEventListener("change", here);
  else if (day) here();
}
// What somebody filled in stays in this tab until the server has taken it. It comes back into the form when they had to
// sign in again, or go back from a page about a problem, and only for the same person.
const typed = "besfort-typed";
const isField = (x) => x.name && !["hidden", "password", "submit"].includes(x.type) && x.autocomplete !== "one-time-code";
document.addEventListener("submit", (e) => {
  const user = document.body.dataset.user;
  if (!user) return; // a step of the sign-in, and the text waits for its end
  const fields = [...e.target.elements].filter(isField).map((x) => [x.name, x.type, x.value, x.checked]);
  try {
    sessionStorage.removeItem(typed);
    if (e.target.method !== "post") return;
    // A form that is only a part of the page keeps its text itself. Others beside it can have the same address. Here
    // it only counts who pressed the button, as for a button without a field.
    if (e.target.hasAttribute("hx-post")) fields.length = 0;
    sessionStorage.setItem(typed, JSON.stringify({ user, form: e.target.getAttribute("action"), fields }));
  } catch {
    // The browser keeps nothing for this page.
  }
});
function fillInAgain() {
  const undone = document.getElementById("undone");
  let kept;
  try {
    kept = JSON.parse(sessionStorage.getItem(typed));
    sessionStorage.removeItem(typed);
  } catch {
    return;
  }
  const back = performance.getEntriesByType("navigation")[0]?.type === "back_forward";
  if (kept && kept.user !== document.body.dataset.user) {
    undone?.remove(); // somebody else pressed that button
    return;
  }
  if (!kept?.fields.length || !(undone || back)) return;
  const form = [...document.forms].find((f) => f.getAttribute("action") === kept.form);
  if (!form) return;
  const choice = (type) => type === "radio" || type === "checkbox";
  for (const x of [...form.elements].filter(isField)) {
    const was = kept.fields.find(([name, type, value]) => name === x.name && type === x.type && (!choice(type) || value === x.value));
    if (was && choice(x.type)) x.checked = was[3];
    else if (was) x.value = was[2];
  }
  const hidden = form.closest("details");
  if (hidden) hidden.open = true;
  if (undone) {
    undone.querySelector("[hidden]").hidden = false;
    form.before(undone);
  } else {
    form.scrollIntoView({ block: "center" });
  }
}
if (document.body.dataset.user) fillInAgain(); // the page for signing in leaves it alone
document.getElementById("undone")?.focus(); // so that it is on the screen, and a screen reader says it
// A button in a long list loads the page again. Then it goes on in the same row, or in the next one when that row is gone.
const place = "besfort-place";
document.addEventListener("submit", (e) => {
  try {
    sessionStorage.removeItem(place);
    const item = e.target.closest("[data-item]");
    const user = document.body.dataset.user;
    if (!item || !user || e.target.method !== "post" || e.target.hasAttribute("hx-post")) return;
    const at = { user, id: item.dataset.item, keys: !!document.activeElement?.matches(":focus-visible") }; // Enter in a field counts too
    if (item.dataset.list) {
      at.page = item.dataset.list; // the form has a page of its own
    } else {
      at.page = location.pathname;
      at.index = [...document.querySelectorAll("[data-item]")].indexOf(item);
      at.top = item.getBoundingClientRect().top;
    }
    sessionStorage.setItem(place, JSON.stringify(at));
  } catch {
    // The browser keeps nothing for this page.
  }
});
function backToTheRow() {
  let at;
  try {
    at = JSON.parse(sessionStorage.getItem(place));
    sessionStorage.removeItem(place);
  } catch {
    return;
  }
  if (!at || at.user !== document.body.dataset.user || at.page !== location.pathname || document.getElementById("undone")) return;
  const items = [...document.querySelectorAll("[data-item]")];
  const item = items.find((i) => i.dataset.item === at.id) ?? items[Math.min(at.index, items.length - 1)];
  const name = item?.querySelector("h2, [data-name]") ?? document.querySelector("h1");
  name.tabIndex = -1;
  name.focus({ preventScroll: true, focusVisible: at.keys });
  if (item && at.top !== undefined) scrollBy(0, item.getBoundingClientRect().top - at.top);
  const { top, bottom } = name.getBoundingClientRect();
  if (top < 0 || bottom > innerHeight) name.scrollIntoView({ block: "center" }); // a long form in the row is closed now
}
backToTheRow(); // on a page for nobody, it only forgets the place
// When a part of the page comes new without the link that somebody was at, they go on at the next link that is still there,
// or else at the start of that part.
let wasIn;
let around; // the ids from there outwards
let nearby; // the ids of the links after it in the same part, and then of those before it. The one in its own row comes first.
let seen; // whether it was on the screen
document.addEventListener("htmx:beforeSwap", () => {
  wasIn = document.activeElement;
  around = [];
  for (let x = wasIn; x; x = x.parentElement) if (x.id) around.push(x.id);
  const all = [...(wasIn?.parentElement?.closest("[id]")?.querySelectorAll("a[id], button[id], [data-name][id]") ?? [])];
  const at = all.indexOf(wasIn);
  const row = wasIn?.closest("li")?.querySelector("a[id], [data-name][id]");
  // Never a button: whoever presses Enter there would start something.
  nearby = at < 0 ? [] : [row, ...all.slice(at + 1), ...all.slice(0, at).reverse()].filter((x) => x && x.tagName !== "BUTTON").map((x) => x.id);
  const box = wasIn?.getBoundingClientRect();
  seen = !!box && box.bottom > 0 && box.top < innerHeight;
});
document.addEventListener("htmx:afterSettle", () => {
  if (!wasIn || wasIn === document.body || wasIn.isConnected || document.activeElement !== document.body) return;
  const first = (ids) => ids.map((id) => document.getElementById(id)).find(Boolean);
  const next = first(nearby);
  if (next) {
    if (next.tagName !== "A") next.tabIndex = -1;
    next.focus({ preventScroll: true });
    if (seen) next.scrollIntoView({ block: "nearest" }); // else they have scrolled on, and the page stays there
    return;
  }
  const part = first(around);
  if (!part) return;
  part.tabIndex = -1;
  part.focus({ preventScroll: true });
  if (part.id !== wasIn.id) part.scrollIntoView({ block: "nearest" }); // the next time they may have scrolled on
});
for (const a of document.querySelectorAll("a[data-back]")) {
  a.addEventListener("click", (e) => {
    if (history.length < 2) return; // the link leads to the page with the form
    e.preventDefault();
    history.back();
  });
}
// A form that is only a part of the page shows itself why nothing came of it, and keeps what was typed. The server
// answers with a whole page then, and htmx shows none of it.
for (const failed of ["htmx:responseError", "htmx:sendError"]) {
  document.addEventListener(failed, (e) => {
    const wrong = e.detail.elt.querySelector("[data-wrong]");
    if (!wrong) return;
    const answer = new DOMParser().parseFromString(e.detail.xhr.responseText, "text/html");
    const words = ["h1", "h1 + p"].map((q) => answer.querySelector(q)?.textContent).filter(Boolean);
    wrong.textContent = words.length ? words.join(". ") : "That did not work. Try again in a minute.";
    if (document.activeElement === document.body) { // the button was off for a moment, and that takes the focus away
      wrong.tabIndex = -1;
      wrong.focus();
    }
  });
}
const labels = new Map(); // what stood on a button before it was busy
let noAnswer;
// A form that takes long says so on its button and cannot be sent twice. Parts of the page that
// refresh themselves wait meanwhile.
document.addEventListener("submit", (e) => {
  const text = e.target.dataset.busy;
  if (!text) return;
  if (document.querySelector("[aria-disabled=true]")) {
    e.preventDefault();
    return;
  }
  const b = e.target.querySelector("button");
  labels.set(b, [...b.childNodes]);
  b.setAttribute("aria-disabled", "true");
  b.textContent = text;
  noAnswer = setTimeout(notBusy, 90_000); // no answer comes after that
});
document.addEventListener("htmx:beforeSwap", (e) => {
  if (document.querySelector("[aria-disabled=true]")) e.detail.shouldSwap = false;
});
function notBusy() {
  clearTimeout(noAnswer);
  for (const [b, label] of labels) {
    b.replaceChildren(...label);
    b.removeAttribute("aria-disabled");
  }
  labels.clear();
}
addEventListener("pageshow", notBusy); // back to a page that the browser kept
window.navigation?.addEventListener("navigateerror", notBusy); // somebody stopped it in the browser
