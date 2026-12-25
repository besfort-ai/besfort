// Small portal script. No inline scripts anywhere (strict Content-Security-Policy).
// Close an open menu when someone clicks elsewhere or presses Escape.
document.addEventListener("click", (e) => {
  for (const d of document.querySelectorAll("details[open]")) {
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
