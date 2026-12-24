// Small portal script. No inline scripts anywhere (strict Content-Security-Policy).
// Close an open menu when someone clicks elsewhere or presses Escape.
document.addEventListener("click", (e) => {
  for (const d of document.querySelectorAll("details[open]")) {
    if (!d.contains(e.target)) d.removeAttribute("open");
  }
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") {
    for (const d of document.querySelectorAll("details[open]")) d.removeAttribute("open");
  }
});
// Buttons that copy the text of another element. They are hidden without this script.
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
