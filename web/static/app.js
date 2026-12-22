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
