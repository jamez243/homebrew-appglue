// Every block of text to paste gets its own copy button in the corner.
for (const pre of document.querySelectorAll("pre")) {
  const box = document.createElement("div"), b = document.createElement("button");
  box.className = "paste";
  b.type = "button";
  b.dataset.copy = "";
  b.textContent = "Copy";
  pre.replaceWith(box);
  box.append(pre, b);
}
document.addEventListener("click", async (e) => {
  const b = e.target.closest("[data-copy]");
  if (!b) return;
  const from = b.dataset.copy ? document.getElementById(b.dataset.copy) : b.previousElementSibling, label = b.dataset.label ||= b.textContent;
  try {
    await navigator.clipboard.writeText(from.textContent);
    b.textContent = "Copied";
  } catch {
    // Browsers block the call above without https or permission. The older way needs visible, selected text.
    const box = from.closest("details"), shut = box && !box.open;
    if (box) box.open = true;
    getSelection().selectAllChildren(from);
    if (document.execCommand("copy")) {
      getSelection().removeAllRanges();
      if (shut) box.open = false;
      b.textContent = "Copied";
    } else {
      b.textContent = "Selected, press Ctrl+C";
    }
  }
  setTimeout(() => { b.textContent = label; }, 2500);
});
for (const box of document.querySelectorAll("[data-filter]")) {
  const rows = [...document.querySelectorAll(`#${box.dataset.filter} tbody tr`)];
  box.addEventListener("input", () => {
    const want = box.value.trim().toLowerCase();
    let shown = 0;
    for (const r of rows) { r.hidden = !r.textContent.toLowerCase().includes(want); shown += !r.hidden; }
    document.getElementById(box.dataset.filter + "-none").hidden = shown > 0;
  });
}
