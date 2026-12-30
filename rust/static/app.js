document.addEventListener("click", async (e) => {
  const b = e.target.closest("[data-copy]");
  if (!b) return;
  const from = document.getElementById(b.dataset.copy), label = b.dataset.label ||= b.textContent;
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
