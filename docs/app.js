// Front de OTScope: carga Python (Pyodide) y el motor, y muestra el informe.
// Todo corre en el navegador: el pcap nunca sale de la máquina del usuario.
(() => {
  const $ = (id) => document.getElementById(id);
  const statusEl = $("status");
  const runBtn = $("run"), demoBtn = $("demo");
  const SEV_ORDER = ["critica", "alta", "media", "baja", "info"];
  const SEV_COLOR = { critica: "#ff4d4f", alta: "#ff9f1c", media: "#f5d742", baja: "#7ee787", info: "#8b98a5" };

  let pyodide = null;

  async function loadEngine() {
    statusEl.textContent = "Cargando Python y scapy en el navegador…";
    pyodide = await loadPyodide();
    await pyodide.loadPackage("micropip");
    await pyodide.runPythonAsync(`
import micropip
await micropip.install("scapy")
`);
    // Copiamos el motor (generado por scripts/build_web.py) al sistema de archivos virtual.
    const manifest = await (await fetch("py/files.json")).json();
    pyodide.FS.mkdirTree("/home/pyodide/otscope");
    for (const rel of manifest) {
      const text = await (await fetch("py/" + rel)).text();
      const dir = "/home/pyodide/" + rel.split("/").slice(0, -1).join("/");
      pyodide.FS.mkdirTree(dir);
      pyodide.FS.writeFile("/home/pyodide/" + rel, text);
    }
    await pyodide.runPythonAsync(`
import sys
sys.path.insert(0, "/home/pyodide")
import run_web
`);
    statusEl.textContent = "Listo. Elegí una captura o probá con la de ejemplo.";
    runBtn.disabled = false;
    demoBtn.disabled = false;
  }

  async function analyzeBytes(bytes, name) {
    statusEl.textContent = `Analizando ${name}…`;
    pyodide.FS.writeFile("/home/pyodide/captura.pcap", bytes);
    const json = await pyodide.runPythonAsync(`run_web.analyze_pcap("/home/pyodide/captura.pcap", ${JSON.stringify(name)})`);
    const informe = JSON.parse(json);
    render(informe);
    statusEl.textContent = "Análisis terminado.";
  }

  function render(informe) {
    const counts = (informe.resumen || {}).por_severidad || {};
    $("counts").innerHTML = SEV_ORDER.map((s) =>
      `<span class="pill" style="background:${SEV_COLOR[s]}">${s}: ${counts[s] || 0}</span>`).join("");
    const rows = (informe.hallazgos || []).slice().sort(
      (a, b) => SEV_ORDER.indexOf(a.severidad) - SEV_ORDER.indexOf(b.severidad));
    $("findings").innerHTML = rows.length ? `<table>
      <thead><tr><th>Severidad</th><th>Protocolo</th><th>Hallazgo</th><th>Origen → destino</th></tr></thead>
      <tbody>${rows.map((h) => `<tr>
        <td><span class="sev ${h.severidad}">${h.severidad}</span></td>
        <td>${esc(h.protocolo)}</td>
        <td>${esc(h.titulo)}<div class="det">${esc(h.detalle)}</div>${h.mitigacion ? `<div class="det">Mitigación: ${esc(h.mitigacion)}</div>` : ""}</td>
        <td>${esc(h.origen || "—")} → ${esc(h.destino || "—")}</td></tr>`).join("")}</tbody></table>`
      : "<p>Sin hallazgos.</p>";
    $("result").hidden = false;
  }

  function esc(s) {
    return String(s ?? "").replace(/[&<>"']/g, (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  }

  runBtn.addEventListener("click", async () => {
    const f = $("file").files[0];
    if (!f) { statusEl.textContent = "Primero elegí un archivo .pcap o .pcapng."; return; }
    await analyzeBytes(new Uint8Array(await f.arrayBuffer()), f.name);
  });
  demoBtn.addEventListener("click", async () => {
    const bytes = new Uint8Array(await (await fetch("samples/sample.pcap")).arrayBuffer());
    await analyzeBytes(bytes, "sample.pcap");
  });

  loadEngine().catch((e) => {
    statusEl.textContent = "No se pudo cargar el motor: " + e;
    console.error(e);
  });
})();