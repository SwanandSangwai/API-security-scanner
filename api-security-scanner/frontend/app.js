const API_BASE = "http://localhost:8000";

const state = {
  scans: [],
  currentScanId: null,
  inventory: { endpoints: [], security_schemes: [] },
  findings: [],
  severityFilter: null,
};

const SEV_ORDER = ["Critical", "High", "Medium", "Low", "Info"];
const SEV_VAR = {
  Critical: "--sev-critical", High: "--sev-high", Medium: "--sev-medium",
  Low: "--sev-low", Info: "--sev-info",
};

// ------------------------------------------------------------- utilities --
async function api(path, opts = {}) {
  const res = await fetch(`${API_BASE}${path}`, {
    headers: opts.body && !(opts.body instanceof FormData) ? { "Content-Type": "application/json" } : undefined,
    ...opts,
  });
  if (!res.ok) {
    let detail = res.statusText;
    try { detail = (await res.json()).detail || detail; } catch (e) {}
    throw new Error(`${res.status}: ${detail}`);
  }
  const ct = res.headers.get("content-type") || "";
  return ct.includes("application/json") ? res.json() : res.text();
}

function $(id) { return document.getElementById(id); }

function setResult(elId, text, kind) {
  const el = $(elId);
  el.textContent = text;
  el.className = "result-line" + (kind ? " " + kind : "");
}

// ------------------------------------------------------------------ tabs --
document.querySelectorAll(".tab-btn").forEach(btn => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".tab-btn").forEach(b => b.classList.remove("active"));
    document.querySelectorAll(".panel").forEach(p => p.classList.remove("active"));
    btn.classList.add("active");
    $(`panel-${btn.dataset.tab}`).classList.add("active");
  });
});

// -------------------------------------------------------------- backend --
async function checkBackend() {
  try {
    await api("/api/health");
    $("backendStatus").textContent = `connected · ${API_BASE}`;
  } catch (e) {
    $("backendStatus").textContent = `backend unreachable at ${API_BASE}`;
  }
}

// ---------------------------------------------------------------- scans --
async function loadScans(selectId = null) {
  state.scans = await api("/api/scans");
  const sel = $("scanSelect");
  sel.innerHTML = "";
  if (state.scans.length === 0) {
    sel.innerHTML = `<option value="">No scans yet — create one</option>`;
  }
  for (const s of state.scans) {
    const opt = document.createElement("option");
    opt.value = s.id;
    opt.textContent = `${s.name} (#${s.id})`;
    sel.appendChild(opt);
  }
  const target = selectId || (state.scans[0] && state.scans[0].id);
  if (target) {
    sel.value = target;
    await selectScan(target);
  }
}

async function selectScan(id) {
  state.currentScanId = Number(id);
  const scan = await api(`/api/scans/${id}`);
  $("scanTitle").textContent = scan.name;
  $("scanMeta").textContent = `${scan.base_url || "(no base URL set)"} ${scan.spec_filename ? "· " + scan.spec_filename : ""}`;
  $("baseUrlInput").value = scan.base_url || "";
  await Promise.all([loadInventory(), loadFindings(), loadHistory()]);
}

$("scanSelect").addEventListener("change", (e) => {
  if (e.target.value) selectScan(e.target.value);
});

$("newScanBtn").addEventListener("click", async () => {
  const name = prompt("Scan name", "New scan");
  if (!name) return;
  const baseUrl = prompt("Target base URL (e.g. https://api.example.com)", "https://");
  if (!baseUrl) return;
  const scan = await api("/api/scans", { method: "POST", body: JSON.stringify({ name, base_url: baseUrl }) });
  await loadScans(scan.id);
});

$("saveBaseUrlBtn").addEventListener("click", async () => {
  // base URL is set via scan creation / spec import; this re-creates nothing but
  // gives the user feedback that it's read from the scan record.
  alert("Base URL is set when you create a scan or import a spec with servers[0].url. " +
        "To change it, create a new scan with the URL you want.");
});

// ----------------------------------------------------- Module 1: import --
$("importSpecBtn").addEventListener("click", async () => {
  if (!state.currentScanId) return setResult("importResult", "Create or select a scan first.", "error");
  const fileInput = $("specFile");
  if (!fileInput.files.length) return setResult("importResult", "Choose a JSON file first.", "error");
  const fd = new FormData();
  fd.append("file", fileInput.files[0]);
  setResult("importResult", "Importing…");
  try {
    const res = await api(`/api/scans/${state.currentScanId}/import-spec`, { method: "POST", body: fd });
    setResult("importResult", `Imported "${res.title}" — ${res.endpoint_count} endpoints, schemes: ${res.security_schemes.join(", ") || "none"}`, "ok");
    await selectScan(state.currentScanId);
  } catch (e) {
    setResult("importResult", e.message, "error");
  }
});

async function loadInventory() {
  if (!state.currentScanId) return;
  state.inventory = await api(`/api/scans/${state.currentScanId}/inventory`);
  renderInventory();
}

function renderInventory() {
  const wrap = $("inventoryTableWrap");
  const eps = state.inventory.endpoints || [];
  if (!eps.length) {
    wrap.innerHTML = `<div class="empty-state">No endpoints yet — import an OpenAPI spec above.</div>`;
    return;
  }
  const rows = eps.map(e => `
    <tr>
      <td><span class="method-badge">${e.method}</span></td>
      <td class="mono">${e.path}</td>
      <td class="${e.auth_required ? "auth-yes" : "auth-no"}">${e.auth_required ? "Required" : "—"}</td>
      <td>${e.summary || ""}</td>
    </tr>`).join("");
  wrap.innerHTML = `
    <div class="card">
      <h3 class="card-title">Inventory — ${eps.length} endpoints</h3>
      <table class="data-table">
        <thead><tr><th>Method</th><th>Path</th><th>Auth</th><th>Summary</th></tr></thead>
        <tbody>${rows}</tbody>
      </table>
    </div>`;
}

// ------------------------------------------------- Module 2: auth tests --
$("runAuthBtn").addEventListener("click", async () => {
  if (!state.currentScanId) return setResult("authResult", "Select a scan first.", "error");
  setResult("authResult", "Running authentication tests…");
  try {
    const payload = {
      valid_token: $("authToken").value || null,
      auth_header_name: $("authHeaderName").value || "Authorization",
      auth_scheme: $("authScheme").value || "Bearer",
    };
    const res = await api(`/api/scans/${state.currentScanId}/test/auth`, { method: "POST", body: JSON.stringify(payload) });
    setResult("authResult", `Tested ${res.tested} endpoints → ${res.new_findings} new finding(s).`, "ok");
    await Promise.all([loadFindings(), loadHistory()]);
  } catch (e) {
    setResult("authResult", e.message, "error");
  }
});

// ----------------------------------------------- Module 3: authz tests --
$("runAuthzBtn").addEventListener("click", async () => {
  if (!state.currentScanId) return setResult("authzResult", "Select a scan first.", "error");
  setResult("authzResult", "Running authorization tests…");
  try {
    const payload = {
      low_token: $("lowToken").value || null,
      high_token: $("highToken").value || null,
      object_id_low: $("objectIdLow").value || null,
      object_id_high: $("objectIdHigh").value || null,
      allow_mutating_tests: $("allowMutating").checked,
    };
    const res = await api(`/api/scans/${state.currentScanId}/test/authz`, { method: "POST", body: JSON.stringify(payload) });
    setResult("authzResult", `Tested ${res.tested} endpoints → ${res.new_findings} new finding(s).`, "ok");
    await Promise.all([loadFindings(), loadHistory()]);
  } catch (e) {
    setResult("authzResult", e.message, "error");
  }
});

// ----------------------------------------------- Module 4: config tests --
$("runConfigBtn").addEventListener("click", async () => {
  if (!state.currentScanId) return setResult("configResult", "Select a scan first.", "error");
  setResult("configResult", "Running configuration tests…");
  try {
    const payload = {
      token: $("configToken").value || null,
      rate_limit_burst: Number($("rateLimitBurst").value) || 15,
      rate_limit_endpoints: Number($("rateLimitEndpoints").value) || 2,
    };
    const res = await api(`/api/scans/${state.currentScanId}/test/config`, { method: "POST", body: JSON.stringify(payload) });
    setResult("configResult", `Tested ${res.tested} endpoints → ${res.new_findings} new finding(s).`, "ok");
    await Promise.all([loadFindings(), loadHistory()]);
  } catch (e) {
    setResult("configResult", e.message, "error");
  }
});

// --------------------------------------------------- Module 5: findings --
async function loadFindings() {
  if (!state.currentScanId) return;
  const res = await api(`/api/scans/${state.currentScanId}/findings`);
  state.findings = res.findings;
  renderSeverityStrip(res.severity_counts);
  renderFilters(res.severity_counts);
  renderFindings();
}

function renderSeverityStrip(counts) {
  $("severityStrip").innerHTML = SEV_ORDER.map(sev => `
    <div class="sev-count">
      <span class="sev-dot" style="background:var(${SEV_VAR[sev]})"></span>
      ${sev} ${counts[sev] || 0}
    </div>`).join("");
}

function renderFilters(counts) {
  const wrap = $("severityFilters");
  const chip = (label, value) => `<button class="filter-chip ${state.severityFilter === value ? "active" : ""}" data-filter="${value ?? ""}">${label}</button>`;
  wrap.innerHTML = chip("All", null) + SEV_ORDER.map(s => chip(`${s} (${counts[s] || 0})`, s)).join("");
  wrap.querySelectorAll(".filter-chip").forEach(btn => {
    btn.addEventListener("click", () => {
      state.severityFilter = btn.dataset.filter || null;
      renderFilters(counts);
      renderFindings();
    });
  });
}

function renderFindings() {
  const list = $("findingsList");
  let items = state.findings;
  if (state.severityFilter) items = items.filter(f => f.severity === state.severityFilter);
  if (!items.length) {
    list.innerHTML = `<div class="empty-state">No findings${state.severityFilter ? " for this severity" : ""} yet. Run a test module.</div>`;
    return;
  }
  list.innerHTML = items.map((f, i) => `
    <div class="finding-card sev-${f.severity}">
      <div class="finding-top">
        <h3 class="finding-title">${escapeHtml(f.title)}</h3>
        <span class="badge badge-${f.severity}">${f.severity}</span>
      </div>
      <div class="finding-tags">${escapeHtml(f.owasp_category)} · module: ${f.module}${f.cvss_score ? ` · CVSS ${f.cvss_score.toFixed(1)}` : ""}</div>
      <div class="finding-desc">${escapeHtml(f.description)}</div>
      <div class="finding-remediation"><strong>Remediation —</strong> ${escapeHtml(f.remediation)}</div>
      ${f.evidence ? `
        <button class="evidence-toggle" data-idx="${i}">▸ show evidence (redacted)</button>
        <div class="finding-evidence" id="evidence-${i}" style="display:none;">${escapeHtml(JSON.stringify(f.evidence, null, 2))}</div>
      ` : ""}
    </div>`).join("");

  list.querySelectorAll(".evidence-toggle").forEach(btn => {
    btn.addEventListener("click", () => {
      const panel = $(`evidence-${btn.dataset.idx}`);
      const show = panel.style.display === "none";
      panel.style.display = show ? "block" : "none";
      btn.textContent = (show ? "▾ hide evidence (redacted)" : "▸ show evidence (redacted)");
    });
  });
}

function escapeHtml(str) {
  if (str === null || str === undefined) return "";
  return String(str).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

// ---------------------------------------------------- Module 6: reports --
async function loadHistory() {
  if (!state.currentScanId) return;
  const history = await api(`/api/scans/${state.currentScanId}/history`);
  const wrap = $("historyList");
  if (!history.length) {
    wrap.innerHTML = `<div class="empty-state">No test runs yet.</div>`;
    return;
  }
  wrap.innerHTML = history.map(h => `
    <div class="history-row">
      <span><span class="history-module">${h.module}</span> — ${escapeHtml(h.summary || "")}</span>
      <span class="mono">${new Date(h.started_at * 1000).toLocaleString()}</span>
    </div>`).join("");
}

$("viewReportBtn").addEventListener("click", () => {
  if (!state.currentScanId) return alert("Select a scan first.");
  window.open(`${API_BASE}/api/scans/${state.currentScanId}/report.html`, "_blank");
});

$("downloadPdfBtn").addEventListener("click", () => {
  if (!state.currentScanId) return alert("Select a scan first.");
  window.open(`${API_BASE}/api/scans/${state.currentScanId}/report.pdf`, "_blank");
});

// ------------------------------------------------------------------ init --
(async function init() {
  await checkBackend();
  await loadScans();
})();
