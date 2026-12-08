const API_BASE = "http://127.0.0.1:8000/api/scan";
const GITHUB_API_BASE = "http://127.0.0.1:8000/api/github";
const HEALTH_URL = "http://127.0.0.1:8000/health";
const MAX_FILE_BYTES = 1024 * 1024;
const ALLOWED_LOCKFILES = ["poetry.lock", "uv.lock", "pipfile.lock"];
const DRAFT_CONTEXT_KEY = "depguard_draft_context";

const sidebar = document.getElementById("sidebar");
const sidebarBackdrop = document.getElementById("sidebarBackdrop");
const collapseSidebarBtn = document.getElementById("collapseSidebarBtn");
const mobileMenuBtn = document.getElementById("mobileMenuBtn");
const newScanBtn = document.getElementById("newScanBtn");
const historyList = document.getElementById("historyList");
const apiStatusDot = document.getElementById("apiStatusDot");
const apiStatusText = document.getElementById("apiStatusText");

const workspaceScroll = document.getElementById("workspaceScroll");
const heroView = document.getElementById("heroView");
const loadingView = document.getElementById("loadingView");
const resultsView = document.getElementById("resultsView");
const progressStepText = document.getElementById("progressStepText");
const progressFill = document.getElementById("progressFill");

const uploadModalBackdrop = document.getElementById("uploadModalBackdrop");
const attachTriggerBtn = document.getElementById("attachTriggerBtn");
const closeUploadModalBtn = document.getElementById("closeUploadModalBtn");
const attachedPill = document.getElementById("attachedPill");
const attachedPillName = document.getElementById("attachedPillName");
const attachedPillMeta = document.getElementById("attachedPillMeta");
const pillRemoveBtn = document.getElementById("pillRemoveBtn");

const uploadZone = document.getElementById("uploadZone");
const uploadSpotlight = document.getElementById("uploadSpotlight");
const dropFileInput = document.getElementById("dropFileInput");
const uploadDefault = document.getElementById("uploadDefault");
const uploadSuccess = document.getElementById("uploadSuccess");
const uploadError = document.getElementById("uploadError");
const uploadFileName = document.getElementById("uploadFileName");
const uploadFileStats = document.getElementById("uploadFileStats");
const uploadErrorText = document.getElementById("uploadErrorText");
const changeFileBtn = document.getElementById("changeFileBtn");
const removeFileBtn = document.getElementById("removeFileBtn");
const retryUploadBtn = document.getElementById("retryUploadBtn");

const scanForm = document.getElementById("scanForm");
const contextInput = document.getElementById("contextInput");
const includeAiToggle = document.getElementById("includeAiToggle");
const scanBtn = document.getElementById("scanBtn");

const savedDraft = localStorage.getItem(DRAFT_CONTEXT_KEY);
if (savedDraft && !contextInput.value) {
  contextInput.value = savedDraft;
}
contextInput.addEventListener("input", () => {
  if (!currentScan) {
    localStorage.setItem(DRAFT_CONTEXT_KEY, contextInput.value);
  }
});

const cmdkBackdrop = document.getElementById("cmdkBackdrop");
const cmdkInput = document.getElementById("cmdkInput");
const cmdkList = document.getElementById("cmdkList");
const cmdTriggerBtn = document.getElementById("cmdTriggerBtn");
const toastStack = document.getElementById("toastStack");

// GitHub modal & settings elements
const githubTriggerBtn = document.getElementById("githubTriggerBtn");
const githubModalBackdrop = document.getElementById("githubModalBackdrop");
const closeGithubModalBtn = document.getElementById("closeGithubModalBtn");
const cancelGithubModalBtn = document.getElementById("cancelGithubModalBtn");
const startGithubScanBtn = document.getElementById("startGithubScanBtn");
const githubRepoUrlInput = document.getElementById("githubRepoUrlInput");

const githubConnLabel = document.getElementById("githubConnLabel") || document.getElementById("githubConnectionStatus");
const githubTokenInput = document.getElementById("githubTokenInput");
const githubConnectBtn = document.getElementById("githubConnectBtn");
const githubDisconnectBtn = document.getElementById("githubDisconnectBtn");

const prConfirmBackdrop = document.getElementById("prConfirmBackdrop");
const closePrConfirmBtn = document.getElementById("closePrConfirmBtn");
const cancelPrConfirmBtn = document.getElementById("cancelPrConfirmBtn");
const confirmPrBtn = document.getElementById("confirmPrBtn");
const prConfirmSummary = document.getElementById("prConfirmSummary");
const prConfirmRepo = document.getElementById("prConfirmRepo");
const prConfirmBaseBranch = document.getElementById("prConfirmBaseBranch");
const prConfirmChangesList = document.getElementById("prConfirmChangesList");

const DEFAULT_PLACEHOLDER = "What are you building? (e.g., Async FastAPI API on Python 3.12)";
const RESULTS_PLACEHOLDER = "Re-scan or add context…";

let selectedFile = null;
let cachedHistory = [];
let currentScan = null;
let summaryObserver = null;

function refreshIcons() {
  if (window.lucide) window.lucide.createIcons({ attrs: { "stroke-width": 1.5 } });
}

function escapeHtml(str) {
  return String(str ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function pluralize(count, singular, plural = `${singular}s`) {
  return `${count} ${count === 1 ? singular : plural}`;
}

function formatRelativeTime(iso) {
  if (!iso) return "";
  const diffSec = Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 1000));
  if (diffSec < 60) return "just now";
  const mins = Math.floor(diffSec / 60);
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  return `${Math.floor(hrs / 24)}d ago`;
}

function highlightCveIds(safeHtml) {
  return safeHtml.replace(
    /\b(CVE-\d{4}-\d+|GHSA-[a-z0-9-]+|PYSEC-\d{4}-\d+|MAL-\d{4}-\d+)\b/gi,
    '<code class="mono cve-inline">$1</code>'
  );
}

function showToast(message) {
  const el = document.createElement("div");
  el.className = "toast";
  el.textContent = message;
  toastStack.appendChild(el);
  setTimeout(() => el.remove(), 3200);
}

// GitHub integration
function openGithubModal() {
  if (currentScan?.repo_url) githubRepoUrlInput.value = currentScan.repo_url;
  githubModalBackdrop.hidden = false;
  githubRepoUrlInput.focus();
}
function closeGithubModal() { githubModalBackdrop.hidden = true; }

async function refreshGithubStatus() {
  try {
    const res = await fetch(`${GITHUB_API_BASE}/status`);
    const data = await res.json();
    const pillText = document.getElementById("githubConnectionPillText");
    const pillDot = document.getElementById("githubConnectionDot");
    if (data.connected) {
      if (githubConnLabel) githubConnLabel.textContent = `Connected (@${data.username || "github"})`;
      if (pillText) pillText.textContent = "Connected";
      if (pillDot) pillDot.classList.add("online");
      if (githubConnectBtn) githubConnectBtn.hidden = true;
      if (githubDisconnectBtn) githubDisconnectBtn.hidden = false;
    } else {
      if (githubConnLabel) githubConnLabel.textContent = "Not connected";
      if (pillText) pillText.textContent = "Disconnected";
      if (pillDot) pillDot.classList.remove("online");
      if (githubConnectBtn) githubConnectBtn.hidden = false;
      if (githubDisconnectBtn) githubDisconnectBtn.hidden = true;
    }
  } catch {
    if (githubConnLabel) githubConnLabel.textContent = "Not connected";
  }
}

githubConnectBtn?.addEventListener("click", async () => {
  const token = githubTokenInput.value.trim();
  if (!token) return showToast("Paste a GitHub token first.");
  githubConnectBtn.disabled = true;
  try {
    const res = await fetch(`${GITHUB_API_BASE}/connect`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "Connect failed");
    githubTokenInput.value = "";
    await refreshGithubStatus();
    showToast(`GitHub connected as @${data.username}`);
  } catch (err) {
    showToast(err.message);
  } finally {
    githubConnectBtn.disabled = false;
  }
});

githubDisconnectBtn?.addEventListener("click", async () => {
  await fetch(`${GITHUB_API_BASE}/disconnect`, { method: "DELETE" });
  await refreshGithubStatus();
  showToast("GitHub disconnected.");
});

async function startGithubScan() {
  const repoUrl = githubRepoUrlInput.value.trim();
  if (!repoUrl.startsWith("https://github.com/")) {
    return showToast("Enter a valid https://github.com/owner/repo URL.");
  }
  closeGithubModal();
  scanBtn.disabled = true;
  heroView.hidden = true;
  resultsView.hidden = true;
  loadingView.hidden = false;
  progressStepText.textContent = "Fetching dependency files from GitHub";
  progressFill.style.width = "30%";

  const t1 = setTimeout(() => { progressStepText.textContent = "Checking CVEs via OSV.dev"; progressFill.style.width = "65%"; }, 700);
  const t2 = setTimeout(() => { progressStepText.textContent = "Checking exploit intelligence"; progressFill.style.width = "88%"; }, 1500);

  try {
    const res = await fetch(`${GITHUB_API_BASE}/scan`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        repo_url: repoUrl,
        project_context: contextInput.value.trim() || null,
        include_ai: includeAiToggle.checked,
      }),
    });
    const data = await res.json();
    clearTimeout(t1); clearTimeout(t2);
    if (!res.ok) throw new Error(data.detail || "GitHub scan failed");
    localStorage.removeItem(DRAFT_CONTEXT_KEY);
    renderResults(data);
    loadHistory(data.scan_id);
  } catch (err) {
    clearTimeout(t1); clearTimeout(t2);
    loadingView.hidden = true;
    heroView.hidden = false;
    showToast(err.message);
  } finally {
    scanBtn.disabled = false;
  }
}

function renderPrChangesList(scan, useMinimal) {
  const recs = (scan.remediation?.recommendations || []).filter((r) => !r.malicious && r.recommended_version);
  prConfirmChangesList.innerHTML = recs
    .map((r) => {
      const tgt = useMinimal ? (r.minimal_safe_version || r.recommended_version) : r.recommended_version;
      return `<li>${escapeHtml(r.package)}: ${escapeHtml(r.current_version)} → ${escapeHtml(tgt)}</li>`;
    })
    .join("");
  confirmPrBtn.disabled = recs.length === 0;
}

function openPrConfirm(scan) {
  const minToggle = document.getElementById("prUseMinimalToggle");
  if (minToggle) minToggle.checked = false;
  if (prConfirmSummary) prConfirmSummary.textContent = `Repository: ${scan.filename} (base: ${scan.repo_branch || "main"})`;
  if (prConfirmRepo) prConfirmRepo.textContent = scan.filename;
  if (prConfirmBaseBranch) prConfirmBaseBranch.textContent = scan.repo_branch || "main";
  renderPrChangesList(scan, false);
  minToggle?.addEventListener("change", () => renderPrChangesList(scan, minToggle.checked), { once: false });
  prConfirmBackdrop.hidden = false;
}

confirmPrBtn?.addEventListener("click", async () => {
  if (!currentScan) return;
  const useMinimal = Boolean(document.getElementById("prUseMinimalToggle")?.checked);
  confirmPrBtn.disabled = true;
  try {
    const res = await fetch(`${GITHUB_API_BASE}/pr`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ scan_id: currentScan.scan_id, use_minimal_safe: useMinimal }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "PR creation failed");
    prConfirmBackdrop.hidden = true;
    currentScan.pr_url = data.pr_url;
    renderResults(currentScan);
    loadHistory(currentScan.scan_id);
    showToast(data.updated ? "Updated existing DepGuard PR." : "Pull request opened.");
  } catch (err) {
    showToast(err.message);
  } finally {
    confirmPrBtn.disabled = false;
  }
});

// Sidebar
if (localStorage.getItem("depguard_sidebar_collapsed") === "true") sidebar.classList.add("collapsed");

function toggleSidebar() {
  if (window.innerWidth <= 768) {
    sidebar.classList.toggle("mobile-open");
    sidebarBackdrop.classList.toggle("open");
  } else {
    sidebar.classList.toggle("collapsed");
    localStorage.setItem("depguard_sidebar_collapsed", sidebar.classList.contains("collapsed"));
  }
}
collapseSidebarBtn.addEventListener("click", toggleSidebar);
mobileMenuBtn.addEventListener("click", toggleSidebar);
sidebarBackdrop.addEventListener("click", () => { sidebar.classList.remove("mobile-open"); sidebarBackdrop.classList.remove("open"); });

function loadUserSession() {
  try {
    const user = JSON.parse(localStorage.getItem("depguard_user") || "null");
    if (!user?.name) return;
    document.getElementById("profileName").textContent = user.name;
    document.getElementById("profileSub").textContent = user.email || "Signed in";
    const initials = user.name.split(" ").map((p) => p[0]).join("").slice(0, 2).toUpperCase() || "U";
    const avatarEl = document.getElementById("profileAvatar");
    if (user.avatar_url) {
      avatarEl.innerHTML = `<img src="${escapeHtml(user.avatar_url)}" referrerpolicy="no-referrer" alt="" style="width:100%;height:100%;border-radius:999px;object-fit:cover;" onerror="this.parentElement.textContent='${escapeHtml(initials)}'">`;
    } else {
      avatarEl.textContent = initials;
    }
  } catch { }
}

async function checkApiHealth() {
  try {
    const res = await fetch(HEALTH_URL);
    if (!res.ok) throw new Error();
    apiStatusDot.classList.add("online");
    apiStatusText.textContent = "API connected";
  } catch {
    apiStatusDot.classList.remove("online");
    apiStatusText.textContent = "API offline";
  }
}

// Modals & Upload
function openUploadModal() { uploadModalBackdrop.hidden = false; }
function closeUploadModal() { uploadModalBackdrop.hidden = true; }
attachTriggerBtn.addEventListener("click", openUploadModal);
closeUploadModalBtn.addEventListener("click", closeUploadModal);
uploadModalBackdrop.addEventListener("click", (e) => { if (e.target === uploadModalBackdrop) closeUploadModal(); });

githubTriggerBtn?.addEventListener("click", openGithubModal);
closeGithubModalBtn?.addEventListener("click", closeGithubModal);
cancelGithubModalBtn?.addEventListener("click", closeGithubModal);
githubModalBackdrop?.addEventListener("click", (e) => { if (e.target === githubModalBackdrop) closeGithubModal(); });
startGithubScanBtn?.addEventListener("click", startGithubScan);
githubRepoUrlInput?.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); startGithubScan(); } });

closePrConfirmBtn?.addEventListener("click", () => { prConfirmBackdrop.hidden = true; });
cancelPrConfirmBtn?.addEventListener("click", () => { prConfirmBackdrop.hidden = true; });
prConfirmBackdrop?.addEventListener("click", (e) => { if (e.target === prConfirmBackdrop) prConfirmBackdrop.hidden = true; });

function clearSelectedFile() {
  selectedFile = null;
  dropFileInput.value = "";
  attachedPill.hidden = true;
  showUploadState("default");
}
pillRemoveBtn.addEventListener("click", clearSelectedFile);

uploadZone.addEventListener("mousemove", (e) => {
  const rect = uploadZone.getBoundingClientRect();
  uploadSpotlight.style.background = `radial-gradient(280px circle at ${e.clientX - rect.left}px ${e.clientY - rect.top}px, rgba(255,255,255,0.04), transparent 70%)`;
});

function showUploadState(state, message = "") {
  uploadZone.classList.remove("has-error");
  uploadDefault.hidden = state !== "default";
  uploadSuccess.hidden = state !== "success";
  uploadError.hidden = state !== "error";
  if (state === "error") {
    uploadZone.classList.add("has-error");
    uploadErrorText.textContent = message;
  }
}

async function handleFileSelect(file) {
  if (!file) return;
  const lower = file.name.toLowerCase();
  if (!(lower.endsWith(".txt") || ALLOWED_LOCKFILES.some((lf) => lower.endsWith(lf)))) {
    showUploadState("error", "Unsupported file. Use requirements.txt, poetry.lock, uv.lock, or Pipfile.lock.");
    return showToast("Unsupported file type.");
  }
  if (file.size > MAX_FILE_BYTES) {
    showUploadState("error", "File exceeds the 1 MB size limit.");
    return showToast("File too large: maximum size is 1 MB.");
  }
  selectedFile = file;
  uploadFileName.textContent = file.name;
  uploadFileStats.textContent = `${Math.max(1, Math.round(file.size / 1024))} KB · Ready to scan`;
  showUploadState("success");
  attachedPillName.textContent = file.name;
  attachedPillMeta.textContent = `${Math.max(1, Math.round(file.size / 1024))} KB`;
  attachedPill.hidden = false;
  setTimeout(closeUploadModal, 250);
}

uploadZone.addEventListener("click", (e) => { if (!e.target.closest("button")) dropFileInput.click(); });
dropFileInput.addEventListener("change", () => handleFileSelect(dropFileInput.files[0]));
changeFileBtn.addEventListener("click", (e) => { e.stopPropagation(); dropFileInput.click(); });
removeFileBtn.addEventListener("click", (e) => { e.stopPropagation(); clearSelectedFile(); });
retryUploadBtn.addEventListener("click", (e) => { e.stopPropagation(); dropFileInput.value = ""; showUploadState("default"); });
uploadZone.addEventListener("dragover", (e) => { e.preventDefault(); uploadZone.classList.add("dragover"); });
uploadZone.addEventListener("dragleave", () => uploadZone.classList.remove("dragover"));
uploadZone.addEventListener("drop", (e) => { e.preventDefault(); uploadZone.classList.remove("dragover"); handleFileSelect(e.dataTransfer.files[0]); });

document.querySelectorAll(".preset-chip").forEach((chip) => {
  chip.addEventListener("click", () => {
    contextInput.value = chip.dataset.context;
    if (!currentScan) localStorage.setItem(DRAFT_CONTEXT_KEY, contextInput.value);
    contextInput.focus();
  });
});

// Helpers
function mapSeverity(raw) {
  const s = String(raw || "").toUpperCase();
  if (s === "CRITICAL") return "critical";
  if (s === "HIGH") return "high";
  if (s === "MODERATE" || s === "MEDIUM" || s === "CVSS_V3") return "medium";
  return "low";
}
function sentenceCase(str) { return str.charAt(0).toUpperCase() + str.slice(1); }
function highestSeverity(vulns) {
  const rank = { critical: 4, high: 3, medium: 2, low: 1 };
  let best = "low";
  for (const v of vulns || []) {
    const m = mapSeverity(v.severity);
    if (rank[m] > rank[best]) best = m;
  }
  return best;
}

function computeRiskMetrics(scan) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const pkg of scan.security_report?.findings || []) {
    for (const v of pkg.vulnerabilities || []) counts[mapSeverity(v.severity)] += 1;
  }
  const total = counts.critical + counts.high + counts.medium + counts.low;
  const score = Math.min(100, counts.critical * 25 + counts.high * 15 + counts.medium * 8 + counts.low * 3);
  return { counts, total, score };
}

async function loadHistory(activeId = null) {
  try {
    const res = await fetch(`${API_BASE}/history?limit=30`);
    const data = await res.json();
    cachedHistory = data.scans || [];
    if (cachedHistory.length === 0) {
      historyList.innerHTML = `<div class="history-empty"><div class="history-empty-icon"><i data-lucide="history"></i></div><span class="sidebar-text">Your scans will appear here</span></div>`;
      return refreshIcons();
    }
    historyList.innerHTML = cachedHistory
      .map((s) => {
        const sev = s.has_malicious ? "critical" : mapSeverity(s.overall_risk);
        const relTime = formatRelativeTime(s.created_at);
        const cveLabel = pluralize(s.total_vulnerabilities ?? 0, "CVE");
        const prTag = s.pr_url ? " · PR" : "";
        return `
          <button type="button" class="history-item ${s.id === activeId ? "active" : ""}" data-id="${s.id}" title="${escapeHtml(s.filename)} · ${relTime} · ${cveLabel}">
            <span class="sev-dot sev-${sev}"></span>
            <div class="history-meta sidebar-text">
              <div class="history-name">${escapeHtml(s.filename)}</div>
              <div class="history-sub">${escapeHtml(relTime)} · ${escapeHtml(cveLabel)}${prTag}</div>
            </div>
          </button>`;
      })
      .join("");
    historyList.querySelectorAll(".history-item").forEach((btn) => {
      btn.addEventListener("click", () => openSavedScan(Number(btn.dataset.id)));
    });
    refreshIcons();
  } catch {
    historyList.innerHTML = `<div class="history-empty"><div class="history-empty-icon"><i data-lucide="wifi-off"></i></div><span class="sidebar-text">Connect backend to load history</span></div>`;
    refreshIcons();
  }
}

async function openSavedScan(scanId) {
  try {
    const res = await fetch(`${API_BASE}/${scanId}`);
    if (!res.ok) throw new Error();
    const scan = await res.json();
    renderResults(scan);
    loadHistory(scanId);
  } catch {
    showToast("Could not load saved scan.");
  }
}

function resetToNewScan() {
  currentScan = null;
  if (summaryObserver) summaryObserver.disconnect();
  resultsView.hidden = true;
  loadingView.hidden = true;
  heroView.hidden = false;
  contextInput.placeholder = DEFAULT_PLACEHOLDER;
  contextInput.value = "";
  localStorage.removeItem(DRAFT_CONTEXT_KEY);
  clearSelectedFile();
  document.querySelectorAll(".history-item").forEach((el) => el.classList.remove("active"));
}
newScanBtn.addEventListener("click", resetToNewScan);

function streamText(el, text) {
  if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
    el.innerHTML = highlightCveIds(escapeHtml(text));
    return;
  }
  el.textContent = "";
  let i = 0;
  const timer = setInterval(() => {
    i += 4;
    if (i >= text.length) {
      el.innerHTML = highlightCveIds(escapeHtml(text));
      clearInterval(timer);
    } else {
      el.textContent = text.slice(0, i);
    }
  }, 16);
}

function renderResults(scan) {
  currentScan = scan;
  if (summaryObserver) summaryObserver.disconnect();
  heroView.hidden = true;
  loadingView.hidden = true;
  resultsView.hidden = false;
  contextInput.placeholder = RESULTS_PLACEHOLDER;

  const ai = scan.ai_briefing;
  const ctxStatus = ai?.context_status || scan.context_status;
  const ctxOk = ctxStatus === "ok";
  const hasDisplayableContext = ctxOk && Boolean((scan.project_context || "").trim());
  const showRejectedNotice = Boolean(scan.context_rejected) || (Boolean((scan.project_context || "").trim()) && Boolean(ctxStatus) && !ctxOk);
  contextInput.value = hasDisplayableContext ? scan.project_context : "";

  const summary = scan.security_report?.summary || {};
  const supplyChain = scan.security_report?.supply_chain || {};
  const maliciousList = supplyChain.malicious || [];
  const typosquats = supplyChain.typosquats || [];
  const bannerTyposquats = typosquats.filter((t) => t.confidence === "high" || t.confidence === "medium");
  const lowTypoMap = Object.fromEntries(
    typosquats.filter((t) => t.confidence === "low").map((t) => [t.package.toLowerCase(), t])
  );
  const malPkgSet = new Set(maliciousList.map((m) => m.package.toLowerCase()));

  const { counts, total } = computeRiskMetrics(scan);
  const score = summary.risk_score ?? computeRiskMetrics(scan).score;
  const kevCount = summary.kev_count ?? 0;
  const findings = scan.security_report?.findings || [];
  const recs = scan.remediation?.recommendations || [];
  const quickFix = scan.remediation?.quick_fix_command || "";
  const quickFixMinimal = scan.remediation?.quick_fix_command_minimal || quickFix;
  const hasMinDiff = Boolean(quickFixMinimal && quickFix && quickFixMinimal !== quickFix);

  const totalVulns = summary.total_vulnerabilities ?? 0;
  const vulnPkgCount = summary.vulnerable_packages ?? 0;
  const fixableCount = recs.filter((r) => !r.malicious && r.recommended_version).length;
  const isGithubScan = !!scan.repo_url;

  const directChecked = summary.direct_checked ?? summary.total_checked ?? 0;
  const transitiveChecked = summary.transitive_checked ?? 0;
  const scopeSummaryText = `${directChecked} direct, ${transitiveChecked} transitive ${transitiveChecked === 1 ? "package" : "packages"} scanned`;
  const riskLabel = maliciousList.length > 0 || counts.critical > 0 || kevCount > 0 ? "CRITICAL" : (summary.overall_risk || "LOW");
  const verdict = maliciousList.length > 0
    ? `${pluralize(maliciousList.length, "malicious package")} detected.`
    : totalVulns === 0
      ? "All checked packages have no known vulnerabilities."
      : `${pluralize(totalVulns, "vulnerability", "vulnerabilities")} found across ${pluralize(vulnPkgCount, "package")}.`;

  const recMap = Object.fromEntries(recs.map((r) => [r.package.toLowerCase(), r]));
  const maxCveInPkg = Math.max(1, ...findings.map((f) => f.vulnerability_count || 0));

  const diffPairs = findings
    .filter((f) => f.vulnerable && !malPkgSet.has(f.name.toLowerCase()) && recMap[f.name.toLowerCase()]?.recommended_version)
    .map((f) => {
      const target = recMap[f.name.toLowerCase()].recommended_version;
      const lvl = f.upgrade_risk?.level;
      return {
        name: f.name,
        oldVer: f.version,
        newVer: target,
        isMajor: lvl === "review" || lvl === "high",
      };
    });
  const diffLines = diffPairs.flatMap((p) => [
    { type: "del", text: `- ${p.name}==${p.oldVer}` },
    { type: "add", text: `+ ${p.name}==${p.newVer}` },
  ]);
  const diffRawText = diffLines.map((l) => l.text).join("\n");
  const diffCollapsed = diffPairs.length > 6;

  const segPct = (n) => (total > 0 ? ((n / total) * 100).toFixed(1) : 0);

  const aiItems = ai
    ? [...(ai.key_risks || []), ...(ctxOk ? (ai.context_recommendations || []) : [])].filter((item) => !item.includes("GEMINI_API_KEY") && !item.includes(".env"))
    : [];
  const visibleAiItems = aiItems.slice(0, 3);
  const hiddenAiItems = aiItems.slice(3);

  const breakdownHtml = (summary.score_breakdown || [])
    .map((b) => {
      if (typeof b === "string") return `<li>${escapeHtml(b)}</li>`;
      return `<li><strong>${escapeHtml(b.factor || "")}</strong>${b.detail ? ` — ${escapeHtml(b.detail)}` : ""}</li>`;
    })
    .join("");

  const showBanner = maliciousList.length > 0 || bannerTyposquats.length > 0;
  const bannerHtml = showBanner ? `
    <div class="supply-banner" id="supplyChainBanner" role="region" aria-label="Supply chain alerts">
      ${maliciousList.map((m) => `
        <div class="supply-banner-item">
          <div style="display:flex;gap:10px;align-items:flex-start;">
            <i data-lucide="shield-alert" style="width:18px;height:18px;flex-shrink:0;margin-top:2px;"></i>
            <div>
              <div style="font-weight:600;">Malicious package detected: <span class="mono">${escapeHtml(m.package)}</span> <span class="mono" style="font-size:12px;color:var(--text-muted);">${escapeHtml(m.advisory_id)}</span></div>
              <div style="font-size:12px;color:var(--text-muted);margin-top:4px;">${escapeHtml(m.recommendation)}</div>
            </div>
          </div>
          <button type="button" class="btn-secondary btn-sm copy-remove-btn" data-cmd="pip uninstall -y ${escapeHtml(m.package)}">Copy removal command</button>
        </div>
      `).join("")}
      ${bannerTyposquats.map((t) => `
        <div class="supply-banner-item" data-typo-pkg="${escapeHtml(t.package)}">
          <div style="display:flex;gap:10px;align-items:flex-start;">
            <i data-lucide="alert-triangle" style="width:18px;height:18px;flex-shrink:0;margin-top:2px;"></i>
            <div>
              <div style="font-weight:500;">Possible typosquat of <span class="mono">${escapeHtml(t.possible_typosquat_of)}</span>: <span class="mono">${escapeHtml(t.package)}</span> <span class="review-pill" style="margin-left:6px;">${escapeHtml(t.confidence)} confidence</span></div>
              <div style="font-size:12px;color:var(--text-muted);margin-top:3px;">${escapeHtml(t.reason)}</div>
            </div>
          </div>
          <button type="button" class="btn-secondary btn-sm dismiss-typo-btn" data-pkg="${escapeHtml(t.package)}">Not a typo? Dismiss</button>
        </div>
      `).join("")}
    </div>
  ` : "";

  const hasTableRows = totalVulns > 0 || maliciousList.length > 0;

  resultsView.innerHTML = `
    <div class="sticky-mini-header" id="stickyMiniHeader">
      <div style="display:flex;align-items:center;gap:12px;min-width:0;">
        <span class="mono" style="font-weight:500;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(scan.filename)}</span>
        <span class="mono" style="font-size:12px;color:var(--text-muted);">${score}/100 · ${escapeHtml(riskLabel)}</span>
      </div>
      ${quickFix ? `<button type="button" class="btn-secondary btn-sm" id="stickyCopyFixBtn">Copy fix</button>` : ""}
    </div>

    ${bannerHtml}

    <div class="card summary-header" id="summaryCard">
      <div class="summary-top">
        <div>
          <div class="mono" style="font-size:12px;color:var(--text-dim);">${escapeHtml(scan.filename)} · ${escapeHtml(scopeSummaryText)}</div>
          <h2 style="font-size:20px;font-weight:600;margin-top:4px;">${escapeHtml(verdict)}</h2>
          ${hasDisplayableContext ? `<div class="muted-notice" style="margin-top:4px;">Context: ${escapeHtml(scan.project_context)}</div>` : ""}
          ${showRejectedNotice ? `<div class="muted-notice" style="margin-top:4px;">Project context wasn't used. The scan covered your dependency file.</div>` : ""}
          ${scan.parsed?.resolution_notice ? `<div class="muted-notice" style="margin-top:4px;">${escapeHtml(scan.parsed.resolution_notice)}</div>` : ""}
          ${summary.intel_notice ? `<div class="muted-notice" style="margin-top:4px;">${escapeHtml(summary.intel_notice)}</div>` : ""}
          ${scan.pr_url ? `<div style="margin-top:6px;"><a class="btn-secondary btn-sm" href="${escapeHtml(scan.pr_url)}" target="_blank" rel="noopener">View PR ↗</a></div>` : ""}
        </div>
        <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
          ${isGithubScan && fixableCount > 0 ? `<button type="button" class="btn-primary btn-sm" id="openPrBtn"><i data-lucide="git-pull-request"></i><span>Open fix pull request</span></button>` : ""}
          ${!isGithubScan && fixableCount > 0 && quickFix ? `<button type="button" class="btn-primary btn-sm" id="primaryCopyFixBtn"><i data-lucide="terminal"></i><span>Copy fix for ${pluralize(fixableCount, "package")}</span></button>` : ""}
          <div class="dropdown-wrap">
            <button type="button" class="btn-secondary btn-sm" id="exportDropdownBtn"><i data-lucide="download"></i><span>Export</span><i data-lucide="chevron-down"></i></button>
            <div class="dropdown-menu" id="exportDropdownMenu" hidden>
              <a class="dropdown-item" href="${API_BASE}/${scan.scan_id}/export?format=sbom"><i data-lucide="file-json"></i><span>Export JSON</span></a>
              <a class="dropdown-item" href="${API_BASE}/${scan.scan_id}/export?format=markdown"><i data-lucide="file-text"></i><span>Export Markdown</span></a>
              <button type="button" class="dropdown-item" id="copySummaryBtn"><i data-lucide="copy"></i><span>Copy summary</span></button>
            </div>
          </div>
        </div>
      </div>

      <div class="score-row">
        <div class="score-value mono">${score}<span style="font-size:14px;color:var(--text-dim);">/100</span></div>
        <div class="risk-bar-wrap">
          <div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;font-size:12px;color:var(--text-muted);">
            <span>Risk score · ${escapeHtml(riskLabel)}</span>
            ${kevCount > 0 ? `<span class="kev-badge">${kevCount} actively exploited</span>` : ""}
            ${summary.score_breakdown?.length ? `<button type="button" class="btn-secondary btn-sm" id="whyScoreBtn" style="padding:2px 8px;font-size:11px;">Why this score</button>` : ""}
          </div>
          <div class="risk-bar-segmented">
            <div class="risk-seg critical" style="width:${segPct(counts.critical)}%;"></div>
            <div class="risk-seg high" style="width:${segPct(counts.high)}%;"></div>
            <div class="risk-seg medium" style="width:${segPct(counts.medium)}%;"></div>
            <div class="risk-seg low" style="width:${segPct(counts.low)}%;"></div>
          </div>
          ${summary.score_breakdown?.length ? `<div class="why-score-popover" id="whyScorePopover" hidden><ul style="padding-left:16px;">${breakdownHtml}</ul></div>` : ""}
        </div>
      </div>
    </div>

    <div class="stat-grid">
      <div class="stat-card"><div class="stat-label"><span class="sev-dot sev-critical"></span>Critical</div><div class="stat-num mono">${counts.critical}</div></div>
      <div class="stat-card"><div class="stat-label"><span class="sev-dot sev-high"></span>High</div><div class="stat-num mono">${counts.high}</div></div>
      <div class="stat-card"><div class="stat-label"><span class="sev-dot sev-medium"></span>Medium</div><div class="stat-num mono">${counts.medium}</div></div>
      <div class="stat-card"><div class="stat-label"><span class="sev-dot sev-low"></span>Low</div><div class="stat-num mono">${counts.low}</div></div>
    </div>

    ${ai ? `<div class="card"><div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;"><div style="font-weight:500;">AI Briefing</div><button type="button" class="btn-secondary btn-sm" id="copyBriefingBtn"><i data-lucide="copy"></i><span>Copy</span></button></div><div class="briefing-body">${!ai.enabled ? `<div class="muted-notice">Basic summary. Connect an AI key for tailored analysis.</div>` : ""}<p id="aiHeadlineStream" style="margin-bottom:12px;"></p><ul style="padding-left:18px;color:var(--text-muted);display:flex;flex-direction:column;gap:6px;">${visibleAiItems.map((i) => `<li>${highlightCveIds(escapeHtml(i))}</li>`).join("")}${hiddenAiItems.map((i) => `<li class="ai-extra-item" hidden>${highlightCveIds(escapeHtml(i))}</li>`).join("")}</ul>${hiddenAiItems.length ? `<button type="button" class="btn-secondary btn-sm" id="expandAiBtn" style="margin-top:10px;">+${hiddenAiItems.length} more</button>` : ""}</div></div>` : ""}

    ${!hasTableRows
      ? `<div class="card" style="text-align:center;padding:32px;"><i data-lucide="check-circle-2" style="width:24px;height:24px;color:var(--text-muted);margin-bottom:8px;"></i><div style="font-weight:500;">No known vulnerabilities detected</div><div style="font-size:13px;color:var(--text-muted);margin-top:4px;">${escapeHtml(scopeSummaryText)} passed OSV.dev checks.</div></div>`
      : `<div class="table-section"><div class="table-toolbar"><div style="display:flex;flex-wrap:wrap;gap:12px;align-items:center;"><div class="filter-chips" id="sevFilters"><button type="button" class="filter-chip active" data-sev="all">All</button><button type="button" class="filter-chip" data-sev="critical">Critical</button><button type="button" class="filter-chip" data-sev="high">High</button><button type="button" class="filter-chip" data-sev="medium">Medium</button><button type="button" class="filter-chip" data-sev="low">Low</button></div><div class="filter-chips" id="scopeFilters"><button type="button" class="filter-chip active" data-scope="all">All</button><button type="button" class="filter-chip" data-scope="direct">Direct</button><button type="button" class="filter-chip" data-scope="transitive">Transitive</button></div></div><input type="search" id="pkgSearchInput" class="table-search" placeholder="Search package or CVE..." /></div><div class="table-scroll"><table><thead><tr><th>Package</th><th>Installed</th><th>Scope</th><th class="sortable" id="sortHeader">Fix first ↕</th><th>CVEs</th><th>Fixed in</th></tr></thead><tbody id="pkgTableBody"></tbody></table></div></div>`}

    ${recs.length > 0 ? `
      <div class="card">
        <div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:8px;">
          <div style="font-weight:500;">Fix Commands</div>
          ${hasMinDiff ? `
            <div class="seg-switch" role="tablist" aria-label="Fix version strategy">
              <button type="button" class="seg-btn active" data-fix-mode="latest">Latest fixes</button>
              <button type="button" class="seg-btn" data-fix-mode="minimal">Smallest safe fixes</button>
            </div>
          ` : ""}
        </div>
        ${quickFix ? `<div class="code-block"><code class="mono" id="mainQuickFixCode">${escapeHtml(quickFix)}</code><button type="button" class="btn-secondary btn-sm copy-fix-btn" id="mainQuickFixCopy" data-cmd="${escapeHtml(quickFix)}">Copy</button></div>` : ""}
        ${recs.filter((r) => r.upgrade_command && r.upgrade_command !== quickFix).map((r) => `<div class="code-block"><code class="mono">${escapeHtml(r.upgrade_command)}</code><button type="button" class="btn-secondary btn-sm copy-fix-btn" data-cmd="${escapeHtml(r.upgrade_command)}">Copy</button></div>`).join("")}
        ${diffPairs.length ? `
          <div class="diff-container" id="diffContainer">
            <div class="diff-container-header">
              <div class="diff-header-left">
                <span>requirements.txt</span>
                <span class="diff-count">${pluralize(diffPairs.length, "change")}</span>
              </div>
              <div class="diff-header-actions">
                <div class="seg-switch" role="tablist" aria-label="Diff view mode">
                  <button type="button" class="seg-btn active" data-diff-view="changes" role="tab" aria-selected="true">Changes</button>
                  <button type="button" class="seg-btn" data-diff-view="raw" role="tab" aria-selected="false">Raw diff</button>
                </div>
                <button type="button" class="btn-secondary btn-sm" id="copyDiffBtn"><i data-lucide="copy"></i><span>Copy</span></button>
              </div>
            </div>
            <div class="diff-body-wrap ${diffCollapsed ? "is-collapsed" : ""}" id="diffBodyWrap">
              <div id="diffChangesView">
                ${diffPairs.map((p) => `
                  <div class="diff-paired-row ${p.isMajor ? "is-major" : ""}">
                    <span class="diff-pkg">${escapeHtml(p.name)}</span>
                    <span class="diff-old">${escapeHtml(p.oldVer)}</span>
                    <span class="diff-arrow" aria-hidden="true">→</span>
                    <span class="diff-new">${escapeHtml(p.newVer)}</span>
                  </div>
                `).join("")}
              </div>
              <div id="diffRawView" hidden>
                ${diffLines.map((l, idx) => `
                  <div class="diff-raw-row ${l.type}">
                    <span class="diff-gutter" aria-hidden="true">${idx + 1}</span>
                    <span class="diff-raw-code">${escapeHtml(l.text)}</span>
                  </div>
                `).join("")}
              </div>
              ${diffCollapsed ? `<div class="diff-fade" id="diffFade" aria-hidden="true"></div>` : ""}
            </div>
            ${diffCollapsed ? `
              <div class="diff-footer">
                <button type="button" class="btn-secondary btn-sm" id="toggleDiffExpandBtn">Show all ${diffPairs.length} changes</button>
              </div>
            ` : ""}
          </div>
        ` : ""}
      </div>
    ` : ""}
  `;

  resultsView.querySelectorAll(".copy-remove-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      await navigator.clipboard.writeText(btn.dataset.cmd);
      showToast("Removal command copied.");
    });
  });

  resultsView.querySelectorAll(".dismiss-typo-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const pkg = btn.dataset.pkg;
      try {
        await fetch(`${API_BASE}/typosquat/dismiss`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ package: pkg }),
        });
        btn.closest(".supply-banner-item")?.remove();
        const banner = document.getElementById("supplyChainBanner");
        if (banner && banner.children.length === 0) banner.remove();
        showToast(`Dismissed typosquat alert for ${pkg}.`);
      } catch {
        showToast("Could not save dismissal.");
      }
    });
  });

  resultsView.querySelectorAll("[data-fix-mode]").forEach((btn) => {
    btn.addEventListener("click", () => {
      resultsView.querySelectorAll("[data-fix-mode]").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      const cmd = btn.dataset.fixMode === "minimal" ? quickFixMinimal : quickFix;
      const codeEl = document.getElementById("mainQuickFixCode");
      const copyEl = document.getElementById("mainQuickFixCopy");
      if (codeEl) codeEl.textContent = cmd;
      if (copyEl) copyEl.dataset.cmd = cmd;
    });
  });

  resultsView.querySelectorAll("[data-diff-view]").forEach((btn) => {
    btn.addEventListener("click", () => {
      resultsView.querySelectorAll("[data-diff-view]").forEach((b) => {
        b.classList.remove("active");
        b.setAttribute("aria-selected", "false");
      });
      btn.classList.add("active");
      btn.setAttribute("aria-selected", "true");
      const showRaw = btn.dataset.diffView === "raw";
      const changesEl = document.getElementById("diffChangesView");
      const rawEl = document.getElementById("diffRawView");
      if (changesEl) changesEl.hidden = showRaw;
      if (rawEl) rawEl.hidden = !showRaw;
    });
  });

  document.getElementById("toggleDiffExpandBtn")?.addEventListener("click", (e) => {
    const wrap = document.getElementById("diffBodyWrap");
    const fade = document.getElementById("diffFade");
    if (!wrap) return;
    const expanding = wrap.classList.contains("is-collapsed");
    wrap.classList.toggle("is-collapsed", !expanding);
    wrap.classList.toggle("is-expanded", expanding);
    if (fade) fade.hidden = expanding;
    e.currentTarget.textContent = expanding ? "Show fewer" : `Show all ${diffPairs.length} changes`;
  });

  const summaryCard = document.getElementById("summaryCard");
  const stickyHeader = document.getElementById("stickyMiniHeader");
  if (summaryCard && stickyHeader) {
    summaryObserver = new IntersectionObserver(([entry]) => stickyHeader.classList.toggle("visible", !entry.isIntersecting), { root: workspaceScroll, threshold: 0 });
    summaryObserver.observe(summaryCard);
  }

  document.getElementById("openPrBtn")?.addEventListener("click", () => openPrConfirm(scan));
  document.getElementById("whyScoreBtn")?.addEventListener("click", () => {
    const p = document.getElementById("whyScorePopover");
    if (p) p.hidden = !p.hidden;
  });

  const copyCombinedFix = async () => { if (quickFix) { await navigator.clipboard.writeText(quickFix); showToast("Fix command copied."); } };
  document.getElementById("primaryCopyFixBtn")?.addEventListener("click", copyCombinedFix);
  document.getElementById("stickyCopyFixBtn")?.addEventListener("click", copyCombinedFix);

  const exportBtn = document.getElementById("exportDropdownBtn");
  const exportMenu = document.getElementById("exportDropdownMenu");
  exportBtn?.addEventListener("click", (e) => { e.stopPropagation(); exportMenu.hidden = !exportMenu.hidden; });
  document.addEventListener("click", () => { if (exportMenu) exportMenu.hidden = true; });
  document.getElementById("copySummaryBtn")?.addEventListener("click", async () => {
    await navigator.clipboard.writeText(`${scan.filename}: ${verdict} (Risk score: ${score}/100)`);
    showToast("Summary copied.");
  });

  if (ai) {
    streamText(document.getElementById("aiHeadlineStream"), ai.headline || "");
    document.getElementById("copyBriefingBtn")?.addEventListener("click", async () => {
      await navigator.clipboard.writeText([ai.headline, ...aiItems].join("\n- "));
      showToast("AI briefing copied.");
    });
    document.getElementById("expandAiBtn")?.addEventListener("click", (e) => {
      document.querySelectorAll(".ai-extra-item").forEach((el) => (el.hidden = false));
      e.currentTarget.remove();
    });
  }

  document.querySelectorAll(".copy-fix-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      await navigator.clipboard.writeText(btn.dataset.cmd);
      btn.textContent = "Copied";
      setTimeout(() => (btn.textContent = "Copy"), 1500);
    });
  });
  document.getElementById("copyDiffBtn")?.addEventListener("click", async (e) => {
    await navigator.clipboard.writeText(diffRawText);
    const span = e.currentTarget.querySelector("span");
    span.textContent = "Copied";
    setTimeout(() => (span.textContent = "Copy"), 1500);
  });

  if (hasTableRows) {
    let sevFilter = "all";
    let scopeFilter = "all";
    let sortMode = "fix first";
    const rank = { critical: 4, high: 3, medium: 2, low: 1 };

    const malRows = maliciousList.map((m, i) => ({
      name: m.package,
      version: m.installed_version || "—",
      is_direct: m.is_direct !== false,
      introduced_by: m.introduced_by || [],
      vulnerable: true,
      vulnerability_count: 1,
      vulnerabilities: [],
      malicious: m,
      sev: "critical",
      origIdx: -1000 + i,
    }));

    const normalRows = findings
      .filter((f) => f.vulnerable && !malPkgSet.has(f.name.toLowerCase()))
      .map((f, origIdx) => ({ ...f, sev: highestSeverity(f.vulnerabilities), origIdx }));

    const allTableRows = [...malRows, ...normalRows];

    function renderTableRows() {
      const q = (document.getElementById("pkgSearchInput")?.value || "").toLowerCase();
      let rows = allTableRows
        .filter((f) => sevFilter === "all" || f.sev === sevFilter)
        .filter((f) => (scopeFilter === "direct" ? f.is_direct !== false : scopeFilter === "transitive" ? f.is_direct === false : true))
        .filter((f) => !q || f.name.toLowerCase().includes(q) || f.malicious?.advisory_id?.toLowerCase().includes(q) || f.vulnerabilities.some((v) => (v.cve || v.id || "").toLowerCase().includes(q)));

      if (sortMode === "severity") rows.sort((a, b) => rank[b.sev] - rank[a.sev]);
      else if (sortMode === "cves") rows.sort((a, b) => (b.vulnerability_count || 0) - (a.vulnerability_count || 0));
      else rows.sort((a, b) => (a.malicious ? 0 : 1) - (b.malicious ? 0 : 1) || a.origIdx - b.origIdx);

      const tbody = document.getElementById("pkgTableBody");
      tbody.innerHTML = rows.map((f, idx) => {
        const isMal = Boolean(f.malicious);
        const latestFixed = isMal ? "Remove" : (f.fixed_version || recMap[f.name.toLowerCase()]?.recommended_version || "—");
        const minSafe = !isMal ? f.minimal_safe_version : null;
        const pct = Math.round(((f.vulnerability_count || 0) / maxCveInPkg) * 100);
        const isDirect = f.is_direct !== false;
        const hasKev = f.vulnerabilities.some((v) => v.in_kev);
        const pulledBy = !isDirect && f.introduced_by?.length ? `${[...f.introduced_by].reverse().map(escapeHtml).join(" ← ")} ← your project` : "";
        const risk = f.upgrade_risk;
        const showReviewPill = !isMal && risk && (risk.level === "review" || risk.level === "high");
        const tooltip = showReviewPill ? escapeHtml([...(risk.reasons || []), f.upgrade_note].filter(Boolean).join(" — ")) : "";
        const lowTypo = lowTypoMap[f.name.toLowerCase()];

        return `
          <tr class="pkg-row" data-idx="${idx}">
            <td class="mono">${escapeHtml(f.name)} ${hasKev ? `<span class="kev-badge">Actively exploited</span>` : ""} ${isMal ? `<span class="kev-badge">${escapeHtml(f.malicious.advisory_id)}</span>` : ""}</td>
            <td class="mono">${escapeHtml(f.version)}</td>
            <td><span class="sev-badge low">${isDirect ? "Direct" : "Transitive"}</span></td>
            <td><span class="sev-badge ${f.sev}"><span class="sev-dot sev-${f.sev}"></span>${sentenceCase(f.sev)}</span></td>
            <td><div class="cve-count-cell"><span class="mono inline-bar-num">${f.vulnerability_count}</span><div class="inline-bar-track"><div class="inline-bar-fill" style="width:${pct}%;"></div></div></div></td>
            <td class="mono">
              <span>${escapeHtml(latestFixed)}</span>
              ${showReviewPill ? `<span class="review-pill" title="${tooltip}" style="margin-left:6px;"><i data-lucide="info" style="width:12px;height:12px;"></i>Review before upgrading</span>` : ""}
            </td>
          </tr>
          <tr class="detail-row" id="detail-${idx}" hidden>
            <td colspan="6">
              ${pulledBy ? `<div class="mono" style="font-size:12px;color:var(--text-muted);margin-bottom:8px;">Pulled in by: ${pulledBy}</div>` : ""}
              ${isMal ? `
                <div class="cve-item">
                  <div><strong class="mono">${escapeHtml(f.malicious.advisory_id)}</strong> — ${escapeHtml(f.malicious.summary)}</div>
                  <div style="color:var(--text-muted);margin-top:4px;">${escapeHtml(f.malicious.recommendation)}</div>
                </div>
              ` : ""}
              ${lowTypo ? `<div style="font-size:12px;color:var(--text-muted);margin-bottom:8px;">${escapeHtml(lowTypo.reason)} (low confidence)</div>` : ""}
              ${showReviewPill ? `
                <div style="font-size:12px;color:var(--text-muted);margin-bottom:10px;padding:8px 10px;border:1px solid var(--border);border-radius:8px;">
                  <div><strong>Upgrade risk (${escapeHtml(risk.level)}):</strong> ${escapeHtml((risk.reasons || []).join("; "))}</div>
                  ${f.upgrade_note ? `<div style="margin-top:4px;">${escapeHtml(f.upgrade_note)}</div>` : ""}
                  ${minSafe && latestFixed !== "—" ? `
                    <div style="margin-top:6px;display:flex;align-items:center;gap:8px;flex-wrap:wrap;">
                      <span class="mono">Smallest safe: ${escapeHtml(minSafe)} · Latest fix: ${escapeHtml(latestFixed)}</span>
                      <button type="button" class="btn-secondary btn-sm copy-pin-btn" data-cmd="pip install ${escapeHtml(f.name)}==${escapeHtml(minSafe)}">Copy smallest</button>
                      <button type="button" class="btn-secondary btn-sm copy-pin-btn" data-cmd="pip install ${escapeHtml(f.name)}==${escapeHtml(latestFixed)}">Copy latest</button>
                    </div>
                  ` : ""}
                </div>
              ` : ""}
              ${f.vulnerabilities.map((v) => {
          const vSev = mapSeverity(v.severity);
          const epss = v.epss_score != null ? `${(v.epss_score * 100).toFixed(1)}%` : null;
          return `<div class="cve-item"><div style="display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;"><div style="display:flex;align-items:center;gap:8px;flex-wrap:wrap;"><strong class="mono">${escapeHtml(v.cve || v.id)}</strong><span class="sev-badge ${vSev}">${sentenceCase(vSev)}</span>${v.in_kev ? `<span class="kev-badge">Actively exploited</span>` : ""}${epss ? `<span class="epss-pill" title="EPSS: ${epss} 30-day exploitation probability">EPSS ${epss}</span>` : ""}</div><a class="cve-link mono" href="https://osv.dev/vulnerability/${encodeURIComponent(v.id)}" target="_blank" rel="noopener">OSV ↗</a></div><div style="color:var(--text-muted);margin-top:4px;">${escapeHtml(v.summary || "No description provided.")}</div></div>`;
        }).join("")}
            </td>
          </tr>`;
      }).join("");

      tbody.querySelectorAll(".pkg-row").forEach((tr) => {
        tr.addEventListener("click", () => {
          const d = document.getElementById(`detail-${tr.dataset.idx}`);
          d.hidden = !d.hidden;
        });
      });
      tbody.querySelectorAll(".copy-pin-btn").forEach((btn) => {
        btn.addEventListener("click", async (e) => {
          e.stopPropagation();
          await navigator.clipboard.writeText(btn.dataset.cmd);
          showToast("Pin command copied.");
        });
      });
      refreshIcons();
    }

    document.querySelectorAll("#sevFilters .filter-chip").forEach((chip) => {
      chip.addEventListener("click", () => {
        document.querySelectorAll("#sevFilters .filter-chip").forEach((c) => c.classList.remove("active"));
        chip.classList.add("active");
        sevFilter = chip.dataset.sev;
        renderTableRows();
      });
    });
    document.querySelectorAll("#scopeFilters .filter-chip").forEach((chip) => {
      chip.addEventListener("click", () => {
        document.querySelectorAll("#scopeFilters .filter-chip").forEach((c) => c.classList.remove("active"));
        chip.classList.add("active");
        scopeFilter = chip.dataset.scope;
        renderTableRows();
      });
    });
    document.getElementById("pkgSearchInput")?.addEventListener("input", renderTableRows);
    document.getElementById("sortHeader")?.addEventListener("click", (e) => {
      sortMode = sortMode === "fix first" ? "severity" : sortMode === "severity" ? "cves" : "fix first";
      e.currentTarget.textContent = `${sentenceCase(sortMode)} ↕`;
      renderTableRows();
    });
    renderTableRows();
  }

  refreshIcons();
}

async function runScan() {
  const rawInput = contextInput.value.trim();
  if (!selectedFile && rawInput.startsWith("https://github.com/")) {
    githubRepoUrlInput.value = rawInput;
    contextInput.value = "";
    return startGithubScan();
  }
  if (!selectedFile) {
    openUploadModal();
    return showToast("Attach a requirements.txt or lockfile first.");
  }

  scanBtn.disabled = true;
  heroView.hidden = true;
  resultsView.hidden = true;
  loadingView.hidden = false;
  progressStepText.textContent = "Parsing dependencies";
  progressFill.style.width = "30%";

  const t1 = setTimeout(() => { progressStepText.textContent = "Checking CVEs via OSV.dev"; progressFill.style.width = "65%"; }, 450);
  const t2 = setTimeout(() => { progressStepText.textContent = includeAiToggle.checked ? "Generating AI briefing" : "Finalizing report"; progressFill.style.width = "90%"; }, 1100);

  const formData = new FormData();
  formData.append("file", selectedFile);
  if (rawInput) formData.append("project_context", rawInput);

  try {
    const res = await fetch(`${API_BASE}/upload?include_ai=${includeAiToggle.checked}`, { method: "POST", body: formData });
    const data = await res.json();
    clearTimeout(t1); clearTimeout(t2);
    if (!res.ok) throw new Error(data.detail || "Scan failed");
    clearSelectedFile();
    localStorage.removeItem(DRAFT_CONTEXT_KEY);
    renderResults(data);
    loadHistory(data.scan_id);
  } catch (err) {
    clearTimeout(t1); clearTimeout(t2);
    loadingView.hidden = true;
    heroView.hidden = false;
    showToast(err.message || "Backend unreachable at 127.0.0.1:8000.");
  } finally {
    scanBtn.disabled = false;
  }
}

scanForm.addEventListener("submit", (e) => { e.preventDefault(); runScan(); });

function openCmdk() { cmdkBackdrop.hidden = false; cmdkInput.value = ""; renderCmdkItems(""); cmdkInput.focus(); }
function closeCmdk() { cmdkBackdrop.hidden = true; }

function renderCmdkItems(query) {
  const q = query.toLowerCase();
  const baseActions = [
    { label: "New Scan", hint: "Reset workspace", run: resetToNewScan },
    { label: "Scan GitHub repo", hint: "Paste repo URL", run: openGithubModal },
    ...(currentScan?.repo_url ? [{ label: "Open fix PR", hint: "GitHub", run: () => openPrConfirm(currentScan) }] : []),
    { label: "Attach dependency file", hint: "Open upload", run: openUploadModal },
    { label: `AI Briefing: ${includeAiToggle.checked ? "On" : "Off"}`, hint: "Toggle", run: () => { includeAiToggle.checked = !includeAiToggle.checked; } },
    { label: "Toggle Sidebar", hint: "Cmd/Ctrl+B", run: toggleSidebar },
    ...cachedHistory.slice(0, 6).map((s) => ({
      label: `Open ${s.filename}`,
      hint: `${s.overall_risk} · ${pluralize(s.total_vulnerabilities ?? 0, "CVE")}`,
      run: () => openSavedScan(s.id),
    })),
  ].filter((item) => item.label.toLowerCase().includes(q));

  cmdkList.innerHTML = baseActions
    .map((item, idx) => `<button type="button" class="cmdk-item" data-idx="${idx}"><span>${escapeHtml(item.label)}</span><span class="kbd">${escapeHtml(item.hint)}</span></button>`)
    .join("");
  cmdkList.querySelectorAll(".cmdk-item").forEach((btn) => {
    btn.addEventListener("click", () => { baseActions[Number(btn.dataset.idx)].run(); closeCmdk(); });
  });
}

cmdkInput.addEventListener("input", () => renderCmdkItems(cmdkInput.value));
cmdkBackdrop.addEventListener("click", (e) => { if (e.target === cmdkBackdrop) closeCmdk(); });
cmdTriggerBtn?.addEventListener("click", openCmdk);

const settingsModalBackdrop = document.getElementById("settingsModalBackdrop");
const defaultAiSetting = document.getElementById("defaultAiSetting");
const settingsAccountName = document.getElementById("settingsAccountName");
const settingsAccountEmail = document.getElementById("settingsAccountEmail");
const settingsSignInLink = document.getElementById("settingsSignInLink");
const settingsSignOutBtn = document.getElementById("settingsSignOutBtn");

const savedAiDefault = localStorage.getItem("depguard_ai_default");
if (savedAiDefault !== null) {
  const enabled = savedAiDefault === "true";
  includeAiToggle.checked = enabled;
  if (defaultAiSetting) defaultAiSetting.checked = enabled;
}
defaultAiSetting?.addEventListener("change", () => {
  includeAiToggle.checked = defaultAiSetting.checked;
  localStorage.setItem("depguard_ai_default", String(defaultAiSetting.checked));
  showToast(`Default AI Briefing set to ${defaultAiSetting.checked ? "On" : "Off"}.`);
});

function openSettingsModal() {
  try {
    const user = JSON.parse(localStorage.getItem("depguard_user") || "null");
    if (user?.name) {
      settingsAccountName.textContent = user.name;
      settingsAccountEmail.textContent = user.email || "Signed in";
      settingsSignInLink.hidden = true;
      settingsSignOutBtn.hidden = false;
    } else {
      settingsAccountName.textContent = "Not signed in";
      settingsAccountEmail.textContent = "Local guest session";
      settingsSignInLink.hidden = false;
      settingsSignOutBtn.hidden = true;
    }
  } catch { }
  refreshGithubStatus();
  settingsModalBackdrop.hidden = false;
}

document.getElementById("railSearchBtn")?.addEventListener("click", openCmdk);
document.getElementById("railUploadBtn")?.addEventListener("click", openUploadModal);
document.getElementById("railHistoryBtn")?.addEventListener("click", () => { if (sidebar.classList.contains("collapsed")) toggleSidebar(); });
document.getElementById("railSettingsBtn")?.addEventListener("click", openSettingsModal);
document.getElementById("closeSettingsModalBtn")?.addEventListener("click", () => { settingsModalBackdrop.hidden = true; });
settingsModalBackdrop?.addEventListener("click", (e) => { if (e.target === settingsModalBackdrop) settingsModalBackdrop.hidden = true; });
settingsSignOutBtn?.addEventListener("click", async () => {
  const token = localStorage.getItem("depguard_token");
  if (token) await fetch("http://127.0.0.1:8000/api/auth/logout", { method: "POST", headers: { Authorization: `Bearer ${token}` } }).catch(() => { });
  localStorage.removeItem("depguard_token");
  localStorage.removeItem("depguard_user");
  window.location.reload();
});
document.getElementById("recheckApiBtn")?.addEventListener("click", async () => { await checkApiHealth(); showToast(apiStatusText.textContent); });
document.getElementById("userProfileBtn")?.addEventListener("click", () => { if (!localStorage.getItem("depguard_user")) window.location.href = "login.html"; });

document.addEventListener("keydown", (e) => {
  if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
    e.preventDefault();
    cmdkBackdrop.hidden ? openCmdk() : closeCmdk();
  } else if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "b") {
    e.preventDefault();
    toggleSidebar();
  } else if ((e.metaKey || e.ctrlKey) && e.key === "Enter" && selectedFile) {
    e.preventDefault();
    runScan();
  } else if (e.key === "Escape") {
    if (!cmdkBackdrop.hidden) closeCmdk();
    if (!uploadModalBackdrop.hidden) closeUploadModal();
    if (githubModalBackdrop && !githubModalBackdrop.hidden) closeGithubModal();
    if (prConfirmBackdrop && !prConfirmBackdrop.hidden) prConfirmBackdrop.hidden = true;
    if (settingsModalBackdrop && !settingsModalBackdrop.hidden) settingsModalBackdrop.hidden = true;
  }
});

loadUserSession();
refreshIcons();
checkApiHealth();
loadHistory();
refreshGithubStatus();