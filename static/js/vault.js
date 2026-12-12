/**
 * PassShield Student Vault Controller
 *
 * Security invariants:
 * - Vault Key and Master Encryption Key live ONLY in module-scoped runtime memory.
 * - Never writes secrets to localStorage, sessionStorage, IndexedDB, cookies, URLs, or console.
 * - Never uses innerHTML with user-provided strings (strictly textContent + DOM nodes).
 * - Client-side category filter + real-time search explicitly EXCLUDES password field.
 */

import { apiRequest } from "./api.js";
import {
  DecryptionError,
  decryptVaultItem,
  deriveMasterKeysFromSpec,
  encryptVaultItem,
  evaluatePasswordStrength,
  generateStrongPassword,
  unwrapVaultKeyWithMasterKey,
} from "./crypto.js";

const VALID_CATEGORIES = new Set(["Academic", "Social Media", "Email", "Device"]);
const CLIPBOARD_CLEAR_MS = 30000;
const WARNING_SECONDS = 30;

// Private runtime-only cryptographic & decrypted state
let runtimeVaultKey = null;
let runtimeMasterEncKey = null;
let decryptedItems = []; // Array of { id, created_at, updated_at, corrupted, errorMessage, data }
let activeCategory = "All";
let searchQuery = "";
let editingItemId = null;
let deletingItemId = null;
let viewingItemId = null;
let viewModalPasswordVisible = false;
const revealedItemIds = new Set();

// Clipboard tracking
let lastCopiedPassword = null;
let clipboardClearTimerId = null;

// Auto-lock timers
let autoLockMinutes = 5;
let inactivityTimerId = null;
let warningTimerId = null;
let countdownIntervalId = null;
let warningRemainingSeconds = WARNING_SECONDS;
let lastActivityMark = 0;

// Bootstrap Modal instances
let credentialModal = null;
let viewModal = null;
let deleteModal = null;

// DOM references
const unlockSection = document.getElementById("vaultUnlockSection");
const dashboardSection = document.getElementById("vaultDashboardSection");
const lockVaultBtn = document.getElementById("lockVaultBtn");
const logoutBtn = document.getElementById("logoutBtn");
const autoLockSelect = document.getElementById("autoLockSelect");
const autoLockBanner = document.getElementById("autoLockWarningBanner");
const autoLockCountdown = document.getElementById("autoLockCountdown");
const stayUnlockedBtn = document.getElementById("stayUnlockedBtn");

const unlockForm = document.getElementById("vaultUnlockForm");
const unlockEmail = document.getElementById("unlockEmail");
const unlockPassword = document.getElementById("unlockMasterPassword");
const unlockAlert = document.getElementById("unlockAlert");
const unlockSubmitBtn = document.getElementById("unlockSubmitBtn");
const unlockSpinner = document.getElementById("unlockSpinner");
const toggleUnlockPassword = document.getElementById("toggleUnlockPassword");

const vaultAlert = document.getElementById("vaultAlert");
const vaultSearchInput = document.getElementById("vaultSearchInput");
const categoryFilterGroup = document.getElementById("categoryFilterGroup");
const emptyVaultState = document.getElementById("emptyVaultState");
const noResultsState = document.getElementById("noResultsState");
const vaultItemsContainer = document.getElementById("vaultItemsContainer");

// ---------------------------------------------------------------------------
// Utility & Safety Helpers
// ---------------------------------------------------------------------------
function showBanner(el, msg, type = "danger") {
  if (!el) return;
  el.textContent = msg;
  el.className = `alert alert-${type}`;
}

function hideBanner(el) {
  if (!el) return;
  el.textContent = "";
  el.className = "alert d-none";
}

function showToast(message, variant = "dark") {
  const container = document.getElementById("toastContainer");
  if (!container) return;

  const toastEl = document.createElement("div");
  toastEl.className = `toast align-items-center text-bg-${variant} border-0`;
  toastEl.setAttribute("role", "status");
  toastEl.setAttribute("aria-live", "polite");

  const flex = document.createElement("div");
  flex.className = "d-flex";

  const body = document.createElement("div");
  body.className = "toast-body";
  body.textContent = message;

  const closeBtn = document.createElement("button");
  closeBtn.type = "button";
  closeBtn.className = "btn-close btn-close-white me-2 m-auto";
  closeBtn.setAttribute("data-bs-dismiss", "toast");
  closeBtn.setAttribute("aria-label", "Close");

  flex.append(body, closeBtn);
  toastEl.append(flex);
  container.append(toastEl);

  if (globalThis.bootstrap) {
    const toast = new globalThis.bootstrap.Toast(toastEl, { delay: 3500 });
    toastEl.addEventListener("hidden.bs.toast", () => toastEl.remove());
    toast.show();
  } else {
    setTimeout(() => toastEl.remove(), 3500);
  }
}

function isSafeHttpUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") return false;
  const trimmed = rawUrl.trim();
  if (!trimmed) return false;
  try {
    const parsed = new URL(trimmed);
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch (_err) {
    return false;
  }
}

function formatTimestamp(isoString) {
  if (!isoString) return "—";
  const d = new Date(isoString);
  if (Number.isNaN(d.getTime())) return String(isoString);
  return d.toLocaleString();
}

// ---------------------------------------------------------------------------
// Clipboard Security (30s auto-clear + immediate clear on lock)
// ---------------------------------------------------------------------------
async function clearCopiedPasswordFromClipboard(immediate = false) {
  if (clipboardClearTimerId) {
    clearTimeout(clipboardClearTimerId);
    clipboardClearTimerId = null;
  }
  const secretToMatch = lastCopiedPassword;
  lastCopiedPassword = null;
  if (!secretToMatch || !navigator.clipboard) return;

  try {
    if (typeof navigator.clipboard.readText === "function") {
      const current = await navigator.clipboard.readText();
      if (current === secretToMatch) {
        await navigator.clipboard.writeText("");
        if (!immediate) {
          showToast("Clipboard cleared after 30s timeout.", "secondary");
        }
      }
    } else if (immediate) {
      await navigator.clipboard.writeText("");
    }
  } catch (_err) {
    // Clipboard read permission may be denied in some browsers; best-effort clear on lock
    if (immediate) {
      try {
        await navigator.clipboard.writeText("");
      } catch (_ignored) {}
    }
  }
}

async function copySecretPassword(passwordValue) {
  if (!navigator.clipboard) {
    showToast("Clipboard API unavailable in this browser context.", "danger");
    return;
  }
  try {
    await navigator.clipboard.writeText(passwordValue);
    lastCopiedPassword = passwordValue;
    if (clipboardClearTimerId) clearTimeout(clipboardClearTimerId);
    clipboardClearTimerId = setTimeout(() => {
      clearCopiedPasswordFromClipboard(false);
    }, CLIPBOARD_CLEAR_MS);
    showToast("Password copied! Clipboard will auto-clear in 30 seconds.", "primary");
  } catch (_err) {
    showToast("Failed to copy password to clipboard.", "danger");
  }
}

async function copyUsername(usernameValue) {
  if (!usernameValue) {
    showToast("No username stored for this entry.", "warning");
    return;
  }
  try {
    await navigator.clipboard.writeText(usernameValue);
    showToast("Username copied to clipboard.", "success");
  } catch (_err) {
    showToast("Failed to copy username to clipboard.", "danger");
  }
}

// ---------------------------------------------------------------------------
// Vault Memory Wipe, Lock, and Auto-Lock Countdown
// ---------------------------------------------------------------------------
function stopAutoLockTimers() {
  if (inactivityTimerId) clearTimeout(inactivityTimerId);
  if (warningTimerId) clearTimeout(warningTimerId);
  if (countdownIntervalId) clearInterval(countdownIntervalId);
  inactivityTimerId = null;
  warningTimerId = null;
  countdownIntervalId = null;
  if (autoLockBanner) {
    autoLockBanner.classList.add("d-none");
    autoLockBanner.classList.remove("d-flex");
  }
}

function showAutoLockWarning() {
  warningRemainingSeconds = WARNING_SECONDS;
  if (autoLockCountdown) {
    autoLockCountdown.textContent = String(warningRemainingSeconds);
  }
  if (autoLockBanner) {
    autoLockBanner.classList.remove("d-none");
    autoLockBanner.classList.add("d-flex");
  }
  if (countdownIntervalId) clearInterval(countdownIntervalId);
  countdownIntervalId = setInterval(() => {
    warningRemainingSeconds -= 1;
    if (autoLockCountdown) {
      autoLockCountdown.textContent = String(Math.max(0, warningRemainingSeconds));
    }
    if (warningRemainingSeconds <= 0) {
      clearInterval(countdownIntervalId);
      countdownIntervalId = null;
    }
  }, 1000);
}

function resetAutoLockTimers() {
  if (!runtimeVaultKey) return;
  stopAutoLockTimers();

  const totalMs = Math.max(1, Math.min(30, autoLockMinutes)) * 60 * 1000;
  const warningDelayMs = Math.max(1000, totalMs - WARNING_SECONDS * 1000);

  warningTimerId = setTimeout(showAutoLockWarning, warningDelayMs);
  inactivityTimerId = setTimeout(() => {
    lockVault("Vault automatically locked due to inactivity.");
  }, totalMs);
}

function handleUserActivity() {
  if (!runtimeVaultKey) return;
  const now = Date.now();
  if (now - lastActivityMark < 1000) return;
  lastActivityMark = now;
  // Don't silently dismiss warning if countdown has already started; user clicks Stay Unlocked
  if (!countdownIntervalId) {
    resetAutoLockTimers();
  }
}

function wipeRuntimeStateAndDom() {
  runtimeVaultKey = null;
  runtimeMasterEncKey = null;
  decryptedItems = [];
  editingItemId = null;
  deletingItemId = null;
  viewingItemId = null;
  revealedItemIds.clear();
  searchQuery = "";
  activeCategory = "All";

  if (vaultSearchInput) vaultSearchInput.value = "";
  if (vaultItemsContainer) vaultItemsContainer.replaceChildren();
  if (unlockPassword) unlockPassword.value = "";

  const formInputs = [
    "credTitle",
    "credUsername",
    "credPassword",
    "credUrl",
    "credNotes",
    "genPreviewInput",
  ];
  for (const id of formInputs) {
    const el = document.getElementById(id);
    if (el) el.value = "";
  }
  const viewPass = document.getElementById("viewModalPassword");
  if (viewPass) viewPass.textContent = "";

  if (credentialModal) credentialModal.hide();
  if (viewModal) viewModal.hide();
  if (deleteModal) deleteModal.hide();
}

async function lockVault(reasonMessage = "Vault locked. Keys and decrypted data wiped from memory.") {
  stopAutoLockTimers();
  await clearCopiedPasswordFromClipboard(true);
  wipeRuntimeStateAndDom();

  dashboardSection.classList.add("d-none");
  lockVaultBtn.classList.add("d-none");
  unlockSection.classList.remove("d-none");
  showBanner(unlockAlert, reasonMessage, "warning");
}

// ---------------------------------------------------------------------------
// Vault Loading & Rendering (Strict textContent / safe DOM creation)
// ---------------------------------------------------------------------------
async function fetchAndDecryptVault() {
  if (!runtimeVaultKey) return;
  hideBanner(vaultAlert);

  const resp = await apiRequest("/api/vault/items", { method: "GET" });
  const encryptedRows = Array.isArray(resp.items) ? resp.items : [];

  const results = [];
  for (const row of encryptedRows) {
    try {
      const data = await decryptVaultItem(runtimeVaultKey, row);
      results.push({
        id: row.id,
        created_at: row.created_at,
        updated_at: row.updated_at,
        corrupted: false,
        errorMessage: null,
        data,
      });
    } catch (err) {
      results.push({
        id: row.id,
        created_at: row.created_at,
        updated_at: row.updated_at,
        corrupted: true,
        errorMessage:
          err instanceof DecryptionError
            ? err.message
            : "Decryption failed: integrity verification rejected.",
        data: null,
      });
    }
  }

  decryptedItems = results;
  renderVaultItems();
}

function getFilteredItems() {
  const q = searchQuery.trim().toLowerCase();
  return decryptedItems.filter((item) => {
    if (item.corrupted) {
      return activeCategory === "All" && !q;
    }
    const { title, username, url, category } = item.data;
    if (activeCategory !== "All" && category !== activeCategory) {
      return false;
    }
    if (!q) return true;
    // Explicitly search ONLY title, username, and url (NEVER password)
    return (
      title.toLowerCase().includes(q) ||
      username.toLowerCase().includes(q) ||
      url.toLowerCase().includes(q)
    );
  });
}

function buildVaultCard(item) {
  const col = document.createElement("div");
  col.className = "col-12 col-md-6 col-xl-4";

  const card = document.createElement("div");
  card.className = "card ps-vault-card h-100 p-3 d-flex flex-column justify-content-between";

  if (item.corrupted) {
    const errHeader = document.createElement("div");
    errHeader.className = "alert alert-danger mb-3";
    const strong = document.createElement("strong");
    strong.textContent = "Corrupted or Tampered Credential";
    const p = document.createElement("p");
    p.className = "mb-0 small mt-1";
    p.textContent = item.errorMessage;
    errHeader.append(strong, p);

    const footer = document.createElement("div");
    footer.className = "d-flex justify-content-between align-items-center pt-2 border-top";
    const ts = document.createElement("span");
    ts.className = "small text-muted";
    ts.textContent = `Item #${item.id}`;
    const delBtn = document.createElement("button");
    delBtn.type = "button";
    delBtn.className = "btn btn-sm btn-outline-danger";
    delBtn.textContent = "Delete";
    delBtn.addEventListener("click", () => openDeleteModal(item.id, `Corrupted Item #${item.id}`));

    footer.append(ts, delBtn);
    card.append(errHeader, footer);
    col.append(card);
    return col;
  }

  const { title, username, password, url, category } = item.data;
  const isRevealed = revealedItemIds.has(item.id);

  // Top section
  const top = document.createElement("div");
  const headerRow = document.createElement("div");
  headerRow.className = "d-flex justify-content-between align-items-start gap-2 mb-2";

  const titleEl = document.createElement("h3");
  titleEl.className = "h6 fw-bold mb-0 text-break";
  titleEl.textContent = title;

  const badge = document.createElement("span");
  badge.className = "badge bg-primary-subtle text-primary flex-shrink-0";
  badge.textContent = category;

  headerRow.append(titleEl, badge);
  top.append(headerRow);

  // Username row
  const userRow = document.createElement("div");
  userRow.className = "d-flex justify-content-between align-items-center gap-2 mb-2";
  const userText = document.createElement("span");
  userText.className = "small text-muted text-truncate";
  userText.textContent = username || "(no username)";

  const copyUserBtn = document.createElement("button");
  copyUserBtn.type = "button";
  copyUserBtn.className = "btn btn-outline-secondary btn-sm py-0 px-2";
  copyUserBtn.textContent = "Copy User";
  copyUserBtn.disabled = !username;
  copyUserBtn.addEventListener("click", () => copyUsername(username));
  userRow.append(userText, copyUserBtn);
  top.append(userRow);

  // Password row (masked by default)
  const pwRow = document.createElement("div");
  pwRow.className = "d-flex justify-content-between align-items-center gap-2 mb-2 bg-light rounded p-2";
  const pwSpan = document.createElement("span");
  pwSpan.className = isRevealed ? "ps-mono small text-break" : "ps-mono small ps-password-mask";
  pwSpan.textContent = isRevealed ? password : "••••••••••••";

  const pwBtns = document.createElement("div");
  pwBtns.className = "btn-group btn-group-sm flex-shrink-0";

  const toggleBtn = document.createElement("button");
  toggleBtn.type = "button";
  toggleBtn.className = "btn btn-outline-secondary";
  toggleBtn.textContent = isRevealed ? "Hide" : "Show";
  toggleBtn.addEventListener("click", () => {
    if (revealedItemIds.has(item.id)) {
      revealedItemIds.delete(item.id);
    } else {
      revealedItemIds.add(item.id);
    }
    renderVaultItems();
  });

  const copyPwBtn = document.createElement("button");
  copyPwBtn.type = "button";
  copyPwBtn.className = "btn btn-outline-primary";
  copyPwBtn.textContent = "Copy";
  copyPwBtn.addEventListener("click", () => copySecretPassword(password));

  pwBtns.append(toggleBtn, copyPwBtn);
  pwRow.append(pwSpan, pwBtns);
  top.append(pwRow);

  // Safe URL row
  if (url) {
    const urlRow = document.createElement("div");
    urlRow.className = "small mb-2 text-truncate";
    if (isSafeHttpUrl(url)) {
      const link = document.createElement("a");
      link.href = url.trim();
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      link.textContent = url.trim();
      urlRow.append(link);
    } else {
      const badUrl = document.createElement("span");
      badUrl.className = "text-muted";
      badUrl.textContent = url;
      urlRow.append(badUrl);
    }
    top.append(urlRow);
  }

  // Bottom metadata & CRUD actions
  const bottom = document.createElement("div");
  bottom.className = "pt-2 mt-2 border-top";

  const tsEl = document.createElement("div");
  tsEl.className = "small text-muted mb-2";
  tsEl.textContent = `Updated: ${formatTimestamp(item.updated_at)}`;

  const actions = document.createElement("div");
  actions.className = "d-flex gap-2";

  const viewBtn = document.createElement("button");
  viewBtn.type = "button";
  viewBtn.className = "btn btn-sm btn-outline-dark flex-fill";
  viewBtn.textContent = "View";
  viewBtn.addEventListener("click", () => openViewModal(item));

  const editBtn = document.createElement("button");
  editBtn.type = "button";
  editBtn.className = "btn btn-sm btn-outline-primary flex-fill";
  editBtn.textContent = "Edit";
  editBtn.addEventListener("click", () => openEditModal(item));

  const delBtn = document.createElement("button");
  delBtn.type = "button";
  delBtn.className = "btn btn-sm btn-outline-danger flex-fill";
  delBtn.textContent = "Delete";
  delBtn.addEventListener("click", () => openDeleteModal(item.id, title));

  actions.append(viewBtn, editBtn, delBtn);
  bottom.append(tsEl, actions);

  card.append(top, bottom);
  col.append(card);
  return col;
}

function renderVaultItems() {
  vaultItemsContainer.replaceChildren();

  if (decryptedItems.length === 0) {
    emptyVaultState.classList.remove("d-none");
    noResultsState.classList.add("d-none");
    return;
  }

  emptyVaultState.classList.add("d-none");
  const filtered = getFilteredItems();

  if (filtered.length === 0) {
    noResultsState.classList.remove("d-none");
    return;
  }

  noResultsState.classList.add("d-none");
  const fragment = document.createDocumentFragment();
  for (const item of filtered) {
    fragment.append(buildVaultCard(item));
  }
  vaultItemsContainer.append(fragment);
}

// ---------------------------------------------------------------------------
// Modals: Add / Edit / View / Delete
// ---------------------------------------------------------------------------
function updateCredentialStrengthMeter(pw) {
  const fill = document.getElementById("credStrengthFill");
  const label = document.getElementById("credStrengthLabel");
  if (!fill || !label) return;
  const res = evaluatePasswordStrength(pw);
  fill.className = `ps-strength-fill ps-strength-${res.score} ${res.colorClass}`;
  label.textContent = res.label;
}

function openAddModal() {
  editingItemId = null;
  document.getElementById("credentialModalTitle").textContent = "Add Credential";
  document.getElementById("credTitle").value = "";
  document.getElementById("credCategory").value = "";
  document.getElementById("credUsername").value = "";
  document.getElementById("credUrl").value = "";
  document.getElementById("credPassword").value = "";
  document.getElementById("credPassword").type = "password";
  document.getElementById("toggleCredPassword").textContent = "Show";
  document.getElementById("credNotes").value = "";
  document.getElementById("passwordGeneratorPanel").classList.add("d-none");
  hideBanner(document.getElementById("credModalAlert"));
  updateCredentialStrengthMeter("");
  credentialModal.show();
}

function openEditModal(item) {
  editingItemId = item.id;
  document.getElementById("credentialModalTitle").textContent = "Edit Credential";
  document.getElementById("credTitle").value = item.data.title;
  document.getElementById("credCategory").value = item.data.category;
  document.getElementById("credUsername").value = item.data.username;
  document.getElementById("credUrl").value = item.data.url;
  document.getElementById("credPassword").value = item.data.password;
  document.getElementById("credPassword").type = "password";
  document.getElementById("toggleCredPassword").textContent = "Show";
  document.getElementById("credNotes").value = item.data.notes;
  document.getElementById("passwordGeneratorPanel").classList.add("d-none");
  hideBanner(document.getElementById("credModalAlert"));
  updateCredentialStrengthMeter(item.data.password);
  credentialModal.show();
}

function openViewModal(item) {
  viewingItemId = item.id;
  viewModalPasswordVisible = false;

  document.getElementById("viewModalTitle").textContent = item.data.title;
  document.getElementById("viewModalCategory").textContent = item.data.category;
  document.getElementById("viewModalUsername").textContent = item.data.username || "—";
  document.getElementById("viewModalPassword").textContent = "••••••••••••";
  document.getElementById("viewTogglePasswordBtn").textContent = "Show";
  document.getElementById("viewModalNotes").textContent = item.data.notes || "No notes";
  document.getElementById("viewModalCreated").textContent = formatTimestamp(item.created_at);
  document.getElementById("viewModalUpdated").textContent = formatTimestamp(item.updated_at);

  const urlContainer = document.getElementById("viewModalUrlContainer");
  urlContainer.replaceChildren();
  if (item.data.url) {
    if (isSafeHttpUrl(item.data.url)) {
      const a = document.createElement("a");
      a.href = item.data.url.trim();
      a.target = "_blank";
      a.rel = "noopener noreferrer";
      a.textContent = item.data.url.trim();
      urlContainer.append(a);
    } else {
      const span = document.createElement("span");
      span.textContent = item.data.url;
      urlContainer.append(span);
    }
  } else {
    const empty = document.createElement("span");
    empty.className = "text-muted";
    empty.textContent = "—";
    urlContainer.append(empty);
  }

  viewModal.show();
}

function openDeleteModal(itemId, title) {
  deletingItemId = itemId;
  document.getElementById("deleteTargetTitle").textContent = title;
  deleteModal.show();
}

// ---------------------------------------------------------------------------
// Initialization & Event Wiring
// ---------------------------------------------------------------------------
function initVaultEvents() {
  if (globalThis.bootstrap) {
    credentialModal = new globalThis.bootstrap.Modal(document.getElementById("credentialModal"));
    viewModal = new globalThis.bootstrap.Modal(document.getElementById("viewCredentialModal"));
    deleteModal = new globalThis.bootstrap.Modal(document.getElementById("deleteConfirmModal"));
  }

  // Unlock password toggle
  toggleUnlockPassword.addEventListener("click", () => {
    const hidden = unlockPassword.type === "password";
    unlockPassword.type = hidden ? "text" : "password";
    toggleUnlockPassword.textContent = hidden ? "Hide" : "Show";
  });

  // Unlock form submission
  unlockForm.addEventListener("submit", async (evt) => {
    evt.preventDefault();
    hideBanner(unlockAlert);

    const email = unlockEmail.value.trim().toLowerCase();
    const mp = unlockPassword.value;
    if (!mp) {
      showBanner(unlockAlert, "Please enter your Master Password.");
      return;
    }

    unlockSubmitBtn.disabled = true;
    unlockSpinner.classList.remove("d-none");
    try {
      const challenge = await apiRequest("/api/auth/login-challenge", {
        method: "POST",
        body: { email },
      });

      const { authKeyB64, masterEncKey } = await deriveMasterKeysFromSpec(
        mp,
        challenge.kdf_algorithm,
        challenge.kdf_salt,
        challenge.kdf_params
      );

      const loginResp = await apiRequest("/api/auth/login", {
        method: "POST",
        body: { email, auth_key: authKeyB64 },
      });

      const vaultKey = await unwrapVaultKeyWithMasterKey(
        loginResp.wrapped_vault_key_mp,
        loginResp.mp_wrap_iv,
        masterEncKey
      );

      runtimeMasterEncKey = masterEncKey;
      runtimeVaultKey = vaultKey;
      unlockPassword.value = "";

      unlockSection.classList.add("d-none");
      dashboardSection.classList.remove("d-none");
      lockVaultBtn.classList.remove("d-none");

      await fetchAndDecryptVault();
      resetAutoLockTimers();
    } catch (err) {
      showBanner(unlockAlert, err.message || "Failed to unlock vault.");
    } finally {
      unlockSubmitBtn.disabled = false;
      unlockSpinner.classList.add("d-none");
    }
  });

  // Lock & Logout buttons
  lockVaultBtn.addEventListener("click", () => {
    lockVault("Vault locked manually. All keys and credentials were cleared from memory.");
  });

  logoutBtn.addEventListener("click", async () => {
    stopAutoLockTimers();
    await clearCopiedPasswordFromClipboard(true);
    wipeRuntimeStateAndDom();
    try {
      await apiRequest("/api/auth/logout", { method: "POST" });
    } finally {
      window.location.assign("/login");
    }
  });

  // Auto-lock configuration & activity listeners
  autoLockSelect.addEventListener("change", () => {
    autoLockMinutes = Number(autoLockSelect.value) || 5;
    if (runtimeVaultKey) {
      resetAutoLockTimers();
      showToast(`Auto-lock timeout set to ${autoLockMinutes} minute(s).`, "secondary");
    }
  });

  stayUnlockedBtn.addEventListener("click", () => {
    resetAutoLockTimers();
    showToast("Vault session extended.", "success");
  });

  for (const evtName of ["mousemove", "mousedown", "keydown", "touchstart", "scroll"]) {
    document.addEventListener(evtName, handleUserActivity, { passive: true });
  }

  // Search & Category filter (100% in browser memory)
  vaultSearchInput.addEventListener("input", () => {
    searchQuery = vaultSearchInput.value;
    renderVaultItems();
  });

  categoryFilterGroup.addEventListener("click", (evt) => {
    const btn = evt.target.closest("button[data-category]");
    if (!btn) return;
    activeCategory = btn.getAttribute("data-category") || "All";
    for (const pill of categoryFilterGroup.querySelectorAll("button[data-category]")) {
      pill.classList.toggle("active", pill === btn);
    }
    renderVaultItems();
  });

  // Add buttons
  document.getElementById("openAddModalBtn").addEventListener("click", openAddModal);
  document.getElementById("emptyAddBtn").addEventListener("click", openAddModal);

  // Credential form password toggle, strength meter & generator
  const credPwInput = document.getElementById("credPassword");
  const toggleCredPwBtn = document.getElementById("toggleCredPassword");
  toggleCredPwBtn.addEventListener("click", () => {
    const hidden = credPwInput.type === "password";
    credPwInput.type = hidden ? "text" : "password";
    toggleCredPwBtn.textContent = hidden ? "Hide" : "Show";
  });

  credPwInput.addEventListener("input", () => {
    updateCredentialStrengthMeter(credPwInput.value);
  });

  const generatorPanel = document.getElementById("passwordGeneratorPanel");
  const genLengthRange = document.getElementById("genLengthRange");
  const genLengthValue = document.getElementById("genLengthValue");
  const genPreviewInput = document.getElementById("genPreviewInput");

  function refreshGeneratedPreview() {
    try {
      const pw = generateStrongPassword({
        length: Number(genLengthRange.value),
        uppercase: document.getElementById("genUpper").checked,
        lowercase: document.getElementById("genLower").checked,
        digits: document.getElementById("genDigits").checked,
        symbols: document.getElementById("genSymbols").checked,
      });
      genPreviewInput.value = pw;
      hideBanner(document.getElementById("credModalAlert"));
    } catch (err) {
      genPreviewInput.value = "";
      showBanner(document.getElementById("credModalAlert"), err.message);
    }
  }

  document.getElementById("toggleGeneratorPanelBtn").addEventListener("click", () => {
    const isHidden = generatorPanel.classList.contains("d-none");
    generatorPanel.classList.toggle("d-none", !isHidden);
    if (isHidden && !genPreviewInput.value) {
      refreshGeneratedPreview();
    }
  });

  genLengthRange.addEventListener("input", () => {
    genLengthValue.textContent = genLengthRange.value;
    refreshGeneratedPreview();
  });

  for (const id of ["genUpper", "genLower", "genDigits", "genSymbols"]) {
    document.getElementById(id).addEventListener("change", refreshGeneratedPreview);
  }
  document.getElementById("genRegenerateBtn").addEventListener("click", refreshGeneratedPreview);

  document.getElementById("genInsertBtn").addEventListener("click", () => {
    if (!genPreviewInput.value) refreshGeneratedPreview();
    if (!genPreviewInput.value) return;
    credPwInput.value = genPreviewInput.value;
    updateCredentialStrengthMeter(credPwInput.value);
    showToast("Generated password inserted into form (not saved yet).", "info");
  });

  // Save Credential (Create or Edit with fresh IV & salt)
  document.getElementById("credentialForm").addEventListener("submit", async (evt) => {
    evt.preventDefault();
    if (!runtimeVaultKey) return;

    const modalAlert = document.getElementById("credModalAlert");
    hideBanner(modalAlert);

    const title = document.getElementById("credTitle").value.trim();
    const category = document.getElementById("credCategory").value;
    const username = document.getElementById("credUsername").value.trim();
    const url = document.getElementById("credUrl").value.trim();
    const password = credPwInput.value;
    const notes = document.getElementById("credNotes").value;

    if (!title) {
      showBanner(modalAlert, "Title is required.");
      return;
    }
    if (!VALID_CATEGORIES.has(category)) {
      showBanner(modalAlert, "Please select a valid category (Academic, Social Media, Email, or Device).");
      return;
    }
    if (!password) {
      showBanner(modalAlert, "Password is required.");
      return;
    }
    if (url && !isSafeHttpUrl(url)) {
      showBanner(modalAlert, "Website URL must start with http:// or https://.");
      return;
    }

    const saveBtn = document.getElementById("saveCredentialBtn");
    saveBtn.disabled = true;
    try {
      const encryptedPayload = await encryptVaultItem(runtimeVaultKey, {
        title,
        username,
        password,
        url,
        notes,
        category,
      });

      if (editingItemId !== null) {
        await apiRequest(`/api/vault/items/${editingItemId}`, {
          method: "PUT",
          body: encryptedPayload,
        });
        showToast("Credential re-encrypted with fresh IV and updated.", "success");
      } else {
        await apiRequest("/api/vault/items", {
          method: "POST",
          body: encryptedPayload,
        });
        showToast("Credential encrypted and saved to vault.", "success");
      }

      credentialModal.hide();
      credPwInput.value = "";
      await fetchAndDecryptVault();
    } catch (err) {
      showBanner(modalAlert, err.message || "Failed to encrypt or save credential.");
    } finally {
      saveBtn.disabled = false;
    }
  });

  // View Modal actions
  document.getElementById("viewTogglePasswordBtn").addEventListener("click", () => {
    const item = decryptedItems.find((i) => i.id === viewingItemId && !i.corrupted);
    if (!item) return;
    viewModalPasswordVisible = !viewModalPasswordVisible;
    document.getElementById("viewModalPassword").textContent = viewModalPasswordVisible
      ? item.data.password
      : "••••••••••••";
    document.getElementById("viewTogglePasswordBtn").textContent = viewModalPasswordVisible
      ? "Hide"
      : "Show";
  });

  document.getElementById("viewCopyPasswordBtn").addEventListener("click", () => {
    const item = decryptedItems.find((i) => i.id === viewingItemId && !i.corrupted);
    if (item) copySecretPassword(item.data.password);
  });

  document.getElementById("viewCopyUsernameBtn").addEventListener("click", () => {
    const item = decryptedItems.find((i) => i.id === viewingItemId && !i.corrupted);
    if (item) copyUsername(item.data.username);
  });

  // Delete Confirmation
  document.getElementById("confirmDeleteBtn").addEventListener("click", async () => {
    if (deletingItemId === null) return;
    const btn = document.getElementById("confirmDeleteBtn");
    btn.disabled = true;
    try {
      await apiRequest(`/api/vault/items/${deletingItemId}`, { method: "DELETE" });
      revealedItemIds.delete(deletingItemId);
      deleteModal.hide();
      showToast("Credential deleted.", "secondary");
      await fetchAndDecryptVault();
    } catch (err) {
      showBanner(vaultAlert, err.message || "Failed to delete credential.");
      deleteModal.hide();
    } finally {
      btn.disabled = false;
      deletingItemId = null;
    }
  });
}

document.addEventListener("DOMContentLoaded", initVaultEvents);
