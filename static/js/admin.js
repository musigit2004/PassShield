/**
 * PassShield Admin Panel Controller (Strict RBAC, Zero Vault Access)
 */

import { apiRequest } from "./api.js";

const adminAlert = document.getElementById("adminAlert");
const usersTbody = document.getElementById("adminUsersTableBody");
const auditTbody = document.getElementById("adminAuditTableBody");
const eventFilterSelect = document.getElementById("auditEventFilter");

function showAlert(message, type = "danger") {
  adminAlert.textContent = message;
  adminAlert.className = `alert alert-${type}`;
}

function hideAlert() {
  adminAlert.textContent = "";
  adminAlert.className = "alert d-none";
}

function formatDate(isoStr) {
  if (!isoStr) return "—";
  const d = new Date(isoStr);
  if (Number.isNaN(d.getTime())) return String(isoStr);
  return d.toLocaleString();
}

function renderUsersTable(users) {
  usersTbody.replaceChildren();
  if (!users || users.length === 0) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 6;
    td.className = "text-center text-muted py-4";
    td.textContent = "No user accounts found.";
    tr.append(td);
    usersTbody.append(tr);
    return;
  }

  for (const user of users) {
    const tr = document.createElement("tr");

    const emailTd = document.createElement("td");
    emailTd.className = "fw-medium";
    emailTd.textContent = user.email;

    const roleTd = document.createElement("td");
    const roleBadge = document.createElement("span");
    roleBadge.className =
      user.role === "admin" ? "badge bg-dark" : "badge bg-secondary-subtle text-dark";
    roleBadge.textContent = user.role;
    roleTd.append(roleBadge);

    const statusTd = document.createElement("td");
    const statusBadge = document.createElement("span");
    statusBadge.className =
      user.status === "active"
        ? "badge bg-success-subtle text-success"
        : "badge bg-danger-subtle text-danger";
    statusBadge.textContent = user.status;
    statusTd.append(statusBadge);

    const createdTd = document.createElement("td");
    createdTd.className = "small text-muted";
    createdTd.textContent = formatDate(user.created_at);

    const lastLoginTd = document.createElement("td");
    lastLoginTd.className = "small text-muted";
    lastLoginTd.textContent = formatDate(user.last_login_at);

    const actionTd = document.createElement("td");
    actionTd.className = "text-end";

    if (user.role === "student") {
      const btn = document.createElement("button");
      btn.type = "button";
      const nextStatus = user.status === "active" ? "deactivated" : "active";
      btn.className =
        user.status === "active"
          ? "btn btn-sm btn-outline-danger"
          : "btn btn-sm btn-outline-success";
      btn.textContent = user.status === "active" ? "Deactivate" : "Reactivate";
      btn.addEventListener("click", () => toggleUserStatus(user.id, nextStatus, btn));
      actionTd.append(btn);
    } else {
      const protectedSpan = document.createElement("span");
      protectedSpan.className = "small text-muted";
      protectedSpan.textContent = "Protected";
      actionTd.append(protectedSpan);
    }

    tr.append(emailTd, roleTd, statusTd, createdTd, lastLoginTd, actionTd);
    usersTbody.append(tr);
  }
}

function renderAuditTable(logs) {
  auditTbody.replaceChildren();
  if (!logs || logs.length === 0) {
    const tr = document.createElement("tr");
    const td = document.createElement("td");
    td.colSpan = 6;
    td.className = "text-center text-muted py-4";
    td.textContent = "No audit log entries match the current filter.";
    tr.append(td);
    auditTbody.append(tr);
    return;
  }

  for (const entry of logs) {
    const tr = document.createElement("tr");

    const tsTd = document.createElement("td");
    tsTd.className = "small text-muted text-nowrap";
    tsTd.textContent = formatDate(entry.created_at);

    const eventTd = document.createElement("td");
    const badge = document.createElement("span");
    badge.className = "badge bg-light text-dark border ps-mono";
    badge.textContent = entry.event_type;
    eventTd.append(badge);

    const actorTd = document.createElement("td");
    actorTd.className = "small";
    actorTd.textContent = entry.actor_email || "—";

    const targetTd = document.createElement("td");
    targetTd.className = "small";
    targetTd.textContent = entry.target_email || "—";

    const detailsTd = document.createElement("td");
    detailsTd.className = "small";
    detailsTd.textContent = entry.details || "";

    const ipTd = document.createElement("td");
    ipTd.className = "small ps-mono text-muted";
    ipTd.textContent = entry.ip_address || "—";

    tr.append(tsTd, eventTd, actorTd, targetTd, detailsTd, ipTd);
    auditTbody.append(tr);
  }
}

async function loadOverview() {
  const data = await apiRequest("/api/admin/overview", { method: "GET" });
  document.getElementById("statTotalUsers").textContent = String(data.stats.total_users);
  document.getElementById("statActiveUsers").textContent = String(data.stats.active_users);
  document.getElementById("statDeactivatedUsers").textContent = String(data.stats.deactivated_users);
  document.getElementById("statTotalVaultItems").textContent = String(data.stats.total_vault_items);
  renderUsersTable(data.users);
}

async function loadAuditLogs() {
  const filterVal = eventFilterSelect.value;
  const query = filterVal ? `?event_type=${encodeURIComponent(filterVal)}&limit=100` : "?limit=100";
  const data = await apiRequest(`/api/admin/audit-logs${query}`, { method: "GET" });
  renderAuditTable(data.logs);
}

async function loadAllAdminData() {
  hideAlert();
  try {
    await Promise.all([loadOverview(), loadAuditLogs()]);
  } catch (err) {
    showAlert(err.message || "Failed to load admin dashboard data.");
  }
}

async function toggleUserStatus(userId, newStatus, btn) {
  hideAlert();
  btn.disabled = true;
  try {
    const res = await apiRequest(`/api/admin/users/${userId}/status`, {
      method: "PATCH",
      body: { status: newStatus },
    });
    showAlert(res.message || "User status updated.", "success");
    await loadAllAdminData();
  } catch (err) {
    showAlert(err.message || "Failed to update user status.");
    btn.disabled = false;
  }
}

document.addEventListener("DOMContentLoaded", () => {
  document.getElementById("refreshAdminBtn").addEventListener("click", loadAllAdminData);
  eventFilterSelect.addEventListener("change", () => {
    loadAuditLogs().catch((err) => showAlert(err.message || "Failed to filter audit logs."));
  });
  document.getElementById("adminLogoutBtn").addEventListener("click", async () => {
    try {
      await apiRequest("/api/auth/logout", { method: "POST" });
    } finally {
      window.location.assign("/login");
    }
  });

  loadAllAdminData();
});
