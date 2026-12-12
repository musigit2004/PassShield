/**
 * PassShield Authentication, Registration, Recovery, and Lock-Screen Controller
 */

import { apiRequest, refreshCsrfToken } from "./api.js";
import {
  deriveMasterKeysFromSpec,
  evaluatePasswordStrength,
  prepareRegistration,
  recoverAndRewrapVault,
  unwrapVaultKeyWithMasterKey,
} from "./crypto.js";

function showAlert(el, message, type = "danger") {
  if (!el) return;
  el.textContent = message;
  el.className = `alert alert-${type}`;
}

function hideAlert(el) {
  if (!el) return;
  el.textContent = "";
  el.className = "alert d-none";
}

function bindPasswordToggle(buttonId, inputId) {
  const btn = document.getElementById(buttonId);
  const input = document.getElementById(inputId);
  if (!btn || !input) return;
  btn.addEventListener("click", () => {
    const isHidden = input.type === "password";
    input.type = isHidden ? "text" : "password";
    btn.textContent = isHidden ? "Hide" : "Show";
  });
}

function bindStrengthMeter(inputId, fillId, labelId, lengthHintId = null) {
  const input = document.getElementById(inputId);
  const fill = document.getElementById(fillId);
  const label = document.getElementById(labelId);
  const lengthHint = lengthHintId ? document.getElementById(lengthHintId) : null;
  if (!input || !fill || !label) return;

  input.addEventListener("input", () => {
    const val = input.value;
    const res = evaluatePasswordStrength(val);
    fill.className = `ps-strength-fill ps-strength-${res.score} ${res.colorClass}`;
    label.textContent = res.label;
    if (lengthHint) {
      lengthHint.textContent = `${val.length} / 12+ chars`;
    }
  });
}

function setLoading(btn, spinner, isLoading) {
  if (btn) btn.disabled = isLoading;
  if (spinner) spinner.classList.toggle("d-none", !isLoading);
}

// ---------------------------------------------------------------------------
// Login Page
// ---------------------------------------------------------------------------
function initLoginPage() {
  const form = document.getElementById("loginForm");
  if (!form) return;

  const alertEl = document.getElementById("authAlert");
  const emailInput = document.getElementById("loginEmail");
  const passwordInput = document.getElementById("loginPassword");
  const submitBtn = document.getElementById("loginSubmitBtn");
  const spinner = document.getElementById("loginSpinner");

  bindPasswordToggle("toggleLoginPassword", "loginPassword");

  const params = new URLSearchParams(window.location.search);
  if (params.get("registered") === "1") {
    showAlert(alertEl, "Account created! Sign in with your Master Password to open your vault.", "success");
  } else if (params.get("recovered") === "1") {
    showAlert(alertEl, "Master Password reset succeeded. Sign in with your new Master Password.", "success");
  } else if (params.get("locked") === "1") {
    showAlert(alertEl, "Your vault was locked and keys were wiped from memory.", "warning");
  }

  form.addEventListener("submit", async (evt) => {
    evt.preventDefault();
    hideAlert(alertEl);

    const email = emailInput.value.trim().toLowerCase();
    const masterPassword = passwordInput.value;
    if (!email || !masterPassword) {
      showAlert(alertEl, "Please enter both your email and Master Password.");
      return;
    }

    setLoading(submitBtn, spinner, true);
    try {
      const challenge = await apiRequest("/api/auth/login-challenge", {
        method: "POST",
        body: { email },
      });

      const { authKeyB64, masterEncKey } = await deriveMasterKeysFromSpec(
        masterPassword,
        challenge.kdf_algorithm,
        challenge.kdf_salt,
        challenge.kdf_params
      );

      const loginResp = await apiRequest("/api/auth/login", {
        method: "POST",
        body: { email, auth_key: authKeyB64 },
      });

      // Verify Vault Key unwraps cleanly in JS runtime memory before proceeding
      await unwrapVaultKeyWithMasterKey(
        loginResp.wrapped_vault_key_mp,
        loginResp.mp_wrap_iv,
        masterEncKey
      );

      passwordInput.value = "";
      if (loginResp.user.role === "admin") {
        window.location.assign("/admin");
      } else {
        window.location.assign("/vault");
      }
    } catch (err) {
      showAlert(alertEl, err.message || "Authentication failed.");
    } finally {
      setLoading(submitBtn, spinner, false);
    }
  });
}

// ---------------------------------------------------------------------------
// Registration Page
// ---------------------------------------------------------------------------
function initRegisterPage() {
  const form = document.getElementById("registerForm");
  if (!form) return;

  const alertEl = document.getElementById("authAlert");
  const emailInput = document.getElementById("regEmail");
  const passwordInput = document.getElementById("regPassword");
  const confirmInput = document.getElementById("regConfirmPassword");
  const submitBtn = document.getElementById("registerSubmitBtn");
  const spinner = document.getElementById("registerSpinner");

  const modalEl = document.getElementById("recoveryKeyModal");
  const recoveryBox = document.getElementById("generatedRecoveryKey");
  const copyBtn = document.getElementById("copyRecoveryKeyBtn");
  const confirmCheckbox = document.getElementById("confirmRecoverySaved");
  const completeBtn = document.getElementById("completeRegistrationBtn");
  const cancelBtn = document.getElementById("cancelRegistrationBtn");
  const modalAlert = document.getElementById("modalRegAlert");

  let pendingRegistrationPayload = null;
  let recoveryModal = null;

  bindPasswordToggle("toggleRegPassword", "regPassword");
  bindStrengthMeter("regPassword", "regStrengthFill", "regStrengthLabel", "regLengthHint");

  confirmCheckbox.addEventListener("change", () => {
    completeBtn.disabled = !confirmCheckbox.checked;
  });

  copyBtn.addEventListener("click", async () => {
    const keyText = recoveryBox.textContent || "";
    if (!keyText) return;
    try {
      await navigator.clipboard.writeText(keyText);
      copyBtn.textContent = "Copied!";
      setTimeout(() => {
        copyBtn.textContent = "Copy Recovery Key";
      }, 2000);
    } catch (_err) {
      showAlert(modalAlert, "Clipboard access failed. Please copy the Recovery Key manually.");
    }
  });

  cancelBtn.addEventListener("click", () => {
    pendingRegistrationPayload = null;
    recoveryBox.textContent = "";
    confirmCheckbox.checked = false;
    completeBtn.disabled = true;
    hideAlert(modalAlert);
    if (recoveryModal) recoveryModal.hide();
  });

  form.addEventListener("submit", async (evt) => {
    evt.preventDefault();
    hideAlert(alertEl);

    const email = emailInput.value.trim().toLowerCase();
    const password = passwordInput.value;
    const confirm = confirmInput.value;

    if (!email) {
      showAlert(alertEl, "Please enter a valid email address.");
      return;
    }
    if (password.length < 12) {
      showAlert(alertEl, "Master Password must be at least 12 characters long.");
      return;
    }
    if (password !== confirm) {
      showAlert(alertEl, "Master Passwords do not match.");
      return;
    }

    setLoading(submitBtn, spinner, true);
    try {
      const { payload, recoveryKey } = await prepareRegistration(email, password);
      pendingRegistrationPayload = payload;
      recoveryBox.textContent = recoveryKey;
      confirmCheckbox.checked = false;
      completeBtn.disabled = true;
      hideAlert(modalAlert);

      if (!recoveryModal && globalThis.bootstrap) {
        recoveryModal = new globalThis.bootstrap.Modal(modalEl);
      }
      if (recoveryModal) recoveryModal.show();
    } catch (err) {
      showAlert(alertEl, err.message || "Failed to generate zero-knowledge keys.");
    } finally {
      setLoading(submitBtn, spinner, false);
    }
  });

  completeBtn.addEventListener("click", async () => {
    if (!pendingRegistrationPayload || !confirmCheckbox.checked) return;
    hideAlert(modalAlert);
    completeBtn.disabled = true;
    completeBtn.textContent = "Creating Account...";

    try {
      await apiRequest("/api/auth/register", {
        method: "POST",
        body: pendingRegistrationPayload,
      });
      pendingRegistrationPayload = null;
      recoveryBox.textContent = "";
      passwordInput.value = "";
      confirmInput.value = "";
      window.location.assign("/login?registered=1");
    } catch (err) {
      showAlert(modalAlert, err.message || "Registration failed.");
      completeBtn.disabled = false;
      completeBtn.textContent = "Complete Registration";
    }
  });
}

// ---------------------------------------------------------------------------
// Recovery Page
// ---------------------------------------------------------------------------
function initRecoveryPage() {
  const form = document.getElementById("recoveryForm");
  if (!form) return;

  const alertEl = document.getElementById("authAlert");
  const emailInput = document.getElementById("recEmail");
  const recKeyInput = document.getElementById("recKey");
  const newPassInput = document.getElementById("recNewPassword");
  const confirmPassInput = document.getElementById("recConfirmPassword");
  const submitBtn = document.getElementById("recoverySubmitBtn");
  const spinner = document.getElementById("recoverySpinner");

  bindPasswordToggle("toggleRecPassword", "recNewPassword");
  bindStrengthMeter("recNewPassword", "recStrengthFill", "recStrengthLabel");

  form.addEventListener("submit", async (evt) => {
    evt.preventDefault();
    hideAlert(alertEl);

    const email = emailInput.value.trim().toLowerCase();
    const recoveryKey = recKeyInput.value.trim();
    const newPassword = newPassInput.value;
    const confirmPassword = confirmPassInput.value;

    if (!email || !recoveryKey) {
      showAlert(alertEl, "Email and Recovery Key are required.");
      return;
    }
    if (newPassword.length < 12) {
      showAlert(alertEl, "New Master Password must be at least 12 characters.");
      return;
    }
    if (newPassword !== confirmPassword) {
      showAlert(alertEl, "New Master Passwords do not match.");
      return;
    }

    setLoading(submitBtn, spinner, true);
    try {
      const rkChallenge = await apiRequest("/api/auth/recovery/challenge", {
        method: "POST",
        body: { email },
      });

      const resetPayload = await recoverAndRewrapVault(
        email,
        recoveryKey,
        rkChallenge,
        newPassword
      );

      await apiRequest("/api/auth/recovery/reset", {
        method: "POST",
        body: resetPayload,
      });

      recKeyInput.value = "";
      newPassInput.value = "";
      confirmPassInput.value = "";
      window.location.assign("/login?recovered=1");
    } catch (err) {
      showAlert(
        alertEl,
        err.message || "Recovery failed. Verify your email and Recovery Key."
      );
    } finally {
      setLoading(submitBtn, spinner, false);
    }
  });
}

// ---------------------------------------------------------------------------
// Lock Screen Page
// ---------------------------------------------------------------------------
function initLockPage() {
  const form = document.getElementById("lockUnlockForm");
  if (!form) return;

  const alertEl = document.getElementById("authAlert");
  const emailInput = document.getElementById("lockEmail");
  const passwordInput = document.getElementById("lockPassword");
  const submitBtn = document.getElementById("lockSubmitBtn");
  const spinner = document.getElementById("lockSpinner");
  const logoutBtn = document.getElementById("lockLogoutBtn");

  bindPasswordToggle("toggleLockPassword", "lockPassword");

  form.addEventListener("submit", async (evt) => {
    evt.preventDefault();
    hideAlert(alertEl);

    const email = emailInput.value.trim().toLowerCase();
    const masterPassword = passwordInput.value;
    if (!email || !masterPassword) {
      showAlert(alertEl, "Email and Master Password are required.");
      return;
    }

    setLoading(submitBtn, spinner, true);
    try {
      const challenge = await apiRequest("/api/auth/login-challenge", {
        method: "POST",
        body: { email },
      });
      const { authKeyB64, masterEncKey } = await deriveMasterKeysFromSpec(
        masterPassword,
        challenge.kdf_algorithm,
        challenge.kdf_salt,
        challenge.kdf_params
      );
      const loginResp = await apiRequest("/api/auth/login", {
        method: "POST",
        body: { email, auth_key: authKeyB64 },
      });
      await unwrapVaultKeyWithMasterKey(
        loginResp.wrapped_vault_key_mp,
        loginResp.mp_wrap_iv,
        masterEncKey
      );
      passwordInput.value = "";
      await refreshCsrfToken();
      window.location.assign(loginResp.user.role === "admin" ? "/admin" : "/vault");
    } catch (err) {
      showAlert(alertEl, err.message || "Unlock failed.");
    } finally {
      setLoading(submitBtn, spinner, false);
    }
  });

  if (logoutBtn) {
    logoutBtn.addEventListener("click", async () => {
      try {
        await apiRequest("/api/auth/logout", { method: "POST" });
      } finally {
        window.location.assign("/login");
      }
    });
  }
}

document.addEventListener("DOMContentLoaded", () => {
  initLoginPage();
  initRegisterPage();
  initRecoveryPage();
  initLockPage();
});
