/**
 * Browser crypto verification runner for tests/crypto_test.html (CSP-clean external module).
 */

import {
  DecryptionError,
  decryptVaultItem,
  deriveMasterKeysFromSpec,
  encryptVaultItem,
  generateStrongPassword,
  prepareRegistration,
  recoverAndRewrapVault,
  unwrapVaultKeyWithMasterKey,
} from "../static/js/crypto.js";

function appendResult(listEl, name, passed, detail = "") {
  const li = document.createElement("li");
  li.className = `list-group-item d-flex justify-content-between align-items-center ${
    passed ? "list-group-item-success" : "list-group-item-danger"
  }`;
  const label = document.createElement("span");
  label.textContent = detail ? `${name} — ${detail}` : name;
  const badge = document.createElement("span");
  badge.className = `badge ${passed ? "bg-success" : "bg-danger"}`;
  badge.textContent = passed ? "PASS" : "FAIL";
  li.append(label, badge);
  listEl.append(li);
}

async function runBrowserSuite() {
  const listEl = document.getElementById("cryptoTestResults");
  listEl.replaceChildren();

  try {
    const pw = "CorrectHorse!BatteryStaple#2026";
    const reg = await prepareRegistration("student@uni.edu", pw);
    appendResult(
      listEl,
      "Registration key derivation (Argon2id WASM or PBKDF2 fallback)",
      Boolean(reg.payload.auth_key && reg.recoveryKey),
      `KDF used: ${reg.payload.kdf_algorithm}`
    );

    const keys = await deriveMasterKeysFromSpec(
      pw,
      reg.payload.kdf_algorithm,
      reg.payload.kdf_salt,
      reg.payload.kdf_params
    );
    const vaultKey = await unwrapVaultKeyWithMasterKey(
      reg.payload.wrapped_vault_key_mp,
      reg.payload.mp_wrap_iv,
      keys.masterEncKey
    );

    const sample = {
      title: "LMS",
      username: "alice@uni.edu",
      password: generateStrongPassword({ length: 20 }),
      url: "https://lms.uni.edu",
      notes: "test",
      category: "Academic",
    };

    const enc1 = await encryptVaultItem(vaultKey, sample);
    const enc2 = await encryptVaultItem(vaultKey, sample);
    appendResult(
      listEl,
      "Unique IV and salt per encryption",
      enc1.iv !== enc2.iv && enc1.salt !== enc2.salt
    );

    const dec1 = await decryptVaultItem(vaultKey, enc1);
    appendResult(
      listEl,
      "AES-256-GCM encryption/decryption round-trip",
      dec1.title === sample.title && dec1.password === sample.password
    );

    const tampered = {
      ...enc1,
      ciphertext: (enc1.ciphertext[0] === "A" ? "B" : "A") + enc1.ciphertext.slice(1),
    };
    let rejected = false;
    try {
      await decryptVaultItem(vaultKey, tampered);
    } catch (err) {
      rejected = err instanceof DecryptionError;
    }
    appendResult(listEl, "AES-256-GCM tamper detection", rejected);

    const newPw = "UpdatedMaster!Password#2026";
    const rewrap = await recoverAndRewrapVault(
      "student@uni.edu",
      reg.recoveryKey,
      {
        rk_salt: reg.payload.rk_salt,
        rk_wrap_iv: reg.payload.rk_wrap_iv,
        wrapped_vault_key_rk: reg.payload.wrapped_vault_key_rk,
      },
      newPw
    );
    const newKeys = await deriveMasterKeysFromSpec(
      newPw,
      rewrap.kdf_algorithm,
      rewrap.kdf_salt,
      rewrap.kdf_params
    );
    const recoveredVaultKey = await unwrapVaultKeyWithMasterKey(
      rewrap.wrapped_vault_key_mp,
      rewrap.mp_wrap_iv,
      newKeys.masterEncKey
    );
    const decAfterRecovery = await decryptVaultItem(recoveredVaultKey, enc1);
    appendResult(
      listEl,
      "Recovery Key vault re-wrapping preserves credentials",
      decAfterRecovery.password === sample.password
    );
  } catch (err) {
    appendResult(listEl, "Unhandled error", false, err.message);
  }
}

document.addEventListener("DOMContentLoaded", () => {
  document.getElementById("runBrowserCryptoTestsBtn").addEventListener("click", runBrowserSuite);
});
