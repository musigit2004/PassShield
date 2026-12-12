/**
 * Automated Node.js WebCrypto verification suite for static/js/crypto.js.
 * Run with: node tests/test_crypto.mjs
 */

import assert from "node:assert/strict";
import {
  DecryptionError,
  decryptVaultItem,
  deriveMasterKeysFromSpec,
  encryptVaultItem,
  evaluatePasswordStrength,
  formatRecoveryKey,
  generateStrongPassword,
  parseRecoveryKey,
  prepareRegistration,
  randomBytes,
  recoverAndRewrapVault,
  unwrapVaultKeyWithMasterKey,
} from "../static/js/crypto.js";

async function runTests() {
  console.log("Running PassShield client-side crypto verification tests...");

  // 1. Recovery key formatting & parsing roundtrip
  const rawRk = randomBytes(32);
  const formattedRk = formatRecoveryKey(rawRk);
  const parsedRk = parseRecoveryKey(formattedRk);
  assert.deepEqual(parsedRk, rawRk, "Recovery key format/parse round-trip failed");
  console.log("  [PASS] Recovery Key 256-bit format/parse roundtrip");

  // 2. Registration + Login unwrap (PBKDF2 fallback in Node)
  const masterPw = "CorrectHorse!BatteryStaple#2026";
  const reg = await prepareRegistration("student@uni.edu", masterPw);
  assert.equal(reg.payload.kdf_algorithm, "pbkdf2-sha256");
  assert.equal(reg.payload.kdf_params.iterations, 600000);

  const loginKeys = await deriveMasterKeysFromSpec(
    masterPw,
    reg.payload.kdf_algorithm,
    reg.payload.kdf_salt,
    reg.payload.kdf_params
  );
  assert.equal(loginKeys.authKeyB64, reg.payload.auth_key);

  const vaultKey = await unwrapVaultKeyWithMasterKey(
    reg.payload.wrapped_vault_key_mp,
    reg.payload.mp_wrap_iv,
    loginKeys.masterEncKey
  );
  console.log("  [PASS] Zero-Knowledge registration + login unwrap");

  // 3. Per-item AES-256-GCM encryption/decryption + unique IV/salt per edit
  const itemInput = {
    title: "University Portal",
    username: "s12345@uni.edu",
    password: "P@ssw0rd!Portal#99",
    url: "https://portal.uni.edu",
    notes: "Fall semester login",
    category: "Academic",
  };
  const enc1 = await encryptVaultItem(vaultKey, itemInput);
  const enc2 = await encryptVaultItem(vaultKey, itemInput);
  assert.notEqual(enc1.iv, enc2.iv, "Each encryption must use a unique IV");
  assert.notEqual(enc1.salt, enc2.salt, "Each encryption must use a unique salt");
  assert.notEqual(enc1.ciphertext, enc2.ciphertext, "Ciphertexts must differ per encryption");
  assert.equal(enc1.format_version, 1);

  const dec1 = await decryptVaultItem(vaultKey, enc1);
  assert.deepEqual(dec1, itemInput);
  console.log("  [PASS] AES-256-GCM per-item encryption/decryption & unique IV/salt");

  // 4. GCM Tamper Detection (rejects completely with zero partial data)
  const tamperedCipher = {
    ...enc1,
    ciphertext: (enc1.ciphertext[0] === "A" ? "B" : "A") + enc1.ciphertext.slice(1),
  };
  await assert.rejects(
    () => decryptVaultItem(vaultKey, tamperedCipher),
    (err) => err instanceof DecryptionError
  );
  const tamperedIv = {
    ...enc1,
    iv: (enc1.iv[0] === "A" ? "B" : "A") + enc1.iv.slice(1),
  };
  await assert.rejects(
    () => decryptVaultItem(vaultKey, tamperedIv),
    (err) => err instanceof DecryptionError
  );
  console.log("  [PASS] AES-256-GCM tamper/corruption rejection");

  // 5. Recovery Key vault re-wrapping preserves stored credentials
  const newMasterPw = "NewMaster!Password#2026Ultra";
  const rewrap = await recoverAndRewrapVault(
    "student@uni.edu",
    reg.recoveryKey,
    {
      rk_salt: reg.payload.rk_salt,
      rk_wrap_iv: reg.payload.rk_wrap_iv,
      wrapped_vault_key_rk: reg.payload.wrapped_vault_key_rk,
    },
    newMasterPw
  );
  const newKeys = await deriveMasterKeysFromSpec(
    newMasterPw,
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
  assert.deepEqual(decAfterRecovery, itemInput);
  console.log("  [PASS] Recovery Key vault re-wrapping preserves encrypted items");

  // 6. CSPRNG Password Generator & Strength Evaluator
  for (let i = 0; i < 20; i++) {
    const pw = generateStrongPassword({
      length: 16,
      uppercase: true,
      lowercase: true,
      digits: true,
      symbols: true,
    });
    assert.equal(pw.length, 16);
    assert.match(pw, /[A-Z]/);
    assert.match(pw, /[a-z]/);
    assert.match(pw, /[0-9]/);
    assert.match(pw, /[^A-Za-z0-9]/);
  }
  assert.equal(evaluatePasswordStrength("").score, 0);
  assert.equal(evaluatePasswordStrength("Ab1!Ab1!Ab1!Ab1!").score, 4);
  console.log("  [PASS] CSPRNG password generator guarantees & strength meter");

  console.log("ALL CLIENT-SIDE CRYPTO TESTS PASSED.");
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
