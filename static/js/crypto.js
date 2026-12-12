/**
 * PassShield Zero-Knowledge Client-Side Cryptography Module
 *
 * Completely isolated from DOM/UI logic.
 * - Primary KDF: Argon2id (argon2-browser WASM) with automatic PBKDF2-SHA256 (600,000 iterations) fallback
 * - Key Expansion: HKDF-SHA256
 * - Key Wrapping & Credential Encryption: AES-256-GCM (Web Crypto API)
 * - CSPRNG: crypto.getRandomValues
 */

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export const DEFAULT_ARGON2_PARAMS = Object.freeze({
  memoryCost: 65536, // 64 MiB in KiB
  timeCost: 3,
  parallelism: 1,
  hashLength: 32,
});

export const DEFAULT_PBKDF2_PARAMS = Object.freeze({
  iterations: 600000,
  hashLength: 32,
});

const HKDF_INFO_AUTH = textEncoder.encode("PassShield-AuthKey-v1");
const HKDF_INFO_MEK = textEncoder.encode("PassShield-MasterEncKey-v1");
const HKDF_INFO_RK_WRAP = textEncoder.encode("PassShield-RecoveryWrapKey-v1");
const HKDF_INFO_ITEM = textEncoder.encode("PassShield-VaultItem-v1");

const AAD_WRAP_MP = textEncoder.encode("PassShield-VaultKeyWrap-MP-v1");
const AAD_WRAP_RK = textEncoder.encode("PassShield-VaultKeyWrap-RK-v1");
const AAD_ITEM_PAYLOAD = textEncoder.encode("PassShield-ItemPayload-v1");

const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export class DecryptionError extends Error {
  constructor(message) {
    super(message);
    this.name = "DecryptionError";
  }
}

export function randomBytes(length) {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return bytes;
}

export function wipeBytes(buffer) {
  if (buffer instanceof Uint8Array) {
    buffer.fill(0);
  }
}

export function bytesToBase64(bytes) {
  let binary = "";
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    const slice = bytes.subarray(i, i + chunkSize);
    binary += String.fromCharCode(...slice);
  }
  return btoa(binary);
}

export function base64ToBytes(b64) {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/**
 * Encode 32 random bytes into grouped human-readable Base32 (52 chars -> 13 groups of 4).
 */
export function formatRecoveryKey(rawBytes) {
  if (!(rawBytes instanceof Uint8Array) || rawBytes.length !== 32) {
    throw new Error("Recovery Key must be 32 bytes.");
  }
  let bits = 0;
  let value = 0;
  let output = "";
  for (let i = 0; i < rawBytes.length; i++) {
    value = (value << 8) | rawBytes[i];
    bits += 8;
    while (bits >= 5) {
      output += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    output += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output.match(/.{1,4}/g).join("-");
}

/**
 * Parse a human-readable grouped Base32 Recovery Key back to 32 raw bytes.
 */
export function parseRecoveryKey(formattedKey) {
  if (typeof formattedKey !== "string") {
    throw new Error("Recovery Key must be a string.");
  }
  const cleaned = formattedKey.replace(/[\s-]+/g, "").toUpperCase();
  if (cleaned.length !== 52) {
    throw new Error("Invalid Recovery Key length.");
  }
  let bits = 0;
  let value = 0;
  const out = [];
  for (let i = 0; i < cleaned.length; i++) {
    const idx = BASE32_ALPHABET.indexOf(cleaned[i]);
    if (idx === -1) {
      throw new Error("Invalid Recovery Key characters.");
    }
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  if (out.length !== 32) {
    throw new Error("Invalid Recovery Key payload.");
  }
  return new Uint8Array(out);
}

function getArgon2Api() {
  return globalThis.argon2 || null;
}

async function deriveKeyMaterialArgon2id(masterPassword, saltBytes, params) {
  const argon2Api = getArgon2Api();
  if (!argon2Api || typeof argon2Api.hash !== "function") {
    throw new Error("Argon2id WebAssembly module is unavailable.");
  }
  const result = await argon2Api.hash({
    pass: masterPassword,
    salt: saltBytes,
    time: params.timeCost,
    mem: params.memoryCost,
    parallelism: params.parallelism,
    hashLen: params.hashLength,
    type: argon2Api.ArgonType.Argon2id,
  });
  return new Uint8Array(result.hash);
}

async function deriveKeyMaterialPbkdf2(masterPassword, saltBytes, params) {
  const baseKey = await crypto.subtle.importKey(
    "raw",
    textEncoder.encode(masterPassword),
    "PBKDF2",
    false,
    ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits(
    {
      name: "PBKDF2",
      hash: "SHA-256",
      salt: saltBytes,
      iterations: params.iterations,
    },
    baseKey,
    params.hashLength * 8
  );
  return new Uint8Array(bits);
}

async function expandMasterKeys(keyMaterial, kdfSaltBytes) {
  const hkdfKey = await crypto.subtle.importKey(
    "raw",
    keyMaterial,
    "HKDF",
    false,
    ["deriveBits", "deriveKey"]
  );

  const authBits = await crypto.subtle.deriveBits(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: kdfSaltBytes,
      info: HKDF_INFO_AUTH,
    },
    hkdfKey,
    256
  );

  const masterEncKey = await crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: kdfSaltBytes,
      info: HKDF_INFO_MEK,
    },
    hkdfKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );

  const authBytes = new Uint8Array(authBits);
  const authKeyB64 = bytesToBase64(authBytes);
  wipeBytes(authBytes);

  return { authKeyB64, masterEncKey };
}

/**
 * Derive Auth Key & Master Encryption Key using Argon2id, or fallback to PBKDF2-SHA256.
 */
export async function deriveMasterKeysWithFallback(masterPassword) {
  const kdfSalt = randomBytes(16);
  let kdfAlgorithm = "argon2id";
  let kdfParams = { ...DEFAULT_ARGON2_PARAMS };
  let keyMaterial;

  try {
    keyMaterial = await deriveKeyMaterialArgon2id(masterPassword, kdfSalt, kdfParams);
  } catch (_argonErr) {
    kdfAlgorithm = "pbkdf2-sha256";
    kdfParams = { ...DEFAULT_PBKDF2_PARAMS };
    keyMaterial = await deriveKeyMaterialPbkdf2(masterPassword, kdfSalt, kdfParams);
  }

  try {
    const { authKeyB64, masterEncKey } = await expandMasterKeys(keyMaterial, kdfSalt);
    return {
      authKeyB64,
      masterEncKey,
      kdfAlgorithm,
      kdfSaltB64: bytesToBase64(kdfSalt),
      kdfParams,
    };
  } finally {
    wipeBytes(keyMaterial);
  }
}

/**
 * Derive Auth Key & Master Encryption Key using server-supplied KDF specification.
 */
export async function deriveMasterKeysFromSpec(masterPassword, kdfAlgorithm, kdfSaltB64, kdfParams) {
  const kdfSalt = base64ToBytes(kdfSaltB64);
  let keyMaterial;

  if (kdfAlgorithm === "argon2id") {
    keyMaterial = await deriveKeyMaterialArgon2id(masterPassword, kdfSalt, kdfParams);
  } else if (kdfAlgorithm === "pbkdf2-sha256") {
    keyMaterial = await deriveKeyMaterialPbkdf2(masterPassword, kdfSalt, kdfParams);
  } else {
    throw new Error(`Unsupported KDF algorithm: ${kdfAlgorithm}`);
  }

  try {
    return await expandMasterKeys(keyMaterial, kdfSalt);
  } finally {
    wipeBytes(keyMaterial);
  }
}

async function deriveRecoveryWrappingKey(recoveryKeyBytes, rkSaltBytes) {
  const hkdfKey = await crypto.subtle.importKey(
    "raw",
    recoveryKeyBytes,
    "HKDF",
    false,
    ["deriveKey"]
  );
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: rkSaltBytes,
      info: HKDF_INFO_RK_WRAP,
    },
    hkdfKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

async function wrapVaultKeyRaw(vaultKeyRaw, wrappingAesKey, ivBytes, aad) {
  const encrypted = await crypto.subtle.encrypt(
    {
      name: "AES-GCM",
      iv: ivBytes,
      additionalData: aad,
      tagLength: 128,
    },
    wrappingAesKey,
    vaultKeyRaw
  );
  return bytesToBase64(new Uint8Array(encrypted));
}

async function unwrapVaultKeyRaw(wrappedB64, ivB64, wrappingAesKey, aad) {
  const ciphertext = base64ToBytes(wrappedB64);
  const iv = base64ToBytes(ivB64);
  try {
    const rawBuf = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv,
        additionalData: aad,
        tagLength: 128,
      },
      wrappingAesKey,
      ciphertext
    );
    return new Uint8Array(rawBuf);
  } catch (_err) {
    throw new DecryptionError("Failed to unwrap Vault Key: invalid credentials or corrupted key data.");
  }
}

/**
 * Import raw 256-bit Vault Key as a non-extractable HKDF CryptoKey for runtime memory use.
 */
export async function importVaultHkdfKey(vaultKeyRaw) {
  return crypto.subtle.importKey(
    "raw",
    vaultKeyRaw,
    "HKDF",
    false,
    ["deriveKey"]
  );
}

/**
 * Prepare complete Zero-Knowledge registration payload + one-time Recovery Key.
 */
export async function prepareRegistration(email, masterPassword) {
  const { authKeyB64, masterEncKey, kdfAlgorithm, kdfSaltB64, kdfParams } =
    await deriveMasterKeysWithFallback(masterPassword);

  const vaultKeyRaw = randomBytes(32);
  const recoveryKeyRaw = randomBytes(32);
  const mpWrapIv = randomBytes(12);
  const rkSalt = randomBytes(16);
  const rkWrapIv = randomBytes(12);

  try {
    const recoveryKeyFormatted = formatRecoveryKey(recoveryKeyRaw);
    const wrappedVaultKeyMp = await wrapVaultKeyRaw(
      vaultKeyRaw,
      masterEncKey,
      mpWrapIv,
      AAD_WRAP_MP
    );

    const rkWrapKey = await deriveRecoveryWrappingKey(recoveryKeyRaw, rkSalt);
    const wrappedVaultKeyRk = await wrapVaultKeyRaw(
      vaultKeyRaw,
      rkWrapKey,
      rkWrapIv,
      AAD_WRAP_RK
    );

    return {
      payload: {
        email: email.trim().toLowerCase(),
        auth_key: authKeyB64,
        kdf_algorithm: kdfAlgorithm,
        kdf_salt: kdfSaltB64,
        kdf_params: kdfParams,
        wrapped_vault_key_mp: wrappedVaultKeyMp,
        mp_wrap_iv: bytesToBase64(mpWrapIv),
        wrapped_vault_key_rk: wrappedVaultKeyRk,
        rk_salt: bytesToBase64(rkSalt),
        rk_wrap_iv: bytesToBase64(rkWrapIv),
      },
      recoveryKey: recoveryKeyFormatted,
    };
  } finally {
    wipeBytes(vaultKeyRaw);
    wipeBytes(recoveryKeyRaw);
  }
}

/**
 * Unwrap Vault Key with Master Encryption Key and return non-extractable runtime Vault HKDF key.
 */
export async function unwrapVaultKeyWithMasterKey(wrappedVaultKeyMpB64, mpWrapIvB64, masterEncKey) {
  const vaultKeyRaw = await unwrapVaultKeyRaw(
    wrappedVaultKeyMpB64,
    mpWrapIvB64,
    masterEncKey,
    AAD_WRAP_MP
  );
  try {
    return await importVaultHkdfKey(vaultKeyRaw);
  } finally {
    wipeBytes(vaultKeyRaw);
  }
}

/**
 * Unwrap Vault Key via Recovery Key, derive new Master Password keys, and re-wrap Vault Key.
 */
export async function recoverAndRewrapVault(
  email,
  recoveryKeyFormatted,
  rkChallenge,
  newMasterPassword
) {
  const recoveryKeyRaw = parseRecoveryKey(recoveryKeyFormatted);
  const rkSaltBytes = base64ToBytes(rkChallenge.rk_salt);
  let vaultKeyRaw = null;

  try {
    const rkWrapKey = await deriveRecoveryWrappingKey(recoveryKeyRaw, rkSaltBytes);
    vaultKeyRaw = await unwrapVaultKeyRaw(
      rkChallenge.wrapped_vault_key_rk,
      rkChallenge.rk_wrap_iv,
      rkWrapKey,
      AAD_WRAP_RK
    );

    const { authKeyB64, masterEncKey, kdfAlgorithm, kdfSaltB64, kdfParams } =
      await deriveMasterKeysWithFallback(newMasterPassword);

    const newMpWrapIv = randomBytes(12);
    const newWrappedVaultKeyMp = await wrapVaultKeyRaw(
      vaultKeyRaw,
      masterEncKey,
      newMpWrapIv,
      AAD_WRAP_MP
    );

    return {
      email: email.trim().toLowerCase(),
      auth_key: authKeyB64,
      kdf_algorithm: kdfAlgorithm,
      kdf_salt: kdfSaltB64,
      kdf_params: kdfParams,
      wrapped_vault_key_mp: newWrappedVaultKeyMp,
      mp_wrap_iv: bytesToBase64(newMpWrapIv),
    };
  } finally {
    wipeBytes(recoveryKeyRaw);
    wipeBytes(vaultKeyRaw);
  }
}

async function deriveItemAesKey(vaultHkdfKey, itemSaltBytes) {
  return crypto.subtle.deriveKey(
    {
      name: "HKDF",
      hash: "SHA-256",
      salt: itemSaltBytes,
      info: HKDF_INFO_ITEM,
    },
    vaultHkdfKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

/**
 * Encrypt a single credential bundle with a unique 16-byte salt and unique 96-bit IV.
 */
export async function encryptVaultItem(vaultHkdfKey, credentialObj) {
  const payload = {
    title: String(credentialObj.title ?? ""),
    username: String(credentialObj.username ?? ""),
    password: String(credentialObj.password ?? ""),
    url: String(credentialObj.url ?? ""),
    notes: String(credentialObj.notes ?? ""),
    category: String(credentialObj.category ?? ""),
  };

  const plaintextBytes = textEncoder.encode(JSON.stringify(payload));
  const itemSalt = randomBytes(16);
  const iv = randomBytes(12);

  try {
    const itemKey = await deriveItemAesKey(vaultHkdfKey, itemSalt);
    const cipherBuf = await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv,
        additionalData: AAD_ITEM_PAYLOAD,
        tagLength: 128,
      },
      itemKey,
      plaintextBytes
    );

    return {
      ciphertext: bytesToBase64(new Uint8Array(cipherBuf)),
      salt: bytesToBase64(itemSalt),
      iv: bytesToBase64(iv),
      format_version: 1,
    };
  } finally {
    wipeBytes(plaintextBytes);
  }
}

/**
 * Decrypt a single credential bundle, strictly enforcing GCM auth tag verification.
 * Rejects completely on tamper/corruption with zero partial data returned.
 */
export async function decryptVaultItem(vaultHkdfKey, encryptedRecord) {
  if (!encryptedRecord || Number(encryptedRecord.format_version) !== 1) {
    throw new DecryptionError("Unsupported or invalid encrypted item format.");
  }

  const ciphertextBytes = base64ToBytes(encryptedRecord.ciphertext);
  const itemSalt = base64ToBytes(encryptedRecord.salt);
  const iv = base64ToBytes(encryptedRecord.iv);

  let plaintextBuf;
  try {
    const itemKey = await deriveItemAesKey(vaultHkdfKey, itemSalt);
    plaintextBuf = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv,
        additionalData: AAD_ITEM_PAYLOAD,
        tagLength: 128,
      },
      itemKey,
      ciphertextBytes
    );
  } catch (_err) {
    throw new DecryptionError(
      "Integrity verification failed: this credential may be tampered or corrupted."
    );
  }

  const plaintextBytes = new Uint8Array(plaintextBuf);
  try {
    const decoded = JSON.parse(textDecoder.decode(plaintextBytes));
    if (!decoded || typeof decoded !== "object") {
      throw new DecryptionError("Corrupted credential payload.");
    }
    return {
      title: String(decoded.title ?? ""),
      username: String(decoded.username ?? ""),
      password: String(decoded.password ?? ""),
      url: String(decoded.url ?? ""),
      notes: String(decoded.notes ?? ""),
      category: String(decoded.category ?? ""),
    };
  } catch (err) {
    if (err instanceof DecryptionError) {
      throw err;
    }
    throw new DecryptionError("Failed to parse decrypted credential payload.");
  } finally {
    wipeBytes(plaintextBytes);
  }
}

/**
 * Unbiased CSPRNG random integer in [0, maxExclusive).
 */
function secureRandomInt(maxExclusive) {
  if (maxExclusive <= 0 || maxExclusive > 0xffffffff) {
    throw new RangeError("Invalid range for secureRandomInt.");
  }
  const limit = Math.floor(0x100000000 / maxExclusive) * maxExclusive;
  const buf = new Uint32Array(1);
  while (true) {
    crypto.getRandomValues(buf);
    if (buf[0] < limit) {
      return buf[0] % maxExclusive;
    }
  }
}

/**
 * Generate a strong password using CSPRNG with guaranteed inclusion of every selected class.
 */
export function generateStrongPassword({
  length = 16,
  uppercase = true,
  lowercase = true,
  digits = true,
  symbols = true,
} = {}) {
  const clampedLength = Math.max(8, Math.min(64, Number(length) || 16));
  const sets = [];
  if (uppercase) sets.push("ABCDEFGHIJKLMNOPQRSTUVWXYZ");
  if (lowercase) sets.push("abcdefghijklmnopqrstuvwxyz");
  if (digits) sets.push("0123456789");
  if (symbols) sets.push("!@#$%^&*()-_=+[]{}|;:,.<>?");

  if (sets.length === 0) {
    throw new Error("Select at least one character type.");
  }
  if (clampedLength < sets.length) {
    throw new Error(`Password length must be at least ${sets.length}.`);
  }

  const allChars = sets.join("");
  const chars = [];

  // Guarantee at least one character from each selected class
  for (const set of sets) {
    chars.push(set[secureRandomInt(set.length)]);
  }

  for (let i = chars.length; i < clampedLength; i++) {
    chars.push(allChars[secureRandomInt(allChars.length)]);
  }

  // Fisher-Yates shuffle using CSPRNG
  for (let i = chars.length - 1; i > 0; i--) {
    const j = secureRandomInt(i + 1);
    const tmp = chars[i];
    chars[i] = chars[j];
    chars[j] = tmp;
  }

  return chars.join("");
}

/**
 * Evaluate password strength (0-4) for live UI feedback.
 */
export function evaluatePasswordStrength(password) {
  if (!password) {
    return { score: 0, label: "Empty", colorClass: "bg-secondary", percent: 0 };
  }
  let score = 0;
  if (password.length >= 8) score += 1;
  if (password.length >= 12) score += 1;
  if (/[a-z]/.test(password) && /[A-Z]/.test(password)) score += 1;
  if (/\d/.test(password) && /[^A-Za-z0-9]/.test(password)) score += 1;
  if (password.length >= 16 && score >= 3) score = 4;

  const levels = [
    { label: "Very Weak", colorClass: "bg-danger", percent: 20 },
    { label: "Weak", colorClass: "bg-danger", percent: 35 },
    { label: "Fair", colorClass: "bg-warning", percent: 55 },
    { label: "Strong", colorClass: "bg-info", percent: 80 },
    { label: "Very Strong", colorClass: "bg-success", percent: 100 },
  ];
  return { score, ...levels[score] };
}
