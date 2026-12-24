/**
 * Hackbit Sync E2EE (браузер и Obsidian).
 * Сервер хранит только обёртки ключей и шифртекст.
 *
 * Учётная запись: пароль уходит на сервер и там хэшируется.
 * Ключевая фраза не уходит на сервер. Из неё через PBKDF2 получается
 * ключ, которым зашифрован личный ключ ECDH P-256.
 * У каждой папки свой AES-256 ключ. Он заворачивается каждому участнику
 * через эфемерный ECDH + HKDF + AES-GCM.
 * Имя папки, путь и текст заметки шифруются ключом папки (AES-GCM).
 */
(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  root.VaultCrypto = api;
})(typeof globalThis !== "undefined" ? globalThis : this, function () {
  const ITERATIONS = 210000;
  const CURVE = { name: "ECDH", namedCurve: "P-256" };
  const INFO = new TextEncoder().encode("vaultsync/folder-key/v1");

  function bytesToB64(bytes) {
    const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    if (typeof Buffer !== "undefined") return Buffer.from(u8).toString("base64");
    let s = "";
    for (let i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]);
    return btoa(s);
  }

  function b64ToBytes(b64) {
    if (typeof b64 !== "string" || !b64) throw new Error("Пустой шифртекст");
    if (typeof Buffer !== "undefined") return new Uint8Array(Buffer.from(b64, "base64"));
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }

  function concat(a, b) {
    const out = new Uint8Array(a.length + b.length);
    out.set(a, 0);
    out.set(b, a.length);
    return out;
  }

  function publicJwk(jwk) {
    return { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y };
  }

  async function deriveAes(passphrase, salt, iterations) {
    if (!Number.isInteger(iterations) || iterations < 100000 || iterations > 1000000) {
      throw new Error("Некорректные параметры KDF");
    }
    const base = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(passphrase),
      "PBKDF2",
      false,
      ["deriveKey"]
    );
    return crypto.subtle.deriveKey(
      { name: "PBKDF2", salt, iterations, hash: "SHA-256" },
      base,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
  }

  async function createIdentity(passphrase) {
    if (!passphrase || passphrase.length < 8) {
      throw new Error("Ключевая фраза должна быть не короче 8 символов");
    }
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const pair = await crypto.subtle.generateKey(CURVE, true, ["deriveBits"]);
    const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey));
    const wrapping = await deriveAes(passphrase, salt, ITERATIONS);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, wrapping, pkcs8));
    const exported = await crypto.subtle.exportKey("jwk", pair.publicKey);
    return {
      kdfSalt: bytesToB64(salt),
      kdfIterations: ITERATIONS,
      publicKeyJwk: publicJwk(exported),
      wrappedPrivateKey: bytesToB64(concat(iv, ct)),
      privateKey: pair.privateKey,
    };
  }

  async function unlockIdentity(passphrase, material) {
    const salt = b64ToBytes(material.kdfSalt);
    const blob = b64ToBytes(material.wrappedPrivateKey);
    if (blob.length < 13) throw new Error("Повреждённый ключ");
    const iv = blob.slice(0, 12);
    const ct = blob.slice(12);
    const wrapping = await deriveAes(passphrase, salt, Number(material.kdfIterations));
    let pkcs8;
    try {
      pkcs8 = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, wrapping, ct);
    } catch {
      throw new Error("Неверная ключевая фраза");
    }
    const privateKey = await crypto.subtle.importKey("pkcs8", pkcs8, CURVE, true, ["deriveBits"]);
    return { privateKey, publicKeyJwk: material.publicKeyJwk };
  }

  async function rewrapIdentity(privateKey, passphrase) {
    if (!passphrase || passphrase.length < 8) {
      throw new Error("Ключевая фраза должна быть не короче 8 символов");
    }
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", privateKey));
    const wrapping = await deriveAes(passphrase, salt, ITERATIONS);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, wrapping, pkcs8));
    return {
      kdfSalt: bytesToB64(salt),
      kdfIterations: ITERATIONS,
      wrappedPrivateKey: bytesToB64(concat(iv, ct)),
    };
  }

  async function generateFolderKey() {
    const raw = crypto.getRandomValues(new Uint8Array(32));
    const key = await importFolderKey(raw);
    return { key, raw };
  }

  async function importFolderKey(raw) {
    const bytes = raw instanceof Uint8Array ? raw : new Uint8Array(raw);
    if (bytes.length !== 32) throw new Error("Ключ папки должен быть 32 байта");
    return crypto.subtle.importKey("raw", bytes, "AES-GCM", true, ["encrypt", "decrypt"]);
  }

  async function exportRaw(key) {
    return new Uint8Array(await crypto.subtle.exportKey("raw", key));
  }

async function hkdfAes(privateKey, publicJwkValue, usages) {
  const clean = {
    kty: publicJwkValue.kty,
    crv: publicJwkValue.crv,
    x: publicJwkValue.x,
    y: publicJwkValue.y,
  };
  const pub = await crypto.subtle.importKey("jwk", clean, CURVE, false, []);
    const shared = await crypto.subtle.deriveBits({ name: "ECDH", public: pub }, privateKey, 256);
    const base = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
    return crypto.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(), info: INFO },
      base,
      { name: "AES-GCM", length: 256 },
      false,
      usages
    );
  }

  async function wrapFolderKey(folderKeyRaw, recipientPublicJwk) {
    const eph = await crypto.subtle.generateKey(CURVE, true, ["deriveBits"]);
    const aes = await hkdfAes(eph.privateKey, recipientPublicJwk, ["encrypt"]);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(
      await crypto.subtle.encrypt({ name: "AES-GCM", iv }, aes, folderKeyRaw)
    );
    const exported = await crypto.subtle.exportKey("jwk", eph.publicKey);
    return {
      ephemeralPublicJwk: publicJwk(exported),
      iv: bytesToB64(iv),
      ciphertext: bytesToB64(ct),
    };
  }

  async function unwrapFolderKey(wrap, privateKey) {
    const aes = await hkdfAes(privateKey, wrap.ephemeralPublicJwk, ["decrypt"]);
    let raw;
    try {
      raw = new Uint8Array(
        await crypto.subtle.decrypt(
          { name: "AES-GCM", iv: b64ToBytes(wrap.iv) },
          aes,
          b64ToBytes(wrap.ciphertext)
        )
      );
    } catch {
      throw new Error("Не удалось открыть ключ папки");
    }
    return importFolderKey(raw);
  }

  async function encryptBytes(key, bytes) {
    const data = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, data));
    return { iv: bytesToB64(iv), ciphertext: bytesToB64(ct) };
  }

  async function decryptBytes(key, packed) {
    try {
      return new Uint8Array(
        await crypto.subtle.decrypt(
          { name: "AES-GCM", iv: b64ToBytes(packed.iv) },
          key,
          b64ToBytes(packed.ciphertext)
        )
      );
    } catch {
      throw new Error("Не удалось расшифровать данные");
    }
  }

  async function encryptUtf8(key, text) {
    return encryptBytes(key, new TextEncoder().encode(text));
  }

  async function decryptUtf8(key, packed) {
    return new TextDecoder().decode(await decryptBytes(key, packed));
  }

  async function sha256Bytes(bytes) {
    const data = typeof bytes === "string" ? new TextEncoder().encode(bytes) : bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    const digest = await crypto.subtle.digest("SHA-256", data);
    return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
  }

  async function sha256Hex(text) {
    return sha256Bytes(text);
  }

  function randomId() {
    return crypto.randomUUID();
  }

  return {
    ITERATIONS,
    createIdentity,
    unlockIdentity,
    rewrapIdentity,
    generateFolderKey,
    importFolderKey,
    exportRaw,
    wrapFolderKey,
    unwrapFolderKey,
    encryptBytes,
    decryptBytes,
    encryptUtf8,
    decryptUtf8,
    sha256Bytes,
    sha256Hex,
    randomId,
  };
});
