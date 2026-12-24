var __getOwnPropNames = Object.getOwnPropertyNames;
var __commonJS = (cb, mod) => function __require() {
  try {
    return mod || (0, cb[__getOwnPropNames(cb)[0]])((mod = { exports: {} }).exports, mod), mod.exports;
  } catch (e) {
    throw mod = 0, e;
  }
};

// crypto.js
var require_crypto = __commonJS({
  "crypto.js"(exports2, module2) {
    (function(root, factory) {
      const api2 = factory();
      if (typeof module2 === "object" && module2.exports) module2.exports = api2;
      root.VaultCrypto = api2;
    })(typeof globalThis !== "undefined" ? globalThis : exports2, function() {
      const ITERATIONS = 21e4;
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
        if (typeof b64 !== "string" || !b64) throw new Error("\u041F\u0443\u0441\u0442\u043E\u0439 \u0448\u0438\u0444\u0440\u0442\u0435\u043A\u0441\u0442");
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
        if (!Number.isInteger(iterations) || iterations < 1e5 || iterations > 1e6) {
          throw new Error("\u041D\u0435\u043A\u043E\u0440\u0440\u0435\u043A\u0442\u043D\u044B\u0435 \u043F\u0430\u0440\u0430\u043C\u0435\u0442\u0440\u044B KDF");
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
          throw new Error("\u041A\u043B\u044E\u0447\u0435\u0432\u0430\u044F \u0444\u0440\u0430\u0437\u0430 \u0434\u043E\u043B\u0436\u043D\u0430 \u0431\u044B\u0442\u044C \u043D\u0435 \u043A\u043E\u0440\u043E\u0447\u0435 8 \u0441\u0438\u043C\u0432\u043E\u043B\u043E\u0432");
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
          privateKey: pair.privateKey
        };
      }
      async function unlockIdentity(passphrase, material) {
        const salt = b64ToBytes(material.kdfSalt);
        const blob = b64ToBytes(material.wrappedPrivateKey);
        if (blob.length < 13) throw new Error("\u041F\u043E\u0432\u0440\u0435\u0436\u0434\u0451\u043D\u043D\u044B\u0439 \u043A\u043B\u044E\u0447");
        const iv = blob.slice(0, 12);
        const ct = blob.slice(12);
        const wrapping = await deriveAes(passphrase, salt, Number(material.kdfIterations));
        let pkcs8;
        try {
          pkcs8 = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, wrapping, ct);
        } catch {
          throw new Error("\u041D\u0435\u0432\u0435\u0440\u043D\u0430\u044F \u043A\u043B\u044E\u0447\u0435\u0432\u0430\u044F \u0444\u0440\u0430\u0437\u0430");
        }
        const privateKey = await crypto.subtle.importKey("pkcs8", pkcs8, CURVE, true, ["deriveBits"]);
        return { privateKey, publicKeyJwk: material.publicKeyJwk };
      }
      async function rewrapIdentity(privateKey, passphrase) {
        if (!passphrase || passphrase.length < 8) {
          throw new Error("\u041A\u043B\u044E\u0447\u0435\u0432\u0430\u044F \u0444\u0440\u0430\u0437\u0430 \u0434\u043E\u043B\u0436\u043D\u0430 \u0431\u044B\u0442\u044C \u043D\u0435 \u043A\u043E\u0440\u043E\u0447\u0435 8 \u0441\u0438\u043C\u0432\u043E\u043B\u043E\u0432");
        }
        const salt = crypto.getRandomValues(new Uint8Array(16));
        const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", privateKey));
        const wrapping = await deriveAes(passphrase, salt, ITERATIONS);
        const iv = crypto.getRandomValues(new Uint8Array(12));
        const ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv }, wrapping, pkcs8));
        return {
          kdfSalt: bytesToB64(salt),
          kdfIterations: ITERATIONS,
          wrappedPrivateKey: bytesToB64(concat(iv, ct))
        };
      }
      async function generateFolderKey() {
        const raw = crypto.getRandomValues(new Uint8Array(32));
        const key = await importFolderKey(raw);
        return { key, raw };
      }
      async function importFolderKey(raw) {
        const bytes = raw instanceof Uint8Array ? raw : new Uint8Array(raw);
        if (bytes.length !== 32) throw new Error("\u041A\u043B\u044E\u0447 \u043F\u0430\u043F\u043A\u0438 \u0434\u043E\u043B\u0436\u0435\u043D \u0431\u044B\u0442\u044C 32 \u0431\u0430\u0439\u0442\u0430");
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
          y: publicJwkValue.y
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
          ciphertext: bytesToB64(ct)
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
          throw new Error("\u041D\u0435 \u0443\u0434\u0430\u043B\u043E\u0441\u044C \u043E\u0442\u043A\u0440\u044B\u0442\u044C \u043A\u043B\u044E\u0447 \u043F\u0430\u043F\u043A\u0438");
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
          throw new Error("\u041D\u0435 \u0443\u0434\u0430\u043B\u043E\u0441\u044C \u0440\u0430\u0441\u0448\u0438\u0444\u0440\u043E\u0432\u0430\u0442\u044C \u0434\u0430\u043D\u043D\u044B\u0435");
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
        randomId
      };
    });
  }
});

// sharing.js
var require_sharing = __commonJS({
  "sharing.js"(exports2, module2) {
    (function(root, factory) {
      if (typeof module2 === "object" && module2.exports) module2.exports = factory(require_crypto());
      else root.VaultSharing = factory(root.VaultCrypto);
    })(globalThis, function(VaultCrypto2) {
      async function openPath(folderKey, packed) {
        let key = folderKey;
        if (packed.keyIv && packed.keyCipher) {
          const raw = await VaultCrypto2.decryptBytes(folderKey, { iv: packed.keyIv, ciphertext: packed.keyCipher });
          key = await VaultCrypto2.importFolderKey(raw);
        }
        const path = await VaultCrypto2.decryptUtf8(key, { iv: packed.pathIv, ciphertext: packed.pathCipher });
        return { path, key };
      }
      function validMountPath(path) {
        return path && !path.includes("\\") && !path.includes("..") && path.split("/").every((part) => part && !part.startsWith(".") && part.length <= 180);
      }
      async function mountSubfolder(parent, path, { api: api2, keyFor, user, progress }) {
        if (parent.role !== "owner" || parent.teamId || parent.subfolder || !validMountPath(path)) {
          throw new Error("\u0412\u044B\u0431\u0435\u0440\u0438\u0442\u0435 \u043F\u0430\u043F\u043A\u0443 \u0432 \u043B\u0438\u0447\u043D\u043E\u043C \u0445\u0440\u0430\u043D\u0438\u043B\u0438\u0449\u0435");
        }
        let createdKey;
        const key = await keyFor(parent);
        const listed = await api2("/api/folders?mounts=1");
        let child;
        const selected = path.toLowerCase();
        for (const folder of listed.folders) {
          if (folder.mount?.parentId !== parent.id) continue;
          const existingPath = await VaultCrypto2.decryptUtf8(await keyFor(folder), folder.mount);
          const existing = existingPath.toLowerCase();
          if (existingPath === path) {
            if (!child?.mount.ready) child = folder;
            continue;
          }
          if (existing === selected || selected.startsWith(`${existing}/`) || existing.startsWith(`${selected}/`)) {
            throw new Error(`\u041F\u0430\u043F\u043A\u0430 \u043F\u0435\u0440\u0435\u0441\u0435\u043A\u0430\u0435\u0442\u0441\u044F \u0441 \u0443\u0436\u0435 \u0432\u044B\u0434\u0435\u043B\u0435\u043D\u043D\u043E\u0439 \u043F\u0430\u043F\u043A\u043E\u0439 \xAB${existingPath}\xBB`);
          }
        }
        if (child?.mount.ready) return child;
        if (!child) {
          const generated = await VaultCrypto2.generateFolderKey();
          const name = await VaultCrypto2.encryptUtf8(generated.key, path.split("/").at(-1));
          const mount = await VaultCrypto2.encryptUtf8(generated.key, path);
          const wrap = await VaultCrypto2.wrapFolderKey(generated.raw, user.publicKeyJwk);
          const id = VaultCrypto2.randomId();
          await api2("/api/folders", {
            method: "POST",
            body: {
              id,
              parentId: parent.id,
              nameIv: name.iv,
              nameCipher: name.ciphertext,
              mountIv: mount.iv,
              mountCipher: mount.ciphertext,
              wraps: [{ userId: user.id, ...wrap }]
            }
          });
          child = { id };
          createdKey = generated.key;
        }
        const childKey = createdKey || await keyFor(child);
        const data = await api2(`/api/folders/${parent.id}/notes?mounts=1&prepareMove=1`);
        const noteIds = [];
        const prefix = `${path}/`;
        for (const note of data.notes) {
          const source2 = await openPath(key, note);
          const rootEntry = note.encoding === "dir" && source2.path === path;
          if (!rootEntry && !source2.path.startsWith(prefix)) continue;
          const relative = rootEntry ? "" : source2.path.slice(prefix.length);
          if (!rootEntry && !validMountPath(relative)) throw new Error(`\u041D\u0435 \u0443\u0434\u0430\u043B\u043E\u0441\u044C \u043F\u0435\u0440\u0435\u043D\u0435\u0441\u0442\u0438 \u043F\u0443\u0442\u044C \xAB${source2.path}\xBB`);
          const contentKey = note.keyIv ? source2.key : childKey;
          const encryptedPath = await VaultCrypto2.encryptUtf8(contentKey, relative);
          const bytes = await VaultCrypto2.decryptBytes(source2.key, { iv: note.contentIv, ciphertext: note.contentCipher });
          const content = await VaultCrypto2.encryptBytes(contentKey, bytes);
          const wrapped = note.keyIv ? await VaultCrypto2.encryptBytes(childKey, await VaultCrypto2.exportRaw(contentKey)) : null;
          await api2(`/api/folders/${child.id}/move/${note.id}`, {
            method: "PUT",
            body: {
              baseRevision: note.revision,
              pathIv: encryptedPath.iv,
              pathCipher: encryptedPath.ciphertext,
              contentIv: content.iv,
              contentCipher: content.ciphertext,
              keyIv: wrapped?.iv,
              keyCipher: wrapped?.ciphertext
            }
          });
          noteIds.push(note.id);
          progress(noteIds.length);
        }
        await api2(`/api/folders/${child.id}/move`, {
          method: "POST",
          body: { noteIds, sourceSnapshot: data.sourceSnapshot }
        });
        return child;
      }
      return { mountSubfolder, openPath, validMountPath };
    });
  }
});

// access.js
var require_access = __commonJS({
  "access.js"(exports2, module2) {
    var { Modal: Modal2, Setting: Setting2 } = require("obsidian");
    var VaultCrypto2 = require_crypto();
    var VaultSharing = require_sharing();
    var roles2 = { owner: "\u0412\u043B\u0430\u0434\u0435\u043B\u0435\u0446", editor: "\u0420\u0435\u0434\u0430\u043A\u0442\u043E\u0440", viewer: "\u0422\u043E\u043B\u044C\u043A\u043E \u0447\u0442\u0435\u043D\u0438\u0435" };
    function source2(folder) {
      if (!folder) return "\u0414\u043E\u0441\u0442\u0443\u043F \u043E\u0442\u043E\u0437\u0432\u0430\u043D \xB7 \u043B\u043E\u043A\u0430\u043B\u044C\u043D\u0430\u044F \u043A\u043E\u043F\u0438\u044F \u0441\u043E\u0445\u0440\u0430\u043D\u0435\u043D\u0430";
      const parts = [];
      if (folder.teamRole) parts.push(`\u0427\u0435\u0440\u0435\u0437 \u043A\u043E\u043C\u0430\u043D\u0434\u0443 \xB7 ${roles2[folder.teamRole]}`);
      if (folder.directRole) parts.push(`\u041D\u0430\u043F\u0440\u044F\u043C\u0443\u044E \xB7 ${roles2[folder.directRole]}`);
      if (!folder.wrap) parts.push("\u041E\u0436\u0438\u0434\u0430\u043D\u0438\u0435 \u043A\u043B\u044E\u0447\u0430");
      return parts.join(" / ") || roles2[folder.role];
    }
    var AccessModal2 = class extends Modal2 {
      constructor(plugin, target) {
        super(plugin.app);
        this.plugin = plugin;
        this.target = target;
      }
      onOpen() {
        this.contentEl.addClass("hackbit-sync-access");
        this.run(() => this.draw());
      }
      async run(action) {
        if (this.busy) return;
        this.busy = true;
        try {
          await action();
        } catch (error) {
          this.status?.remove();
          this.status = this.contentEl.createEl("p", { cls: "vs-error", text: error.message, attr: { role: "alert" } });
        } finally {
          this.busy = false;
        }
      }
      async draw(message = "") {
        const p = this.plugin;
        const t = this.target;
        const root = this.contentEl;
        root.empty();
        const brand = root.createDiv({ cls: "hb-brand" });
        brand.createEl("strong", { text: "Hackbit " }).createEl("span", { text: "Sync" });
        brand.createEl("small", { text: t.kind });
        root.createEl("h2", { text: t.path });
        if (!p.privateKey) throw new Error("\u0421\u043D\u0430\u0447\u0430\u043B\u0430 \u043F\u043E\u0434\u043A\u043B\u044E\u0447\u0438\u0442\u0435\u0441\u044C \u0432 \u043D\u0430\u0441\u0442\u0440\u043E\u0439\u043A\u0430\u0445 Hackbit Sync.");
        const f = p.folders.find((item) => item.id === t.folderId);
        if (!f && !t.incoming) throw new Error("\u041D\u0435\u0442 \u0434\u043E\u0441\u0442\u0443\u043F\u0430 \u043A \u044D\u0442\u043E\u043C\u0443 \u0440\u0435\u0441\u0443\u0440\u0441\u0443.");
        const role = t.incoming?.role || t.noteId && p.fileRoles.get(t.noteId) || f.role;
        root.createEl("span", { cls: "vs-role", text: roles2[role] });
        if (t.incoming || f.role !== "owner") {
          root.createEl("p", { text: t.incoming ? "\u041F\u0440\u044F\u043C\u043E\u0439 \u0434\u043E\u0441\u0442\u0443\u043F \u043A \u043E\u0434\u043D\u043E\u043C\u0443 \u0444\u0430\u0439\u043B\u0443" : source2(f) });
          root.createEl("p", { cls: "vs-description", text: role === "viewer" ? "\u041B\u043E\u043A\u0430\u043B\u044C\u043D\u044B\u0435 \u0438\u0437\u043C\u0435\u043D\u0435\u043D\u0438\u044F \u043D\u0435 \u043E\u0442\u043F\u0440\u0430\u0432\u043B\u044F\u044E\u0442\u0441\u044F. \u0414\u043E\u0441\u0442\u0443\u043F\u043E\u043C \u0443\u043F\u0440\u0430\u0432\u043B\u044F\u0435\u0442 \u0432\u043B\u0430\u0434\u0435\u043B\u0435\u0446." : "\u041C\u043E\u0436\u043D\u043E \u0440\u0435\u0434\u0430\u043A\u0442\u0438\u0440\u043E\u0432\u0430\u0442\u044C \u0441\u043E\u0434\u0435\u0440\u0436\u0438\u043C\u043E\u0435. \u0414\u043E\u0441\u0442\u0443\u043F\u043E\u043C \u0443\u043F\u0440\u0430\u0432\u043B\u044F\u0435\u0442 \u0432\u043B\u0430\u0434\u0435\u043B\u0435\u0446." });
          return;
        }
        if (t.prepare) {
          root.createEl("p", { text: "\u0423 \u043F\u0430\u043F\u043A\u0438 \u043F\u043E\u044F\u0432\u044F\u0442\u0441\u044F \u043E\u0442\u0434\u0435\u043B\u044C\u043D\u044B\u0439 \u043A\u043B\u044E\u0447 \u0438 \u0441\u043F\u0438\u0441\u043E\u043A \u0443\u0447\u0430\u0441\u0442\u043D\u0438\u043A\u043E\u0432. \u0422\u0435, \u043A\u043E\u043C\u0443 \u043E\u0442\u043A\u0440\u044B\u0442\u043E \u0432\u0441\u0451 \u0445\u0440\u0430\u043D\u0438\u043B\u0438\u0449\u0435, \u043F\u043E\u0442\u0435\u0440\u044F\u044E\u0442 \u0434\u043E\u0441\u0442\u0443\u043F \u043A \u044D\u0442\u043E\u0439 \u043F\u0430\u043F\u043A\u0435. \u041F\u0440\u044F\u043C\u044B\u0435 \u043F\u0440\u0430\u0432\u0430 \u043D\u0430 \u0444\u0430\u0439\u043B\u044B \u0441\u043E\u0445\u0440\u0430\u043D\u044F\u0442\u0441\u044F." });
          root.createEl("p", { cls: "vs-description", text: "\u041F\u0443\u0442\u044C \u0432 Obsidian \u043E\u0441\u0442\u0430\u043D\u0435\u0442\u0441\u044F \u043F\u0440\u0435\u0436\u043D\u0438\u043C. \u0412\u044B\u0431\u0440\u0430\u0442\u044C \u043F\u043E\u043B\u0443\u0447\u0430\u0442\u0435\u043B\u044F \u043C\u043E\u0436\u043D\u043E \u043F\u043E\u0441\u043B\u0435 \u043F\u0435\u0440\u0435\u043D\u043E\u0441\u0430." });
          this.status = root.createEl("p", { attr: { role: "status" } });
          new Setting2(root).addButton((btn) => btn.setCta().setButtonText("\u0412\u044B\u0434\u0435\u043B\u0438\u0442\u044C \u043F\u0430\u043F\u043A\u0443").onClick(() => this.run(async () => {
            if (p.syncing) throw new Error("\u0414\u043E\u0436\u0434\u0438\u0442\u0435\u0441\u044C \u043E\u043A\u043E\u043D\u0447\u0430\u043D\u0438\u044F \u0441\u0438\u043D\u0445\u0440\u043E\u043D\u0438\u0437\u0430\u0446\u0438\u0438.");
            p.syncing = true;
            try {
              const child = await VaultSharing.mountSubfolder(f, t.path, {
                keyFor: (item) => p.openKey(item),
                user: p.user,
                api: (url, opts = {}) => p.call(opts.method || "GET", url, opts.body),
                progress: (count) => this.status.setText(`\u041F\u043E\u0434\u0433\u043E\u0442\u043E\u0432\u043B\u0435\u043D\u043E \u043E\u0431\u044A\u0435\u043A\u0442\u043E\u0432 \xB7 ${count}`)
              });
              t.folderId = child.id;
              t.prepare = false;
            } finally {
              p.syncing = false;
              await p.syncAll();
            }
            await this.draw("\u041F\u0430\u043F\u043A\u0430 \u0432\u044B\u0434\u0435\u043B\u0435\u043D\u0430. \u0422\u0435\u043F\u0435\u0440\u044C \u043C\u043E\u0436\u043D\u043E \u0434\u043E\u0431\u0430\u0432\u0438\u0442\u044C \u0443\u0447\u0430\u0441\u0442\u043D\u0438\u043A\u043E\u0432.");
          })));
          return;
        }
        this.url = t.noteId ? `/api/notes/${t.noteId}/grants` : `/api/folders/${f.id}/grants`;
        root.createEl("p", { cls: "vs-description", text: t.noteId ? "\u0412\u044B \u0432\u044B\u0434\u0430\u0451\u0442\u0435 \u0434\u043E\u0441\u0442\u0443\u043F \u043A \u044D\u0442\u043E\u043C\u0443 \u0444\u0430\u0439\u043B\u0443 \u0438 \u0435\u0433\u043E \u043F\u0443\u0442\u0438. \u041F\u0440\u0430\u0432\u0430 \u043D\u0430 \u0434\u0440\u0443\u0433\u0438\u0435 \u0444\u0430\u0439\u043B\u044B \u043D\u0435 \u0438\u0437\u043C\u0435\u043D\u044F\u0442\u0441\u044F." : f.subfolder ? "\u0414\u043E\u0441\u0442\u0443\u043F \u0440\u0430\u0441\u043F\u0440\u043E\u0441\u0442\u0440\u0430\u043D\u044F\u0435\u0442\u0441\u044F \u043D\u0430 \u0432\u0441\u0435 \u0442\u0435\u043A\u0443\u0449\u0438\u0435 \u0438 \u0431\u0443\u0434\u0443\u0449\u0438\u0435 \u0444\u0430\u0439\u043B\u044B \u044D\u0442\u043E\u0439 \u043F\u0430\u043F\u043A\u0438." : "\u0414\u043E\u0441\u0442\u0443\u043F \u0440\u0430\u0441\u043F\u0440\u043E\u0441\u0442\u0440\u0430\u043D\u044F\u0435\u0442\u0441\u044F \u043D\u0430 \u0432\u0441\u0451 \u0445\u0440\u0430\u043D\u0438\u043B\u0438\u0449\u0435, \u043A\u0440\u043E\u043C\u0435 \u043E\u0442\u0434\u0435\u043B\u044C\u043D\u043E \u0432\u044B\u0434\u0435\u043B\u0435\u043D\u043D\u044B\u0445 \u043F\u0430\u043F\u043E\u043A." });
        const data = await p.call("GET", this.url);
        const { grants } = await p.call("GET", "/api/access");
        const inherited = grants.filter((g) => g.folderId === f.id && g.userId !== p.user.id && (g.scope === "inherited" || t.noteId && g.scope === "folder"));
        root.createEl("h3", { text: "\u0423\u0447\u0430\u0441\u0442\u043D\u0438\u043A\u0438" });
        if (!data.grants.length && !data.pending.length && !inherited.length) {
          root.createEl("p", { cls: "vs-description", text: "\u041F\u043E\u043A\u0430 \u0434\u043E\u0441\u0442\u0443\u043F \u0435\u0441\u0442\u044C \u0442\u043E\u043B\u044C\u043A\u043E \u0443 \u0432\u0430\u0441." });
        }
        for (const grant of inherited) {
          const via = grant.scope === "inherited" ? "\u0427\u0435\u0440\u0435\u0437 \u043A\u043E\u043C\u0430\u043D\u0434\u0443" : f.subfolder ? "\u0427\u0435\u0440\u0435\u0437 \u043F\u0430\u043F\u043A\u0443" : "\u0427\u0435\u0440\u0435\u0437 \u0445\u0440\u0430\u043D\u0438\u043B\u0438\u0449\u0435";
          new Setting2(root).setName(grant.email).setDesc(`${via} \xB7 ${roles2[grant.role]}`);
        }
        for (const person of [...data.grants, ...data.pending]) {
          const status = !person.id ? "\u041F\u0440\u0438\u0433\u043B\u0430\u0448\u0435\u043D\u0438\u0435" : person.hasWrap === false ? "\u041E\u0436\u0438\u0434\u0430\u043D\u0438\u0435 \u043A\u043B\u044E\u0447\u0430" : "\u041D\u0430\u043F\u0440\u044F\u043C\u0443\u044E";
          const line = new Setting2(root).setName(person.email).setDesc(`${status} \xB7 ${roles2[person.role]}`);
          let confirming = false;
          line.addButton((btn) => btn.setButtonText(person.id ? "\u041E\u0442\u043E\u0437\u0432\u0430\u0442\u044C" : "\u041E\u0442\u043C\u0435\u043D\u0438\u0442\u044C").onClick(() => {
            if (!confirming) {
              confirming = true;
              btn.setWarning().setButtonText("\u041F\u043E\u0434\u0442\u0432\u0435\u0440\u0434\u0438\u0442\u044C");
              return;
            }
            this.run(async () => {
              if (person.id) await p.call("DELETE", `${this.url}/${person.id}`);
              else await p.call("DELETE", this.url, { email: person.email });
              await this.draw(person.id ? "\u041F\u0440\u044F\u043C\u043E\u0439 \u0434\u043E\u0441\u0442\u0443\u043F \u043E\u0442\u043E\u0437\u0432\u0430\u043D. \u0414\u0440\u0443\u0433\u0438\u0435 \u043F\u0440\u0430\u0432\u0430 \u0438 \u0440\u0430\u043D\u0435\u0435 \u0441\u043A\u0430\u0447\u0430\u043D\u043D\u044B\u0435 \u043A\u043E\u043F\u0438\u0438 \u0441\u043E\u0445\u0440\u0430\u043D\u044F\u044E\u0442\u0441\u044F." : "\u041F\u0440\u0438\u0433\u043B\u0430\u0448\u0435\u043D\u0438\u0435 \u043E\u0442\u043C\u0435\u043D\u0435\u043D\u043E.");
            });
          }));
        }
        root.createEl("h3", { text: "\u0412\u044B\u0434\u0430\u0442\u044C \u0438\u043B\u0438 \u0438\u0437\u043C\u0435\u043D\u0438\u0442\u044C \u0434\u043E\u0441\u0442\u0443\u043F" });
        const form = root.createEl("form", { cls: "vs-grant" });
        const email = form.createEl("input", { attr: { type: "email", required: "", placeholder: "\u041F\u043E\u0447\u0442\u0430 \u0443\u0447\u0430\u0441\u0442\u043D\u0438\u043A\u0430", "aria-label": "\u041F\u043E\u0447\u0442\u0430 \u0443\u0447\u0430\u0441\u0442\u043D\u0438\u043A\u0430" } });
        const select = form.createEl("select", { attr: { "aria-label": "\u0420\u043E\u043B\u044C" } });
        for (const value of ["viewer", "editor"]) select.createEl("option", { value, text: roles2[value] });
        form.createEl("button", { cls: "mod-cta", text: "\u0412\u044B\u0434\u0430\u0442\u044C \u0434\u043E\u0441\u0442\u0443\u043F", attr: { type: "submit" } });
        this.status = root.createEl("p", { cls: "vs-message", text: message, attr: { role: "status" } });
        form.addEventListener("submit", (event) => {
          event.preventDefault();
          this.run(async () => {
            const addr = email.value.trim().toLowerCase();
            if (addr === p.user.email) throw new Error("\u0412\u044B \u0443\u0436\u0435 \u0432\u043B\u0430\u0434\u0435\u043B\u0435\u0446.");
            const result = await p.share(f, t.noteId, addr, select.value);
            await this.draw(result.pending ? "\u041F\u0435\u0440\u0435\u0434\u0430\u0439\u0442\u0435 \u0441\u0441\u044B\u043B\u043A\u0443 \u043F\u043E\u043B\u0443\u0447\u0430\u0442\u0435\u043B\u044E. \u041F\u043E\u0441\u043B\u0435 \u0440\u0435\u0433\u0438\u0441\u0442\u0440\u0430\u0446\u0438\u0438 \u043F\u043E\u0434\u043A\u043B\u044E\u0447\u0438\u0442\u0435 Hackbit Sync \u0434\u043B\u044F \u0432\u044B\u0434\u0430\u0447\u0438 \u043A\u043B\u044E\u0447\u0430." : "\u0414\u043E\u0441\u0442\u0443\u043F \u0441\u043E\u0445\u0440\u0430\u043D\u0451\u043D.");
            if (result.pending) {
              const link = root.createEl("input", { cls: "vs-link", attr: { readonly: "", "aria-label": "\u0421\u0441\u044B\u043B\u043A\u0430 \u0434\u043B\u044F \u043F\u0440\u0438\u0433\u043B\u0430\u0448\u0435\u043D\u0438\u044F" } });
              link.value = p.settings.serverUrl.replace(/\/$/, "") + "/#invite=" + encodeURIComponent(result.token);
              link.select();
            }
          });
        });
      }
    };
    module2.exports = { AccessModal: AccessModal2, roles: roles2, source: source2 };
  }
});

// main.js
var { ItemView, Modal, Notice, Plugin, PluginSettingTab, Setting, TFile, TFolder, normalizePath, requestUrl } = require("obsidian");
var VaultCrypto = require_crypto();
var { AccessModal, roles, source } = require_access();
var VIEW_TYPE = "hackbit-sync-version-graph";
var TEXT_EXT = /* @__PURE__ */ new Set(["md", "txt", "canvas", "json", "csv", "tsv", "css", "js", "ts", "html", "xml", "yml", "yaml", "svg", "excalidraw", "base"]);
var MAX_BYTES = 8 * 1024 * 1024;
var SVG_NS = "http://www.w3.org/2000/svg";
var DEFAULT_SETTINGS = {
  serverUrl: "http://localhost:8080",
  email: "",
  password: "",
  passphrase: "",
  personalFolderId: "",
  shared: [],
  index: {}
};
function cleanPath(value) {
  return String(value || "").replace(/^\/+|\/+$/g, "").replace(/\\/g, "/");
}
function inRoot(filePath, root) {
  if (!filePath || filePath.split("/").some((part) => part.startsWith("."))) return false;
  const normalized = cleanPath(root);
  if (!normalized) return true;
  return filePath === normalized || filePath.startsWith(`${normalized}/`);
}
function relativeOf(root, full) {
  const normalized = cleanPath(root);
  if (!normalized) return full;
  if (full === normalized) return "";
  const prefix = `${normalized}/`;
  if (!full.startsWith(prefix)) return null;
  return full.slice(prefix.length);
}
function joinPath(root, relative) {
  const left = cleanPath(root);
  const right = cleanPath(relative);
  return normalizePath(left && right ? `${left}/${right}` : left || right);
}
function safeRelative(relative) {
  if (!relative || relative.includes("..") || relative.startsWith("/") || relative.includes("\\")) return null;
  if (relative.endsWith("/")) return null;
  const parts = relative.split("/");
  if (parts.some((part) => !part || part === "." || part.startsWith("."))) return null;
  if (parts.some((part) => part.length > 180 || /[:*?"<>|\x00-\x1f]|[. ]$/.test(part))) return null;
  return relative;
}
function safeFolderName(name) {
  const cleaned = String(name || "Shared").replace(/[\\/:*?"<>|]/g, " ").replace(/\s+/g, " ").trim();
  return safeRelative(cleaned.slice(0, 80)) || "Shared";
}
function conflictPath(filePath) {
  const stamp = (/* @__PURE__ */ new Date()).toISOString().replace(/[:.]/g, "-");
  const slash = filePath.lastIndexOf("/");
  const name = slash >= 0 ? filePath.slice(slash + 1) : filePath;
  const dir = slash >= 0 ? filePath.slice(0, slash + 1) : "";
  const dot = name.lastIndexOf(".");
  const next = dot > 0 ? `${name.slice(0, dot)}.sync-conflict-${stamp}${name.slice(dot)}` : `${name}.sync-conflict-${stamp}`;
  return dir + next;
}
function bytesOf(bytes) {
  const data = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  return data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength);
}
function wsUrl(serverUrl) {
  const url = new URL(serverUrl);
  url.protocol = url.protocol === "https:" ? "wss:" : "ws:";
  url.pathname = "/ws";
  url.search = "";
  return url.toString();
}
async function api(plugin, method, pathname, body) {
  if (!plugin.token && pathname !== "/api/auth/login") throw new Error("\u0421\u043D\u0430\u0447\u0430\u043B\u0430 \u043F\u043E\u0434\u043A\u043B\u044E\u0447\u0438\u0442\u0435\u0441\u044C \u043A \u0441\u0435\u0440\u0432\u0435\u0440\u0443");
  const headers = { "Content-Type": "application/json" };
  if (plugin.token && pathname !== "/api/auth/login") headers.Authorization = `Bearer ${plugin.token}`;
  const response = await requestUrl({
    url: `${plugin.settings.serverUrl.replace(/\/$/, "")}${pathname}`,
    method,
    headers,
    body: body === void 0 ? void 0 : JSON.stringify(body),
    throw: false
  });
  const data = response.json && typeof response.json === "object" ? response.json : {};
  if (response.status >= 400) {
    const error = new Error(data.error || `HTTP ${response.status}`);
    error.status = response.status;
    error.data = data;
    throw error;
  }
  return data;
}
async function ensureParent(vault, filePath) {
  const parts = filePath.split("/");
  parts.pop();
  let current = "";
  for (const part of parts) {
    current = current ? `${current}/${part}` : part;
    if (!vault.getAbstractFileByPath(current)) await vault.createFolder(current);
  }
}
var VersionModal = class extends Modal {
  constructor(app, plugin, file) {
    super(app);
    this.plugin = plugin;
    this.file = file;
  }
  async onOpen() {
    const { contentEl } = this;
    contentEl.empty();
    contentEl.createEl("h2", { text: "\u0418\u0441\u0442\u043E\u0440\u0438\u044F \u0432\u0435\u0440\u0441\u0438\u0439" });
    const found = Object.entries(this.plugin.settings.index).find(([, meta]) => meta.path === this.file.path);
    const received = this.plugin.incoming.find((item) => item.path === this.file.path);
    if (!found && !received) {
      contentEl.createEl("p", { text: "\u042D\u0442\u043E\u0442 \u0444\u0430\u0439\u043B \u0435\u0449\u0451 \u043D\u0435 \u0441\u0438\u043D\u0445\u0440\u043E\u043D\u0438\u0437\u0438\u0440\u043E\u0432\u0430\u043D." });
      return;
    }
    const [noteId, info] = found || [received.id, {}];
    const folder = (this.plugin.folders || []).find((item) => item.id === info.folderId);
    const key = received?.key || (folder ? await this.plugin.openKey(folder) : null);
    if (!key) {
      contentEl.createEl("p", { text: "\u041D\u0435\u0442 \u043A\u043B\u044E\u0447\u0430 \u044D\u0442\u043E\u0433\u043E \u0445\u0440\u0430\u043D\u0438\u043B\u0438\u0449\u0430." });
      return;
    }
    const { versions } = await api(this.plugin, "GET", `/api/notes/${noteId}/versions`);
    if (!versions.length) contentEl.createEl("p", { text: "\u0412\u0435\u0440\u0441\u0438\u0439 \u043F\u043E\u043A\u0430 \u043D\u0435\u0442." });
    for (const version of versions) {
      const row = contentEl.createDiv({ cls: "hackbit-sync-version" });
      const when = version.createdAt ? new Date(version.createdAt).toLocaleString() : "";
      row.createEl("div", { text: `\u0420\u0435\u0432\u0438\u0437\u0438\u044F ${version.revision}${when ? ` \xB7 ${when}` : ""}` });
      let bytes = null;
      try {
        bytes = await this.plugin.decodeBytes(await this.plugin.versionKey(key, version), version);
      } catch {
        bytes = null;
      }
      const text = bytes && (version.encoding || "utf8") !== "bin" ? new TextDecoder().decode(bytes).slice(0, 500) : "";
      row.createEl("pre", {
        text: bytes ? (version.encoding || "utf8") === "bin" ? `\u0414\u0432\u043E\u0438\u0447\u043D\u044B\u0439 \u0444\u0430\u0439\u043B, ${bytes.length} \u0431\u0430\u0439\u0442` : text : "\u041D\u0435 \u0443\u0434\u0430\u043B\u043E\u0441\u044C \u0440\u0430\u0441\u0448\u0438\u0444\u0440\u043E\u0432\u0430\u0442\u044C \u044D\u0442\u0443 \u0440\u0435\u0432\u0438\u0437\u0438\u044E"
      });
      if (!bytes || version.encoding === "dir" || (received?.role || this.plugin.fileRoles.get(noteId) || folder?.role) === "viewer") continue;
      const button = row.createEl("button", { text: "\u0412\u043E\u0441\u0441\u0442\u0430\u043D\u043E\u0432\u0438\u0442\u044C" });
      button.addEventListener("click", async () => {
        await this.plugin.writeLocal(this.file.path, version.encoding || info.encoding || "utf8", bytes);
        this.plugin.scheduleSync();
        new Notice("\u0412\u0435\u0440\u0441\u0438\u044F \u0432\u043E\u0441\u0441\u0442\u0430\u043D\u043E\u0432\u043B\u0435\u043D\u0430 \u0438 \u0443\u0439\u0434\u0451\u0442 \u043D\u0430 \u0441\u0435\u0440\u0432\u0435\u0440 \u043D\u043E\u0432\u043E\u0439 \u0440\u0435\u0432\u0438\u0437\u0438\u0435\u0439");
        this.close();
      });
    }
  }
  onClose() {
    this.contentEl.empty();
  }
};
var VersionGraphView = class extends ItemView {
  constructor(leaf, plugin) {
    super(leaf);
    this.plugin = plugin;
  }
  getViewType() {
    return VIEW_TYPE;
  }
  getDisplayText() {
    return "\u0413\u0440\u0430\u0444 \u0432\u0435\u0440\u0441\u0438\u0439";
  }
  getIcon() {
    return "git-branch";
  }
  async onOpen() {
    this.contentEl.addClass("hackbit-sync-graph-view");
    await this.draw();
  }
  async onClose() {
    this.contentEl.empty();
  }
  async draw() {
    const root = this.contentEl;
    root.empty();
    const head = root.createDiv({ cls: "hackbit-sync-graph-head" });
    head.createEl("h2", { text: "\u0413\u0440\u0430\u0444 \u0432\u0435\u0440\u0441\u0438\u0439" });
    head.createEl("p", { text: "\u041A\u0430\u0436\u0434\u0430\u044F \u0446\u0435\u043F\u043E\u0447\u043A\u0430 \u2014 \u0444\u0430\u0439\u043B. \u0423\u0437\u0435\u043B \u2014 \u0440\u0435\u0432\u0438\u0437\u0438\u044F, \u0441\u043F\u0440\u0430\u0432\u0430 \u043D\u043E\u0432\u0435\u0435. \u041D\u0430\u0436\u043C\u0438\u0442\u0435 \u0443\u0437\u0435\u043B, \u0447\u0442\u043E\u0431\u044B \u043F\u0440\u043E\u0447\u0438\u0442\u0430\u0442\u044C \u0438 \u0432\u0435\u0440\u043D\u0443\u0442\u044C \u044D\u0442\u0443 \u0432\u0435\u0440\u0441\u0438\u044E." });
    if (!this.plugin.privateKey) {
      root.createEl("p", { text: "\u0421\u043D\u0430\u0447\u0430\u043B\u0430 \u043F\u043E\u0434\u043A\u043B\u044E\u0447\u0438\u0442\u0435 Hackbit Sync." });
      return;
    }
    const board = root.createDiv({ cls: "hackbit-sync-graph-board" });
    const preview = root.createDiv({ cls: "hackbit-sync-graph-preview" });
    preview.createEl("p", { text: "\u0412\u044B\u0431\u0435\u0440\u0438\u0442\u0435 \u0440\u0435\u0432\u0438\u0437\u0438\u044E \u043D\u0430 \u0433\u0440\u0430\u0444\u0435." });
    const rows = [];
    const activePath = this.app.workspace.getActiveFile()?.path;
    for (const job of this.plugin.jobs()) {
      const folder = (this.plugin.folders || []).find((item) => item.id === job.folderId);
      if (!folder) continue;
      const key = await this.plugin.openKey(folder);
      if (!key) continue;
      let history;
      try {
        history = await api(this.plugin, "GET", `/api/folders/${folder.id}/history`);
      } catch {
        continue;
      }
      for (const note of history.notes || []) {
        const versions = [];
        for (const version of note.versions || []) {
          let label = "\u0444\u0430\u0439\u043B";
          try {
            label = await this.plugin.decodePath(await this.plugin.versionKey(key, version), version);
          } catch {
            label = "\u043D\u0435 \u0440\u0430\u0441\u0448\u0438\u0444\u0440\u043E\u0432\u0430\u043D\u043E";
          }
          versions.push({ ...version, label, noteId: note.id });
        }
        if (!versions.length) continue;
        const indexPath = this.plugin.settings.index[note.id]?.path || "";
        rows.push({
          noteId: note.id,
          folderId: folder.id,
          key,
          label: versions[versions.length - 1].label,
          active: indexPath && indexPath === activePath,
          versions
        });
      }
    }
    rows.sort((a, b) => a.label.localeCompare(b.label, "ru"));
    if (!rows.length) {
      board.createEl("p", { text: "\u0412\u0435\u0440\u0441\u0438\u0439 \u043F\u043E\u043A\u0430 \u043D\u0435\u0442. \u041E\u043D\u0438 \u043F\u043E\u044F\u0432\u044F\u0442\u0441\u044F \u043F\u043E\u0441\u043B\u0435 \u043F\u0435\u0440\u0432\u043E\u0439 \u0441\u0438\u043D\u0445\u0440\u043E\u043D\u0438\u0437\u0430\u0446\u0438\u0438." });
      return;
    }
    const width = 280 + Math.max(...rows.map((row) => row.versions.length)) * 72;
    const height = 36 + rows.length * 86;
    const svg = document.createElementNS(SVG_NS, "svg");
    svg.setAttribute("class", "hackbit-sync-graph-svg");
    svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
    svg.setAttribute("width", String(width));
    svg.setAttribute("height", String(height));
    const backdrop = document.createElementNS(SVG_NS, "rect");
    backdrop.setAttribute("width", String(width));
    backdrop.setAttribute("height", String(height));
    backdrop.setAttribute("rx", "18");
    backdrop.setAttribute("fill", "#0c0d12");
    svg.append(backdrop);
    rows.forEach((row, rowIndex) => {
      const y = 48 + rowIndex * 86;
      if (row.active) {
        const band = document.createElementNS(SVG_NS, "rect");
        band.setAttribute("x", "12");
        band.setAttribute("y", String(y - 30));
        band.setAttribute("width", String(width - 24));
        band.setAttribute("height", "68");
        band.setAttribute("rx", "12");
        band.setAttribute("fill", "rgba(129, 41, 232, 0.16)");
        svg.append(band);
      }
      const title = document.createElementNS(SVG_NS, "text");
      title.setAttribute("x", "28");
      title.setAttribute("y", String(y + 4));
      title.setAttribute("fill", "#f3f5f8");
      title.setAttribute("font-size", "13");
      title.textContent = row.label.length > 28 ? `${row.label.slice(0, 26)}\u2026` : row.label;
      svg.append(title);
      row.versions.forEach((version, index) => {
        const x = 250 + index * 72;
        if (index > 0) {
          const line = document.createElementNS(SVG_NS, "path");
          const prev = 250 + (index - 1) * 72;
          line.setAttribute("d", `M ${prev + 16} ${y} C ${prev + 36} ${y - 18}, ${x - 36} ${y - 18}, ${x - 16} ${y}`);
          line.setAttribute("fill", "none");
          line.setAttribute("stroke", index === row.versions.length - 1 ? "#35ed4e" : "#666977");
          line.setAttribute("stroke-width", "2");
          svg.append(line);
        }
        const circle = document.createElementNS(SVG_NS, "circle");
        circle.setAttribute("cx", String(x));
        circle.setAttribute("cy", String(y));
        circle.setAttribute("r", index === row.versions.length - 1 ? "16" : "13");
        circle.setAttribute("fill", index === row.versions.length - 1 ? "#8129e8" : "#f3f5f8");
        circle.setAttribute("stroke", "#0c0d12");
        circle.setAttribute("stroke-width", "2");
        circle.setAttribute("class", "hackbit-sync-node");
        circle.addEventListener("click", () => this.showVersion(preview, row, version));
        svg.append(circle);
        const caption = document.createElementNS(SVG_NS, "text");
        caption.setAttribute("x", String(x));
        caption.setAttribute("y", String(y + 4));
        caption.setAttribute("text-anchor", "middle");
        caption.setAttribute("fill", index === row.versions.length - 1 ? "#fff" : "#fff");
        caption.setAttribute("font-size", "11");
        caption.textContent = String(version.revision);
        svg.append(caption);
      });
    });
    board.append(svg);
  }
  async showVersion(preview, row, version) {
    preview.empty();
    const when = version.createdAt ? new Date(version.createdAt).toLocaleString() : "";
    preview.createEl("h3", { text: `${version.label} \xB7 \u0440\u0435\u0432\u0438\u0437\u0438\u044F ${version.revision}` });
    if (when) preview.createEl("p", { text: when });
    let bytes = null;
    let encoding = version.encoding || "utf8";
    try {
      const { versions } = await api(this.plugin, "GET", `/api/notes/${row.noteId}/versions`);
      const full = versions.find((item) => item.revision === version.revision);
      if (!full) throw new Error("\u0420\u0435\u0432\u0438\u0437\u0438\u044F \u043D\u0435 \u043D\u0430\u0439\u0434\u0435\u043D\u0430");
      encoding = full.encoding || encoding;
      bytes = await this.plugin.decodeBytes(await this.plugin.versionKey(row.key, full), full);
    } catch (error) {
      preview.createEl("p", { text: error.message });
      return;
    }
    if (encoding === "bin") preview.createEl("p", { text: `\u0414\u0432\u043E\u0438\u0447\u043D\u044B\u0439 \u0444\u0430\u0439\u043B, ${bytes.length} \u0431\u0430\u0439\u0442` });
    else preview.createEl("pre", { text: new TextDecoder().decode(bytes).slice(0, 1200) });
    const folder = this.plugin.folders.find((item) => item.id === row.folderId);
    if (!folder || (this.plugin.fileRoles.get(row.noteId) || folder.role) === "viewer" || encoding === "dir") return;
    const button = preview.createEl("button", { text: "\u0412\u043E\u0441\u0441\u0442\u0430\u043D\u043E\u0432\u0438\u0442\u044C \u044D\u0442\u0443 \u0440\u0435\u0432\u0438\u0437\u0438\u044E" });
    button.addEventListener("click", async () => {
      const meta = this.plugin.settings.index[row.noteId];
      const job = this.plugin.jobs().find((item) => item.folderId === row.folderId);
      const label = version.folderId ? row.label : version.label;
      if (!job || !safeRelative(label)) return;
      const full = meta?.path || joinPath(job.root, label);
      if (this.plugin.ownerJob(full)?.folderId !== row.folderId) return;
      await this.plugin.writeLocal(full, encoding, bytes);
      this.plugin.scheduleSync();
      new Notice("\u0412\u0435\u0440\u0441\u0438\u044F \u0432\u043E\u0441\u0441\u0442\u0430\u043D\u043E\u0432\u043B\u0435\u043D\u0430 \u0438 \u0443\u0439\u0434\u0451\u0442 \u043D\u0430 \u0441\u0435\u0440\u0432\u0435\u0440 \u043D\u043E\u0432\u043E\u0439 \u0440\u0435\u0432\u0438\u0437\u0438\u0435\u0439");
    });
  }
};
var HackbitSyncSettingTab = class extends PluginSettingTab {
  constructor(app, plugin) {
    super(app, plugin);
    this.plugin = plugin;
  }
  display() {
    const { containerEl } = this;
    containerEl.empty();
    containerEl.addClass("hb-settings");
    const brand = containerEl.createDiv({ cls: "hb-brand" });
    brand.createEl("strong", { text: "Hackbit " }).createEl("span", { text: "Sync" });
    brand.createEl("small", { text: this.plugin.privateKey ? "\u041F\u043E\u0434\u043A\u043B\u044E\u0447\u0435\u043D\u043E" : "\u041D\u0435\u0442 \u0441\u043E\u0435\u0434\u0438\u043D\u0435\u043D\u0438\u044F" });
    containerEl.createEl("p", {
      text: "\u0421\u0438\u043D\u0445\u0440\u043E\u043D\u0438\u0437\u0438\u0440\u0443\u044E\u0442\u0441\u044F \u0444\u0430\u0439\u043B\u044B \u0438 \u043F\u0443\u0441\u0442\u044B\u0435 \u043F\u0430\u043F\u043A\u0438. \u0421\u043A\u0440\u044B\u0442\u044B\u0435 \u043A\u0430\u0442\u0430\u043B\u043E\u0433\u0438 \u0438 Shared/ \u0438\u0441\u043A\u043B\u044E\u0447\u0435\u043D\u044B \u0438\u0437 \u043B\u0438\u0447\u043D\u043E\u0433\u043E \u0445\u0440\u0430\u043D\u0438\u043B\u0438\u0449\u0430."
    });
    new Setting(containerEl).setName("\u0410\u0434\u0440\u0435\u0441 \u0441\u0435\u0440\u0432\u0435\u0440\u0430").addText((text) => text.setValue(this.plugin.settings.serverUrl).onChange(async (value) => {
      this.plugin.disconnect();
      this.plugin.settings.serverUrl = value.trim();
      await this.plugin.saveSettings();
    }));
    new Setting(containerEl).setName("\u041F\u043E\u0447\u0442\u0430").addText((text) => text.setValue(this.plugin.settings.email).onChange(async (value) => {
      this.plugin.disconnect();
      this.plugin.settings.email = value.trim();
      await this.plugin.saveSettings();
    }));
    new Setting(containerEl).setName("\u041F\u0430\u0440\u043E\u043B\u044C").addText((text) => {
      text.inputEl.type = "password";
      text.setValue(this.plugin.settings.password).onChange(async (value) => {
        this.plugin.settings.password = value;
        await this.plugin.saveSettings();
      });
    });
    new Setting(containerEl).setName("\u041A\u043B\u044E\u0447\u0435\u0432\u0430\u044F \u0444\u0440\u0430\u0437\u0430").setDesc("\u0422\u0430 \u0436\u0435 \u0444\u0440\u0430\u0437\u0430, \u0447\u0442\u043E \u043F\u0440\u0438 \u0440\u0435\u0433\u0438\u0441\u0442\u0440\u0430\u0446\u0438\u0438 \u0432 \u0432\u0435\u0431-\u0438\u043D\u0442\u0435\u0440\u0444\u0435\u0439\u0441\u0435.").addText((text) => {
      text.inputEl.type = "password";
      text.setValue(this.plugin.settings.passphrase).onChange(async (value) => {
        this.plugin.settings.passphrase = value;
        await this.plugin.saveSettings();
      });
    });
    containerEl.createEl("h3", { text: "\u0414\u043E\u0441\u0442\u0443\u043F \u0438 \u0441\u0438\u043D\u0445\u0440\u043E\u043D\u0438\u0437\u0430\u0446\u0438\u044F" });
    const p = this.plugin;
    new Setting(containerEl).setName(this.app.vault.getName()).setDesc("\u041B\u0438\u0447\u043D\u043E\u0435 \u0445\u0440\u0430\u043D\u0438\u043B\u0438\u0449\u0435 \xB7 \u0412\u043B\u0430\u0434\u0435\u043B\u0435\u0446").addButton((btn) => btn.setButtonText("\u0414\u043E\u0441\u0442\u0443\u043F \u043A\u043E \u0432\u0441\u0435\u043C\u0443 \u0445\u0440\u0430\u043D\u0438\u043B\u0438\u0449\u0443").setDisabled(!p.privateKey).onClick(() => p.showAccess()));
    containerEl.createEl("p", { cls: "vs-description", text: "\u0414\u043B\u044F \u043E\u0442\u0434\u0435\u043B\u044C\u043D\u043E\u0439 \u043F\u0430\u043F\u043A\u0438 \u0438\u043B\u0438 \u0444\u0430\u0439\u043B\u0430 \u0432\u044B\u0431\u0435\u0440\u0438\u0442\u0435 \xAB\u0414\u043E\u0441\u0442\u0443\u043F Hackbit Sync\xBB \u0432 \u043A\u043E\u043D\u0442\u0435\u043A\u0441\u0442\u043D\u043E\u043C \u043C\u0435\u043D\u044E. \u041F\u043E\u043B\u0443\u0447\u0435\u043D\u043D\u044B\u0435 \u0444\u0430\u0439\u043B\u044B \u0438 \u043F\u0430\u043F\u043A\u0438 \u043F\u043E\u044F\u0432\u044F\u0442\u0441\u044F \u0432 Shared/." });
    for (const job of p.jobs().filter((j) => !j.personal)) {
      const folder = p.folders.find((f) => f.id === job.folderId);
      const row = new Setting(containerEl).setName(job.root).setDesc(p.privateKey ? source(folder) : "\u041D\u0435\u0442 \u0441\u043E\u0435\u0434\u0438\u043D\u0435\u043D\u0438\u044F");
      if (folder) row.addButton((btn) => btn.setButtonText(folder.role === "owner" ? "\u0423\u043F\u0440\u0430\u0432\u043B\u044F\u0442\u044C" : "\u041C\u043E\u0438 \u043F\u0440\u0430\u0432\u0430").onClick(() => p.showAccess({ path: job.root })));
    }
    for (const folder of p.folders.filter((f) => !f.wrap && !p.jobs().some((j) => j.folderId === f.id))) {
      new Setting(containerEl).setName(folder.subfolder ? "\u041E\u0431\u0449\u0430\u044F \u043F\u0430\u043F\u043A\u0430" : "\u041E\u0431\u0449\u0435\u0435 \u0445\u0440\u0430\u043D\u0438\u043B\u0438\u0449\u0435").setDesc(source(folder));
    }
    for (const item of p.incoming) {
      new Setting(containerEl).setName(item.path).setDesc("\u041E\u0442\u0434\u0435\u043B\u044C\u043D\u044B\u0439 \u0444\u0430\u0439\u043B \xB7 " + roles[item.role]);
    }
    new Setting(containerEl).setName("\u0418\u043C\u043F\u043E\u0440\u0442 \u0438\u0437 GitLab").setDesc("\u041A\u043E\u043C\u0443 \u0431\u0443\u0434\u0443\u0442 \u0432\u0438\u0434\u043D\u044B \u0444\u0430\u0439\u043B\u044B \u0438\u0437 \u0432\u0430\u0448\u0438\u0445 \u0440\u0435\u043F\u043E\u0437\u0438\u0442\u043E\u0440\u0438\u0435\u0432? \u0412\u044B\u0431\u0435\u0440\u0438\u0442\u0435 \u043E\u0434\u043D\u043E \u0445\u0440\u0430\u043D\u0438\u043B\u0438\u0449\u0435. \u0410\u0432\u0442\u043E\u0438\u043C\u043F\u043E\u0440\u0442 \u0437\u0430\u043F\u0443\u0441\u043A\u0430\u0435\u0442\u0441\u044F \u043F\u0440\u0438 \u0441\u0438\u043D\u0445\u0440\u043E\u043D\u0438\u0437\u0430\u0446\u0438\u0438, \u043D\u0435 \u0447\u0430\u0449\u0435 \u0440\u0430\u0437\u0430 \u0432 \u043F\u044F\u0442\u044C \u043C\u0438\u043D\u0443\u0442.").addDropdown((drop) => {
      drop.addOption("", "\u0412\u044B\u043A\u043B\u044E\u0447\u0435\u043D");
      for (const job of p.jobs()) {
        const folder = p.folders.find((f) => f.id === job.folderId);
        if (!job.personal && folder?.wrap && !folder.subfolder && folder.role !== "viewer") drop.addOption(job.folderId, job.root);
      }
      drop.setValue(p.settings.gitlabTarget || "").onChange(async (id) => {
        p.settings.gitlabTarget = id;
        await p.saveSettings();
      });
    }).addButton((btn) => btn.setButtonText("\u0418\u043C\u043F\u043E\u0440\u0442\u0438\u0440\u043E\u0432\u0430\u0442\u044C").onClick(() => p.importGitlab(true).catch((error) => p.fail(error))));
    new Setting(containerEl).addButton((button) => button.setCta().setButtonText("\u041F\u043E\u0434\u043A\u043B\u044E\u0447\u0438\u0442\u044C \u0438 \u0441\u0438\u043D\u0445\u0440\u043E\u043D\u0438\u0437\u0438\u0440\u043E\u0432\u0430\u0442\u044C").onClick(() => {
      this.plugin.connect().then(() => this.display());
    }));
  }
};
var HackbitSyncPlugin = class extends Plugin {
  async onload() {
    const { adapter, configDir } = this.app.vault;
    const enabled = normalizePath(`${configDir}/community-plugins.json`);
    if (await adapter.exists(enabled) && JSON.parse(await adapter.read(enabled)).includes("vaultsync")) {
      new Notice("\u041E\u0442\u043A\u043B\u044E\u0447\u0438\u0442\u0435 VaultSync \u0438 \u0437\u0430\u043D\u043E\u0432\u043E \u0432\u043A\u043B\u044E\u0447\u0438\u0442\u0435 Hackbit Sync. \u0414\u0432\u0430 \u043F\u043B\u0430\u0433\u0438\u043D\u0430 \u043D\u0435 \u0434\u043E\u043B\u0436\u043D\u044B \u0441\u0438\u043D\u0445\u0440\u043E\u043D\u0438\u0437\u0438\u0440\u043E\u0432\u0430\u0442\u044C \u043E\u0434\u043D\u0438 \u0438 \u0442\u0435 \u0436\u0435 \u0444\u0430\u0439\u043B\u044B.");
      return;
    }
    await this.loadSettings();
    this.token = "";
    this.user = null;
    this.privateKey = null;
    this.folders = [];
    this.fileRoles = /* @__PURE__ */ new Map();
    this.incoming = [];
    this.folderKeys = /* @__PURE__ */ new Map();
    this.folderMounts = /* @__PURE__ */ new Map();
    this.syncing = false;
    this.syncAgain = false;
    this.applying = false;
    this.skipNotices = /* @__PURE__ */ new Set();
    this.gitlabAt = 0;
    this.statusEl = this.addStatusBarItem();
    this.setStatus("\u043D\u0435 \u043F\u043E\u0434\u043A\u043B\u044E\u0447\u0435\u043D\u043E");
    this.addSettingTab(new HackbitSyncSettingTab(this.app, this));
    this.registerView(VIEW_TYPE, (leaf) => new VersionGraphView(leaf, this));
    this.addRibbonIcon("git-branch", "\u0413\u0440\u0430\u0444 \u0432\u0435\u0440\u0441\u0438\u0439 Hackbit Sync", () => this.openGraph());
    this.addCommand({
      id: "sync-now",
      name: "\u0421\u0438\u043D\u0445\u0440\u043E\u043D\u0438\u0437\u0438\u0440\u043E\u0432\u0430\u0442\u044C \u0441\u0435\u0439\u0447\u0430\u0441",
      callback: () => this.syncAll()
    });
    this.addCommand({
      id: "show-versions",
      name: "\u0418\u0441\u0442\u043E\u0440\u0438\u044F \u0432\u0435\u0440\u0441\u0438\u0439 \u0442\u0435\u043A\u0443\u0449\u0435\u0433\u043E \u0444\u0430\u0439\u043B\u0430",
      callback: () => {
        const file = this.app.workspace.getActiveFile();
        if (!(file instanceof TFile)) {
          new Notice("\u041E\u0442\u043A\u0440\u043E\u0439\u0442\u0435 \u0444\u0430\u0439\u043B");
          return;
        }
        new VersionModal(this.app, this, file).open();
      }
    });
    this.addCommand({
      id: "open-version-graph",
      name: "\u0413\u0440\u0430\u0444 \u0432\u0435\u0440\u0441\u0438\u0439",
      callback: () => this.openGraph()
    });
    this.addCommand({
      id: "import-gitlab",
      name: "\u0418\u043C\u043F\u043E\u0440\u0442\u0438\u0440\u043E\u0432\u0430\u0442\u044C Markdown \u0438\u0437 GitLab",
      callback: () => this.importGitlab(true).catch((error) => this.fail(error))
    });
    this.addCommand({ id: "vault-access", name: "\u0414\u043E\u0441\u0442\u0443\u043F \u043A\u043E \u0432\u0441\u0435\u043C\u0443 \u0445\u0440\u0430\u043D\u0438\u043B\u0438\u0449\u0443", callback: () => this.showAccess() });
    this.addCommand({ id: "file-access", name: "\u0414\u043E\u0441\u0442\u0443\u043F \u043A \u0442\u0435\u043A\u0443\u0449\u0435\u043C\u0443 \u0444\u0430\u0439\u043B\u0443", editorCallback: (_, view) => {
      if (view.file) this.showAccess(view.file);
    } });
    this.registerEvent(this.app.workspace.on("file-menu", (menu, file) => {
      if (!(file instanceof TFile || file instanceof TFolder)) return;
      menu.addItem((item) => item.setTitle("\u0414\u043E\u0441\u0442\u0443\u043F Hackbit Sync").setIcon("users").onClick(() => this.showAccess(file)));
    }));
    this.registerEvent(this.app.vault.on("modify", (file) => this.onLocal(file)));
    this.registerEvent(this.app.vault.on("create", (file) => this.onLocal(file)));
    this.registerEvent(this.app.vault.on("delete", (file) => this.onLocal(file)));
    this.registerEvent(this.app.vault.on("rename", (file) => this.onLocal(file)));
    this.app.workspace.onLayoutReady(() => {
      if (this.settings.email && this.settings.password && this.settings.passphrase) this.connect();
    });
  }
  onunload() {
    clearTimeout(this.syncTimer);
    clearTimeout(this.reconnectTimer);
    this.token = "";
    if (this.ws) this.ws.close();
  }
  async loadSettings() {
    let data = await this.loadData();
    const { configDir, adapter } = this.app.vault;
    const legacy = normalizePath(`${configDir}/plugins/vaultsync/data.json`);
    if (!data && await adapter.exists(legacy)) {
      data = JSON.parse(await adapter.read(legacy));
      if (!data || typeof data !== "object" || Array.isArray(data)) throw new Error("\u041D\u0435 \u0443\u0434\u0430\u043B\u043E\u0441\u044C \u043F\u0435\u0440\u0435\u043D\u0435\u0441\u0442\u0438 \u043D\u0430\u0441\u0442\u0440\u043E\u0439\u043A\u0438 VaultSync");
      await this.saveData(data);
      new Notice("Hackbit Sync \xB7 \u043D\u0430\u0441\u0442\u0440\u043E\u0439\u043A\u0438 \u0438 \u0438\u043D\u0434\u0435\u043A\u0441 \u043F\u0435\u0440\u0435\u043D\u0435\u0441\u0435\u043D\u044B \u0438\u0437 VaultSync");
    }
    this.settings = Object.assign({}, DEFAULT_SETTINGS, data);
    this.settings.shared = Array.isArray(this.settings.shared) ? [...this.settings.shared] : [];
    this.settings.index = this.settings.index || {};
    this.settings.inbox = this.settings.inbox || {};
  }
  async saveSettings() {
    await this.saveData(this.settings);
  }
  setStatus(text) {
    this.statusEl.setText(`Hackbit Sync: ${text}`);
  }
  async openGraph() {
    const leaves = this.app.workspace.getLeavesOfType(VIEW_TYPE);
    if (leaves.length) {
      this.app.workspace.revealLeaf(leaves[0]);
      if (leaves[0].view instanceof VersionGraphView) await leaves[0].view.draw();
      return;
    }
    const leaf = this.app.workspace.getLeaf(true);
    await leaf.setViewState({ type: VIEW_TYPE, active: true });
    this.app.workspace.revealLeaf(leaf);
  }
  call(method, url, body) {
    return api(this, method, url, body);
  }
  showAccess(file) {
    const path = file?.path || "";
    const incoming = this.incoming.find((item) => item.path === path);
    let target;
    if (incoming) {
      target = { path, kind: "\u0424\u0430\u0439\u043B", incoming };
    } else {
      const job = path ? this.ownerJob(path) : this.jobs().find((item) => item.personal);
      if (!job) return new Notice("Hackbit Sync \xB7 \u0432\u044B\u0431\u0435\u0440\u0438\u0442\u0435 \u0441\u0438\u043D\u0445\u0440\u043E\u043D\u0438\u0437\u0438\u0440\u043E\u0432\u0430\u043D\u043D\u0443\u044E \u043F\u0430\u043F\u043A\u0443 \u0438\u043B\u0438 \u0444\u0430\u0439\u043B");
      target = { folderId: job.folderId, path: path || this.app.vault.getName(), kind: "\u0425\u0440\u0430\u043D\u0438\u043B\u0438\u0449\u0435" };
      if (file instanceof TFile) {
        const entry = Object.entries(this.settings.index).find(([, m]) => m.folderId === job.folderId && m.path === path);
        if (!entry) return new Notice("\u0421\u043D\u0430\u0447\u0430\u043B\u0430 \u0441\u0438\u043D\u0445\u0440\u043E\u043D\u0438\u0437\u0438\u0440\u0443\u0439\u0442\u0435 \u0444\u0430\u0439\u043B");
        target.noteId = entry[0];
        target.kind = "\u0424\u0430\u0439\u043B";
      } else if (path && path !== job.root) {
        if (!job.personal) return new Notice("\u0412\u043D\u0443\u0442\u0440\u0438 \u043E\u0431\u0449\u0435\u0439 \u043F\u0430\u043F\u043A\u0438 \u043C\u043E\u0436\u043D\u043E \u043E\u0442\u0434\u0435\u043B\u044C\u043D\u043E \u043E\u0442\u043A\u0440\u044B\u0442\u044C \u0444\u0430\u0439\u043B. \u0414\u043E\u0441\u0442\u0443\u043F \u043A\u043E \u0432\u0441\u0435\u0439 \u043F\u0430\u043F\u043A\u0435 \u043C\u0435\u043D\u044F\u0435\u0442\u0441\u044F \u0432 \u0435\u0451 \u043A\u043E\u0440\u043D\u0435.");
        if (!safeRelative(path)) return new Notice("\u041D\u0435\u0434\u043E\u043F\u0443\u0441\u0442\u0438\u043C\u044B\u0439 \u043F\u0443\u0442\u044C");
        target.kind = "\u041F\u0430\u043F\u043A\u0430";
        target.prepare = true;
      } else if (this.folders.find((f) => f.id === job.folderId)?.subfolder) target.kind = "\u041F\u0430\u043F\u043A\u0430";
    }
    new AccessModal(this, target).open();
  }
  async share(folder, noteId, email, role) {
    if (folder.role !== "owner") throw new Error("\u0414\u043E\u0441\u0442\u0443\u043F \u0432\u044B\u0434\u0430\u0451\u0442 \u0432\u043B\u0430\u0434\u0435\u043B\u0435\u0446");
    let recipient;
    try {
      recipient = (await this.call("GET", `/api/users/lookup/${encodeURIComponent(email)}`)).user;
    } catch (error) {
      if (error.status !== 404) throw error;
    }
    let key = await this.openKey(folder);
    if (!key) throw new Error("\u041D\u0435\u0442 \u043A\u043B\u044E\u0447\u0430 \u0445\u0440\u0430\u043D\u0438\u043B\u0438\u0449\u0430");
    if (noteId) {
      const { notes } = await this.call("GET", `/api/folders/${folder.id}/notes?mounts=1`);
      const note = notes.find((n) => n.id === noteId);
      if (!note || note.encoding === "dir") throw new Error("\u0421\u0438\u043D\u0445\u0440\u043E\u043D\u0438\u0437\u0438\u0440\u0443\u0439\u0442\u0435 \u0444\u0430\u0439\u043B \u0437\u0430\u043D\u043E\u0432\u043E");
      if (note.keyIv) key = await this.contentKey(key, note);
      else {
        const generated = await VaultCrypto.generateFolderKey();
        const wrapped = await VaultCrypto.encryptBytes(key, generated.raw);
        const path = await VaultCrypto.encryptUtf8(generated.key, await this.decodePath(key, note));
        const body2 = await VaultCrypto.encryptBytes(generated.key, await this.decodeBytes(key, note));
        await this.call("PUT", `/api/notes/${noteId}`, {
          folderId: folder.id,
          baseRevision: note.revision,
          encoding: note.encoding,
          pathIv: path.iv,
          pathCipher: path.ciphertext,
          contentIv: body2.iv,
          contentCipher: body2.ciphertext,
          keyIv: wrapped.iv,
          keyCipher: wrapped.ciphertext
        });
        key = generated.key;
      }
    }
    const body = { email, role };
    if (recipient) body.wrap = { userId: recipient.id, ...await VaultCrypto.wrapFolderKey(await VaultCrypto.exportRaw(key), recipient.publicKeyJwk) };
    const resource = noteId ? `notes/${noteId}` : `folders/${folder.id}`;
    return this.call("POST", `/api/${resource}/grants`, body);
  }
  async syncIncoming() {
    const { notes } = await this.call("GET", "/api/shares");
    const inbox = this.settings.inbox;
    this.incoming = [];
    for (const note of notes) {
      if (this.folders.some((f) => f.id === note.folderId && f.wrap && this.jobs().some((j) => j.folderId === f.id))) continue;
      const key = await VaultCrypto.unwrapFolderKey(note.wrap, this.privateKey);
      const relative = safeRelative(await this.decodePath(key, note));
      if (!relative || note.encoding === "dir") continue;
      const meta = inbox[note.id];
      const name = relative.split("/").pop();
      let path = meta?.path || `Shared/${name}`;
      if (!meta) {
        const taken = new Set(this.app.vault.getAllLoadedFiles().map((f) => f.path.toLowerCase()));
        for (let i = 1; taken.has(path.toLowerCase()) || this.ownerJob(path); i++) {
          path = `Shared/${note.id.slice(0, 8)}-${i}-${name}`;
        }
      }
      if (!safeRelative(path) || !path.startsWith("Shared/") || this.ownerJob(path)) continue;
      this.incoming.push({ id: note.id, path, role: note.role, key });
      const bytes = await this.decodeBytes(key, note);
      const hash = await VaultCrypto.sha256Bytes(bytes);
      const file = this.app.vault.getAbstractFileByPath(path);
      if (file && !(file instanceof TFile)) continue;
      const local = file && await this.readLocal(file);
      const localHash = local && await VaultCrypto.sha256Bytes(local.bytes);
      if (local && localHash !== hash && localHash !== meta?.hash) {
        if (note.role === "editor" && note.revision === meta?.revision) {
          if (local.bytes.length > MAX_BYTES) throw new Error(`${path} \u0431\u043E\u043B\u044C\u0448\u0435 8 \u041C\u0411`);
          const encrypted = await VaultCrypto.encryptBytes(key, local.bytes);
          const saved = await this.call("PUT", `/api/notes/${note.id}`, {
            folderId: note.folderId,
            baseRevision: note.revision,
            encoding: note.encoding,
            pathIv: note.pathIv,
            pathCipher: note.pathCipher,
            contentIv: encrypted.iv,
            contentCipher: encrypted.ciphertext
          });
          inbox[note.id] = { path, revision: saved.note.revision, hash: localHash };
          continue;
        }
        await this.writeConflict(file, local);
      }
      if (localHash !== hash) await this.writeLocal(path, note.encoding, bytes);
      inbox[note.id] = { path, revision: note.revision, hash };
    }
  }
  jobs() {
    const jobs = [];
    if (this.settings.personalFolderId) {
      jobs.push({ folderId: this.settings.personalFolderId, root: "", personal: true });
    }
    for (const shared of this.settings.shared) {
      if (shared.folderId && shared.localPath && !this.folderMounts.has(shared.folderId)) {
        const root = safeRelative(cleanPath(shared.localPath));
        if (!root || root.toLowerCase() === "shared" || shared.folderId === this.settings.personalFolderId || jobs.some((j) => j.root && (j.folderId === shared.folderId || inRoot(root.toLowerCase(), j.root.toLowerCase()) || inRoot(j.root.toLowerCase(), root.toLowerCase())))) {
          throw new Error("\u041F\u0440\u043E\u0432\u0435\u0440\u044C\u0442\u0435 \u043F\u0443\u0442\u0438 \u043E\u0431\u0449\u0438\u0445 \u0445\u0440\u0430\u043D\u0438\u043B\u0438\u0449. \u041E\u043D\u0438 \u0434\u043E\u043B\u0436\u043D\u044B \u0431\u044B\u0442\u044C \u0440\u0430\u0437\u0434\u0435\u043B\u044C\u043D\u044B\u043C\u0438.");
        }
        jobs.push({ folderId: shared.folderId, root, personal: false });
      }
    }
    for (const [folderId, root] of this.folderMounts) jobs.push({ folderId, root, personal: false });
    return jobs.sort((a, b) => b.root.length - a.root.length);
  }
  ownerJob(filePath) {
    const lower = filePath.toLowerCase();
    const job = this.jobs().find((j) => inRoot(lower, j.root.toLowerCase()));
    if (job?.personal && inRoot(lower, "shared")) return null;
    return job || null;
  }
  async touchVault(fn) {
    this.internalWrite = true;
    try {
      return await fn();
    } finally {
      this.internalWrite = false;
    }
  }
  onLocal(file) {
    if (this.internalWrite || !(file instanceof TFile) && !(file instanceof TFolder)) return;
    if (!file.path || file.path.split("/").some((part) => part.startsWith("."))) return;
    if (this.applying || this.syncing) {
      this.syncAgain = true;
      return;
    }
    this.scheduleSync();
  }
  scheduleSync(delay = 700) {
    if (this.applying || this.syncing) {
      this.syncAgain = true;
      return;
    }
    clearTimeout(this.syncTimer);
    this.syncTimer = setTimeout(() => {
      this.syncAll().catch((error) => this.fail(error));
    }, delay);
  }
  fail(error) {
    this.setStatus("\u043E\u0448\u0438\u0431\u043A\u0430");
    if (this.lastError !== error.message) {
      this.lastError = error.message;
      new Notice(`Hackbit Sync: ${error.message}`);
    }
  }
  disconnect() {
    this.token = "";
    this.privateKey = null;
    this.folders = [];
    this.incoming = [];
    this.folderKeys.clear();
    this.ws?.close();
    this.setStatus("\u043D\u0435 \u043F\u043E\u0434\u043A\u043B\u044E\u0447\u0435\u043D\u043E");
  }
  async connect() {
    try {
      if (!this.settings.serverUrl || !this.settings.email || !this.settings.password || !this.settings.passphrase) {
        throw new Error("\u0417\u0430\u043F\u043E\u043B\u043D\u0438\u0442\u0435 \u0430\u0434\u0440\u0435\u0441, \u043F\u043E\u0447\u0442\u0443, \u043F\u0430\u0440\u043E\u043B\u044C \u0438 \u043A\u043B\u044E\u0447\u0435\u0432\u0443\u044E \u0444\u0440\u0430\u0437\u0443");
      }
      if (this.syncing) throw new Error("\u0414\u043E\u0436\u0434\u0438\u0442\u0435\u0441\u044C \u043E\u043A\u043E\u043D\u0447\u0430\u043D\u0438\u044F \u0441\u0438\u043D\u0445\u0440\u043E\u043D\u0438\u0437\u0430\u0446\u0438\u0438");
      this.token = "";
      this.privateKey = null;
      this.ws?.close();
      this.setStatus("\u0432\u0445\u043E\u0434");
      const serverUrl = this.settings.serverUrl;
      const data = await api(this, "POST", "/api/auth/login", {
        email: this.settings.email,
        password: this.settings.password
      });
      if (this.settings.email.toLowerCase() !== data.user.email || serverUrl !== this.settings.serverUrl) return;
      this.token = data.token;
      this.user = data.user;
      const opened = await VaultCrypto.unlockIdentity(this.settings.passphrase, data.user);
      if (this.token !== data.token) return;
      this.privateKey = opened.privateKey;
      this.folderKeys.clear();
      this.openSocket();
      await this.syncAll();
    } catch (error) {
      this.fail(error);
    }
  }
  openSocket() {
    clearTimeout(this.reconnectTimer);
    if (this.ws) this.ws.close();
    let socket;
    try {
      socket = new WebSocket(wsUrl(this.settings.serverUrl));
    } catch (error) {
      this.fail(error);
      return;
    }
    this.ws = socket;
    socket.addEventListener("open", () => socket.send(JSON.stringify({ type: "auth", token: this.token })));
    socket.addEventListener("message", (event) => {
      let message;
      try {
        message = JSON.parse(event.data);
      } catch {
        return;
      }
      if (message.type === "ready") {
        for (const job of this.jobs()) {
          socket.send(JSON.stringify({ type: "subscribe", folderId: job.folderId }));
        }
      }
      if (message.type === "folder.rotated") this.folderKeys.delete(message.folderId);
      if (message.type === "note.upserted" || message.type === "note.shared" || message.type === "folder.rotated" || message.type === "folder.changed") {
        this.scheduleSync(250);
      }
    });
    socket.addEventListener("close", () => {
      if (this.ws !== socket) return;
      this.setStatus("\u043D\u0435\u0442 \u0441\u0432\u044F\u0437\u0438");
      this.reconnectTimer = setTimeout(() => {
        if (this.token) this.openSocket();
      }, 4e3);
    });
  }
  async syncAll() {
    if (!this.privateKey) return;
    if (this.syncing) {
      this.syncAgain = true;
      return;
    }
    this.syncing = true;
    try {
      do {
        this.syncAgain = false;
        await this.runSync();
      } while (this.syncAgain);
    } catch (error) {
      this.fail(error);
    } finally {
      this.syncing = false;
    }
  }
  async runSync() {
    this.applying = true;
    this.setStatus("\u0441\u0438\u043D\u0445\u0440\u043E\u043D\u0438\u0437\u0430\u0446\u0438\u044F");
    try {
      const listed = await api(this, "GET", "/api/folders?mounts=1");
      this.folderKeys.clear();
      this.folders = listed.folders;
      await this.ensurePersonal(this.folders);
      await this.ensureSharedMappings();
      await this.ensureLocalRoots();
      this.fileRoles.clear();
      await this.syncIncoming();
      if (this.ws?.readyState === 1) {
        for (const job of this.jobs()) this.ws.send(JSON.stringify({ type: "subscribe", folderId: job.folderId }));
      }
      try {
        await this.importGitlab(false);
      } catch (error) {
        if (this.gitlabError !== error.message) {
          this.gitlabError = error.message;
          new Notice(`Hackbit Sync GitLab: ${error.message}`);
        }
      }
      for (const job of this.jobs()) {
        const folder = this.folders.find((item) => item.id === job.folderId);
        if (!folder) continue;
        const key = await this.openKey(folder);
        if (!key) {
          new Notice(`Hackbit Sync: \u0434\u043B\u044F ${job.root || "\u043B\u0438\u0447\u043D\u043E\u0433\u043E \u0445\u0440\u0430\u043D\u0438\u043B\u0438\u0449\u0430"} \u0435\u0449\u0451 \u043D\u0435\u0442 \u043A\u043B\u044E\u0447\u0430`);
          continue;
        }
        if (folder.role === "owner") await this.grantMissing(folder, key);
        await this.syncFolder(folder, key, job.root);
      }
      await this.saveSettings();
      this.lastError = "";
      this.setStatus("\u043F\u043E\u0434\u043A\u043B\u044E\u0447\u0435\u043D\u043E");
    } finally {
      this.applying = false;
    }
  }
  async ensurePersonal(folders) {
    let folder = folders.find((item) => item.id === this.settings.personalFolderId && !item.teamId && !item.subfolder && item.role === "owner");
    if (!folder) folder = folders.find((item) => !item.teamId && !item.subfolder && item.role === "owner");
    if (folder) {
      this.settings.personalFolderId = folder.id;
      return folder;
    }
    const generated = await VaultCrypto.generateFolderKey();
    const name = await VaultCrypto.encryptUtf8(generated.key, "\u041B\u0438\u0447\u043D\u044B\u0435");
    const wrap = await VaultCrypto.wrapFolderKey(generated.raw, this.user.publicKeyJwk);
    const id = VaultCrypto.randomId();
    await api(this, "POST", "/api/folders", {
      id,
      nameIv: name.iv,
      nameCipher: name.ciphertext,
      wraps: [{ userId: this.user.id, ...wrap }]
    });
    this.folderKeys.set(id, generated.key);
    this.settings.personalFolderId = id;
    const created = {
      id,
      teamId: null,
      ownerId: this.user.id,
      role: "owner",
      nameIv: name.iv,
      nameCipher: name.ciphertext,
      wrap
    };
    folders.push(created);
    return created;
  }
  async ensureSharedMappings() {
    let changed = false;
    this.folderMounts.clear();
    const occupied = new Set(this.app.vault.getAllLoadedFiles().map((file) => file.path.toLowerCase()));
    for (const mapping of this.settings.shared) {
      if (mapping.localPath) occupied.add(cleanPath(mapping.localPath).toLowerCase());
    }
    for (const folder of this.folders) {
      if (folder.id === this.settings.personalFolderId) continue;
      if (folder.mount?.parentId === this.settings.personalFolderId && folder.mount.ready) {
        const key2 = await this.openKey(folder);
        const path = key2 && safeRelative(await VaultCrypto.decryptUtf8(key2, folder.mount));
        if (!path) throw new Error("\u041D\u0435 \u0443\u0434\u0430\u043B\u043E\u0441\u044C \u043E\u0442\u043A\u0440\u044B\u0442\u044C \u043F\u0443\u0442\u044C \u043E\u0431\u0449\u0435\u0439 \u043F\u0430\u043F\u043A\u0438");
        const root = path.toLowerCase();
        if (this.jobs().some((job) => job.root && job.folderId !== folder.id && (inRoot(root, job.root.toLowerCase()) || inRoot(job.root.toLowerCase(), root)))) {
          throw new Error(`\u041E\u0431\u0449\u0430\u044F \u043F\u0430\u043F\u043A\u0430 \xAB${path}\xBB \u043F\u0435\u0440\u0435\u0441\u0435\u043A\u0430\u0435\u0442\u0441\u044F \u0441 \u0434\u0440\u0443\u0433\u0438\u043C \u043F\u043E\u0434\u043A\u043B\u044E\u0447\u0451\u043D\u043D\u044B\u043C \u0445\u0440\u0430\u043D\u0438\u043B\u0438\u0449\u0435\u043C`);
        }
        this.folderMounts.set(folder.id, path);
        occupied.add(root);
        continue;
      }
      if (folder.mount) continue;
      if (this.settings.shared.some((item) => item.folderId === folder.id)) continue;
      if (!folder.wrap) continue;
      const key = await this.openKey(folder);
      let name = folder.id.slice(0, 8);
      if (key) {
        try {
          name = await VaultCrypto.decryptUtf8(key, { iv: folder.nameIv, ciphertext: folder.nameCipher });
        } catch {
          name = folder.id.slice(0, 8);
        }
      }
      const base = `Shared/${safeFolderName(name)}`;
      let localPath = base;
      for (let suffix = 1; occupied.has(localPath.toLowerCase()); suffix++) {
        localPath = `${base}-${folder.id.slice(0, 6)}-${suffix}`;
      }
      occupied.add(localPath.toLowerCase());
      this.settings.shared.push({ folderId: folder.id, localPath });
      changed = true;
    }
    if (changed) await this.saveSettings();
  }
  async ensureLocalRoots() {
    const roots = /* @__PURE__ */ new Set();
    for (const job of this.jobs()) {
      if (job.root && this.folders.some((f) => f.id === job.folderId && f.wrap)) roots.add(job.root);
    }
    for (const root of roots) {
      if (!root || this.app.vault.getAbstractFileByPath(root)) continue;
      await this.touchVault(() => ensureParent(this.app.vault, `${root}/.keep`));
    }
  }
  async importGitlab(force) {
    if (!this.settings.gitlabTarget) {
      if (force) new Notice("\u0421\u043D\u0430\u0447\u0430\u043B\u0430 \u0432\u044B\u0431\u0435\u0440\u0438\u0442\u0435 \u0445\u0440\u0430\u043D\u0438\u043B\u0438\u0449\u0435 \u0434\u043B\u044F GitLab");
      return;
    }
    if (!this.privateKey) return;
    if (!force && this.gitlabAt && Date.now() - this.gitlabAt < 5 * 60 * 1e3) return;
    this.gitlabAt = Date.now();
    const status = await api(this, "GET", "/api/integrations/gitlab");
    if (!status.connected) {
      if (force) new Notice("Hackbit Sync: \u043F\u043E\u0434\u043A\u043B\u044E\u0447\u0438\u0442\u0435 GitLab \u0432 \u0432\u0435\u0431-\u0438\u043D\u0442\u0435\u0440\u0444\u0435\u0439\u0441\u0435");
      return;
    }
    const targets = [];
    for (const job of this.jobs()) {
      if (job.personal || job.folderId !== this.settings.gitlabTarget) continue;
      const folder = this.folders.find((item) => item.id === job.folderId);
      if (folder?.wrap && !folder.subfolder && folder.role !== "viewer") targets.push(job);
    }
    if (!targets.length) {
      if (force) new Notice("Hackbit Sync: \u043D\u0435\u0442 \u043E\u0431\u0449\u0438\u0445 \u0445\u0440\u0430\u043D\u0438\u043B\u0438\u0449 \u0434\u043B\u044F \u0438\u043C\u043F\u043E\u0440\u0442\u0430");
      return;
    }
    const data = await api(this, "POST", "/api/integrations/gitlab/import");
    let written = 0;
    for (const job of targets) {
      for (const file of data.files || []) {
        const relative = safeRelative(`GitLab/${file.path}`);
        if (!relative) continue;
        const full = joinPath(job.root, relative);
        const existing = this.app.vault.getAbstractFileByPath(full);
        if (existing instanceof TFile) {
          const current = await this.app.vault.read(existing);
          if (current === file.content) continue;
          await this.touchVault(() => this.app.vault.modify(existing, file.content));
        } else if (!existing) {
          await ensureParent(this.app.vault, full);
          await this.touchVault(() => this.app.vault.create(full, file.content));
        } else {
          continue;
        }
        written += 1;
      }
    }
    if (written) new Notice(`Hackbit Sync: \u0438\u0437 GitLab \u0437\u0430\u043F\u0438\u0441\u0430\u043D\u043E ${written} markdown-\u0444\u0430\u0439\u043B\u043E\u0432`);
    if (data.truncated) new Notice("Hackbit Sync: \u0441\u043F\u0438\u0441\u043E\u043A GitLab \u043E\u0431\u0440\u0435\u0437\u0430\u043D \u043B\u0438\u043C\u0438\u0442\u043E\u043C");
  }
  async openKey(folder) {
    if (this.folderKeys.has(folder.id)) return this.folderKeys.get(folder.id);
    if (!folder.wrap) return null;
    const key = await VaultCrypto.unwrapFolderKey(folder.wrap, this.privateKey);
    this.folderKeys.set(folder.id, key);
    return key;
  }
  async versionKey(current, version) {
    if (!version.folderId) return current;
    const source2 = this.folders.find((folder) => folder.id === version.folderId);
    if (!source2) throw new Error("\u041D\u0435\u0442 \u043A\u043B\u044E\u0447\u0430 \u0434\u043B\u044F \u044D\u0442\u043E\u0439 \u0432\u0435\u0440\u0441\u0438\u0438");
    return this.openKey(source2);
  }
  async grantMissing(folder, key) {
    const ring = await api(this, "GET", `/api/folders/${folder.id}/keyring`);
    const missing = ring.members.filter((member) => !member.hasWrap);
    if (!missing.length) return;
    const raw = await VaultCrypto.exportRaw(key);
    const wraps = [];
    for (const member of missing) {
      wraps.push({ userId: member.id, ...await VaultCrypto.wrapFolderKey(raw, member.publicKeyJwk) });
    }
    await api(this, "POST", `/api/folders/${folder.id}/wraps`, { wraps });
  }
  async contentKey(folderKey, packed) {
    if (packed && packed.keyIv && packed.keyCipher) {
      const raw = await VaultCrypto.decryptBytes(folderKey, { iv: packed.keyIv, ciphertext: packed.keyCipher });
      return VaultCrypto.importFolderKey(raw);
    }
    return folderKey;
  }
  async decodePath(folderKey, packed) {
    const key = await this.contentKey(folderKey, packed);
    return VaultCrypto.decryptUtf8(key, { iv: packed.pathIv, ciphertext: packed.pathCipher });
  }
  async decodeBytes(folderKey, packed) {
    const key = await this.contentKey(folderKey, packed);
    return VaultCrypto.decryptBytes(key, { iv: packed.contentIv, ciphertext: packed.contentCipher });
  }
  async readLocal(file) {
    if (file instanceof TFolder) return { encoding: "dir", bytes: new Uint8Array(), text: "" };
    const ext = String(file.extension || "").toLowerCase();
    if (TEXT_EXT.has(ext)) {
      const text = await this.app.vault.read(file);
      return { encoding: "utf8", bytes: new TextEncoder().encode(text), text };
    }
    const bytes = new Uint8Array(await this.app.vault.readBinary(file));
    return { encoding: "bin", bytes, text: "" };
  }
  async writeLocal(full, encoding, bytes) {
    if (encoding === "dir") {
      if (!this.app.vault.getAbstractFileByPath(full)) {
        await this.touchVault(() => ensureParent(this.app.vault, `${full}/.keep`));
      }
      return;
    }
    await ensureParent(this.app.vault, full);
    const existing = this.app.vault.getAbstractFileByPath(full);
    if (encoding === "bin") {
      const data = bytesOf(bytes);
      if (existing instanceof TFile) await this.touchVault(() => this.app.vault.modifyBinary(existing, data));
      else if (!existing) await this.touchVault(() => this.app.vault.createBinary(full, data));
      return;
    }
    const text = new TextDecoder().decode(bytes);
    if (existing instanceof TFile) await this.touchVault(() => this.app.vault.modify(existing, text));
    else if (!existing) await this.touchVault(() => this.app.vault.create(full, text));
  }
  async syncFolder(folder, key, root) {
    const canWrite = folder.role === "owner" || folder.role === "editor";
    const data = await api(this, "GET", `/api/folders/${folder.id}/notes?mounts=1`);
    if (folder.id === this.settings.personalFolderId && (data.mountIds || []).some((id) => !this.folderMounts.has(id))) {
      this.syncAgain = true;
      return;
    }
    const listedIds = new Set(data.notes.map((note) => note.id));
    const remote = [];
    for (const note of data.notes) {
      let relative;
      let bytes;
      try {
        this.fileRoles.set(note.id, note.role || folder.role);
        if (folder.role === "owner" && note.pendingGrant) {
          const { pending } = await this.call("GET", `/api/notes/${note.id}/grants`);
          for (const person of pending.filter((item) => item.userId)) {
            const raw = await VaultCrypto.exportRaw(await this.contentKey(key, note));
            const wrap = { userId: person.userId, ...await VaultCrypto.wrapFolderKey(raw, person.publicKeyJwk) };
            await this.call("POST", `/api/notes/${note.id}/grants`, { email: person.email, role: person.role, wrap, completeInvite: true });
          }
        }
        relative = safeRelative(await this.decodePath(key, note));
        bytes = await this.decodeBytes(key, note);
      } catch {
        continue;
      }
      if (!relative) continue;
      const encoding = note.encoding || "utf8";
      remote.push({
        id: note.id,
        revision: note.revision,
        relative,
        encoding,
        bytes,
        text: encoding === "utf8" ? new TextDecoder().decode(bytes) : "",
        hash: await VaultCrypto.sha256Bytes(bytes),
        full: joinPath(root, relative),
        serverRelative: relative,
        keyIv: note.keyIv,
        keyCipher: note.keyCipher
      });
    }
    const remoteById = new Map(remote.map((item) => [item.id, item]));
    const index = this.settings.index;
    const privatePaths = /* @__PURE__ */ new Set();
    if (folder.id !== this.settings.personalFolderId && !this.folderMounts.has(folder.id)) {
      for (const meta of Object.values(index)) {
        if (meta.folderId === this.settings.personalFolderId) privatePaths.add(meta.path.toLowerCase());
      }
    }
    const ownsPath = (filePath) => this.ownerJob(filePath)?.folderId === folder.id && !privatePaths.has(filePath.toLowerCase());
    for (const [id, meta] of Object.entries(index)) {
      if (meta.folderId !== folder.id || listedIds.has(id)) continue;
      if (!ownsPath(meta.path)) continue;
      const current = this.app.vault.getAbstractFileByPath(meta.path);
      if (current instanceof TFile) await this.touchVault(() => this.app.vault.delete(current));
      else if (current instanceof TFolder && !(current.children || []).length) {
        await this.touchVault(() => this.app.vault.delete(current));
      }
      delete index[id];
    }
    for (const item of remote) {
      const meta = index[item.id];
      if (meta && meta.path && meta.relative === item.serverRelative && meta.path !== item.full && ownsPath(meta.path) && this.app.vault.getAbstractFileByPath(meta.path)) {
        item.full = meta.path;
        item.relative = relativeOf(root, meta.path) || item.relative;
      }
      if (!ownsPath(item.full)) {
        remoteById.delete(item.id);
        continue;
      }
      let file = this.app.vault.getAbstractFileByPath(item.full);
      if (!file && meta && meta.path !== item.full && ownsPath(meta.path)) {
        const previous = this.app.vault.getAbstractFileByPath(meta.path);
        if (previous instanceof TFile && item.encoding !== "dir") {
          const previousPayload = await this.readLocal(previous);
          if (await VaultCrypto.sha256Bytes(previousPayload.bytes) === meta.hash) {
            await ensureParent(this.app.vault, item.full);
            await this.touchVault(() => this.app.vault.rename(previous, item.full));
            file = this.app.vault.getAbstractFileByPath(item.full);
          }
        }
      }
      const wantedDir = item.encoding === "dir";
      if (wantedDir && file instanceof TFile || !wantedDir && file instanceof TFolder) continue;
      if (!file) {
        const deletedLocally = meta && meta.path === item.full && meta.revision === item.revision;
        if (deletedLocally && canWrite) continue;
        await this.writeLocal(item.full, item.encoding, item.bytes);
        index[item.id] = this.meta(folder.id, item.full, item.relative, item.revision, item.hash, item.encoding);
        continue;
      }
      const localPayload = await this.readLocal(file);
      const localHash = await VaultCrypto.sha256Bytes(localPayload.bytes);
      if (localHash === item.hash) {
        index[item.id] = this.meta(folder.id, item.full, relativeOf(root, item.full) || item.relative, item.revision, item.hash, item.encoding);
        continue;
      }
      const localDirty = !meta || meta.hash !== localHash;
      const remoteNewer = !meta || meta.revision < item.revision;
      if (localDirty && !remoteNewer && !canWrite && this.fileRoles.get(item.id) === "editor") {
        await this.pushNote(folder, key, item.id, item.revision, file, item.relative, localPayload, localHash, index, item);
      } else if (localDirty && (remoteNewer || !canWrite) || !meta) {
        await this.writeConflict(file, localPayload);
        await this.writeLocal(item.full, item.encoding, item.bytes);
        index[item.id] = this.meta(folder.id, item.full, item.relative, item.revision, item.hash, item.encoding);
      } else if (!localDirty && remoteNewer) {
        await this.writeLocal(item.full, item.encoding, item.bytes);
        index[item.id] = this.meta(folder.id, item.full, item.relative, item.revision, item.hash, item.encoding);
      }
    }
    if (!canWrite) return;
    for (const file of this.localEntries(folder.id, root)) {
      if (privatePaths.has(file.path.toLowerCase())) continue;
      const relative = safeRelative(relativeOf(root, file.path));
      if (!relative) continue;
      const payload = await this.readLocal(file);
      if (payload.bytes.length > MAX_BYTES) {
        if (!this.skipNotices.has(file.path)) {
          this.skipNotices.add(file.path);
          new Notice(`Hackbit Sync: ${file.path} \u0431\u043E\u043B\u044C\u0448\u0435 8 \u041C\u0411 \u0438 \u043F\u0440\u043E\u043F\u0443\u0449\u0435\u043D`);
        }
        continue;
      }
      const hash = await VaultCrypto.sha256Bytes(payload.bytes);
      const known = Object.entries(index).find(([, meta]) => meta.folderId === folder.id && meta.path === file.path);
      if (known) {
        const [id, meta] = known;
        const remoteItem = remoteById.get(id);
        if (!remoteItem && listedIds.has(id)) continue;
        if (remoteItem && meta.hash === hash && remoteItem.serverRelative === relative) continue;
        await this.pushNote(folder, key, id, remoteItem ? remoteItem.revision : meta.revision, file, relative, payload, hash, index, remoteItem);
        continue;
      }
      if (remote.some((item) => item.full === file.path)) continue;
      await this.pushNote(folder, key, VaultCrypto.randomId(), 0, file, relative, payload, hash, index, null);
    }
    for (const [id, meta] of Object.entries(index)) {
      if (meta.folderId !== folder.id || !remoteById.has(id)) continue;
      const current = this.app.vault.getAbstractFileByPath(meta.path);
      if (meta.encoding === "dir") {
        if (current instanceof TFolder) continue;
      } else if (current instanceof TFile) continue;
      const remoteItem = remoteById.get(id);
      if (meta.revision !== remoteItem.revision) continue;
      try {
        await api(this, "DELETE", `/api/notes/${id}`, { baseRevision: remoteItem.revision });
        delete index[id];
      } catch (error) {
        if (error.status === 409) this.syncAgain = true;
        else throw error;
      }
    }
  }
  localEntries(folderId, root) {
    const list = [];
    for (const item of this.app.vault.getAllLoadedFiles()) {
      if (!(item instanceof TFile) && !(item instanceof TFolder)) continue;
      if (!item.path || item.path.split("/").some((part) => part.startsWith("."))) continue;
      if (this.ownerJob(item.path)?.folderId !== folderId) continue;
      if (!safeRelative(relativeOf(root, item.path))) continue;
      list.push(item);
    }
    return list;
  }
  meta(folderId, filePath, relative, revision, hash, encoding) {
    return { folderId, path: filePath, relative, revision, hash, encoding: encoding || "utf8" };
  }
  async pushNote(folder, folderKey, id, baseRevision, file, relative, payload, hash, index, remoteItem) {
    let contentKey = folderKey;
    const keyFields = {};
    if (remoteItem && remoteItem.keyIv && remoteItem.keyCipher) {
      contentKey = await this.contentKey(folderKey, remoteItem);
      if (folder.role !== "viewer") {
        keyFields.keyIv = remoteItem.keyIv;
        keyFields.keyCipher = remoteItem.keyCipher;
      }
    }
    const encryptedPath = await VaultCrypto.encryptUtf8(contentKey, relative);
    const encryptedBody = payload.encoding === "bin" ? await VaultCrypto.encryptBytes(contentKey, payload.bytes) : await VaultCrypto.encryptUtf8(contentKey, payload.text || "");
    try {
      const saved = await api(this, "PUT", `/api/notes/${id}`, {
        folderId: folder.id,
        baseRevision,
        ...baseRevision === 0 && folder.id === this.settings.personalFolderId ? { mountIds: [...this.folderMounts.keys()] } : {},
        encoding: payload.encoding,
        pathIv: encryptedPath.iv,
        pathCipher: encryptedPath.ciphertext,
        contentIv: encryptedBody.iv,
        contentCipher: encryptedBody.ciphertext,
        ...keyFields
      });
      index[id] = this.meta(folder.id, file.path, relative, saved.note.revision, hash, payload.encoding);
    } catch (error) {
      if (error.status === 409 && error.data.mountsChanged) {
        this.syncAgain = true;
        return;
      }
      if (error.status === 409 && error.data.note) {
        const note = error.data.note;
        const remoteBytes = await this.decodeBytes(folderKey, note);
        await this.writeConflict(file, payload);
        await this.writeLocal(file.path, note.encoding || payload.encoding, remoteBytes);
        const remoteRelative = safeRelative(await this.decodePath(folderKey, note));
        index[id] = this.meta(
          folder.id,
          file.path,
          remoteRelative || relative,
          note.revision,
          await VaultCrypto.sha256Bytes(remoteBytes),
          note.encoding || payload.encoding
        );
        this.syncAgain = true;
        return;
      }
      throw error;
    }
  }
  async writeConflict(file, payload) {
    if (!(file instanceof TFile) || payload.encoding === "dir") return;
    const target = conflictPath(file.path);
    new Notice(`\u041B\u043E\u043A\u0430\u043B\u044C\u043D\u0430\u044F \u043A\u043E\u043F\u0438\u044F \u0441\u043E\u0445\u0440\u0430\u043D\u0435\u043D\u0430 \xB7 ${target}`);
    await ensureParent(this.app.vault, target);
    if (this.app.vault.getAbstractFileByPath(target)) return;
    if (payload.encoding === "bin") {
      await this.touchVault(() => this.app.vault.createBinary(target, bytesOf(payload.bytes)));
      return;
    }
    await this.touchVault(() => this.app.vault.create(target, payload.text || ""));
  }
};
module.exports = HackbitSyncPlugin;
