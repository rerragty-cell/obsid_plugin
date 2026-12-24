// Shared by the web UI and Obsidian. All plaintext stays on the client.
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory(require("./crypto.js"));
  else root.VaultSharing = factory(root.VaultCrypto);
})(globalThis, function (VaultCrypto) {
  async function openPath(folderKey, packed) {
    let key = folderKey;
    if (packed.keyIv && packed.keyCipher) {
      const raw = await VaultCrypto.decryptBytes(folderKey, { iv: packed.keyIv, ciphertext: packed.keyCipher });
      key = await VaultCrypto.importFolderKey(raw);
    }
    const path = await VaultCrypto.decryptUtf8(key, { iv: packed.pathIv, ciphertext: packed.pathCipher });
    return { path, key };
  }

  function validMountPath(path) {
    return path && !path.includes("\\") && !path.includes("..") &&
      path.split("/").every((part) => part && !part.startsWith(".") && part.length <= 180);
  }

  async function mountSubfolder(parent, path, { api, keyFor, user, progress }) {
    if (parent.role !== "owner" || parent.teamId || parent.subfolder || !validMountPath(path)) {
      throw new Error("Выберите папку в личном хранилище");
    }
    let createdKey;
    const key = await keyFor(parent);
    const listed = await api("/api/folders?mounts=1");
    let child;
    const selected = path.toLowerCase();
    for (const folder of listed.folders) {
      if (folder.mount?.parentId !== parent.id) continue;
      const existingPath = await VaultCrypto.decryptUtf8(await keyFor(folder), folder.mount);
      const existing = existingPath.toLowerCase();
      if (existingPath === path) {
        if (!child?.mount.ready) child = folder;
        continue;
      }
      if (existing === selected || selected.startsWith(`${existing}/`) || existing.startsWith(`${selected}/`)) {
        throw new Error(`Папка пересекается с уже выделенной папкой «${existingPath}»`);
      }
    }
    if (child?.mount.ready) return child;
    if (!child) {
      const generated = await VaultCrypto.generateFolderKey();
      const name = await VaultCrypto.encryptUtf8(generated.key, path.split("/").at(-1));
      const mount = await VaultCrypto.encryptUtf8(generated.key, path);
      const wrap = await VaultCrypto.wrapFolderKey(generated.raw, user.publicKeyJwk);
      const id = VaultCrypto.randomId();
      await api("/api/folders", {
        method: "POST",
        body: {
          id, parentId: parent.id, nameIv: name.iv, nameCipher: name.ciphertext,
          mountIv: mount.iv, mountCipher: mount.ciphertext, wraps: [{ userId: user.id, ...wrap }],
        },
      });
      child = { id };
      createdKey = generated.key;
    }
    const childKey = createdKey || await keyFor(child);
    const data = await api(`/api/folders/${parent.id}/notes?mounts=1&prepareMove=1`);
    const noteIds = [];
    const prefix = `${path}/`;
    for (const note of data.notes) {
      const source = await openPath(key, note);
      const rootEntry = note.encoding === "dir" && source.path === path;
      if (!rootEntry && !source.path.startsWith(prefix)) continue;
      const relative = rootEntry ? "" : source.path.slice(prefix.length);
      if (!rootEntry && !validMountPath(relative)) throw new Error(`Не удалось перенести путь «${source.path}»`);
      const contentKey = note.keyIv ? source.key : childKey;
      const encryptedPath = await VaultCrypto.encryptUtf8(contentKey, relative);
      const bytes = await VaultCrypto.decryptBytes(source.key, { iv: note.contentIv, ciphertext: note.contentCipher });
      const content = await VaultCrypto.encryptBytes(contentKey, bytes);
      const wrapped = note.keyIv ? await VaultCrypto.encryptBytes(childKey, await VaultCrypto.exportRaw(contentKey)) : null;
      await api(`/api/folders/${child.id}/move/${note.id}`, {
        method: "PUT",
        body: {
          baseRevision: note.revision, pathIv: encryptedPath.iv, pathCipher: encryptedPath.ciphertext,
          contentIv: content.iv, contentCipher: content.ciphertext, keyIv: wrapped?.iv, keyCipher: wrapped?.ciphertext,
        },
      });
      noteIds.push(note.id);
      progress(noteIds.length);
    }
    await api(`/api/folders/${child.id}/move`, {
      method: "POST", body: { noteIds, sourceSnapshot: data.sourceSnapshot },
    });
    return child;
  }

  return { mountSubfolder, openPath, validMountPath };
});
