const { Modal, Setting } = require("obsidian");
const VaultCrypto = require("./crypto.js");
const VaultSharing = require("./sharing.js");

const roles = { owner: "Владелец", editor: "Редактор", viewer: "Только чтение" };
function source(folder) {
  if (!folder) return "Доступ отозван · локальная копия сохранена";
  const parts = [];
  if (folder.teamRole) parts.push(`Через команду · ${roles[folder.teamRole]}`);
  if (folder.directRole) parts.push(`Напрямую · ${roles[folder.directRole]}`);
  if (!folder.wrap) parts.push("Ожидание ключа");
  return parts.join(" / ") || roles[folder.role];
}

class AccessModal extends Modal {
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
    if (!p.privateKey) throw new Error("Сначала подключитесь в настройках Hackbit Sync.");
    const f = p.folders.find(item => item.id === t.folderId);
    if (!f && !t.incoming) throw new Error("Нет доступа к этому ресурсу.");
    const role = t.incoming?.role || (t.noteId && p.fileRoles.get(t.noteId)) || f.role;
    root.createEl("span", { cls: "vs-role", text: roles[role] });
    if (t.incoming || f.role !== "owner") {
      root.createEl("p", { text: t.incoming ? "Прямой доступ к одному файлу" : source(f) });
      root.createEl("p", { cls: "vs-description", text: role === "viewer"
        ? "Локальные изменения не отправляются. Доступом управляет владелец."
        : "Можно редактировать содержимое. Доступом управляет владелец." });
      return;
    }
    if (t.prepare) {
      root.createEl("p", { text: "У папки появятся отдельный ключ и список участников. Те, кому открыто всё хранилище, потеряют доступ к этой папке. Прямые права на файлы сохранятся." });
      root.createEl("p", { cls: "vs-description", text: "Путь в Obsidian останется прежним. Выбрать получателя можно после переноса." });
      this.status = root.createEl("p", { attr: { role: "status" } });
      new Setting(root).addButton(btn => btn.setCta().setButtonText("Выделить папку").onClick(() => this.run(async () => {
        if (p.syncing) throw new Error("Дождитесь окончания синхронизации.");
        p.syncing = true;
        try {
          const child = await VaultSharing.mountSubfolder(f, t.path, {
            keyFor: item => p.openKey(item), user: p.user,
            api: (url, opts = {}) => p.call(opts.method || "GET", url, opts.body),
            progress: count => this.status.setText(`Подготовлено объектов · ${count}`),
          });
          t.folderId = child.id;
          t.prepare = false;
        } finally {
          p.syncing = false;
          await p.syncAll();
        }
        await this.draw("Папка выделена. Теперь можно добавить участников.");
      })));
      return;
    }
    this.url = t.noteId ? `/api/notes/${t.noteId}/grants` : `/api/folders/${f.id}/grants`;
    root.createEl("p", { cls: "vs-description", text: t.noteId
      ? "Вы выдаёте доступ к этому файлу и его пути. Права на другие файлы не изменятся."
      : f.subfolder ? "Доступ распространяется на все текущие и будущие файлы этой папки."
      : "Доступ распространяется на всё хранилище, кроме отдельно выделенных папок." });
    const data = await p.call("GET", this.url);
    const { grants } = await p.call("GET", "/api/access");
    const inherited = grants.filter(g => g.folderId === f.id && g.userId !== p.user.id &&
      (g.scope === "inherited" || (t.noteId && g.scope === "folder")));
    root.createEl("h3", { text: "Участники" });
    if (!data.grants.length && !data.pending.length && !inherited.length) {
      root.createEl("p", { cls: "vs-description", text: "Пока доступ есть только у вас." });
    }
    for (const grant of inherited) {
      const via = grant.scope === "inherited" ? "Через команду" : f.subfolder ? "Через папку" : "Через хранилище";
      new Setting(root).setName(grant.email).setDesc(`${via} · ${roles[grant.role]}`);
    }
    for (const person of [...data.grants, ...data.pending]) {
      const status = !person.id ? "Приглашение" : person.hasWrap === false ? "Ожидание ключа" : "Напрямую";
      const line = new Setting(root).setName(person.email).setDesc(`${status} · ${roles[person.role]}`);
      let confirming = false;
      line.addButton(btn => btn.setButtonText(person.id ? "Отозвать" : "Отменить").onClick(() => {
        if (!confirming) {
          confirming = true;
          btn.setWarning().setButtonText("Подтвердить");
          return;
        }
        this.run(async () => {
          if (person.id) await p.call("DELETE", `${this.url}/${person.id}`);
          else await p.call("DELETE", this.url, { email: person.email });
          await this.draw(person.id ? "Прямой доступ отозван. Другие права и ранее скачанные копии сохраняются." : "Приглашение отменено.");
        });
      }));
    }
    root.createEl("h3", { text: "Выдать или изменить доступ" });
    const form = root.createEl("form", { cls: "vs-grant" });
    const email = form.createEl("input", { attr: { type: "email", required: "", placeholder: "Почта участника", "aria-label": "Почта участника" } });
    const select = form.createEl("select", { attr: { "aria-label": "Роль" } });
    for (const value of ["viewer", "editor"]) select.createEl("option", { value, text: roles[value] });
    form.createEl("button", { cls: "mod-cta", text: "Выдать доступ", attr: { type: "submit" } });
    this.status = root.createEl("p", { cls: "vs-message", text: message, attr: { role: "status" } });
    form.addEventListener("submit", event => {
      event.preventDefault();
      this.run(async () => {
        const addr = email.value.trim().toLowerCase();
        if (addr === p.user.email) throw new Error("Вы уже владелец.");
        const result = await p.share(f, t.noteId, addr, select.value);
        await this.draw(result.pending ? "Передайте ссылку получателю. После регистрации подключите Hackbit Sync для выдачи ключа." : "Доступ сохранён.");
        if (result.pending) {
          const link = root.createEl("input", { cls: "vs-link", attr: { readonly: "", "aria-label": "Ссылка для приглашения" } });
          link.value = p.settings.serverUrl.replace(/\/$/, "") + "/#invite=" + encodeURIComponent(result.token);
          link.select();
        }
      });
    });
  }
}

module.exports = { AccessModal, roles, source };
