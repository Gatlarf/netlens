import { get, post, put, upload } from "../api.js";
import { longHint } from "../ui.js";
import { h, clear, toast, timeAgo } from "../util.js";
import { groupByCategory, openSet, remember } from "./plugin_groups.js";
import { confirmText } from "./plugin_browse.js";

// {plugin id: the plugin store's entry} for the installed plugins that have a newer version (kept between redraws)
let waiting = {};
async function checkUpdates(refresh) {
  const data = await get(`/api/plugin-index${refresh ? "?refresh=true" : ""}`);
  waiting = Object.fromEntries((data.plugins || []).filter((p) => p.installed && p.update_available && p.latest).map((p) => [p.id, p]));
  document.dispatchEvent(new CustomEvent("netlens:plugins-changed"));
  return data;
}


// one coloured dot and a short text: green synced, red failed or in trouble, grey off or waiting
function health(p) {
  if (p.problem && !p.status) return "bad";
  if (p.status && !p.status.ok && p.status.reason === "host_down") return "off";       // its host is off: waiting, not failing
  if (p.status && !p.status.ok) return "bad";
  if (p.status && p.status.ok) return p.enabled ? "ok" : "off";
  return "off";
}

// the last sync, in words
function statusCell(p) {
  if (p.problem && !p.status) return h("td", { class: "error plugin-status" }, p.problem);
  if (!p.status) return h("td", { class: "hint plugin-status" }, p.enabled ? "waiting for the first sync" : "");
  if (p.status.ok) return h("td", { class: "hint plugin-status" }, `synced ${timeAgo(p.status.ts)}`);
  if (p.status.reason === "host_down") return h("td", { class: "hint plugin-status" }, `waiting for ${p.status.host_name || p.status.host || "the host"} (offline)`);
  return h("td", { class: "error plugin-status" }, `failed ${timeAgo(p.status.ts)}: ${p.status.error}`);
}

// the running state before the switch: green Running, red Failing or Off
function runCell(p) {
  const waiting = p.enabled && p.status && !p.status.ok && p.status.reason === "host_down";
  const state = !p.enabled ? ["Off", "bad"] : waiting ? ["Waiting", "off"] : health(p) === "bad" ? ["Failing", "bad"] : ["Running", "ok"];
  return h("td", { class: `run run-${state[1]}` }, state[0]);
}

// after a Netlens upgrade: the plugins that may no longer work, with the way out (update them, or go back to the earlier Netlens)
function fillCompat(box, card, compat) {
  clear(box);
  if (!compat || compat.dismissed || !compat.problems.length) return;
  const up = compat.upgrade;
  box.appendChild(h("h3", {}, "Some plugins may not work with this Netlens"));
  box.appendChild(h("p", {}, up ? `Netlens was updated from ${up.from} to ${up.to}. ` : `This is Netlens ${compat.netlens_version}. `,
    "These plugins have a problem that looks related. Update them, or go back to the Netlens version you had before; your data and settings stay."));
  const list = h("ul", {});
  for (const item of compat.problems) {
    const row = h("li", {}, h("strong", {}, `${item.name} ${item.version || ""}`), `: ${item.reason} `);
    if (item.fix) {
      const btn = h("button", { type: "button", class: "btn admin-only" }, `Update to ${item.fix.version}`);
      btn.addEventListener("click", async () => {
        btn.disabled = true;
        try {
          let result;
          try {
            result = await post(`/api/plugin-index/${item.id}/install`, { version: item.fix.version });
          } catch (err) {
            if (err.status !== 409 || !window.confirm(`${err.message}\n\nInstall it anyway?`)) throw err;
            result = await post(`/api/plugin-index/${item.id}/install`, { version: item.fix.version, accept_risk: true });
          }
          toast(`${item.name} updated to ${result.version}`, "success");
          document.dispatchEvent(new CustomEvent("netlens:plugins-changed"));
          fillPluginsCard(card, await get("/api/plugins"));
        } catch (err) {
          toast(err.message || "Could not update the plugin", "error");
          btn.disabled = false;
        }
      });
      row.appendChild(btn);
    } else {
      row.appendChild(h("span", { class: "hint" }, "No newer version in the Plugin store yet."));
    }
    list.appendChild(row);
  }
  box.appendChild(list);
  if (up) box.appendChild(h("p", { class: "hint" }, `To go back: run the Netlens image with the tag ${up.from} (for example codeshrimp-dev/netlens:${up.from}) instead of ${up.to}. Plugins you update here keep working with the older Netlens as well when the Plugin store says so.`));
  const dismiss = h("button", { type: "button", class: "btn linklike admin-only" }, "Dismiss");
  dismiss.addEventListener("click", async () => {
    try {
      await post("/api/plugin-compat/dismiss", {});
      document.dispatchEvent(new CustomEvent("netlens:plugins-changed"));
    } catch (err) {
      toast(err.message || "Could not dismiss", "error");
    }
    clear(box);
  });
  box.appendChild(dismiss);
}

function fillPluginsCard(card, data, notice = null) {
  clear(card);
  card.appendChild(h("h2", {}, "Plugin manager"));
  card.appendChild(h("p", { class: "hint" },
    "Plugins connect Netlens to routers and hypervisors. Each one reports what is connected to what, and Netlens shows it on the map and in the hierarchy. " +
    "Turn a plugin on or off here; its own settings are on its page in the menu. Tick Auto-update to let Netlens install new reviewed versions of a plugin by itself."));
  if (data.isolation && data.isolation.mode === "local") {
    card.appendChild(h("p", { class: "warn-note admin-only" }, "Plugins run inside the Netlens container. A plugin is code from somebody else, and there it could read the encryption key and the database. " +
      "For a company, run the plugin runner (a separate container that holds none of Netlens' secrets): see the documentation “Plugin runner”."));
  } else if (data.isolation) {
    card.appendChild(h("p", { class: "hint" }, "Plugins run in a separate plugin runner container, which holds none of Netlens' secrets."));
  }
  const compatBox = h("div", { class: "baseline-box compat-box" });
  card.appendChild(compatBox);
  get("/api/plugin-compat").then((compat) => fillCompat(compatBox, card, compat)).catch(() => {});

  // a timeout now and then is normal behind a reverse proxy: a plugin is a problem only after this many failed syncs in a row
  const graceBox = h("div", { class: "inline-setting" });
  card.appendChild(graceBox);
  get("/api/plugin-settings").then((s) => {
    const input = h("input", { type: "number", min: "1", max: "48", value: String(s.failure_grace), class: "admin-only inline-number", "aria-label": "Failed syncs in a row" });
    const save = h("button", { type: "button", class: "btn admin-only" }, "Save");
    save.addEventListener("click", async () => {
      try {
        const res = await put("/api/plugin-settings", { failure_grace: Number(input.value) });
        input.value = String(res.failure_grace);
        toast("Saved", "success");
      } catch (err) {
        toast(err.message || "Could not save", "error");
      }
    });
    graceBox.append(h("label", {}, "Report a plugin as a problem after "), input, " failed syncs in a row ", save,
      h("span", { class: "hint" }, " Syncs run after every scan, so 3 is about 45 minutes with the usual 15-minute scan. A refused login is always reported at once."));
    // the certificate authorities of the company: plugins then trust devices whose certificate was made by them, without switching "Verify TLS certificate" off
    const caArea = h("textarea", { rows: "4", class: "w-xl mono admin-only", id: "plugin-ca", placeholder: "-----BEGIN CERTIFICATE-----", spellcheck: "false" });
    caArea.value = s.ca_certs || "";
    const caSave = h("button", { type: "button", class: "btn admin-only" }, "Save");
    const caCount = h("span", { class: "hint" }, s.ca_count ? ` ${s.ca_count} certificate${s.ca_count === 1 ? "" : "s"} saved.` : " None saved.");
    caSave.addEventListener("click", async () => {
      try {
        const res = await put("/api/plugin-settings", { ca_certs: caArea.value });
        caArea.value = res.ca_certs || "";
        caCount.textContent = res.ca_count ? ` ${res.ca_count} certificate${res.ca_count === 1 ? "" : "s"} saved.` : " None saved.";
        toast("Saved", "success");
      } catch (err) {
        toast(err.message || "Could not save", "error");
      }
    });
    graceBox.after(h("div", { class: "inline-setting" }, h("label", { for: "plugin-ca" }, "Certificate authorities that plugins trust"), h("div", {}, caArea),
      h("div", {}, caSave, caCount), longHint("Paste the certificate of your own certification authority (PEM text, only the -----BEGIN CERTIFICATE----- blocks, never a private key). Every plugin then accepts devices whose certificate was issued by it, with the host name still checked, in addition to the usual authorities. That is safer than switching “Verify TLS certificate” off for a plugin. A device with a self-signed certificate of its own is better pinned by its fingerprint where the plugin offers that.")));
  }).catch(() => {});

  if ((data.missing || []).length) {
    // settings that came back with a restore, for plugins whose files are not here (a new data folder): installing keeps them
    const box = h("div", { class: "baseline-box" });
    box.appendChild(h("p", { class: "error" }, "Not installed here, but their settings are saved (for example after a restore). Install them again and the settings come back."));
    for (const m of data.missing) {
      const row = h("p", {}, h("strong", {}, m.id), m.version ? ` ${m.version} ` : " ");
      if (m.source === "index") {
        const btn = h("button", { type: "button", class: "btn admin-only" }, "Install again from the index");
        btn.addEventListener("click", async () => {
          btn.disabled = true;
          try {
            let result;
            try {
              result = await post(`/api/plugin-index/${m.id}/install`, {});
            } catch (err) {
              if (err.status !== 409 || !window.confirm(`${err.message}\n\nInstall it anyway?`)) throw err;
              result = await post(`/api/plugin-index/${m.id}/install`, { accept_risk: true });
            }
            toast(`${m.id} ${result.version} installed with its saved settings`, "success");
            document.dispatchEvent(new CustomEvent("netlens:plugins-changed"));
            fillPluginsCard(card, await get("/api/plugins"));
          } catch (err) {
            toast(err.message || "Could not install it", "error");
            btn.disabled = false;
          }
        });
        row.appendChild(btn);
      } else {
        row.appendChild(h("span", { class: "hint" }, "was uploaded as a file: upload the .zip again below"));
      }
      box.appendChild(row);
    }
    card.appendChild(box);
  }

  // one collapsible table per category; a category with a failing plugin opens by itself, and with few plugins everything is open
  const open = openSet("installed");
  const groups = groupByCategory([...data.plugins].sort((a, b) => a.name.localeCompare(b.name)), data.categories);
  const roomy = data.plugins.length <= 8;
  if (data.plugins.length > 8) {
    const all = h("button", { type: "button", class: "btn linklike" }, "Open all");
    const none = h("button", { type: "button", class: "btn linklike" }, "Close all");
    const set = (state) => () => card.querySelectorAll("details.pcat").forEach((d) => { d.open = state; });
    all.addEventListener("click", set(true));
    none.addEventListener("click", set(false));
    card.appendChild(h("p", { class: "hint" }, `${data.plugins.length} plugins · ${data.plugins.filter((p) => p.enabled && health(p) !== "bad").length} running `, all, " ", none));
  }
  const check = h("button", { type: "button", class: "btn admin-only" }, "Check for updates");
  const waitingCount = Object.keys(waiting).length;
  check.addEventListener("click", async () => {
    check.disabled = true;
    try {
      const idx = await checkUpdates(true);
      const n = Object.keys(waiting).length;
      toast(idx.index && idx.index.stale ? "The plugin store could not be reached; showing the last copy" : n ? `${n} plugin update${n === 1 ? "" : "s"} available` : "All your plugins are up to date", n ? "success" : "info");
    } catch (err) {
      toast(err.message || "Could not check for updates", "error");
    }
    fillPluginsCard(card, data, notice);
  });
  card.appendChild(h("p", {}, check, " ", h("span", { class: "hint" }, waitingCount ? `${waitingCount} update${waitingCount === 1 ? "" : "s"} available` : "Looks in the Plugin store for newer versions of the plugins you have.")));
  for (const group of groups) {
    const failing = group.items.filter((p) => health(p) === "bad").length;
    const on = group.items.filter((p) => p.enabled && health(p) !== "bad").length;
    const section = h("details", { class: "pcat", "data-category": group.id });
    section.open = roomy || failing > 0 || open.has(group.id);
    section.appendChild(h("summary", { class: "pcat-head" }, h("span", { class: "pcat-name" }, group.label), h("span", { class: "pcat-count" }, String(group.items.length)),
      h("span", { class: "pcat-names" }, group.items.map((p) => p.name).join(", ")),
      h("span", { class: `pcat-note${failing ? " bad" : ""}` }, failing ? `${failing} failing` : `${on} running`)));
    remember(section, open, group.id);
    const table = h("table", { class: "data plist" });          // no header: name, version, status and the switch speak for themselves
    const body = h("tbody");
    for (const p of group.items) {
      const toggle = h("button", { type: "button", class: "btn" }, p.enabled ? "Turn off" : "Turn on");
      toggle.disabled = !p.version;
      toggle.addEventListener("click", async () => {
        toggle.disabled = true;
        try {
          await put(`/api/plugins/${p.id}`, { enabled: !p.enabled });
          toast(p.enabled ? `${p.name} turned off` : `${p.name} turned on`, "success");
        } catch (err) {
          toast(err.message || "Could not change the plugin", "error");
        }
        document.dispatchEvent(new CustomEvent("netlens:plugins-changed"));
        try {
          fillPluginsCard(card, await get("/api/plugins"));
        } catch (err) {
          toast(err.message || "Could not refresh the list", "error");
        }
      });
      let auto = h("td", {});
      if (p.auto_update_possible) {                      // only plugins installed from the Plugin store can update themselves
        const box = h("input", { type: "checkbox", class: "admin-only" });
        box.checked = !!p.auto_update;
        box.addEventListener("change", async () => {
          try {
            await put(`/api/plugin-index/${p.id}/auto-update`, { enabled: box.checked });
            toast(box.checked ? `${p.name} will update itself` : `${p.name} no longer updates itself`, "success");
          } catch (err) {
            box.checked = !box.checked;
            toast(err.message || "Could not change it", "error");
          }
        });
        auto = h("td", { title: "Install new reviewed or verified versions of this plugin automatically" }, h("label", { class: "inline" }, box, " Auto-update"));
      }
      const news = waiting[p.id];
      let upgrade = null;
      if (news) {
        upgrade = h("button", { type: "button", class: "btn primary admin-only", title: news.latest.changelog || "" }, `Update to ${news.latest.version}`);
        upgrade.addEventListener("click", async () => {
          if (!window.confirm(confirmText(news, news.latest))) return;
          upgrade.disabled = true;
          try {
            const res = await post(`/api/plugin-index/${p.id}/install`, { version: news.latest.version, accept_risk: news.latest.review.level === "community" });
            toast(`${p.name} updated to ${res.version}`, "success");
            delete waiting[p.id];
          } catch (err) {
            toast(err.message || "Update failed", "error");
          }
          document.dispatchEvent(new CustomEvent("netlens:plugins-changed"));
          try { fillPluginsCard(card, await get("/api/plugins")); } catch (err) { toast(err.message || "Could not refresh the list", "error"); }
        });
      }
      body.appendChild(h("tr", {},
        h("td", {}, h("a", { href: `#/settings/plugin-${p.id}` }, p.name)),
        h("td", {}, p.version || ""),
        statusCell(p),
        runCell(p),
        auto,
        h("td", {}, upgrade, upgrade ? " " : null, toggle)));
    }
    table.appendChild(body);
    section.appendChild(h("div", { class: "table-wrap" }, table));
    card.appendChild(section);
  }

  card.appendChild(h("h3", {}, "Install a plugin"));
  if (notice) card.appendChild(h("p", { class: notice.error ? "error" : "hint" }, notice.text));
  card.appendChild(h("p", { class: "hint" },
    "Upload a plugin as a .zip file. Warning: a plugin is Python code that runs inside Netlens with its rights. It is isolated in its own process " +
    "but that is not a sandbox, so only install plugins from sources you trust and read the code first. A new plugin stays off until you turn it on."));
  const fileInput = h("input", { type: "file", accept: ".zip,application/zip", name: "plugin_file" });
  const uploadBtn = h("button", { type: "button", class: "btn" }, "Upload plugin");
  const resultEl = h("p", { class: "hint" }, "");
  card.appendChild(h("div", { class: "field" }, fileInput));
  card.appendChild(h("div", { class: "button-row" }, uploadBtn, h("a", { class: "btn", href: "#/settings/plugin-browse" }, "Plugin store")));
  card.appendChild(resultEl);

  uploadBtn.addEventListener("click", async () => {
    const file = fileInput.files && fileInput.files[0];
    if (!file) {
      resultEl.textContent = "Choose a .zip file first.";
      resultEl.className = "error";
      return;
    }
    uploadBtn.disabled = true;
    resultEl.textContent = "";
    try {
      let result;
      try {
        result = await upload("/api/plugins", file);
      } catch (err) {
        if (err.status === 422 && /already installed/.test(err.message || "")) {
          if (!window.confirm(`${err.message}\n\nReplace it? Its settings are kept.`)) throw err;
          result = await upload("/api/plugins?replace=true", file);
        } else {
          throw err;
        }
      }
      toast(`${result.name} ${result.replaced ? "replaced" : "installed"}`, "success");
      document.dispatchEvent(new CustomEvent("netlens:plugins-changed"));
      fillPluginsCard(card, await get("/api/plugins"), {
        text: `${result.name} ${result.version} is installed (SHA-256 ${result.sha256}). It is off until you turn it on.`,
      });
      return;
    } catch (err) {
      resultEl.textContent = err.message || "Upload failed";
      resultEl.className = "error";
    }
    uploadBtn.disabled = false;
  });

  card.appendChild(h("h3", {}, "Write your own"));
  card.appendChild(h("p", {}, h("a", { href: "/api/plugins/example.zip", download: "" }, "Download example plugin"), " · ", h("a", { href: "#/settings/plugin-guide" }, "Read the plugin guide")));
}

export async function buildPluginsCard() {
  const card = h("div", { class: "card" });
  try { await checkUpdates(false); } catch (e) { /* the store may be off or unreachable: the list still works */ }
  fillPluginsCard(card, await get("/api/plugins"));
  return card;
}
