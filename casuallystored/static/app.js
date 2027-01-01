/* CasuallyStored · Client Studio Controller */

const state = {
  csrf: "",
  guardWall: null,
  items: [],
  activeView: "vault",
  activeCat: "all",
  searchQuery: "",
  revealedIds: new Set(),
  genMode: "password",
  genValue: "",
  gen: {
    mode: "password",
    length: 20,
    use_lower: true,
    use_upper: true,
    use_digits: true,
    use_symbols: true,
    min_lower: 4,
    min_upper: 4,
    min_digits: 3,
    min_symbols: 2,
    exclude_ambiguous: true,
    word_count: 5,
    separator: "-",
    capitalize: true,
    include_number: true,
  },
  auditReport: null,
  hibpReport: null,
  auditTab: "leaked",
  clipTimer: null,
  clipClearAt: 0,
  totpTick: null,
  mockTotp: null,
  idleRemainingSec: 600,
  urlWasAutoFilled: false,
  paletteIdx: 0,
  paletteHits: [],
};

const CAT_ICON = {
  login: "i-login",
  card: "i-card",
  api_key: "i-terminal",
  note: "i-note",
  passkey: "i-passkey",
};

const CAT_LABEL = {
  login: "Login",
  card: "Card",
  api_key: "API Key",
  note: "Note",
  passkey: "Passkey",
};

/* Built-in default service catalog (automatically overridden by URLs you save in your own vault!) */
const DEFAULT_SERVICES = [
  { title: "Google", url: "https://www.google.com" },
  { title: "Gmail", url: "https://mail.google.com" },
  { title: "GitHub", url: "https://github.com" },
  { title: "Discord", url: "https://discord.com" },
  { title: "Instagram", url: "https://www.instagram.com" },
  { title: "Reddit", url: "https://www.reddit.com" },
  { title: "YouTube", url: "https://www.youtube.com" },
  { title: "X (Twitter)", url: "https://x.com" },
  { title: "LinkedIn", url: "https://www.linkedin.com" },
  { title: "Amazon", url: "https://www.amazon.com" },
  { title: "Netflix", url: "https://www.netflix.com" },
  { title: "Spotify", url: "https://open.spotify.com" },
  { title: "Notion", url: "https://www.notion.so" },
  { title: "Figma", url: "https://www.figma.com" },
  { title: "Cloudflare", url: "https://dash.cloudflare.com" },
  { title: "AWS", url: "https://console.aws.amazon.com" },
  { title: "Vercel", url: "https://vercel.com" },
  { title: "ChatGPT", url: "https://chatgpt.com" },
  { title: "OpenAI", url: "https://platform.openai.com" },
  { title: "Proton", url: "https://account.proton.me" },
  { title: "Steam", url: "https://store.steampowered.com" },
  { title: "PayPal", url: "https://www.paypal.com" },
  { title: "Stripe", url: "https://dashboard.stripe.com" },
  { title: "Microsoft", url: "https://account.microsoft.com" },
  { title: "Apple", url: "https://account.apple.com" },
  { title: "Slack", url: "https://slack.com" },
];

const $ = (id) => document.getElementById(id);

function esc(str) {
  return String(str ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

/* Normalize typed domains cleanly: "google.in" -> "https://google.in" */
function normalizeUrl(raw) {
  const s = String(raw || "").trim();
  if (!s) return "";
  if (/^https?:\/\//i.test(s)) return s;
  if (/^[a-z0-9-]+(\.[a-z0-9-]+)+(\/.*)?$/i.test(s)) return `https://${s}`;
  return s;
}

function formatCountdown(secs) {
  const s = Math.max(0, Math.floor(secs));
  const m = Math.floor(s / 60);
  const rem = s % 60;
  return `${String(m).padStart(2, "0")}:${String(rem).padStart(2, "0")}`;
}

/* --- SMART ADAPTIVE SERVICE & USERNAME MEMORY (Learned from encrypted vault) --- */
function buildServiceMemory() {
  const map = new Map();
  DEFAULT_SERVICES.forEach((svc) => {
    map.set(svc.title.toLowerCase(), { title: svc.title, url: svc.url, learned: false });
  });
  // Overlay user's own saved items (sorted oldest->newest so most recent preference wins!)
  const sorted = [...state.items].sort((a, b) => String(a.updated_at || "").localeCompare(String(b.updated_at || "")));
  sorted.forEach((it) => {
    const title = (it.title || "").trim();
    const url = normalizeUrl(it.url || "");
    if (!title || !url) return;
    const key = title.toLowerCase();
    map.set(key, { title, url, learned: true });
    // Also map first word if user named entry "Google Work" -> updates/adds exact key, and if exact "Google" -> overrides Google default!
    const firstWord = key.split(/[\s·\-–]+/)[0];
    if (firstWord && map.has(firstWord) && key === firstWord) {
      map.set(firstWord, { title, url, learned: true });
    }
  });
  return Array.from(map.values());
}

function buildUsernameMemory() {
  const freq = new Map();
  state.items.forEach((it) => {
    const u = (it.username || "").trim();
    if (!u) return;
    const prev = freq.get(u) || { value: u, count: 0, last: "" };
    prev.count += 1;
    if ((it.updated_at || "") > prev.last) prev.last = it.updated_at || "";
    freq.set(u, prev);
  });
  return Array.from(freq.values()).sort((a, b) => b.count - a.count || b.last.localeCompare(a.last));
}

function getTitleSuggestions(query) {
  const q = query.trim().toLowerCase();
  if (!q) return [];
  const all = buildServiceMemory();
  const starts = [];
  const contains = [];
  all.forEach((s) => {
    const tl = s.title.toLowerCase();
    if (tl.startsWith(q)) starts.push(s);
    else if (tl.includes(q) || s.url.toLowerCase().includes(q)) contains.push(s);
  });
  // Prioritize learned entries first within starts/contains
  starts.sort((a, b) => Number(b.learned) - Number(a.learned));
  contains.sort((a, b) => Number(b.learned) - Number(a.learned));
  const merged = [...starts, ...contains].slice(0, 5);

  // If user typed a brand-new single word not in catalog, offer smart .com completion
  if (!merged.length && /^[a-z0-9-]{2,28}$/i.test(q)) {
    const nice = q.charAt(0).toUpperCase() + q.slice(1);
    merged.push({ title: nice, url: `https://www.${q}.com`, learned: false, generated: true });
  }
  return merged;
}

function getUsernameSuggestions(query) {
  const q = query.trim().toLowerCase();
  const all = buildUsernameMemory();
  if (!q) return all.slice(0, 5);
  return all.filter((u) => u.value.toLowerCase().includes(q) && u.value.toLowerCase() !== q).slice(0, 5);
}

/* Toggle password visibility AND swap the eye / eye-off SVG icon visibly */
function syncPasswordEye(inputEl, btnEl, visible) {
  if (!inputEl || !btnEl) return;
  inputEl.type = visible ? "text" : "password";
  btnEl.setAttribute("aria-pressed", String(visible));
  btnEl.classList.toggle("is-active", visible);
  btnEl.title = visible ? "Hide password" : "Show password";
  const useEl = btnEl.querySelector("use");
  if (useEl) useEl.setAttribute("href", visible ? "#i-eye-off" : "#i-eye");
}

function togglePasswordEye(inputEl, btnEl) {
  syncPasswordEye(inputEl, btnEl, inputEl.type === "password");
}

function syncPillToggle(checkboxEl, btnEl) {
  if (!checkboxEl || !btnEl) return;
  btnEl.setAttribute("aria-pressed", String(checkboxEl.checked));
}

async function api(path, opts = {}) {
  const method = opts.method || "GET";
  const headers = { Accept: "application/json", ...(opts.headers || {}) };
  if (method !== "GET") {
    headers["X-CasuallyStored-CSRF"] = state.csrf;
  }
  if (opts.body !== undefined) {
    headers["Content-Type"] = "application/json";
  }
  const res = await fetch(path, {
    method,
    headers,
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
    cache: "no-store",
  });
  const data = await res.json().catch(() => ({}));
  if (res.status === 423) {
    showGuardWall(true);
    throw new Error(data.error || "Vault locked by Guard Wall.");
  }
  if (!res.ok) {
    throw new Error(data.error || `Request failed (${res.status})`);
  }
  // Sync authoritative remaining countdown only when server returns guard_wall or on explicit write
  if (data.guard_wall) {
    state.guardWall = data.guard_wall;
    state.idleRemainingSec = data.guard_wall.auto_lock_remaining_sec ?? state.idleRemainingSec;
    if ($("autolock-label")) $("autolock-label").textContent = formatCountdown(state.idleRemainingSec);
  }
  return data;
}

/* --- TOAST & TIMED CLIPBOARD AUTO-CLEAR --- */
let toastHideTimeout = null;
function showToast(msg, { isSecret = false } = {}) {
  const bar = $("toast-bar");
  const msgEl = $("toast-msg");
  const clearBtn = $("toast-clear-btn");
  clearTimeout(toastHideTimeout);
  clearInterval(state.clipTimer);
  bar.hidden = false;

  if (!isSecret) {
    msgEl.textContent = msg;
    clearBtn.hidden = true;
    toastHideTimeout = setTimeout(() => { bar.hidden = true; }, 3200);
    return;
  }

  const secs = state.guardWall?.settings?.clipboard_clear_seconds || 30;
  state.clipClearAt = Date.now() + secs * 1000;
  clearBtn.hidden = false;
  const update = () => {
    const left = Math.max(0, Math.ceil((state.clipClearAt - Date.now()) / 1000));
    if (left <= 0) {
      clearInterval(state.clipTimer);
      navigator.clipboard?.writeText("").catch(() => {});
      msgEl.textContent = "Clipboard cleared by Guard Wall";
      clearBtn.hidden = true;
      toastHideTimeout = setTimeout(() => { bar.hidden = true; }, 2200);
    } else {
      msgEl.textContent = `${msg} · clearing in ${left}s`;
    }
  };
  update();
  state.clipTimer = setInterval(update, 1000);
}

async function copyText(text, label, isSecret = true) {
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    showToast(`Copied ${label}`, { isSecret });
  } catch {
    showToast("Clipboard permission denied", { isSecret: false });
  }
}

/* --- STRENGTH METER & LIVE REUSE CHECK --- */
function paintStrength(fillEl, labelEl, analysis) {
  if (!analysis || !fillEl || !labelEl) return;
  const colors = { empty: "#d8cfc2", weak: "#a64438", fair: "#c27d38", good: "#4f7a58", excellent: "#3e6847" };
  fillEl.style.width = `${Math.max(4, analysis.score)}%`;
  fillEl.style.background = colors[analysis.tier] || "#4f7a58";
  labelEl.textContent = `${analysis.label} · ${analysis.entropy_bits} bits`;
}

function checkModalPasswordReuse(pw) {
  const box = $("item-reuse-warn");
  const txt = $("item-reuse-text");
  if (!box || !txt) return;
  const val = (pw || "").trim();
  const currentId = $("item-id").value;
  if (!val) { box.hidden = true; return; }
  const dupes = state.items.filter((it) => !it.archived && it.id !== currentId && it.password === val);
  if (!dupes.length) { box.hidden = true; return; }
  const names = dupes.slice(0, 2).map((d) => d.title).join(", ");
  const extra = dupes.length > 2 ? ` +${dupes.length - 2} more` : "";
  txt.textContent = `Already used in ${dupes.length} other ${dupes.length === 1 ? "entry" : "entries"} (${names}${extra}) — consider generating a unique secret.`;
  box.hidden = false;
}

/* --- GUARD WALL LOCK / UNLOCK --- */
function showGuardWall(lockedOnly = false) {
  $("guard-wall-screen").hidden = false;
  $("app-shell").hidden = true;
  state.items = [];
  state.revealedIds.clear();
  clearInterval(state.totpTick);

  const gw = state.guardWall || {};
  const initMode = !gw.initialized && !lockedOnly;
  $("gw-mode-badge").textContent = initMode ? "FIRST-TIME SETUP · GUARD WALL" : "GUARD WALL LOCKED";
  $("gw-title").textContent = initMode ? "Create your master passphrase" : "Unlock your local vault";
  $("gw-subtitle").textContent = initMode
    ? "Derives your 256-bit vault key locally using scrypt. Keep this passphrase safe — it is never stored."
    : "Enter your master passphrase to decrypt your vault key in memory.";
  $("gw-confirm-wrap").hidden = !initMode;
  $("gw-confirm").required = initMode;
  $("gw-submit-label").textContent = initMode ? "Initialize Encrypted Vault" : "Unlock Vault";
  $("gw-count-pill").hidden = initMode;
  if (!initMode) {
    $("gw-item-count").textContent = `${gw.item_count || 0} encrypted entries`;
  }
  $("gw-passphrase").value = "";
  $("gw-confirm").value = "";
  syncPasswordEye($("gw-passphrase"), $("gw-toggle-vis"), false);
  $("gw-error").hidden = true;
  $("gw-passphrase").focus();
}

const VALID_VIEWS = new Set(["vault", "totp", "generator", "audit", "backups", "settings"]);

function buildRouteHash(view, sub = "") {
  if (!sub || (view === "vault" && sub === "all") || (view === "backups" && sub === "export") || (view === "settings" && sub === "policies")) {
    return `#${view}`;
  }
  return `#${view}/${sub}`;
}

function parseRouteHash() {
  const raw = (location.hash || "").replace(/^#\/?/, "").trim();
  if (!raw) return { view: "vault", sub: "" };
  const [v, sub = ""] = raw.split("/");
  return { view: VALID_VIEWS.has(v) ? v : "vault", sub };
}

function applyRouteFromHash() {
  const { view, sub } = parseRouteHash();
  switchView(view, { pushHistory: false, sub });
}

async function enterStudio() {
  $("guard-wall-screen").hidden = true;
  $("app-shell").hidden = false;
  applySettingsUI();
  applyRouteFromHash();
  await Promise.all([loadItems(), runGenerate(), loadAudit(), loadBackups(), loadEvents()]);
  startLiveTicker();
}

function applySettingsUI() {
  const s = state.guardWall?.settings || {};
  document.body.classList.toggle("density-compact", s.ui_density === "compact");
  if ($("set-autolock")) $("set-autolock").value = String(s.auto_lock_minutes || 10);
  if ($("set-clipboard")) $("set-clipboard").value = String(s.clipboard_clear_seconds || 30);
  if ($("set-density")) $("set-density").value = s.ui_density || "comfortable";
  if ($("set-strict")) $("set-strict").checked = s.guard_wall_strict !== false;
  state.idleRemainingSec = state.guardWall?.auto_lock_remaining_sec ?? ((s.auto_lock_minutes || 10) * 60);
  $("autolock-label").textContent = formatCountdown(state.idleRemainingSec);
  const mins = Number(s.auto_lock_minutes || 10);
  document.querySelectorAll("[data-quick-lock]").forEach((btn) => {
    btn.classList.toggle("active", Number(btn.dataset.quickLock) === mins);
  });
  if (s.generator_preset) {
    state.gen = { ...state.gen, ...s.generator_preset };
    state.genMode = state.gen.mode || "password";
    syncGeneratorUI();
  }
}

/* --- VIEW SWITCHING & BROWSER HISTORY ROUTING --- */
function switchView(view, { pushHistory = true, sub = "" } = {}) {
  if (!VALID_VIEWS.has(view)) view = "vault";
  state.activeView = view;
  document.querySelectorAll(".view").forEach((el) => { el.hidden = el.id !== `view-${view}`; });
  document.querySelectorAll(".nav-item").forEach((btn) => { btn.classList.toggle("active", btn.dataset.view === view); });

  // Restore sub-tab if specified in route hash
  if (view === "vault" && sub) {
    const tab = document.querySelector(`#vault-cat-tabs [data-cat="${sub}"]`);
    if (tab) {
      state.activeCat = sub;
      document.querySelectorAll("#vault-cat-tabs .pill-tab").forEach((b) => b.classList.toggle("active", b === tab));
      renderVault();
    }
  } else if (view === "audit" && sub) {
    const tile = document.querySelector(`#audit-stat-strip [data-audit-tab="${sub}"]`);
    if (tile) {
      state.auditTab = sub;
      document.querySelectorAll("#audit-stat-strip .stat-tile").forEach((b) => b.classList.toggle("active", b === tile));
    }
  } else if (view === "backups" && sub) {
    const tab = document.querySelector(`#backup-tabs [data-bk-tab="${sub}"]`);
    if (tab) {
      document.querySelectorAll("#backup-tabs .pill-tab").forEach((b) => b.classList.toggle("active", b === tab));
      $("bk-panel-export").hidden = sub !== "export";
      $("bk-panel-csv").hidden = sub !== "csv";
    }
  } else if (view === "settings" && sub) {
    const tab = document.querySelector(`#settings-tabs [data-set-tab="${sub}"]`);
    if (tab) {
      document.querySelectorAll("#settings-tabs .pill-tab").forEach((b) => b.classList.toggle("active", b === tab));
      ["policies", "passphrase", "events"].forEach((k) => { $(`set-panel-${k}`).hidden = sub !== k; });
    }
  }

  if (pushHistory) {
    const targetHash = buildRouteHash(view, sub);
    if (location.hash !== targetHash) {
      history.pushState({ view, sub }, "", targetHash);
    }
  } else if (!location.hash) {
    history.replaceState({ view, sub }, "", buildRouteHash(view, sub));
  }

  if (view === "audit") loadAudit();
  if (view === "backups") loadBackups();
  if (view === "settings") loadEvents();
  if (view === "totp") renderTotpView();
}

/* --- VAULT CRUD & RENDER --- */
async function loadItems() {
  const data = await api("/api/items?include_archived=1");
  state.items = data.items || [];
  if (data.guard_wall) { state.guardWall = data.guard_wall; applySettingsUI(); }
  const activeCount = state.items.filter((i) => !i.archived).length;
  const totpCount = state.items.filter((i) => !i.archived && i.totp && !i.totp.error).length;
  $("nav-count-all").textContent = String(activeCount);
  $("nav-count-totp").textContent = String(totpCount);
  if ($("stat-entries")) $("stat-entries").textContent = String(activeCount);
  if ($("stat-totp")) $("stat-totp").textContent = String(totpCount);
  renderVault();
  if (state.activeView === "totp") renderTotpView();
}

function filteredItems() {
  const q = state.searchQuery.trim().toLowerCase();
  return state.items.filter((it) => {
    if (state.activeCat === "archived") {
      if (!it.archived) return false;
    } else {
      if (it.archived) return false;
      if (state.activeCat === "favorites" && !it.favorite) return false;
      if (!["all", "favorites"].includes(state.activeCat) && it.category !== state.activeCat) return false;
    }
    if (!q) return true;
    const hay = [it.title, it.username, it.url, it.notes, ...(it.tags || [])].join(" ").toLowerCase();
    return hay.includes(q);
  });
}

function renderVault() {
  const grid = $("vault-grid");
  const empty = $("vault-empty");
  const list = filteredItems();
  empty.hidden = list.length > 0;
  if (!list.length) { grid.innerHTML = ""; return; }

  grid.innerHTML = list.map((it) => {
    const ic = CAT_ICON[it.category] || "i-key";
    const revealed = state.revealedIds.has(it.id);
    const hasPw = Boolean(it.password);
    const secretDisplay = !hasPw
      ? (it.card_number ? (revealed ? esc(it.card_number) : "•••• •••• •••• " + esc(it.card_number.slice(-4))) : esc(it.notes?.slice(0, 48) || "Encrypted record"))
      : (revealed ? esc(it.password) : "••••••••••••••••");
    const tierBadge = it.strength
      ? `<span class="mono-badge ${it.strength.tier === "weak" ? "danger" : it.strength.tier === "fair" ? "peach" : "sage"}">${esc(it.strength.label)}</span>`
      : `<span class="mono-badge">${esc(CAT_LABEL[it.category] || it.category)}</span>`;
    const totpPill = it.totp && !it.totp.error
      ? `<button type="button" class="mono-badge lav" data-copy-totp="${it.id}" title="Copy 2FA code">2FA ${esc(it.totp.formatted)}</button>`
      : "";
    const tagsHtml = (it.tags || []).slice(0, 3).map((t) => `<span class="tag-chip">${esc(t)}</span>`).join("");
    const safeUrl = /^https?:\/\//i.test(it.url || "") ? it.url : "";

    return `
      <article class="entry-card">
        <div class="entry-top">
          <div class="entry-title-wrap">
            <div class="entry-icon cat-${esc(it.category)}"><svg class="ic"><use href="#${ic}"/></svg></div>
            <div style="min-width:0">
              <h3 class="entry-title">${esc(it.title)}</h3>
              <div class="entry-sub">${esc(it.username || it.url || CAT_LABEL[it.category])}</div>
            </div>
          </div>
          <div style="display:flex;gap:.2rem;align-items:center">
            ${safeUrl ? `<a class="star-btn" href="${esc(safeUrl)}" target="_blank" rel="noopener noreferrer" title="Open ${esc(safeUrl)}"><svg class="ic-sm"><use href="#i-external"/></svg></a>` : ""}
            <button type="button" class="star-btn ${it.favorite ? "fav" : ""}" data-fav="${it.id}" title="Toggle favorite">
              <svg class="ic"><use href="#i-star"/></svg>
            </button>
          </div>
        </div>

        <div class="entry-secret-row">
          <span class="secret-text">${secretDisplay}</span>
          <button type="button" class="icon-btn ${revealed ? "is-active" : ""}" style="width:30px;height:30px" data-reveal="${it.id}" title="${revealed ? "Hide" : "Reveal"}">
            <svg class="ic-sm"><use href="#${revealed ? "i-eye-off" : "i-eye"}"/></svg>
          </button>
        </div>

        <div class="entry-meta-row">
          <div class="entry-tags">${tagsHtml}</div>
          <div style="display:flex;gap:.35rem;align-items:center">${totpPill}${tierBadge}</div>
        </div>

        <div class="entry-actions">
          ${it.username ? `<button type="button" class="btn-mini" data-copy-user="${it.id}"><svg class="ic-sm"><use href="#i-copy"/></svg> User</button>` : ""}
          ${(hasPw || it.card_number) ? `<button type="button" class="btn-mini" data-copy-secret="${it.id}"><svg class="ic-sm"><use href="#i-key"/></svg> ${hasPw ? "Password" : "Card"}</button>` : ""}
          <button type="button" class="btn-mini" data-edit="${it.id}"><svg class="ic-sm"><use href="#i-edit"/></svg> Edit</button>
        </div>
      </article>
    `;
  }).join("");

  grid.querySelectorAll("[data-reveal]").forEach((b) => {
    b.onclick = () => {
      const id = b.dataset.reveal;
      if (state.revealedIds.has(id)) state.revealedIds.delete(id);
      else state.revealedIds.add(id);
      renderVault();
    };
  });
  grid.querySelectorAll("[data-copy-user]").forEach((b) => {
    b.onclick = () => {
      const it = state.items.find((x) => x.id === b.dataset.copyUser);
      if (it) copyText(it.username, "username", false);
    };
  });
  grid.querySelectorAll("[data-copy-secret]").forEach((b) => {
    b.onclick = () => {
      const it = state.items.find((x) => x.id === b.dataset.copySecret);
      if (it) copyText(it.password || it.card_number, it.password ? "password" : "card number", true);
    };
  });
  grid.querySelectorAll("[data-copy-totp]").forEach((b) => {
    b.onclick = () => {
      const it = state.items.find((x) => x.id === b.dataset.copyTotp);
      if (it?.totp?.code) copyText(it.totp.code, "2FA code", true);
    };
  });
  grid.querySelectorAll("[data-edit]").forEach((b) => {
    b.onclick = () => openItemModal(state.items.find((x) => x.id === b.dataset.edit));
  });
  grid.querySelectorAll("[data-fav]").forEach((b) => {
    b.onclick = async () => {
      const it = state.items.find((x) => x.id === b.dataset.fav);
      if (!it) return;
      await api(`/api/items/${it.id}`, { method: "PUT", body: { favorite: !it.favorite } });
      await loadItems();
    };
  });
}

/* --- 2FA / TOTP AUTHENTICATOR STUDIO --- */
function paintMockTotp() {
  const m = state.mockTotp;
  if (!m) return;
  const dash = 125.6;
  const offset = dash * (1 - m.remaining / (m.period || 30));
  $("totp-mock-issuer").textContent = `OFFLINE TOTP · ${m.algorithm} · ${m.digits} DIGITS`;
  $("totp-mock-title").textContent = $("totp-service-name").value.trim() || "Verified TOTP Token";
  $("totp-mock-code").textContent = m.formatted;
  $("totp-mock-rem").textContent = `${m.remaining}s`;
  $("totp-mock-ring").style.strokeDashoffset = offset.toFixed(1);
  $("totp-mock-ring").style.stroke = m.remaining <= 6 ? "#d97a6c" : "#9ec4a5";
  $("btn-copy-mock-totp").hidden = false;
}

function renderTotpView() {
  const grid = $("totp-grid");
  const list = state.items.filter((i) => !i.archived && i.totp && !i.totp.error);
  if (!list.length) {
    grid.innerHTML = `<div class="card" style="grid-column:1/-1"><p class="muted" style="margin:0;font-size:.9rem">No saved vault entries have a 2FA secret yet — paste one above and click <strong>Save 2FA to Vault</strong>.</p></div>`;
    return;
  }
  grid.innerHTML = list.map((it) => {
    const rem = it.totp.remaining;
    const per = it.totp.period || 30;
    const dash = 125.6;
    const offset = dash * (1 - rem / per);
    const stroke = rem <= 6 ? "#a64438" : "#4f7a58";
    return `
      <div class="totp-card" data-totp-copy="${esc(it.totp.code)}">
        <div>
          <div style="font-weight:500">${esc(it.title)}</div>
          <div class="entry-sub">${esc(it.username || "TOTP 2FA")}</div>
          <div class="totp-code-big">${esc(it.totp.formatted)}</div>
        </div>
        <div class="totp-ring-wrap">
          <svg viewBox="0 0 48 48">
            <circle cx="24" cy="24" r="20" fill="none" stroke="#e9dfd0" stroke-width="4" />
            <circle cx="24" cy="24" r="20" fill="none" stroke="${stroke}" stroke-width="4" stroke-linecap="round" stroke-dasharray="${dash}" stroke-dashoffset="${offset.toFixed(1)}" />
          </svg>
          <span>${rem}s</span>
        </div>
      </div>
    `;
  }).join("");
  grid.querySelectorAll("[data-totp-copy]").forEach((el) => {
    el.onclick = () => copyText(el.dataset.totpCopy, "2FA code", true);
  });
}

function startLiveTicker() {
  clearInterval(state.totpTick);
  state.totpTick = setInterval(() => {
    if ($("app-shell").hidden) return;
    // Live idle countdown in topbar
    if (state.idleRemainingSec > 0) {
      state.idleRemainingSec -= 1;
      $("autolock-label").textContent = formatCountdown(state.idleRemainingSec);
      if (state.idleRemainingSec === 0) {
        api("/api/status").then((st) => {
          state.guardWall = st;
          if (!st.unlocked) showGuardWall(true);
          else applySettingsUI();
        }).catch(() => {});
      }
    }
    let needRefresh = false;
    state.items.forEach((it) => {
      if (it.totp && !it.totp.error) {
        it.totp.remaining -= 1;
        if (it.totp.remaining <= 0) needRefresh = true;
      }
    });
    if (state.mockTotp) {
      state.mockTotp.remaining -= 1;
      if (state.mockTotp.remaining <= 0 && $("totp-test-input").value.trim()) {
        verifyMockTotp().catch(() => {});
      } else {
        paintMockTotp();
      }
    }
    if (needRefresh) {
      loadItems().catch(() => {});
    } else if (state.activeView === "totp") {
      renderTotpView();
    }
  }, 1000);
}

async function verifyMockTotp() {
  const errEl = $("totp-test-err");
  errEl.hidden = true;
  const secret = $("totp-test-input").value.trim();
  if (!secret) {
    errEl.textContent = "Enter a Base32 key or otpauth:// URI first.";
    errEl.hidden = false;
    return null;
  }
  const res = await api("/api/totp/preview", { method: "POST", body: { secret } });
  state.mockTotp = res;
  paintMockTotp();
  return res;
}

/* --- GENERATOR STUDIO (Exact per-class counts + Saved Default Rule) --- */
function syncGeneratorUI() {
  const g = state.gen;
  state.genMode = g.mode || "password";
  document.querySelectorAll("#gen-mode-tabs .pill-tab").forEach((b) => {
    b.classList.toggle("active", b.dataset.genMode === state.genMode);
  });
  const isPass = state.genMode === "passphrase";
  $("gen-controls-password").hidden = isPass;
  $("gen-controls-passphrase").hidden = !isPass;
  $("gen-char-toggles").hidden = state.genMode !== "password";
  $("gen-ambig-row").hidden = state.genMode !== "password";

  if (state.genMode === "pin") { $("gen-length").min = 4; $("gen-length").max = 12; }
  else if (state.genMode === "token") { $("gen-length").min = 16; $("gen-length").max = 48; }
  else { $("gen-length").min = 8; $("gen-length").max = 64; }

  const requiredMin = state.genMode === "password"
    ? (g.use_upper ? g.min_upper : 0) + (g.use_lower ? g.min_lower : 0) + (g.use_digits ? g.min_digits : 0) + (g.use_symbols ? g.min_symbols : 0)
    : 0;
  if (state.genMode === "password" && g.length < Math.max(8, requiredMin)) {
    g.length = Math.min(64, Math.max(8, requiredMin));
  }

  $("gen-length").value = String(g.length);
  $("gen-length-val").textContent = state.genMode === "token" ? `${g.length} bytes` : `${g.length} chars`;
  $("gen-words").value = String(g.word_count);
  $("gen-words-val").textContent = `${g.word_count} words`;
  $("gen-sep").value = g.separator || "-";

  [["upper", "use_upper", "min_upper"], ["lower", "use_lower", "min_lower"], ["digits", "use_digits", "min_digits"], ["symbols", "use_symbols", "min_symbols"]].forEach(([k, uKey, mKey]) => {
    const on = Boolean(g[uKey]);
    $(`sw-${k}`).setAttribute("aria-pressed", String(on));
    $(`rule-card-${k}`).classList.toggle("is-off", !on);
    $(`min-${k}-val`).textContent = String(on ? g[mKey] : 0);
  });
  $("btn-gen-no-ambig").setAttribute("aria-pressed", String(Boolean(g.exclude_ambiguous)));
  $("btn-gen-cap").setAttribute("aria-pressed", String(Boolean(g.capitalize)));
  $("btn-gen-num").setAttribute("aria-pressed", String(Boolean(g.include_number)));

  const fill = Math.max(0, g.length - requiredMin);
  $("gen-rule-summary").textContent = `Min ${requiredMin} required · ${fill} random fill`;
}

async function runGenerate() {
  syncGeneratorUI();
  const res = await api("/api/generator", { method: "POST", body: { ...state.gen } });
  state.genValue = res.value;
  $("gen-output").textContent = res.value;
  paintStrength($("gen-strength-fill"), $("gen-strength-label"), res.analysis);
  $("gen-crack-time").textContent = `Est. crack time: ${res.analysis.crack_time}`;
}

/* --- GUARD WALL AUDIT + HIBP BREACH SCAN --- */
function paintAuditScore() {
  const report = state.auditReport;
  if (!report) return;
  const leakedCnt = state.hibpReport?.breached_count || 0;
  const score = Math.max(0, report.score - Math.min(60, leakedCnt * 25));
  const isDanger = leakedCnt > 0 || score < 55;
  const isWarn = !isDanger && score < 85;

  const navBadge = $("nav-audit-score");
  navBadge.textContent = `${score}`;
  navBadge.classList.toggle("is-danger", isDanger);
  navBadge.classList.toggle("is-warn", isWarn);

  if ($("stat-score")) $("stat-score").textContent = `${score} / 100`;
  const statTile = $("stat-score-tile");
  if (statTile) {
    statTile.classList.remove("t-sage", "t-apricot", "t-danger");
    statTile.classList.add(isDanger ? "t-danger" : isWarn ? "t-apricot" : "t-sage");
  }

  $("audit-score-num").textContent = String(score);
  const ring = $("audit-ring-fg");
  const circ = 314;
  ring.style.strokeDashoffset = String(circ * (1 - score / 100));
  ring.style.stroke = isDanger ? "#a64438" : isWarn ? "#c26c33" : "#4f7a58";

  const hero = $("audit-hero-card");
  if (hero) {
    hero.classList.toggle("is-danger", isDanger);
    hero.classList.toggle("is-warn", isWarn);
  }

  const heroImg = $("audit-hero-img");
  if (heroImg) {
    const nextSrc = (isDanger || isWarn)
      ? "/static/assets/mascots/mascot-audit-alert.png?v=1"
      : "/static/assets/mascots/mascot-audit-shield.png?v=2";
    const nextAlt = (isDanger || isWarn)
      ? "Casual User pointing at security alert triangle"
      : "Casual User pointing at checkmark shield";
    if (!heroImg.getAttribute("src")?.startsWith(nextSrc.split("?")[0])) {
      heroImg.src = nextSrc;
    }
    heroImg.alt = nextAlt;
  }

  const alertPill = $("audit-alert-pill");
  const alertText = $("audit-alert-text");
  if (alertPill && alertText) {
    if (isDanger) {
      alertPill.hidden = false;
      alertPill.className = "audit-alert-pill is-danger";
      alertText.textContent = leakedCnt > 0 ? "Leak Alert · Rotate Now" : "Security Alert · Fix Now";
    } else if (isWarn) {
      alertPill.hidden = false;
      alertPill.className = "audit-alert-pill is-warn";
      alertText.textContent = "Action Needed · Fix Issues";
    } else {
      alertPill.hidden = true;
    }
  }

  if (leakedCnt > 0) {
    $("audit-status-title").textContent = `${leakedCnt} Leaked Password${leakedCnt === 1 ? "" : "s"} Found`;
  } else {
    const titles = { ready: "Vault Ready", strong: "Guard Wall Strong", fair: "Room to Harden", attention: "Action Recommended" };
    $("audit-status-title").textContent = titles[report.status] || "Vault Audit";
  }
  $("audit-status-desc").textContent = `Scanned ${report.total_items} active entries (${report.password_items} with passwords) locally in memory.`;
}

async function loadAudit() {
  const report = await api("/api/audit");
  state.auditReport = report;
  if (report.hibp_report) {
    state.hibpReport = report.hibp_report;
  } else {
    state.hibpReport = null;
  }
  const leakedCnt = state.hibpReport?.breached_count || 0;
  $("cnt-leaked").textContent = state.hibpReport
    ? (leakedCnt > 0 ? `! ${leakedCnt}` : String(leakedCnt))
    : "—";
  $("tile-leaked").classList.toggle("is-danger", leakedCnt > 0);
  const note = $("hibp-status-note");
  if (note) {
    if (!state.hibpReport) {
      note.textContent = "HIBP check is on-demand (sends only first 5 SHA-1 chars — never your password).";
    } else if (leakedCnt > 0) {
      note.textContent = `Checked ${state.hibpReport.checked_items} password(s) via ${state.hibpReport.checked_prefixes} prefix(es) — ${leakedCnt} exposed in public breaches!`;
    } else {
      note.textContent = `Checked ${state.hibpReport.checked_items} password(s) via ${state.hibpReport.checked_prefixes} prefix(es) — 0 leaked passwords found.`;
    }
  }
  $("cnt-weak").textContent = String(report.counts.weak);
  $("cnt-reused").textContent = String(report.counts.reused);
  $("cnt-stale").textContent = String(report.counts.stale);
  $("cnt-http").textContent = String(report.counts.http);
  $("cnt-no2fa").textContent = String(report.counts.missing_2fa);
  if ($("tile-weak")) $("tile-weak").classList.toggle("is-warn", report.counts.weak > 0);
  if ($("tile-reused")) $("tile-reused").classList.toggle("is-warn", report.counts.reused > 0);
  if ($("tile-http")) $("tile-http").classList.toggle("is-warn", report.counts.http > 0);
  if ($("tile-stale")) $("tile-stale").classList.toggle("is-warn", report.counts.stale > 0);
  paintAuditScore();
  renderAuditFindings();
}

async function runHibpAudit() {
  const btn = $("btn-hibp-audit");
  const note = $("hibp-status-note");
  btn.disabled = true;
  btn.querySelector("span").textContent = "Checking HIBP...";
  note.textContent = "Querying Have I Been Pwned via k-Anonymity (5-char SHA-1 prefixes only)...";
  try {
    const res = await api("/api/breach/audit", { method: "POST" });
    state.hibpReport = res;
    $("cnt-leaked").textContent = res.breached_count > 0 ? `! ${res.breached_count}` : String(res.breached_count);
    $("tile-leaked").classList.toggle("is-danger", res.breached_count > 0);
    note.textContent = res.breached_count > 0
      ? `Checked ${res.checked_items} password(s) via ${res.checked_prefixes} prefix(es) — ${res.breached_count} exposed in public breaches!`
      : `Checked ${res.checked_items} password(s) via ${res.checked_prefixes} prefix(es) — 0 leaked passwords found.`;
    state.auditTab = "leaked";
    document.querySelectorAll("#audit-stat-strip .stat-tile").forEach((b) => {
      b.classList.toggle("active", b.dataset.auditTab === "leaked");
    });
    paintAuditScore();
    renderAuditFindings();
    showToast(res.breached_count > 0 ? `Warning: ${res.breached_count} leaked password(s) detected` : "HIBP check complete — 0 leaked passwords");
  } catch (err) {
    note.textContent = err.message;
    showToast(err.message);
  } finally {
    btn.disabled = false;
    btn.querySelector("span").textContent = "Check Leaked Passwords";
  }
}

function renderAuditFindings() {
  const container = $("audit-findings-list");
  if (state.auditTab === "leaked") {
    if (!state.hibpReport) {
      container.innerHTML = `<p class="muted" style="margin:0;font-size:.9rem">Click <strong>Check Leaked Passwords</strong> above to run a private k-Anonymity Have I Been Pwned scan across your vault.</p>`;
      return;
    }
    const list = state.hibpReport.findings || [];
    if (!list.length) {
      container.innerHTML = `<p class="muted" style="margin:0;font-size:.9rem">All checked vault passwords are clean — none appear in Have I Been Pwned breach lists.</p>`;
      return;
    }
    container.innerHTML = list.map((f) => `
      <div class="finding-row is-leaked">
        <div>
          <span class="finding-tag is-danger"><svg class="ic-sm"><use href="#i-alert"/></svg>Leaked</span>
          <strong style="font-weight:500;color:var(--danger)">${esc(f.title)}</strong>
          <div class="entry-sub" style="color:var(--danger)">${esc(f.username || "")} ${f.username ? "·" : ""} ${esc(f.reason)}</div>
        </div>
        <button type="button" class="btn btn-danger" data-fix-id="${f.id}">Replace Now</button>
      </div>
    `).join("");
    container.querySelectorAll("[data-fix-id]").forEach((b) => {
      b.onclick = () => {
        const it = state.items.find((x) => x.id === b.dataset.fixId);
        if (it) openItemModal(it);
      };
    });
    return;
  }

  const list = state.auditReport?.findings?.[state.auditTab] || [];
  if (!list.length) {
    container.innerHTML = `<p class="muted" style="margin:0;font-size:.9rem">No issues detected in this category. Guard Wall looks clean.</p>`;
    return;
  }
  const isWarnTab = ["weak", "reused", "http", "stale"].includes(state.auditTab);
  container.innerHTML = list.map((f) => {
    const detail = f.reason || (f.reuse_count ? `Reused across ${f.reuse_count} entries` : f.age_days ? `Last changed ${f.age_days} days ago` : f.url || "No TOTP 2FA secret saved");
    const badge = isWarnTab ? `<span class="finding-tag is-warn"><svg class="ic-sm"><use href="#i-alert"/></svg>Fix</span>` : "";
    return `
      <div class="finding-row${isWarnTab ? " is-warn" : ""}">
        <div>
          ${badge}<strong style="font-weight:500">${esc(f.title)}</strong>
          <div class="entry-sub">${esc(f.username || "")} ${f.username ? "·" : ""} ${esc(detail)}</div>
        </div>
        <button type="button" class="btn btn-soft" data-fix-id="${f.id}">Fix Entry</button>
      </div>
    `;
  }).join("");
  container.querySelectorAll("[data-fix-id]").forEach((b) => {
    b.onclick = () => {
      const it = state.items.find((x) => x.id === b.dataset.fixId);
      if (it) openItemModal(it);
    };
  });
}

/* --- BACKUPS & EVENTS --- */
async function loadBackups() {
  const data = await api("/api/backups");
  const list = $("backup-list");
  const items = data.backups || [];
  if (!items.length) {
    list.innerHTML = `<p class="muted" style="margin:0;font-size:.88rem">No encrypted backups saved yet.</p>`;
    return;
  }
  list.innerHTML = items.map((b) => `
    <div class="backup-row">
      <div>
        <strong class="mono-sm">${esc(b.filename)}</strong>
        <div class="entry-sub">${(b.size_bytes / 1024).toFixed(1)} KB · ${esc(b.modified_at)}</div>
      </div>
      <button type="button" class="btn btn-soft" data-restore-file="${esc(b.filename)}">Restore</button>
    </div>
  `).join("");
  list.querySelectorAll("[data-restore-file]").forEach((btn) => {
    btn.onclick = async () => {
      const pw = prompt(`Enter passphrase for ${btn.dataset.restoreFile}:`);
      if (!pw) return;
      try {
        const res = await api("/api/backups/restore", { method: "POST", body: { filename: btn.dataset.restoreFile, passphrase: pw } });
        showToast(`Restored ${res.imported} encrypted entries`);
        await loadItems();
      } catch (err) {
        alert(err.message);
      }
    };
  });
}

async function loadEvents() {
  const data = await api("/api/events");
  const list = $("events-list");
  list.innerHTML = (data.events || []).map((ev) => `
    <div class="event-row">
      <div><span class="mono-badge">${esc(ev.action)}</span> <span style="margin-left:.4rem">${esc(ev.detail)}</span></div>
      <span class="mono-sm muted">${esc(ev.created_at)}</span>
    </div>
  `).join("");
}

/* --- AUTOCOMPLETE WIDGETS (Title -> URL & Username/Email) --- */
function wireTitleAutocomplete() {
  const input = $("item-title");
  const urlInput = $("item-url");
  const menu = $("ac-title-menu");
  let activeIdx = 0;
  let currentList = [];

  function hide() { menu.hidden = true; currentList = []; }

  function apply(choice) {
    input.value = choice.title;
    if (!urlInput.value.trim() || state.urlWasAutoFilled) {
      urlInput.value = normalizeUrl(choice.url);
      state.urlWasAutoFilled = true;
    }
    hide();
  }

  function render() {
    currentList = getTitleSuggestions(input.value);
    if (!currentList.length) { hide(); return; }
    activeIdx = Math.min(activeIdx, currentList.length - 1);
    menu.hidden = false;
    menu.innerHTML = currentList.map((s, idx) => `
      <button type="button" class="ac-opt ${idx === activeIdx ? "active" : ""}" data-ac-idx="${idx}">
        <span class="ac-opt-main">
          <span class="ac-opt-title">${esc(s.title)} ${s.learned ? '<span class="mono-badge sage" style="margin-left:.3rem">learned</span>' : ""}</span>
          <span class="ac-opt-sub">${esc(s.url)}</span>
        </span>
        ${idx === 0 ? '<span class="ac-opt-kbd">Tab</span>' : ""}
      </button>
    `).join("");
    menu.querySelectorAll("[data-ac-idx]").forEach((btn) => {
      btn.onmousedown = (e) => {
        e.preventDefault();
        apply(currentList[Number(btn.dataset.acIdx)]);
      };
    });
  }

  input.addEventListener("input", () => {
    activeIdx = 0;
    render();
  });
  input.addEventListener("keydown", (e) => {
    if (menu.hidden || !currentList.length) return;
    if (e.key === "ArrowDown") { e.preventDefault(); activeIdx = (activeIdx + 1) % currentList.length; render(); }
    else if (e.key === "ArrowUp") { e.preventDefault(); activeIdx = (activeIdx - 1 + currentList.length) % currentList.length; render(); }
    else if (e.key === "Tab" || e.key === "Enter") {
      e.preventDefault();
      apply(currentList[activeIdx]);
      if (e.key === "Tab") $("item-username").focus();
    } else if (e.key === "Escape") { hide(); }
  });
  input.addEventListener("blur", () => setTimeout(hide, 140));
  urlInput.addEventListener("input", () => { state.urlWasAutoFilled = false; });
  urlInput.addEventListener("blur", () => {
    if (urlInput.value.trim()) urlInput.value = normalizeUrl(urlInput.value);
  });
}

function wireUsernameAutocomplete() {
  const input = $("item-username");
  const menu = $("ac-user-menu");
  let activeIdx = 0;
  let currentList = [];

  function hide() { menu.hidden = true; currentList = []; }

  function apply(choice) {
    input.value = choice.value;
    hide();
  }

  function render() {
    currentList = getUsernameSuggestions(input.value);
    if (!currentList.length) { hide(); return; }
    activeIdx = Math.min(activeIdx, currentList.length - 1);
    menu.hidden = false;
    menu.innerHTML = currentList.map((u, idx) => `
      <button type="button" class="ac-opt ${idx === activeIdx ? "active" : ""}" data-u-idx="${idx}">
        <span class="ac-opt-main">
          <span class="ac-opt-title">${esc(u.value)}</span>
          <span class="ac-opt-sub">Used in ${u.count} ${u.count === 1 ? "entry" : "entries"}</span>
        </span>
        ${idx === 0 ? '<span class="ac-opt-kbd">Tab</span>' : ""}
      </button>
    `).join("");
    menu.querySelectorAll("[data-u-idx]").forEach((btn) => {
      btn.onmousedown = (e) => {
        e.preventDefault();
        apply(currentList[Number(btn.dataset.uIdx)]);
      };
    });
  }

  input.addEventListener("focus", () => { activeIdx = 0; render(); });
  input.addEventListener("input", () => { activeIdx = 0; render(); });
  input.addEventListener("keydown", (e) => {
    if (menu.hidden || !currentList.length) return;
    if (e.key === "ArrowDown") { e.preventDefault(); activeIdx = (activeIdx + 1) % currentList.length; render(); }
    else if (e.key === "ArrowUp") { e.preventDefault(); activeIdx = (activeIdx - 1 + currentList.length) % currentList.length; render(); }
    else if (e.key === "Tab" || e.key === "Enter") {
      e.preventDefault();
      apply(currentList[activeIdx]);
      if (e.key === "Tab") $("item-password").focus();
    } else if (e.key === "Escape") { hide(); }
  });
  input.addEventListener("blur", () => setTimeout(hide, 140));
}

/* --- CTRL+K QUICK COMMAND PALETTE --- */
function openPalette() {
  if ($("app-shell").hidden) return;
  const dlg = $("palette-dialog");
  $("palette-input").value = "";
  state.paletteIdx = 0;
  renderPalette("");
  dlg.showModal();
  $("palette-input").focus();
}

function renderPalette(query) {
  const q = query.trim().toLowerCase();
  const actions = [
    { icon: "i-plus", title: "New Vault Entry", sub: "Add encrypted login, card, or note", badge: "Action", run: () => openItemModal() },
    { icon: "i-key", title: "Open Password Generator", sub: "Generate high-entropy passwords & passphrases", badge: "Tool", run: () => switchView("generator") },
    { icon: "i-clock", title: "Open 2FA Authenticator", sub: "Live RFC 6238 one-time codes", badge: "Tool", run: () => switchView("totp") },
    { icon: "i-shield", title: "Run Guard Wall Audit", sub: "Scan for weak, reused, or aged credentials", badge: "Audit", run: () => switchView("audit") },
    { icon: "i-lock", title: "Lock Vault Now", sub: "Zero encryption key in memory", badge: "Guard Wall", run: () => $("btn-lock-now").click() },
  ];
  const entries = state.items
    .filter((i) => !i.archived)
    .map((it) => ({
      icon: CAT_ICON[it.category] || "i-key",
      title: it.title,
      sub: it.username || it.url || CAT_LABEL[it.category],
      badge: it.password ? "Copy Password" : "Open Entry",
      run: () => {
        if (it.password) copyText(it.password, `${it.title} password`, true);
        else openItemModal(it);
      },
    }));

  const combined = [...entries, ...actions].filter((x) => !q || x.title.toLowerCase().includes(q) || x.sub.toLowerCase().includes(q));
  state.paletteHits = combined.slice(0, 10);
  state.paletteIdx = Math.min(state.paletteIdx, Math.max(0, state.paletteHits.length - 1));

  const ul = $("palette-list");
  if (!state.paletteHits.length) {
    ul.innerHTML = `<li style="padding:.85rem;color:var(--muted);font-size:.86rem">No matching vault entries or actions.</li>`;
    return;
  }
  ul.innerHTML = state.paletteHits.map((h, i) => `
    <li>
      <button type="button" class="palette-item ${i === state.paletteIdx ? "active" : ""}" data-pal-idx="${i}">
        <span class="palette-item-left">
          <svg class="ic muted-ic"><use href="#${h.icon}"/></svg>
          <span>
            <span class="palette-item-title">${esc(h.title)}</span><br/>
            <span class="palette-item-sub">${esc(h.sub)}</span>
          </span>
        </span>
        <span class="mono-badge">${esc(h.badge)}</span>
      </button>
    </li>
  `).join("");
  ul.querySelectorAll("[data-pal-idx]").forEach((btn) => {
    btn.onclick = () => {
      const hit = state.paletteHits[Number(btn.dataset.palIdx)];
      $("palette-dialog").close();
      if (hit) hit.run();
    };
  });
}

/* --- ADD / EDIT ITEM MODAL --- */
function syncModalCategory() {
  const cat = $("item-category").value;
  $("grp-card").hidden = cat !== "card";
  $("grp-totp").hidden = cat === "card" || cat === "note";
  $("grp-login").hidden = cat === "note";
}

function openItemModal(item = null, prefillPassword = "") {
  const dlg = $("item-dialog");
  $("item-id").value = item ? item.id : "";
  $("modal-title").textContent = item ? "Edit Encrypted Entry" : "New Vault Entry";
  $("item-title").value = item?.title || "";
  $("item-category").value = item?.category || "login";
  $("item-username").value = item?.username || "";
  $("item-url").value = item?.url || "";
  state.urlWasAutoFilled = false;
  $("item-password").value = item ? (item.password || "") : prefillPassword;
  syncPasswordEye($("item-password"), $("btn-item-eye"), false);
  $("item-totp").value = item?.totp_secret || "";
  $("item-card-holder").value = item?.card_holder || "";
  $("item-card-number").value = item?.card_number || "";
  $("item-card-expiry").value = item?.card_expiry || "";
  $("item-card-cvv").value = item?.card_cvv || "";
  $("item-tags").value = (item?.tags || []).join(", ");
  $("item-favorite").checked = Boolean(item?.favorite);
  $("item-archived").checked = Boolean(item?.archived);
  syncPillToggle($("item-favorite"), $("btn-toggle-fav"));
  syncPillToggle($("item-archived"), $("btn-toggle-arch"));
  $("item-notes").value = item?.notes || "";
  $("btn-delete-item").hidden = !item;
  $("ac-title-menu").hidden = true;
  $("ac-user-menu").hidden = true;
  $("item-breach-banner").hidden = true;
  syncModalCategory();
  scoreField($("item-password").value, $("item-strength-fill"), $("item-strength-label"));
  checkModalPasswordReuse($("item-password").value);
  dlg.showModal();
  $("item-title").focus();
}

async function scoreField(pw, fillEl, labelEl) {
  if (!pw) {
    fillEl.style.width = "0%";
    labelEl.textContent = "—";
    return;
  }
  const res = await api("/api/score", { method: "POST", body: { password: pw } }).catch(() => null);
  if (res) paintStrength(fillEl, labelEl, res);
}

/* --- BOOTSTRAP --- */
async function bootstrap() {
  const data = await api("/api/bootstrap");
  state.csrf = data.csrf_token;
  state.guardWall = data.guard_wall;

  if (state.guardWall.unlocked) {
    await enterStudio();
  } else {
    showGuardWall(false);
  }
}

document.addEventListener("DOMContentLoaded", () => {
  wireTitleAutocomplete();
  wireUsernameAutocomplete();

  // Interactive Eye toggles
  $("gw-toggle-vis").onclick = () => togglePasswordEye($("gw-passphrase"), $("gw-toggle-vis"));
  $("btn-item-eye").onclick = () => togglePasswordEye($("item-password"), $("btn-item-eye"));

  // Tactile Favorite / Archived modal pills
  $("btn-toggle-fav").onclick = () => {
    $("item-favorite").checked = !$("item-favorite").checked;
    syncPillToggle($("item-favorite"), $("btn-toggle-fav"));
  };
  $("btn-toggle-arch").onclick = () => {
    $("item-archived").checked = !$("item-archived").checked;
    syncPillToggle($("item-archived"), $("btn-toggle-arch"));
  };

  // Topbar Vault Active popover
  $("autolock-pill").onclick = (e) => {
    e.stopPropagation();
    const pop = $("status-popover");
    const opening = pop.hidden;
    pop.hidden = !opening;
    $("autolock-pill").setAttribute("aria-expanded", String(opening));
  };
  document.querySelectorAll("[data-quick-lock]").forEach((btn) => {
    btn.onclick = async () => {
      const mins = Number(btn.dataset.quickLock);
      const res = await api("/api/settings", { method: "POST", body: { auto_lock_minutes: mins } });
      state.guardWall = res.guard_wall;
      applySettingsUI();
      $("status-popover").hidden = true;
      showToast(`Idle auto-lock set to ${mins} min`);
    };
  });
  $("btn-extend-timer").onclick = async () => {
    const res = await api("/api/vault/touch", { method: "POST" });
    state.guardWall = res.guard_wall;
    applySettingsUI();
    $("status-popover").hidden = true;
    showToast("Guard Wall countdown reset");
  };
  document.addEventListener("click", (e) => {
    const pop = $("status-popover");
    if (pop && !pop.hidden && !pop.contains(e.target) && e.target !== $("autolock-pill")) {
      pop.hidden = true;
      $("autolock-pill").setAttribute("aria-expanded", "false");
    }
  });

  // Guard Wall form
  $("gw-passphrase").oninput = (e) => {
    if (!$("gw-confirm-wrap").hidden) {
      scoreField(e.target.value, $("gw-strength-fill"), $("gw-strength-label"));
    }
  };
  $("gw-form").onsubmit = async (e) => {
    e.preventDefault();
    const errEl = $("gw-error");
    errEl.hidden = true;
    const pw = $("gw-passphrase").value;
    const initMode = !$("gw-confirm-wrap").hidden;
    if (initMode && pw !== $("gw-confirm").value) {
      errEl.textContent = "Master passphrases do not match.";
      errEl.hidden = false;
      return;
    }
    try {
      const endpoint = initMode ? "/api/vault/init" : "/api/vault/unlock";
      const res = await api(endpoint, { method: "POST", body: { passphrase: pw } });
      state.guardWall = res.guard_wall;
      await enterStudio();
    } catch (err) {
      errEl.textContent = err.message;
      errEl.hidden = false;
    }
  };

  // Topbar & Nav
  document.querySelectorAll(".nav-item").forEach((b) => { b.onclick = () => switchView(b.dataset.view); });
  document.querySelectorAll("[data-jump]").forEach((b) => { b.onclick = () => switchView(b.dataset.jump); });
  $("btn-lock-now").onclick = async () => {
    const res = await api("/api/vault/lock", { method: "POST" });
    state.guardWall = res.guard_wall;
    showGuardWall(true);
  };
  $("btn-new-item").onclick = () => openItemModal();
  $("btn-empty-add").onclick = () => openItemModal();
  $("vault-search").oninput = (e) => {
    state.searchQuery = e.target.value;
    if (state.activeView !== "vault") switchView("vault");
    renderVault();
  };

  // Global keyboard shortcuts: Ctrl+K -> Command Palette, / -> Search
  document.addEventListener("keydown", (e) => {
    const tag = (e.target?.tagName || "").toLowerCase();
    const typing = tag === "input" || tag === "textarea" || tag === "select";
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k" && !$("app-shell").hidden) {
      e.preventDefault();
      openPalette();
    } else if (e.key === "/" && !typing && !$("app-shell").hidden) {
      e.preventDefault();
      $("vault-search").focus();
    }
  });

  // Palette navigation
  $("palette-input").oninput = (e) => { state.paletteIdx = 0; renderPalette(e.target.value); };
  $("palette-input").onkeydown = (e) => {
    if (!state.paletteHits.length) return;
    if (e.key === "ArrowDown") { e.preventDefault(); state.paletteIdx = (state.paletteIdx + 1) % state.paletteHits.length; renderPalette($("palette-input").value); }
    else if (e.key === "ArrowUp") { e.preventDefault(); state.paletteIdx = (state.paletteIdx - 1 + state.paletteHits.length) % state.paletteHits.length; renderPalette($("palette-input").value); }
    else if (e.key === "Enter") {
      e.preventDefault();
      const hit = state.paletteHits[state.paletteIdx];
      $("palette-dialog").close();
      if (hit) hit.run();
    }
  };
  $("palette-dialog").addEventListener("click", (e) => {
    if (e.target === $("palette-dialog")) $("palette-dialog").close();
  });

  window.addEventListener("blur", () => {
    if (state.guardWall?.settings?.guard_wall_strict !== false) {
      document.body.classList.add("privacy-blurred");
    }
  });
  window.addEventListener("focus", () => document.body.classList.remove("privacy-blurred"));

  // Vault category tabs (syncs to browser history)
  document.querySelectorAll("#vault-cat-tabs .pill-tab").forEach((btn) => {
    btn.onclick = () => {
      state.activeCat = btn.dataset.cat;
      document.querySelectorAll("#vault-cat-tabs .pill-tab").forEach((b) => b.classList.toggle("active", b === btn));
      const h = buildRouteHash("vault", state.activeCat);
      if (location.hash !== h) history.pushState({ view: "vault", sub: state.activeCat }, "", h);
      renderVault();
    };
  });

  // 2FA Authenticator Studio controls
  $("btn-totp-test").onclick = async () => {
    try { await verifyMockTotp(); } catch (err) {
      $("totp-test-err").textContent = err.message;
      $("totp-test-err").hidden = false;
    }
  };
  $("btn-totp-save").onclick = async () => {
    try {
      const verified = await verifyMockTotp();
      if (!verified) return;
      const title = $("totp-service-name").value.trim() || "2FA Account";
      await api("/api/items", {
        method: "POST",
        body: { title, category: "login", totp_secret: $("totp-test-input").value.trim(), tags: ["2fa"] },
      });
      $("totp-service-name").value = "";
      $("totp-test-input").value = "";
      await Promise.all([loadItems(), loadAudit()]);
      showToast(`Saved 2FA token for ${title}`);
    } catch (err) {
      $("totp-test-err").textContent = err.message;
      $("totp-test-err").hidden = false;
    }
  };
  $("btn-copy-mock-totp").onclick = () => {
    if (state.mockTotp?.code) copyText(state.mockTotp.code, "2FA code", true);
  };
  $("totp-live-mock").onclick = () => {
    if (state.mockTotp?.code) copyText(state.mockTotp.code, "2FA code", true);
  };

  // Generator controls (mode tabs, length slider, 2x2 switches, -/+ steppers, Save Default Rule)
  document.querySelectorAll("#gen-mode-tabs .pill-tab").forEach((btn) => {
    btn.onclick = () => {
      state.gen.mode = btn.dataset.genMode;
      if (state.gen.mode === "pin" && state.gen.length > 12) state.gen.length = 6;
      else if (state.gen.mode === "token" && state.gen.length < 16) state.gen.length = 24;
      else if (state.gen.mode === "password" && state.gen.length < 8) state.gen.length = 20;
      runGenerate();
    };
  });
  $("gen-length").oninput = () => {
    state.gen.length = Number($("gen-length").value);
    runGenerate();
  };
  $("gen-words").oninput = () => {
    state.gen.word_count = Number($("gen-words").value);
    runGenerate();
  };
  $("gen-sep").onchange = () => {
    state.gen.separator = $("gen-sep").value;
    runGenerate();
  };
  [["upper", "use_upper"], ["lower", "use_lower"], ["digits", "use_digits"], ["symbols", "use_symbols"]].forEach(([k, uKey]) => {
    $(`sw-${k}`).onclick = () => {
      const enabledCount = ["use_upper", "use_lower", "use_digits", "use_symbols"].filter((x) => state.gen[x]).length;
      if (state.gen[uKey] && enabledCount <= 1) return; // keep at least 1 class active
      state.gen[uKey] = !state.gen[uKey];
      runGenerate();
    };
  });
  document.querySelectorAll("[data-step]").forEach((btn) => {
    btn.onclick = () => {
      const k = btn.dataset.step;
      const delta = Number(btn.dataset.delta);
      const uKey = `use_${k}`;
      const mKey = `min_${k}`;
      if (!state.gen[uKey]) state.gen[uKey] = true;
      state.gen[mKey] = Math.max(0, Math.min(24, Number(state.gen[mKey] || 0) + delta));
      runGenerate();
    };
  });
  $("btn-gen-no-ambig").onclick = () => { state.gen.exclude_ambiguous = !state.gen.exclude_ambiguous; runGenerate(); };
  $("btn-gen-cap").onclick = () => { state.gen.capitalize = !state.gen.capitalize; runGenerate(); };
  $("btn-gen-num").onclick = () => { state.gen.include_number = !state.gen.include_number; runGenerate(); };

  $("btn-gen-refresh").onclick = runGenerate;
  $("btn-gen-copy").onclick = () => copyText(state.genValue, "generated secret", true);
  $("btn-gen-copy-main").onclick = () => copyText(state.genValue, "generated secret", true);
  $("btn-gen-save").onclick = () => openItemModal(null, state.genValue);
  $("btn-gen-save-preset").onclick = async () => {
    const res = await api("/api/settings", { method: "POST", body: { generator_preset: state.gen } });
    state.guardWall = res.guard_wall;
    applySettingsUI();
    showToast("Saved default generator rule (now used by New Entry → Generate)");
  };

  // Audit & HIBP Breach Check
  $("btn-audit-refresh").onclick = loadAudit;
  $("btn-hibp-audit").onclick = runHibpAudit;
  document.querySelectorAll("#audit-stat-strip .stat-tile").forEach((btn) => {
    btn.onclick = () => {
      state.auditTab = btn.dataset.auditTab;
      document.querySelectorAll("#audit-stat-strip .stat-tile").forEach((b) => b.classList.toggle("active", b === btn));
      const h = buildRouteHash("audit", state.auditTab);
      if (location.hash !== h) history.pushState({ view: "audit", sub: state.auditTab }, "", h);
      renderAuditFindings();
    };
  });

  // Backups & CSV tabs
  document.querySelectorAll("#backup-tabs .pill-tab").forEach((btn) => {
    btn.onclick = () => {
      const sub = btn.dataset.bkTab;
      document.querySelectorAll("#backup-tabs .pill-tab").forEach((b) => b.classList.toggle("active", b === btn));
      $("bk-panel-export").hidden = sub !== "export";
      $("bk-panel-csv").hidden = sub !== "csv";
      const h = buildRouteHash("backups", sub);
      if (location.hash !== h) history.pushState({ view: "backups", sub }, "", h);
    };
  });
  $("form-create-backup").onsubmit = async (e) => {
    e.preventDefault();
    try {
      const res = await api("/api/backups/create", { method: "POST", body: { passphrase: $("bk-passphrase").value } });
      $("bk-passphrase").value = "";
      const blob = new Blob([JSON.stringify(res.bundle, null, 2)], { type: "application/json" });
      const a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = res.backup.filename;
      a.click();
      showToast(`Saved encrypted backup ${res.backup.filename}`);
      await loadBackups();
    } catch (err) {
      alert(err.message);
    }
  };
  $("bk-upload-input").onchange = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    const pw = prompt(`Enter passphrase for ${file.name}:`);
    if (!pw) return;
    try {
      const res = await api("/api/backups/restore", { method: "POST", body: { bundle: JSON.parse(text), passphrase: pw } });
      showToast(`Restored ${res.imported} encrypted entries`);
      await loadItems();
    } catch (err) {
      alert(err.message);
    }
    e.target.value = "";
  };
  $("csv-file-input").onchange = async (e) => {
    const file = e.target.files?.[0];
    if (file) $("csv-textarea").value = await file.text();
  };
  $("btn-import-csv").onclick = async () => {
    try {
      const res = await api("/api/import/csv", { method: "POST", body: { csv_text: $("csv-textarea").value } });
      $("csv-textarea").value = "";
      showToast(`Encrypted & imported ${res.imported} login(s)`);
      await loadItems();
      switchView("vault");
    } catch (err) {
      alert(err.message);
    }
  };

  // Settings tabs & forms
  document.querySelectorAll("#settings-tabs .pill-tab").forEach((btn) => {
    btn.onclick = () => {
      const sub = btn.dataset.setTab;
      document.querySelectorAll("#settings-tabs .pill-tab").forEach((b) => b.classList.toggle("active", b === btn));
      ["policies", "passphrase", "events"].forEach((k) => { $(`set-panel-${k}`).hidden = sub !== k; });
      const h = buildRouteHash("settings", sub);
      if (location.hash !== h) history.pushState({ view: "settings", sub }, "", h);
      if (sub === "events") loadEvents();
    };
  });

  // Mouse Back / Forward & browser history navigation
  window.addEventListener("popstate", () => {
    if (!$("app-shell").hidden) applyRouteFromHash();
  });
  window.addEventListener("hashchange", () => {
    if (!$("app-shell").hidden) applyRouteFromHash();
  });
  $("form-settings").onsubmit = async (e) => {
    e.preventDefault();
    const res = await api("/api/settings", {
      method: "POST",
      body: {
        auto_lock_minutes: Number($("set-autolock").value),
        clipboard_clear_seconds: Number($("set-clipboard").value),
        ui_density: $("set-density").value,
        guard_wall_strict: $("set-strict").checked,
      },
    });
    state.guardWall = res.guard_wall;
    applySettingsUI();
    showToast("Guard Wall policies saved");
  };
  $("form-rotate-pw").onsubmit = async (e) => {
    e.preventDefault();
    const cur = $("rot-current").value;
    const nw = $("rot-new").value;
    if (nw !== $("rot-confirm").value) { alert("New passphrases do not match."); return; }
    try {
      await api("/api/vault/rotate-passphrase", { method: "POST", body: { current_passphrase: cur, new_passphrase: nw } });
      $("rot-current").value = ""; $("rot-new").value = ""; $("rot-confirm").value = "";
      showToast("Master passphrase rotated cleanly");
    } catch (err) {
      alert(err.message);
    }
  };

  // Item modal controls
  $("item-category").onchange = syncModalCategory;
  $("btn-close-modal").onclick = () => $("item-dialog").close();
  $("btn-cancel-modal").onclick = () => $("item-dialog").close();
  $("btn-item-gen").onclick = async () => {
    const btn = $("btn-item-gen");
    btn.classList.remove("spinning");
    void btn.offsetWidth;
    btn.classList.add("spinning");
    const res = await api("/api/generator", { method: "POST", body: { ...state.gen } });
    $("item-password").value = res.value;
    syncPasswordEye($("item-password"), $("btn-item-eye"), true);
    paintStrength($("item-strength-fill"), $("item-strength-label"), res.analysis);
    checkModalPasswordReuse(res.value);
    $("item-breach-banner").hidden = true;
  };
  $("btn-item-hibp").onclick = async () => {
    const pw = $("item-password").value;
    const banner = $("item-breach-banner");
    if (!pw) { showToast("Enter a password first to check for leaks"); return; }
    const btn = $("btn-item-hibp");
    btn.disabled = true;
    btn.querySelector("span").textContent = "Checking...";
    try {
      const res = await api("/api/breach/check", { method: "POST", body: { password: pw } });
      banner.hidden = false;
      if (res.breached) {
        banner.className = "breach-banner is-leaked";
        banner.innerHTML = `<svg class="ic-sm"><use href="#i-alert"/></svg><span><strong>Password leaked!</strong> Found in <strong>${res.count.toLocaleString()}</strong> public data breaches (HIBP) — click Generate to replace.</span>`;
      } else {
        banner.className = "breach-banner is-safe";
        banner.innerHTML = `<svg class="ic-sm"><use href="#i-check"/></svg><span>Not found in any known Have I Been Pwned data breach (prefix ${esc(res.prefix)}).</span>`;
      }
    } catch (err) {
      banner.hidden = false;
      banner.className = "breach-banner is-leaked";
      banner.textContent = err.message;
    } finally {
      btn.disabled = false;
      btn.querySelector("span").textContent = "Check Leak";
    }
  };
  $("item-password").oninput = (e) => {
    scoreField(e.target.value, $("item-strength-fill"), $("item-strength-label"));
    checkModalPasswordReuse(e.target.value);
    $("item-breach-banner").hidden = true;
  };
  $("item-form").onsubmit = async (e) => {
    e.preventDefault();
    const id = $("item-id").value;
    const body = {
      title: $("item-title").value.trim(),
      category: $("item-category").value,
      username: $("item-username").value.trim(),
      url: normalizeUrl($("item-url").value),
      password: $("item-password").value,
      totp_secret: $("item-totp").value.trim(),
      card_holder: $("item-card-holder").value.trim(),
      card_number: $("item-card-number").value.trim(),
      card_expiry: $("item-card-expiry").value.trim(),
      card_cvv: $("item-card-cvv").value.trim(),
      tags: $("item-tags").value,
      favorite: $("item-favorite").checked,
      archived: $("item-archived").checked,
      notes: $("item-notes").value,
    };
    try {
      if (id) await api(`/api/items/${id}`, { method: "PUT", body });
      else await api("/api/items", { method: "POST", body });
      $("item-dialog").close();
      await Promise.all([loadItems(), loadAudit()]);
      showToast(id ? "Entry re-encrypted & updated" : "Entry encrypted & saved");
    } catch (err) {
      alert(err.message);
    }
  };
  $("btn-delete-item").onclick = async () => {
    const id = $("item-id").value;
    if (!id || !confirm("Permanently delete this encrypted entry?")) return;
    await api(`/api/items/${id}`, { method: "DELETE" });
    $("item-dialog").close();
    await Promise.all([loadItems(), loadAudit()]);
    showToast("Entry permanently deleted");
  };

  $("toast-clear-btn").onclick = () => {
    clearInterval(state.clipTimer);
    navigator.clipboard?.writeText("").catch(() => {});
    $("toast-msg").textContent = "Clipboard cleared";
    $("toast-clear-btn").hidden = true;
    setTimeout(() => { $("toast-bar").hidden = true; }, 1600);
  };

  bootstrap();
});
