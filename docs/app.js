// CasuallyStored GitHub Pages showcase interactions

const FEATURES = {
  vault: {
    eyebrow: "Encrypted Studio",
    title: "All Entries & Local Vault",
    desc: "Store logins, API keys, payment cards, secure notes, and recovery records with instant Ctrl+K command palette search, smart autocomplete, and auto-clearing clipboard copy.",
    bullets: [
      "Per-entry AES-256-GCM envelope encryption in SQLite WAL mode",
      "Categories for Logins, Cards, API Keys, Notes, Favorites & Archived",
      "Privacy blur on window switch and configurable clipboard auto-clear",
    ],
    chips: ["Zero plaintext at rest", "Ctrl+K Palette"],
    tone: "tone-sand",
    img: "./assets/mascots/mascot-vault-laptop.png",
    alt: "Casual User mascot beside a terracotta laptop",
    tag: "assets/mascots/mascot-vault-laptop.png",
  },
  totp: {
    eyebrow: "RFC 6238 Offline Authenticator",
    title: "2FA Authenticator Studio",
    desc: "Generate 6-digit verification codes locally with smooth 30-second countdown rings. Paste any Base32 secret or otpauth:// URI to preview and save straight into your encrypted vault.",
    bullets: [
      "Fully offline SHA-1 TOTP code generation & otpauth:// parsing",
      "Live dark code preview card with 30s countdown ring",
      "One-click copy with automatic clipboard clear timer",
    ],
    chips: ["RFC 6238 Verified", "Zero cloud dependency"],
    tone: "tone-lavender",
    img: "./assets/mascots/mascot-totp-token.png",
    alt: "Casual User mascot holding an authenticator countdown card",
    tag: "assets/mascots/mascot-totp-token.png",
  },
  generator: {
    eyebrow: "CSPRNG Secret Studio",
    title: "Password Generator",
    desc: "Create high-entropy random passwords, readable passphrases, numeric PINs, or API tokens offline with exact minimum character rules and live crack-time entropy scoring.",
    bullets: [
      "Per-type minimum steppers for uppercase, lowercase, digits & symbols",
      "Exclude ambiguous characters (I, l, 1, O, 0) and save default presets",
      "Direct Save-to-Vault action right from the generator studio",
    ],
    chips: ["CSPRNG Offline", "Saved Default Rules"],
    tone: "tone-apricot",
    img: "./assets/mascots/mascot-generator-toggles.png",
    alt: "Casual User mascot sliding generator toggles",
    tag: "assets/mascots/mascot-generator-toggles.png",
  },
  audit: {
    eyebrow: "In-Memory Hygiene + HIBP k-Anonymity",
    title: "Guard Wall Audit",
    desc: "Scan your entire vault locally in memory for weak, reused, stale (>180d), HTTP, or missing-2FA entries — plus on-demand Have I Been Pwned leak checks that never expose your password.",
    bullets: [
      "Live 0–100 Guard Wall score ring with filterable issue tiles",
      "On-demand HIBP check sends only the first 5 SHA-1 prefix chars",
      "Zero secret storage in the metadata-only security activity log",
    ],
    chips: ["k-Anonymity Prefix Only", "In-Memory Scan"],
    tone: "tone-sage",
    img: "./assets/mascots/mascot-audit-shield.png",
    alt: "Casual User mascot pointing at a sage checkmark shield",
    tag: "assets/mascots/mascot-audit-shield.png",
  },
  backups: {
    eyebrow: "Portable Encrypted Snapshots",
    title: "Backups & CSV Import",
    desc: "Export standalone password-protected .cstore archives encrypted with AES-256-GCM, restore local backup snapshots, or import Chrome, Edge, and Bitwarden CSV files directly into SQLite.",
    bullets: [
      "Standalone encrypted .cstore files with separate backup passphrases",
      "Local backup history browser plus drag-free file restore",
      "Standard CSV importer immediately encrypts every imported login",
    ],
    chips: ["Encrypted .cstore", "Chrome & Bitwarden CSV"],
    tone: "tone-sand",
    img: "./assets/mascots/mascot-backups-tray.png",
    alt: "Casual User mascot lifting an encrypted backup card from a tray",
    tag: "assets/mascots/mascot-backups-tray.png",
  },
};

function setupFeatureTabs() {
  const tabs = document.querySelectorAll("[data-feature-tab]");
  const eyebrow = document.getElementById("feat-eyebrow");
  const title = document.getElementById("feat-title");
  const desc = document.getElementById("feat-desc");
  const bullets = document.getElementById("feat-bullets");
  const chip1 = document.getElementById("feat-chip-1");
  const chip2 = document.getElementById("feat-chip-2");
  const visual = document.getElementById("feat-visual");
  const mascot = document.getElementById("feat-mascot");

  tabs.forEach((btn) => {
    btn.addEventListener("click", () => {
      const key = btn.getAttribute("data-feature-tab");
      const data = FEATURES[key];
      if (!data) return;

      tabs.forEach((t) => t.setAttribute("aria-selected", t === btn ? "true" : "false"));
      eyebrow.textContent = data.eyebrow;
      title.textContent = data.title;
      desc.textContent = data.desc;
      bullets.innerHTML = data.bullets.map((line) => `<li>${line}</li>`).join("");
      chip1.textContent = data.chips[0];
      chip2.textContent = data.chips[1];
      visual.className = `showcase-visual ${data.tone}`;
      mascot.src = data.img;
      mascot.alt = data.alt;
    });
  });
}

// Fixed, non-resetting Underground drop countdown (strictly under 7 days from Jan 1, 2027 09:20 UTC)
// Anchored to an absolute UTC timestamp — NEVER resets on refresh, incognito, or device switch.
const DROP_START_UTC = Date.parse("2027-01-01T09:00:00Z");
const DROP_TARGET_UTC = Date.parse("2027-01-08T09:00:00Z");

function pad2(n) {
  return String(Math.max(0, Math.floor(n))).padStart(2, "0");
}

function setupUndergroundCountdown() {
  const daysEl = document.getElementById("cd-days");
  const hoursEl = document.getElementById("cd-hours");
  const minsEl = document.getElementById("cd-mins");
  const secsEl = document.getElementById("cd-secs");
  const statusEl = document.getElementById("ug-timer-status");
  const fillEl = document.getElementById("cd-progress-fill");
  const targetLabel = document.getElementById("cd-target-label");

  if (!daysEl || !hoursEl || !minsEl || !secsEl) return;

  try {
    const dt = new Date(DROP_TARGET_UTC);
    const localStr = dt.toLocaleString(undefined, {
      month: "short",
      day: "numeric",
      year: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    });
    targetLabel.textContent = `Fixed · ${localStr}`;
  } catch {
    targetLabel.textContent = "Fixed · Jan 8, 2027 · 09:00 UTC";
  }

  function tick() {
    const now = Date.now();
    const diff = DROP_TARGET_UTC - now;
    const total = DROP_TARGET_UTC - DROP_START_UTC;
    const pct = Math.max(0, Math.min(100, ((now - DROP_START_UTC) / total) * 100));
    fillEl.style.width = `${pct.toFixed(2)}%`;

    if (diff <= 0) {
      daysEl.textContent = "00";
      hoursEl.textContent = "00";
      minsEl.textContent = "00";
      secsEl.textContent = "00";
      statusEl.textContent = "DROP WINDOW REACHED";
      fillEl.style.width = "100%";
      return;
    }

    const totalSecs = Math.floor(diff / 1000);
    const d = Math.floor(totalSecs / 86400);
    const h = Math.floor((totalSecs % 86400) / 3600);
    const m = Math.floor((totalSecs % 3600) / 60);
    const s = totalSecs % 60;

    daysEl.textContent = pad2(d);
    hoursEl.textContent = pad2(h);
    minsEl.textContent = pad2(m);
    secsEl.textContent = pad2(s);
    statusEl.textContent = "Next drop in";
  }

  tick();
  setInterval(tick, 1000);
}

function setupCopyButtons() {
  document.querySelectorAll("[data-copy-target]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const targetId = btn.getAttribute("data-copy-target");
      const el = document.getElementById(targetId);
      if (!el) return;
      const text = el.textContent.trim();
      try {
        await navigator.clipboard.writeText(text);
        btn.textContent = "Copied";
        setTimeout(() => {
          btn.textContent = "Copy";
        }, 1600);
      } catch {
        btn.textContent = "Select";
      }
    });
  });
}

document.addEventListener("DOMContentLoaded", () => {
  setupFeatureTabs();
  setupUndergroundCountdown();
  setupCopyButtons();
});
