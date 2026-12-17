// InkVault app UI. Device and page text is always inserted with textContent, never as HTML.
"use strict";

const $ = (id) => document.getElementById(id);
const S = {
  device: {}, agent: {}, daemon: {}, fills: [], vault: { entries: [] }, op: null,
  mockLines: [], boxOpen: false, waiting: false, sel: null, editing: null, view: "device",
  step: 1, done: {}, fillMark: null, settings: null,
  gate: null,
  clock: null,
  hostStatus: null,   // idle-screen numbers: {state, text, time}    // clock: {state, text, offset_s, time}     // gate: {state, ok, text, pin_off, pin_off_source, mine, connected_uid, verified_by}
  flow: null,     // {running, site, steps: [...], page: {n, kind, site}, result, confirmations}
};

const KIND_WORDS = {
  identifier: "user name", password: "password", credentials: "user name + password", totp: "2FA code",
  trust_device: "trust this browser?", account_picker: "choose an account", method_choice: "choose how to verify",
  push_wait: "approve on your phone", interstitial: "loading", sso_choice: "choose how to sign in",
  captcha: "CAPTCHA", consent: "access request", sms_code: "SMS code", email_code: "e-mail code",
  security_question: "security question", passkey: "passkey", error: "error from the site", payment: "payment",
  qr_login: "QR sign-in", unknown: "unknown page", password_expired: "password expired", signed_in: "signed in",
};
const ACTION_TAGS = { filled: ["typed", "fill"], waited: ["wait", "outline"], stopped: ["stop", "red"],
  done: ["ok", "fill"], handover: ["hand", "outline"], skipped: ["skip", "outline"] };
const TITLES = { device: "Device", vault: "Vault", history: "Fill history", backup: "Backup", settings: "Settings", setup: "Set up in four steps" };

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined && text !== null) e.textContent = String(text);
  return e;
}
const hhmm = (t) => new Date(t * 1000).toTimeString().slice(0, 5);
const hhmmss = (t) => new Date(t * 1000).toTimeString().slice(0, 8);
function dot(id, on, bad) {
  const d = $(id);
  d.classList.toggle("on", !!on && !bad);
  d.classList.toggle("bad", !!bad);
}

async function post(path, body) {
  let r, data = {};
  try {
    r = await fetch(path, {
      method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-InkVault": "1" },
      body: JSON.stringify(body || {}),
    });
    data = await r.json();
  } catch (e) { data = { ok: false, error: "no answer from inkvaultd" }; }
  if (!data.ok) log((data && (data.message || data.error)) || "request failed");
  return data;
}

// -- App gate: the owner's InkVault, connected and unlocked ------------------------------------

const GATED_VIEWS = ["vault", "history", "backup"];
const GATE_HEAD = { no_device: "No InkVault connected", not_set_up: "Set up your InkVault",
  other_device: "Another InkVault", not_genuine: "Device check failed", locked: "InkVault is locked" };
let replaceArmed = false;     // "Use this device instead" asks for a second click

function gateOk() { return !S.gate || !!S.gate.ok; }   // before the first state: nothing is gated in the UI

function remember(replace, noteId) {
  showNote(noteId, "");
  return post("/api/device/remember", replace ? { replace: true } : {}).then((r) => {
    if (!r.ok) showNote(noteId, r.message || r.error, true);
    return r;
  });
}

function renderGate() {
  const g = S.gate || {};
  const d = S.device || {};
  const st = g.state || "ok";
  if (st !== "other_device") replaceArmed = false;
  // debug build strip (device flag once the firmware sends it, else declared with inkvaultd --pin-off)
  $("pin-off").hidden = g.pin_off !== true;
  $("pin-off-t").textContent = g.pin_off_source === "declared"
    ? "declared at daemon start (--pin-off). Anyone holding the device can use the vault."
    : "anyone holding the device can use the vault. Set a PIN on the device before real use.";
  // the card over the gated views
  const card = $("gate-card");
  // on the Device view too (the app may open before the device is plugged in), without hiding it
  card.hidden = gateOk() || !(GATED_VIEWS.includes(S.view) || S.view === "device");
  card.classList.toggle("other", st === "other_device" || st === "not_genuine");
  $("gate-h").textContent = GATE_HEAD[st] || "InkVault needed";
  $("gate-t").textContent = g.text || "";
  $("gate-code").hidden = !(st === "locked" && g.code);
  $("gate-code-v").textContent = g.code || "—";
  $("gate-ids").hidden = !(st === "other_device" || st === "not_set_up");
  $("gate-mine").textContent = g.mine || "none yet";
  $("gate-now").textContent = g.connected_uid || "—";
  $("gate-by").textContent = g.verified_by || "—";
  $("gate-mine-btn").hidden = st !== "not_set_up" || !g.connected_uid;
  const rb = $("gate-replace");
  rb.hidden = st !== "other_device";
  rb.textContent = replaceArmed ? "Replace " + (g.mine || "the old one") + " with this one?" : "Use this device instead";
  rb.className = "btn" + (replaceArmed ? " danger" : "");
  $("gate-connect").hidden = !(st === "no_device" && d.released);
  $("gate-setup").hidden = st !== "not_set_up";
  for (const v of GATED_VIEWS) {
    const sec = $("view-" + v);
    if (S.view === v) sec.hidden = !gateOk();
  }
  // Device card row
  const proofTxt = { verified: "device proof checked", unknown: "device proof: not learned yet",
    unsupported: "device proof: firmware before 1.5" }[g.proof] || "";
  const mineRow = st === "ok" || st === "locked" ? ["yes", [g.mine || "", proofTxt].filter(Boolean).join(" · ")]
    : st === "other_device" ? ["no — another InkVault", "set up: " + (g.mine || "?")]
    : st === "not_genuine" ? ["NO — device check failed", "do not type the PIN on it"]
    : st === "not_set_up" ? ["not set up", "Setup guide, step 1"] : ["—", ""];
  dot("st-mine-dot", st === "ok" || st === "locked", st === "other_device" || st === "not_genuine");
  $("st-mine").textContent = "This app's device: " + mineRow[0];
  $("st-mine-d").textContent = mineRow[1];
  // Settings → Device and the fill button
  $("ds-gate").hidden = gateOk() || !d.connected;
  $("ds-gate").textContent = g.text || "";
  $("ds-mine").textContent = g.mine || "none yet";
  $("fill-gate").hidden = gateOk();
  $("fill-gate").textContent = gateOk() ? "" : "Not available: " + (g.text || "");
  renderFillCard();
  renderClock();
  renderSetup();
}

function onReplace(noteId, rerender) {
  if (!replaceArmed) { replaceArmed = true; rerender(); return; }
  replaceArmed = false;
  remember(true, noteId).then(rerender);
  rerender();
}

// -- Device clock ------------------------------------------------------------------------

const CLOCK_WORDS = { synced: "Clock synced", pending: "Clock: confirm on the device", declined: "Clock not set",
  error: "Clock not set", host_unsynced: "Clock not checked", unsupported: "Clock", unknown: "Clock", waiting: "Clock" };
function renderClock() {
  const c = S.clock || {};
  const conn = !!S.device.connected;
  dot("st-clock-dot", conn && c.state === "synced", conn && (c.state === "error" || c.state === "declined"));
  $("st-clock").textContent = CLOCK_WORDS[c.state] || "Clock";
  const when = c.time ? " · checked " + hhmm(c.time) : "";
  $("st-clock-d").textContent = conn ? (c.text || "—") + (c.state === "pending" ? "" : when) : "—";
  const canSync = conn && gateOk() && c.state !== "pending" && c.state !== "unsupported";
  $("clock-sync").hidden = !canSync;                   // whenever the owner's device is ready
  $("ds-clock").textContent = conn ? (CLOCK_WORDS[c.state] || "Clock") + ": " + (c.text || "not checked yet") + when : "—";
  $("ds-clock-sync").hidden = !canSync;
}

// -- Device -----------------------------------------------------------------------------

function renderDevice() {
  const d = S.device;
  const c = !!d.connected;
  $("tag-mock").hidden = !d.mock;
  const lock = $("tag-lock");
  lock.textContent = !c ? "offline" : (d.unlocked ? "unlocked" : "locked");
  const link = $("tag-link");
  link.textContent = !c ? "—" : (d.secure ? "SECURE" : "PLAIN");
  link.className = "tag " + (c && d.secure ? "fill" : "outline");

  $("dev-sub").textContent = c ? ["USB", d.name, "firmware " + (d.firmware || "?"), d.protocol ? "link v" + d.protocol : ""]
    .filter(Boolean).join(" · ") : (d.error || "looking for the device…");
  $("fw-version").textContent = c ? (d.firmware || "?") : "— (not connected)";
  dot("st-conn-dot", c, !c && !d.released);
  $("st-conn").textContent = c ? "Connected" : (d.released ? "Disconnected" : "Not connected");
  $("st-conn-d").textContent = c ? "keyboard + link" : (d.released ? "the port is free for other tools" : "plug the device in");
  dot("st-lock-dot", c && d.unlocked);
  $("st-lock").textContent = c && d.unlocked ? "Vault unlocked" : "Vault locked";
  $("st-lock-d").textContent = !c ? "—" : (d.unlocked ? "" : "enter the PIN on the device");
  dot("st-sess-dot", c && d.session);
  $("st-sess").textContent = c && d.session ? "This computer allowed" : "This computer not allowed";
  $("st-sess-d").textContent = !c ? "—" : (d.session ? "the app can list and change entries" : "fills still work; the vault list needs it");
  dot("st-link-dot", c && d.secure);
  $("st-link").textContent = "Secure link";
  $("st-link-d").textContent = !c ? "—" : d.secure ? "paired · encrypted"
    : d.secure_required ? (d.unlocked ? "paired device · pair this computer" : "encrypted after unlock")
    : "plain USB · not paired";
  dot("st-fill-dot", c && (d.fill_active || d.busy === "fill"));
  $("st-fill-d").textContent = !c ? "—" : (d.fill_active ? "typing" : d.busy === "fill" ? "waiting for the device" : "idle");

  const busy = !!S.op;
  $("btn-session").disabled = busy || !c || !d.unlocked || d.session;
  $("btn-pair").disabled = busy || !c || !d.unlocked;
  $("btn-pair").textContent = d.secure ? "Pair again" : "Pair";
  $("btn-lock").disabled = busy || !c || !d.unlocked;
  $("btn-conn").textContent = d.released ? "Connect" : "Disconnect";
  $("btn-conn").disabled = busy || (!c && !d.released);

  // sidebar
  dot("sf-dev-dot", c, !c);
  $("sf-dev").textContent = c ? "device connected" : (d.released ? "device released" : "no device");
  renderFillCard();
  renderClock();
  renderVault();
  renderSetup();
  renderBackup();
  renderDeviceSettings();
  renderAudit();
}

function renderFillCard() {
  const dm = S.daemon;
  const running = !!dm.fill_running;
  $("btn-fill").disabled = running || !dm.fill_available || !S.device.connected || !gateOk();
  $("btn-fill").textContent = running ? "Filling…" : "Fill after 3 s";
  $("fill-wait").hidden = !running;
  $("fill-unavailable").hidden = dm.fill_available !== false;
  $("mock-box").hidden = !S.device.mock;
  $("mock-caption").hidden = !S.device.mock;
  $("mock-screen").textContent = S.mockLines.length ? S.mockLines.join("\n") : "(device screen)";
}

function renderOp() {
  const o = S.op;
  const onDevice = !!o && o.state === "device";
  // device card confirm banner (session / lock), vault editor banner (put / delete / totp)
  const inVault = o && ["put", "delete", "totp"].includes(o.kind);
  $("dev-confirm").hidden = !(onDevice && !inVault && o.kind !== "pair" && o.kind !== "firmware");
  $("fw-confirm").hidden = !(onDevice && o.kind === "firmware");
  $("fw-update").disabled = !!o;
  if (o && o.kind === "firmware" && o.message && !onDevice) showNote("fw-note", o.message, o.state === "failed");
  $("e-confirm").hidden = !(onDevice && inVault);
  for (const id of ["e-save", "e-delete", "e-otp-btn", "v-add", "v-allow", "v-import", "v-import-ssh"]) $(id).disabled = !!o;
  if (o && (o.kind === "import" || o.kind === "import_ssh") && o.message) showNote("v-note", o.message, o.state === "failed");
  if (o && o.kind === "pair") renderPair(o);
  renderDevice();
}

function finishOp(o) {
  const bad = o.state === "failed";
  const target = ["put", "delete", "totp"].includes(o.kind) ? "e-note"
    : o.kind === "pair" ? "pair-note" : (o.kind === "import" || o.kind === "import_ssh") ? "v-note"
    : o.kind === "export" ? "ex-note" : o.kind === "firmware" ? "fw-note" : "dev-note";
  const n = $(target);
  n.hidden = false;
  n.textContent = o.message;
  n.classList.toggle("bad", bad);
  log(o.message);
  if (o.kind === "pair") {
    $("pair-wait").hidden = true;
    $("pair-close").textContent = "Close";
  }
  if (!bad && (o.kind === "delete" || (o.kind === "put" && !S.sel))) closeEditor();   // deleted / added
  if (!bad && o.kind === "totp") $("e-otp").value = "";
  if (o.kind === "put") $("e-card-number").value = "";   // the card number leaves the page once the device answered
}

// -- pairing dialog ---------------------------------------------------------------------

function openPair() {
  $("pair-sas").textContent = "··· ···";
  $("pair-note").hidden = true;
  $("pair-wait").hidden = false;
  $("pair-close").textContent = "Cancel";
  $("pair-dlg").showModal();
  post("/api/op/pair").then((r) => { if (!r.ok) { $("pair-wait").hidden = true; showNote("pair-note", r.message || r.error, true); } });
}
function renderPair(o) {
  if (o.sas) $("pair-sas").textContent = o.sas.slice(0, 3) + " " + o.sas.slice(3);
}
function showNote(id, msg, bad) {
  const n = $(id);
  n.hidden = !msg;
  n.textContent = msg || "";
  n.classList.toggle("bad", !!bad);
}

// -- Vault --------------------------------------------------------------------------------

function fwAtLeast(v, want) {
  const a = String(v || "0").split(".").map(Number), b = want.split(".").map(Number);
  for (let i = 0; i < 3; i++) if ((a[i] || 0) !== b[i]) return (a[i] || 0) > b[i];
  return true;
}
function pinSupported() {             // pinned entries: firmware >= 0.15.0, the mock, or an entry is pinned
  const d = S.device || {};
  return !!(d.mock || fwAtLeast(d.firmware, "0.15.0") || ((S.vault && S.vault.entries) || []).some((e) => e.pinned));
}
function cardSupported() {            // payment cards: no caps bit (all 16 used) -> firmware >= 0.13.0, the mock, or a card exists
  const d = S.device || {};
  return !!(d.mock || fwAtLeast(d.firmware, "0.13.0") || ((S.vault && S.vault.entries) || []).some((e) => e.type === "card"));
}

function entryTags(e) {
  const t = [];
  if (e.type === "card") t.push("CARD");
  else if (e.type === "passkey") t.push("passkey");
  else if (e.type === "identity") t.push("profile");
  else if (e.type === "totp") t.push("2FA");
  else {
    if (e.password) t.push("password");
    if (e.totp) t.push("2FA");
  }
  if (e.has_note) t.push("note");
  if (e.password && pwAgeDays(e) > 365) t.push("old");   // like the device's password check
  return t;
}

// Password age: the device stamps the date when a password is set (GET tag 15, firmware 1.0); read-only here.
function pwAgeDays(e) { return e && e.changed ? Math.floor((Date.now() / 1000 - e.changed) / 86400) : -1; }
function pwAgeWords(e) {
  const d = pwAgeDays(e);
  if (d < 0) return "";
  const when = new Date(e.changed * 1000).toLocaleDateString([], { dateStyle: "medium" });
  return " · set " + (d === 0 ? "today" : d === 1 ? "yesterday" : d + " days ago") + " (" + when + ")" +
    (d > 365 ? " — over a year old, consider a new one" : "");
}

// -- Expiry dates ----------------------------------------------------------------------------

const DAY = 86400;
function expirySupported() {          // GET_INFO bit 14 -> caps.expiry
  const d = S.device || {};
  return !!(d.mock || (d.caps && d.caps.expiry) ||
    ((S.vault && S.vault.entries) || []).some((e) => e.expires));
}
function daysLeft(exp) { return Math.ceil((exp - Date.now() / 1000) / DAY); }
function expiryTag(e) {
  if (!e.expires) return null;
  const n = daysLeft(e.expires);
  return n <= 0 ? el("span", "tag red", "!") : el("span", "tag " + (n <= 14 ? "fill" : "outline"), n + "d");
}
function expiryWords(exp) {
  const n = daysLeft(exp);
  const when = new Date(exp * 1000).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
  return n <= 0 ? "expired · " + when : (n === 1 ? "expires within a day" : "expires in " + n + " days") + " · " + when;
}
function pad2(n) { return String(n).padStart(2, "0"); }
function setExpiryInputs(exp) {
  if (!exp) { $("e-exp-date").value = ""; $("e-exp-time").value = ""; return; }
  const t = new Date(exp * 1000);
  $("e-exp-date").value = t.getFullYear() + "-" + pad2(t.getMonth() + 1) + "-" + pad2(t.getDate());
  const hm = pad2(t.getHours()) + ":" + pad2(t.getMinutes());
  $("e-exp-time").value = hm === "23:59" ? "" : hm;
}
function expiryFromInputs() {        // -> unix seconds, 0 for none, null if the date is not valid
  const d = $("e-exp-date").value;
  if (!d) return 0;
  const [y, m, day] = d.split("-").map(Number);
  const tm = $("e-exp-time").value;
  const [hh, mm] = tm ? tm.split(":").map(Number) : [23, 59];
  const t = new Date(y, m - 1, day, hh, mm, tm ? 0 : 59).getTime() / 1000;
  return Number.isFinite(t) ? Math.floor(t) : null;
}
function renderExpiryHint() {
  const v = expiryFromInputs();
  $("e-exp-hint").textContent = v ? expiryWords(v) : "optional · the device marks the entry when the date comes close";
}

function renderVault() {
  const d = S.device;
  const entries = (S.vault && S.vault.entries) || [];
  const allowed = d.connected && d.unlocked && d.session;
  const lockedState = $("v-locked");
  lockedState.hidden = allowed && entries.length >= 0 && !!S.vault.loaded;
  if (!d.connected) {
    $("v-locked-h").textContent = "No device";
    $("v-locked-t").textContent = "Plug the InkVault device in.";
    $("v-allow").hidden = true;
  } else if (!d.unlocked) {
    $("v-locked-h").textContent = "The vault is locked";
    $("v-locked-t").textContent = "Unlock it with the PIN on the device.";
    $("v-allow").hidden = true;
  } else if (!d.session) {
    $("v-locked-h").textContent = "No access yet";
    $("v-locked-t").textContent = "The device shows entry titles to this computer only after you allow it there.";
    $("v-allow").hidden = false;
    $("v-allow").textContent = "Allow this computer";
  } else {
    $("v-locked-h").textContent = "Read the entry list";
    $("v-locked-t").textContent = "Titles, user names and sites only.";
    $("v-allow").hidden = false;
    $("v-allow").textContent = "Load entries";
  }
  // pinned first, like the device's list (a stable sort keeps the order within each group)
  const show = !lockedState.hidden ? [] : [...entries].sort((a, b) => (b.pinned ? 1 : 0) - (a.pinned ? 1 : 0));
  $("v-table").hidden = !lockedState.hidden;
  $("v-add").disabled = !!S.op || !allowed;
  const q = $("v-search").value.trim().toLowerCase();
  const rows = $("v-rows");
  rows.replaceChildren();
  let n = 0;
  for (const e of show) {
    const site = e.type === "identity" ? "any site" : e.type === "card" ? (e.last4 ? "•••• " + e.last4 : "card")
      : (e.site || "—");
    if (q && !(e.title.toLowerCase().includes(q) || site.includes(q))) continue;
    n++;
    const tr = el("tr");
    if (S.sel === e.id) tr.className = "sel";
    const td1 = el("td");
    td1.append(el("span", "t", e.title), el("span", "u",
      e.type === "identity" ? [e.given_name, e.family_name].filter(Boolean).join(" ") || e.profile || ""
        : e.type === "card" ? [e.holder, e.card_expiry && "exp " + e.card_expiry].filter(Boolean).join(" · ") : (e.user || "")));
    const td2 = el("td", "s", site);
    const td3 = el("td", "tags");
    const xt = expiryTag(e);
    if (xt) td3.append(xt);
    if (e.pinned) td3.append(el("span", "tag", "pinned"));
    for (const t of entryTags(e)) td3.append(el("span", "tag outline", t));
    tr.append(td1, td2, td3);
    tr.addEventListener("click", () => openEditor(e));
    rows.append(tr);
  }
  $("v-count").textContent = lockedState.hidden
    ? (n === show.length ? show.length : n + " of " + show.length) + " entries · titles, user names and sites only" : "";
  if (S.sel && !entries.some((e) => e.id === S.sel) && S.editing === null) closeEditor();
}

function setType(t) {
  for (const r of document.querySelectorAll("input[name=etype]")) r.checked = r.value === t;
  $("e-login").hidden = t !== "password";
  $("e-identity").hidden = t !== "identity";
  $("e-card").hidden = t !== "card";
  $("e-exp-row").hidden = t === "card" || !expirySupported();      // a card keeps its own MM/YY
  $("e-notes-hint").textContent = t === "note" ? "the text of the note: stored on the device and never shown here"
    : "stored on the device and never shown here: read it on the device by holding SHOW";
  // the device shows notes on logins and note entries only (not on profiles, cards or 2FA-only entries)
  const cur = S.editing ? currentEntry() : null;
  $("e-notes-row").hidden = (t === "identity" || t === "card" || (cur && cur.type === "totp")) && !(cur && cur.has_note);
}

function openEditor(e) {
  S.sel = e ? e.id : null;
  S.editing = e ? e.id : 0;
  $("v-editor").hidden = false;
  $("e-note").hidden = true;
  $("e-head").textContent = e ? e.title : "New entry";
  $("e-type-row").hidden = !!e;
  const type = e ? (["identity", "card", "note"].includes(e.type) ? e.type : "password") : "password";
  $("e-type-card").hidden = !cardSupported();
  $("e-notes").value = "";                             // write-only: the app never reads a note back
  $("e-notes").placeholder = e && e.has_note ? "a note is stored — type a new one to replace it"
    : "optional · up to 160 characters";
  $("e-notes-rm-row").hidden = !(e && e.has_note);
  $("e-notes-rm").checked = false;
  setType(type);
  $("e-card-holder").value = e && e.holder || "";
  $("e-card-number").value = "";                       // never filled back: the app does not have the number
  $("e-card-number").placeholder = e && e.last4 ? "•••• " + e.last4 + " — type a new number to replace it" : "digits, spaces allowed";
  $("e-card-expiry").value = e && e.card_expiry || "";
  $("e-card-expiry").placeholder = e ? "kept on the device — type a new one to replace it" : "12/29";
  $("e-title").value = e ? e.title : "";
  $("e-user").value = e && e.user || "";
  $("e-site").value = e && e.site || "";
  $("e-gen").checked = !e;
  $("e-pw-state").textContent = e && e.password ? "stored on the device — never shown here" + pwAgeWords(e)
    : "not set yet";
  const otp = e && e.totp;
  $("e-totp-state").textContent = otp ? "set up" + (otp.digits ? " · " + otp.digits + " digits / " + (otp.period || 30) + " s" : "") : "not set up";
  $("e-totp-rm-row").hidden = !otp;
  $("e-totp-rm").checked = false;
  $("e-otp").value = "";
  for (const r of document.querySelectorAll("input[name=eprof]")) r.checked = r.value === ((e && e.profile) || "personal");
  for (const i of document.querySelectorAll("#e-identity input[data-id]")) i.value = (e && e[i.dataset.id]) || "";
  $("e-exp-row").hidden = type === "card" || !expirySupported();
  setExpiryInputs(e && e.expires);
  renderExpiryHint();
  $("e-pin-row").hidden = !pinSupported();
  $("e-pin").checked = !!(e && e.pinned);
  $("e-delete").hidden = !e;
  $("e-save").textContent = e ? "Save" : "Add";
  renderVault();
}

function closeEditor() {
  S.sel = null; S.editing = null;
  $("v-editor").hidden = true;
  renderVault();
}

function currentEntry() { return (S.vault.entries || []).find((x) => x.id === S.sel) || null; }

function editorBody() {
  const e = currentEntry();
  const type = e ? (["identity", "card", "note"].includes(e.type) ? e.type : "password")
    : document.querySelector("input[name=etype]:checked").value;
  const b = { id: e ? e.id : 0 };
  if (!e) b.type = type;
  const title = $("e-title").value.trim();
  if (!e || title !== e.title) b.title = title;
  if (!$("e-exp-row").hidden) {
    const exp = expiryFromInputs();
    if (exp === null) throw new Error("The expiry date is not valid.");
    if ((exp || 0) !== ((e && e.expires) || 0)) b.expires = exp;
  }
  if (!$("e-pin-row").hidden && $("e-pin").checked !== !!(e && e.pinned)) b.pinned = $("e-pin").checked;
  const note = $("e-notes-row").hidden ? "" : $("e-notes").value.trim();
  if (note) b.note = note;
  else if ($("e-notes-rm").checked) b.remove_note = true;
  if (type === "note") return b;
  if (type === "card") {
    if (e) b.card = true;
    const holder = $("e-card-holder").value.trim(), num = $("e-card-number").value.trim(), exp = $("e-card-expiry").value.trim();
    if (!e || holder !== (e.holder || "")) b.holder = holder;
    if (num) b.card_number = num;
    if (!e || exp !== (e.card_expiry || "")) b.card_expiry = exp;
    return b;
  }
  if (type === "identity") {
    const prof = document.querySelector("input[name=eprof]:checked").value;
    if (!e || prof !== e.profile) b.profile = prof;
    for (const i of document.querySelectorAll("#e-identity input[data-id]")) {
      const v = i.value.trim();
      if (!e || v !== (e[i.dataset.id] || "")) b[i.dataset.id] = v;
    }
  } else {
    const user = $("e-user").value.trim(), site = $("e-site").value.trim();
    if (!e || user !== (e.user || "")) b.user = user;
    if (!e || site !== (e.site || "")) b.site = site;
    if ($("e-gen").checked) b.generate_password = true;
    if ($("e-totp-rm").checked) b.remove_totp = true;
  }
  return b;
}

// -- Sign-in flow -----------------------------------------------------------------------------

function kindWords(k) { return KIND_WORDS[k] || (k || "").replace(/_/g, " "); }

function renderFlow() {
  const f = S.flow;
  const card = $("flow-card");
  card.hidden = !f;
  if (!f) return;
  const r = f.result;
  $("fl-site").textContent = (r && r.domain) || f.site || "";
  const tag = $("fl-tag");
  if (f.running) { tag.textContent = "running"; tag.className = "tag outline"; }
  else if (r) {
    const map = { done: ["signed in", "fill"], waiting: ["waiting", "outline"], cancelled: ["stopped", "outline"],
      blocked: ["BLK", "red"], refused: ["no", "red"], timeout: ["t/o", "outline"], wrong_layout: ["kbd", "outline"] };
    const [t, c] = map[r.status] || [r.status === "handover" ? "hand over" : "stopped", r.status === "error" ? "red" : "outline"];
    tag.textContent = t; tag.className = "tag " + c;
  }
  // "step 2 · password typed" / "waiting for you: trust page"
  const steps = f.steps;
  const last = steps[steps.length - 1];
  let now;
  if (f.running && f.page && (!last || f.page.n > last.n)) {
    now = "step " + f.page.n + " · " + kindWords(f.page.kind) + (["identifier", "password", "credentials", "totp"].includes(f.page.kind) ? " — look at the device" : "");
  } else if (f.running && last) {
    now = last.action === "waited" ? "step " + last.n + " · waiting for you: " + kindWords(last.kind)
      : "step " + last.n + " · " + kindWords(last.kind) + (last.action === "filled" ? " typed" : "");
  } else if (r) {
    now = r.title || r.status;
  } else {
    now = "starting…";
  }
  $("fl-now").textContent = now;
  const ol = $("fl-steps");
  ol.replaceChildren();
  for (const st of steps) {
    const li = el("li");
    const [t, c] = ACTION_TAGS[st.action] || [st.action, "outline"];
    const w = el("span");
    w.append(document.createTextNode(kindWords(st.kind)));
    if (st.domain) w.append(el("span", "d", st.domain));
    li.append(el("span", "n", st.n), el("span", "tag " + c, t), w);
    ol.append(li);
  }
  if (f.running && f.page && (!last || f.page.n > last.n)) {
    const li = el("li", "cur");
    li.append(el("span", "n", f.page.n), el("span", "tag outline", "…"), el("span", null, kindWords(f.page.kind)));
    ol.append(li);
  }
  const holds = r ? r.confirmations : f.confirmations || 0;
  $("fl-holds").textContent = "Confirmations on the device so far: " + holds + " (one per page with a secret)";
  const msg = r ? r.message : (last && last.action === "waited" ? last.note : "");
  $("fl-msg").hidden = !msg;
  $("fl-msg").textContent = msg || "";
  $("fl-msg").classList.toggle("bad", !!r && !["done", "waiting", "cancelled", "handover"].includes(r.status));
  $("fl-stop").hidden = !f.running;
  $("fl-resume").hidden = f.running || !(S.daemon.can_resume || (r && r.resumable));
  $("fl-dismiss").hidden = f.running;
}

// -- First run -----------------------------------------------------------------------------

function deviceReady() { return S.device.connected && S.device.unlocked; }

function goStep(n) {
  S.step = n;
  for (let i = 1; i <= 4; i++) $("step-" + i).hidden = i !== n;
  if (n === 2 && !S.device.secure && !S.op && !S.done.pairTried) {
    S.done.pairTried = true;
    showNote("s2-note", "");
    $("s2-sas").textContent = "··· ···";
    post("/api/op/pair").then((r) => { if (!r.ok) showNote("s2-note", r.message || r.error, true); });
  }
  if (n === 4) S.fillMark = S.fills.length;
  renderSetup();
}

function renderSetup() {
  const d = S.device;
  const ready = deviceReady();
  S.done[1] = ready;
  if (d.secure) S.done[2] = true;
  for (const li of document.querySelectorAll("#steps li")) {
    const n = +li.dataset.step;
    li.classList.toggle("cur", n === S.step);
    li.classList.toggle("done", n !== S.step && !!S.done[n]);
  }
  // 1
  $("s1-sub").textContent = d.connected ? ["Found:", d.name, "· firmware", d.firmware, "·", d.unlocked ? "unlocked" : "locked"].join(" ") : "Looking for the device…";
  $("s1-text").textContent = !d.connected ? "Plug the InkVault device into this computer (the panel first, then USB)."
    : (d.unlocked ? "The device is connected and unlocked." : "Unlock the device with its PIN.");
  $("s1-hint").textContent = d.released ? "The app has let go of the device (Device → Connect to use it again)." : (d.connected ? "" : (d.error || ""));
  const g = S.gate || {};
  const other = g.state === "other_device";
  if (other) {
    $("s1-text").textContent = "This is not the InkVault set up in this app (" + (g.mine || "?") + "). Connected now: " +
      (g.connected_uid || "?") + ".";
    $("s1-hint").textContent = "Use it instead only if it is yours: the app then stops working with the old one.";
  }
  $("s1-replace").hidden = !other;
  $("s1-replace").textContent = replaceArmed ? "Replace " + (g.mine || "the old one") + " with this one?" : "Use this device instead";
  $("s1-replace").className = "btn" + (replaceArmed ? " danger" : "");
  $("s1-next").disabled = !ready || other;
  // 2
  $("s2-sub").textContent = d.connected ? "Found: " + d.name + " · " + (d.unlocked ? "unlocked" : "locked") : "no device";
  const o = S.op;
  $("s2-wait").hidden = !(o && o.kind === "pair" && o.state === "device");
  if (o && o.kind === "pair" && o.sas) $("s2-sas").textContent = o.sas.slice(0, 3) + " " + o.sas.slice(3);
  $("s2-next").hidden = !d.secure;
  $("s2-skip").hidden = !!d.secure;
  // 3
  const demo = o && o.kind === "demo";
  $("s3-wait").hidden = !(demo && o.state === "device");
  if (demo && o.message) $("s3-wait-t").textContent = o.message.split(":")[0] + "…";
  $("s3-load").disabled = !!o || !ready;
  $("s3-load").textContent = S.done[3] ? "Next" : "Load demo entries";
  // 4
  const f = S.fillMark === null ? null : S.fills.slice(S.fillMark).reverse().find((x) => x.status === "done");
  S.done[4] = !!f;
  $("s4-done").hidden = !f;
  if (f) $("s4-done-t").textContent = "It works: " + fillMessage(f);
  const last = S.fillMark !== null && S.fills.length > S.fillMark ? S.fills[S.fills.length - 1] : null;
  if (last && last.status !== "done") showNote("s4-note", last.message, true);
}

function setupOpFinished(o) {
  if (o.kind === "pair") {
    showNote("s2-note", o.message, o.state === "failed");
    if (o.state === "failed") $("s2-skip").textContent = "Continue (unencrypted link)";
  }
  if (o.kind === "demo") {
    showNote("s3-note", o.message, o.state === "failed");
    if (o.state === "done") S.done[3] = true;
  }
  renderSetup();
}

// -- history ----------------------------------------------------------------------------

const TAGS = {
  wrong_layout: ["kbd", "outline"],
  done: ["ok", "fill"], dry_run: ["plan", "outline"], refused: ["no", "red"], blocked: ["BLK", "red"],
  no_entry: ["none", "outline"], no_fields: ["none", "outline"], not_active: ["focus", "outline"],
  error: ["err", "red"], waiting: ["wait", "outline"], stopped: ["stop", "outline"], cancelled: ["stop", "outline"],
  timeout: ["t/o", "outline"], handover: ["hand", "outline"],
};
const ENTER_HINT = "Press Enter to continue.";
function fillMessage(f) {
  return f.submit_pending && !f.message.toLowerCase().includes(ENTER_HINT.toLowerCase())
    ? f.message + " " + ENTER_HINT : f.message;
}
function fillTag(f) {
  let [tag, cls] = TAGS[f.status] || [f.status, "outline"];
  if (f.status === "refused" && f.reason === 4) { tag = "t/o"; cls = "outline"; }
  return el("span", "tag " + cls, tag);
}
function fillFields(f) { return (f.fields || []).filter((t) => t && t !== "other").map((t) => t.replace("_", " ")).join(", "); }

function renderFills() {
  const list = $("fills");
  list.replaceChildren();
  const items = S.fills.slice(-50).reverse();
  for (const f of items) {
    const li = el("li");
    li.append(fillTag(f), el("span", "when", hhmm(f.time)), el("span", "site", f.domain || "—"));
    const ff = fillFields(f);
    li.append(el("span", "msg", fillMessage(f) + (ff ? "  ·  " + ff : "")));
    list.append(li);
  }
  $("fills-empty").hidden = items.length > 0;
  const box = $("last-fill");
  box.replaceChildren();
  const f = S.fills[S.fills.length - 1];
  if (!f) { box.append(el("p", "muted", "No fills since the app started.")); return; }
  box.append(el("p", "small muted", hhmm(f.time) + " · " + (f.domain || "—")));
  const row = el("p");
  row.append(fillTag(f), document.createTextNode("  " + fillMessage(f)));
  box.append(row);
  if (f.submit_pending) box.append(el("p", "device-hint", "The form is filled. Press Enter in it to continue."));
}

// -- assistant (settings) ---------------------------------------------------------------

function renderAgent() {
  const a = S.agent || {};
  const doc = a.doctor || {};
  const perc = doc.perception || [];
  $("ag-perception").textContent = doc.error ? "unavailable" :
    (perc.length ? perc.map((p) => p === "atspi" ? "accessibility" : p === "ocr" ? "screen text (OCR)" : p).join(", ") : "nothing — use manual mode on the device");
  $("ag-planner").textContent = doc.planner ? (doc.planner === "rules+llm" ? "rules + local model" : "rules only") : "—";
  $("ag-llm").textContent = a.llm_action ? a.llm_action + "…" : (doc.llm ? "running" : "stopped");
  const msg = doc.error || (a.llm_action ? null : a.llm_message);
  $("ag-note").hidden = !msg;
  $("ag-note").textContent = msg || "";
  const list = $("ag-checks");
  list.replaceChildren();
  for (const c of doc.checks || []) {
    const li = el("li");
    const d = el("span", "dot" + (c.ok ? " on" : ""));
    const t = el("div");
    t.append(el("span", null, c.text));
    if (!c.ok && c.fix) t.append(el("span", "fix", c.fix));
    li.append(d, t);
    list.append(li);
  }
  $("ag-checks-h").hidden = !(doc.checks || []).length;
  const busy = !!a.llm_action;
  $("btn-llm-17").disabled = busy || !a.llm_script;
  $("btn-llm-06").disabled = busy || !a.llm_script;
  $("btn-llm-stop").disabled = busy || !doc.llm;
  dot("sf-llm-dot", !!doc.llm);
  $("sf-llm").textContent = a.llm_action ? a.llm_action + "…" : (doc.llm ? "local model ready" : "rules only (no model)");
}

// -- Fill history from the device log --------------------------------------------------------

const AUDIT = {
  typed: ["ok", "fill", "typed"], partial: ["part", "outline", "partly typed"], nothing: ["none", "outline", "nothing typed"],
  refused: ["no", "red", "refused on the device"], blocked: ["BLK", "red", "blocked: looks like another site"],
  no_entry: ["none", "outline", "no entry for this site"], timeout: ["t/o", "outline", "no answer on the device"],
  step: ["step", "outline", "sign-in step"], moved: ["move", "outline", "sign-in moved to another site"],
  manual: ["man", "outline", "typed in manual mode"], pw_saved: ["pw", "fill", "new password saved"],
  pw_kept: ["pw", "outline", "old password kept"],
};

function renderAudit() {
  const v = S.vault || {};
  const recs = (v.audit || []).slice().reverse();
  const o = S.op;
  const mine = o && o.kind === "audit";
  $("au-confirm").hidden = !(mine && o.state === "device");
  $("au-read").disabled = !!o || !S.device.connected || !S.device.unlocked;
  $("au-read").textContent = v.audit_loaded ? "Read new records" : "Read the device log";
  const list = $("au-list");
  list.replaceChildren();
  for (const r of recs) {
    const [tag, cls, words] = AUDIT[r.result] || [r.result, "outline", r.result];
    const li = el("li");
    li.append(el("span", "tag " + cls, tag), el("span", "when", r.time ? new Date(r.time * 1000).toLocaleString() : "#" + r.no),
      el("span", "site", r.domain || "—"));
    const parts = [words];
    if (r.title) parts.push(r.title);
    const typed = (r.done || []).filter((t) => t && t !== "other").map((t) => t.replace(/_/g, " "));
    const asked = (r.types || []).filter((t) => t && t !== "other").map((t) => t.replace(/_/g, " "));
    if (typed.length) parts.push("typed: " + typed.join(", "));
    else if (asked.length && r.result !== "typed") parts.push("asked: " + asked.join(", "));
    if (r.reason_text && !["refused", "blocked", "no_entry", "timeout"].includes(r.result)) parts.push(r.reason_text);
    if (r.note && r.note !== words && r.note !== r.reason_text) parts.push(r.note);
    li.append(el("span", "msg", parts.join(" · ")));
    list.append(li);
  }
  $("au-empty").hidden = recs.length > 0;
  $("au-empty").textContent = v.audit_loaded ? "No records on the device." : "Not read yet.";
}

// -- Backup -------------------------------------------------------------------------------

let armed = null;   // "name|merge" or "name|replace": the backup button that asks for a second click

function renderBackup() {
  const v = S.vault || {};
  $("bk-dir").textContent = v.backup_dir || "—";
  const o = S.op;
  const mine = o && (o.kind === "backup" || o.kind === "restore" || o.kind === "settings_restore");
  $("bk-confirm").hidden = !(mine && o.state === "device");
  if (mine && o.state === "device") $("bk-confirm-t").textContent = o.message;
  if (mine && o.state === "running" && o.message) showNote("bk-note", o.message, false);
  const ready = S.device.connected && S.device.unlocked && S.device.session;
  $("bk-make").disabled = !!o || !ready;
  $("bk-make").title = ready ? "" : "Allow this computer on the device first (Device → Allow this computer).";
  const list = $("bk-list");
  list.replaceChildren();
  const items = v.backups || [];
  for (const b of items) {
    const li = el("li");
    li.append(el("span", "tag outline", b.error ? "bad" : String(b.entries)),
      el("span", "when", b.created ? new Date(b.created * 1000).toLocaleString() : "no date"),
      el("span", "site", b.name));
    const row = el("span", "msg");
    row.append(document.createTextNode(b.error ? b.error : b.entries + " entries · firmware " + b.firmware + "  "));
    if (!b.error) {
      // two clicks each: "Add new…" merges (nothing deleted, firmware 1.8+), "Restore…" replaces every entry
      for (const [mode, label, ask, cls] of [["merge", "Add new…", "Add the new entries?", " primary"],
                                             ["replace", "Restore…", "Replace all entries?", " danger"]]) {
        const key = b.name + "|" + mode, on = armed === key;
        const btn = el("button", "btn" + (on ? cls : ""), on ? ask : label);
        btn.type = "button";
        btn.disabled = !!o || !ready;
        btn.title = mode === "merge" ? "Adds the entries of this backup that the device does not have; deletes nothing."
                                     : "Replaces every entry on the device with this backup.";
        btn.addEventListener("click", () => {
          if (armed !== key) { armed = key; renderBackup(); return; }
          armed = null;
          showNote("bk-note", "");
          post("/api/op/restore", { name: b.name, merge: mode === "merge" })
            .then((r) => { if (!r.ok) showNote("bk-note", r.message || r.error, true); });
          renderBackup();
        });
        row.append(btn, document.createTextNode(" "));
      }
      if (b.settings) {     // the device settings saved with this backup: each change is confirmed on the device
        const sb = el("button", "btn", "Settings…");
        sb.type = "button";
        sb.disabled = !!o || !ready;
        sb.title = "Puts the device settings saved with this backup back (auto-lock, sleep, theme…); the device asks for each.";
        sb.addEventListener("click", () => {
          showNote("bk-note", "");
          post("/api/op/settings_restore", { name: b.name })
            .then((r) => { if (!r.ok) showNote("bk-note", r.message || r.error, true); });
        });
        row.append(sb);
      }
    }
    li.append(row);
    list.append(li);
  }
  $("bk-empty").hidden = items.length > 0;
  const sel = $("ex-name"), keep = sel.value;
  sel.replaceChildren();
  for (const b of items) {
    if (b.error) continue;
    const op = el("option", null, (b.created ? new Date(b.created * 1000).toLocaleString() : b.name) + " · " + b.entries + " entries");
    op.value = b.name;
    sel.append(op);
  }
  if (keep) sel.value = keep;
  $("ex-go").disabled = !!o || !sel.options.length;
  const ex = o && o.kind === "export";
  if (ex && o.message) showNote("ex-note", o.message, o.state === "failed");
}

// -- time zone (Settings → Device) ---------------------------------------------------------------

function tzLabel(min) {
  const a = Math.abs(min);
  return "UTC" + (min < 0 ? "−" : "+") + pad2(Math.floor(a / 60)) + ":" + pad2(a % 60);
}
function hostTzMin() { return -new Date().getTimezoneOffset(); }   // this computer, now (CET +60, CEST +120)
function fillTzOptions() {
  const sel = $("ds-tz_min");
  if (sel.options.length) return;
  for (let m = -720; m <= 840; m += 15) {
    const o = el("option", null, tzLabel(m));
    o.value = String(m);
    sel.append(o);
  }
}

function renderDeviceSettings() {
  fillTzOptions();
  const ds = (S.vault || {}).device_settings;
  const o = S.op;
  const mine = o && (o.kind === "setting" || o.kind === "settings");
  $("ds-confirm").hidden = !(mine && o.state === "device");
  if (mine && o.state === "device") $("ds-confirm-t").textContent = o.message;
  for (const f of document.querySelectorAll("#ds-form [data-name]")) {
    const v = ds ? ds[f.dataset.name] : undefined;
    if (document.activeElement !== f) f.value = v === undefined || v === null ? "" : (f.dataset.bool ? (v ? "1" : "0") : String(v));
    f.disabled = !ds || !!o || !S.device.connected || !gateOk();
  }
  $("ds-idle-row").hidden = !!ds && (ds.idle_s === undefined || ds.idle_s === null);   // idle screen timeout: firmware ≥ 0.6.1
  for (const k of ["host_info", "usb_lock", "list_order", "theme"]) {   // newer firmware only
    $("ds-" + k + "-row").hidden = !!ds && (ds[k] === undefined || ds[k] === null);
  }
  const d = S.device;
  $("ds-secure").textContent = d.secure_required === undefined || d.secure_required === null ? "—"
    : (d.secure_required ? "yes (paired since start)" : "no");
  $("ds-read").disabled = !!o || !d.connected || !gateOk();
  const host = hostTzMin();
  const devTz = ds ? ds.tz_min : null;
  $("ds-tz-host").disabled = !ds || !!o || !d.connected || !gateOk() || devTz === host;
  $("ds-tz-host-t").textContent = "this computer: " + tzLabel(host) + (devTz === host ? " (same)" : "");
}

function sendSetting(f) {
  const ds = (S.vault || {}).device_settings;
  if (!ds) return;
  const name = f.dataset.name;
  let value = f.value;
  if (f.dataset.num) value = parseInt(value, 10);
  if (f.dataset.bool) value = value === "1";
  if (ds[name] === value || (f.dataset.num && Number.isNaN(value))) return renderDeviceSettings();
  showNote("ds-note", "");
  post("/api/op/setting", { name, value }).then((r) => {
    if (!r.ok) { showNote("ds-note", r.message || r.error, true); renderDeviceSettings(); }
  });
}

function renderHostStatus() {
  const h = S.hostStatus || {};
  $("hs-state").textContent = !h.time ? "Not sent yet (sent while the device is connected and unlocked)."
    : (h.state === "sent" ? "Last sent " + hhmm(h.time) + ": " + h.text : h.text);
  const p = S.hostPage || {};
  $("hp-state").textContent = !p.time ? "Not sent yet (protocol 9 firmware, paired, unlocked, \"pc text\" on)."
    : (p.state === "sent" ? "Last sent " + hhmm(p.time) + ": " + p.text : p.text);
}

function renderSettings() {
  renderDeviceSettings();
  const st = S.settings;
  if (!st) return;
  const v = st.values || {};
  for (const r of document.querySelectorAll("input[name=model]")) r.checked = r.value === v.model;
  $("set-autostart").checked = !!v.model_autostart;
  $("set-autostart").disabled = v.model === "off";
  $("set-open-on-connect").checked = v.open_on_connect !== false;
  $("set-tz-follow").checked = v.tz_follow !== false;
  for (const c of document.querySelectorAll("[data-hs]")) c.checked = v[c.dataset.hs] !== false;
  for (const f of document.querySelectorAll("[data-ps]")) {
    if (document.activeElement !== f) f.value = v[f.dataset.ps] || "";
  }
  $("ps-cmd").value = v.page_cmd || "";
  $("set-file").textContent = "Saved in " + st.file + (st.error ? " (" + st.error + ")" : "");
  const sys = st.system || {};
  const keys = $("set-keys");
  keys.replaceChildren();
  for (const k of sys.hotkeys || []) {
    const li = el("li");
    li.append(el("span", null, k.action === "fill" ? "Fill the active window" : "Open the app"), el("span", "mono", k.key));
    keys.append(li);
  }
  if (!(sys.hotkeys || []).length) keys.append(el("li", "muted", "No hotkey installed."));
  $("set-auto").textContent = sys.autostart === "enabled" ? "on" : (sys.autostart === "disabled" ? "off" : (sys.autostart || "—"));
}

// -- log, connection ----------------------------------------------------------------------

function log(msg, t) {
  const ol = $("log");
  const li = el("li");
  li.append(el("span", "t", hhmmss(t || Date.now() / 1000)), document.createTextNode(msg));
  ol.prepend(li);
  while (ol.children.length > 80) ol.lastChild.remove();
}
function setConn(ok, text) {
  dot("sf-conn-dot", ok, !ok);
  $("sf-conn").textContent = text;
}

function onEvent(ev) {
  const d = ev.data || {};
  switch (ev.type) {
    case "device": S.device = d; renderDevice(); renderGate(); break;
    case "gate": S.gate = d; renderGate(); break;
    case "clock": S.clock = d; renderClock(); break;
    case "ui_show":                                  // `inkvault_app open <view>` reuses this window
      if (!d.t || Date.now() / 1000 - d.t < 5) {     // never on a replayed old event after a reconnect
        if (d.view && TITLES[d.view]) showView(d.view);
        try { window.focus(); } catch (e) { /* the compositor decides */ }
        post("/api/ui/ack");
      }
      break;
    case "host_status": S.hostStatus = d; renderHostStatus(); break;
    case "host_page": S.hostPage = d; renderHostStatus(); break;
    case "agent": S.agent = d; renderAgent(); break;
    case "settings": S.settings = d; renderSettings(); break;
    case "vault": {
      S.vault = d;
      const cur = S.sel && (d.entries || []).find((x) => x.id === S.sel);
      if (cur) openEditor(cur); else renderVault();
      renderBackup(); renderDeviceSettings(); renderAudit();
      break;
    }
    case "op":
      S.op = (d.state === "done" || d.state === "failed") ? null : d;
      if (!S.op) {
        finishOp(d); setupOpFinished(d);
        if (d.kind === "backup" || d.kind === "restore" || d.kind === "settings_restore") showNote("bk-note", d.message, d.state === "failed");
        if (d.kind === "setting" || d.kind === "settings") showNote("ds-note", d.message, d.state === "failed");
        if (d.kind === "audit") showNote("au-note", d.message, d.state === "failed");
      }
      renderOp(); break;
    case "flow_started":
      if (!d.resume || !S.flow) S.flow = { running: true, steps: [], page: null, result: null, confirmations: 0 };
      else { S.flow.running = true; S.flow.result = null; }
      renderFlow(); break;
    case "flow_page":
      if (S.flow) { S.flow.page = d; S.flow.site = d.site; renderFlow(); }
      break;
    case "flow_step":
      if (S.flow) { S.flow.steps.push(d); S.flow.confirmations = d.confirmations; renderFlow(); }
      break;
    case "fill_started":
      S.daemon.fill_running = true; S.mockLines = []; S.boxOpen = false;
      log(d.source === "hotkey" ? "fill started by the hotkey" : "fill started", ev.t);
      renderFillCard(); break;
    case "fill_result":
      S.daemon.fill_running = false;
      if (d.flow) {
        if (!S.flow) S.flow = { steps: [], confirmations: 0 };
        S.flow.running = false; S.flow.result = d; S.flow.steps = d.steps || S.flow.steps;
        S.daemon.can_resume = !!d.resumable;
        renderFlow();
      }
      S.fills.push(d); renderFills(); renderFillCard(); renderSetup();
      if ((S.vault || {}).audit_loaded && S.device.session && !S.op) setTimeout(() => post("/api/op/audit"), 800);
      log(fillMessage(d), ev.t); break;
    case "mock_screen":
      if ((d.line || "").startsWith("+--")) {
        if (!S.boxOpen) S.mockLines = [];
        S.boxOpen = !S.boxOpen;
      }
      S.mockLines.push(d.line || "");
      S.mockLines = S.mockLines.slice(-16);
      renderFillCard(); break;
    case "log": if (d.msg) log(d.msg, ev.t); break;
  }
}

let lastId = 0;
let source = null;

async function loadState() {
  const r = await fetch("/api/state", { credentials: "same-origin" });
  if (!r.ok) throw new Error("status " + r.status);
  const s = await r.json();
  S.daemon = s.daemon; S.device = s.device; S.agent = s.agent; S.fills = s.fills || [];
  S.vault = s.vault || { entries: [] };
  S.settings = s.settings || null;
  S.gate = s.gate || null;
  S.clock = s.clock || null;
  S.hostStatus = s.host_status || null;
  S.hostPage = s.host_page || null;
  S.op = s.vault && s.vault.current || null;
  lastId = s.daemon.last_event || 0;
  const lastFlow = [...S.fills].reverse().find((x) => x.flow);
  if (lastFlow && lastFlow.resumable && s.daemon.can_resume) S.flow = { running: false, steps: lastFlow.steps, result: lastFlow, confirmations: lastFlow.confirmations };
  if (s.daemon.fill_running && s.daemon.flows && !S.flow) S.flow = { running: true, steps: [], page: null, result: null, confirmations: 0 };
  renderDevice(); renderAgent(); renderFills(); renderOp(); renderSettings(); renderFlow(); renderGate(); renderHostStatus();
}

function connectEvents() {
  if (source) source.close();
  source = new EventSource("/api/events?after=" + lastId);
  source.onopen = () => { setConn(true, "inkvaultd"); $("banner").hidden = true; };
  source.onmessage = (m) => { const ev = JSON.parse(m.data); lastId = ev.id; onEvent(ev); };
  source.onerror = () => { setConn(false, "daemon offline"); source.close(); setTimeout(reconnect, 2000); };
}

async function reconnect() {
  try {
    await loadState();
    connectEvents();
  } catch (e) {
    const b = $("banner");
    b.hidden = false;
    b.textContent = "Lost the connection to InkVault. Open the app again with Ctrl+Shift+P.";
    setTimeout(reconnect, 4000);
  }
}

function showView(name) {
  S.view = name;
  for (const t of document.querySelectorAll(".nav-item")) {
    if (t.dataset.view === name) t.setAttribute("aria-current", "page"); else t.removeAttribute("aria-current");
  }
  for (const v of document.querySelectorAll(".view")) v.hidden = v.id !== "view-" + name;
  $("view-title").textContent = TITLES[name];
  $("view-path").textContent = "~/" + name;
  renderGate();
  if (name === "setup") goStep(deviceReady() ? Math.max(S.step, 1) : 1);
  if (name === "settings" && S.device.connected && gateOk() && !S.op && !(S.vault || {}).device_settings) post("/api/op/settings");
  if (location.hash !== "#" + name) history.replaceState(null, "", "#" + name);
}

document.addEventListener("DOMContentLoaded", () => {
  for (const t of document.querySelectorAll(".nav-item")) t.addEventListener("click", () => showView(t.dataset.view));
  for (const t of document.querySelectorAll("[data-goto]")) t.addEventListener("click", () => showView(t.dataset.goto));
  $("btn-fill").addEventListener("click", () => post("/api/fill", { delay: 3 }));
  $("btn-session").addEventListener("click", () => { showNote("dev-note", ""); post("/api/op/session"); });
  $("btn-lock").addEventListener("click", () => { showNote("dev-note", ""); post("/api/op/lock"); });
  $("btn-pair").addEventListener("click", openPair);
  $("pair-close").addEventListener("click", () => $("pair-dlg").close());
  $("btn-conn").addEventListener("click", () => post("/api/device", { connect: !!S.device.released }));
  $("btn-doctor").addEventListener("click", () => post("/api/doctor"));
  $("btn-llm-17").addEventListener("click", () => post("/api/llm", { action: "start", model: "1.7b" }));
  $("btn-llm-06").addEventListener("click", () => post("/api/llm", { action: "start", model: "0.6b" }));
  $("btn-llm-stop").addEventListener("click", () => post("/api/llm", { action: "stop" }));

  $("v-search").addEventListener("input", renderVault);
  $("v-add").addEventListener("click", () => openEditor(null));
  $("v-allow").addEventListener("click", () => post(S.device.session ? "/api/op/refresh" : "/api/op/session"));
  for (const r of document.querySelectorAll("input[name=etype]")) r.addEventListener("change", () => setType(r.value));
  $("e-cancel").addEventListener("click", closeEditor);
  $("e-exp-date").addEventListener("input", renderExpiryHint);
  $("e-exp-time").addEventListener("input", renderExpiryHint);
  $("e-exp-clear").addEventListener("click", () => { setExpiryInputs(0); renderExpiryHint(); });
  $("e-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    showNote("e-note", "");
    let body;
    try { body = editorBody(); } catch (err) { showNote("e-note", err.message, true); return; }
    const r = await post("/api/op/put", body);
    if (!r.ok) showNote("e-note", r.message || r.error, true);
  });
  $("e-delete").addEventListener("click", async () => {
    const e = currentEntry();
    if (!e) return;
    showNote("e-note", "");
    const r = await post("/api/op/delete", { id: e.id });
    if (!r.ok) showNote("e-note", r.message || r.error, true);
  });
  $("v-import").addEventListener("click", () => $("v-import-file").click());
  $("fw-update").addEventListener("click", () => $("fw-file").click());
  $("fw-file").addEventListener("change", async (ev) => {
    const f = ev.target.files && ev.target.files[0];
    ev.target.value = "";
    if (!f) return;
    if (f.size > 600000) { showNote("fw-note", "That is not an InkVault update file (too large).", true); return; }
    showNote("fw-note", "Reading " + f.name + " …");
    const bytes = new Uint8Array(await f.arrayBuffer());
    let bin = "";
    for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    const r = await post("/api/op/firmware", { ivfw_b64: btoa(bin) });
    if (!r.ok) showNote("fw-note", r.message || r.error, true);
  });
  $("v-import-ssh").addEventListener("click", async () => {
    showNote("v-note", "Reading ~/.ssh …");
    const r = await post("/api/op/import_ssh", {});
    if (!r.ok) showNote("v-note", r.message || r.error, true);
  });
  let exArmed = false;
  $("ex-go").addEventListener("click", async () => {
    const words = $("ex-words").value.trim().split(/\s+/).filter(Boolean);
    if (words.length !== 6) { showNote("ex-note", "Type the six backup words.", true); return; }
    if (!exArmed) {
      exArmed = true;
      $("ex-go").textContent = "Write clear text?";
      $("ex-go").classList.add("danger");
      return;
    }
    exArmed = false;
    $("ex-go").textContent = "Export…";
    $("ex-go").classList.remove("danger");
    showNote("ex-note", "Opening the backup…");
    const r = await post("/api/op/export", { name: $("ex-name").value, format: $("ex-format").value, words: words.join(" ") });
    $("ex-words").value = "";
    if (!r.ok) showNote("ex-note", r.message || r.error, true);
  });
  $("v-import-file").addEventListener("change", async (ev) => {
    const f = ev.target.files && ev.target.files[0];
    ev.target.value = "";                       // the file is read once and not kept by the page
    if (!f) return;
    if (f.size > 1000000) { showNote("v-note", "The file is larger than 1 MB.", true); return; }
    showNote("v-note", "Reading " + f.name + " …");
    let text = await f.text();
    const r = await post("/api/op/import", { csv: text });
    text = "";
    if (!r.ok) showNote("v-note", r.message || r.error, true);
  });
  $("e-otp-btn").addEventListener("click", async () => {
    const e = currentEntry();
    const uri = $("e-otp").value.trim();
    if (!uri) return;
    showNote("e-note", "");
    const body = { uri };
    if (e) body.id = e.id; else { body.title = $("e-title").value.trim(); body.site = $("e-site").value.trim(); }
    const r = await post("/api/op/totp", body);
    if (!r.ok) showNote("e-note", r.message || r.error, true);
  });
  for (const r of document.querySelectorAll("input[name=model]")) {
    r.addEventListener("change", () => post("/api/settings", { model: r.value }));
  }
  for (const c of document.querySelectorAll("[data-hs]")) {
    c.addEventListener("change", () => post("/api/settings", { [c.dataset.hs]: c.checked }));
  }
  for (const f of document.querySelectorAll("[data-ps]")) {
    f.addEventListener("change", async () => {
      const value = f.dataset.ps === "page_gauges" ? f.value.replace(/\s+/g, "") : f.value.trim();
      const r = await post("/api/settings", { [f.dataset.ps]: value });
      showNote("ps-note", r.ok ? "" : "Not saved: " + (r.message || r.error), !r.ok);
      if (!r.ok) renderSettings();
    });
  }
  $("set-open-on-connect").addEventListener("change", (e) => post("/api/settings", { open_on_connect: e.target.checked }));
  $("set-autostart").addEventListener("change", (e) => post("/api/settings", { model_autostart: e.target.checked }));
  for (const f of document.querySelectorAll("#ds-form [data-name]")) f.addEventListener("change", () => sendSetting(f));
  $("ds-tz-host").addEventListener("click", () => {
    const f = $("ds-tz_min");
    f.value = String(hostTzMin());
    sendSetting(f);
  });
  $("set-tz-follow").addEventListener("change", (e) => post("/api/settings", { tz_follow: e.target.checked }));
  $("ds-read").addEventListener("click", () => { showNote("ds-note", ""); post("/api/op/settings"); });
  $("au-read").addEventListener("click", () => { showNote("au-note", ""); post("/api/op/audit"); });
  $("fl-stop").addEventListener("click", () => post("/api/flow/stop"));
  $("fl-resume").addEventListener("click", () => post("/api/fill", { resume: true }));
  $("fl-dismiss").addEventListener("click", () => { S.flow = null; renderFlow(); });
  $("bk-make").addEventListener("click", () => {
    showNote("bk-note", "");
    post("/api/op/backup").then((r) => { if (!r.ok) showNote("bk-note", r.message || r.error, true); });
  });
  $("s1-next").addEventListener("click", () => remember(false, "s1-note").then((r) => { if (r.ok) goStep(2); }));   // app gate: remember this device
  $("s1-replace").addEventListener("click", () => onReplace("s1-note", renderGate));
  $("gate-replace").addEventListener("click", () => onReplace("gate-note", renderGate));
  $("gate-mine-btn").addEventListener("click", () => remember(false, "gate-note"));
  $("clock-sync").addEventListener("click", () => post("/api/clock/sync"));
  $("ds-clock-sync").addEventListener("click", () => post("/api/clock/sync"));
  $("gate-connect").addEventListener("click", () => post("/api/device", { connect: true }));
  $("s2-skip").addEventListener("click", () => goStep(3));
  $("s2-next").addEventListener("click", () => goStep(3));
  $("s3-skip").addEventListener("click", () => goStep(4));
  $("s3-load").addEventListener("click", () => {
    if (S.done[3]) return goStep(4);
    showNote("s3-note", "");
    post("/api/op/demo").then((r) => { if (!r.ok) showNote("s3-note", r.message || r.error, true); });
  });
  $("s4-open").addEventListener("click", async () => {
    const r = await post("/api/demo-page");
    showNote("s4-note", r.message || r.error, !r.ok);
  });
  $("s4-finish").addEventListener("click", () => showView("device"));
  for (const b of document.querySelectorAll("[data-back]")) b.addEventListener("click", () => goStep(+b.dataset.back));
  const h = location.hash.slice(1);
  showView(TITLES[h] ? h : "device");
  window.addEventListener("hashchange", () => { const v = location.hash.slice(1); if (TITLES[v]) showView(v); });
  reconnect();
});
