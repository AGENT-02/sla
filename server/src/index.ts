import defaultRvas from "../init_rvas.json";

export interface Env {
  DB: D1Database;
  ADMIN_SECRET: string;
  SIGNING_SECRET: string;
  INIT_RVAS_JSON?: string;
}

interface LicenseRow {
  license_key: string;
  device_id: string | null;
  note: string;
  duration_days: number;
  expires_at: number;
  revoked: number;
  created_at: number;
  activated_at: number;
  last_check_at: number;
}

interface AppConfigRow {
  id: number;
  min_build: number;
  latest_version: string;
  update_message: string;
  store_url: string;
  allowed_hash_arm64: string;
  allowed_hash_arm64e: string;
  updated_at: number;
}

interface BannedDeviceRow {
  device_id: string;
  reason: string;
  license_key: string;
  binary_hash: string;
  arch: string;
  banned_at: number;
}

type RvaMap = Record<string, string[]>;

let tablesInitialized = false;

async function ensureSecurityTables(env: Env): Promise<void> {
  if (tablesInitialized) return;
  await env.DB.batch([
    env.DB.prepare(
      `CREATE TABLE IF NOT EXISTS banned_devices (
        device_id TEXT PRIMARY KEY,
        reason TEXT DEFAULT '',
        license_key TEXT DEFAULT '',
        binary_hash TEXT DEFAULT '',
        arch TEXT DEFAULT '',
        banned_at INTEGER NOT NULL
      )`
    ),
    env.DB.prepare(
      `CREATE TABLE IF NOT EXISTS app_config (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        min_build INTEGER DEFAULT 1,
        latest_version TEXT DEFAULT '1.0.0',
        update_message TEXT DEFAULT 'يتوفر تحديث إجباري جديد. يرجى تحديث التطبيق للمتابعة.',
        store_url TEXT DEFAULT 'https://toopa1.com',
        allowed_hash_arm64 TEXT DEFAULT '',
        allowed_hash_arm64e TEXT DEFAULT '',
        updated_at INTEGER DEFAULT 0
      )`
    ),
    env.DB.prepare(
      `INSERT OR IGNORE INTO app_config (id, min_build, latest_version, store_url, updated_at)
       VALUES (1, 1, '1.0.0', 'https://toopa1.com', 0)`
    ),
  ]);
  tablesInitialized = true;
}

async function getAppConfig(env: Env): Promise<AppConfigRow> {
  await ensureSecurityTables(env);
  const row = await env.DB.prepare("SELECT * FROM app_config WHERE id = 1").first<AppConfigRow>();
  return (
    row || {
      id: 1,
      min_build: 1,
      latest_version: "1.0.0",
      update_message: "يتوفر تحديث إجباري جديد. يرجى تحديث التطبيق للمتابعة.",
      store_url: "https://toopa1.com",
      allowed_hash_arm64: "",
      allowed_hash_arm64e: "",
      updated_at: 0,
    }
  );
}

async function isDeviceBanned(env: Env, deviceId: string): Promise<BannedDeviceRow | null> {
  if (!deviceId) return null;
  await ensureSecurityTables(env);
  return env.DB.prepare("SELECT * FROM banned_devices WHERE device_id = ?")
    .bind(deviceId)
    .first<BannedDeviceRow>();
}

async function banDevicePermanently(
  env: Env,
  deviceId: string,
  reason: string,
  licenseKey = "",
  binaryHash = "",
  arch = ""
): Promise<void> {
  if (!deviceId) return;
  await ensureSecurityTables(env);
  const now = Math.floor(Date.now() / 1000);
  const stmts = [
    env.DB.prepare(
      `INSERT OR REPLACE INTO banned_devices (device_id, reason, license_key, binary_hash, arch, banned_at)
       VALUES (?, ?, ?, ?, ?, ?)`
    ).bind(
      deviceId.slice(0, 128),
      reason.slice(0, 120),
      licenseKey.slice(0, 64),
      binaryHash.slice(0, 128),
      arch.slice(0, 16),
      now
    ),
    env.DB.prepare("UPDATE licenses SET revoked = 1 WHERE device_id = ?").bind(deviceId),
  ];
  if (licenseKey) {
    stmts.push(
      env.DB.prepare("UPDATE licenses SET revoked = 1 WHERE license_key = ?").bind(
        licenseKey.trim().toUpperCase()
      )
    );
  }
  await env.DB.batch(stmts);
}

function getRvaMap(env: Env): RvaMap {
  if (env.INIT_RVAS_JSON) {
    try {
      return JSON.parse(env.INIT_RVAS_JSON) as RvaMap;
    } catch {
      // Fallback to bundled init_rvas.json
    }
  }
  return defaultRvas as RvaMap;
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Headers": "Content-Type, X-Admin-Secret",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    },
  });
}

async function hmacSha256Hex(secret: string, message: string): Promise<string> {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sigBuf = await crypto.subtle.sign("HMAC", key, enc.encode(message));
  return Array.from(new Uint8Array(sigBuf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function requireAdmin(request: Request, env: Env): Response | null {
  const supplied = request.headers.get("X-Admin-Secret") || "";
  if (!env.ADMIN_SECRET || !constantTimeEqual(supplied, env.ADMIN_SECRET)) {
    return jsonResponse({ error: "Unauthorized" }, 401);
  }
  return null;
}

function generateLicenseKey(prefix = "TOOPA"): string {
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // unambiguous chars
  const bytes = new Uint8Array(12);
  crypto.getRandomValues(bytes);
  let raw = "";
  for (let i = 0; i < bytes.length; i++) {
    raw += alphabet[bytes[i] % alphabet.length];
  }
  return `${prefix}-${raw.slice(0, 4)}-${raw.slice(4, 8)}-${raw.slice(8, 12)}`;
}

function checkAllowedHash(cfg: AppConfigRow, arch: string, binaryHash: string): boolean {
  const expected = (arch === "arm64e" ? cfg.allowed_hash_arm64e : cfg.allowed_hash_arm64)
    .trim()
    .toLowerCase();
  if (!expected) return true; // Not pinned yet
  const actual = binaryHash.trim().toLowerCase();
  if (!actual || actual.length !== 64) return false;
  // Support comma-separated allowlist of valid build hashes
  const allowedList = expected
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  return allowedList.some((h) => constantTimeEqual(h, actual));
}

async function handleTamperReport(request: Request, env: Env): Promise<Response> {
  if (!env.SIGNING_SECRET) {
    return jsonResponse({ ok: false, error: "Server signing secret not configured" }, 500);
  }
  let payload: {
    device_id?: string;
    key?: string;
    arch?: string;
    reason?: string;
    binary_hash?: string;
    ts?: number;
    sig?: string;
  };
  try {
    payload = await request.json();
  } catch {
    return jsonResponse({ ok: false, error: "Invalid JSON" }, 400);
  }

  const deviceId = (payload.device_id || "").trim();
  const key = (payload.key || "").trim().toUpperCase();
  const arch = payload.arch === "arm64e" ? "arm64e" : "arm64";
  const reason = (payload.reason || "tamper").trim();
  const binaryHash = (payload.binary_hash || "").trim().toLowerCase();
  const ts = Number(payload.ts) || 0;
  const sig = (payload.sig || "").trim().toLowerCase();

  if (!deviceId || deviceId.length < 8 || !sig) {
    return jsonResponse({ ok: false, error: "Missing fields" }, 400);
  }

  const canonical = `TAMPER|${deviceId}|${key}|${arch}|${reason}|${binaryHash}|${ts}`;
  const expectedSig = await hmacSha256Hex(env.SIGNING_SECRET, canonical);
  if (!constantTimeEqual(sig, expectedSig)) {
    return jsonResponse({ ok: false, error: "Invalid signature" }, 403);
  }

  await banDevicePermanently(env, deviceId, reason, key, binaryHash, arch);
  return jsonResponse({ ok: true, banned: true });
}

async function handleCheckUpdate(request: Request, env: Env): Promise<Response> {
  let payload: {
    device_id?: string;
    arch?: string;
    build_number?: number;
    binary_hash?: string;
    key?: string;
  } = {};
  try {
    payload = await request.json();
  } catch {
    // Allow empty body
  }

  const deviceId = (payload.device_id || "").trim();
  const arch = payload.arch === "arm64e" ? "arm64e" : "arm64";
  const buildNumber = Number(payload.build_number) || 0;
  const binaryHash = (payload.binary_hash || "").trim().toLowerCase();
  const key = (payload.key || "").trim().toUpperCase();

  const cfg = await getAppConfig(env);

  if (deviceId) {
    const ban = await isDeviceBanned(env, deviceId);
    if (ban) {
      return jsonResponse(
        {
          ok: false,
          banned: true,
          revoked: true,
          error: "تم حظر هذا الجهاز نهائياً بسبب التلاعب بالملف.",
          store_url: cfg.store_url || "https://toopa1.com",
        },
        403
      );
    }
    if (binaryHash && !checkAllowedHash(cfg, arch, binaryHash)) {
      await banDevicePermanently(env, deviceId, "hash_mismatch_check", key, binaryHash, arch);
      return jsonResponse(
        {
          ok: false,
          banned: true,
          revoked: true,
          error: "تم حظر هذا الجهاز نهائياً بسبب تعديل ملف الفريمورك.",
          store_url: cfg.store_url || "https://toopa1.com",
        },
        403
      );
    }
  }

  if (cfg.min_build > 0 && buildNumber > 0 && buildNumber < cfg.min_build) {
    return jsonResponse(
      {
        ok: false,
        update_required: true,
        min_build: cfg.min_build,
        latest_version: cfg.latest_version,
        update_message: cfg.update_message,
        store_url: cfg.store_url || "https://toopa1.com",
      },
      426
    );
  }

  return jsonResponse({
    ok: true,
    update_required: false,
    min_build: cfg.min_build,
    latest_version: cfg.latest_version,
    store_url: cfg.store_url || "https://toopa1.com",
  });
}

async function handleVerify(request: Request, env: Env): Promise<Response> {
  if (!env.SIGNING_SECRET) {
    return jsonResponse({ valid: false, error: "Server signing secret not configured" }, 500);
  }

  let payload: {
    key?: string;
    device_id?: string;
    arch?: string;
    check_only?: boolean;
    build_number?: number;
    binary_hash?: string;
  };
  try {
    payload = await request.json();
  } catch {
    return jsonResponse({ valid: false, error: "Invalid JSON body" }, 400);
  }

  const key = (payload.key || "").trim().toUpperCase();
  const deviceId = (payload.device_id || "").trim();
  const arch = payload.arch === "arm64e" ? "arm64e" : "arm64";
  const checkOnly = payload.check_only === true;
  const buildNumber = Number(payload.build_number) || 0;
  const binaryHash = (payload.binary_hash || "").trim().toLowerCase();

  if (!key || !deviceId || deviceId.length < 8 || deviceId.length > 128) {
    return jsonResponse({ valid: false, error: "Missing or invalid key / device_id" }, 400);
  }

  const cfg = await getAppConfig(env);

  // 1. Permanent HWID ban check (Anti-Tamper)
  const ban = await isDeviceBanned(env, deviceId);
  if (ban) {
    return jsonResponse(
      {
        valid: false,
        banned: true,
        revoked: true,
        error: "تم حظر هذا الجهاز نهائياً بسبب التلاعب بالملف.",
        store_url: cfg.store_url || "https://toopa1.com",
      },
      403
    );
  }

  // 2. Server-side binary SHA-256 attestation check (if hashes pinned in app_config)
  if (!checkAllowedHash(cfg, arch, binaryHash)) {
    await banDevicePermanently(env, deviceId, "hash_mismatch_verify", key, binaryHash, arch);
    return jsonResponse(
      {
        valid: false,
        banned: true,
        revoked: true,
        error: "تم حظر هذا الجهاز نهائياً بسبب تعديل ملف الفريمورك.",
        store_url: cfg.store_url || "https://toopa1.com",
      },
      403
    );
  }

  // 3. Forced Update check
  if (cfg.min_build > 0 && buildNumber > 0 && buildNumber < cfg.min_build) {
    return jsonResponse(
      {
        valid: false,
        update_required: true,
        min_build: cfg.min_build,
        latest_version: cfg.latest_version,
        update_message: cfg.update_message,
        store_url: cfg.store_url || "https://toopa1.com",
      },
      426
    );
  }

  const now = Math.floor(Date.now() / 1000);
  const row = await env.DB.prepare("SELECT * FROM licenses WHERE license_key = ?")
    .bind(key)
    .first<LicenseRow>();

  if (!row) {
    return jsonResponse({ valid: false, revoked: true, error: "Invalid license key" }, 403);
  }

  if (row.revoked === 1) {
    return jsonResponse({ valid: false, revoked: true, error: "License key has been revoked" }, 403);
  }

  // First activation: bind to this device and compute expiration if duration_days > 0
  let expiresAt = row.expires_at;
  if (!row.device_id) {
    if (checkOnly) {
      return jsonResponse(
        { valid: false, revoked: true, error: "License key was unbound from this device" },
        403
      );
    }
    if (row.duration_days > 0 && expiresAt === 0) {
      expiresAt = now + row.duration_days * 86400;
    }
    await env.DB.prepare(
      "UPDATE licenses SET device_id = ?, expires_at = ?, activated_at = ?, last_check_at = ? WHERE license_key = ?"
    )
      .bind(deviceId, expiresAt, now, now, key)
      .run();
  } else {
    if (row.device_id !== deviceId) {
      return jsonResponse(
        { valid: false, revoked: true, error: "License key is already bound to another device" },
        403
      );
    }
    await env.DB.prepare("UPDATE licenses SET last_check_at = ? WHERE license_key = ?")
      .bind(now, key)
      .run();
  }

  if (expiresAt > 0 && now >= expiresAt) {
    return jsonResponse({ valid: false, expired: true, error: "License key has expired" }, 403);
  }

  const rvaMap = getRvaMap(env);
  const initRvas = rvaMap[arch] || rvaMap["arm64"] || [];
  if (initRvas.length === 0) {
    return jsonResponse({ valid: false, error: "Server RVA table is empty" }, 500);
  }

  // Canonical message signed with HMAC-SHA256 (must match LicenseGate.c exactly)
  const canonical = `${key}|${deviceId}|${arch}|${expiresAt}|${now}|${initRvas.join(",")}`;
  const sig = await hmacSha256Hex(env.SIGNING_SECRET, canonical);

  return jsonResponse({
    valid: true,
    key,
    device_id: deviceId,
    arch,
    expires_at: expiresAt,
    issued_at: now,
    init_rvas: initRvas,
    store_url: cfg.store_url || "https://toopa1.com",
    sig,
  });
}

async function handleAdminCreate(request: Request, env: Env): Promise<Response> {
  const denied = requireAdmin(request, env);
  if (denied) return denied;

  let body: { count?: number; duration_days?: number; note?: string; prefix?: string } = {};
  try {
    body = await request.json();
  } catch {
    // Allow empty body defaults
  }

  const count = Math.min(Math.max(Number(body.count) || 1, 1), 100);
  const durationDays = Math.max(Number(body.duration_days) || 0, 0);
  const note = String(body.note || "").slice(0, 120);
  const prefix =
    String(body.prefix || "TOOPA")
      .toUpperCase()
      .replace(/[^A-Z0-9]/g, "")
      .slice(0, 8) || "TOOPA";

  const now = Math.floor(Date.now() / 1000);
  const keys: string[] = [];

  for (let i = 0; i < count; i++) {
    const k = generateLicenseKey(prefix);
    await env.DB.prepare(
      "INSERT INTO licenses (license_key, duration_days, note, created_at) VALUES (?, ?, ?, ?)"
    )
      .bind(k, durationDays, note, now)
      .run();
    keys.push(k);
  }

  return jsonResponse({ created: keys.length, duration_days: durationDays, keys });
}

async function handleAdminRevoke(request: Request, env: Env): Promise<Response> {
  const denied = requireAdmin(request, env);
  if (denied) return denied;

  const body = (await request.json().catch(() => ({}))) as { key?: string; revoked?: boolean };
  const key = (body.key || "").trim().toUpperCase();
  if (!key) return jsonResponse({ error: "Missing key" }, 400);

  const revokedVal = body.revoked === false ? 0 : 1;
  const res = await env.DB.prepare("UPDATE licenses SET revoked = ? WHERE license_key = ?")
    .bind(revokedVal, key)
    .run();

  return jsonResponse({ key, revoked: revokedVal === 1, updated: res.meta.changes });
}

async function handleAdminResetDevice(request: Request, env: Env): Promise<Response> {
  const denied = requireAdmin(request, env);
  if (denied) return denied;

  const body = (await request.json().catch(() => ({}))) as { key?: string };
  const key = (body.key || "").trim().toUpperCase();
  if (!key) return jsonResponse({ error: "Missing key" }, 400);

  const res = await env.DB.prepare("UPDATE licenses SET device_id = NULL WHERE license_key = ?")
    .bind(key)
    .run();

  return jsonResponse({ key, device_reset: true, updated: res.meta.changes });
}

async function handleAdminList(request: Request, env: Env): Promise<Response> {
  const denied = requireAdmin(request, env);
  if (denied) return denied;

  const { results } = await env.DB.prepare(
    "SELECT license_key, device_id, note, duration_days, expires_at, revoked, created_at, activated_at, last_check_at FROM licenses ORDER BY created_at DESC LIMIT 200"
  ).all<LicenseRow>();

  return jsonResponse({ count: results.length, licenses: results });
}

async function handleAdminGetConfig(request: Request, env: Env): Promise<Response> {
  const denied = requireAdmin(request, env);
  if (denied) return denied;
  const cfg = await getAppConfig(env);
  return jsonResponse({ config: cfg });
}

async function handleAdminSetConfig(request: Request, env: Env): Promise<Response> {
  const denied = requireAdmin(request, env);
  if (denied) return denied;
  const current = await getAppConfig(env);
  const body = (await request.json().catch(() => ({}))) as Partial<AppConfigRow>;

  const minBuild =
    body.min_build !== undefined ? Math.max(Number(body.min_build) || 0, 0) : current.min_build;
  const latestVersion =
    body.latest_version !== undefined
      ? String(body.latest_version).trim().slice(0, 32)
      : current.latest_version;
  const updateMessage =
    body.update_message !== undefined
      ? String(body.update_message).trim().slice(0, 240)
      : current.update_message;
  const storeUrl =
    body.store_url !== undefined
      ? String(body.store_url).trim().slice(0, 200) || "https://toopa1.com"
      : current.store_url;
  const hashArm64 =
    body.allowed_hash_arm64 !== undefined
      ? String(body.allowed_hash_arm64).trim().toLowerCase().slice(0, 512)
      : current.allowed_hash_arm64;
  const hashArm64e =
    body.allowed_hash_arm64e !== undefined
      ? String(body.allowed_hash_arm64e).trim().toLowerCase().slice(0, 512)
      : current.allowed_hash_arm64e;
  const now = Math.floor(Date.now() / 1000);

  await env.DB.prepare(
    `UPDATE app_config
     SET min_build = ?, latest_version = ?, update_message = ?, store_url = ?,
         allowed_hash_arm64 = ?, allowed_hash_arm64e = ?, updated_at = ?
     WHERE id = 1`
  )
    .bind(minBuild, latestVersion, updateMessage, storeUrl, hashArm64, hashArm64e, now)
    .run();

  return jsonResponse({ ok: true, config: await getAppConfig(env) });
}

async function handleAdminListBans(request: Request, env: Env): Promise<Response> {
  const denied = requireAdmin(request, env);
  if (denied) return denied;
  await ensureSecurityTables(env);
  const { results } = await env.DB.prepare(
    "SELECT device_id, reason, license_key, binary_hash, arch, banned_at FROM banned_devices ORDER BY banned_at DESC LIMIT 200"
  ).all<BannedDeviceRow>();
  return jsonResponse({ count: results.length, bans: results });
}

async function handleAdminUnban(request: Request, env: Env): Promise<Response> {
  const denied = requireAdmin(request, env);
  if (denied) return denied;
  await ensureSecurityTables(env);
  const body = (await request.json().catch(() => ({}))) as { device_id?: string };
  const deviceId = (body.device_id || "").trim();
  if (!deviceId) return jsonResponse({ error: "Missing device_id" }, 400);
  const res = await env.DB.prepare("DELETE FROM banned_devices WHERE device_id = ?")
    .bind(deviceId)
    .run();
  return jsonResponse({ ok: true, device_id: deviceId, deleted: res.meta.changes });
}

const ADMIN_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>SnapKM License & Security Admin</title>
<style>
  body{font-family:system-ui,-apple-system,sans-serif;background:#110b1c;color:#f3ecff;margin:0;padding:24px}
  .wrap{max-width:1020px;margin:0 auto}
  h1{margin:0 0 16px;color:#c084fc}
  h2{margin:0 0 12px;font-size:16px;color:#d8b4fe}
  .card{background:#1d1330;border:1px solid #3b2463;border-radius:12px;padding:16px;margin-bottom:16px}
  input,button{background:#110b1c;color:#fff;border:1px solid #4c2d82;border-radius:8px;padding:8px 12px;font-size:14px}
  button{background:#7c3aed;border-color:#8b5cf6;cursor:pointer;font-weight:600}
  button:hover{background:#6d28d9}
  button.danger{background:#dc2626;border-color:#ef4444}
  button.sec{background:#334155;border-color:#475569}
  .row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
  .grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:10px;margin-bottom:10px}
  label{display:flex;flex-direction:column;gap:4px;font-size:12px;color:#c4b5fd}
  table{width:100%;border-collapse:collapse;font-size:13px;margin-top:12px}
  th,td{text-align:left;padding:8px;border-bottom:1px solid #2e1d4d}
  code{background:#110b1c;padding:2px 6px;border-radius:4px;color:#d8b4fe}
  pre{background:#110b1c;padding:12px;border-radius:8px;overflow:auto;color:#a7f3d0}
</style>
</head>
<body>
<div class="wrap">
  <h1>SnapKM License & Anti-Tamper Admin</h1>
  <div class="card row">
    <input id="secret" type="password" placeholder="Admin Secret" style="flex:1;min-width:220px"/>
    <button onclick="refreshAll()">Connect / Refresh All</button>
  </div>
  <div class="card">
    <h2>Forced Update & Binary Integrity Policy</h2>
    <div class="grid">
      <label>Min Build Number (bump to force update)<input id="min_build" type="number" min="0" value="1"/></label>
      <label>Latest Version Label<input id="latest_version" value="1.0.0"/></label>
      <label>Store URL<input id="store_url" value="https://toopa1.com"/></label>
      <label>Update Message<input id="update_message"/></label>
      <label>Allowed arm64 SHA-256 (optional pin)<input id="hash_arm64" placeholder="64-hex or empty"/></label>
      <label>Allowed arm64e SHA-256 (optional pin)<input id="hash_arm64e" placeholder="64-hex or empty"/></label>
    </div>
    <button onclick="saveConfig()">Save Policy</button>
    <span id="cfg_status" style="margin-left:10px;font-size:13px;color:#a7f3d0"></span>
  </div>
  <div class="card">
    <h2>Generate License Keys</h2>
    <div class="row">
      <input id="count" type="number" value="1" min="1" max="100" style="width:70px" title="Count"/>
      <input id="days" type="number" value="30" min="0" style="width:110px" placeholder="Days (0=life)" title="Duration days (0=lifetime)"/>
      <input id="note" placeholder="Customer / Note" style="flex:1;min-width:160px"/>
      <button onclick="createKeys()">Generate Keys</button>
    </div>
    <pre id="out" style="display:none"></pre>
  </div>
  <div class="card">
    <h2>Licenses</h2>
    <table>
      <thead><tr><th>Key</th><th>Status</th><th>Device</th><th>Expires</th><th>Last Check</th><th>Note</th><th>Actions</th></tr></thead>
      <tbody id="rows"></tbody>
    </table>
  </div>
  <div class="card">
    <h2>Permanently Banned Devices (Anti-Tamper)</h2>
    <table>
      <thead><tr><th>Device ID</th><th>Reason</th><th>Key</th><th>Arch</th><th>Hash</th><th>Banned At</th><th>Action</th></tr></thead>
      <tbody id="ban_rows"></tbody>
    </table>
  </div>
</div>
<script>
const $ = id => document.getElementById(id);
async function api(path, method='GET', body=null){
  const res = await fetch(path, {
    method,
    headers: {'Content-Type':'application/json','X-Admin-Secret':$('secret').value},
    body: body ? JSON.stringify(body) : null
  });
  return res.json();
}
async function refreshAll(){ await Promise.all([loadKeys(), loadConfig(), loadBans()]); }
async function loadConfig(){
  const d = await api('/admin/config');
  if(!d.config) return;
  $('min_build').value = d.config.min_build;
  $('latest_version').value = d.config.latest_version || '';
  $('store_url').value = d.config.store_url || 'https://toopa1.com';
  $('update_message').value = d.config.update_message || '';
  $('hash_arm64').value = d.config.allowed_hash_arm64 || '';
  $('hash_arm64e').value = d.config.allowed_hash_arm64e || '';
}
async function saveConfig(){
  const d = await api('/admin/config','POST',{
    min_build: +$('min_build').value,
    latest_version: $('latest_version').value,
    store_url: $('store_url').value,
    update_message: $('update_message').value,
    allowed_hash_arm64: $('hash_arm64').value,
    allowed_hash_arm64e: $('hash_arm64e').value
  });
  $('cfg_status').textContent = d.ok ? 'Saved!' : (d.error || 'Error');
}
async function loadBans(){
  const d = await api('/admin/bans');
  if(!d.bans) return;
  $('ban_rows').innerHTML = d.bans.map(b => '<tr>' +
    '<td><code>'+b.device_id+'</code></td>' +
    '<td>'+b.reason+'</td>' +
    '<td><code>'+(b.license_key||'—')+'</code></td>' +
    '<td>'+(b.arch||'—')+'</td>' +
    '<td><code>'+(b.binary_hash ? b.binary_hash.slice(0,12)+'…' : '—')+'</code></td>' +
    '<td>'+new Date(b.banned_at*1000).toLocaleString()+'</td>' +
    '<td><button class="sec" onclick="unbanDev(\\''+b.device_id+'\\')">Unban</button></td></tr>'
  ).join('');
}
async function unbanDev(device_id){ await api('/admin/unban','POST',{device_id}); loadBans(); }
async function createKeys(){
  const d = await api('/admin/create','POST',{count:+$('count').value,duration_days:+$('days').value,note:$('note').value});
  $('out').style.display='block';
  $('out').textContent = d.keys ? d.keys.join('\\n') : JSON.stringify(d,null,2);
  loadKeys();
}
async function revokeKey(key, rev){ await api('/admin/revoke','POST',{key, revoked:rev}); loadKeys(); }
async function resetDev(key){ await api('/admin/reset-device','POST',{key}); loadKeys(); }
async function loadKeys(){
  const d = await api('/admin/list');
  if(!d.licenses){ alert(d.error || 'Failed'); return; }
  $('rows').innerHTML = d.licenses.map(r => {
    const exp = r.expires_at ? new Date(r.expires_at*1000).toLocaleDateString() : (r.duration_days ? r.duration_days+'d (unused)' : 'Lifetime');
    const lastChk = r.last_check_at ? new Date(r.last_check_at*1000).toLocaleTimeString() : '—';
    const st = r.revoked ? 'REVOKED' : (r.device_id ? 'ACTIVE' : 'UNUSED');
    return '<tr>' +
      '<td><code>'+r.license_key+'</code></td>' +
      '<td>'+st+'</td>' +
      '<td>'+(r.device_id ? r.device_id.slice(0,8)+'…' : '—')+'</td>' +
      '<td>'+exp+'</td>' +
      '<td>'+lastChk+'</td>' +
      '<td>'+(r.note||'')+'</td>' +
      '<td class="row">' +
        '<button class="sec" onclick="resetDev(\\''+r.license_key+'\\')">Unbind</button>' +
        (r.revoked
          ? '<button onclick="revokeKey(\\''+r.license_key+'\\',false)">Restore</button>'
          : '<button class="danger" onclick="revokeKey(\\''+r.license_key+'\\',true)">Revoke</button>') +
      '</td></tr>';
  }).join('');
}
</script>
</body>
</html>`;

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    if (request.method === "OPTIONS") {
      return jsonResponse({ ok: true });
    }

    const url = new URL(request.url);
    const path = url.pathname;

    if (path === "/api/verify" && request.method === "POST") {
      return handleVerify(request, env);
    }
    if (path === "/api/check-update" && request.method === "POST") {
      return handleCheckUpdate(request, env);
    }
    if (path === "/api/tamper" && request.method === "POST") {
      return handleTamperReport(request, env);
    }
    if (path === "/admin" && request.method === "GET") {
      return new Response(ADMIN_HTML, {
        headers: { "Content-Type": "text/html; charset=utf-8" },
      });
    }
    if (path === "/admin/create" && request.method === "POST") {
      return handleAdminCreate(request, env);
    }
    if (path === "/admin/revoke" && request.method === "POST") {
      return handleAdminRevoke(request, env);
    }
    if (path === "/admin/reset-device" && request.method === "POST") {
      return handleAdminResetDevice(request, env);
    }
    if (path === "/admin/list" && request.method === "GET") {
      return handleAdminList(request, env);
    }
    if (path === "/admin/config" && request.method === "GET") {
      return handleAdminGetConfig(request, env);
    }
    if (path === "/admin/config" && request.method === "POST") {
      return handleAdminSetConfig(request, env);
    }
    if (path === "/admin/bans" && request.method === "GET") {
      return handleAdminListBans(request, env);
    }
    if (path === "/admin/unban" && request.method === "POST") {
      return handleAdminUnban(request, env);
    }
    if (path === "/health") {
      return jsonResponse({ ok: true });
    }

    return jsonResponse({ error: "Not found" }, 404);
  },
};
