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

type RvaMap = Record<string, string[]>;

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

async function handleVerify(request: Request, env: Env): Promise<Response> {
  if (!env.SIGNING_SECRET) {
    return jsonResponse({ valid: false, error: "Server signing secret not configured" }, 500);
  }

  let payload: { key?: string; device_id?: string; arch?: string; check_only?: boolean };
  try {
    payload = await request.json();
  } catch {
    return jsonResponse({ valid: false, error: "Invalid JSON body" }, 400);
  }

  const key = (payload.key || "").trim().toUpperCase();
  const deviceId = (payload.device_id || "").trim();
  const arch = payload.arch === "arm64e" ? "arm64e" : "arm64";
  const checkOnly = payload.check_only === true;

  if (!key || !deviceId || deviceId.length < 8 || deviceId.length > 128) {
    return jsonResponse({ valid: false, error: "Missing or invalid key / device_id" }, 400);
  }

  const now = Math.floor(Date.now() / 1000);
  const row = await env.DB.prepare(
    "SELECT * FROM licenses WHERE license_key = ?"
  )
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
    await env.DB.prepare(
      "UPDATE licenses SET last_check_at = ? WHERE license_key = ?"
    )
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

  // Canonical message signed with HMAC-SHA256 (must match LicenseGate.m exactly)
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
  const prefix = String(body.prefix || "TOOPA")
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
  const res = await env.DB.prepare(
    "UPDATE licenses SET revoked = ? WHERE license_key = ?"
  )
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

  const res = await env.DB.prepare(
    "UPDATE licenses SET device_id = NULL WHERE license_key = ?"
  )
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

const ADMIN_HTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8"/>
<meta name="viewport" content="width=device-width,initial-scale=1"/>
<title>SnapKM License Admin</title>
<style>
  body{font-family:system-ui,-apple-system,sans-serif;background:#110b1c;color:#f3ecff;margin:0;padding:24px}
  .wrap{max-width:960px;margin:0 auto}
  h1{margin:0 0 16px;color:#c084fc}
  .card{background:#1d1330;border:1px solid #3b2463;border-radius:12px;padding:16px;margin-bottom:16px}
  input,button{background:#110b1c;color:#fff;border:1px solid #4c2d82;border-radius:8px;padding:8px 12px;font-size:14px}
  button{background:#7c3aed;border-color:#8b5cf6;cursor:pointer;font-weight:600}
  button:hover{background:#6d28d9}
  button.danger{background:#dc2626;border-color:#ef4444}
  button.sec{background:#334155;border-color:#475569}
  .row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
  table{width:100%;border-collapse:collapse;font-size:13px;margin-top:12px}
  th,td{text-align:left;padding:8px;border-bottom:1px solid #2e1d4d}
  code{background:#110b1c;padding:2px 6px;border-radius:4px;color:#d8b4fe}
  pre{background:#110b1c;padding:12px;border-radius:8px;overflow:auto;color:#a7f3d0}
</style>
</head>
<body>
<div class="wrap">
  <h1>SnapKM License Admin</h1>
  <div class="card row">
    <input id="secret" type="password" placeholder="Admin Secret" style="flex:1;min-width:220px"/>
    <button onclick="loadKeys()">Connect / Refresh</button>
  </div>
  <div class="card">
    <div class="row">
      <input id="count" type="number" value="1" min="1" max="100" style="width:70px" title="Count"/>
      <input id="days" type="number" value="30" min="0" style="width:110px" placeholder="Days (0=life)" title="Duration days (0=lifetime)"/>
      <input id="note" placeholder="Customer / Note" style="flex:1;min-width:160px"/>
      <button onclick="createKeys()">Generate Keys</button>
    </div>
    <pre id="out" style="display:none"></pre>
  </div>
  <div class="card">
    <table>
      <thead><tr><th>Key</th><th>Status</th><th>Device</th><th>Expires</th><th>Last Check</th><th>Note</th><th>Actions</th></tr></thead>
      <tbody id="rows"></tbody>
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
    if (path === "/health") {
      return jsonResponse({ ok: true });
    }

    return jsonResponse({ error: "Not found" }, 404);
  },
};
