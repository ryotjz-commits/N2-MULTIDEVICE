/**
 * N2 MULTI-DEVICE API — Cloudflare Workers + D1
 * API v1. Device credentials are stored as SHA-256 hashes; Blynk tokens are
 * encrypted at rest with AES-GCM using DEVICE_ENCRYPTION_KEY.
 */
const CORS_HEADERS = {
  "Access-Control-Allow-Methods": "GET, POST, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization",
  "Access-Control-Max-Age": "86400",
  "Vary": "Origin"
};
const PINS = ["V0", "V1", "V2", "V3"];
const json = (data, status = 200, origin = "") => new Response(JSON.stringify(data), {
  status, headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...CORS_HEADERS,
    ...(origin ? { "Access-Control-Allow-Origin": origin } : {}) }
});
const fail = (message, status = 400, origin = "") => json({ success: false, error: message }, status, origin);
const enc = new TextEncoder();
const b64 = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes)));
const unb64 = value => Uint8Array.from(atob(value), c => c.charCodeAt(0));
const randomToken = (bytes = 32) => b64(crypto.getRandomValues(new Uint8Array(bytes))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/g,"");
async function sha(value) { return b64(await crypto.subtle.digest("SHA-256", enc.encode(value))); }
async function passwordHash(password, salt) {
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  return b64(await crypto.subtle.deriveBits({ name:"PBKDF2", salt:enc.encode(salt), iterations:210000, hash:"SHA-256" }, key, 256));
}
async function encryptSecret(value, secret) {
  const keyBytes = await crypto.subtle.digest("SHA-256", enc.encode(secret));
  const key = await crypto.subtle.importKey("raw", keyBytes, "AES-GCM", false, ["encrypt"]);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const cipher = await crypto.subtle.encrypt({ name:"AES-GCM", iv }, key, enc.encode(value));
  return `${b64(iv)}.${b64(cipher)}`;
}
async function decryptSecret(value, secret) {
  const [ivPart, cipherPart] = value.split(".");
  const keyBytes = await crypto.subtle.digest("SHA-256", enc.encode(secret));
  const key = await crypto.subtle.importKey("raw", keyBytes, "AES-GCM", false, ["decrypt"]);
  const plain = await crypto.subtle.decrypt({ name:"AES-GCM", iv:unb64(ivPart) }, key, unb64(cipherPart));
  return new TextDecoder().decode(plain);
}
function bearer(request) { const h=request.headers.get("Authorization")||""; return h.startsWith("Bearer ") ? h.slice(7) : ""; }
async function session(request, env) {
  const token=bearer(request); if(!token) return null;
  return env.DB.prepare(`SELECT u.id,u.username FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>?`)
    .bind(await sha(token), Date.now()).first();
}
async function requireOwner(request, env) { return session(request,env); }
async function blynk(env, device, path, params={}) {
  const token=await decryptSecret(device.blynk_token_enc,env.DEVICE_ENCRYPTION_KEY);
  const base=new URL(device.blynk_base_url);
  const url=new URL(path,base); url.searchParams.set("token",token);
  for(const [k,v] of Object.entries(params)) url.searchParams.set(k,String(v));
  const r=await fetch(url,{headers:{Accept:"text/plain"},signal:AbortSignal.timeout(8000)});
  if(!r.ok) throw new Error("Blynk request failed");
  return (await r.text()).trim();
}
async function getDevice(env, ownerId, id) {
  return env.DB.prepare("SELECT * FROM devices WHERE id=? AND owner_id=? AND deleted_at IS NULL").bind(id,ownerId).first();
}
async function deviceByToken(env, token) {
  if(!token) return null;
  return env.DB.prepare("SELECT * FROM devices WHERE device_token_hash=? AND deleted_at IS NULL").bind(await sha(token)).first();
}
async function handle(request, env, url, origin) {
  const path=url.pathname, method=request.method;
  if(method==="OPTIONS") return new Response(null,{status:204,headers:{...CORS_HEADERS,"Access-Control-Allow-Origin":origin}});
  if(path==="/api/health" && method==="GET") return json({success:true,service:"N2 Multi-Device API",version:1},200,origin);

  // First-owner setup is possible only while users table is empty and requires a Worker secret.
  if(path==="/api/auth/setup" && method==="POST") {
    const body=await request.json().catch(()=>null);
    if(!body || typeof body.username!=="string" || !/^[a-zA-Z0-9_.-]{3,32}$/.test(body.username) || typeof body.password!=="string" || body.password.length<10 || body.password.length>128 || body.setup_secret!==env.SETUP_SECRET) return fail("Data setup tidak valid",400,origin);
    const count=await env.DB.prepare("SELECT COUNT(*) AS n FROM users").first(); if(count.n!==0) return fail("Setup awal sudah ditutup",409,origin);
    const salt=randomToken(16), hash=await passwordHash(body.password,salt), id=crypto.randomUUID();
    try { await env.DB.prepare("INSERT INTO users(id,username,password_salt,password_hash,created_at) VALUES(?,?,?,?,?)").bind(id,body.username,salt,hash,Date.now()).run(); }
    catch { return fail("Username sudah digunakan",409,origin); }
    return createSession(env,id,origin);
  }
  if(path==="/api/auth/login" && method==="POST") {
    const body=await request.json().catch(()=>null); if(!body||typeof body.username!=="string"||typeof body.password!=="string") return fail("Username/password wajib diisi",400,origin);
    const user=await env.DB.prepare("SELECT * FROM users WHERE username=?").bind(body.username).first();
    if(!user || await passwordHash(body.password,user.password_salt)!==user.password_hash) return fail("Login gagal",401,origin);
    return createSession(env,user.id,origin);
  }
  if(path==="/api/auth/me" && method==="GET") { const u=await session(request,env); return u?json({success:true,user:{id:u.id,username:u.username}},200,origin):fail("Sesi tidak valid",401,origin); }
  if(path==="/api/auth/logout" && method==="POST") { const token=bearer(request); if(token) await env.DB.prepare("DELETE FROM sessions WHERE token_hash=?").bind(await sha(token)).run(); return json({success:true},200,origin); }

  const owner=await requireOwner(request,env); if(!owner) return fail("Unauthorized",401,origin);

  if(path==="/api/devices" && method==="GET") {
    const {results}=await env.DB.prepare(`SELECT id,name,location,created_at,last_seen_at FROM devices WHERE owner_id=? AND deleted_at IS NULL ORDER BY created_at`).bind(owner.id).all();
    return json({success:true,devices:results},200,origin);
  }
  if(path==="/api/devices" && method==="POST") {
    const body=await request.json().catch(()=>null);
    if(!body || typeof body.name!=="string" || body.name.trim().length<1 || body.name.length>60 || typeof body.blynk_token!=="string" || body.blynk_token.length<12 || typeof body.blynk_base_url!=="string") return fail("Nama, Blynk token, dan base URL wajib diisi",400,origin);
    let base; try { base=new URL(body.blynk_base_url); if(base.protocol!=="https:" || !base.hostname.endsWith(".blynk.cloud")) throw 0; } catch { return fail("Blynk base URL harus host HTTPS regional Blynk",400,origin); }
    if(!env.DEVICE_ENCRYPTION_KEY) return fail("DEVICE_ENCRYPTION_KEY belum dikonfigurasi",500,origin);
    const id=crypto.randomUUID(), deviceToken=`n2_${randomToken(32)}`, encrypted=await encryptSecret(body.blynk_token,env.DEVICE_ENCRYPTION_KEY), now=Date.now();
    await env.DB.prepare(`INSERT INTO devices(id,owner_id,name,location,blynk_base_url,blynk_token_enc,device_token_hash,created_at) VALUES(?,?,?,?,?,?,?,?)`)
      .bind(id,owner.id,body.name.trim(),String(body.location||"").slice(0,100),base.origin,encrypted,await sha(deviceToken),now).run();
    // Plaintext device token is returned exactly once; store it securely on the ESP32.
    return json({success:true,device:{id,name:body.name.trim(),location:body.location||""},device_token:deviceToken,warning:"Token perangkat hanya ditampilkan sekali. Simpan dengan aman."},201,origin);
  }
  const deviceMatch=path.match(/^\/api\/devices\/([a-f0-9-]+)(?:\/(status|control))?$/i);
  if(deviceMatch) {
    const [,id,action]=deviceMatch, device=await getDevice(env,owner.id,id); if(!device) return fail("Perangkat tidak ditemukan",404,origin);
    if(!action && method==="DELETE") { await env.DB.prepare("UPDATE devices SET deleted_at=? WHERE id=? AND owner_id=?").bind(Date.now(),id,owner.id).run(); return json({success:true},200,origin); }
    if(action==="status" && method==="GET") {
      try {
        const [connected,...values]=await Promise.all([blynk(env,device,"/external/api/isHardwareConnected"),...PINS.map(pin=>blynk(env,device,"/external/api/get",{[pin]:""}))]);
        const online=["true","1"].includes(connected.toLowerCase()); if(!["true","false","1","0"].includes(connected.toLowerCase())||values.some(v=>v!=="0"&&v!=="1")) throw new Error("Invalid Blynk response");
        await env.DB.prepare("UPDATE devices SET last_seen_at=? WHERE id=?").bind(Date.now(),id).run();
        return json({success:true,device:{id,name:device.name,location:device.location},deviceOnline:online,channels:Object.fromEntries(PINS.map((p,i)=>[p,Number(values[i])]))},200,origin);
      } catch { return fail("Komunikasi dengan perangkat gagal",502,origin); }
    }
    if(action==="control" && method==="POST") {
      const body=await request.json().catch(()=>null); const channel=Number(body?.channel), value=Number(body?.value);
      if(!Number.isInteger(channel)||channel<0||channel>3||![0,1].includes(value)) return fail("Channel/value tidak valid",400,origin);
      try { await blynk(env,device,"/external/api/update",{[`V${channel}`]:value}); await env.DB.prepare("INSERT INTO device_events(id,device_id,owner_id,event_type,payload,created_at) VALUES(?,?,?,?,?,?)").bind(crypto.randomUUID(),id,owner.id,"control",JSON.stringify({channel,value}),Date.now()).run(); return json({success:true,channel,value},200,origin); }
      catch { return fail("Perintah gagal dikirim ke perangkat",502,origin); }
    }
  }
  return fail("Endpoint tidak ditemukan",404,origin);
}
async function createSession(env,userId,origin) {
  const token=randomToken(32), now=Date.now();
  await env.DB.prepare("INSERT INTO sessions(id,user_id,token_hash,created_at,expires_at) VALUES(?,?,?,?,?)").bind(crypto.randomUUID(),userId,await sha(token),now,now+30*24*60*60*1000).run();
  return json({success:true,token,expires_at:now+30*24*60*60*1000},200,origin);
}

export default {
  async fetch(request, env) {
    const origin = request.headers.get("Origin") || "";
    const allowed = (env.ALLOWED_ORIGINS || "")
      .split(",")
      .map(v => v.trim())
      .filter(Boolean);

    // Tolak hanya jika Origin dikirim tetapi tidak diizinkan.
    if (origin && !allowed.includes(origin)) {
      return new Response("Origin not allowed", { status: 403 });
    }

    // Tangani preflight CORS.
    if (request.method === "OPTIONS") {
      if (!origin) {
        return new Response(null, { status: 204 });
      }

      return new Response(null, {
        status: 204,
        headers: {
          ...CORS_HEADERS,
          "Access-Control-Allow-Origin": origin
        }
      });
    }

    try {
      return await handle(request, env, new URL(request.url), origin);
    } catch (error) {
      console.error("N2 API internal error", error?.message || "unknown");
      return fail("Kesalahan server", 500, origin);
    }
  }
};

};
