// Worker « avent-push » : notifications du calendrier L'Avent à deux.
// À coller tel quel dans Cloudflare (Workers). Il a besoin d'un espace KV relié sous le nom SUBS.
const AUTH_HASH = "1de7623b0565b9ab964cda8be5e14cfdfc2b0bc4535b87eaa3b49b16bcca2d7d";
const NAMES = {t: "Thibaud", m: "Flora"};
const SUBJECT = "https://thibaud888.github.io/avent-a-deux/";
const CORS = {"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Methods": "GET,POST,OPTIONS", "Access-Control-Allow-Headers": "content-type"};
const json = (o, s = 200) => new Response(JSON.stringify(o), {status: s, headers: {...CORS, "content-type": "application/json"}});
const enc = new TextEncoder();
const b64u = buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const sha = async s => [...new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(s)))].map(b => b.toString(16).padStart(2, "0")).join("");

async function vapid(env) {
  let k = await env.SUBS.get("vapid", "json");
  if (!k) {
    const p = await crypto.subtle.generateKey({name: "ECDSA", namedCurve: "P-256"}, true, ["sign", "verify"]);
    k = {jwk: await crypto.subtle.exportKey("jwk", p.privateKey), pub: b64u(await crypto.subtle.exportKey("raw", p.publicKey))};
    await env.SUBS.put("vapid", JSON.stringify(k));
  }
  return k;
}
async function jwt(k, aud) {
  const h = b64u(enc.encode(JSON.stringify({typ: "JWT", alg: "ES256"})));
  const p = b64u(enc.encode(JSON.stringify({aud, exp: Math.floor(Date.now() / 1000) + 12 * 3600, sub: SUBJECT})));
  const key = await crypto.subtle.importKey("jwk", k.jwk, {name: "ECDSA", namedCurve: "P-256"}, false, ["sign"]);
  const sig = await crypto.subtle.sign({name: "ECDSA", hash: "SHA-256"}, key, enc.encode(h + "." + p));
  return h + "." + p + "." + b64u(sig);
}
async function push(k, endpoint) {
  const aud = new URL(endpoint).origin;
  const r = await fetch(endpoint, {method: "POST", headers: {TTL: "86400", Urgency: "high", Topic: "essai", Authorization: `vapid t=${await jwt(k, aud)}, k=${k.pub}`, "Content-Length": "0"}});
  return r.status;
}
const getList = async (env, who) => (await env.SUBS.get("subs:" + who, "json")) || [];

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (req.method === "OPTIONS") return new Response(null, {headers: CORS});
    try {
      if (url.pathname === "/vapid") return json({key: (await vapid(env)).pub});
      if (req.method !== "POST") return json({ok: true});
      const b = await req.json();
      if (url.pathname === "/last") {
        const who = b.endpoint && await env.SUBS.get("ep:" + await sha(b.endpoint));
        return json(who ? (await env.SUBS.get("last:" + who, "json")) || {} : {});
      }
      if (typeof b.auth !== "string" || await sha(b.auth) !== AUTH_HASH) return json({error: "auth"}, 403);
      const who = b.who === "t" || b.who === "m" ? b.who : null;
      if (url.pathname === "/subscribe" && who && b.sub && b.sub.endpoint) {
        const list = (await getList(env, who)).filter(s => s.endpoint !== b.sub.endpoint);
        list.push(b.sub);
        await env.SUBS.put("subs:" + who, JSON.stringify(list.slice(-5)));
        await env.SUBS.put("ep:" + await sha(b.sub.endpoint), who);
        return json({ok: true});
      }
      if (url.pathname === "/unsubscribe" && who && b.endpoint) {
        const list = (await getList(env, who)).filter(s => s.endpoint !== b.endpoint);
        await env.SUBS.put("subs:" + who, JSON.stringify(list));
        return json({ok: true});
      }
      if (url.pathname === "/notify" && who) {
        const to = who === "t" ? "m" : "t";
        const ev = {from: who, fromName: NAMES[who], cell: String(b.cell || "").slice(0, 8), label: String(b.label || "").slice(0, 60), ts: Date.now()};
        await env.SUBS.put("last:" + to, JSON.stringify(ev));
        const k = await vapid(env), list = await getList(env, to), keep = [];
        let sent = 0;
        for (const s of list) {
          let st = 0;
          try { st = await push(k, s.endpoint); } catch (e) {}
          if (st === 404 || st === 410) continue;
          keep.push(s); if (st >= 200 && st < 300) sent++;
        }
        if (keep.length !== list.length) await env.SUBS.put("subs:" + to, JSON.stringify(keep));
        return json({ok: true, sent});
      }
      return json({error: "bad request"}, 400);
    } catch (e) {
      return json({error: "server"}, 500);
    }
  }
};
