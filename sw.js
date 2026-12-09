const V = "avent-v12";
const PUSH = "https://avent-push.thibaud-trolliet.workers.dev";
const SHELL = ["./", "index.html", "manifest.webmanifest", "icons/icon-192.png", "icons/icon-512.png", "icons/apple-touch-icon.png", "icons/favicon-32.png", "icons/badge-96.png"];
self.addEventListener("install", e => { e.waitUntil(caches.open(V).then(c => c.addAll(SHELL)).then(() => self.skipWaiting())); });
self.addEventListener("activate", e => { e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k !== V && k !== "avent-k").map(k => caches.delete(k)))).then(() => self.clients.claim())); });
self.addEventListener("fetch", e => {
  const r = e.request; if (r.method !== "GET") return;
  const u = new URL(r.url);
  if (u.hostname.endsWith("fonts.googleapis.com") || u.hostname.endsWith("fonts.gstatic.com")) {
    e.respondWith(caches.open(V).then(c => c.match(r).then(hit => hit || fetch(r).then(res => { c.put(r, res.clone()); return res; }))));
    return;
  }
  if (u.origin !== location.origin) return;
  // réseau d'abord (pour recevoir les mises à jour), cache si hors ligne
  e.respondWith(fetch(r).then(res => { const cp = res.clone(); caches.open(V).then(c => c.put(r, cp)); return res; })
    .catch(() => caches.match(r).then(hit => hit || caches.match("index.html"))));
});

// ---------- notifications ----------
/* ---------- SHA-256 (pur JS, sans dépendance) ---------- */
const KK = (() => { const k = [], h = []; let n = 2; while (k.length < 64) { let p = true; for (let d = 2; d * d <= n; d++) if (n % d === 0) { p = false; break; } if (p) { if (h.length < 8) h.push((Math.sqrt(n) % 1) * 4294967296 | 0); k.push((Math.cbrt(n) % 1) * 4294967296 | 0); } n++; } return {k, h}; })();
const rr = (x, n) => (x >>> n) | (x << (32 - n));
function sha256(m) {
  const l = m.length, bl = Math.ceil((l + 9) / 64) * 64, buf = new Uint8Array(bl);
  buf.set(m); buf[l] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(bl - 4, (l * 8) >>> 0); dv.setUint32(bl - 8, Math.floor(l * 8 / 4294967296));
  const w = new Array(64); let H = KK.h.slice();
  for (let o = 0; o < bl; o += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getInt32(o + i * 4);
    for (let i = 16; i < 64; i++) { const a = w[i - 15], c = w[i - 2]; w[i] = (w[i - 16] + (rr(a, 7) ^ rr(a, 18) ^ (a >>> 3)) + w[i - 7] + (rr(c, 17) ^ rr(c, 19) ^ (c >>> 10))) | 0; }
    let [a, b, c, d, e, f, g, h] = H;
    for (let i = 0; i < 64; i++) {
      const t1 = (h + (rr(e, 6) ^ rr(e, 11) ^ rr(e, 25)) + ((e & f) ^ (~e & g)) + KK.k[i] + w[i]) | 0;
      const t2 = ((rr(a, 2) ^ rr(a, 13) ^ rr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    H = [a, b, c, d, e, f, g, h].map((x, j) => (x + H[j]) | 0);
  }
  const out = new Uint8Array(32), ov = new DataView(out.buffer);
  H.forEach((x, j) => ov.setInt32(j * 4, x));
  return out;
}
const enc8 = s => new TextEncoder().encode(s);
const hex = b => Array.from(b, x => x.toString(16).padStart(2, "0")).join("");
const normCode = c => c.toUpperCase().replace(/[^A-Z0-9]/g, "");
const LIG = s => s.replace(/[œŒ]/g, "oe").replace(/[æÆ]/g, "ae");
const normTxt = s => LIG(s).normalize("NFD").replace(/[̀-ͯ]/g, "").toLowerCase().replace(/[^a-z0-9]/g, "");
function keyOf(code, p) { let h = enc8(normCode(code) + "|" + p + "|" + SALT); for (let i = 0; i < ITER; i++) h = sha256(h); return hex(h); }
const checkOf = k => hex(sha256(enc8(k + "|check")));
function decrypt(k, id, b64) {
  const bin = atob(b64), data = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) data[i] = bin.charCodeAt(i);
  for (let blk = 0; blk * 32 < data.length; blk++) { const ks = sha256(enc8(k + "|" + id + "|" + blk)); for (let j = 0; j < 32 && blk * 32 + j < data.length; j++) data[blk * 32 + j] ^= ks[j]; }
  return JSON.parse(new TextDecoder().decode(data));
}


async function readGuess(ev) {
  try {
    const S = await (await (await caches.open("avent-k")).match("k")).text(), i = ev.g.indexOf(".");
    return String(decrypt(S, ev.g.slice(0, i), ev.g.slice(i + 1)).g || "");
  } catch (_) { return ""; }
}
self.addEventListener("push", e => {
  e.waitUntil((async () => {
    let ev = {};
    try {
      const sub = await self.registration.pushManager.getSubscription();
      if (PUSH && sub) ev = await (await fetch(PUSH + "/last", {method: "POST", body: JSON.stringify({endpoint: sub.endpoint})})).json();
    } catch (_) {}
    const g = ev.g ? await readGuess(ev) : "", who = ev.fromName || "", day = ev.label || "";
    const title = ev.ok && who ? who + " a trouvé ! 🎉" + (day ? " · " + day : "") : who ? who + " a fait un essai" + (day ? " · " + day : "") : "Nouvel essai partagé";
    const body = g ? "« " + g + " »" : day ? day + " · viens voir où il en est !" : "Ouvre le calendrier pour le voir.";
    await self.registration.showNotification(title, {body, icon: "icons/icon-192.png", badge: "icons/badge-96.png", tag: "essai-" + (ev.cell || ""), renotify: true, data: {cell: ev.cell || ""}});
  })());
});
self.addEventListener("notificationclick", e => {
  e.notification.close();
  const cell = (e.notification.data && e.notification.data.cell) || "";
  e.waitUntil(self.clients.matchAll({type: "window", includeUncontrolled: true}).then(cs => {
    for (const c of cs) if ("focus" in c) { if (cell) c.postMessage({open: cell}); return c.focus(); }
    return self.clients.openWindow("./" + (cell ? "#" + cell : ""));
  }));
});
