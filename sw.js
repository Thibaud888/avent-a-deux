const V = "avent-v8";
const PUSH = "https://avent-push.thibaud-trolliet.workers.dev";
const SHELL = ["./", "index.html", "manifest.webmanifest", "icons/icon-192.png", "icons/icon-512.png", "icons/apple-touch-icon.png", "icons/favicon-32.png"];
self.addEventListener("install", e => { e.waitUntil(caches.open(V).then(c => c.addAll(SHELL)).then(() => self.skipWaiting())); });
self.addEventListener("activate", e => { e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k !== V).map(k => caches.delete(k)))).then(() => self.clients.claim())); });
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
self.addEventListener("push", e => {
  e.waitUntil((async () => {
    let ev = {};
    try {
      const sub = await self.registration.pushManager.getSubscription();
      if (PUSH && sub) ev = await (await fetch(PUSH + "/last", {method: "POST", body: JSON.stringify({endpoint: sub.endpoint})})).json();
    } catch (_) {}
    const title = ev.fromName ? ev.fromName + " a fait un essai" : "Nouvel essai partagé";
    const body = ev.label ? ev.label + " · viens voir où il en est !" : "Ouvre le calendrier pour le voir.";
    await self.registration.showNotification(title, {body, icon: "icons/icon-192.png", badge: "icons/favicon-32.png", tag: "essai-" + (ev.cell || ""), renotify: true, data: {cell: ev.cell || ""}});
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
