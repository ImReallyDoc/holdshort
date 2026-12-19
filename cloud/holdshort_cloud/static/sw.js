// Holdshort service worker: makes the dashboard installable and keeps public static files for offline starts.
// Personal pages (/app, /api) are always fetched live and never stored on the phone.
// Static files are fetched fresh first, so an update to Holdshort reaches installed phones right away;
// the stored copy is only a fallback when the phone is offline.
const CACHE = "holdshort-static-__VERSION__";
self.addEventListener("install", e => e.waitUntil(caches.open(CACHE).then(c => c.addAll(
  ["/static/app.css", "/static/app.js", "/static/icon-192.png"])).then(() => self.skipWaiting())));
self.addEventListener("activate", e => e.waitUntil(caches.keys()
  .then(keys => Promise.all(keys.filter(k => k !== CACHE).map(k => caches.delete(k))))
  .then(() => self.clients.claim())));
self.addEventListener("fetch", e => {
  const url = new URL(e.request.url);
  if (e.request.method !== "GET" || url.origin !== location.origin || !url.pathname.startsWith("/static/")) return;
  e.respondWith(fetch(e.request).then(r => {
    if (r.ok) { const copy = r.clone(); caches.open(CACHE).then(c => c.put(e.request, copy)); }
    return r;
  }).catch(() => caches.match(e.request, {ignoreSearch: true})));
});
