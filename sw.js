// =============================================================================
// Family Guardian AI — Live Protection Demo
// sw.js — minimal service worker
//
// Purpose: make the demo installable ("Add to Home Screen") and let it open
// even with a flaky connection. Cache-first for the small set of files the
// demo needs; everything else falls back to the network.
//
// No audio, transcripts, or analysis results are ever cached — this worker
// only caches static app files (HTML/CSS/JS/icons/manifest).
// =============================================================================

// Bump this whenever PRECACHE_URLS changes (including the "?v=" query
// strings below) -- the old cache is deleted in "activate" below, so a
// version bump is what guarantees a returning visitor gets fresh files
// instead of whatever was precached previously.
const CACHE_NAME = "fga-live-demo-v1";

// These must match the exact URLs (including "?v=" cache-busting query
// strings) that live-demo.html requests, or caches.match() below will
// never hit and every load falls through to the network.
const PRECACHE_URLS = [
  "./live-demo.html",
  "./style.css?v=v2-001",
  "./live-demo.css?v=v1",
  "./script.js?v=v2-001",
  "./live-demo.js?v=v1",
  "./manifest.json",
  "./icons/icon-192.png",
  "./icons/icon-512.png",
];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME)
      .then((cache) => cache.addAll(PRECACHE_URLS))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys()
      .then((keys) => Promise.all(
        keys.filter((key) => key !== CACHE_NAME).map((key) => caches.delete(key))
      ))
      .then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (event) => {
  if (event.request.method !== "GET") return;

  event.respondWith(
    caches.match(event.request).then((cached) => {
      if (cached) return cached;

      return fetch(event.request)
        .then((response) => {
          if (response.ok && response.type === "basic") {
            const copy = response.clone();
            caches.open(CACHE_NAME).then((cache) => cache.put(event.request, copy));
          }
          return response;
        })
        .catch(() => cached);
    })
  );
});
