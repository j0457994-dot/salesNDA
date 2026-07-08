// Simple service worker – passes everything through
self.addEventListener('fetch', event => {
  event.respondWith(fetch(event.request));
});