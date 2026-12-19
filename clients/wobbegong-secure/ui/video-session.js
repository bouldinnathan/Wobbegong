"use strict";

// Video elements cannot attach a custom header. Ask only the initiating
// tab for its current proof, without putting it in URLs, storage or caches.
self.addEventListener("install", (event) => event.waitUntil(self.skipWaiting()));
self.addEventListener("activate", (event) => event.waitUntil(self.clients.claim()));
// A reload can bypass an already active worker. Resume handling media for
// the new page without persisting credentials or repeating browser pairing.
self.addEventListener("message", (event) => {
  if (event.data === "wbg-claim-video-client") {
    event.waitUntil(self.clients.claim());
  }
});
self.addEventListener("fetch", (event) => {
  const request = event.request;
  const url = new URL(request.url);
  if (request.destination !== "video" || url.origin !== self.location.origin ||
      !url.pathname.startsWith("/media/video/") || url.search ||
      !["GET", "HEAD"].includes(request.method)) {
    return;
  }
  event.respondWith(streamVideo(event));
});

async function streamVideo({ request, clientId }) {
  const client = clientId && await self.clients.get(clientId);
  if (!client || new URL(client.url).origin !== self.location.origin) {
    return Response.error();
  }
  const { port1, port2 } = new MessageChannel();
  const proof = await new Promise((resolve) => {
    const timeout = setTimeout(() => resolve(null), 3000);
    port1.onmessage = (event) => {
      clearTimeout(timeout);
      resolve(event.data);
    };
    client.postMessage("wbg-video-session", [port2]);
  });
  port1.close();
  if (typeof proof !== "string" || !/^[0-9a-f]{64}$/.test(proof)) {
    return Response.error();
  }
  const headers = { "X-Wbg-Ui-Request": "1", "X-Wbg-Ui-Session": proof };
  const range = request.headers.get("Range");
  if (range) {
    headers.Range = range;
  }
  return fetch(request.url, {
    method: request.method, headers, credentials: "same-origin", mode: "same-origin",
    cache: "no-store", redirect: "error", signal: request.signal,
  });
}
