addEventListener('fetch', (event) => {
  event.respondWith(handle(event.request));
});

async function handle(request) {
  const url = new URL(request.url);
  if (url.pathname === '/api/edge-direct') {
    return new Response('EDGE-DIRECT-OK', {
      headers: { 'Content-Type': 'text/plain', 'X-Edge-First': 'direct' },
    });
  }
  const resp = await fetch(request);
  const out = new Response(resp.body, resp);
  out.headers.set('X-Edge-First', 'pass');
  out.headers.set('X-Edge-Path', url.pathname);
  return out;
}
