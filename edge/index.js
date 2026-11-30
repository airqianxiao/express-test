export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const hop = request.headers.get('x-er-hop');
    if (hop) {
      return new Response('EDGE-REENTRY-DETECTED hop=' + hop + ' path=' + url.pathname, {
        headers: { 'Content-Type': 'text/plain' },
      });
    }
    if (url.pathname === '/api/edge-direct') {
      return new Response('EDGE-DIRECT-OK', {
        headers: { 'Content-Type': 'text/plain', 'X-Edge-First': 'direct' },
      });
    }
    if (url.pathname === '/api/edge-assets') {
      const target = url.searchParams.get('path') || '/probe.txt';
      const resp = await env.Assets.fetch(new Request('https://placeholder' + target));
      const body = await resp.text();
      return new Response('EDGE-ASSETS status=' + resp.status + '\n' + body, {
        headers: { 'Content-Type': 'text/plain' },
      });
    }
    if (url.pathname === '/api/edge-bypass') {
      return new ResponseBypass(true);
    }
    const sub = new Request(request, { headers: new Headers(request.headers) });
    sub.headers.set('x-er-hop', '1');
    const resp = await fetch(sub);
    const body = await resp.text();
    return new Response(
      'EDGE-PASS status=' + resp.status + ' ct=' + resp.headers.get('content-type') + '\n' + body.slice(0, 300),
      {
        headers: {
          'Content-Type': 'text/plain',
          'X-Edge-First': 'pass',
          'X-Edge-Path': url.pathname,
        },
      }
    );
  },
};
