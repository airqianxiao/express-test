export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === '/api/edge-direct') return new Response('EDGE-DIRECT-OK');
    if (url.pathname === '/api/edge-env')
      return new Response('EDGE-ENV keys=' + Object.keys(env || {}).join(',') + ' hasAssets=' + !!(env && env.Assets));
    const to = url.searchParams.get('to');
    const resp = await fetch(to ? new Request('https://placeholder' + to) : request);
    const body = await resp.text();
    return new Response('EDGE-PASS status=' + resp.status + '\n' + body.slice(0, 300));
  },
};
