// flop-main-relay: dedicated traffic relay for the Flop MAIN wallet only.
// Plain Node (no deps). Holds NO keys; signing stays on the VM.
// Routes:
//   GET  /                      health
//   GET  /ip                    egress IP of THIS service (for isolation proof)
//   WS   /chain-ws?t=<token>    raw tunnel to wss://testnet.flop.network/
//   ANY  /miner/<host>/<path>   token-gated HTTPS proxy to any miner host
const http = require('http');
const tls = require('tls');

const CHAIN_HOST = 'testnet.flop.network';
const TOKEN = process.env.RELAY_TOKEN || '';
const PORT = process.env.PORT || 8000;

function readBody(req, cap) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let len = 0;
    req.on('data', (c) => {
      len += c.length;
      if (len > cap) { req.destroy(); reject(new Error('body too large')); return; }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

function tokenOk(req, url) {
  if (!TOKEN) return false;
  if (req.headers['x-relay-token'] === TOKEN) return true;
  if (url && url.searchParams.get('t') === TOKEN) return true;
  return false;
}

async function handleMiner(req, res, url) {
  if (!tokenOk(req, url)) {
    res.writeHead(401, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: false, error: 'unauthorized' }));
    return;
  }
  const rest = url.pathname.slice('/miner/'.length); // "<host>/<path...>"
  const slash = rest.indexOf('/');
  const host = slash === -1 ? rest : rest.slice(0, slash);
  const path = slash === -1 ? '/' : rest.slice(slash);
  if (!host || !/^[a-z0-9.-]+$/i.test(host)) {
    res.writeHead(400, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: false, error: 'bad miner host' }));
    return;
  }
  const params = new URLSearchParams(url.searchParams);
  params.delete('t');
  const qs = params.toString();
  const target = 'https://' + host + path + (qs ? '?' + qs : '');
  try {
    const body = ['GET', 'HEAD'].includes(req.method) ? undefined : await readBody(req, 1048576);
    const headers = {};
    for (const [k, v] of Object.entries(req.headers)) {
      if (['host', 'connection', 'content-length', 'x-relay-token'].includes(k)) continue;
      headers[k] = v;
    }
    const up = await fetch(target, {
      method: req.method,
      headers,
      body,
      signal: AbortSignal.timeout(120000),
      redirect: 'manual',
    });
    const buf = Buffer.from(await up.arrayBuffer());
    const ct = up.headers.get('content-type');
    if (ct) res.setHeader('Content-Type', ct);
    const loc = up.headers.get('location');
    if (loc) res.setHeader('Location', loc);
    res.writeHead(up.status);
    res.end(buf);
    console.log(`miner ${req.method} ${host}${path} -> ${up.status}`);
  } catch (e) {
    console.log('miner ERR ' + ((e && e.message) || e));
    if (!res.headersSent) {
      res.writeHead(502, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: String((e && e.message) || e) }));
    } else {
      res.destroy();
    }
  }
}

const server = http.createServer(async (req, res) => {
  let url;
  try { url = new URL(req.url, 'http://relay.local'); } catch { url = null; }
  const path = url ? url.pathname : req.url;
  if (req.method === 'GET' && path === '/') {
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: true, service: 'flop-main-relay' }));
    return;
  }
  if (req.method === 'GET' && path === '/ip') {
    try {
      const r = await fetch('https://api.ipify.org', { signal: AbortSignal.timeout(15000) });
      const ip = (await r.text()).trim();
      res.writeHead(200, { 'Content-Type': 'text/plain' });
      res.end(ip);
    } catch (e) {
      res.writeHead(502, { 'Content-Type': 'text/plain' });
      res.end('ip check failed');
    }
    return;
  }
  if (path.startsWith('/miner/')) {
    await handleMiner(req, res, url);
    return;
  }
  if (path === '/chain-ws') {
    res.writeHead(426, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: false, error: 'websocket upgrade required' }));
    return;
  }
  res.writeHead(404, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify({ ok: false, error: 'not found' }));
});

// WebSocket pipe: /chain-ws?t=<token> -> wss://testnet.flop.network/
// Raw byte tunnel after the upgrade handshake; no frame parsing here.
server.on('upgrade', (req, socket, head) => {
  let url;
  try { url = new URL(req.url, 'http://relay.local'); } catch { socket.destroy(); return; }
  if (url.pathname !== '/chain-ws') { socket.destroy(); return; }
  if (!TOKEN || url.searchParams.get('t') !== TOKEN) {
    socket.write('HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n{"ok":false,"error":"unauthorized"}');
    socket.destroy();
    return;
  }
  const upstream = tls.connect(443, CHAIN_HOST, { servername: CHAIN_HOST }, () => {
    const lines = [
      'GET / HTTP/1.1',
      'Host: ' + CHAIN_HOST,
      'Upgrade: websocket',
      'Connection: Upgrade',
      'Sec-WebSocket-Key: ' + req.headers['sec-websocket-key'],
      'Sec-WebSocket-Version: ' + (req.headers['sec-websocket-version'] || '13'),
    ];
    if (req.headers['sec-websocket-protocol']) lines.push('Sec-WebSocket-Protocol: ' + req.headers['sec-websocket-protocol']);
    if (req.headers['origin']) lines.push('Origin: ' + req.headers['origin']);
    if (req.headers['user-agent']) lines.push('User-Agent: ' + req.headers['user-agent']);
    upstream.write(lines.join('\r\n') + '\r\n\r\n');
    if (head && head.length) upstream.write(head);
    socket.pipe(upstream);
    upstream.pipe(socket);
    console.log('chain-ws pipe open');
  });
  upstream.on('error', (e) => { console.log('chain-ws upstream ERR ' + e.message); socket.destroy(); });
  socket.on('error', () => upstream.destroy());
  socket.on('close', () => upstream.destroy());
  upstream.on('close', () => socket.destroy());
});

server.listen(PORT, () => console.log(`flop-main-relay listening on ${PORT}`));
