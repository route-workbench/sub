import { randomBytes } from 'node:crypto';
import { lookup } from 'node:dns/promises';
import { createServer } from 'node:http';
import { request } from 'node:https';
import { spawn } from 'node:child_process';
import { Readable } from 'node:stream';
import { SafeError, assertPublicDNS, boundedText, publicIP, requireSafe, upstreamURL } from './security.js';

const panelURL = 'https://route-workbench.github.io/sub/';
const panelOrigin = new URL(panelURL).origin;
const token = randomBytes(32).toString('hex');
const limit = 8192;

async function downloadSubscription(value, signal) {
  let hostname;
  try { hostname = new URL(value).hostname; }
  catch { throw new SafeError('UPSTREAM_URL_INVALID'); }
  const url = upstreamURL(value, [hostname]);
  requireSafe(!/\.(?:localhost|local|internal|test|invalid|example|onion|home|lan)$/i.test(hostname), 'UPSTREAM_HOST_DENIED');
  const addresses = await lookup(url.hostname, { all:true });
  requireSafe(addresses.length, 'UPSTREAM_PRIVATE_ADDRESS');
  if (addresses.every(({ address }) => /^198\.(18|19)\./.test(address))) {
    // Support the Fake-IP range used by the desktop proxy after checking public DNS.
    await assertPublicDNS(url.hostname);
  } else {
    requireSafe(addresses.every(({ address }) => publicIP(address)), 'UPSTREAM_PRIVATE_ADDRESS');
  }
  const response = await new Promise((resolve, reject) => {
    const query = request(url, {
      headers: {
        'User-Agent':'mihomo/1.19.19',
        Accept:'application/yaml, text/yaml, text/plain, */*;q=0.8',
        'Cache-Control':'no-store',
      },
      lookup: (_host, options, done) => {
        const { address, family } = addresses[0];
        if (options.all) done(null, addresses);
        else done(null, address, family);
      },
      agent:false,
      rejectUnauthorized:true,
      signal,
    }, resolve);
    query.once('error', reject);
    query.end();
  });
  if (response.statusCode !== 200) {
    response.destroy();
    throw new SafeError('UPSTREAM_UNAVAILABLE');
  }
  return boundedText(new Response(Readable.toWeb(response), {headers:response.headers}));
}

function connectionPage(origin, nonce) {
  const paired = panelURL + '#local=' + new URL(origin).port + '.' + token;
  return `<!doctype html>
<html lang="zh-CN">
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>订阅转换面板 · 本机连接</title>
<style nonce="${nonce}">
  :root {color-scheme:light dark;font:17px system-ui,sans-serif}
  body {margin:0;padding:clamp(24px,7vw,64px);background:light-dark(#f6faef,#171d15)}
  main {max-width:30rem;margin:0 auto;line-height:1.6}
  button {padding:12px 18px;border:0;border-radius:12px;background:#9bd553;color:#182011;font:inherit;cursor:pointer}
</style>
<main>
  <h1>本机兼容读取</h1>
  <p>打开 GitHub 订阅转换面板后，在面板输入原链接即可生成两份配置。转换时请保留此页面。</p>
  <button id="open">打开订阅转换面板</button>
  <p id="status" role="status"></p>
</main>
<script nonce="${nonce}">
  const panelOrigin = ${JSON.stringify(panelOrigin)};
  const token = ${JSON.stringify(token)};
  let panel;
  document.getElementById('open').onclick = () => {
    panel = window.open(${JSON.stringify(paired)}, 'route-workbench-subscription');
    document.getElementById('status').textContent = panel
      ? '已打开面板。' : '请允许此页面打开面板后重试。';
  };
  addEventListener('message', async event => {
    const port = event.ports[0];
    const input = event.data;
    if (event.origin !== panelOrigin || event.source !== panel || !port ||
        input?.type !== 'read-subscription' || input.token !== token ||
        typeof input.url !== 'string') return;
    try {
      const response = await fetch('/read', {
        method:'POST', credentials:'omit', redirect:'error', cache:'no-store',
        headers:{'Content-Type':'application/json',Authorization:'Bearer ' + token},
        body:JSON.stringify({url:input.url}),
      });
      port.postMessage(response.ok ? {text:await response.text()} : await response.json());
    } catch {
      port.postMessage({error:'COMPANION_UNAVAILABLE'});
    } finally {
      port.close();
    }
  });
</script>`;
}

async function readInput(req) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    requireSafe(size <= limit, 'BODY_TOO_LARGE');
    chunks.push(chunk);
  }
  const input = JSON.parse(Buffer.concat(chunks).toString('utf8'));
  requireSafe(typeof input?.url === 'string', 'UPSTREAM_URL_INVALID');
  return input.url;
}

const server = createServer({requestTimeout:10000,headersTimeout:5000}, async (req,res) => {
  const host = '127.0.0.1:' + server.address().port;
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  if (req.headers.host !== host || req.socket.remoteAddress !== '127.0.0.1') {
    res.writeHead(403).end();
    return;
  }
  const origin = 'http://' + host;
  if (req.method === 'GET' && req.url === '/') {
    const nonce = randomBytes(16).toString('base64');
    res.setHeader('Content-Security-Policy', `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'nonce-${nonce}'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'`);
    res.writeHead(200, {'Content-Type':'text/html; charset=utf-8'}).end(connectionPage(origin, nonce));
    return;
  }
  if (req.method !== 'POST' || req.url !== '/read' || req.headers.origin !== origin ||
      req.headers.authorization !== 'Bearer ' + token ||
      req.headers['content-type'] !== 'application/json') {
    res.writeHead(403).end();
    return;
  }
  const controller = new AbortController();
  res.once('close', () => controller.abort());
  try {
    const url = await readInput(req);
    const text = await downloadSubscription(url, AbortSignal.any([controller.signal, AbortSignal.timeout(18000)]));
    res.writeHead(200, {'Content-Type':'text/plain; charset=utf-8'}).end(text);
  } catch (error) {
    if (!res.destroyed) res.writeHead(422, {'Content-Type':'application/json'}).end(JSON.stringify({
      error: error instanceof SafeError ? error.code : 'UPSTREAM_UNAVAILABLE',
    }));
  }
});

server.on('error', () => {
  console.error('本机兼容组件无法启动。');
  process.exitCode = 1;
});
server.listen(0, '127.0.0.1', () => {
  const local = 'http://127.0.0.1:' + server.address().port + '/';
  console.log('本机兼容组件已启动，请保持此窗口打开。\n' + local);
  if (process.platform === 'win32' && !process.argv.includes('--no-open')) {
    const opener = spawn('explorer.exe', [local], {stdio:'ignore',detached:true,windowsHide:true});
    opener.on('error', () => {});
    opener.unref();
  }
});
