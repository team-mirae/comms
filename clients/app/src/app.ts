#!/usr/bin/env node
// comms local app: a small web UI served on 127.0.0.1 that talks to your comms node.
// All keys and decryption stay in this process; the browser only talks to localhost.
//   node src/app.ts            (COMMS_HOME, COMMS_APP_PORT)

import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { readFileSync } from 'node:fs';
import { Client, WARNING, fingerprint, type HistoryEntry } from './client.ts';

const PORT = Number(process.env.COMMS_APP_PORT ?? 4848);
const HOST = '127.0.0.1';
const HTML = readFileSync(new URL('./app.html', import.meta.url), 'utf8');

let client: Client | undefined;
try {
  const c = Client.load();
  if (c.state.token) client = c;
} catch {}

// ---------- browser event fan-out ----------

const browsers = new Set<ServerResponse>();
function broadcast(event: string, data: unknown) {
  for (const res of browsers) res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
}

// ---------- node event loop: notification → fetch mailbox → decrypt → push to browser ----------

let loop: AbortController | undefined;
async function sync(c: Client) {
  for (const e of await c.receive()) broadcast('message', e);
}
function startLoop() {
  loop?.abort();
  if (!client) return;
  const c = client;
  const ctl = (loop = new AbortController());
  (async () => {
    while (!ctl.signal.aborted) {
      try {
        await c.maintain();
        for await (const ev of c.events(ctl.signal)) {
          if (ctl.signal.aborted) break;
          if (ev.event === 'open') broadcast('status', { connected: true });
          if (ev.event === 'open' || ev.event === 'message') await sync(c);
          if (ev.event === 'delivery_failed') broadcast('delivery_failed', ev.data);
        }
      } catch (e) {
        if (ctl.signal.aborted) break;
        broadcast('status', { connected: false, error: (e as Error).message });
      }
      await new Promise((r) => setTimeout(r, 3000));
    }
  })();
}

// ---------- HTTP ----------

async function body(req: IncomingMessage): Promise<any> {
  const chunks: Buffer[] = [];
  for await (const c of req) chunks.push(c as Buffer);
  return chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {};
}

function json(res: ServerResponse, status: number, data: unknown) {
  res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(data));
}

function state() {
  return {
    warning: WARNING,
    logged_in: !!client,
    ...(client && {
      address: client.state.address,
      node: client.state.node,
      fingerprint: fingerprint(client.state.profile.body.identity_key),
    }),
  };
}

const server = createServer(async (req, res) => {
  const url = new URL(req.url ?? '/', `http://${HOST}`);
  // Only answer requests addressed to this local server (blocks DNS rebinding).
  if (req.headers.host !== `${HOST}:${PORT}` && req.headers.host !== `localhost:${PORT}`) return json(res, 403, { error: 'bad host' });
  if (url.pathname === '/') return res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' }).end(HTML);
  if (!url.pathname.startsWith('/api/')) return json(res, 404, { error: 'not found' });
  // A custom header forces a CORS preflight, which we never approve, so other sites can't call the API.
  // (EventSource can't send headers; cross-origin pages still can't read the stream, as there is no CORS grant.)
  if (req.headers['x-comms'] !== '1' && url.pathname !== '/api/events') return json(res, 403, { error: 'missing x-comms header' });

  try {
    const route = `${req.method} ${url.pathname}`;
    switch (route) {
      case 'GET /api/state':
        return json(res, 200, state());
      case 'POST /api/login': {
        const b = await body(req);
        client = await Client.login(Client.home(), {
          address: String(b.address ?? '').trim().toLowerCase(),
          password: String(b.password ?? ''),
          node: b.node ? String(b.node) : undefined,
          register: !!b.register,
          resetIdentity: !!b.reset_identity,
          displayName: b.name ? String(b.name) : undefined,
        });
        startLoop();
        return json(res, 200, state());
      }
      case 'POST /api/logout':
        loop?.abort();
        await client?.logout();
        client = undefined;
        return json(res, 200, state());
      case 'GET /api/events': {
        res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-store' });
        res.write(': ok\n\n');
        browsers.add(res);
        req.on('close', () => browsers.delete(res));
        return;
      }
    }
    if (!client) return json(res, 401, { error: 'not logged in' });
    const c = client;
    switch (route) {
      case 'GET /api/history':
        return json(res, 200, c.history());
      case 'POST /api/send': {
        const b = await body(req);
        const attach = (b.attachments ?? []).map((a: { name: string; type: string; data: string }) => ({
          name: String(a.name),
          type: String(a.type || 'application/octet-stream'),
          data: new Uint8Array(Buffer.from(String(a.data), 'base64')),
        }));
        const msg = await c.send(String(b.to).trim().toLowerCase(), String(b.content ?? ''), {
          attach,
          replyTo: b.reply_to || undefined,
        });
        const entry: HistoryEntry = { msg, type: 'sent' };
        broadcast('message', entry);
        return json(res, 200, entry);
      }
      case 'GET /api/attachment': {
        const e = c.history().find((h) => h.msg.id === url.searchParams.get('id'));
        const a = e?.msg.attachments[Number(url.searchParams.get('i'))];
        if (!a) return json(res, 404, { error: 'no such attachment' });
        const data = await c.fetchAttachment(a);
        res.writeHead(200, {
          'content-type': 'application/octet-stream',
          'content-disposition': `attachment; filename="${a.name.replace(/[^\w.\- ]/g, '_')}"`,
        });
        return res.end(data);
      }
      case 'GET /api/fingerprint': {
        const prof = await c.resolve(String(url.searchParams.get('address')));
        return json(res, 200, { address: prof.address, kind: prof.kind, fingerprint: fingerprint(prof.identity_key) });
      }
    }
    return json(res, 404, { error: 'not found' });
  } catch (e) {
    return json(res, 400, { error: (e as Error).message });
  }
});

server.listen(PORT, HOST, () => {
  console.error(WARNING + '\n');
  console.log(`comms app: http://${HOST}:${PORT}  (state: ${Client.home()})`);
  startLoop();
});
