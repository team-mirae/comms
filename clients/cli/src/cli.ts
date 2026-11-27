#!/usr/bin/env node
// comms proof-of-concept human client. State lives in $COMMS_HOME (default ~/.comms).

import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { basename, join } from 'node:path';
import { parseArgs } from 'node:util';
import { Client, fingerprint } from './client.ts';
import type { Message, MessageType } from './proto.ts';

const USAGE = `comms: end-to-end communications for the agentic era.

usage:
  comms init <address> --node <url> --token <enroll-token> [--name <display name>]
  comms send <to> <text...> [--attach <file>]... [--reply-to <id>]
  comms inbox [--save <dir>]        fetch, decrypt and print new messages
  comms watch [--save <dir>]        wait for notifications and print messages as they arrive
  comms rotate                      publish a fresh prekey now
  comms whoami                      show address and identity fingerprint
  comms fingerprint <address>       show someone else's identity fingerprint

env: COMMS_HOME (state directory)`;

function print({ msg, type }: { msg: Message; type: MessageType }) {
  const t = new Date(msg.ts).toISOString().replace('T', ' ').slice(0, 19);
  const reply = msg.in_reply_to ? ` (reply to ${msg.in_reply_to})` : '';
  console.log(`[${t}] ${type} ${msg.from}${reply}\n  id: ${msg.id}\n  ${msg.content.replace(/\n/g, '\n  ')}`);
  for (const a of msg.attachments) console.log(`  📎 ${a.name} (${a.media_type}, ${a.size} bytes)`);
}

async function handle(c: Client, save?: string) {
  for (const m of await c.receive()) {
    print(m);
    if (!save) continue;
    for (const a of m.msg.attachments) {
      try {
        const dir = join(save, m.msg.id);
        mkdirSync(dir, { recursive: true });
        const f = join(dir, basename(a.name).replace(/^\.+/, '_') || 'attachment');
        writeFileSync(f, await c.fetchAttachment(a));
        console.log(`  saved ${f}`);
      } catch (e) {
        console.error(`  ${(e as Error).message}`);
      }
    }
  }
}

async function main() {
  const { values: o, positionals: pos } = parseArgs({
    allowPositionals: true,
    options: {
      node: { type: 'string' },
      token: { type: 'string' },
      name: { type: 'string' },
      attach: { type: 'string', multiple: true },
      'reply-to': { type: 'string' },
      save: { type: 'string' },
      help: { type: 'boolean', short: 'h' },
    },
  });
  const [cmd, ...args] = pos;
  if (!cmd || o.help) return console.log(USAGE);

  if (cmd === 'init') {
    if (!args[0] || !o.node || !o.token) throw new Error('usage: comms init <address> --node <url> --token <token>');
    const c = await Client.init(Client.home(), args[0], o.node, o.token, o.name);
    console.log(`enrolled ${c.state.address}\nfingerprint: ${fingerprint(c.state.profile.body.identity_key)}`);
    return;
  }

  const c = Client.load();
  await c.maintain();
  switch (cmd) {
    case 'send': {
      const [to, ...words] = args;
      if (!to || (words.length === 0 && !o.attach)) throw new Error('usage: comms send <to> <text...>');
      const attach = (o.attach ?? []).map((f) => ({ name: basename(f), data: new Uint8Array(readFileSync(f)), type: 'application/octet-stream' }));
      const msg = await c.send(to, words.join(' '), { attach, replyTo: o['reply-to'] });
      console.log(`sent ${msg.id} to ${to}`);
      break;
    }
    case 'inbox':
      await handle(c, o.save);
      break;
    case 'watch': {
      console.log(`watching ${c.state.address} (ctrl-c to stop)`);
      for (;;) {
        try {
          for await (const ev of c.events()) {
            if (ev.event === 'open' || ev.event === 'message') await handle(c, o.save);
            else if (ev.event === 'delivery_failed') console.error(`! delivery of ${ev.data.id} to ${ev.data.to} failed: ${ev.data.reason}`);
          }
        } catch (e) {
          console.error(`event stream error: ${(e as Error).message}; reconnecting`);
        }
        await new Promise((r) => setTimeout(r, 2000));
      }
    }
    case 'rotate':
      await c.maintain(true);
      console.log('published new prekey');
      break;
    case 'whoami':
      console.log(`${c.state.address}\nnode: ${c.state.node}\nfingerprint: ${fingerprint(c.state.profile.body.identity_key)}`);
      break;
    case 'fingerprint': {
      const prof = await c.resolve(args[0] ?? '');
      console.log(`${prof.address} (${prof.kind})\nfingerprint: ${fingerprint(prof.identity_key)}`);
      break;
    }
    default:
      console.log(USAGE);
      process.exitCode = 2;
  }
}

main().catch((e) => {
  console.error(`error: ${(e as Error).message}`);
  process.exit(1);
});
