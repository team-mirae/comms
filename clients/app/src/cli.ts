#!/usr/bin/env node
// comms proof-of-concept human client. State lives in $COMMS_HOME (default ~/.comms).

import { readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { basename, join } from 'node:path';
import { parseArgs } from 'node:util';
import { createInterface } from 'node:readline/promises';
import { Client, WARNING, fingerprint } from './client.ts';
import type { Message, MessageType } from './proto.ts';

const USAGE = `comms: end-to-end communications for the agentic era.

usage:
  comms login <address> [--node <url>] [--password <pw>] [--register] [--reset-identity] [--name <display name>]
  comms logout
  comms send <to> <text...> [--attach <file>]... [--reply-to <id>]
  comms inbox [--save <dir>]        fetch, decrypt and print new messages
  comms watch [--save <dir>]        wait for notifications and print messages as they arrive
  comms rotate                      publish a fresh prekey now
  comms whoami                      show address and identity fingerprint
  comms fingerprint <address>       show someone else's identity fingerprint

--node defaults to https://<domain of address>. the password may be empty.
env: COMMS_HOME (state directory, default ~/.comms), COMMS_PASSWORD`;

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
      password: { type: 'string' },
      register: { type: 'boolean' },
      'reset-identity': { type: 'boolean' },
      name: { type: 'string' },
      attach: { type: 'string', multiple: true },
      'reply-to': { type: 'string' },
      save: { type: 'string' },
      help: { type: 'boolean', short: 'h' },
    },
  });
  const [cmd, ...args] = pos;
  if (!cmd || o.help) return console.log(USAGE + '\n\n' + WARNING);

  if (cmd === 'login') {
    if (!args[0]) throw new Error('usage: comms login <address> [--node <url>] [--password <pw>]');
    console.error(WARNING + '\n');
    let password = o.password ?? process.env.COMMS_PASSWORD;
    if (password === undefined) {
      const rl = createInterface({ input: process.stdin, output: process.stderr });
      password = await rl.question('password (may be empty): ');
      rl.close();
    }
    const c = await Client.login(Client.home(), {
      address: args[0],
      password,
      node: o.node,
      register: o.register,
      resetIdentity: o['reset-identity'],
      displayName: o.name,
    });
    console.log(`logged in as ${c.state.address}\nfingerprint: ${fingerprint(c.state.profile.body.identity_key)}`);
    return;
  }

  const c = Client.load();
  if (cmd === 'logout') {
    await c.logout();
    console.log('logged out (keys kept)');
    return;
  }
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
