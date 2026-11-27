// Human client: local key store, TOFU pinning, signed requests to the human's own node (SPEC §8.2).
// Private keys never leave this device.

import { mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import * as p from './proto.ts';

const DAY = 86_400_000;

interface PrekeySecret { prekey_id: string; seed: string; not_after: number }

export interface State {
  address: string;
  node: string; // base URL of own node, e.g. https://alice.example
  identity_seed: string; // only on the primary device
  device_id: string;
  device_seed: string;
  prekeys: PrekeySecret[];
  profile: p.Signed<p.ProfileBody>;
  pins: Record<string, { identity_key: string; updated: number }>;
  last_seen?: string; // highest mailbox id processed
}

export class Client {
  readonly dir: string;
  state: State;

  private constructor(dir: string, state: State) {
    this.dir = dir;
    this.state = state;
  }

  static home(): string {
    return process.env.COMMS_HOME ?? join(homedir(), '.comms');
  }

  static load(dir = Client.home()): Client {
    let raw: string;
    try {
      raw = readFileSync(join(dir, 'state.json'), 'utf8');
    } catch {
      throw new Error(`no client state in ${dir}; run \`comms init\` first`);
    }
    return new Client(dir, JSON.parse(raw));
  }

  save(): void {
    mkdirSync(this.dir, { recursive: true, mode: 0o700 });
    const f = join(this.dir, 'state.json');
    writeFileSync(f + '.tmp', JSON.stringify(this.state, null, 2), { mode: 0o600 });
    renameSync(f + '.tmp', f);
  }

  /** Create identity + first device, then enroll with the node using its one-time token (§8.3). */
  static async init(dir: string, address: string, node: string, token: string, displayName?: string): Promise<Client> {
    if (!p.validAddress(address)) throw new Error(`invalid address ${address}`);
    const now = Date.now();
    const identity = p.sigGenerate();
    const device = p.sigGenerate();
    const state: State = {
      address,
      node: node.replace(/\/$/, ''),
      identity_seed: p.b64(identity),
      device_id: p.b64(p.random(16)),
      device_seed: p.b64(device),
      prekeys: [{ prekey_id: p.b64(p.random(16)), seed: p.b64(p.kemGenerate()), not_after: now + 7 * DAY }],
      profile: undefined as unknown as p.Signed<p.ProfileBody>,
      pins: {},
    };
    const c = new Client(dir, state);
    c.state.profile = c.buildProfile(displayName);
    const r = await fetch(`${c.state.node}/comms/v0/client/enroll`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ token, profile: c.state.profile }),
    });
    if (!r.ok) throw new Error(`enroll failed: ${r.status} ${await r.text()}`);
    c.save();
    return c;
  }

  private buildProfile(displayName = this.state.profile?.body.display_name): p.Signed<p.ProfileBody> {
    const s = this.state;
    const now = Date.now();
    const body: p.ProfileBody = {
      v: 0,
      address: s.address,
      kind: 'human',
      ...(displayName ? { display_name: displayName } : {}),
      identity_key: p.b64(p.sigPublic(p.unb64(s.identity_seed))),
      devices: [
        {
          device_id: s.device_id,
          signing_key: p.b64(p.sigPublic(p.unb64(s.device_seed))),
          prekeys: s.prekeys
            .filter((k) => k.not_after > now)
            .map((k) => ({ prekey_id: k.prekey_id, kem_key: p.b64(p.kemPublic(p.unb64(k.seed))), not_after: k.not_after })),
        },
      ],
      updated: now,
    };
    return p.signObject(body, p.unb64(s.identity_seed), p.CTX.PROFILE);
  }

  /** Rotate the prekey if it expires within 3 days; delete private prekeys 14 days past expiry (§6.5). */
  async maintain(force = false): Promise<boolean> {
    const now = Date.now();
    const s = this.state;
    const before = s.prekeys.length;
    s.prekeys = s.prekeys.filter((k) => k.not_after + 14 * DAY > now);
    let changed = s.prekeys.length !== before;
    if (force || Math.max(0, ...s.prekeys.map((k) => k.not_after)) < now + 3 * DAY) {
      s.prekeys.push({ prekey_id: p.b64(p.random(16)), seed: p.b64(p.kemGenerate()), not_after: now + 7 * DAY });
      changed = true;
    }
    if (!changed) return false;
    const profile = this.buildProfile();
    await this.request('PUT', '/profile', JSON.stringify(profile));
    s.profile = profile;
    this.save();
    return true;
  }

  // ---------- signed requests ----------

  async request(method: string, path: string, body?: string | Uint8Array, extra: Record<string, string> = {}): Promise<Response> {
    const url = new URL(`${this.state.node}/comms/v0/client${path}`);
    const date = Date.now();
    const bytes = body === undefined ? new Uint8Array() : typeof body === 'string' ? p.utf8(body) : body;
    const digest = p.sha256(p.concat(p.utf8(`${method} ${url.pathname}${url.search}\n${date}\n`), bytes));
    const sig = p.sign(p.unb64(this.state.device_seed), p.CTX.REQUEST, digest);
    const r = await fetch(url, {
      method,
      headers: {
        'comms-principal': this.state.address,
        'comms-device': this.state.device_id,
        'comms-date': String(date),
        'comms-signature': p.b64(sig),
        ...(typeof body === 'string' ? { 'content-type': 'application/json' } : {}),
        ...extra,
      },
      ...(body === undefined ? {} : { body: new Uint8Array(bytes) as Uint8Array<ArrayBuffer> }),
    });
    if (!r.ok) throw new Error(`${method} ${path}: ${r.status} ${await r.text()}`);
    return r;
  }

  // ---------- profiles with TOFU pinning (§3.5) ----------

  async resolve(address: string): Promise<p.ProfileBody> {
    const r = await this.request('GET', `/resolve/${encodeURIComponent(address)}`);
    const body = p.verifyProfile((await r.json()) as p.Signed<p.ProfileBody>, address);
    const pin = this.state.pins[address];
    if (pin && pin.identity_key !== body.identity_key)
      throw new Error(`IDENTITY KEY CHANGED for ${address}. refusing. verify their fingerprint out of band.`);
    if (pin && body.updated < pin.updated) throw new Error(`stale profile for ${address}`);
    this.state.pins[address] = { identity_key: body.identity_key, updated: body.updated };
    this.save();
    return body;
  }

  // ---------- messaging ----------

  async send(to: string, content: string, opts: { attach?: { name: string; data: Uint8Array; type: string }[]; replyTo?: string } = {}) {
    const msg = p.newMessage(this.state.address, to, content);
    if (opts.replyTo) msg.in_reply_to = opts.replyTo;
    for (const a of opts.attach ?? []) {
      const { blob, key, hash } = p.sealBlob(a.data);
      const r = await this.request('POST', '/blobs', blob, { 'content-type': 'application/octet-stream' });
      const { url } = (await r.json()) as { url: string };
      msg.attachments.push({ url, name: a.name, media_type: a.type, size: a.data.length, sha256: p.b64(hash), key: p.b64(key) });
    }
    const recipient = await this.resolve(to);
    const env = p.seal(msg, { deviceId: p.unb64(this.state.device_id), key: p.unb64(this.state.device_seed) }, recipient);
    await this.request('POST', '/outbox', JSON.stringify(env));
    return msg;
  }

  /** Fetch, verify and decrypt everything in the mailbox; acknowledge what was handled. */
  async receive(): Promise<{ msg: p.Message; type: p.MessageType }[]> {
    const r = await this.request('GET', '/mailbox');
    const { envelopes } = (await r.json()) as { envelopes: p.Envelope[] };
    const out: { msg: p.Message; type: p.MessageType }[] = [];
    for (const env of envelopes) {
      try {
        const sender = await this.resolve(env.header.from);
        const msg = p.open(env, sender, p.unb64(this.state.device_id), (id) => {
          const k = this.state.prekeys.find((k) => k.prekey_id === id);
          return k && p.unb64(k.seed);
        });
        out.push({ msg, type: p.messageType(sender.kind, 'human') });
      } catch (e) {
        console.error(`dropping envelope ${env.header.id} from ${env.header.from}: ${(e as Error).message}`);
      }
      await this.request('DELETE', `/mailbox/${env.header.id}`);
    }
    return out;
  }

  /** Server-Sent Events stream of content-free notifications. */
  async *events(signal?: AbortSignal): AsyncGenerator<{ event: string; data: Record<string, unknown> }> {
    const r = await this.request('GET', '/events', undefined, { accept: 'text/event-stream' });
    const reader = r.body!.pipeThrough(new TextDecoderStream()).getReader();
    yield { event: 'open', data: {} }; // subscribed: callers can now catch up without missing anything
    let buf = '';
    while (!signal?.aborted) {
      const { value, done } = await reader.read();
      if (done) return;
      buf += value;
      let i: number;
      while ((i = buf.indexOf('\n\n')) >= 0) {
        const chunk = buf.slice(0, i);
        buf = buf.slice(i + 2);
        let event = 'message';
        let data = '';
        for (const line of chunk.split('\n')) {
          if (line.startsWith('event:')) event = line.slice(6).trim();
          else if (line.startsWith('data:')) data += line.slice(5).trim();
        }
        if (data) yield { event, data: JSON.parse(data) };
      }
    }
  }

  async fetchAttachment(a: p.Attachment): Promise<Uint8Array> {
    const r = await fetch(a.url);
    if (!r.ok) throw new Error(`attachment ${a.name}: ${r.status} (the sender may no longer host it)`);
    return p.openBlob(new Uint8Array(await r.arrayBuffer()), a);
  }
}

/** SHA-256(identity_key)[0..20] as base32, grouped (SPEC §3.5). */
export function fingerprint(identityKeyB64: string): string {
  const h = p.sha256(p.unb64(identityKeyB64)).subarray(0, 20);
  const alpha = 'abcdefghijklmnopqrstuvwxyz234567';
  let bits = 0;
  let val = 0;
  let out = '';
  for (const b of h) {
    val = (val << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += alpha[(val >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  return out.match(/.{1,4}/g)!.join(' ');
}
