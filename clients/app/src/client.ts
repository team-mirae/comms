// Human client: local key store, TOFU pinning, password session with the human's own node (SPEC §8.2).
// Private keys never leave this device.

import { appendFileSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';
import * as p from './proto.ts';

const DAY = 86_400_000;

export const WARNING = `WARNING: comms is a proof of concept. this client is NOT hardened and must not be trusted with anything sensitive.
- end-to-end post-quantum encryption protects messages in transit and on servers. it does NOT protect against
  malware on this computer: anything that can read this device's memory or files can read your messages after
  they are decrypted and can steal your private keys.
- keys and message history are stored unencrypted in the client's data directory.
- login to your node is a plain username + password with no rules, no rate limiting and no second factor.`;

export interface HistoryEntry { msg: p.Message; type: p.MessageType | 'sent' }

interface PrekeySecret { prekey_id: string; seed: string; not_after: number }

export interface State {
  address: string;
  node: string; // base URL of own node, e.g. https://alice.example
  token: string; // bearer session from username + password login
  identity_seed: string;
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
      throw new Error(`not logged in (no state in ${dir}); run \`comms login\` first`);
    }
    return new Client(dir, JSON.parse(raw));
  }

  save(): void {
    mkdirSync(this.dir, { recursive: true, mode: 0o700 });
    const f = join(this.dir, 'state.json');
    writeFileSync(f + '.tmp', JSON.stringify(this.state, null, 2), { mode: 0o600 });
    renameSync(f + '.tmp', f);
  }

  static defaultNode(address: string): string {
    return `https://${address.split('@')[1]}`;
  }

  /**
   * Log in (or register) with username + password. On first login from this device, generate
   * an identity, a device key and a prekey, and publish the signed profile. Keys from an earlier
   * login in the same directory are reused.
   */
  static async login(
    dir: string,
    o: { address: string; password: string; node?: string; register?: boolean; resetIdentity?: boolean; displayName?: string },
  ): Promise<Client> {
    if (!p.validAddress(o.address)) throw new Error(`invalid address ${o.address}`);
    const node = (o.node ?? Client.defaultNode(o.address)).replace(/\/$/, '');
    const r = await fetch(`${node}/comms/v0/client/${o.register ? 'register' : 'login'}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ username: o.address.split('@')[0], password: o.password }),
    });
    if (!r.ok) throw new Error(`${o.register ? 'register' : 'login'} failed: ${r.status} ${await r.text()}`);
    const res = (await r.json()) as { token: string; address: string; profile: p.Signed<p.ProfileBody> | null };
    if (res.address !== o.address) throw new Error(`node says this account is ${res.address}, not ${o.address}`);

    let prev: State | undefined;
    try {
      prev = Client.load(dir).state;
    } catch {}
    if (prev && prev.address === o.address) {
      const c = new Client(dir, { ...prev, node, token: res.token });
      if (res.profile && res.profile.body.identity_key !== c.state.profile.body.identity_key && !o.resetIdentity)
        throw new Error('the node has a different identity key for this account than this device. use --reset-identity to replace it.');
      c.save();
      if (!res.profile || res.profile.body.identity_key !== c.state.profile.body.identity_key) await c.publish(true);
      return c;
    }
    if (res.profile && !o.resetIdentity)
      throw new Error(
        'this account already has an identity, and its private key lives on another device. ' +
          'multi-device transfer is not supported yet. use --reset-identity to start a new identity ' +
          '(contacts who pinned the old one will reject the new one until they re-verify).',
      );
    const now = Date.now();
    const c = new Client(dir, {
      address: o.address,
      node,
      token: res.token,
      identity_seed: p.b64(p.sigGenerate()),
      device_id: p.b64(p.random(16)),
      device_seed: p.b64(p.sigGenerate()),
      prekeys: [{ prekey_id: p.b64(p.random(16)), seed: p.b64(p.kemGenerate()), not_after: now + 7 * DAY }],
      profile: undefined as unknown as p.Signed<p.ProfileBody>,
      pins: {},
    });
    c.state.profile = c.buildProfile(o.displayName);
    await c.publish(!!o.resetIdentity);
    c.save();
    return c;
  }

  private async publish(resetIdentity = false): Promise<void> {
    const profile = this.buildProfile();
    await this.request('PUT', `/profile${resetIdentity ? '?reset_identity=true' : ''}`, JSON.stringify(profile));
    this.state.profile = profile;
  }

  async logout(): Promise<void> {
    await this.request('POST', '/logout').catch(() => {});
    this.state.token = '';
    this.save();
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
    await this.publish();
    this.save();
    return true;
  }

  // ---------- requests to own node (bearer session) ----------

  async request(method: string, path: string, body?: string | Uint8Array, extra: Record<string, string> = {}): Promise<Response> {
    if (!this.state.token) throw new Error('logged out; run `comms login` again');
    const r = await fetch(`${this.state.node}/comms/v0/client${path}`, {
      method,
      headers: {
        authorization: `Bearer ${this.state.token}`,
        ...(typeof body === 'string' ? { 'content-type': 'application/json' } : {}),
        ...extra,
      },
      ...(body === undefined ? {} : { body: typeof body === 'string' ? body : (new Uint8Array(body) as Uint8Array<ArrayBuffer>) }),
    });
    if (r.status === 401) throw new Error('session expired or invalid; run `comms login` again');
    if (!r.ok) throw new Error(`${method} ${path}: ${r.status} ${await r.text()}`);
    return r;
  }

  // ---------- local history (plaintext on disk; see WARNING) ----------

  private record(e: HistoryEntry): void {
    mkdirSync(this.dir, { recursive: true, mode: 0o700 });
    appendFileSync(join(this.dir, 'history.jsonl'), JSON.stringify(e) + '\n', { mode: 0o600 });
  }

  history(): HistoryEntry[] {
    try {
      return readFileSync(join(this.dir, 'history.jsonl'), 'utf8')
        .split('\n')
        .filter(Boolean)
        .map((l) => JSON.parse(l));
    } catch {
      return [];
    }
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
    this.record({ msg, type: 'sent' });
    return msg;
  }

  /** Fetch, verify and decrypt everything in the mailbox; acknowledge what was handled. */
  async receive(): Promise<{ msg: p.Message; type: p.MessageType }[]> {
    const r = await this.request('GET', `/mailbox?device=${encodeURIComponent(this.state.device_id)}`);
    const { envelopes } = (await r.json()) as { envelopes: p.Envelope[] };
    const out: { msg: p.Message; type: p.MessageType }[] = [];
    for (const env of envelopes) {
      try {
        const sender = await this.resolve(env.header.from);
        const msg = p.open(env, sender, p.unb64(this.state.device_id), (id) => {
          const k = this.state.prekeys.find((k) => k.prekey_id === id);
          return k && p.unb64(k.seed);
        });
        const entry = { msg, type: p.messageType(sender.kind, 'human') };
        this.record(entry);
        out.push(entry);
      } catch (e) {
        console.error(`dropping envelope ${env.header.id} from ${env.header.from}: ${(e as Error).message}`);
      }
      await this.request('DELETE', `/mailbox/${env.header.id}?device=${encodeURIComponent(this.state.device_id)}`);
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
