// comms/0 protocol for TypeScript clients: canonical JSON, crypto composition, envelope seal/open.
// Mirrors crates/comms-proto; section numbers refer to SPEC.md.

import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { ml_kem768_x25519 as xwing } from '@noble/post-quantum/hybrid.js';
import { ed25519 } from '@noble/curves/ed25519.js';
import { chacha20poly1305 } from '@noble/ciphers/chacha.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { sha256 as sha256h } from '@noble/hashes/sha2.js';
import { randomBytes } from '@noble/hashes/utils.js';

export const CTX = {
  PROFILE: 'comms/0 profile',
  ROTATE: 'comms/0 rotate',
  DEVICE: 'comms/0 device',
  ENVELOPE: 'comms/0 envelope',
  REQUEST: 'comms/0 request',
  WRAP: 'comms/0 wrap',
  BLOB: 'comms/0 blob',
} as const;

const te = new TextEncoder();
const td = new TextDecoder('utf-8', { fatal: true });
export const utf8 = (s: string): Uint8Array => te.encode(s);
export const fromUtf8 = (b: Uint8Array): string => td.decode(b);
export const random = (n: number): Uint8Array => randomBytes(n);
export const sha256 = (b: Uint8Array): Uint8Array => sha256h(b);

export function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

export function equal(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

// ---------- base64url, no padding (§6.6) ----------

export const b64 = (b: Uint8Array): string => Buffer.from(b).toString('base64url');
export function unb64(s: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(s)) throw new Error('invalid base64url');
  return new Uint8Array(Buffer.from(s, 'base64url'));
}

// ---------- RFC 8785 JCS (subset: no non-integer numbers) ----------

export function jcs(v: unknown): string {
  if (v === null) return 'null';
  if (typeof v === 'boolean') return v ? 'true' : 'false';
  if (typeof v === 'number') {
    if (!Number.isSafeInteger(v)) throw new Error('only safe integers are allowed');
    return String(v);
  }
  if (typeof v === 'string') return JSON.stringify(v);
  if (Array.isArray(v)) return '[' + v.map(jcs).join(',') + ']';
  if (typeof v === 'object') {
    const keys = Object.keys(v as object)
      .filter((k) => (v as Record<string, unknown>)[k] !== undefined)
      .sort(); // JS string sort compares UTF-16 code units, as JCS requires
    return '{' + keys.map((k) => JSON.stringify(k) + ':' + jcs((v as Record<string, unknown>)[k])).join(',') + '}';
  }
  throw new Error(`cannot canonicalize ${typeof v}`);
}

// ---------- hybrid signature: ML-DSA-65 + Ed25519 (§6.2) ----------

const MLDSA_PK = 1952;
const MLDSA_SIG = 3309;

/** Secret = 64-byte seed: ML-DSA-65 seed ‖ Ed25519 seed. */
export function sigGenerate(): Uint8Array {
  return random(64);
}

function sigParts(seed: Uint8Array) {
  const m = ml_dsa65.keygen(seed.subarray(0, 32));
  return { m, e: seed.subarray(32, 64) };
}

export function sigPublic(seed: Uint8Array): Uint8Array {
  const { m, e } = sigParts(seed);
  return concat(m.publicKey, ed25519.getPublicKey(e));
}

const domain = (ctx: string, msg: Uint8Array) => concat(utf8(ctx), new Uint8Array([0]), msg);

export function sign(seed: Uint8Array, ctx: string, msg: Uint8Array): Uint8Array {
  const { m, e } = sigParts(seed);
  const mp = domain(ctx, msg);
  return concat(ml_dsa65.sign(mp, m.secretKey, { context: utf8(ctx) }), ed25519.sign(mp, e));
}

export function verify(pub: Uint8Array, ctx: string, msg: Uint8Array, sig: Uint8Array): boolean {
  if (pub.length !== MLDSA_PK + 32 || sig.length !== MLDSA_SIG + 64) return false;
  const mp = domain(ctx, msg);
  try {
    return (
      ml_dsa65.verify(sig.subarray(0, MLDSA_SIG), mp, pub.subarray(0, MLDSA_PK), { context: utf8(ctx) }) &&
      ed25519.verify(sig.subarray(MLDSA_SIG), mp, pub.subarray(MLDSA_PK))
    );
  } catch {
    return false;
  }
}

// ---------- KEM: X-Wing (§6.1) ----------

/** Secret = 32-byte X-Wing seed (draft-06 private key). */
export const kemGenerate = (): Uint8Array => random(32);
export const kemPublic = (seed: Uint8Array): Uint8Array => xwing.keygen(seed).publicKey;
export function encapsulate(pub: Uint8Array): { ct: Uint8Array; ss: Uint8Array } {
  const r = xwing.encapsulate(pub);
  return { ct: r.cipherText, ss: r.sharedSecret };
}
export const decapsulate = (seed: Uint8Array, ct: Uint8Array): Uint8Array =>
  xwing.decapsulate(ct, xwing.keygen(seed).secretKey);

// ---------- KDF + AEAD (§6.3) ----------

export function kdf(ikm: Uint8Array, info: string, salt: Uint8Array): { k: Uint8Array; n: Uint8Array } {
  const okm = hkdf(sha256h, ikm, salt, utf8(info), 44);
  return { k: okm.subarray(0, 32), n: okm.subarray(32, 44) };
}
export const aeadSeal = (k: Uint8Array, n: Uint8Array, pt: Uint8Array, aad: Uint8Array) =>
  chacha20poly1305(k, n, aad).encrypt(pt);
export const aeadOpen = (k: Uint8Array, n: Uint8Array, ct: Uint8Array, aad: Uint8Array) =>
  chacha20poly1305(k, n, aad).decrypt(ct);

// ---------- types (§3.4, §4.2, §5.1, §7.1); binary fields are b64u strings on the wire ----------

export type Kind = 'human' | 'agent';
export interface Prekey { prekey_id: string; kem_key: string; not_after: number }
export interface Device { device_id: string; signing_key: string; prekeys: Prekey[] }
export interface ProfileBody {
  v: 0;
  address: string;
  kind: Kind;
  operator?: string;
  display_name?: string;
  identity_key: string;
  devices: Device[];
  updated: number;
}
export interface Signed<T> { body: T; sig: string }
export interface Attachment {
  url: string;
  name: string;
  media_type: string;
  size: number;
  sha256: string;
  key: string;
  expires?: number;
}
export interface Message {
  id: string;
  ts: number;
  from: string;
  to: string;
  content: string;
  attachments: Attachment[];
  in_reply_to?: string;
  ext?: unknown;
}
export interface RecipientEntry { device_id: string; prekey_id: string; kem_ct: string; wrapped_key: string }
export interface Header {
  v: 0;
  id: string;
  from: string;
  from_device: string;
  to: string;
  ts: number;
  recipients: RecipientEntry[];
}
export interface Envelope { header: Header; ciphertext: string; sig: string }

export type MessageType = 'h2h' | 'h2a' | 'a2h' | 'a2a';
export const messageType = (from: Kind, to: Kind): MessageType =>
  `${from[0]}2${to[0]}` as MessageType;

export function signObject<T>(body: T, seed: Uint8Array, ctx: string): Signed<T> {
  return { body, sig: b64(sign(seed, ctx, utf8(jcs(body)))) };
}
export function verifyObject(s: Signed<unknown>, pub: Uint8Array, ctx: string): boolean {
  return verify(pub, ctx, utf8(jcs(s.body)), unb64(s.sig));
}

const ADDR = /^[a-z0-9][a-z0-9._-]{0,63}@([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/;
export const validAddress = (a: string): boolean => ADDR.test(a) && a.split('@')[1]!.length <= 253;

export function verifyProfile(s: Signed<ProfileBody>, address: string): ProfileBody {
  const b = s.body;
  if (!verifyObject(s, unb64(b.identity_key), CTX.PROFILE)) throw new Error(`bad profile signature for ${address}`);
  if (b.address !== address || !validAddress(address)) throw new Error('profile address mismatch');
  if (b.kind !== 'human' && b.kind !== 'agent') throw new Error('bad profile kind');
  return b;
}

// ---------- UUIDv7 ----------

export function uuidv7(now = Date.now()): string {
  const b = random(16);
  for (let i = 0; i < 6; i++) b[i] = Math.floor(now / 2 ** (8 * (5 - i))) & 0xff;
  b[6] = (b[6]! & 0x0f) | 0x70;
  b[8] = (b[8]! & 0x3f) | 0x80;
  const h = Buffer.from(b).toString('hex');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}

export function uuidv7Ms(id: string): number {
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(id)) throw new Error('not a UUIDv7');
  return parseInt(id.replace(/-/g, '').slice(0, 12), 16);
}

export function newMessage(from: string, to: string, content: string): Message {
  const id = uuidv7();
  return { id, ts: uuidv7Ms(id), from, to, content, attachments: [] };
}

export function validateMessage(m: Message): void {
  if (uuidv7Ms(m.id) !== m.ts) throw new Error('ts does not match UUIDv7');
  if (!validAddress(m.from) || !validAddress(m.to)) throw new Error('bad address');
  if (typeof m.content !== 'string' || utf8(m.content).length > 65536) throw new Error('bad content');
  if (!Array.isArray(m.attachments) || m.attachments.length > 32) throw new Error('bad attachments');
  if (!m.content && m.attachments.length === 0) throw new Error('empty message');
  if (m.in_reply_to !== undefined) uuidv7Ms(m.in_reply_to);
}

// ---------- envelope (§5) ----------

const wrapAad = (id: string, deviceId: Uint8Array) => concat(utf8(id), deviceId);
const sigInput = (ah: Uint8Array, ct: Uint8Array) => concat(ah, sha256(ct));

export function seal(
  msg: Message,
  sender: { deviceId: Uint8Array; key: Uint8Array },
  recipient: ProfileBody,
  now = Date.now(),
): Envelope {
  validateMessage(msg);
  if (recipient.address !== msg.to) throw new Error('recipient profile does not match msg.to');
  const pt = utf8(jcs(msg));
  const cek = random(32);
  const recipients: RecipientEntry[] = recipient.devices.map((d) => {
    const p = d.prekeys.filter((p) => p.not_after > now).sort((a, b) => b.not_after - a.not_after)[0];
    if (!p) throw new Error(`no usable prekey for ${recipient.address}`);
    const pk = unb64(p.kem_key);
    const { ct, ss } = encapsulate(pk);
    const { k, n } = kdf(ss, CTX.WRAP, concat(ct, pk));
    const wrapped = aeadSeal(k, n, cek, wrapAad(msg.id, unb64(d.device_id)));
    return { device_id: d.device_id, prekey_id: p.prekey_id, kem_ct: b64(ct), wrapped_key: b64(wrapped) };
  });
  if (recipients.length === 0) throw new Error('recipient has no devices');
  const header: Header = {
    v: 0,
    id: msg.id,
    from: msg.from,
    from_device: b64(sender.deviceId),
    to: msg.to,
    ts: msg.ts,
    recipients,
  };
  const ah = sha256(utf8(jcs(header)));
  const ciphertext = aeadSeal(cek, new Uint8Array(12), pt, ah);
  return { header, ciphertext: b64(ciphertext), sig: b64(sign(sender.key, CTX.ENVELOPE, sigInput(ah, ciphertext))) };
}

export function verifyEnvelope(env: Envelope, sender: ProfileBody): void {
  const h = env.header;
  if (h.v !== 0) throw new Error('unsupported envelope version');
  if (h.from !== sender.address) throw new Error('sender mismatch');
  const dev = sender.devices.find((d) => d.device_id === h.from_device);
  if (!dev) throw new Error('unknown sender device');
  const ah = sha256(utf8(jcs(h)));
  if (!verify(unb64(dev.signing_key), CTX.ENVELOPE, sigInput(ah, unb64(env.ciphertext)), unb64(env.sig)))
    throw new Error('bad envelope signature');
}

export function open(
  env: Envelope,
  sender: ProfileBody,
  myDeviceId: Uint8Array,
  prekey: (prekeyId: string) => Uint8Array | undefined,
): Message {
  verifyEnvelope(env, sender);
  const h = env.header;
  const r = h.recipients.find((r) => equal(unb64(r.device_id), myDeviceId));
  if (!r) throw new Error('envelope not addressed to this device');
  const seed = prekey(r.prekey_id);
  if (!seed) throw new Error('prekey deleted; message is unreadable');
  const ct = unb64(r.kem_ct);
  const ss = decapsulate(seed, ct);
  const { k, n } = kdf(ss, CTX.WRAP, concat(ct, kemPublic(seed)));
  const cek = aeadOpen(k, n, unb64(r.wrapped_key), wrapAad(h.id, myDeviceId));
  const pt = aeadOpen(cek, new Uint8Array(12), unb64(env.ciphertext), sha256(utf8(jcs(h))));
  const msg = JSON.parse(fromUtf8(pt)) as Message;
  validateMessage(msg);
  if (msg.id !== h.id || msg.from !== h.from || msg.to !== h.to || msg.ts !== h.ts)
    throw new Error('header does not match message');
  return msg;
}

// ---------- attachments (§7.2) ----------

export function sealBlob(plaintext: Uint8Array): { blob: Uint8Array; key: Uint8Array; hash: Uint8Array } {
  const key = random(32);
  const blob = aeadSeal(key, new Uint8Array(12), plaintext, utf8(CTX.BLOB));
  return { blob, key, hash: sha256(blob) };
}

export function openBlob(blob: Uint8Array, a: Attachment): Uint8Array {
  if (!equal(sha256(blob), unb64(a.sha256))) throw new Error('attachment hash mismatch');
  return aeadOpen(unb64(a.key), new Uint8Array(12), blob, utf8(CTX.BLOB));
}
