// Cross-checks against vectors produced by the Rust implementation
// (cargo run -p comms-proto --example interop -- gen vectors/interop.json),
// and writes vectors/from-ts.json for the reverse check.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, writeFileSync } from 'node:fs';
import * as p from '../src/proto.ts';

const dir = new URL('../../../vectors/', import.meta.url);
const v = JSON.parse(readFileSync(new URL('interop.json', dir), 'utf8'));

test('hybrid signature public key and Rust signature', () => {
  const seed = p.unb64(v.sig_seed);
  assert.equal(p.b64(p.sigPublic(seed)), v.sig_public);
  assert.ok(p.verify(p.unb64(v.sig_public), 'comms/0 test', p.utf8('interop'), p.unb64(v.sig)));
  assert.ok(!p.verify(p.unb64(v.sig_public), 'comms/0 test', p.utf8('interoP'), p.unb64(v.sig)));
});

test('X-Wing public key from seed', () => {
  assert.equal(p.b64(p.kemPublic(p.unb64(v.kem_seed))), v.kem_public);
});

test('KDF', () => {
  const { k, n } = p.kdf(p.utf8('ikm'), 'info', p.utf8('salt'));
  assert.equal(p.b64(k), v.kdf.k);
  assert.equal(p.b64(n), v.kdf.n);
});

test('JCS', () => {
  assert.equal(p.jcs(v.jcs.input), v.jcs.output);
});

test('open Rust envelope, then seal one for Rust', () => {
  const kem = p.unb64(v.kem_seed);
  const msg = p.open(v.envelope, v.sender, new Uint8Array(16).fill(1), () => kem);
  assert.deepEqual(msg, v.message);

  const out = p.newMessage('a@x.test', 'b@y.test', 'héllo from typescript ✓');
  const env = p.seal(out, { deviceId: new Uint8Array(16).fill(1), key: p.unb64(v.sig_seed) }, v.recipient, 0);
  assert.deepEqual(p.open(env, v.sender, new Uint8Array(16).fill(1), () => kem), out);
  writeFileSync(new URL('from-ts.json', dir), JSON.stringify({ sender: v.sender, envelope: env, message: out }, null, 2));
});
