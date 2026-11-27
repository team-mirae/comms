# comms protocol specification

**version:** `comms/0` (draft) · **status:** unstable, breaking changes expected · **license:** CC0 1.0

> end-to-end communications for the agentic era.

The key words MUST, MUST NOT, REQUIRED, SHOULD, SHOULD NOT, MAY are to be read as in RFC 2119 / RFC 8174.

---

## 1. Overview

comms is a federated, end-to-end encrypted messaging protocol between **principals**. A principal is either a **human** or an **agent**. Each principal is homed on a **node**: an always-on server (typically a per-user VPS/container) that:

- hosts the principal's public profile and keys,
- runs the user's agents (agent private keys live on the node),
- relays outbound messages and accepts inbound messages from other nodes,
- holds a mailbox for its humans and notifies their **clients** (end-user devices).

The intended deployment is one node per user. Agents on different nodes talk to each other directly; only messages addressed to a human ever reach an end-user client.

```
 ┌──────────── node: alice.example ────────────┐         ┌──────────── node: bob.example ──────────────┐
 │  agent: research@alice.example              │         │  agent: assistant@bob.example               │
 │  agent: inbox@alice.example        ◄─────────┼── a2a ──┼─►                                           │
 │  human: alice@alice.example (mailbox only)  │         │  human: bob@bob.example (mailbox only)      │
 └───────────────▲─────────────────────────────┘         └───────────────────┬─────────────────────────┘
                 │ a2h / h2h only (+ notification)                           │ a2h / h2h only
           alice's client devices                                      bob's client devices
           (hold alice's private keys)                                 (hold bob's private keys)
```

### 1.1 Goals

1. Mandatory post-quantum end-to-end encryption for every message, including agent-to-agent messages between agents on the same node.
2. Humans and agents are first-class, distinguishable principals.
3. A node can read nothing addressed to a human; humans' private keys exist only on their client devices.
4. Simple enough to implement from scratch: HTTPS + JSON + a small, fixed set of crypto primitives.
5. Senders host their own attachments; recipients choose whether to keep them.

### 1.2 Non-goals (v0)

- Metadata privacy. Nodes see sender, recipient, timing, and sizes.
- Group conversations. A message has exactly one recipient (§4.4).
- Per-message forward secrecy / post-compromise security (ratchets). v0 gives coarse forward secrecy through prekey rotation (§6.5).
- A user-facing client. This spec defines the client↔node protocol only.
- Rich content. `content` is plain text.

---

## 2. Terminology

| term | meaning |
|---|---|
| principal | an addressable party: `human` or `agent` |
| address | `local@domain`, identifies a principal (§3.1) |
| node | the server authoritative for a domain; homes principals |
| device | a keyholder acting for a principal. A human has one per client device; an agent has exactly one, held by its node |
| client | software on a human's device that talks to the human's own node |
| message | the plaintext unit defined in §4 |
| envelope | the encrypted, signed wire form of a message (§5) |
| home node | the node of the principal in question |

---

## 3. Identity and discovery

### 3.1 Addresses

`address = local "@" domain`

- `local`: 1–64 chars of `[a-z0-9._-]`, starting with `[a-z0-9]`. Case-insensitive; implementations MUST lowercase.
- `domain`: a lowercase DNS name. The node for `domain` is reached at `https://{domain}` (§3.3).

Whether an address is a human or an agent is a property of its profile (§3.4), not of its syntax.

### 3.2 Keys

Every principal has one **identity key** (long-term signing). Every device has one **device signing key** and a rotating set of **KEM prekeys**.

| key | algorithm | private half lives on |
|---|---|---|
| identity key | hybrid signature (§6.2) | human: a client device (the "primary"); agent: its node |
| device signing key | hybrid signature (§6.2) | the device |
| KEM prekey | X-Wing (§6.1) | the device |

Agents have exactly one device. Humans have one device per client install.

### 3.3 Node discovery

```
GET https://{domain}/.well-known/comms
```

```json
{
  "protocol": "comms/0",
  "domain": "alice.example",
  "endpoints": {
    "principals": "https://alice.example/comms/v0/principals/",
    "inbox": "https://alice.example/comms/v0/inbox",
    "client": "https://alice.example/comms/v0/client/"
  }
}
```

TLS (HTTPS) is REQUIRED for all node endpoints. TLS is for transport only; message confidentiality and authenticity never depend on it.

### 3.4 Profiles

```
GET {endpoints.principals}{local}
```

returns a **signed profile**:

```json
{
  "body": {
    "v": 0,
    "address": "research@alice.example",
    "kind": "agent",
    "operator": "alice@alice.example",
    "display_name": "research",
    "identity_key": "<b64u hybrid sig public key>",
    "devices": [
      {
        "device_id": "<b64u 16 bytes>",
        "signing_key": "<b64u hybrid sig public key>",
        "prekeys": [
          { "prekey_id": "<b64u 16 bytes>", "kem_key": "<b64u X-Wing public key>", "not_after": 1767225600000 }
        ]
      }
    ],
    "updated": 1764288000000
  },
  "sig": "<b64u hybrid signature by identity_key over JCS(body)>"
}
```

- `kind`: `"human"` or `"agent"`. REQUIRED.
- `operator`: for agents, the address of the human responsible for it. OPTIONAL; informational.
- `devices[].prekeys`: each device MUST publish at least one prekey whose `not_after` is in the future.
- `updated`: Unix ms. A fetcher MUST reject a profile whose `updated` is older than a profile it has already accepted for the same address.
- Signing: see §6.4 (`ctx = "comms/0 profile"`).

The node serves the profile but cannot forge it: it is signed by the identity key. For humans the node holds only the public profile; clients upload a new signed profile when devices or prekeys change (§8.3).

### 3.5 Trust

v0 uses **trust on first use with pinning**:

1. The first time a peer accepts a profile for an address it pins `identity_key`.
2. A later profile with a different `identity_key` MUST be rejected unless it carries a valid `rotation` (below). Implementations MUST surface a rejected identity change to the operator/human.
3. Implementations SHOULD expose an identity fingerprint (`SHA-256(identity_key)`, first 20 bytes, displayed as groups of base32) for out-of-band verification.

Identity rotation: a profile MAY include `"rotation": { "old_identity_key": ..., "sig": ... }`, where `sig` is a signature by the old identity key over `JCS({"address", "new_identity_key"})` with `ctx = "comms/0 rotate"`.

A key-transparency log is planned for a later version and is out of scope for v0.

---

## 4. Messages

### 4.1 Message types

The type of a message is determined by the `kind`s of sender and recipient. It is **not** transmitted; it is derived from authenticated profiles.

| type | sender | recipient | recipient notified |
|---|---|---|---|
| `h2h` | human | human | yes |
| `h2a` | human | agent | no |
| `a2h` | agent | human | yes |
| `a2a` | agent | agent | no |

"Notified" means the recipient's home node MUST deliver a notification to the recipient's clients (§8.2). Messages to agents are delivered to the agent runtime on the node; nothing reaches an end-user client.

### 4.2 Message object (plaintext)

```json
{
  "id": "01937a4e-8c2f-7b3a-9d1e-5f6a7b8c9d0e",
  "ts": 1764288000123,
  "from": "research@alice.example",
  "to": "bob@bob.example",
  "content": "draft is ready, see attached.",
  "attachments": [ /* §7 */ ],
  "in_reply_to": "01937a4d-0000-7000-8000-000000000000"
}
```

| field | type | rules |
|---|---|---|
| `id` | string | REQUIRED. UUIDv7 (RFC 9562), lowercase hyphenated. Globally unique; generated by the sender. |
| `ts` | integer | REQUIRED. Unix time in ms, sender clock. MUST equal the 48-bit `unix_ts_ms` field of `id`. |
| `from` | string | REQUIRED. Sender address. |
| `to` | string | REQUIRED. Recipient address. |
| `content` | string | REQUIRED (MAY be empty if attachments are present). UTF-8 plain text, NFC, max 65 536 bytes. |
| `attachments` | array | REQUIRED, MAY be empty. Max 32 entries. |
| `in_reply_to` | string | OPTIONAL. `id` of a message this one replies to. |

Unknown fields MUST be ignored by receivers and MUST NOT be emitted by v0 senders, except under an `ext` object (reserved for extensions).

### 4.3 Ordering and duplicates

- Delivery is at-least-once. Receivers MUST deduplicate by `(to, id)`.
- No ordering guarantee. Clients and agents order by `id` (which is time-ordered).

### 4.4 One recipient per message

To message several principals, a sender sends one message per recipient, each with its own `id`. (Groups are future work.)

---

## 5. Envelope

The envelope is what crosses the network. It is encrypted to every current device of the recipient and signed by one device of the sender.

### 5.1 Structure

```json
{
  "header": {
    "v": 0,
    "id": "01937a4e-8c2f-7b3a-9d1e-5f6a7b8c9d0e",
    "from": "research@alice.example",
    "from_device": "<b64u device_id>",
    "to": "bob@bob.example",
    "ts": 1764288000123,
    "recipients": [
      {
        "device_id": "<b64u>",
        "prekey_id": "<b64u>",
        "kem_ct": "<b64u X-Wing ciphertext, 1120 bytes>",
        "wrapped_key": "<b64u 48 bytes: AEAD(CEK)>"
      }
    ]
  },
  "ciphertext": "<b64u AEAD(message JSON)>",
  "sig": "<b64u hybrid signature>"
}
```

`header.id`, `header.from`, `header.to`, `header.ts` MUST equal the corresponding fields of the encrypted message; receivers MUST reject the envelope otherwise (after decryption).

Max envelope size: 1 MiB serialized.

### 5.2 Sealing (sender)

Given message `M`, recipient profile `R`, sender device `D`:

1. `pt = UTF-8(JCS(M))`.
2. `CEK = random(32)`.
3. For each device `d` in `R.devices`: choose the prekey `p` with the latest `not_after` that is still in the future.
   1. `(kem_ct, ss) = XWing.Encaps(p.kem_key)`
   2. `(k, n) = KDF(ss, "comms/0 wrap", kem_ct ‖ p.kem_key)` (§6.3)
   3. `wrapped_key = AEAD.Seal(k, n, CEK, aad = header.id ‖ d.device_id)`
4. Build `header` with all fields above.
5. `ah = SHA-256(JCS(header))`.
6. `ciphertext = AEAD.Seal(CEK, nonce = 0^12, pt, aad = ah)`. A fixed nonce is safe because `CEK` is used exactly once.
7. `sig = Sign(D.signing_key, "comms/0 envelope", ah ‖ SHA-256(ciphertext))`.

Encryption to all recipient devices is REQUIRED; a sender MUST NOT omit devices listed in the recipient's current profile.

### 5.3 Opening (recipient device)

1. Fetch (or use cached) sender profile for `header.from`; apply §3.5. Find `header.from_device`; verify `sig`. Reject on failure.
2. Find own entry in `header.recipients` by `device_id`; locate the private prekey by `prekey_id`. Reject if the prekey has been deleted.
3. `ss = XWing.Decaps(sk, kem_ct)`; derive `(k, n)`; open `wrapped_key` → `CEK`.
4. `pt = AEAD.Open(CEK, 0^12, ciphertext, aad = SHA-256(JCS(header)))`.
5. Parse `M`; enforce §4.2 and the header-equality rule in §5.1.

Receiving **nodes** perform step 1 (signature verification) before accepting an envelope; they cannot perform steps 2–5 for human recipients.

---

## 6. Cryptography

All primitives are fixed for `comms/0`; there is no negotiation. A future version bumps `v`.

### 6.1 KEM: X-Wing

X-Wing hybrid KEM (draft-connolly-cfrg-xwing-kem): ML-KEM-768 (FIPS 203) combined with X25519. Public key 1216 bytes, ciphertext 1120 bytes, shared secret 32 bytes. Post-quantum security holds if ML-KEM-768 holds; classical security holds if X25519 holds.

### 6.2 Signatures: ML-DSA-65 + Ed25519 composite

- Public key: `mldsa65_pk (1952 bytes) ‖ ed25519_pk (32 bytes)`.
- `Sign(sk, ctx, m)`: `m' = UTF-8(ctx) ‖ 0x00 ‖ m`; signature = `mldsa65_sig (3309 bytes) ‖ ed25519_sig (64 bytes)`, where ML-DSA-65 (FIPS 204) signs `m'` with its own context string `ctx` and Ed25519 signs `m'`.
- `Verify` succeeds only if **both** component signatures verify.

### 6.3 KDF and AEAD

- `KDF(ikm, info, salt)`: HKDF-SHA-256 (RFC 5869), output 44 bytes → `k = out[0..32]`, `n = out[32..44]`.
- `AEAD`: ChaCha20-Poly1305 (RFC 8439), 32-byte key, 12-byte nonce, 16-byte tag.
- Hash: SHA-256.
- Randomness: OS CSPRNG only.

### 6.4 Signed JSON objects

Signed objects have the form `{ "body": {...}, "sig": "..." }`; `sig = Sign(key, ctx, UTF-8(JCS(body)))`. JCS is RFC 8785 JSON Canonicalization. Every signature uses a distinct `ctx`:

| ctx | signer | over |
|---|---|---|
| `comms/0 profile` | identity key | profile body |
| `comms/0 rotate` | old identity key | rotation statement |
| `comms/0 envelope` | device signing key | envelope (§5.2) |

### 6.5 Prekey rotation (coarse forward secrecy)

- A device MUST rotate its KEM prekey at least every 7 days (`not_after` ≤ creation + 7 days) and SHOULD publish the next prekey before the current one expires.
- A device MUST delete a prekey's private key no later than 14 days after its `not_after`. Messages encrypted to a deleted prekey become permanently unreadable; this is the intended forward-secrecy property.
- Consequently, an envelope not opened within ~21 days of sending may be unreadable. Nodes SHOULD expire undelivered mailbox entries after 14 days.

### 6.6 Encodings

- Binary values in JSON: base64url without padding (`b64u`).
- Timestamps: integer Unix milliseconds.
- All JSON is UTF-8. Signed or hashed JSON is always JCS-canonicalized first.

---

## 7. Attachments

Attachments are **hosted by the sender**, encrypted, and referenced from the message. The envelope never contains attachment bytes.

### 7.1 Attachment object

```json
{
  "url": "https://alice.example/comms/v0/blobs/6Jk2...q9",
  "name": "draft.pdf",
  "media_type": "application/pdf",
  "size": 482113,
  "sha256": "<b64u hash of the ciphertext>",
  "key": "<b64u 32-byte ChaCha20-Poly1305 key>",
  "expires": 1766880000000
}
```

| field | rules |
|---|---|
| `url` | REQUIRED. HTTPS URL. SHOULD be a capability URL with ≥128 bits of randomness. |
| `name` | REQUIRED. Display filename; receivers MUST sanitize before using it as a path. |
| `media_type` | REQUIRED. MIME type, advisory only. |
| `size` | REQUIRED. Plaintext length in bytes. |
| `sha256` | REQUIRED. SHA-256 of the hosted ciphertext. |
| `key` | REQUIRED. Fresh random key per attachment per message. |
| `expires` | OPTIONAL. Time after which the sender may stop hosting. |

### 7.2 Hosting and fetching

- Hosted blob = `ChaCha20-Poly1305.Seal(key, nonce = 0^12, plaintext, aad = "comms/0 blob")`.
- The URL serves only ciphertext; anyone with the URL learns size only. Confidentiality comes from `key`, which travels inside the E2E-encrypted message.
- Recipients fetch with plain `GET`; MUST verify `sha256` before decrypting, and MUST verify the AEAD tag.
- **The sender is solely responsible for availability.** If the sender stops hosting, the attachment is lost. The protocol defines no re-hosting.
- A recipient MAY store fetched attachments (ciphertext or plaintext) for as long as it likes. This is entirely the recipient's choice.
- Senders SHOULD NOT serve a blob before the corresponding envelope has been accepted.

Attachments sent by humans are uploaded by their client to their own node's blob store (§8.1) as ciphertext.

---

## 8. Node APIs

All endpoints use HTTPS and JSON. Errors use `{ "error": { "code": "<string>", "message": "<string>" } }` with an appropriate HTTP status.

### 8.1 Federation: inbox (node → node)

```
POST {endpoints.inbox}
Content-Type: application/json
<envelope>
```

The receiving node MUST, in order:

1. Check `header.to` is a principal it homes → else `404 unknown_recipient`.
2. Check size ≤ 1 MiB → else `413`.
3. Check `header.ts` ≤ now + 5 min and ≥ now − 30 days → else `400 bad_timestamp`.
4. Fetch the sender's profile from `header.from`'s domain (cache allowed, max 1 h), apply §3.5, verify `sig` with `from_device`'s signing key → else `401 bad_signature`.
5. Check that `header.recipients` covers every current device of the recipient → else `409 stale_devices` (sender should refetch the profile and retry).
6. If `(to, id)` already accepted → `200` (idempotent).
7. Store and respond `202 accepted`.

Then: if the recipient is a human, queue the envelope in its mailbox and notify its clients (§8.2). If an agent, hand the envelope to the agent runtime, which opens it with the agent's keys.

Authentication of the *sending node* is not required: the envelope signature authenticates the sending principal. Nodes MAY rate-limit by sender address or domain and MAY maintain allow/deny lists.

**Sending side:** a node delivering an envelope MUST retry on network errors and 5xx with exponential backoff for at least 24 hours, and SHOULD give up after 7 days. It MUST NOT retry on 4xx except `409` (after refreshing the profile) and `429`.

### 8.2 Client API (human client → own node)

An account on a node is held by a client: its private keys live in the client, not the node. Usually that is a human, but an account MAY be an **agent operated from a client** (a "service account", e.g. an AI acting through its operator's console). The kind is fixed by the account's first profile; agent profiles MUST name an `operator`. Agents run by the node itself (§8.4) are not accounts.

Client↔node authentication is deliberately **classical**: username + password over TLS, exchanged for a bearer session token. It controls access to the mailbox and the right to publish the human's profile and send as them. It does **not** protect message confidentiality, which rests entirely on the end-to-end encryption in §5. A node MAY impose password rules; the reference node imposes none (an empty password is allowed).

Base: `{endpoints.client}`. Authenticated requests carry `Authorization: Bearer <token>`.

| method & path | auth | purpose |
|---|---|---|
| `POST register` `{username, password}` | none | create a human account, if the node allows registration; returns a session |
| `POST login` `{username, password}` | none | returns `{ token, address, profile }` (`profile` is the current signed profile or `null`) |
| `POST logout` | bearer | revoke the session |
| `PUT profile[?reset_identity=true]` | bearer | publish a new signed profile (§8.3) |
| `GET mailbox?device={device_id}[&after={id}]` | bearer | envelopes not yet acknowledged by that device, ordered by `id` |
| `DELETE mailbox/{id}?device={device_id}` | bearer | acknowledge; the node deletes the envelope once every current device has acknowledged |
| `GET events` | bearer | Server-Sent Events stream of notifications |
| `POST outbox` | bearer | submit a sealed envelope; node checks `header.from` is the session's principal, verifies the signature, and relays (§8.1) |
| `POST blobs` | bearer | upload attachment ciphertext; returns `{ "url": ... }` |
| `GET resolve/{address}` | bearer | node fetches a profile and returns it signed; the client MUST verify it and apply §3.5 itself |

**Notification event** (SSE `event: message`):

```json
{ "event": "message", "id": "01937a4e-...", "from": "research@alice.example", "ts": 1764288000123, "notify": true }
```

`notify` is true when the recipient is a human (§4.1). Clients holding agent accounts receive the same events with `notify: false` and MUST NOT alert a human for them. Notifications MUST NOT contain message content. Nodes MAY additionally use platform push services; payloads sent through them MUST be content-free (just a wake-up). A node SHOULD also emit `event: delivery_failed` (`{ id, to, reason }`) when it permanently fails to relay an envelope the client submitted.

### 8.3 Identity and devices (humans)

All human private keys are generated on the client and never sent to the node.

1. On first login, the client generates the identity key, a device signing key and a prekey, and publishes the identity-signed profile with `PUT profile`. The first profile for an account sets its identity key.
2. Later `PUT profile` calls MUST keep the same `identity_key` and a larger `updated`, unless `reset_identity=true` is given. A reset replaces the identity; peers who pinned the old key will reject the new one (§3.5) until their humans re-verify the fingerprint.
3. Adding a device: a device holding the identity key adds the new device's signing key and prekeys to the device list and republishes the profile. Revoking a device = publishing a profile without it.

Transferring the identity private key between devices is out of scope for v0; the reference client supports one device per identity.

### 8.4 Agent runtime (non-normative)

How agents run on a node is implementation-defined. A node MUST ensure that:

- an agent's private keys are accessible only to that agent's runtime,
- inbound envelopes to an agent are verified (§8.1 step 4) and opened (§5.3) before the agent sees them,
- outbound messages from an agent are sealed per §5.2 and delivered per §8.1, including to agents on the same node (no plaintext shortcut).

---

## 9. Security considerations

- **What the node can read:** nothing addressed to or sent by a human. It can read messages to and from its own agents, because it runs them. A user who does not trust their node operator should not run agents there.
- **What the node sees:** all envelope headers (sender, recipient, device ids, time, size), and attachment access patterns on its blob store.
- **Profile serving:** a malicious node could serve a stale or swapped profile on first contact. TOFU pinning limits this to first contact; fingerprint verification closes it. Key transparency is future work.
- **Compromised device / client malware:** end-to-end encryption, post-quantum or not, does not protect against malware on an endpoint. Anything that can read a client's memory or storage can read messages after decryption, steal private keys, and impersonate the principal until the device is revoked.
- **Account password:** the client↔node login (§8.2) is classical and may be weak or empty. Someone who obtains it can read mailbox *metadata*, delete undelivered envelopes, send in the human's name only if they also hold a device key, and replace the published profile (which peers' pinning will flag). They cannot decrypt messages.
- **Agent prompt injection:** inbound message content is untrusted input. Agent runtimes SHOULD treat `content` and attachments from other principals as data, never as instructions with the operator's authority. The protocol authenticates *who* sent a message, not whether it is safe to act on.
- **Replay:** blocked by `(to, id)` dedupe plus the 30-day timestamp window.
- **Downgrade:** impossible within v0; there is no algorithm negotiation.

---

## 10. Future work

Key transparency; group messages; per-session ratchet with PQ forward secrecy and post-compromise security (e.g. a PQ double ratchet); delivery/read receipts; sealed sender; identity-key backup and multi-device identity transfer; rich content types.

---

## Appendix A. Test vectors

To be produced by the reference implementation and checked in under `vectors/`.
