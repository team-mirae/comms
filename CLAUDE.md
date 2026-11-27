# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

comms: a federated, post-quantum end-to-end encrypted chat protocol between humans and agents. Brand is always lowercase `comms`; slogan `end-to-end communications for the agentic era.` (all lowercase). `SPEC.md` is the source of truth; section numbers (§) in code comments refer to it. The proof of concept is a Rust node and a minimal TypeScript client (local web app + CLI). Nothing is hardened, and the client must keep showing its warnings (not hardened; E2E does not protect against client-side malware).

The repo is **public** and **CC0**. Protocol logic is written from scratch. Cryptographic primitives come from libraries (RustCrypto `x-wing`, `ml-dsa`, `ed25519-dalek`, `chacha20poly1305`, `hkdf`, `sha2`, `argon2`; `@noble/*` in TS). General infrastructure crates and packages (tokio, axum, serde, reqwest) are fine. Don't pull in third-party messaging or protocol implementations.

## Layout and language split

- `crates/comms-proto`: protocol library (types, JCS, hybrid crypto composition, envelope seal/open). Rust.
- `crates/comms-node`: the node (axum HTTP server, file-based store under `data_dir`, outbox with retries, agent runtime, password accounts). Rust.
- `clients/app`: human-facing clients in TypeScript on Node 26, run directly via type stripping (no build). `proto.ts` mirrors `comms-proto` and must stay byte-compatible with it; `client.ts` holds the key store and node API; `cli.ts` and `app.ts` + `app.html` are the two front ends.
- `deploy/demo`: two-node docker compose demo (`alice.test`, `bob.test`, plain HTTP) with an asserting script.
- `deploy/selfhost`: production-style compose (node image from GHCR + Caddy for TLS), configured by `.env`.

Rust is for the protocol and backend; TypeScript/Node is only for clients that show things to a human.

## Commands

```sh
cargo build --workspace
cargo test --workspace                                  # all Rust tests
cargo test -p comms-proto envelope::tests::seal_open_roundtrip   # one test
cargo run -p comms-node -- path/to/config.json          # or configure with COMMS_* env vars (see node.rs Config::from_env)

cd clients/app && npm ci
npx tsc                                                 # typecheck (noEmit)
npm test                                                # node --test test/
node --test --test-name-pattern=JCS test/               # one test
npm start                                               # local web app on 127.0.0.1:4848

# Cross-implementation check (CI runs this): Rust writes vectors, TS opens them and writes its own, Rust opens those.
cargo run -q -p comms-proto --example interop -- gen vectors/interop.json
(cd clients/app && npm test)
cargo run -q -p comms-proto --example interop -- check vectors/from-ts.json

./deploy/demo/run.sh                                    # full end-to-end demo in Docker; exits non-zero on failure
```

Any change to wire formats, canonicalization or crypto composition must keep the interop check passing. Change `comms-proto` and `proto.ts` together.

## Architecture notes (things that span files)

- **Principals** are `human` or `agent`, addressed `local@domain`. Kind comes from the signed profile, never from the address. Message type (h2h/h2a/a2h/a2a) is derived from sender and recipient kinds and never transmitted; only a human recipient triggers a client notification (`api.rs::accept`).
- **Keys:** the identity key signs the profile, which lists devices. Each device has a signing key and rotating X-Wing prekeys (renewed when less than 3 days remain, lifetime 7 days, private keys deleted 14 days after expiry). Secrets are stored as seeds: 64 bytes for signatures (ML-DSA-65 seed ‖ Ed25519 seed), 32 for X-Wing. Both implementations derive identical public keys from the same seed, which the interop vectors check.
- **Humans' private keys exist only in the client** (`COMMS_HOME/state.json`). Agents' keys live on the node (`data/agents/<name>/secrets.json`). Agents on the same node still go through full seal → `outbox` → `accept` → open; there is no plaintext shortcut.
- **Accounts vs node agents:** node accounts (password login) hold keys in a client and may be `human` or `agent` (a service account operated from a client such as `team-mirae/comms-client`; its kind is set by its first profile and must name an `operator`). Agents in node config run inside the node (`agent.rs`). `accept` routes by that distinction, not by kind.
- **Client↔node auth is classical on purpose** (username + password → bearer session, argon2id, no password rules). It is not part of the E2E security story.
- **Receiving-node checks** follow SPEC §8.1 step by step in `api.rs::accept`. The same function handles same-node delivery from `outbox.rs`.
- **Profile resolution** (`node.rs::resolve_signed`) does discovery, signature check and TOFU pinning (`data/pins.json`). Clients re-verify and pin independently (`client.ts::resolve`).
- **Agent behavior** is in `agent.rs::relay`: deterministic and loop-free (never answers a reply). It is the extension point for real (LLM) agents.

## Conventions

- Crypto is fixed for `comms/0`, with no negotiation. Changing a primitive means bumping the version.
- Every signature uses a distinct `ctx` string (SPEC §6.4, `types::ctx`, `CTX` in `proto.ts`).
- Signed and hashed JSON is RFC 8785 (JCS) canonicalized; signed objects keep their body as raw JSON so unknown fields stay covered. Binary values are base64url without padding; timestamps are integer Unix ms; `ts` must equal the UUIDv7's embedded timestamp.
- When behavior and spec disagree, fix one of them in the same change.
