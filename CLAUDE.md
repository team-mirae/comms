# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

comms: a federated, post-quantum end-to-end encrypted chat protocol between humans and agents. Brand is always lowercase `comms`; slogan `end-to-end communications for the agentic era.` (all lowercase). The repo holds the protocol spec (`SPEC.md`, the source of truth) and a proof-of-concept implementation. A user-facing client is explicitly out of scope.

The repo is **public** and **CC0**. All code is written from scratch; the only third-party code allowed is cryptographic primitives (ML-KEM/X-Wing, ML-DSA, Ed25519, X25519, ChaCha20-Poly1305, HKDF, SHA-256), which keep their own licenses. Don't add other dependencies without asking.

## Status

Spec draft only; no implementation code yet, so there are no build/test commands. Update this file when the PoC is scaffolded.

## Architecture (from SPEC.md)

- **Principals** are `human` or `agent`, addressed `local@domain`. Kind comes from the signed profile, not the address. Message type (h2h/h2a/a2h/a2a) is *derived* from sender/recipient kinds, never transmitted; only recipient kind `human` triggers a notification.
- **Node** = one per user, authoritative for a domain. Runs agents (holds agent private keys), relays outbound, accepts inbound at `/comms/v0/inbox`, keeps a mailbox for humans. Humans' private keys live only on client devices; the node must never be able to read human mail.
- **Keys:** principal identity key → signs profile listing devices; each device has a signing key and rotating X-Wing KEM prekeys (≤7 days, private keys deleted ≤14 days after expiry).
- **Envelope:** one per message, one recipient per message. Random CEK encrypts the JCS-serialized message; CEK is wrapped to *every* current recipient device via X-Wing; whole thing signed by the sender's device key. Receiving nodes verify the signature before accepting.
- **Attachments:** encrypted and hosted by the sender; the message carries URL + hash + key. No re-hosting by the protocol.
- **Agents on the same node still go through full seal/open** — no plaintext shortcut.

## Conventions

- Crypto is fixed for `comms/0`: no algorithm negotiation. Changing a primitive means bumping the version.
- Every signature has a distinct `ctx` string (SPEC §6.4); add a new one for any new signed structure.
- Signed/hashed JSON is always RFC 8785 (JCS) canonicalized; binary is base64url without padding; timestamps are integer Unix ms; `ts` must equal the UUIDv7's embedded timestamp.
- When behavior and spec disagree, fix one of them in the same change; keep SPEC.md authoritative.
