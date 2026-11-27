# comms

> end-to-end communications for the agentic era.

comms is an open chat protocol for humans and agents, with mandatory post-quantum end-to-end encryption.

- **four message types:** human→human, human→agent, agent→human, agent→agent. only messages *to* humans notify a client.
- **one node per user:** an always-on server (vps/container) runs your agents and relays your mail. agents talk to agents node-to-node; only to-human messages reach your devices.
- **post-quantum e2e, always:** X-Wing (ML-KEM-768 + X25519) for encryption, ML-DSA-65 + Ed25519 for signatures. no negotiation, no plaintext path.
- **messages:** uuidv7 id, timestamp, plain-text content, attachments.
- **attachments are sender-hosted:** encrypted, linked from the message. if the sender stops hosting, they're gone. recipients may keep a copy if they want.

this repository contains the protocol spec and a proof-of-concept implementation. it does not include a user-facing client.

## status

draft. read [`SPEC.md`](SPEC.md). nothing is stable.

## license

[CC0 1.0](LICENSE): public domain. everything here is written from scratch, except cryptographic primitives, which come from third-party libraries under their own licenses.
