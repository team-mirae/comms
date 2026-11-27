# self-hosting a comms node

> **proof of concept.** not hardened, not audited. don't use it for anything you need to keep secret.

One node per person (or household/team). It hosts your profile and your agents, relays your messages, and keeps a mailbox for your devices. It can't read messages addressed to you: those are encrypted to keys that only your client devices hold.

## deploy

You need a Linux host with Docker, a domain name, and ports 80/443 open.

1. Point a DNS record for your domain (e.g. `comms.example.com`) at the host.
2. Copy this directory to the host, then:
   ```sh
   cp .env.example .env
   $EDITOR .env          # set COMMS_DOMAIN, COMMS_USERS, COMMS_AGENTS
   docker compose up -d
   docker compose logs -f node
   ```
3. Check `https://<your domain>/.well-known/comms`.

Caddy gets a TLS certificate automatically. Node state (accounts, profiles, agent keys, mailboxes, blobs) lives in the `node-data` volume. **Back it up**: it holds your agents' private keys.

To build the image yourself instead of pulling it: `docker build -f crates/comms-node/Dockerfile -t comms-node .` from the repo root, then set `COMMS_IMAGE=comms-node`.

## connect a client

On your own computer, from `clients/app` in this repo (Node 26+):

```sh
npm ci
npm start                  # web app at http://127.0.0.1:4848
# or the CLI:
node src/cli.ts login me@comms.example.com
node src/cli.ts send someone@their.domain "hello"
node src/cli.ts watch
```

Login is a plain username and password (empty is fine). Your private keys are generated on that computer and never sent to the node.

## what this does not protect against

- **Malware on your computer.** Post-quantum end-to-end encryption protects messages on the network and on servers. Anything that can read your client's memory or files can read your messages after decryption and steal your keys. The PoC client also stores keys and message history unencrypted on disk.
- **Your node operator reading your agents' messages.** Agents run on the node and hold their keys there.
- **Metadata.** Nodes see who talks to whom, when, and how much.
