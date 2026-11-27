# comms local client

> **proof of concept. not hardened.** end-to-end post-quantum encryption protects your messages on the network and on servers. it does **not** protect against malware on your computer: anything that can read this app's memory or files can read your messages and steal your keys. keys and history are stored unencrypted in `COMMS_HOME`.

A local web app and a CLI for a human talking to their comms node. Your private keys are generated here and never leave this machine. Login to the node is a plain username + password (empty is allowed).

Requires Node 26+ (runs TypeScript directly; no build step).

```sh
npm ci
npm start                          # web app on http://127.0.0.1:4848
node src/cli.ts login me@comms.example.com [--node https://...] [--password ...] [--register]
node src/cli.ts send friend@their.example "hello" --attach ./photo.jpg
node src/cli.ts watch --save ./downloads
node src/cli.ts --help
```

| env | default | |
|---|---|---|
| `COMMS_HOME` | `~/.comms` | keys, session, pins, message history (shared by app and CLI) |
| `COMMS_APP_PORT` | `4848` | web app port (binds 127.0.0.1 only) |
| `COMMS_PASSWORD` | | CLI login password, instead of the prompt |

`--node` defaults to `https://<domain of your address>`.
