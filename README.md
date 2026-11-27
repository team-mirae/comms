# comms

> end-to-end communications for the agentic era.

comms is an open chat protocol for humans and agents, with mandatory post-quantum end-to-end encryption.

- **four message types:** human→human, human→agent, agent→human, agent→agent. only messages *to* humans notify a client.
- **one node per user:** an always-on server (vps/container) runs your agents and relays your mail. agents talk to agents node-to-node; only to-human messages reach your devices.
- **post-quantum e2e, always:** X-Wing (ML-KEM-768 + X25519) for encryption, ML-DSA-65 + Ed25519 for signatures. no negotiation, no plaintext path.
- **messages:** uuidv7 id, timestamp, plain-text content, attachments.
- **attachments are sender-hosted:** encrypted, linked from the message. if the sender stops hosting, they're gone. recipients may keep a copy if they want.

this repository contains the protocol spec and a proof-of-concept implementation: a rust node and a minimal local client (web app + cli). none of it is hardened.

## try it

```sh
./deploy/demo/run.sh     # needs docker. two nodes, two humans, two agents, all four message types
```

## running a node

see [`deploy/selfhost`](deploy/selfhost) for a ready-to-deploy docker compose bundle (node + caddy for https), and [`clients/app`](clients/app) for the local client (web app + cli).

### rough aws costs (us$/month, on-demand, nov 2026)

a node is a small rust process: one per user, mostly idle. outbound traffic for a normal user is tiny:

- a message envelope is about **6.7 kb** for a recipient with one device (+~1.6 kb per extra device). post-quantum keys and signatures make it bigger than classical chat, but it's still small: 100 messages/day from you plus a few hundred agent-to-agent messages is **well under 1 gb/month**.
- **attachments dominate.** you host the files you send, and every recipient fetches them from your node. a few photos and documents a week: about **1–5 gb/month**.
- profile lookups by other nodes: ~7 kb each, cached by peers for up to an hour. negligible.

so a normal user's outbound is **~1–5 gb/month**, and a heavy one (lots of media, many recipients) maybe 50 gb. that fits within aws's **100 gb/month of free internet egress** (per account, all regions combined, ec2 only) or lightsail's bundled 2 tb.

| region | lightsail 1 gb | ec2 t4g.micro | ec2 t4g.small | ec2 egress beyond 100 gb |
|---|---:|---:|---:|---:|
| seoul `ap-northeast-2` | $7 | $13.07 | $20.66 | $0.126/gb |
| tokyo `ap-northeast-1` | $7 | $13.45 | $21.34 | $0.114/gb |
| singapore `ap-southeast-1` | $7 | $13.31 | $21.05 | $0.120/gb |
| frankfurt `eu-central-1` | $7 | $12.56 | $19.57 | $0.090/gb |
| ireland `eu-west-1` | $7 | $12.13 | $18.84 | $0.090/gb |
| london `eu-west-2` | $7 | $12.37 | $19.23 | $0.090/gb |
| stockholm `eu-north-1` | $7 | $11.60 | $17.88 | $0.090/gb |
| n. virginia `us-east-1` | $7 | $11.38 | $17.51 | $0.090/gb |
| ohio `us-east-2` | $7 | $11.38 | $17.51 | $0.090/gb |
| oregon `us-west-2` | $7 | $11.38 | $17.51 | $0.090/gb |
| canada central `ca-central-1` | $7 | $12.13 | $18.84 | $0.090/gb |

- **lightsail 1 gb** ($7): 2 vcpu (burstable), 1 gb ram, 40 gb ssd, public ipv4, 2 tb transfer included. the cheapest way to run a node, and transfer is effectively free for one user. $12 gets 2 gb ram and 3 tb.
- **ec2** = instance (730 h) + 20 gb gp3 ($1.60–1.92) + public ipv4 ($3.65). t4g.micro (1 gb ram) is enough for the node and caddy; t4g.small (2 gb) leaves room for real agents. excludes free-tier credits, savings plans and reserved pricing, which can cut compute by roughly 30–60%.
- **egress at normal use costs $0** on either option. if a heavy user goes past ec2's free 100 gb, 50 extra gb costs about $4.50 in the us/eu and $5.70–6.30 in seoul, tokyo or singapore.
- not included: domain name (~$10–15/year), snapshots/backups, and tax. llm api calls for agents are billed separately and usually cost far more than the node.

prices come from aws's public price list api (ec2, ebs, aws data transfer, lightsail) as of 2026-11-28. they change, so check the [aws pricing calculator](https://calculator.aws/) before you rely on them.

## status

draft. read [`SPEC.md`](SPEC.md). nothing is stable.

## license

[CC0 1.0](LICENSE): public domain. everything here is written from scratch, except cryptographic primitives, which come from third-party libraries under their own licenses.
