//! Cross-implementation vectors.
//!   cargo run -p comms-proto --example interop -- gen vectors/interop.json
//!   cargo run -p comms-proto --example interop -- check vectors/from-ts.json
//! The TypeScript side lives in clients/cli/test/interop.test.ts.

use comms_proto::envelope::{open, seal, SenderDevice};
use comms_proto::{b64, crypto, jcs, Device, Envelope, Kind, Message, Prekey, ProfileBody};
use serde_json::{json, Value};

const A_DEV: [u8; 64] = [7; 64];
const B_KEM: [u8; 32] = [9; 32];

fn profiles() -> (ProfileBody, ProfileBody) {
    let dev = crypto::SigSecret { seed: A_DEV };
    let kem = crypto::KemSecret { seed: B_KEM };
    let mk = |addr: &str, kind, sk: Vec<u8>, kem_key: Vec<u8>| ProfileBody {
        v: 0,
        address: addr.into(),
        kind,
        operator: None,
        display_name: None,
        identity_key: sk.clone(),
        devices: vec![Device {
            device_id: vec![1; 16],
            signing_key: sk,
            prekeys: vec![Prekey { prekey_id: vec![2; 16], kem_key, not_after: 4_000_000_000_000 }],
        }],
        updated: 0,
        rotation: None,
    };
    let a = mk("a@x.test", Kind::Agent, dev.public(), kem.public());
    let b = mk("b@y.test", Kind::Human, dev.public(), kem.public());
    (a, b)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (a, b) = profiles();
    match args.get(1).map(String::as_str) {
        Some("gen") => {
            let dev = crypto::SigSecret { seed: A_DEV };
            let mut msg = Message::new("a@x.test", "b@y.test", "héllo \"from\" rust\n\u{1F600}");
            msg.in_reply_to = Some(msg.id.clone());
            let env = seal(&msg, &SenderDevice { device_id: &[1; 16], key: &dev }, &b, 0).unwrap();
            let (k, n) = crypto::kdf(b"ikm", "info", b"salt");
            let out = json!({
                "sig_seed": b64::enc(&A_DEV),
                "sig_public": b64::enc(&dev.public()),
                "sig": b64::enc(&dev.sign("comms/0 test", b"interop")),
                "kem_seed": b64::enc(&B_KEM),
                "kem_public": b64::enc(&crypto::KemSecret { seed: B_KEM }.public()),
                "kdf": { "k": b64::enc(&k), "n": b64::enc(&n) },
                "jcs": { "input": {"b": [1, "x\n\u{1}"], "a": {"€": true, "z": null}, "\u{e9}": 0},
                          "output": jcs::canonicalize(&json!({"b": [1, "x\n\u{1}"], "a": {"€": true, "z": null}, "\u{e9}": 0})).unwrap() },
                "sender": a,
                "recipient": b,
                "envelope": env,
                "message": msg,
            });
            std::fs::write(&args[2], serde_json::to_string_pretty(&out).unwrap()).unwrap();
            println!("wrote {}", args[2]);
        }
        Some("check") => {
            let v: Value = serde_json::from_str(&std::fs::read_to_string(&args[2]).unwrap()).unwrap();
            let env: Envelope = serde_json::from_value(v["envelope"].clone()).unwrap();
            let sender: ProfileBody = serde_json::from_value(v["sender"].clone()).unwrap();
            let kem = crypto::KemSecret { seed: B_KEM };
            let msg = open(&env, &sender, &[1; 16], |_| Some(kem.clone())).expect("open TS envelope");
            assert_eq!(serde_json::to_value(&msg).unwrap(), v["message"]);
            println!("ok: opened TS envelope: {:?}", msg.content);
        }
        _ => eprintln!("usage: interop gen|check <file>"),
    }
}
