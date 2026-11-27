//! Sealing and opening envelopes (SPEC §5).

use crate::types::{ctx, Envelope, Header, Message, ProfileBody, RecipientEntry};
use crate::{crypto, jcs, Error};

/// The sending device: its id and signing secret.
pub struct SenderDevice<'a> {
    pub device_id: &'a [u8],
    pub key: &'a crypto::SigSecret,
}

fn wrap_aad(id: &str, device_id: &[u8]) -> Vec<u8> {
    let mut v = id.as_bytes().to_vec();
    v.extend_from_slice(device_id);
    v
}

fn wrap_salt(kem_ct: &[u8], kem_pk: &[u8]) -> Vec<u8> {
    let mut v = kem_ct.to_vec();
    v.extend_from_slice(kem_pk);
    v
}

fn sig_input(header_hash: &[u8; 32], ciphertext: &[u8]) -> Vec<u8> {
    let mut v = header_hash.to_vec();
    v.extend_from_slice(&crypto::sha256(ciphertext));
    v
}

pub fn seal(msg: &Message, sender: &SenderDevice, recipient: &ProfileBody, now_ms: i64) -> Result<Envelope, Error> {
    msg.validate()?;
    if recipient.address != msg.to {
        return Err(Error::Format("recipient profile does not match msg.to".into()));
    }
    let pt = jcs::to_bytes(msg)?;
    let cek: [u8; 32] = crypto::random();

    let mut recipients = Vec::new();
    for d in &recipient.devices {
        let p = d
            .prekeys
            .iter()
            .filter(|p| p.not_after > now_ms)
            .max_by_key(|p| p.not_after)
            .ok_or(Error::NoPrekey)?;
        let (kem_ct, ss) = crypto::encapsulate(&p.kem_key)?;
        let (k, n) = crypto::kdf(&ss, ctx::WRAP, &wrap_salt(&kem_ct, &p.kem_key));
        let wrapped_key = crypto::aead_seal(&k, &n, &cek, &wrap_aad(&msg.id, &d.device_id));
        recipients.push(RecipientEntry { device_id: d.device_id.clone(), prekey_id: p.prekey_id.clone(), kem_ct, wrapped_key });
    }
    if recipients.is_empty() {
        return Err(Error::NoPrekey);
    }

    let header = Header {
        v: 0,
        id: msg.id.clone(),
        from: msg.from.clone(),
        from_device: sender.device_id.to_vec(),
        to: msg.to.clone(),
        ts: msg.ts,
        recipients,
    };
    let header = serde_json::to_value(&header).map_err(|e| Error::Format(e.to_string()))?;
    let ah = crypto::sha256(jcs::canonicalize(&header)?.as_bytes());
    let ciphertext = crypto::aead_seal(&cek, &[0u8; 12], &pt, &ah);
    let sig = sender.key.sign(ctx::ENVELOPE, &sig_input(&ah, &ciphertext));
    Ok(Envelope { header, ciphertext, sig })
}

/// SPEC §5.3 step 1 (what a receiving node does): verify the sender device's signature.
/// `sender` must already be verified and pinned.
pub fn verify(env: &Envelope, sender: &ProfileBody) -> Result<Header, Error> {
    let h = env.header()?;
    if h.v != 0 {
        return Err(Error::Format("unsupported envelope version".into()));
    }
    if h.from != sender.address {
        return Err(Error::Format("sender profile does not match header.from".into()));
    }
    let dev = sender.device(&h.from_device).ok_or(Error::UnknownDevice)?;
    let ah = crypto::sha256(jcs::canonicalize(&env.header)?.as_bytes());
    crypto::verify(&dev.signing_key, ctx::ENVELOPE, &sig_input(&ah, &env.ciphertext), &env.sig)?;
    Ok(h)
}

/// SPEC §5.3: verify, unwrap for `my_device_id`, decrypt and validate.
/// `prekey` looks up the private prekey by id; `None` means it was deleted.
pub fn open(
    env: &Envelope,
    sender: &ProfileBody,
    my_device_id: &[u8],
    prekey: impl Fn(&[u8]) -> Option<crypto::KemSecret>,
) -> Result<Message, Error> {
    let h = verify(env, sender)?;
    let r = h.recipients.iter().find(|r| r.device_id == my_device_id).ok_or(Error::NotForMe)?;
    let sk = prekey(&r.prekey_id).ok_or(Error::NoPrekey)?;
    let ss = sk.decapsulate(&r.kem_ct)?;
    let (k, n) = crypto::kdf(&ss, ctx::WRAP, &wrap_salt(&r.kem_ct, &sk.public()));
    let cek: [u8; 32] = crypto::aead_open(&k, &n, &r.wrapped_key, &wrap_aad(&h.id, my_device_id))?
        .try_into()
        .map_err(|_| Error::Crypto("bad CEK length"))?;
    let ah = crypto::sha256(jcs::canonicalize(&env.header)?.as_bytes());
    let pt = crypto::aead_open(&cek, &[0u8; 12], &env.ciphertext, &ah)?;
    let msg: Message = serde_json::from_slice(&pt).map_err(|e| Error::Format(e.to_string()))?;
    msg.validate()?;
    if msg.id != h.id || msg.from != h.from || msg.to != h.to || msg.ts != h.ts {
        return Err(Error::Format("header does not match message".into()));
    }
    Ok(msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Device, Kind, Prekey};

    fn principal(addr: &str, kind: Kind) -> (ProfileBody, crypto::SigSecret, crypto::KemSecret) {
        let id = crypto::SigSecret::generate();
        let dev = crypto::SigSecret::generate();
        let kem = crypto::KemSecret::generate();
        let body = ProfileBody {
            v: 0,
            address: addr.into(),
            kind,
            operator: None,
            display_name: None,
            identity_key: id.public(),
            devices: vec![Device {
                device_id: vec![1; 16],
                signing_key: dev.public(),
                prekeys: vec![Prekey { prekey_id: vec![2; 16], kem_key: kem.public(), not_after: i64::MAX / 2 }],
            }],
            updated: 0,
            rotation: None,
        };
        (body, dev, kem)
    }

    #[test]
    fn seal_open_roundtrip() {
        let (a, a_dev, _) = principal("a@x.test", Kind::Agent);
        let (b, _, b_kem) = principal("b@y.test", Kind::Human);
        let msg = Message::new("a@x.test", "b@y.test", "hi");
        let env = seal(&msg, &SenderDevice { device_id: &[1; 16], key: &a_dev }, &b, 0).unwrap();
        let wire = serde_json::to_string(&env).unwrap();
        let env: Envelope = serde_json::from_str(&wire).unwrap();
        let got = open(&env, &a, &[1; 16], |id| (id == [2; 16]).then(|| b_kem.clone())).unwrap();
        assert_eq!(got, msg);

        let mut bad = env.clone();
        bad.ciphertext[0] ^= 1;
        assert!(verify(&bad, &a).is_err());
    }
}
