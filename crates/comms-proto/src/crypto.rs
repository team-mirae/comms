//! Fixed primitives for comms/0 (SPEC §6). Everything below wraps third-party crypto crates;
//! the composition (hybrid signature encoding, context strings, KDF layout) is ours.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::ChaCha20Poly1305;
use ed25519_dalek::ed25519::signature::{Signer, Verifier};
use hkdf::Hkdf;
use ml_dsa::{MlDsa65, Signature as MlDsaSig, SigningKey as MlDsaSk, VerifyingKey as MlDsaVk};
use sha2::{Digest, Sha256};
use x_wing::{Decapsulate, Decapsulator, KeyExport};

use crate::Error;

pub const MLDSA65_PK: usize = 1952;
pub const MLDSA65_SIG: usize = 3309;
pub const SIG_PK_LEN: usize = MLDSA65_PK + 32;
pub const SIG_LEN: usize = MLDSA65_SIG + 64;
pub const KEM_PK_LEN: usize = x_wing::ENCAPSULATION_KEY_SIZE;
pub const KEM_CT_LEN: usize = x_wing::CIPHERTEXT_SIZE;

pub fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("OS CSPRNG unavailable");
    b
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

// ---------- hybrid signature: ML-DSA-65 + Ed25519 (§6.2) ----------

/// Secret signing key: two 32-byte seeds (ML-DSA-65 KeyGen_internal seed ‖ Ed25519 seed).
#[derive(Clone)]
pub struct SigSecret {
    pub seed: [u8; 64],
}

impl SigSecret {
    pub fn generate() -> Self {
        Self { seed: random() }
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        Ok(Self { seed: b.try_into().map_err(|_| Error::Crypto("bad signing secret length"))? })
    }

    fn parts(&self) -> (MlDsaSk<MlDsa65>, ed25519_dalek::SigningKey) {
        let mut m = [0u8; 32];
        let mut e = [0u8; 32];
        m.copy_from_slice(&self.seed[..32]);
        e.copy_from_slice(&self.seed[32..]);
        (MlDsaSk::<MlDsa65>::from_seed(&m.into()), ed25519_dalek::SigningKey::from_bytes(&e))
    }

    pub fn public(&self) -> Vec<u8> {
        let (m, e) = self.parts();
        let mut out = m.expanded_key().verifying_key().encode().to_vec();
        out.extend_from_slice(e.verifying_key().as_bytes());
        out
    }

    pub fn sign(&self, ctx: &str, msg: &[u8]) -> Vec<u8> {
        let (m, e) = self.parts();
        let mp = domain(ctx, msg);
        let s1 = m.expanded_key().sign_deterministic(&mp, ctx.as_bytes()).expect("ctx < 256 bytes");
        let s2 = e.sign(&mp);
        let mut out = s1.encode().to_vec();
        out.extend_from_slice(&s2.to_bytes());
        out
    }
}

fn domain(ctx: &str, msg: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(ctx.len() + 1 + msg.len());
    v.extend_from_slice(ctx.as_bytes());
    v.push(0);
    v.extend_from_slice(msg);
    v
}

/// Both component signatures must verify.
pub fn verify(public: &[u8], ctx: &str, msg: &[u8], sig: &[u8]) -> Result<(), Error> {
    let bad = Error::BadSignature;
    if public.len() != SIG_PK_LEN || sig.len() != SIG_LEN {
        return Err(bad);
    }
    let mp = domain(ctx, msg);
    let vk_m = MlDsaVk::<MlDsa65>::decode(
        &public[..MLDSA65_PK].try_into().map_err(|_| Error::BadSignature)?,
    );
    let sig_m = MlDsaSig::<MlDsa65>::try_from(&sig[..MLDSA65_SIG]).map_err(|_| Error::BadSignature)?;
    if !vk_m.verify_with_context(&mp, ctx.as_bytes(), &sig_m) {
        return Err(bad);
    }
    let vk_e = ed25519_dalek::VerifyingKey::from_bytes(public[MLDSA65_PK..].try_into().unwrap())
        .map_err(|_| Error::BadSignature)?;
    let sig_e = ed25519_dalek::Signature::from_bytes(sig[MLDSA65_SIG..].try_into().unwrap());
    vk_e.verify(&mp, &sig_e).map_err(|_| Error::BadSignature)?;
    Ok(())
}

// ---------- KEM: X-Wing (§6.1) ----------

#[derive(Clone)]
pub struct KemSecret {
    pub seed: [u8; 32],
}

impl KemSecret {
    pub fn generate() -> Self {
        Self { seed: random() }
    }

    pub fn from_bytes(b: &[u8]) -> Result<Self, Error> {
        Ok(Self { seed: b.try_into().map_err(|_| Error::Crypto("bad KEM secret length"))? })
    }

    fn key(&self) -> x_wing::DecapsulationKey {
        x_wing::DecapsulationKey::from(self.seed)
    }

    pub fn public(&self) -> Vec<u8> {
        self.key().encapsulation_key().to_bytes().to_vec()
    }

    pub fn decapsulate(&self, ct: &[u8]) -> Result<[u8; 32], Error> {
        let ct = x_wing::Ciphertext::try_from(ct).map_err(|_| Error::Crypto("bad KEM ciphertext"))?;
        Ok(self.key().decapsulate(&ct).into())
    }
}

/// Returns (ciphertext, shared secret).
pub fn encapsulate(public: &[u8]) -> Result<(Vec<u8>, [u8; 32]), Error> {
    let ek = x_wing::EncapsulationKey::try_from(public).map_err(|_| Error::Crypto("bad KEM public key"))?;
    let rnd: [u8; 64] = random();
    let (ct, ss) = ek.encapsulate_deterministic(&rnd.into());
    Ok((ct.to_vec(), ss.into()))
}

// ---------- KDF + AEAD (§6.3) ----------

pub fn kdf(ikm: &[u8], info: &str, salt: &[u8]) -> ([u8; 32], [u8; 12]) {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    let mut okm = [0u8; 44];
    hk.expand(info.as_bytes(), &mut okm).expect("44 bytes is a valid HKDF length");
    let mut k = [0u8; 32];
    let mut n = [0u8; 12];
    k.copy_from_slice(&okm[..32]);
    n.copy_from_slice(&okm[32..]);
    (k, n)
}

pub fn aead_seal(key: &[u8; 32], nonce: &[u8; 12], pt: &[u8], aad: &[u8]) -> Vec<u8> {
    let c = ChaCha20Poly1305::new(key.into());
    c.encrypt(nonce.into(), Payload { msg: pt, aad }).expect("encryption cannot fail")
}

pub fn aead_open(key: &[u8; 32], nonce: &[u8; 12], ct: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
    let c = ChaCha20Poly1305::new(key.into());
    c.decrypt(nonce.into(), Payload { msg: ct, aad }).map_err(|_| Error::Crypto("AEAD open failed"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sig_roundtrip() {
        let s = SigSecret::generate();
        let pk = s.public();
        assert_eq!(pk.len(), SIG_PK_LEN);
        let sig = s.sign("comms/0 test", b"hello");
        assert_eq!(sig.len(), SIG_LEN);
        verify(&pk, "comms/0 test", b"hello", &sig).unwrap();
        assert!(verify(&pk, "comms/0 other", b"hello", &sig).is_err());
        assert!(verify(&pk, "comms/0 test", b"hellO", &sig).is_err());
    }

    #[test]
    fn kem_roundtrip() {
        let k = KemSecret::generate();
        let pk = k.public();
        assert_eq!(pk.len(), KEM_PK_LEN);
        let (ct, ss) = encapsulate(&pk).unwrap();
        assert_eq!(ct.len(), KEM_CT_LEN);
        assert_eq!(k.decapsulate(&ct).unwrap(), ss);
    }
}
