//! Hashes, encodings and signature checks (FORMAT.md 3.4 to 3.6).

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use p256::ecdsa::signature::Verifier;
use sha2::{Digest, Sha256};

pub fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Lowercase hex of exactly 32 bytes (hex32).
pub fn unhex32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 || !s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

pub fn b64u(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}

pub fn unb64u(s: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s).ok()
}

/// DER SubjectPublicKeyInfo prefix for an uncompressed P-256 point (id-ecPublicKey, prime256v1).
const SPKI_P256: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86,
    0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// DER SPKI prefix for ML-DSA-65 (OID 2.16.840.1.101.3.4.3.18), before the 1,952-byte key.
const SPKI_ML_DSA_65: [u8; 22] = [
    0x30, 0x82, 0x07, 0xb2, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
    0x03, 0x82, 0x07, 0xa1, 0x00,
];

/// A signature by a key of `alg` (FORMAT.md 3.6): ECDSA-P256 (DER) or ML-DSA-65 (FIPS 204 pure
/// mode, empty context, the 3,309-byte encoding). Any other alg never checks.
pub fn spki_verify(alg: &str, spki_b64u: &str, msg: &[u8], sig: &[u8]) -> bool {
    use ml_dsa::{EncodedVerifyingKey as Ek, MlDsa65, Signature, VerifyingKey};
    match (alg, unb64u(spki_b64u)) {
        ("ECDSA-P256", _) => p256_spki_verify(spki_b64u, msg, sig),
        ("ML-DSA-65", Some(d)) if d.len() == 22 + 1952 && d[..22] == SPKI_ML_DSA_65 => {
            match (Ek::<MlDsa65>::try_from(&d[22..]), Signature::<MlDsa65>::try_from(sig)) {
                (Ok(pk), Ok(s)) => VerifyingKey::<MlDsa65>::decode(&pk).verify_with_context(msg, &[], &s),
                _ => false,
            }
        }
        _ => false,
    }
}

/// ECDSA-P256 over SHA-256, DER signature (strict), high or low S accepted.
pub fn p256_spki_verify(spki_b64u: &str, msg: &[u8], sig_der: &[u8]) -> bool {
    let Some(spki) = unb64u(spki_b64u) else {
        return false;
    };
    if spki.len() != 91 || spki[..26] != SPKI_P256 {
        return false;
    }
    p256_point_verify(&spki[26..], msg, sig_der)
}

fn p256_point_verify(sec1: &[u8], msg: &[u8], sig_der: &[u8]) -> bool {
    let Ok(vk) = p256::ecdsa::VerifyingKey::from_sec1_bytes(sec1) else {
        return false;
    };
    let Ok(sig) = p256::ecdsa::Signature::from_der(sig_der) else {
        return false;
    };
    // KMS does not normalize S; verify the low-S form, which checks the same (r, s) pair.
    let sig = sig.normalize_s();
    vk.verify(msg, &sig).is_ok()
}

/// A passkey public key from its COSE_Key bytes (RFC 9052): ES256 (-7), EdDSA (-8) or
/// RS256 (-257; FORMAT.md 3.6: modulus 2048 to 4096 bits, e = 65537 only).
pub enum Cose {
    Es256(Vec<u8>),
    Ed25519([u8; 32]),
    Rs256(Vec<u8>),
}

pub fn cose_key(b: &[u8]) -> Option<Cose> {
    let mut r = Cbor { b, i: 0 };
    let n = r.head(5)?;
    let (mut ints, mut bytes) = ([None; 3], [None; 3]); // labels 1, 3, -1 / -1, -2, -3
    for _ in 0..n {
        let k = r.int()?;
        let at = r.i;
        let major = r.raw_head()?.0;
        r.i = at;
        match (k, major) {
            (1 | 3 | -1, 0 | 1) => ints[[1, 3, -1].iter().position(|x| *x == k)?] = Some(r.int()?),
            (-3..=-1, 2) => bytes[usize::try_from(-1 - k).ok()?] = Some(r.bytes()?),
            (1 | 3 | -3..=-1, _) => return None,
            _ => r.skip()?,
        }
    }
    if r.i != b.len() {
        return None;
    }
    match (ints[0]?, ints[1]?, ints[2], bytes) {
        (2, -7, Some(1), [None, Some(x), Some(y)]) if x.len() == 32 && y.len() == 32 => {
            Some(Cose::Es256([&[4u8][..], x, y].concat()))
        }
        (1, -8, Some(6), [None, Some(x), _]) => Some(Cose::Ed25519(x.try_into().ok()?)),
        (3, -257, None, [Some(n), Some(&[1, 0, 1]), None]) => {
            let bits = n.len() * 8 - n.first()?.leading_zeros() as usize;
            (n[0] != 0 && (2048..=4096).contains(&bits)).then(|| Cose::Rs256(n.to_vec()))
        }
        _ => None,
    }
}

impl Cose {
    pub fn alg(&self) -> i64 {
        match self {
            Cose::Es256(_) => -7,
            Cose::Ed25519(_) => -8,
            Cose::Rs256(_) => -257,
        }
    }

    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> bool {
        match self {
            Cose::Es256(point) => p256_point_verify(point, msg, sig),
            Cose::Ed25519(pk) => {
                let (Ok(vk), Ok(s)) =
                    (ed25519_dalek::VerifyingKey::from_bytes(pk), <[u8; 64]>::try_from(sig))
                else {
                    return false;
                };
                vk.verify_strict(msg, &ed25519_dalek::Signature::from_bytes(&s)).is_ok()
            }
            Cose::Rs256(n) => rs256_verify(n, msg, sig),
        }
    }
}

/// RSASSA-PKCS1-v1_5 with SHA-256, e = 65537 (FORMAT.md 3.4, 3.6). Construct-and-compare:
/// build the expected encoding of SHA-256(msg) and compare it with sig^e mod n. The
/// signature must be exactly the modulus length; nothing in the decoded block is parsed.
/// Public data only, so variable time is fine.
pub fn rs256_verify(n: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    use crypto_bigint::modular::{BoxedMontyForm, BoxedMontyParams};
    use crypto_bigint::{BoxedUint, Odd};
    const DIGEST_INFO: [u8; 19] = [48, 49, 48, 13, 6, 9, 96, 134, 72, 1, 101, 3, 4, 2, 1, 5, 0, 4, 32];
    let k = n.len();
    if sig.len() != k || k < 256 {
        return false;
    }
    let mut em = vec![0x00, 0x01];
    em.resize(k - DIGEST_INFO.len() - 33, 0xff);
    em.push(0x00);
    em.extend_from_slice(&DIGEST_INFO);
    em.extend_from_slice(&sha256(&[msg]));
    let bits = u32::try_from(k * 8).unwrap_or(0).next_multiple_of(64);
    let (Ok(nn), Ok(s)) = (BoxedUint::from_be_slice(n, bits), BoxedUint::from_be_slice(sig, bits)) else {
        return false;
    };
    if s.cmp_vartime(&nn).is_ge() {
        return false;
    }
    let Some(odd) = Odd::new(nn).into_option() else {
        return false;
    };
    let e = BoxedUint::from_be_slice_vartime(&[1, 0, 1]);
    let m = BoxedMontyForm::new(s, &BoxedMontyParams::new(odd)).pow(&e).retrieve().to_be_bytes();
    m.len() >= k && m[m.len() - k..] == em[..]
}

/// Just enough CBOR for a COSE_Key: definite-length maps, integers, byte and text strings.
struct Cbor<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Cbor<'a> {
    /// Reads an item head; returns its argument when the major type is `want`.
    fn head(&mut self, want: u8) -> Option<u64> {
        let (m, a) = self.raw_head()?;
        (m == want).then_some(a)
    }
    fn raw_head(&mut self) -> Option<(u8, u64)> {
        let ib = *self.b.get(self.i)?;
        self.i += 1;
        let n = match ib & 0x1f {
            v @ 0..=23 => return Some((ib >> 5, v.into())),
            24 => 1,
            25 => 2,
            26 => 4,
            27 => 8,
            _ => return None,
        };
        let s = self.b.get(self.i..self.i + n)?;
        self.i += n;
        Some((ib >> 5, s.iter().fold(0u64, |a, x| (a << 8) | u64::from(*x))))
    }
    fn int(&mut self) -> Option<i64> {
        match self.raw_head()? {
            (0, a) => i64::try_from(a).ok(),
            (1, a) => Some(-1 - i64::try_from(a).ok()?),
            _ => None,
        }
    }
    fn bytes(&mut self) -> Option<&'a [u8]> {
        let n = usize::try_from(self.head(2)?).ok()?;
        let b: &'a [u8] = self.b;
        let s = b.get(self.i..self.i.checked_add(n)?)?;
        self.i += n;
        Some(s)
    }
    fn skip(&mut self) -> Option<()> {
        match self.raw_head()? {
            (0 | 1, _) => Some(()),
            (2 | 3, n) => {
                self.i = self.i.checked_add(usize::try_from(n).ok()?)?;
                (self.i <= self.b.len()).then_some(())
            }
            _ => None,
        }
    }
}
