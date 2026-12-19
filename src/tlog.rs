//! V5, optional: each anchored checkpoint is in a Witness-signed batch in the public
//! transparency log (FORMAT.md 20.145 a to d, j). Offline: the proofs travel in the anchors file.

use crate::check::is_time;
use crate::crypto::{p256_spki_verify, sha256, unb64u, unhex32};
use crate::json::{is_jcs, parse, J};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;

pub struct V5Fail {
    pub code: &'static str,
    pub anchor: Option<usize>,
    pub message: String,
}

type R<T> = Result<T, V5Fail>;

fn fail<T>(code: &'static str, anchor: Option<usize>, m: impl Into<String>) -> R<T> {
    Err(V5Fail { code, anchor, message: m.into() })
}

fn hmac(key: &[u8; 32], msg: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    k[..32].copy_from_slice(key);
    let pad = |x: u8| k.iter().map(|b| b ^ x).collect::<Vec<u8>>();
    sha256(&[&pad(0x5c), &sha256(&[&pad(0x36), msg])])
}

fn node(l: &[u8; 32], r: &[u8; 32]) -> [u8; 32] {
    sha256(&[&[1], l, r])
}

/// The length of RFC 9162 PATH(m, D[n]).
fn path_len(m: u64, n: u64) -> usize {
    if n <= 1 {
        return 0;
    }
    let k = n.next_power_of_two() / 2;
    1 + if m < k { path_len(m, k) } else { path_len(m - k, n - k) }
}

/// RFC 9162 2.1.3.2: does `proof` take `leaf` at `index` in a tree of `size` to `root`?
fn included(index: u64, size: u64, leaf: [u8; 32], proof: &[[u8; 32]], root: &[u8; 32]) -> bool {
    if index >= size {
        return false;
    }
    let (mut f, mut s, mut r) = (index, size - 1, leaf);
    for p in proof {
        if s == 0 {
            return false;
        }
        if f & 1 == 1 || f == s {
            r = node(p, &r);
            while f & 1 == 0 && f != 0 {
                f >>= 1;
                s >>= 1;
            }
        } else {
            r = node(&r, p);
        }
        f >>= 1;
        s >>= 1;
    }
    s == 0 && r == *root
}

fn hexes(v: Option<&[J]>) -> Option<Vec<[u8; 32]>> {
    v?.iter().map(|h| if let J::Str(s) = h { unhex32(s) } else { None }).collect()
}

fn has_exactly(v: &J, keys: &[&str]) -> bool {
    matches!(v, J::Obj(m) if m.len() == keys.len() && keys.iter().all(|k| v.get(k).is_some()))
}

/// The batch body (20.145 b): JCS, every field present and well formed. Returns hour,
/// size, root, wid and kid.
fn batch(text: &str) -> Option<(String, u64, [u8; 32], String, String)> {
    let b = parse(text).ok().filter(|_| is_jcs(text))?;
    let keys = ["v", "type", "env", "seq", "hour", "cut", "size", "root", "prev", "wid", "kid"];
    let hour = b.str("hour")?;
    let seq = b.uint("seq")?;
    let prev_ok = match b.get("prev")? {
        J::Null => seq == 1,
        J::Str(p) => seq > 1 && unhex32(p).is_some(),
        _ => false,
    };
    let ok = has_exactly(&b, &keys)
        && b.int("v") == Some(1)
        && b.str("type") == Some("trugrant-tlog-batch")
        && matches!(b.str("env")?, "prod" | "staging" | "lab")
        && seq >= 1
        && is_time(hour)
        && hour.ends_with(":00:00.000Z")
        && is_time(b.str("cut")?)
        && prev_ok;
    let size = b.uint("size").filter(|n| *n >= 1)?;
    ok.then(|| {
        Some((hour.to_string(), size, unhex32(b.str("root")?)?, b.str("wid")?.into(), b.str("kid")?.into()))
    })?
}

/// 20.145 d 1: the log's entry body names this digest, signature and key.
fn entry_names(body: &[u8], digest: &[u8; 32], sig: &[u8], spki: &[u8]) -> bool {
    let Some(v) = std::str::from_utf8(body).ok().and_then(|t| parse(t).ok()) else {
        return false;
    };
    let b64 = |x: Option<&J>| match x {
        Some(J::Str(s)) => STANDARD.decode(s).ok(),
        _ => None,
    };
    let Some(spec) = v.get("spec").and_then(|s| s.get("hashedRekordV002")) else { return false };
    let (Some(data), Some(sg)) = (spec.get("data"), spec.get("signature")) else {
        return false;
    };
    let Some(ver) = sg.get("verifier") else { return false };
    let Some(pk) = ver.get("publicKey") else { return false };
    has_exactly(&v, &["apiVersion", "kind", "spec"])
        && v.str("apiVersion") == Some("0.0.2")
        && v.str("kind") == Some("hashedrekord")
        && v.get("spec").is_some_and(|s| has_exactly(s, &["hashedRekordV002"]))
        && has_exactly(spec, &["data", "signature"])
        && has_exactly(data, &["algorithm", "digest"])
        && data.str("algorithm") == Some("SHA2_256")
        && has_exactly(sg, &["content", "verifier"])
        && has_exactly(ver, &["keyDetails", "publicKey"])
        && ver.str("keyDetails") == Some("PKIX_ECDSA_P256_SHA_256")
        && has_exactly(pk, &["rawBytes"])
        && b64(data.get("digest")).as_deref() == Some(&digest[..])
        && b64(sg.get("content")).as_deref() == Some(sig)
        && b64(pk.get("rawBytes")).as_deref() == Some(spki)
}

/// 20.145 d 2: the note's size and root, when one signature line checks with a pinned log key.
fn note(text: &str, logs: &[J]) -> Option<(u64, [u8; 32])> {
    let (head, sigs) = text.split_once("\n\n")?;
    let signed = format!("{head}\n");
    let mut l = head.split('\n');
    let origin = l.next().filter(|o| !o.is_empty())?;
    let size = l.next().filter(|s| !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()))?.parse().ok()?;
    let root: [u8; 32] = STANDARD.decode(l.next()?).ok()?.try_into().ok()?;
    for line in sigs.lines() {
        let Some((name, b)) = line.strip_prefix("\u{2014} ").and_then(|r| r.rsplit_once(' ')) else {
            continue;
        };
        let Some(raw) = STANDARD.decode(b).ok().filter(|r| r.len() > 4 && name == origin) else {
            continue;
        };
        let (id, sig) = raw.split_at(4);
        for k in logs.iter().filter(|k| k.str("origin") == Some(origin)) {
            let Some(der) = k.str("key").and_then(unb64u) else { continue };
            let ok = match k.str("alg") {
                Some("Ed25519") if der.len() == 44 && der[..12] == ED_SPKI => {
                    let pk: [u8; 32] = der[12..].try_into().ok()?;
                    let want = sha256(&[origin.as_bytes(), b"\n", &[1], &pk]);
                    let vk = ed25519_dalek::VerifyingKey::from_bytes(&pk).ok()?;
                    id == &want[..4]
                        && <[u8; 64]>::try_from(sig).is_ok_and(|s| {
                            vk.verify_strict(signed.as_bytes(), &ed25519_dalek::Signature::from_bytes(&s))
                                .is_ok()
                        })
                }
                Some("ECDSA-P256") => {
                    id == &sha256(&[&der])[..4] && p256_spki_verify(k.str("key")?, signed.as_bytes(), sig)
                }
                _ => false,
            };
            if ok {
                return Some((size, root));
            }
        }
    }
    None
}

const ED_SPKI: [u8; 12] = [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];

/// The export's genesis body and its checkpoints (hash, size). The export passed V1 to V4.
type Parts = (String, Vec<([u8; 32], u64)>);

fn export_parts(export: &[u8]) -> Option<Parts> {
    let (mut genesis, mut cps) = (None, vec![]);
    for line in std::str::from_utf8(export).ok()?.lines() {
        let v = parse(line).ok()?;
        match (v.str("rec"), v.str("body")) {
            (Some("key"), Some(b)) if v.int("seq") == Some(0) => genesis = Some(b.to_string()),
            (Some("checkpoint"), Some(b)) => {
                cps.push((sha256(&[b.as_bytes()]), parse(b).ok()?.uint("size")?))
            }
            _ => {}
        }
    }
    Some((genesis?, cps))
}

/// V5 (20.145 j). Ok: the number of anchors and the coverage note.
pub fn v5(export: &[u8], keys: &[u8], anchors: &[u8], require: bool) -> R<(u64, String)> {
    let bad = |m: &str| fail("tlog_bad_input", None, m.to_string());
    let pk = std::str::from_utf8(keys).ok().and_then(|t| parse(t).ok());
    let Some(t) = pk.as_ref().and_then(|p| p.get("tlog")) else {
        return bad("the public-keys file has no tlog object");
    };
    let (Some(pin), Some(bkeys), Some(logs)) =
        (t.str("genesis_body_hash").and_then(unhex32), t.arr("batch_keys"), t.arr("logs"))
    else {
        return bad("the public-keys tlog object");
    };
    let af = std::str::from_utf8(anchors).ok().and_then(|t| parse(t).ok());
    let Some(list) = af.as_ref().filter(|a| {
        a.str("format") == Some("trugrant-tlog-anchors") && a.int("v") == Some(1) && a.str("env").is_some()
    }) else {
        return bad("not a trugrant-tlog-anchors v1 file");
    };
    let Some(list) = list.arr("anchors") else { return bad("anchors is not a list") };
    let Some((genesis, cps)) = export_parts(export) else { return bad("the export has no genesis") };
    if sha256(&[genesis.as_bytes()]) != pin {
        return fail(
            "tlog_genesis_mismatch",
            None,
            "the export's genesis does not hash to genesis_body_hash",
        );
    }
    let salt = sha256(&[b"TG-TLOG-SALT-V1\0", genesis.as_bytes()]);
    let mut max: Option<u64> = None;
    for (i, a) in list.iter().enumerate() {
        let at = Some(i);
        let e = a.get("log_entry");
        let parts = (
            a.str("batch"),
            a.str("sig").and_then(unb64u),
            a.uint("leaf_index"),
            a.str("tag").and_then(unhex32),
            a.str("cp_hash").and_then(unhex32),
            hexes(a.arr("path")),
        );
        let entry = e.map(|e| {
            (e.uint("log_index"), e.str("body").and_then(unb64u), hexes(e.arr("proof")), e.str("checkpoint"))
        });
        let (
            (Some(text), Some(sig), Some(idx), Some(tag), Some(cph), Some(path)),
            Some((Some(li), Some(eb), Some(ep), Some(nt))),
        ) = (parts, entry)
        else {
            return fail("tlog_bad_input", at, format!("anchor {i}: a field is missing or malformed"));
        };
        let Some((hour, size, root, wid, kid)) = batch(text) else {
            return fail("tlog_bad_input", at, format!("anchor {i}: batch body"));
        };
        let mut msg = format!("TG-TLOG-TAG-V1\0{hour}").into_bytes();
        if hmac(&salt, &msg) != tag {
            return fail(
                "tlog_tag_mismatch",
                at,
                format!("anchor {i}: the tag is not this tenant's for {hour}"),
            );
        }
        let Some(cp) = cps.iter().find(|c| c.0 == cph) else {
            return fail(
                "tlog_not_in_export",
                at,
                format!("anchor {i}: cp_hash is no checkpoint in the export"),
            );
        };
        if idx >= size || path.len() != path_len(idx, size) {
            return fail("tlog_leaf_mismatch", at, format!("anchor {i}: leaf index or path length"));
        }
        let commit = sha256(&[b"TG-TLOG-LEAF-V1\0", &tag, &cph]);
        if !included(idx, size, sha256(&[&[0], &tag, &commit]), &path, &root) {
            return fail(
                "tlog_bad_batch_proof",
                at,
                format!("anchor {i}: the path does not reach the batch root"),
            );
        }
        msg = [b"TG-TLOG-BATCH-V1\n", text.as_bytes()].concat();
        let key = bkeys.iter().find(|k| {
            k.str("wid") == Some(wid.as_str())
                && k.str("kid") == Some(kid.as_str())
                && k.str("alg") == Some("ECDSA-P256")
        });
        let Some(spki) = key.and_then(|k| k.str("spki")).filter(|s| p256_spki_verify(s, &msg, &sig)) else {
            return fail("tlog_bad_batch_sig", at, format!("anchor {i}: batch signature ({wid}/{kid})"));
        };
        if !entry_names(&eb, &sha256(&[&msg]), &sig, &unb64u(spki).unwrap_or_default()) {
            return fail(
                "tlog_entry_mismatch",
                at,
                format!("anchor {i}: the log entry does not name this batch"),
            );
        }
        let Some((n, nroot)) = note(nt, logs) else {
            return fail(
                "tlog_bad_log_sig",
                at,
                format!("anchor {i}: no note signature checks with a pinned log key"),
            );
        };
        if !included(li, n, sha256(&[&[0], &eb]), &ep, &nroot) {
            return fail(
                "tlog_bad_log_proof",
                at,
                format!("anchor {i}: log index {li} does not reach the note's root"),
            );
        }
        max = Some(max.map_or(cp.1, |m| m.max(cp.1)));
    }
    if list.is_empty() && require {
        return fail("tlog_none", None, "no anchored checkpoint (--tlog-require)");
    }
    let note = match max {
        None => "V5: no anchored checkpoint".to_string(),
        Some(n) => match cps.iter().filter(|c| c.1 > n).count() {
            0 => "V5 covered every checkpoint".to_string(),
            m => format!("V5 covered through checkpoint size {n}; {m} later checkpoints not yet anchored"),
        },
    };
    Ok((list.len() as u64, note))
}
