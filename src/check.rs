//! The input pass and the four checks (FORMAT.md 11.2 and "Verification details").

use crate::crypto::{b64u, cose_key, hex, p256_spki_verify, sha256, unb64u, unhex32, Cose};
use crate::json::{is_jcs, parse, J};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_BODY: usize = 204_800;
const KEY_TYPES: [&str; 8] = [
    "genesis",
    "key.change",
    "passkey.add",
    "passkey.remove",
    "recovery.start",
    "recovery.verified",
    "recovery.cancel",
    "passkey.recover",
];
/// FORMAT.md 20.45: the shortest recovery wait, in seconds.
const MIN_WAIT_S: i64 = 86_400;
const ALG: &str = "ECDSA-P256";

#[derive(Debug)]
pub struct Fail {
    pub check: &'static str,
    pub seq: Option<u64>,
    pub line: Option<u64>,
    pub code: &'static str,
    pub message: String,
    pub public_keys: bool,
}

fn fail(check: &'static str, seq: u64, code: &'static str, m: impl Into<String>) -> Fail {
    Fail { check, seq: Some(seq), line: None, code, message: m.into(), public_keys: false }
}
fn bad(line: u64, code: &'static str, m: impl Into<String>) -> Fail {
    Fail { check: "input", seq: None, line: Some(line), code, message: m.into(), public_keys: false }
}
fn bad_keys(code: &'static str, m: impl Into<String>) -> Fail {
    Fail { check: "input", seq: None, line: None, code, message: m.into(), public_keys: true }
}

type R<T> = Result<T, Fail>;

#[derive(Debug, Default)]
pub struct Outcome {
    pub tenant: Option<String>,
    pub from: Option<u64>,
    pub to: Option<u64>,
    pub entries: u64,
    pub checkpoints: u64,
    pub approvals: u64,
    pub notes: Vec<String>,
}

struct Body {
    seq: u64,
    text: String,
    v: J,
    hash: [u8; 32],
}

struct Sig {
    wid: Option<String>,
    kid: String,
    sig: Vec<u8>,
}

struct Ckpt {
    line: u64,
    hash: [u8; 32],
    text: String,
    size: u64,
    head: [u8; 32],
    key_head: [u8; 32],
    key_count: u64,
    prev: Option<[u8; 32]>,
    sigs: Vec<Sig>,
    cosigs: Vec<Sig>,
}

enum Item {
    Entry(Body, [u8; 32]),
    Ckpt(Ckpt),
}

struct Export {
    tenant: String,
    from: u64,
    to: u64,
    prelude: Vec<Body>,
    before: Vec<Ckpt>,
    items: Vec<Item>,
}

fn body(line: u64, text: &str) -> R<J> {
    if text.len() > MAX_BODY {
        return Err(bad(line, "entry_too_large", format!("body is {} bytes", text.len())));
    }
    let v = parse(text).map_err(|e| bad(line, "bad_encoding", format!("body: {e}")))?;
    match v.get("v") {
        Some(J::Int(1)) if v.is_obj() => Ok(v),
        Some(_) if v.is_obj() => Err(bad(line, "unsupported_version", "body v is not 1")),
        _ => Err(bad(line, "bad_encoding", "body is not an object with v")),
    }
}

fn hex32_field(line: u64, v: &J, k: &str) -> R<[u8; 32]> {
    v.str(k).and_then(unhex32).ok_or_else(|| bad(line, "bad_encoding", format!("{k} is not hex32")))
}

fn uint_field(line: u64, v: &J, k: &str) -> R<u64> {
    v.uint(k).ok_or_else(|| bad(line, "bad_encoding", format!("{k} is not an integer")))
}

fn sigs(line: u64, rec: &J, k: &str, witness: bool) -> R<Vec<Sig>> {
    let list = rec.arr(k).ok_or_else(|| bad(line, "bad_encoding", format!("{k} is not a list")))?;
    let mut out = vec![];
    for s in list {
        if s.str("alg") != Some(ALG) {
            return Err(bad(line, "unknown_alg", format!("{k}: alg {:?}", s.get("alg"))));
        }
        let wid = s.str("wid").map(str::to_string);
        match (s.str("kid"), s.str("sig").and_then(unb64u)) {
            (Some(kid), Some(sig)) if wid.is_some() == witness => {
                out.push(Sig { wid, kid: kid.to_string(), sig })
            }
            _ => return Err(bad(line, "bad_encoding", format!("{k}: bad signature object"))),
        }
    }
    Ok(out)
}

pub fn is_time(s: &str) -> bool {
    let b = s.as_bytes();
    let n = |r: std::ops::Range<usize>| {
        b[r].iter().try_fold(0u32, |a, c| c.is_ascii_digit().then(|| a * 10 + u32::from(c - b'0')))
    };
    let seps = [(4, b'-'), (7, b'-'), (10, b'T'), (13, b':'), (16, b':'), (19, b'.'), (23, b'Z')];
    if b.len() != 24 || seps.iter().any(|(i, c)| b[*i] != *c) {
        return false;
    }
    let (Some(y), Some(mo), Some(d), Some(h), Some(mi), Some(se), Some(_)) =
        (n(0..4), n(5..7), n(8..10), n(11..13), n(14..16), n(17..19), n(20..23))
    else {
        return false;
    };
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let days = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    (1..=12).contains(&mo) && (1..=days[mo as usize - 1]).contains(&d) && h < 24 && mi < 60 && se < 60
}

#[cfg(test)]
#[test]
fn time_format_vector() {
    let t = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/vectors/encoding/time-format/times.json"
    ));
    let v = crate::json::parse(&t.unwrap()).unwrap();
    let all =
        |k: &str| v.arr(k).unwrap().iter().map(|x| if let J::Str(s) = x { s.clone() } else { String::new() });
    assert!(all("valid").all(|s| is_time(&s)));
    assert!(all("invalid").all(|s| !is_time(&s)));
    assert!(!is_time("2026-02-29T00:00:00.000Z"));
}

/// Input pass (exit 2): parse every line and check the layout.
fn read_export(data: &[u8], out: &mut Outcome) -> R<Export> {
    let text = std::str::from_utf8(data).map_err(|_| bad(1, "not_jsonl", "file is not UTF-8"))?;
    let mut lines: Vec<&str> = text.split('\n').collect();
    let last = lines.len() as u64;
    if lines.pop() != Some("") {
        return Err(bad(last, "not_jsonl", "file does not end with a newline"));
    }
    let mut recs = vec![];
    for (i, l) in lines.iter().enumerate() {
        let n = i as u64 + 1;
        match parse(l) {
            Ok(v) if v.is_obj() => recs.push((n, v)),
            _ => return Err(bad(n, "not_jsonl", "line is not a JSON object")),
        }
    }
    let last_line = recs.len() as u64;
    let Some((_, h)) = recs.first() else {
        return Err(bad(1, "missing_header", "empty file"));
    };
    if h.str("rec") != Some("header") {
        return Err(bad(1, "missing_header", "first line is not the header"));
    }
    if h.str("format") != Some("trugrant-export") || h.int("v") != Some(1) {
        return Err(bad(1, "unsupported_version", "header format or v"));
    }
    let tenant = h.str("tenant").ok_or_else(|| bad(1, "bad_encoding", "header tenant"))?;
    let from = uint_field(1, h, "from")?;
    let to = uint_field(1, h, "to")?;
    if !h.str("created").is_some_and(is_time) {
        return Err(bad(1, "bad_encoding", "header created is not a time"));
    }
    if to < from {
        return Err(bad(1, "bad_order", "header to is below from"));
    }
    out.tenant = Some(tenant.to_string());
    out.from = Some(from);
    out.to = Some(to);

    let mut ex =
        Export { tenant: tenant.to_string(), from, to, prelude: vec![], before: vec![], items: vec![] };
    let mut phase = 0; // 0 key prelude, 1 checkpoints before the entries, 2 entries
    for (n, r) in recs.iter().skip(1) {
        let n = *n;
        match r.str("rec").unwrap_or("") {
            "header" => return Err(bad(n, "bad_order", "second header")),
            "hash" => return Err(bad(n, "hash_rec_not_supported", "hash records are Full only")),
            "key" | "entry" => {
                let seq = uint_field(n, r, "seq")?;
                let t = r.str("body").ok_or_else(|| bad(n, "bad_encoding", "body is not a string"))?;
                let v = body(n, t)?;
                let b = Body { seq, text: t.to_string(), hash: sha256(&[t.as_bytes()]), v };
                if r.str("rec") == Some("key") {
                    if phase != 0 {
                        return Err(bad(n, "bad_order", "key record after the prelude"));
                    }
                    if seq > to || ex.prelude.last().is_some_and(|p| p.seq >= seq) {
                        return Err(bad(n, "bad_order", "key record seqs must rise and be <= to"));
                    }
                    if !KEY_TYPES.contains(&b.v.str("type").unwrap_or("")) {
                        return Err(bad(n, "bad_order", "key record is not a key entry type"));
                    }
                    ex.prelude.push(b);
                } else {
                    let eh = hex32_field(n, r, "entry_hash")?;
                    phase = 2;
                    ex.items.push(Item::Entry(b, eh));
                }
            }
            "checkpoint" => {
                let t = r.str("body").ok_or_else(|| bad(n, "bad_encoding", "body is not a string"))?;
                let (s, c) = (sigs(n, r, "sigs", false)?, sigs(n, r, "cosigs", true)?);
                let v = body(n, t)?;
                let prev = match v.get("prev") {
                    Some(J::Null) => None,
                    _ => Some(hex32_field(n, &v, "prev")?),
                };
                let c = Ckpt {
                    line: n,
                    hash: sha256(&[t.as_bytes()]),
                    text: t.to_string(),
                    size: uint_field(n, &v, "size")?,
                    head: hex32_field(n, &v, "head")?,
                    key_head: hex32_field(n, &v, "key_head")?,
                    key_count: uint_field(n, &v, "key_count")?,
                    prev,
                    sigs: s,
                    cosigs: c,
                };
                if phase == 2 {
                    ex.items.push(Item::Ckpt(c));
                } else {
                    phase = 1;
                    ex.before.push(c);
                }
            }
            other => return Err(bad(n, "unknown_rec", format!("rec {other:?}"))),
        }
    }

    // Layout.
    let nb = ex.before.len();
    if (from == 0 && nb != 0) || (from > 0 && !(1..=2).contains(&nb)) {
        let l = ex.before.first().map_or(2, |c| c.line);
        return Err(bad(l, "bad_order", "wrong number of checkpoints before the entries"));
    }
    if let Some(start) = ex.before.last() {
        if start.size != from {
            return Err(bad(start.line, "bad_order", "start checkpoint size is not from"));
        }
        if nb == 1 && start.prev.is_some() {
            return Err(bad(start.line, "bad_order", "the checkpoint before the start one is missing"));
        }
    }
    if !matches!(ex.items.last(), Some(Item::Ckpt(_))) {
        return Err(bad(last_line, "bad_order", "export must end with the end checkpoint"));
    }
    let pre: BTreeMap<u64, &Body> = ex.prelude.iter().map(|b| (b.seq, b)).collect();
    let mut matched = BTreeSet::new();
    for (i, it) in ex.items.iter().enumerate() {
        if let Item::Entry(b, _) = it {
            if KEY_TYPES.contains(&b.v.str("type").unwrap_or("")) {
                match pre.get(&b.seq) {
                    Some(p) if p.text == b.text => {
                        matched.insert(b.seq);
                    }
                    _ => {
                        let l = item_line(&ex, i);
                        return Err(bad(
                            l,
                            "bad_order",
                            "key entry missing from the prelude or different there",
                        ));
                    }
                }
            }
        }
    }
    for (i, p) in ex.prelude.iter().enumerate() {
        if p.seq >= from && !matched.contains(&p.seq) {
            return Err(bad(i as u64 + 2, "bad_order", "prelude record with no matching entry"));
        }
    }
    Ok(ex)
}

/// Line number of item i: header, prelude and before-checkpoints come first, one line each.
fn item_line(ex: &Export, i: usize) -> u64 {
    (1 + ex.prelude.len() + ex.before.len() + i + 1) as u64
}

/// Keys in force at bound b (FORMAT.md 7.4): added at seq < b and not retired at seq < b.
#[derive(Default)]
struct Keys {
    customer: Vec<(String, String)>,        // kid, spki
    witness: Vec<(String, String, String)>, // wid, kid, spki
    threshold: i64,
}

fn keys_at(prelude: &[Body], b: u64) -> Keys {
    let mut k = Keys::default();
    let add_c = |k: &mut Keys, list: Option<&[J]>| {
        for c in list.unwrap_or(&[]) {
            if let (Some(kid), Some(spki)) = (c.str("kid"), c.str("spki")) {
                k.customer.push((kid.into(), spki.into()));
            }
        }
    };
    let add_w = |k: &mut Keys, list: Option<&[J]>| {
        for c in list.unwrap_or(&[]) {
            if let (Some(wid), Some(kid), Some(spki)) = (c.str("wid"), c.str("kid"), c.str("spki")) {
                k.witness.push((wid.into(), kid.into(), spki.into()));
            }
        }
    };
    for e in prelude.iter().filter(|e| e.seq < b) {
        match e.v.str("type") {
            Some("genesis") => {
                add_c(&mut k, e.v.arr("customer_keys"));
                add_w(&mut k, e.v.arr("witnesses"));
                k.threshold = e.v.int("witness_threshold").unwrap_or(0);
            }
            Some("key.change") => {
                let Some(ch) = e.v.get("change") else {
                    continue;
                };
                let strs = |f: &str| -> Vec<String> {
                    ch.arr(f)
                        .unwrap_or(&[])
                        .iter()
                        .filter_map(|x| match x {
                            J::Str(s) => Some(s.clone()),
                            _ => None,
                        })
                        .collect()
                };
                let (rc, rw) = (strs("retire_customer_kids"), strs("retire_witness_kids"));
                k.customer.retain(|(kid, _)| !rc.contains(kid));
                k.witness.retain(|(_, kid, _)| !rw.contains(kid));
                add_c(&mut k, ch.arr("add_customer_keys"));
                add_w(&mut k, ch.arr("add_witnesses"));
                if let Some(t) = ch.int("witness_threshold") {
                    k.threshold = t;
                }
            }
            _ => {}
        }
    }
    k
}

/// Key chain (FORMAT.md 6.2) over prelude records with seq < size.
fn key_chain(prelude: &[Body], size: u64) -> ([u8; 32], u64) {
    let mut h = [0u8; 32];
    let mut n = 0;
    for e in prelude.iter().filter(|e| e.seq < size) {
        h = sha256(&[b"TG-KEY-V1\0", &e.seq.to_be_bytes(), &h, &e.hash]);
        n += 1;
    }
    (h, n)
}

fn v1(ex: &Export, out: &mut Outcome) -> R<()> {
    let check_keys = |c: &Ckpt| -> R<()> {
        let (kh, kc) = key_chain(&ex.prelude, c.size);
        let s = c.size.saturating_sub(1);
        if c.key_head != kh {
            return Err(fail(
                "V1",
                s,
                "key_head_mismatch",
                format!("key_head {} != {}", hex(&c.key_head), hex(&kh)),
            ));
        }
        if c.key_count != kc {
            return Err(fail("V1", s, "key_count_mismatch", format!("key_count {} != {kc}", c.key_count)));
        }
        Ok(())
    };
    for c in &ex.before {
        check_keys(c)?;
    }
    let mut head = ex.before.last().map_or([0u8; 32], |c| c.head);
    let mut next = ex.from;
    let mut last_size = ex.before.last().map_or(0, |c| c.size);
    for it in &ex.items {
        match it {
            Item::Entry(b, eh) => {
                if b.seq > ex.to {
                    return Err(fail(
                        "V1",
                        b.seq,
                        "extra_entry",
                        format!("seq {} is past to {}", b.seq, ex.to),
                    ));
                }
                if b.seq < next {
                    return Err(fail(
                        "V1",
                        b.seq,
                        "out_of_order",
                        format!("seq {} after {}", b.seq, next - 1),
                    ));
                }
                if b.seq > next {
                    return Err(fail("V1", next, "gap", format!("seq {next} is missing")));
                }
                let h = sha256(&[b"TG-ENTRY-V1\0", &b.seq.to_be_bytes(), &head, &b.hash]);
                if h != *eh {
                    return Err(fail(
                        "V1",
                        b.seq,
                        "hash_mismatch",
                        format!("entry_hash {} recomputes as {}", hex(eh), hex(&h)),
                    ));
                }
                head = h;
                next += 1;
                out.entries += 1;
            }
            Item::Ckpt(c) => {
                let s = c.size.saturating_sub(1);
                if c.size <= last_size {
                    return Err(fail(
                        "V1",
                        s,
                        "size_not_growing",
                        format!("size {} after {last_size}", c.size),
                    ));
                }
                if c.size != next {
                    return Err(fail(
                        "V1",
                        s,
                        "out_of_order",
                        format!("checkpoint size {} after seq {}", c.size, next as i64 - 1),
                    ));
                }
                if c.head != head {
                    return Err(fail(
                        "V1",
                        s,
                        "checkpoint_head_mismatch",
                        format!("head {} != chain {}", hex(&c.head), hex(&head)),
                    ));
                }
                check_keys(c)?;
                last_size = c.size;
            }
        }
    }
    if next <= ex.to {
        return Err(fail("V1", next, "gap", format!("entries stop before seq {next}")));
    }
    Ok(())
}

/// Checkpoints V2 and V3 check, in export order, with the bound for keys in force.
fn checked(ex: &Export) -> Vec<(&Ckpt, Option<&Ckpt>)> {
    let all: Vec<&Ckpt> = ex
        .before
        .iter()
        .chain(ex.items.iter().filter_map(|i| match i {
            Item::Ckpt(c) => Some(c),
            Item::Entry(..) => None,
        }))
        .collect();
    let skip = usize::from(ex.before.len() == 2);
    (skip..all.len()).map(|i| (all[i], i.checked_sub(1).map(|p| all[p]))).collect()
}

fn v2(ex: &Export, pk: &J, out: &mut Outcome) -> R<()> {
    if pk.str("tenant") != Some(ex.tenant.as_str()) {
        return Err(fail("V2", 0, "key_mismatch", "public-keys file is for another tenant"));
    }
    let file_c = pk.arr("customer_keys").unwrap_or(&[]);
    let file_w = pk.arr("witness_keys").unwrap_or(&[]);
    for e in &ex.prelude {
        let (cs, ws) = match e.v.str("type") {
            Some("genesis") => (e.v.arr("customer_keys"), e.v.arr("witnesses")),
            Some("key.change") => {
                let ch = e.v.get("change");
                (ch.and_then(|c| c.arr("add_customer_keys")), ch.and_then(|c| c.arr("add_witnesses")))
            }
            _ => continue,
        };
        let same = |a: &J, b: &J, f: &[&str]| f.iter().all(|k| a.str(k).is_some() && a.str(k) == b.str(k));
        for k in cs.unwrap_or(&[]) {
            if !file_c.iter().any(|f| same(k, f, &["kid", "alg", "spki"])) {
                return Err(fail(
                    "V2",
                    e.seq,
                    "key_mismatch",
                    format!("customer key {:?} differs from the public-keys file", k.str("kid")),
                ));
            }
        }
        for k in ws.unwrap_or(&[]) {
            if !file_w.iter().any(|f| same(k, f, &["wid", "kid", "alg", "spki"])) {
                return Err(fail(
                    "V2",
                    e.seq,
                    "key_mismatch",
                    format!("Witness key {:?} differs from the public-keys file", k.str("kid")),
                ));
            }
        }
    }
    for (c, p) in checked(ex) {
        let s = c.size.saturating_sub(1);
        if c.prev != p.map(|p| p.hash) {
            return Err(fail("V2", s, "prev_mismatch", "prev is not the hash of the checkpoint before"));
        }
        let keys = keys_at(&ex.prelude, p.map_or(1, |p| p.size));
        let msg = [b"TG-CHECKPOINT-V1\n".as_slice(), c.text.as_bytes()].concat();
        let mut good = BTreeSet::new();
        for g in &c.sigs {
            let Some((_, spki)) = keys.customer.iter().find(|(k, _)| *k == g.kid) else {
                return Err(fail("V2", s, "key_not_in_force", format!("kid {} is not in force", g.kid)));
            };
            if !p256_spki_verify(spki, &msg, &g.sig) {
                return Err(fail("V2", s, "bad_signature", format!("signature by {} does not check", g.kid)));
            }
            good.insert(g.kid.as_str());
        }
        if let Some((kid, _)) = keys.customer.iter().find(|(k, _)| !good.contains(k.as_str())) {
            return Err(fail("V2", s, "missing_signature", format!("no signature by {kid}")));
        }
        out.checkpoints += 1;
    }
    Ok(())
}

/// The V3 note (contract 19.1, 20.23): which checkpoints had no Witness in force.
#[derive(Default)]
struct NoWitness {
    first_in_force: Option<u64>,
    before: bool,
    after: bool,
}

impl NoWitness {
    fn none(&mut self) {
        if self.first_in_force.is_some() {
            self.after = true;
        } else {
            self.before = true;
        }
    }
    fn note(&self) -> Option<String> {
        match self.first_in_force {
            _ if !self.before && !self.after => None,
            Some(n) if !self.after => {
                Some(format!("V3 not applicable before checkpoint {n} (no Witness in force)"))
            }
            _ => Some("V3 not applicable: no Witness in force".to_string()),
        }
    }
}

fn v3(ex: &Export, out: &mut Outcome) -> R<()> {
    let mut nw = NoWitness::default();
    for (c, p) in checked(ex) {
        let s = c.size.saturating_sub(1);
        let keys = keys_at(&ex.prelude, p.map_or(1, |p| p.size));
        let msg = [b"TG-COSIGN-V1\n".as_slice(), c.text.as_bytes()].concat();
        let mut good = BTreeSet::new();
        for g in &c.cosigs {
            let wid = g.wid.as_deref().unwrap_or("");
            let ok = keys
                .witness
                .iter()
                .find(|(w, k, _)| w == wid && *k == g.kid)
                .is_some_and(|(_, _, spki)| p256_spki_verify(spki, &msg, &g.sig));
            if !ok {
                return Err(fail(
                    "V3",
                    s,
                    "bad_cosignature",
                    format!("cosignature by {wid}/{} does not check", g.kid),
                ));
            }
            good.insert((wid, g.kid.as_str()));
        }
        // Every cosignature present is checked first, threshold 0 included: one from a
        // Witness not in force is bad_cosignature (vector rules 5).
        if keys.threshold <= 0 {
            nw.none();
            continue;
        }
        nw.first_in_force.get_or_insert(c.size);
        let wids: BTreeSet<&str> = keys.witness.iter().map(|(w, _, _)| w.as_str()).collect();
        let full = wids
            .iter()
            .filter(|w| {
                keys.witness
                    .iter()
                    .filter(|(x, _, _)| x == *w)
                    .all(|(x, k, _)| good.contains(&(x.as_str(), k.as_str())))
            })
            .count();
        if (full as i64) < keys.threshold {
            return Err(fail(
                "V3",
                s,
                "below_threshold",
                format!("{full} of {} Witnesses cosigned", keys.threshold),
            ));
        }
    }
    out.notes.extend(nw.note());
    Ok(())
}

struct Cred {
    owner: String,
    key: Option<Cose>,
    removed: bool,
}

/// Milliseconds since 1970 of a FORMAT.md 3.3 time (already checked by is_time).
fn time_ms(t: &str) -> i64 {
    let n = |r: std::ops::Range<usize>| t.get(r).and_then(|x| x.parse::<i64>().ok()).unwrap_or(0);
    let (y, m, d) = (n(0..4), n(5..7), n(8..10));
    let y2 = if m <= 2 { y - 1 } else { y };
    let era = y2.div_euclid(400);
    let yoe = y2 - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    ((days * 24 + n(11..13)) * 60 + n(14..16)) * 60_000 + n(17..19) * 1000 + n(20..23)
}

/// An open recovery case (20.45 c).
struct Case<'a> {
    start: &'a J,
    verified: Option<(i64, String)>,
}

/// The Witness threshold in force for the checkpoint that covers seq (None: not covered).
fn threshold_covering(ex: &Export, seq: u64) -> Option<i64> {
    checked(ex)
        .into_iter()
        .find(|(c, _)| c.size > seq)
        .map(|(_, p)| keys_at(&ex.prelude, p.map_or(1, |p| p.size)).threshold)
}

fn strings(v: Option<&J>) -> Option<Vec<&str>> {
    v.and_then(|x| if let J::Arr(a) = x { Some(a) } else { None })
        .and_then(|a| a.iter().map(|x| if let J::Str(s) = x { Some(s.as_str()) } else { None }).collect())
}

/// 20.45 d, h: the staff approval on a recovery.verified, against the public-keys file.
fn staff_approval(v: &J, s: u64, staff: &[J]) -> R<()> {
    let staff_id = v.str("staff_id").unwrap_or("");
    let a = v.get("approval").unwrap_or(&J::Null);
    let cred = a.get("webauthn").and_then(|w| w.str("credential_id")).unwrap_or("");
    let Some(k) =
        staff.iter().find(|k| k.str("staff_id") == Some(staff_id) && k.str("credential_id") == Some(cred))
    else {
        return Err(fail("V4", s, "unknown_staff", format!("no staff key {staff_id}/{cred}")));
    };
    let st = parse(a.str("statement").unwrap_or("")).unwrap_or(J::Null);
    let names = st.int("v") == Some(1)
        && st.str("kind") == Some("recovery_verify")
        && st.str("decision") == Some("approve")
        && st.get("tenant").is_some()
        && st.get("tenant") == v.get("tenant")
        && st.str("person_id") == Some(staff_id)
        && st.str("case_id").is_some()
        && st.get("case_id") == v.get("case_id")
        && st.str("check_ref").is_some_and(|c| !c.is_empty())
        && st.get("check_ref") == v.get("check_ref");
    if !names {
        return Err(fail("V4", s, "bad_staff_approval", "statement does not name this case"));
    }
    let mut creds = BTreeMap::new();
    register(
        &mut creds,
        &J::Obj(vec![
            ("credential_id".into(), J::Str(cred.into())),
            ("person_id".into(), J::Str(staff_id.into())),
            ("public_key_cose".into(), k.get("public_key_cose").cloned().unwrap_or(J::Null)),
            ("alg".into(), k.get("alg").cloned().unwrap_or(J::Null)),
        ]),
    );
    let origins: Vec<&J> = k.arr("origins").unwrap_or(&[]).iter().collect();
    approval(a, s, k.str("rp_id").unwrap_or(""), &origins, &creds)
        .map_err(|e| fail("V4", s, "bad_staff_approval", format!("staff assertion: {}", e.message)))
        .map(|_flags| ())
}

/// 20.45 j: passkey.recover against its case, before its binding is checked.
fn recover_case(ex: &Export, v: &J, s: u64, cases: &BTreeMap<String, Case>) -> R<()> {
    let bad_case = |m: &str| Err(fail("V4", s, "recovery_bad_case", m.to_string()));
    let Some(c) = v.str("case_id").and_then(|id| cases.get(id)) else {
        return bad_case("passkey.recover names no open case");
    };
    let Some((vt, _)) = &c.verified else {
        return bad_case("the case was never verified");
    };
    let st = c.start;
    let same = ["person_id", "roles", "credential_id", "public_key_cose", "alg", "idp_proof_ref"]
        .iter()
        .all(|f| v.get(f) == st.get(f))
        && v.get("removed").is_some()
        && v.get("removed") == st.get("replaces");
    if !same {
        return bad_case("passkey.recover differs from its recovery.start");
    }
    if time_ms(v.str("time").unwrap_or("")) < vt + st.int("wait_s").unwrap_or(0) * 1000 {
        return Err(fail("V4", s, "recovery_too_early", "before the wait from recovery.verified ended"));
    }
    if threshold_covering(ex, s).is_some_and(|t| t <= 0) {
        return Err(fail(
            "V4",
            s,
            "recovery_not_witnessed",
            "no Witness in force for the covering checkpoint",
        ));
    }
    Ok(())
}

fn v4(ex: &Export, pk: &J, out: &mut Outcome) -> R<()> {
    let genesis = ex.prelude.first().filter(|g| g.v.str("type") == Some("genesis"));
    let wa = genesis.and_then(|g| g.v.get("webauthn"));
    let rp_id = wa.and_then(|w| w.str("rp_id")).unwrap_or("");
    let origins: Vec<&J> = wa.and_then(|w| w.arr("origins")).unwrap_or(&[]).iter().collect();
    let mut walk: Vec<&Body> = ex.prelude.iter().collect();
    for it in &ex.items {
        if let Item::Entry(b, _) = it {
            if b.v.str("type") == Some("approval") {
                walk.push(b);
            }
        }
    }
    walk.sort_by_key(|b| b.seq);
    let mut creds: BTreeMap<String, Cred> = BTreeMap::new();
    let owner = genesis.and_then(|g| g.v.get("first_admin")).and_then(|a| a.str("person_id")).unwrap_or("");
    let staff = pk.arr("staff_keys").unwrap_or(&[]);
    let mut cases: BTreeMap<String, Case> = BTreeMap::new();
    for b in walk {
        let v = &b.v;
        let s = b.seq;
        match v.str("type").unwrap_or("") {
            "genesis" => {
                if let Some(a) = v.get("first_admin") {
                    register(&mut creds, a);
                }
            }
            "passkey.add" => {
                binding(ex, b)?;
                register(&mut creds, v);
            }
            "passkey.remove" => {
                // 20.45 g: the admins' approvals are named (the count is the signer's check).
                if !strings(v.get("approved_by")).is_some_and(|r| !r.is_empty()) {
                    return Err(fail("V4", s, "removal_unapproved", "passkey.remove names no approvals"));
                }
                if let Some(c) = v.str("credential_id").and_then(|id| creds.get_mut(id)) {
                    c.removed = true;
                }
            }
            "recovery.start" => {
                let id = v.str("case_id").unwrap_or("");
                let fields = !id.is_empty()
                    && v.str("person_id").is_some()
                    && v.arr("roles").is_some()
                    && v.str("credential_id").is_some()
                    && v.str("public_key_cose").is_some()
                    && v.int("alg").is_some()
                    && v.arr("replaces").is_some()
                    && v.str("idp_proof_ref").is_some();
                if !fields
                    || v.str("person_id") != Some(owner)
                    || !cases.is_empty()
                    || v.int("wait_s").is_none_or(|w| w < MIN_WAIT_S)
                {
                    return Err(fail(
                        "V4",
                        s,
                        "recovery_bad_case",
                        "recovery.start: fields, owner, an open case or the wait",
                    ));
                }
                cases.insert(id.to_string(), Case { start: v, verified: None });
            }
            "recovery.verified" => {
                let id = v.str("case_id").unwrap_or("");
                let Some(c) = cases.get_mut(id).filter(|c| c.verified.is_none()) else {
                    return Err(fail(
                        "V4",
                        s,
                        "recovery_bad_case",
                        "recovery.verified names no open, unverified case",
                    ));
                };
                staff_approval(v, s, staff)?;
                c.verified =
                    Some((time_ms(v.str("time").unwrap_or("")), v.str("staff_id").unwrap_or("").to_string()));
            }
            "recovery.cancel" => {
                let refs = strings(v.get("approved_by"));
                let ok = match v.str("reason") {
                    Some("admin") => refs.is_some_and(|r| !r.is_empty()),
                    Some("owner" | "expired") => refs.is_some_and(|r| r.is_empty()),
                    _ => false,
                };
                if !ok || v.str("case_id").and_then(|id| cases.remove(id)).is_none() {
                    return Err(fail("V4", s, "recovery_bad_case", "recovery.cancel: case or reason"));
                }
            }
            "passkey.recover" => {
                recover_case(ex, v, s, &cases)?;
                binding(ex, b)?;
                for r in strings(v.get("removed")).unwrap_or_default() {
                    if let Some(c) = creds.get_mut(r) {
                        c.removed = true;
                    }
                }
                register(&mut creds, v);
                let id = v.str("case_id").unwrap_or("");
                let c = cases.remove(id).expect("checked above");
                out.notes.push(format!(
                    "Recoveries: person={} case={id} started={} verified_by={} completed={}",
                    c.start.str("person_id").unwrap_or(""),
                    c.start.str("time").unwrap_or(""),
                    c.verified.map(|x| x.1).unwrap_or_default(),
                    v.str("time").unwrap_or("")
                ));
            }
            "approval" => {
                let f = approval(v, s, rp_id, &origins, &creds)?;
                out.approvals += 1;
                // Contract 20.30: one report line per approval with its UV, BE and BS bits.
                let bit = |m: u8| u8::from(f & m != 0);
                out.notes.push(format!("V4 seq={s}: UV={} BE={} BS={}", bit(0x04), bit(0x08), bit(0x10)));
            }
            _ => {}
        }
    }
    Ok(())
}

fn register(creds: &mut BTreeMap<String, Cred>, v: &J) {
    if let (Some(id), Some(owner)) = (v.str("credential_id"), v.str("person_id")) {
        // The key counts only under the alg its entry states (FORMAT.md 3.6).
        let alg = match v.get("alg") {
            Some(J::Int(a)) => Some(*a),
            _ => None,
        };
        let key = v
            .str("public_key_cose")
            .and_then(unb64u)
            .and_then(|k| cose_key(&k))
            .filter(|k| Some(k.alg()) == alg);
        creds.insert(id.to_string(), Cred { owner: owner.to_string(), key, removed: false });
    }
}

/// FORMAT.md 4.6: the passkey binding on a passkey.add.
fn binding(ex: &Export, b: &Body) -> R<()> {
    let s = b.seq;
    let text = match b.v.get("binding") {
        Some(J::Str(t)) => t,
        None | Some(J::Null) => return Err(fail("V4", s, "binding_missing", "passkey.add has no binding")),
        Some(_) => return Err(fail("V4", s, "bad_binding", "binding is not a string")),
    };
    // 20.45 e: a passkey.recover carries kind passkey_recover and two more fields.
    let recover = b.v.str("type") == Some("passkey.recover");
    let kind = if recover { "passkey_recover" } else { "passkey_binding" };
    let bv = match parse(text) {
        Ok(v) if is_jcs(text) && v.str("kind") == Some(kind) => v,
        _ => return Err(fail("V4", s, "bad_binding", format!("binding is not JCS of kind {kind}"))),
    };
    let extra: &[&str] = if recover { &["case_id", "removed"] } else { &[] };
    for f in ["tenant", "person_id", "roles", "credential_id", "public_key_cose", "alg"].iter().chain(extra) {
        if bv.get(f).is_none() || bv.get(f) != b.v.get(f) {
            return Err(fail("V4", s, "binding_mismatch", format!("binding {f} differs from the entry")));
        }
    }
    let live_a = keys_at(&ex.prelude, s).customer;
    let last_change = ex.prelude.iter().rev().find(|e| e.seq < s && e.v.str("type") == Some("key.change"));
    let live_b = last_change.map(|e| keys_at(&ex.prelude, e.seq).customer);
    let msg = [b"TG-REGISTER-V1\n".as_slice(), text.as_bytes()].concat();
    let mut kids = BTreeSet::new();
    for g in b.v.arr("binding_sigs").unwrap_or(&[]) {
        let (kid, sig) = (g.str("kid").unwrap_or(""), g.str("sig").and_then(unb64u).unwrap_or_default());
        let spki = live_a.iter().chain(live_b.iter().flatten()).find(|(k, _)| k == kid).map(|(_, p)| p);
        if g.str("alg") != Some(ALG) || !spki.is_some_and(|p| p256_spki_verify(p, &msg, &sig)) {
            return Err(fail("V4", s, "bad_binding", format!("binding signature by {kid:?} does not check")));
        }
        kids.insert(kid.to_string());
    }
    let set = |l: &[(String, String)]| l.iter().map(|(k, _)| k.clone()).collect::<BTreeSet<_>>();
    if kids != set(&live_a) && live_b.as_ref().is_none_or(|l| kids != set(l)) {
        return Err(fail(
            "V4",
            s,
            "bad_binding",
            "binding signatures do not cover the keys live at this seq",
        ));
    }
    Ok(())
}

/// FORMAT.md 4.3, checks in the order a, b, d, c, e. Returns the authenticator data flags.
fn approval(v: &J, s: u64, rp_id: &str, origins: &[&J], creds: &BTreeMap<String, Cred>) -> R<u8> {
    let statement = v.str("statement").unwrap_or("");
    let wa = v.get("webauthn").unwrap_or(&J::Null);
    let field = |k: &str| wa.str(k).and_then(unb64u).unwrap_or_default();
    let (cdj, ad, sig) = (field("client_data_json"), field("authenticator_data"), field("signature"));
    // a
    let cd = std::str::from_utf8(&cdj).ok().and_then(|t| parse(t).ok()).unwrap_or(J::Null);
    if cd.str("type") != Some("webauthn.get") {
        return Err(fail("V4", s, "wrong_type", format!("client data type {:?}", cd.str("type"))));
    }
    let want = b64u(&sha256(&[statement.as_bytes()]));
    if cd.str("challenge") != Some(want.as_str()) {
        return Err(fail("V4", s, "challenge_mismatch", "challenge is not SHA-256 of the statement"));
    }
    if !cd.get("origin").is_some_and(|o| origins.contains(&o)) {
        return Err(fail(
            "V4",
            s,
            "wrong_origin",
            format!("origin {:?} is not in genesis", cd.str("origin")),
        ));
    }
    // b
    if ad.len() < 37 || ad[..32] != sha256(&[rp_id.as_bytes()]) {
        return Err(fail("V4", s, "wrong_rp", "authenticator data rp_id hash"));
    }
    if ad[32] & 0x05 != 0x05 {
        return Err(fail("V4", s, "flags_missing", format!("flags {:#04x} lack UP or UV", ad[32])));
    }
    // d
    let id = wa.str("credential_id").unwrap_or("");
    let Some(cred) = creds.get(id) else {
        return Err(fail("V4", s, "unknown_credential", format!("credential {id} is not registered")));
    };
    if cred.removed {
        return Err(fail("V4", s, "credential_removed", format!("credential {id} was removed")));
    }
    // c
    let msg = [ad.as_slice(), &sha256(&[&cdj])].concat();
    if !cred.key.as_ref().is_some_and(|k| k.verify(&msg, &sig)) {
        return Err(fail("V4", s, "bad_signature", "passkey signature does not check"));
    }
    // e
    let st_person = parse(statement).ok().and_then(|st| st.str("person_id").map(str::to_string));
    if st_person.as_deref() != Some(cred.owner.as_str()) || v.str("person_id") != Some(cred.owner.as_str()) {
        return Err(fail("V4", s, "wrong_owner", format!("credential {id} belongs to {}", cred.owner)));
    }
    Ok(ad[32])
}

fn read_keys(data: &[u8]) -> R<J> {
    let t = std::str::from_utf8(data).map_err(|_| bad_keys("bad_encoding", "not UTF-8"))?;
    let v = parse(t.trim_end()).map_err(|e| bad_keys("bad_encoding", e))?;
    if !v.is_obj() {
        return Err(bad_keys("bad_encoding", "not a JSON object"));
    }
    if v.str("format") != Some("trugrant-public-keys") || v.int("v") != Some(1) {
        return Err(bad_keys("unsupported_version", "format or v"));
    }
    for k in v.arr("customer_keys").unwrap_or(&[]).iter().chain(v.arr("witness_keys").unwrap_or(&[])) {
        if k.str("alg") != Some(ALG) {
            return Err(bad_keys("unknown_alg", format!("alg {:?}", k.get("alg"))));
        }
    }
    Ok(v)
}

pub fn verify(export: &[u8], keys: &[u8], out: &mut Outcome) -> R<()> {
    let ex = read_export(export, out)?;
    let pk = read_keys(keys)?;
    v1(&ex, out)?;
    v2(&ex, &pk, out)?;
    v3(&ex, out)?;
    v4(&ex, &pk, out)
}
