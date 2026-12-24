//! The input pass and the four checks (FORMAT.md 11.2 and "Verification details").

use crate::crypto::{b64u, cose_key, hex, sha256, spki_verify, unb64u, unhex32, Cose};
use crate::json::{is_jcs, parse, J};
use std::collections::{BTreeMap, BTreeSet};
pub const MAX_BODY: usize = 204_800;
#[rustfmt::skip]
const KEY_TYPES: [&str; 8] = ["genesis", "key.change", "passkey.add", "passkey.remove", "recovery.start",
    "recovery.verified", "recovery.cancel", "passkey.recover"];
/// FORMAT.md 20.45: the shortest recovery wait, in seconds.
const MIN_WAIT_S: i64 = 86_400;
/// FORMAT.md 3.6: every live alg; anything else is unknown_alg (exit 2), never a pass.
const ALGS: [&str; 2] = ["ECDSA-P256", "ML-DSA-65"];
#[derive(Debug)]
pub struct Fail {
    pub check: &'static str,
    pub seq: Option<u64>,
    pub line: Option<u64>,
    pub code: &'static str,
    pub message: String,
    pub public_keys: bool,
    /// V5 and its input problems (with --tlog): the anchor that failed, if any.
    pub anchor: Option<Option<usize>>,
}
fn fail(check: &'static str, seq: u64, code: &'static str, m: impl Into<String>) -> Fail {
    Fail { check, seq: Some(seq), line: None, code, message: m.into(), public_keys: false, anchor: None }
}
fn bad(line: u64, code: &'static str, m: impl Into<String>) -> Fail {
    Fail { line: Some(line), public_keys: false, ..bad_keys(code, m) }
}
fn bad_keys(code: &'static str, m: impl Into<String>) -> Fail {
    Fail { check: "input", seq: None, line: None, code, message: m.into(), public_keys: true, anchor: None }
}
pub type R<T> = Result<T, Fail>;
/// Returns `Err(err)` unless `ok` holds; `err` is built only on failure. The `=>` form is for
/// calls too long for one line (rustfmt leaves it as written).
macro_rules! ensure {
    ($ok:expr, $err:expr) => {
        if !$ok {
            return Err($err);
        }
    };
    ($ok:expr => $err:expr) => {
        ensure!($ok, $err)
    };
}
fn bad_case(seq: u64, m: &str) -> Fail {
    fail("V4", seq, "recovery_bad_case", m)
}
fn is_key_type(v: &J) -> bool {
    KEY_TYPES.contains(&v.str("type").unwrap_or(""))
}
#[derive(Debug, Default)]
pub struct Outcome {
    pub tenant: Option<String>,
    pub from: Option<u64>,
    pub to: Option<u64>,
    pub entries: u64,
    pub checkpoints: u64,
    pub approvals: u64,
    pub notes: Vec<String>,
    /// Hash-only entries (contract 20.68 h, 20.143 e): expired, erased, withheld.
    pub expired: u64,
    pub erased: u64,
    pub withheld: u64,
}
struct Body {
    seq: u64,
    text: String,
    v: J,
    hash: [u8; 32],
}
pub struct Sig {
    wid: Option<String>,
    pub kid: String,
    pub alg: String,
    pub sig: Vec<u8>,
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
    /// A hash-only entry (20.68 g): seq, body_hash, entry_hash, why (0 expired, 1 erased,
    /// 2 withheld from an access export, 20.143 e).
    Hash(u64, [u8; 32], [u8; 32], u8),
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
    ensure!(text.len() <= MAX_BODY, bad(line, "entry_too_large", format!("body is {} bytes", text.len())));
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
pub fn sigs(line: u64, rec: &J, k: &str, witness: bool) -> R<Vec<Sig>> {
    let list = rec.arr(k).ok_or_else(|| bad(line, "bad_encoding", format!("{k} is not a list")))?;
    let mut out = vec![];
    for s in list {
        let alg = s.str("alg").filter(|a| ALGS.contains(a));
        let alg = alg.ok_or_else(|| bad(line, "unknown_alg", format!("{k}: alg {:?}", s.get("alg"))))?.into();
        let wid = s.str("wid").map(str::to_string);
        match (s.str("kid"), s.str("sig").and_then(unb64u)) {
            (Some(kid), Some(sig)) if wid.is_some() == witness => {
                out.push(Sig { wid, kid: kid.into(), alg, sig })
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
/// Input pass (exit 2): parse every line and check the layout.
fn read_export(data: &[u8], out: &mut Outcome) -> R<Export> {
    let text = std::str::from_utf8(data).map_err(|_| bad(1, "not_jsonl", "file is not UTF-8"))?;
    let mut lines: Vec<&str> = text.split('\n').collect();
    let last = lines.len() as u64;
    ensure!(lines.pop() == Some(""), bad(last, "not_jsonl", "file does not end with a newline"));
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
    ensure!(h.str("rec") == Some("header"), bad(1, "missing_header", "first line is not the header"));
    ensure!(h.str("format") == Some("trugrant-export") && h.int("v") == Some(1) =>
        bad(1, "unsupported_version", "header format or v"));
    let tenant = h.str("tenant").ok_or_else(|| bad(1, "bad_encoding", "header tenant"))?;
    let from = uint_field(1, h, "from")?;
    let to = uint_field(1, h, "to")?;
    ensure!(h.str("created").is_some_and(is_time), bad(1, "bad_encoding", "header created is not a time"));
    ensure!(to >= from, bad(1, "bad_order", "header to is below from"));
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
            "hash" => {
                // 20.68 h: only among the entries, never a key entry.
                ensure!(phase > 0, bad(n, "bad_order", "hash record before the entries"));
                let seq = uint_field(n, r, "seq")?;
                let (bh, eh) = (hex32_field(n, r, "body_hash")?, hex32_field(n, r, "entry_hash")?);
                let why = match r.str("why") {
                    Some("expired") => 0,
                    Some("erased") => 1,
                    Some("withheld") => 2,
                    _ => return Err(bad(n, "bad_encoding", "why is expired, erased or withheld")),
                };
                ensure!(!ex.prelude.iter().any(|p| p.seq == seq) =>
                    bad(n, "bad_order", "key entry as hash record"));
                phase = 2;
                ex.items.push(Item::Hash(seq, bh, eh, why));
            }
            "key" | "entry" => {
                let seq = uint_field(n, r, "seq")?;
                let t = r.str("body").ok_or_else(|| bad(n, "bad_encoding", "body is not a string"))?;
                let v = body(n, t)?;
                let b = Body { seq, text: t.to_string(), hash: sha256(&[t.as_bytes()]), v };
                if r.str("rec") == Some("key") {
                    ensure!(phase == 0, bad(n, "bad_order", "key record after the prelude"));
                    let rises = seq <= to && ex.prelude.last().is_none_or(|p| p.seq < seq);
                    ensure!(rises, bad(n, "bad_order", "key record seqs must rise and be <= to"));
                    ensure!(is_key_type(&b.v), bad(n, "bad_order", "key record is not a key entry type"));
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
    let nb = ex.before.len();
    if (from == 0 && nb != 0) || (from > 0 && !(1..=2).contains(&nb)) {
        let l = ex.before.first().map_or(2, |c| c.line);
        return Err(bad(l, "bad_order", "wrong number of checkpoints before the entries"));
    }
    if let Some(start) = ex.before.last() {
        ensure!(start.size == from, bad(start.line, "bad_order", "start checkpoint size is not from"));
        ensure!(nb != 1 || start.prev.is_none() =>
            bad(start.line, "bad_order", "the checkpoint before the start one is missing"));
    }
    ensure!(matches!(ex.items.last(), Some(Item::Ckpt(_))) =>
        bad(last_line, "bad_order", "export must end with the end checkpoint"));
    let pre: BTreeMap<u64, &Body> = ex.prelude.iter().map(|b| (b.seq, b)).collect();
    let mut matched = BTreeSet::new();
    for (i, it) in ex.items.iter().enumerate() {
        let Item::Entry(b, _) = it else { continue };
        if is_key_type(&b.v) {
            // Item i sits after the header, the prelude and the checkpoints before the entries.
            let l = (2 + ex.prelude.len() + ex.before.len() + i) as u64;
            let same = pre.get(&b.seq).is_some_and(|p| p.text == b.text);
            ensure!(same, bad(l, "bad_order", "key entry missing from the prelude or different there"));
            matched.insert(b.seq);
        }
    }
    for (i, p) in ex.prelude.iter().enumerate() {
        let ok = p.seq < from || matched.contains(&p.seq);
        ensure!(ok, bad(i as u64 + 2, "bad_order", "prelude record with no matching entry"));
    }
    Ok(ex)
}
/// Keys in force at bound b (FORMAT.md 7.4): added at seq < b and not retired at seq < b.
#[derive(Default)]
struct Keys {
    customer: Vec<(String, String)>,        // kid, spki
    custody: Vec<(String, String)>,         // kid, "free" | "managed" (contract 20.61 a)
    witness: Vec<(String, String, String)>, // wid, kid, spki
    threshold: i64,
}
fn keys_at(prelude: &[Body], b: u64) -> Keys {
    let mut k = Keys::default();
    for e in prelude.iter().filter(|e| e.seq < b) {
        let ch = e.v.get("change").unwrap_or(&J::Null);
        match e.v.str("type") {
            Some("genesis") => k.threshold = e.v.int("witness_threshold").unwrap_or(0),
            Some("key.change") => {
                let retired = |f: &str, kid: &str| {
                    ch.arr(f).unwrap_or(&[]).iter().any(|x| matches!(x, J::Str(s) if s.as_str() == kid))
                };
                k.customer.retain(|(kid, _)| !retired("retire_customer_kids", kid));
                k.custody.retain(|(kid, _)| !retired("retire_customer_kids", kid));
                k.witness.retain(|(_, kid, _)| !retired("retire_witness_kids", kid));
                if let Some(t) = ch.int("witness_threshold") {
                    k.threshold = t;
                }
            }
            _ => {}
        }
        let (cs, ws) = added(&e.v);
        k.customer.extend(cs.iter().filter_map(|c| Some((c.str("kid")?.into(), c.str("spki")?.into()))));
        let told = |c: &J| matches!(c.str("custody"), Some("free" | "managed")) && c.str("spki").is_some();
        k.custody.extend(
            cs.iter()
                .filter(|c| told(c))
                .filter_map(|c| Some((c.str("kid")?.into(), c.str("custody")?.into()))),
        );
        k.witness.extend(
            ws.iter()
                .filter_map(|c| Some((c.str("wid")?.into(), c.str("kid")?.into(), c.str("spki")?.into()))),
        );
    }
    k
}
/// The customer keys and Witnesses a genesis or key.change entry adds.
fn added(v: &J) -> (&[J], &[J]) {
    let ch = v.get("change").unwrap_or(&J::Null);
    let (c, w) = match v.str("type") {
        Some("genesis") => (v.arr("customer_keys"), v.arr("witnesses")),
        Some("key.change") => (ch.arr("add_customer_keys"), ch.arr("add_witnesses")),
        _ => (None, None),
    };
    (c.unwrap_or(&[]), w.unwrap_or(&[]))
}
/// Key chain (FORMAT.md 6.2) over prelude records with seq < size.
fn key_chain(prelude: &[Body], size: u64) -> ([u8; 32], u64) {
    prelude.iter().filter(|e| e.seq < size).fold(([0u8; 32], 0), |(h, n), e| {
        (sha256(&[b"TG-KEY-V1\0", &e.seq.to_be_bytes(), &h, &e.hash]), n + 1)
    })
}
fn v1(ex: &Export, out: &mut Outcome) -> R<()> {
    let err = |seq: u64, code: &'static str, m: String| fail("V1", seq, code, m);
    let check_keys = |c: &Ckpt| -> R<()> {
        let (kh, kc) = key_chain(&ex.prelude, c.size);
        let (s, n) = (c.size.saturating_sub(1), c.key_count);
        ensure!(c.key_head == kh =>
            err(s, "key_head_mismatch", format!("key_head {} != {}", hex(&c.key_head), hex(&kh))));
        ensure!(n == kc, err(s, "key_count_mismatch", format!("key_count {n} != {kc}")));
        Ok(())
    };
    for c in &ex.before {
        check_keys(c)?;
    }
    let mut head = ex.before.last().map_or([0u8; 32], |c| c.head);
    let mut next = ex.from;
    let mut last_size = ex.before.last().map_or(0, |c| c.size);
    let mut hashed: Vec<u64> = vec![];
    for it in &ex.items {
        match it {
            Item::Entry(..) | Item::Hash(..) => {
                let (s, bh, eh) = match it {
                    Item::Entry(b, eh) => (b.seq, &b.hash, eh),
                    Item::Hash(s, bh, eh, why) => {
                        *[&mut out.expired, &mut out.erased, &mut out.withheld][*why as usize] += 1;
                        hashed.push(*s);
                        (*s, bh, eh)
                    }
                    Item::Ckpt(_) => continue,
                };
                ensure!(s <= ex.to, err(s, "extra_entry", format!("seq {s} is past to {}", ex.to)));
                ensure!(s >= next, err(s, "out_of_order", format!("seq {s} after {}", next - 1)));
                ensure!(s <= next, err(next, "gap", format!("seq {next} is missing")));
                let h = sha256(&[b"TG-ENTRY-V1\0", &s.to_be_bytes(), &head, bh]);
                ensure!(h == *eh =>
                    err(s, "hash_mismatch", format!("entry_hash {} recomputes as {}", hex(eh), hex(&h))));
                head = h;
                next += 1;
                out.entries += 1;
            }
            Item::Ckpt(c) => {
                let (s, size) = (c.size.saturating_sub(1), c.size);
                ensure!(size > last_size =>
                    err(s, "size_not_growing", format!("size {size} after {last_size}")));
                ensure!(size == next =>
                    err(s, "out_of_order", format!("checkpoint size {size} after seq {}", next as i64 - 1)));
                ensure!(c.head == head =>
                    err(s, "checkpoint_head_mismatch", format!("head {} != {}", hex(&c.head), hex(&head))));
                check_keys(c)?;
                last_size = size;
            }
        }
    }
    ensure!(next > ex.to, err(next, "gap", format!("entries stop before seq {next}")));
    if !hashed.is_empty() {
        // 20.68 h, wording pinned: one note, seq ranges merged over both kinds.
        let mut rs: Vec<(u64, u64)> = vec![];
        for s in hashed {
            match rs.last_mut() {
                Some(r) if r.1 + 1 == s => r.1 = s,
                _ => rs.push((s, s)),
            }
        }
        let l: Vec<String> =
            rs.iter().map(|(a, b)| if a == b { format!("{a}") } else { format!("{a}-{b}") }).collect();
        let (e, r, w) = (out.expired, out.erased, out.withheld);
        let w = if w > 0 { format!(", {w} withheld") } else { String::new() };
        out.notes.push(format!("Hash-only entries: {e} expired, {r} erased{w} (seqs {})", l.join(", ")));
    }
    Ok(())
}
/// Checkpoints V2 and V3 check, in export order, each with the one before it and the keys in
/// force at the bound that one sets.
fn checked(ex: &Export) -> Vec<(&Ckpt, Option<&Ckpt>, Keys)> {
    let all: Vec<&Ckpt> = ex
        .before
        .iter()
        .chain(ex.items.iter().filter_map(|i| match i {
            Item::Ckpt(c) => Some(c),
            Item::Entry(..) | Item::Hash(..) => None,
        }))
        .collect();
    let skip = usize::from(ex.before.len() == 2);
    (skip..all.len())
        .map(|i| {
            let p = i.checked_sub(1).map(|p| all[p]);
            (all[i], p, keys_at(&ex.prelude, p.map_or(1, |p| p.size)))
        })
        .collect()
}
fn v2(ex: &Export, pk: &J, out: &mut Outcome) -> R<()> {
    ensure!(pk.str("tenant") == Some(ex.tenant.as_str()) =>
        fail("V2", 0, "key_mismatch", "public-keys file is for another tenant"));
    let file = |k: &str| pk.arr(k).unwrap_or(&[]);
    let kinds = [
        ("customer", file("customer_keys"), &["kid", "alg", "spki"][..]),
        ("Witness", file("witness_keys"), &["wid", "kid", "alg", "spki"]),
    ];
    let same = |a: &J, b: &J, f: &[&str]| f.iter().all(|k| a.str(k).is_some() && a.str(k) == b.str(k));
    for e in &ex.prelude {
        let (cs, ws) = added(&e.v);
        for ((who, file, fields), keys) in kinds.iter().zip([cs, ws]) {
            if let Some(k) = keys.iter().find(|k| !file.iter().any(|f| same(k, f, fields))) {
                let m = format!("{who} key {:?} differs from the public-keys file", k.str("kid"));
                return Err(fail("V2", e.seq, "key_mismatch", m));
            }
        }
    }
    let ds = distrusts(ex)?;
    let mut uncounted = vec![0; ds.len()];
    for (c, p, mut keys) in checked(ex) {
        let s = c.size.saturating_sub(1);
        ensure!(c.prev == p.map(|p| p.hash) =>
            fail("V2", s, "prev_mismatch", "prev is not the hash of the checkpoint before"));
        // 20.211 a: a distrusting change's covering checkpoint is signed by the keys it adds, not
        // the distrusted one; before it, a distrusted key's signature after its time is skipped.
        let b = p.map_or(1, |p| p.size);
        let time = parse(&c.text).map_or(0, |v| time_ms(v.str("time").unwrap_or("")));
        let mut skip = vec![];
        for (i, (n, kid, after, _, adds)) in ds.iter().enumerate() {
            let span = (b..c.size).contains(n);
            let late = c.size <= *n && time > time_ms(after) && keys.customer.iter().any(|(k, _)| k == kid);
            if span || late {
                keys.customer.retain(|(k, _)| k != kid);
            }
            if span {
                keys.customer.extend(adds.iter().cloned());
            } else if late {
                skip.push(*kid);
                uncounted[i] += 1;
            }
        }
        let msg = [b"TG-CHECKPOINT-V1\n".as_slice(), c.text.as_bytes()].concat();
        let mut good = BTreeSet::new();
        for g in c.sigs.iter().filter(|g| !skip.contains(&g.kid.as_str())) {
            let Some((_, spki)) = keys.customer.iter().find(|(k, _)| *k == g.kid) else {
                return Err(fail("V2", s, "key_not_in_force", format!("kid {} is not in force", g.kid)));
            };
            let ok = spki_verify(&g.alg, spki, &msg, &g.sig);
            ensure!(ok, fail("V2", s, "bad_signature", format!("signature by {} does not check", g.kid)));
            good.insert(g.kid.as_str());
        }
        if let Some((kid, _)) = keys.customer.iter().find(|(k, _)| !good.contains(k.as_str())) {
            return Err(fail("V2", s, "missing_signature", format!("no signature by {kid}")));
        }
        out.checkpoints += 1;
    }
    // Contract 20.61 b: one note per run of checkpoints whose customer keys in force all say
    // custody "free" (or all "managed"). Reported, never checked.
    let mut runs: Vec<(Option<String>, u64, u64)> = vec![];
    for (c, _, k) in checked(ex) {
        let all = |x: &str| {
            !k.customer.is_empty()
                && k.customer.iter().all(|(kid, _)| k.custody.contains(&(kid.clone(), x.into())))
        };
        let cl = ["free", "managed"].into_iter().find(|x| all(x)).map(String::from);
        match runs.last_mut() {
            Some(r) if cl.is_some() && r.0 == cl => r.2 = c.size,
            _ => runs.push((cl, c.size, c.size)),
        }
    }
    for (cl, a, b) in runs {
        out.notes.extend(match cl.as_deref() {
            Some("free") => Some(format!("Not for production: checkpoints {a}..{b} signed with Free keys")),
            Some(_) => Some(format!("TruGrant-managed keys: checkpoints {a}..{b}")),
            None => None,
        });
    }
    for ((n, kid, after, why, _), k) in ds.iter().zip(uncounted) {
        let m = format!("Not trusted after {after}: {kid} ({why}, key.change seq={n})");
        out.notes.push(format!("{m}; checkpoints not counted: {k}"));
    }
    Ok(())
}
type Distrust<'a> = (u64, &'a str, &'a str, &'a str, Vec<(String, String)>);
/// FORMAT.md 20.211 a: each distrust (seq, kid, after, reason, the keys its change adds), checked.
fn distrusts(ex: &Export) -> R<Vec<Distrust<'_>>> {
    let mut out: Vec<Distrust> = vec![];
    for e in ex.prelude.iter().filter(|e| e.v.str("type") == Some("key.change")) {
        let (ch, n) = (e.v.get("change").unwrap_or(&J::Null), out.len());
        let list = ch.arr("distrust").unwrap_or(&[]);
        let retired = ch.arr("retire_customer_kids").unwrap_or(&[]);
        ensure!(ch.get("distrust").is_none() || ch.arr("distrust").is_some() =>
            fail("V2", e.seq, "bad_distrust", "distrust is not a list"));
        let adds = added(&e.v).0.iter().filter_map(|c| Some((c.str("kid")?.into(), c.str("spki")?.into())));
        let adds: Vec<(String, String)> = adds.collect();
        for d in list {
            let f = |k| d.str(k).unwrap_or("");
            let (kid, after, why) = (f("kid"), f("after"), f("reason"));
            let gone = retired.iter().any(|r| matches!(r, J::Str(k) if k == kid));
            let ok = matches!(d, J::Obj(o) if o.len() == 3 && gone && !out[n..].iter().any(|x| x.1 == kid))
                && is_time(after)
                && e.v.str("time").is_some_and(|t| after <= t)
                && ["lost", "stolen", "suspected"].contains(&why);
            ensure!(ok, fail("V2", e.seq, "bad_distrust", format!("distrust of {kid:?} is malformed")));
            out.push((e.seq, kid, after, why, adds.clone()));
        }
    }
    Ok(out)
}
/// The Witnesses in force, and those whose every key in force cosigned the checkpoint.
fn wview<'a>(c: &Ckpt, k: &'a Keys) -> (BTreeSet<&'a str>, BTreeSet<&'a str>) {
    let msg = [b"TG-COSIGN-V1\n".as_slice(), c.text.as_bytes()].concat();
    let ok = |w: &str, kid: &str, spki: &str| {
        c.cosigs
            .iter()
            .any(|g| g.wid.as_deref() == Some(w) && g.kid == kid && spki_verify(&g.alg, spki, &msg, &g.sig))
    };
    let ids: BTreeSet<&str> = k.witness.iter().map(|(w, _, _)| w.as_str()).collect();
    let all_of = |w: &&str| k.witness.iter().filter(|(x, _, _)| x == w).all(|(x, kid, s)| ok(x, kid, s));
    let full = ids.iter().copied().filter(all_of).collect();
    (ids, full)
}
fn v3(ex: &Export, out: &mut Outcome) -> R<()> {
    // For the note (contract 19.1, 20.23): the first checkpoint with a Witness in force, and
    // whether any checkpoint before or after it had none.
    let (mut first, mut none_before, mut none_after) = (None, false, false);
    let all = checked(ex);
    for (i, (c, _, keys)) in all.iter().enumerate() {
        let s = c.size.saturating_sub(1);
        let msg = [b"TG-COSIGN-V1\n".as_slice(), c.text.as_bytes()].concat();
        for g in &c.cosigs {
            let wid = g.wid.as_deref().unwrap_or("");
            let ok = keys
                .witness
                .iter()
                .find(|(w, k, _)| w == wid && *k == g.kid)
                .is_some_and(|(_, _, spki)| spki_verify(&g.alg, spki, &msg, &g.sig));
            ensure!(ok =>
                fail("V3", s, "bad_cosignature", format!("cosignature by {wid}/{} does not check", g.kid)));
        }
        // Every cosignature present is checked first, threshold 0 included: one from a
        // Witness not in force is bad_cosignature (vector rules 5).
        if keys.threshold <= 0 {
            none_before |= first.is_none();
            none_after |= first.is_some();
            continue;
        }
        first.get_or_insert(c.size);
        let (full, t) = (wview(c, keys).1.len() as i64, keys.threshold);
        // Contract 20.120 g: below the threshold only by a Witness a break-glass case removed.
        match (full >= t, break_glass(ex, &all, i)) {
            (true, _) | (false, Some(Ok(()))) => {}
            (false, Some(Err((code, m)))) => return Err(fail("V3", s, code, m)),
            _ => return Err(fail("V3", s, "below_threshold", format!("{full} of {t} Witnesses cosigned"))),
        }
    }
    out.notes.extend(match first {
        Some(n) if none_before && !none_after => {
            Some(format!("V3 not applicable before checkpoint {n} (no Witness in force)"))
        }
        _ if none_before || none_after => Some("V3 not applicable: no Witness in force".to_string()),
        _ => None,
    });
    Ok(())
}
type BgResult = Option<Result<(), (&'static str, String)>>;
/// Contract 20.120 g: checkpoint i is below its threshold only by a Witness W that the first
/// break-glass key.change at or after its span removes, through the checkpoint covering it.
fn break_glass(ex: &Export, all: &[(&Ckpt, Option<&Ckpt>, Keys)], i: usize) -> BgResult {
    let (bound, k) = (all[i].1.map_or(1, |p| p.size), &all[i].2);
    let empty = |ch: &J, f: &str| ch.get(f).is_none_or(|v| v == &J::Arr(vec![]));
    let fs = ["add_customer_keys", "retire_customer_kids", "add_witnesses", "distrust"];
    let removal = |e: &Body| -> Option<&str> {
        let ch = e.v.get("change").filter(|_| e.v.get("break_glass").is_some())?;
        let r: BTreeSet<&str> = ch.arr("retire_witness_kids")?.iter().filter_map(J::as_str).collect();
        let w = &k.witness.iter().find(|x| r.contains(x.1.as_str()))?.0;
        let mine: BTreeSet<&str> = k.witness.iter().filter(|x| &x.0 == w).map(|x| x.1.as_str()).collect();
        let ok = fs.iter().all(|f| empty(ch, f)) && r == mine;
        (ok && ch.int("witness_threshold") == Some(k.threshold - 1)).then_some(w.as_str())
    };
    let mut kcs = ex.prelude.iter().filter(|e| e.seq >= bound && e.v.str("type") == Some("key.change"));
    let (kc, w) = kcs.find_map(|e| Some((e, removal(e)?)))?;
    for (c, _, kj) in &all[i..] {
        let (ids, full) = wview(c, kj);
        let n = full.len();
        if !ids.contains(w) || full.contains(w) || n + 1 != ids.len() || n as i64 + 1 != kj.threshold {
            return None;
        }
        if c.size > kc.seq {
            return case(ex, kc, w);
        }
    }
    None
}
/// The witness.break_glass case of break-glass key.change kc removing W (vector rules 140).
fn case(ex: &Export, kc: &Body, w: &str) -> BgResult {
    let id = kc.v.get("break_glass").and_then(|b| b.str("case_id"));
    let of = |t: &str, lo: u64| {
        ex.items.iter().find_map(|x| match x {
            Item::Entry(e, _) if e.seq > lo && e.seq < kc.seq && e.v.str("type") == Some(t) => {
                (id.is_some() && e.v.str("case_id") == id).then_some(e)
            }
            _ => None,
        })
    };
    let e = |c: &'static str, m: &str| Some(Err((c, format!("case {}: {m}", id.unwrap_or("")))));
    let Some(b) = of("witness.break_glass", 0) else {
        return e("break_glass_missing", "no witness.break_glass before the key.change");
    };
    let ch = hex(&sha256(&[crate::json::jcs(kc.v.get("change")?).as_bytes()]));
    let refs = |v: &J| v.arr("approved_by").map(<[J]>::to_vec).unwrap_or_default();
    let (mine, theirs) = (refs(&b.v), refs(&kc.v));
    if b.v.str("wid") != Some(w) || b.v.str("change_hash") != Some(&ch) || !mine.is_empty() && mine != theirs
    {
        return e("break_glass_mismatch", "another Witness, change or approvals");
    }
    if mine.is_empty() {
        return e("break_glass_unapproved", "no admin approvals");
    }
    let (tb, tk, wait) = (b.v.str("time").map(time_ms), kc.v.str("time").map(time_ms), b.v.int("wait_s"));
    let wait = wait.unwrap_or(0);
    if wait < 259_200 || tb.zip(tk).is_none_or(|(tb, tk)| tk < tb + wait * 1000) {
        return e("break_glass_too_early", "the key.change comes before the 72-hour wait ended");
    }
    if of("witness.break_glass_cancel", b.seq).is_some() {
        return e("break_glass_cancelled", "cancelled before the key.change");
    }
    Some(Ok(()))
}
struct Cred {
    owner: String,
    key: Option<Cose>,
    removed: bool,
}
/// Milliseconds since 1970 of a FORMAT.md 3.3 time (already checked by is_time).
pub fn time_ms(t: &str) -> i64 {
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
    checked(ex).into_iter().find(|(c, ..)| c.size > seq).map(|(.., k)| k.threshold)
}
fn strings(v: Option<&J>) -> Option<Vec<&str>> {
    v.and_then(|x| if let J::Arr(a) = x { Some(a) } else { None })
        .and_then(|a| a.iter().map(J::as_str).collect())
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
    ensure!(names, fail("V4", s, "bad_staff_approval", "statement does not name this case"));
    let creds = BTreeMap::from([(cred.to_string(), passkey(k, staff_id))]);
    let origins: Vec<&J> = k.arr("origins").unwrap_or(&[]).iter().collect();
    approval(a, s, k.str("rp_id").unwrap_or(""), &origins, &creds)
        .map_err(|e| fail("V4", s, "bad_staff_approval", format!("staff assertion: {}", e.message)))
        .map(|_flags| ())
}
/// 20.45 j: passkey.recover against its case, before its binding is checked.
fn recover_case(ex: &Export, v: &J, s: u64, cases: &BTreeMap<String, Case>) -> R<()> {
    let Some(c) = v.str("case_id").and_then(|id| cases.get(id)) else {
        return Err(bad_case(s, "passkey.recover names no open case"));
    };
    let Some((vt, _)) = &c.verified else {
        return Err(bad_case(s, "the case was never verified"));
    };
    let st = c.start;
    let same = ["person_id", "roles", "credential_id", "public_key_cose", "alg", "idp_proof_ref"]
        .iter()
        .all(|f| v.get(f) == st.get(f))
        && v.get("removed").is_some()
        && v.get("removed") == st.get("replaces");
    ensure!(same, bad_case(s, "passkey.recover differs from its recovery.start"));
    ensure!(time_ms(v.str("time").unwrap_or("")) >= vt + st.int("wait_s").unwrap_or(0) * 1000 =>
        fail("V4", s, "recovery_too_early", "before the wait from recovery.verified ended"));
    let witnessed = threshold_covering(ex, s).is_none_or(|t| t > 0);
    ensure!(witnessed =>
        fail("V4", s, "recovery_not_witnessed", "no Witness in force at the covering checkpoint"));
    Ok(())
}
fn v4(ex: &Export, pk: &J, out: &mut Outcome) -> R<()> {
    let genesis = ex.prelude.first().filter(|g| g.v.str("type") == Some("genesis"));
    let wa = genesis.and_then(|g| g.v.get("webauthn"));
    let rp_id = wa.and_then(|w| w.str("rp_id")).unwrap_or("");
    let origins: Vec<&J> = wa.and_then(|w| w.arr("origins")).unwrap_or(&[]).iter().collect();
    let approvals = ex.items.iter().filter_map(|i| match i {
        Item::Entry(b, _) if b.v.str("type") == Some("approval") => Some(b),
        _ => None,
    });
    let mut walk: Vec<&Body> = ex.prelude.iter().chain(approvals).collect();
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
                ensure!(strings(v.get("approved_by")).is_some_and(|r| !r.is_empty()) =>
                    fail("V4", s, "removal_unapproved", "passkey.remove names no approvals"));
                if let Some(c) = v.str("credential_id").and_then(|id| creds.get_mut(id)) {
                    c.removed = true;
                }
            }
            "recovery.start" => {
                let id = v.str("case_id").unwrap_or("");
                let ok = !id.is_empty()
                    && ["person_id", "credential_id", "public_key_cose", "idp_proof_ref"]
                        .iter()
                        .all(|f| v.str(f).is_some())
                    && v.arr("roles").is_some()
                    && v.arr("replaces").is_some()
                    && v.int("alg").is_some()
                    && v.str("person_id") == Some(owner)
                    && cases.is_empty()
                    && v.int("wait_s").is_some_and(|w| w >= MIN_WAIT_S);
                ensure!(ok, bad_case(s, "recovery.start: fields, owner, an open case or the wait"));
                cases.insert(id.to_string(), Case { start: v, verified: None });
            }
            "recovery.verified" => {
                let id = v.str("case_id").unwrap_or("");
                let Some(c) = cases.get_mut(id).filter(|c| c.verified.is_none()) else {
                    return Err(bad_case(s, "recovery.verified names no open, unverified case"));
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
                let open = ok && v.str("case_id").and_then(|id| cases.remove(id)).is_some();
                ensure!(open, bad_case(s, "recovery.cancel: case or reason"));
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
        creds.insert(id.to_string(), passkey(v, owner));
    }
}
/// The key counts only under the alg its entry states (FORMAT.md 3.6).
fn passkey(v: &J, owner: &str) -> Cred {
    let cose = v.str("public_key_cose").and_then(unb64u).and_then(|k| cose_key(&k));
    Cred { owner: owner.to_string(), key: cose.filter(|k| Some(k.alg()) == v.int("alg")), removed: false }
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
        ensure!(bv.get(f).is_some() && bv.get(f) == b.v.get(f) =>
            fail("V4", s, "binding_mismatch", format!("binding {f} differs from the entry")));
    }
    let live_a = keys_at(&ex.prelude, s).customer;
    let last_change = ex.prelude.iter().rev().find(|e| e.seq < s && e.v.str("type") == Some("key.change"));
    let live_b = last_change.map(|e| keys_at(&ex.prelude, e.seq).customer);
    let msg = [b"TG-REGISTER-V1\n".as_slice(), text.as_bytes()].concat();
    let mut kids = BTreeSet::new();
    for g in b.v.arr("binding_sigs").unwrap_or(&[]) {
        let (kid, sig) = (g.str("kid").unwrap_or(""), g.str("sig").and_then(unb64u).unwrap_or_default());
        let spki = live_a.iter().chain(live_b.iter().flatten()).find(|(k, _)| k == kid).map(|(_, p)| p);
        ensure!(spki.is_some_and(|p| spki_verify(g.str("alg").unwrap_or(""), p, &msg, &sig)) =>
            fail("V4", s, "bad_binding", format!("binding signature by {kid:?} does not check")));
        kids.insert(kid.to_string());
    }
    let set = |l: &[(String, String)]| l.iter().map(|(k, _)| k.clone()).collect::<BTreeSet<_>>();
    let covered = kids == set(&live_a) || live_b.as_ref().is_some_and(|l| kids == set(l));
    ensure!(covered =>
        fail("V4", s, "bad_binding", "binding signatures do not cover the keys live at this seq"));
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
    ensure!(cd.str("type") == Some("webauthn.get") =>
        fail("V4", s, "wrong_type", format!("client data type {:?}", cd.str("type"))));
    let want = b64u(&sha256(&[statement.as_bytes()]));
    ensure!(cd.str("challenge") == Some(want.as_str()) =>
        fail("V4", s, "challenge_mismatch", "challenge is not SHA-256 of the statement"));
    let origin = cd.get("origin").is_some_and(|o| origins.contains(&o));
    ensure!(origin =>
        fail("V4", s, "wrong_origin", format!("origin {:?} is not in genesis", cd.str("origin"))));
    // b
    ensure!(ad.len() >= 37 && ad[..32] == sha256(&[rp_id.as_bytes()]) =>
        fail("V4", s, "wrong_rp", "authenticator data rp_id hash"));
    ensure!(ad[32] & 0x05 == 0x05 =>
        fail("V4", s, "flags_missing", format!("flags {:#04x} lack UP or UV", ad[32])));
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
pub fn read_keys(data: &[u8]) -> R<J> {
    let t = std::str::from_utf8(data).map_err(|_| bad_keys("bad_encoding", "not UTF-8"))?;
    let v = parse(t.trim_end()).map_err(|e| bad_keys("bad_encoding", e))?;
    ensure!(v.is_obj(), bad_keys("bad_encoding", "not a JSON object"));
    if v.str("format") != Some("trugrant-public-keys") || v.int("v") != Some(1) {
        return Err(bad_keys("unsupported_version", "format or v"));
    }
    for k in v.arr("customer_keys").unwrap_or(&[]).iter().chain(v.arr("witness_keys").unwrap_or(&[])) {
        let ok = k.str("alg").is_some_and(|a| ALGS.contains(&a));
        ensure!(ok, bad_keys("unknown_alg", format!("alg {:?}", k.get("alg"))));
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
