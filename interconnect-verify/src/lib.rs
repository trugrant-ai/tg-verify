//! tg-interconnect-verify: checks agent interconnect documents offline (FORMAT.md 20.168, ID-26).
//!
//! A partner that runs no TruGrant tenant can check what a TruGrant tenant's Gate sends it, with
//! only public inputs: the sender's partner card, the agent passport, the Gate key certificate,
//! the request attestation and the request as received. The agent passport check is the one
//! `tg-verify passport` makes (FORMAT.md 20.144); the rest is here. It shares only the strict
//! JSON reader and the signature checks of tg-verify (same repository), nothing with TruGrant.
//!
//! ```text
//! tg-interconnect-verify request <card.json> <passport.json> <gate-cert.json> <request-attestation.txt>
//!     <request.bin> --to <tenant> [--status <status.json>] [--seen <seen.json>] [--at <time>]
//! tg-interconnect-verify action <card.json> <gate-cert.json> <action.txt> <request-attestation.txt> [--at <time>]
//! tg-interconnect-verify document <document.json> <card.json> --kind <kind>
//! tg-interconnect-verify clearing <ours.json> <theirs.json> [--report <path>]
//! ```
//! Exit 0 PASS, 1 FAIL, 2 bad input. One line on stdout.

/// Returns `Err(err)` unless `ok` holds (the json reader uses it too).
macro_rules! ensure {
    ($ok:expr, $err:expr) => {
        if !$ok {
            return Err($err);
        }
    };
}

#[allow(dead_code)]
#[path = "../../src/crypto.rs"]
pub mod crypto;
#[allow(dead_code)]
#[path = "../../src/json.rs"]
pub mod json;

pub mod clearing;

use crypto::{hex, sha256, spki_verify, unb64u, Cose};
use json::{is_jcs, parse, J};

/// Signature algorithms of customer keys (FORMAT.md 3.6); anything else is unknown_alg.
const ALGS: [&str; 2] = ["ECDSA-P256", "ML-DSA-65"];
/// The document format of the customer-signed interconnect documents.
const FORMAT: &str = "trugrant-interconnect";
/// A Gate key certificate lasts at most 75 minutes.
const GATE_KEY_MAX_MS: i64 = 75 * 60_000;
/// The longest attestation window, and the clock skew allowed on attestations and Gate keys.
const MAX_WINDOW_MS: i64 = 300_000;
const SKEW_MS: i64 = 30_000;
/// A passport and its status list may be issued up to this long after the time checked.
const PASSPORT_SKEW_MS: i64 = 300_000;
const DISPOSITIONS: [&str; 3] = ["allowed", "denied", "held"];
const DIRECTIONS: [&str; 3] = ["in", "out", "both"];
const CADENCES: [&str; 2] = ["day", "week"];
const PROFILES: [&str; 2] = ["full", "minimal"];
const STATES: [&str; 3] = ["active", "card_changed", "ended"];
/// Every document kind this tool reads.
pub const KINDS: [&str; 5] = ["partner_card", "ic_agreement", "ic_gate_key", "ic_legs", "ic_clearing"];

/// A check that failed: exit 1 (FAIL) or 2 (bad input), where, its code and message.
#[derive(Debug)]
pub struct Fail {
    pub exit: u8,
    pub at: &'static str,
    pub code: &'static str,
    pub message: String,
}
impl Fail {
    pub fn line(&self) -> String {
        let r = if self.exit == 2 { "BAD_INPUT" } else { "FAIL" };
        format!("{r} {} {}: {}", self.at, self.code, self.message)
    }
}
pub type R<T> = Result<T, Fail>;
fn input(at: &'static str, code: &'static str, m: impl Into<String>) -> Fail {
    Fail { exit: 2, at, code, message: m.into() }
}
fn fail(at: &'static str, code: &'static str, m: impl Into<String>) -> Fail {
    Fail { exit: 1, at, code, message: m.into() }
}

/// SHA-256 lowercase hex of some bytes.
pub fn hash_hex(b: &[u8]) -> String {
    hex(&sha256(&[b]))
}
/// The prefix a signature over `kind` covers (FORMAT.md 20.168 a, e).
fn prefix(kind: &str) -> &'static [u8] {
    match kind {
        "partner_card" => b"TG-PARTNER-CARD-V1\n",
        "ic_agreement" => b"TG-IC-AGREEMENT-V1\n",
        "ic_gate_key" => b"TG-IC-GATEKEY-V1\n",
        "ic_legs" => b"TG-IC-LEGS-V1\n",
        "ic_clearing" => b"TG-IC-CLEARING-V1\n",
        "ic_request" => b"TG-IC-REQ-V1\n",
        "ic_action" => b"TG-IC-ACT-V1\n",
        // FORMAT.md 20.144: a passport and its status list share one prefix.
        "passport" | "passport_status" => b"TG-PASSPORT-V1\n",
        _ => b"",
    }
}
fn message(kind: &str, body: &str) -> Vec<u8> {
    [prefix(kind), body.as_bytes()].concat()
}
fn trim(b: &[u8]) -> &[u8] {
    let n = b.iter().rposition(|c| !c.is_ascii_whitespace()).map_or(0, |p| p + 1);
    &b[..n]
}

/// A FORMAT.md 3.3 time: YYYY-MM-DDTHH:MM:SS.mmmZ, a real date.
pub fn is_time(s: &str) -> bool {
    let b = s.as_bytes();
    let n = |r: std::ops::Range<usize>| {
        b[r].iter().try_fold(0u32, |a, c| c.is_ascii_digit().then(|| a * 10 + u32::from(c - b'0')))
    };
    let seps = [(4, b'-'), (7, b'-'), (10, b'T'), (13, b':'), (16, b':'), (19, b'.'), (23, b'Z')];
    let all = || Some((n(0..4)?, n(5..7)?, n(8..10)?, n(11..13)?, n(14..16)?, n(17..19)?, n(20..23)?));
    let ok = b.len() == 24 && seps.iter().all(|(i, c)| b[*i] == *c);
    let Some((y, mo, d, h, mi, se, _)) = ok.then(all).flatten() else { return false };
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let days = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    (1..=12).contains(&mo) && (1..=days[mo as usize - 1]).contains(&d) && h < 24 && mi < 60 && se < 60
}
/// Milliseconds since 1970 of a time (0 when it is not one).
pub fn time_ms(t: &str) -> i64 {
    if !is_time(t) {
        return 0;
    }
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

fn time(v: &J, k: &str) -> Option<i64> {
    v.str(k).filter(|t| is_time(t)).map(time_ms)
}
fn nonempty(v: &J, k: &str) -> bool {
    v.str(k).is_some_and(|x| !x.is_empty())
}
fn hex64(v: Option<&str>) -> bool {
    v.is_some_and(|h| h.len() == 64 && h.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')))
}
fn is_null(v: Option<&J>) -> bool {
    matches!(v, None | Some(J::Null))
}
fn strs(v: Option<&J>) -> bool {
    matches!(v, Some(J::Arr(a)) if a.iter().all(|x| x.as_str().is_some_and(|t| !t.is_empty())))
}
fn key_entry(k: &J) -> bool {
    nonempty(k, "kid")
        && k.str("alg").is_some_and(|a| ALGS.contains(&a))
        && k.str("spki").and_then(unb64u).is_some()
        && time(k, "valid_from_time").is_some()
        && k.get("retired_time").is_none_or(|r| r.as_str().is_some_and(is_time))
}
fn leg_line(l: &J) -> bool {
    l.str("corr").is_some()
        && hex64(l.str("req_hash"))
        && (is_null(l.get("act_hash")) || hex64(l.str("act_hash")))
        && l.str("disposition").is_some_and(|d| DISPOSITIONS.contains(&d))
        && (is_null(l.get("units")) || l.uint("units").is_some())
        && (is_null(l.get("amount")) || l.int("amount").is_some())
        && time(l, "t").is_some()
}

/// The shape a customer-signed body must have (FORMAT.md 20.168 a to d, h, i): JCS, v 1, the
/// kind, a tenant, iat, key_size and the kind's own fields. Returns the parsed body.
pub fn check_body(text: &str, kind: &str) -> Result<J, String> {
    let b = parse(text).map_err(|e| format!("body: {e}"))?;
    ensure!(is_jcs(text), "body is not JCS".into());
    let (iat, exp) = (time(&b, "iat"), time(&b, "exp"));
    let common = b.int("v") == Some(1)
        && b.str("kind") == Some(kind)
        && nonempty(&b, "tenant")
        && b.uint("key_size").is_some()
        && iat.is_some();
    ensure!(common, format!("body v, kind {kind}, tenant, iat or key_size"));
    let window = matches!((iat, exp), (Some(i), Some(e)) if i < e);
    let empty = J::Null;
    let at = |k: &str| b.get(k).unwrap_or(&empty);
    let ok = match kind {
        "partner_card" => {
            window
                && nonempty(&b, "org_name")
                && b.str("interconnect_url")
                    .is_some_and(|u| u.starts_with("https://") || u.starts_with("http://"))
                && b.arr("keys").is_some_and(|k| !k.is_empty() && k.iter().all(key_entry))
        }
        "ic_agreement" => {
            let (p, c) = (at("partner"), at("clearing"));
            let scope = |x: &J| x.str("service").is_some() && strs(x.get("tools"));
            nonempty(&b, "id")
                && nonempty(p, "tenant")
                && hex64(p.str("card_pin"))
                && b.str("direction").is_some_and(|d| DIRECTIONS.contains(&d))
                && strs(b.get("agents"))
                && b.arr("scope").is_some_and(|l| l.iter().all(scope))
                && c.str("cadence").is_some_and(|d| CADENCES.contains(&d))
                && c.uint("dispute_days").is_some()
                && b.str("passport_profile").is_some_and(|d| PROFILES.contains(&d))
                && b.str("state").is_some_and(|d| STATES.contains(&d))
        }
        "ic_gate_key" => {
            window
                && exp.unwrap_or(0) - iat.unwrap_or(0) <= GATE_KEY_MAX_MS
                && nonempty(&b, "gate_id")
                && b.str("pub").and_then(unb64u).is_some_and(|k| k.len() == 32)
        }
        "ic_legs" => {
            let lines = b.arr("lines");
            let p = at("period");
            nonempty(&b, "agreement_id")
                && time(p, "from").is_some()
                && time(p, "to").is_some()
                && lines.is_some_and(|l| l.iter().all(leg_line))
                && b.uint("count") == lines.map(|l| l.len() as u64)
                && b.int("sum").is_some()
                && (is_null(b.get("prev_file_hash")) || hex64(b.str("prev_file_hash")))
        }
        "ic_clearing" => {
            nonempty(&b, "agreement_id")
                && at("counts").is_obj()
                && b.arr("lines").is_some()
                && hex64(at("legs").str("ours"))
                && hex64(at("legs").str("theirs"))
        }
        _ => return Err(format!("unknown kind {kind}")),
    };
    ensure!(ok, format!("body fields of {kind}"));
    Ok(b)
}

/// A public-keys file (FORMAT.md 10.3) made from a card body's keys.
pub fn card_keys(card: &J) -> J {
    let tenant = card.get("tenant").cloned().unwrap_or(J::Null);
    let keys = card.get("keys").cloned().unwrap_or(J::Arr(vec![]));
    J::Obj(vec![("tenant".into(), tenant), ("customer_keys".into(), keys)])
}

struct Sig {
    kid: String,
    alg: String,
    sig: Vec<u8>,
}

/// The signatures of a document: each a live alg (else unknown_alg) with kid and sig.
fn sigs(d: &J, at: &'static str) -> R<Vec<Sig>> {
    let list = d.arr("sigs").ok_or_else(|| input(at, "bad_encoding", "sigs is not a list"))?;
    let mut out = vec![];
    for g in list {
        let alg = g.str("alg").filter(|a| ALGS.contains(a));
        let alg = alg.ok_or_else(|| input(at, "unknown_alg", format!("alg {:?}", g.get("alg"))))?;
        match (g.str("kid"), g.str("sig").and_then(unb64u)) {
            (Some(kid), Some(sig)) => out.push(Sig { kid: kid.into(), alg: alg.into(), sig }),
            _ => return Err(input(at, "bad_encoding", "sigs: bad signature object")),
        }
    }
    Ok(out)
}

/// Every customer key of `keys` in force at `iat` (FORMAT.md 20.144 g, 20.211 a) signed
/// `msg`, and no other key did.
fn signed(keys: &J, iat: &str, msg: &[u8], sigs: &[Sig], at: &'static str) -> R<()> {
    let from = |k: &J| k.str("valid_from_time").is_some_and(|f| f <= iat);
    let until = |k: &J| {
        k.str("retired_time").is_none_or(|r| iat < r) && k.str("not_trusted_after").is_none_or(|n| iat <= n)
    };
    let live: Vec<&J> =
        keys.arr("customer_keys").unwrap_or(&[]).iter().filter(|k| from(k) && until(k)).collect();
    for g in sigs {
        let Some(k) = live.iter().find(|k| k.str("kid") == Some(&g.kid)) else {
            return Err(fail(at, "key_not_in_force", format!("kid {} is not in force at {iat}", g.kid)));
        };
        if k.str("alg") != Some(&g.alg) || !spki_verify(&g.alg, k.str("spki").unwrap_or(""), msg, &g.sig) {
            return Err(fail(at, "bad_signature", format!("signature by {} does not check", g.kid)));
        }
    }
    let unsigned = live.iter().find(|k| !sigs.iter().any(|g| k.str("kid") == Some(&g.kid)));
    if sigs.is_empty() || unsigned.is_some() {
        let who = unsigned.and_then(|k| k.str("kid")).unwrap_or("any key in force");
        return Err(fail(at, "missing_signature", format!("no signature by {who}")));
    }
    Ok(())
}

fn object(data: &[u8], at: &'static str) -> R<J> {
    let t = std::str::from_utf8(data).map_err(|_| input(at, "bad_encoding", "not UTF-8"))?;
    let d = parse(t.trim_end()).map_err(|e| input(at, "bad_encoding", e))?;
    ensure!(d.is_obj(), input(at, "bad_encoding", "not a JSON object"));
    Ok(d)
}

/// Reads a customer-signed document of `kind` and checks its signatures against the keys of
/// `keys` in force at its iat (FORMAT.md 20.168 a). Returns the body.
pub fn read_document(data: &[u8], kind: &str, at: &'static str, keys: &J) -> R<J> {
    let d = object(data, at)?;
    ensure!(
        d.str("format") == Some(FORMAT) && d.int("v") == Some(1),
        input(at, "unsupported_version", "format or v")
    );
    let text = d.str("body").ok_or_else(|| input(at, "bad_encoding", "body is not a string"))?;
    let b = check_body(text, kind).map_err(|m| input(at, "bad_encoding", m))?;
    let sigs = sigs(&d, at)?;
    ensure!(keys.str("tenant") == b.str("tenant"), fail(at, "tenant_mismatch", "signed for another tenant"));
    signed(keys, b.str("iat").unwrap_or(""), &message(kind, text), &sigs, at)?;
    Ok(b)
}

/// The body of a card, its signatures not yet checked (to find the keys it names).
fn card_claims(data: &[u8]) -> R<J> {
    let d = object(data, "card")?;
    check_body(d.str("body").unwrap_or(""), "partner_card").map_err(|m| input("card", "bad_encoding", m))
}

/// A partner card checks against its own keys; with `at`, it has not expired then.
pub fn verify_card(data: &[u8], at: Option<i64>) -> R<J> {
    let b = read_document(data, "partner_card", "card", &card_keys(&card_claims(data)?))?;
    ensure!(
        at.is_none_or(|t| t < time(&b, "exp").unwrap_or(0)),
        fail("card", "expired", "the partner card has expired")
    );
    Ok(b)
}

/// A Gate key certificate checks against the card's keys and is in its window at `at`.
fn verify_gate_cert(data: &[u8], card: &J, at: i64) -> R<J> {
    let b = read_document(data, "ic_gate_key", "gate_cert", &card_keys(card))?;
    ensure!(
        at < time(&b, "exp").unwrap_or(0),
        fail("gate_cert", "expired", "the Gate key certificate has expired")
    );
    ensure!(
        at + SKEW_MS >= time(&b, "iat").unwrap_or(0),
        fail("gate_cert", "not_yet_valid", "the Gate key is not valid yet")
    );
    Ok(b)
}

/// An attestation header value: base64url of the JCS {"body", "sig"}. Returns the body text,
/// the body and the 64-byte Ed25519 signature.
pub fn read_attestation(header: &str, kind: &str, at: &'static str) -> R<(String, J, Vec<u8>)> {
    let raw = unb64u(header.trim()).ok_or_else(|| input(at, "bad_encoding", "not base64url"))?;
    let o = object(&raw, at)?;
    let (Some(body), Some(sig)) = (o.str("body"), o.str("sig").and_then(unb64u)) else {
        return Err(input(at, "bad_encoding", "body or sig"));
    };
    let b = parse(body)
        .ok()
        .filter(|_| is_jcs(body))
        .ok_or_else(|| input(at, "bad_encoding", "body is not JCS"))?;
    let head = b.int("v") == Some(1) && b.str("kind") == Some(kind) && time(&b, "iat").is_some();
    ensure!(head, input(at, "unsupported_version", "v, kind or iat"));
    let shaped = if kind == "ic_request" {
        ["agreement_id", "from_tenant", "to_partner", "agent_id", "corr"].iter().all(|k| nonempty(&b, k))
            && ["passport_hash", "request_digest", "gate_cert"].iter().all(|k| hex64(b.str(k)))
            && time(&b, "exp").is_some()
            && b.str("nonce").and_then(unb64u).is_some_and(|n| n.len() == 16)
    } else {
        hex64(b.str("req_hash"))
            && hex64(b.str("gate_cert"))
            && b.str("disposition").is_some_and(|d| DISPOSITIONS.contains(&d))
            && b.str("rules_digest").is_some()
            && rating_shaped(&b)
    };
    ensure!(shaped && sig.len() == 64, input(at, "bad_encoding", format!("fields of {kind}")));
    Ok((body.to_string(), b, sig))
}

/// FORMAT.md 20.168 t: an action attestation's rating: units, amount (minor units) and
/// currency (three upper-case letters), all three or none, on an allowed call only.
fn rating_shaped(b: &J) -> bool {
    let has = ["units", "amount", "currency"].map(|k| b.get(k).is_some());
    if has == [false; 3] {
        return true;
    }
    has == [true; 3]
        && b.str("disposition") == Some("allowed")
        && b.uint("units").is_some()
        && b.uint("amount").is_some()
        && b.str("currency").is_some_and(|c| c.len() == 3 && c.bytes().all(|x| x.is_ascii_uppercase()))
}

fn ed_verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    <[u8; 32]>::try_from(pk).is_ok_and(|k| Cose::Ed25519(k).verify(msg, sig))
}

/// The signed passport documents (FORMAT.md 20.144): the body, its signatures by every key in
/// force at its iat, and its window at `now`.
fn passport_doc(data: &[u8], kind: &str, at: &'static str, keys: &J, now: i64) -> R<J> {
    let d = object(data, at)?;
    ensure!(
        d.str("format") == Some("trugrant-passport") && d.int("v") == Some(1),
        input(at, "unsupported_version", "format or v")
    );
    let text = d.str("body").filter(|t| is_jcs(t)).unwrap_or("");
    let b = parse(text).unwrap_or(J::Null);
    let fields = match kind {
        "passport" => {
            nonempty(&b, "agent_id") && b.uint("bundle_version").is_some() && nonempty(&b, "bundle_hash")
        }
        _ => b.arr("revoked").is_some_and(|r| r.iter().all(|x| x.str("agent_id").is_some())),
    };
    let (iat, exp) = (b.str("iat").unwrap_or(""), b.str("exp").unwrap_or(""));
    let shaped = fields
        && is_time(iat)
        && is_time(exp)
        && iat < exp
        && b.int("v") == Some(1)
        && b.str("kind") == Some(kind)
        && nonempty(&b, "tenant")
        && b.uint("key_size").is_some();
    ensure!(shaped, input(at, "bad_encoding", format!("body is not JCS with the {kind} fields")));
    let sigs = sigs(&d, at)?;
    ensure!(
        keys.str("tenant") == b.str("tenant"),
        fail(at, "tenant_mismatch", "the keys are another tenant's")
    );
    signed(keys, iat, &message(kind, text), &sigs, at)?;
    ensure!(now < time_ms(exp), fail(at, "expired", format!("expired at {exp}")));
    ensure!(
        now + PASSPORT_SKEW_MS >= time_ms(iat),
        fail(at, "not_yet_valid", format!("issued at {iat}, after the time checked"))
    );
    Ok(b)
}

/// What the request check takes: the partner card, the passport, the status list (if held),
/// the Gate key certificate, the TG-IC-Request value, the request as received (method LF
/// target LF body), this side's tenant, the nonces already seen and the time.
pub struct Request<'a> {
    pub card: &'a [u8],
    pub passport: &'a [u8],
    pub status: Option<&'a [u8]>,
    pub gate_cert: &'a [u8],
    pub attestation: &'a str,
    pub request: &'a [u8],
    pub to: &'a str,
    pub seen: &'a [String],
    pub at: i64,
}

/// FORMAT.md 20.168 f, in order: the card; the attestation; the Gate certificate (the one
/// named, by the card's keys, in its window); the attestation's signature; the partners; the
/// window; the request digest; the passport (named, by the card's keys, in time, not revoked)
/// and its agent; the nonce not seen before. The PASS line.
pub fn check_request(i: &Request) -> R<String> {
    let card = verify_card(i.card, Some(i.at))?;
    let (body, b, sig) = read_attestation(i.attestation, "ic_request", "request")?;
    let s = |k: &str| b.str(k).unwrap_or("").to_string();
    ensure!(
        s("gate_cert") == hash_hex(trim(i.gate_cert)),
        fail("gate_cert", "hash_mismatch", "not the certificate the attestation names")
    );
    let cert = verify_gate_cert(i.gate_cert, &card, i.at)?;
    let pk = unb64u(cert.str("pub").unwrap_or("")).unwrap_or_default();
    ensure!(
        ed_verify(&pk, &message("ic_request", &body), &sig),
        fail("request", "bad_signature", "the attestation signature does not check")
    );
    ensure!(
        b.str("from_tenant") == card.str("tenant"),
        fail("request", "wrong_partner", "from_tenant is not the card's tenant")
    );
    ensure!(
        s("to_partner") == i.to,
        fail("request", "wrong_partner", "the attestation is for another partner")
    );
    let (iat, exp) = (time_ms(&s("iat")), time_ms(&s("exp")));
    ensure!(
        exp > iat && exp - iat <= MAX_WINDOW_MS,
        input("request", "bad_encoding", "the window is longer than 300 s")
    );
    ensure!(i.at < exp, fail("request", "expired", format!("expired at {}", s("exp"))));
    ensure!(i.at + SKEW_MS >= iat, fail("request", "not_yet_valid", "issued later than the time checked"));
    ensure!(
        s("request_digest") == hash_hex(i.request),
        fail("request", "digest_mismatch", "the request is not the one attested")
    );
    ensure!(
        s("passport_hash") == hash_hex(trim(i.passport)),
        fail("passport", "hash_mismatch", "not the passport the attestation names")
    );
    let keys = card_keys(&card);
    let p = passport_doc(i.passport, "passport", "passport", &keys, i.at)?;
    if let Some(st) = i.status {
        let l = passport_doc(st, "passport_status", "status", &keys, i.at)?;
        if let Some(r) =
            l.arr("revoked").unwrap_or(&[]).iter().find(|r| r.str("agent_id") == p.str("agent_id"))
        {
            let why =
                format!("revoked ({}) since {}", r.str("state").unwrap_or(""), r.str("since").unwrap_or(""));
            return Err(fail("status", "revoked", why));
        }
    }
    ensure!(
        p.str("agent_id") == b.str("agent_id"),
        fail("passport", "agent_mismatch", "the passport is another agent's")
    );
    ensure!(!i.seen.contains(&s("nonce")), fail("request", "replay", "the nonce was seen before"));
    Ok(format!(
        "PASS interconnect from={} agent={} agreement={} corr={}",
        s("from_tenant"),
        s("agent_id"),
        s("agreement_id"),
        s("corr")
    ))
}

/// FORMAT.md 20.168 e: the answer's action attestation (TG-IC-Action) against the partner's
/// card and Gate certificate, answering the request attestation sent. The PASS line.
pub fn check_action(header: &str, gate_cert: &[u8], card: &[u8], request: &str, at: i64) -> R<String> {
    let card = verify_card(card, Some(at))?;
    let (body, b, sig) = read_attestation(header, "ic_action", "action")?;
    ensure!(
        b.str("gate_cert") == Some(&hash_hex(trim(gate_cert))),
        fail("gate_cert", "hash_mismatch", "not the certificate the attestation names")
    );
    let cert = verify_gate_cert(gate_cert, &card, at)?;
    let pk = unb64u(cert.str("pub").unwrap_or("")).unwrap_or_default();
    ensure!(
        ed_verify(&pk, &message("ic_action", &body), &sig),
        fail("action", "bad_signature", "the attestation signature does not check")
    );
    let (req_body, _, _) = read_attestation(request, "ic_request", "request")?;
    ensure!(
        b.str("req_hash") == Some(&hash_hex(req_body.as_bytes())),
        fail("action", "req_mismatch", "the answer names another request")
    );
    let d = b.str("disposition").unwrap_or("");
    Ok(format!("PASS action disposition={d} act_hash={}", hash_hex(body.as_bytes())))
}

/// A customer-signed document of `kind` against the card's keys (the card's own signatures
/// checked; not its expiry: a document of an earlier period is checked against the card that
/// held then). The PASS line.
pub fn check_document(doc: &[u8], card: &[u8], kind: &str) -> R<String> {
    ensure!(KINDS.contains(&kind), input("document", "unknown_kind", format!("kind {kind}")));
    let c = verify_card(card, None)?;
    let b = read_document(doc, kind, "document", &card_keys(&c))?;
    Ok(format!("PASS document kind={kind} tenant={}", b.str("tenant").unwrap_or("")))
}

const USAGE: &str = "usage: tg-interconnect-verify request <card.json> <passport.json> <gate-cert.json> \
<request-attestation.txt> <request.bin> --to <tenant> [--status <status.json>] [--seen <seen.json>] [--at <time>]
       tg-interconnect-verify action <card.json> <gate-cert.json> <action.txt> <request-attestation.txt> [--at <time>]
       tg-interconnect-verify document <document.json> <card.json> --kind <kind>
       tg-interconnect-verify clearing <ours.json> <theirs.json> [--report <path>]";

/// Runs one command: the stdout line and the exit code, or what goes to stderr (exit 2).
pub fn run(args: &[String]) -> Result<(String, u8), String> {
    let (mut pos, mut opt) = (vec![], std::collections::BTreeMap::new());
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.strip_prefix("--") {
            Some(k @ ("to" | "status" | "seen" | "at" | "kind" | "report")) => {
                opt.insert(k, it.next().ok_or(format!("--{k} needs a value"))?.as_str());
            }
            Some(k) => return Err(format!("unknown option --{k}\n{USAGE}")),
            None => pos.push(a.as_str()),
        }
    }
    let read = |f: &str| std::fs::read(f).map_err(|e| format!("cannot read {f}: {e}"));
    let text = |f: &str| read(f).and_then(|b| String::from_utf8(b).map_err(|_| format!("{f} is not UTF-8")));
    let clock =
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis());
    let at = match opt.get("at") {
        Some(t) if is_time(t) => time_ms(t),
        Some(_) => return Err("--at needs a time like 2026-12-24T10:00:00.000Z".into()),
        None => clock as i64,
    };
    let r = match pos.as_slice() {
        ["request", card, passport, cert, att, req] => {
            let to = opt.get("to").ok_or(format!("request needs --to <tenant>\n{USAGE}"))?;
            let seen: Vec<String> = match opt.get("seen") {
                Some(f) => match parse(text(f)?.trim_end()) {
                    Ok(J::Arr(a)) => a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect(),
                    _ => return Err(format!("{f}: a JSON list of nonces")),
                },
                None => vec![],
            };
            let status = opt.get("status").map(|f| read(f)).transpose()?;
            let (card, passport, cert, att, req) =
                (read(card)?, read(passport)?, read(cert)?, text(att)?, read(req)?);
            check_request(&Request {
                card: &card,
                passport: &passport,
                status: status.as_deref(),
                gate_cert: &cert,
                attestation: att.trim_end(),
                request: &req,
                to,
                seen: &seen,
                at,
            })
        }
        ["action", card, cert, act, req] => {
            check_action(text(act)?.trim_end(), &read(cert)?, &read(card)?, text(req)?.trim_end(), at)
        }
        ["document", doc, card] => {
            let kind = opt.get("kind").ok_or(format!("document needs --kind <kind>\n{USAGE}"))?;
            check_document(&read(doc)?, &read(card)?, kind)
        }
        ["clearing", ours, theirs] => {
            let (line, report, exit) = clearing::run(&read(ours)?, &read(theirs)?);
            if let Some(p) = opt.get("report") {
                std::fs::write(p, report + "\n").map_err(|e| format!("cannot write report {p}: {e}"))?;
            }
            return Ok((line, exit));
        }
        _ => return Err(USAGE.into()),
    };
    Ok(match r {
        Ok(line) => (line, 0),
        Err(f) => (f.line(), f.exit),
    })
}
