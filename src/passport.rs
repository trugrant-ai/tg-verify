//! tg-verify passport (FORMAT.md 20.144): an agent passport, and the tenant's signed status
//! list when given, against the public-keys file, offline.

use crate::check::{is_time, read_keys, sigs, time_ms};
use crate::crypto::spki_verify;
use crate::json::{is_jcs, parse, J};

type E = (u8, &'static str, &'static str, String); // exit (1 FAIL, 2 bad input), where, code, message

/// Reads a document of `kind` and checks its tenant and signatures (20.144 g); its body.
fn doc(data: &[u8], kind: &str, at: &'static str, pk: &J) -> Result<J, E> {
    let no = |c, m: String| (2, at, c, m);
    let d = std::str::from_utf8(data).ok().and_then(|t| parse(t.trim_end()).ok()).filter(J::is_obj);
    let d = d.ok_or_else(|| no("bad_encoding", "not a JSON object".into()))?;
    ensure!(d.str("format") == Some("trugrant-passport") && d.int("v") == Some(1) =>
        no("unsupported_version", "format or v".into()));
    let text = d.str("body").filter(|t| is_jcs(t)).unwrap_or("");
    let b = parse(text).unwrap_or(J::Null);
    let (iat, exp, s) =
        (b.str("iat").unwrap_or(""), b.str("exp").unwrap_or(""), |k| b.str(k).is_some_and(|t| !t.is_empty()));
    let fields = match kind {
        "passport" => s("agent_id") && b.uint("bundle_version").is_some() && s("bundle_hash"),
        _ => b.arr("revoked").is_some_and(|r| r.iter().all(|x| x.str("agent_id").is_some())),
    };
    let times = is_time(iat) && is_time(exp) && iat < exp;
    let shaped = fields && times && b.int("v") == Some(1) && b.str("kind") == Some(kind) && s("tenant");
    ensure!(shaped && b.uint("key_size").is_some() =>
        no("bad_encoding", format!("body is not JCS with the {kind} fields")));
    let sigs = sigs(0, &d, "sigs", false).map_err(|f| no(f.code, f.message))?;
    let fail = |c, m: String| Err((1, at, c, m));
    if pk.str("tenant") != b.str("tenant") {
        return fail("tenant_mismatch", "the public-keys file is for another tenant".into());
    }
    let from = |k: &J| k.str("valid_from_time").is_some_and(|f| f <= iat);
    // FORMAT.md 20.210 a: not live after its not-trusted time either.
    let until = |k: &J| {
        k.str("retired_time").is_none_or(|r| iat < r) && k.str("not_trusted_after").is_none_or(|n| iat <= n)
    };
    let live: Vec<&J> =
        pk.arr("customer_keys").unwrap_or(&[]).iter().filter(|k| from(k) && until(k)).collect();
    let msg = [b"TG-PASSPORT-V1\n".as_slice(), text.as_bytes()].concat();
    for g in &sigs {
        let Some(k) = live.iter().find(|k| k.str("kid") == Some(&g.kid)) else {
            return fail("key_not_in_force", format!("kid {} is not in force at {iat}", g.kid));
        };
        if k.str("alg") != Some(&g.alg) || !spki_verify(&g.alg, k.str("spki").unwrap_or(""), &msg, &g.sig) {
            return fail("bad_signature", format!("signature by {} does not check", g.kid));
        }
    }
    let unsigned =
        live.iter().find(|k| !sigs.iter().any(|g| k.str("kid") == Some(&g.kid))).map(|k| k.str("kid"));
    match unsigned {
        None if !sigs.is_empty() => Ok(b),
        k => fail("missing_signature", format!("no signature by {}", k.flatten().unwrap_or("any key"))),
    }
}
/// Fails unless iat - 5 min <= now < exp.
fn window(b: &J, at: &'static str, now: i64) -> Result<(), E> {
    let t = |k| b.str(k).unwrap_or("");
    ensure!(now < time_ms(t("exp")), (1, at, "expired", format!("expired at {}", t("exp"))));
    ensure!(now + 300_000 >= time_ms(t("iat")) =>
        (1, at, "not_yet_valid", format!("issued at {}, after the time checked", t("iat"))));
    Ok(())
}

fn check(p: &[u8], k: &[u8], st: Option<Vec<u8>>, now: i64) -> Result<String, E> {
    let pk = read_keys(k).map_err(|f| (2, "public-keys", f.code, f.message))?;
    let b = doc(p, "passport", "passport", &pk)?;
    window(&b, "passport", now)?;
    let s = |v: &J, k| v.str(k).unwrap_or("").to_string();
    let mut line = format!("PASS passport tenant={} agent={}", s(&b, "tenant"), s(&b, "agent_id"));
    line += &format!(" bundle={} exp={}", b.uint("bundle_version").unwrap_or(0), s(&b, "exp"));
    if let Some(st) = st {
        let l = doc(&st, "passport_status", "status", &pk)?;
        window(&l, "status", now)?;
        let rev = l.arr("revoked").unwrap_or(&[]);
        if let Some(r) = rev.iter().find(|r| r.str("agent_id") == b.str("agent_id")) {
            let why = format!("revoked ({}) since {}", s(r, "state"), s(r, "since"));
            return Err((1, "status", "revoked", why));
        }
        line += &format!(" status={}", s(&l, "iat"));
    }
    Ok(line)
}

const USAGE: &str =
    "usage: tg-verify passport <passport.json> <public-keys.json> [--status <status.json>] [--at <time>]";

pub fn run(args: &[String]) -> Result<(String, u8), String> {
    let (mut pos, mut status, mut at, mut it) = (vec![], None, None, args.iter());
    while let Some(a) = it.next() {
        match a.as_str() {
            "--status" => status = Some(it.next().ok_or("--status needs a file")?),
            "--at" => at = Some(it.next().filter(|t| is_time(t)).ok_or("--at needs a contract time")?),
            _ => pos.push(a),
        }
    }
    let [p, k] = pos.as_slice() else { return Err(USAGE.into()) };
    let read = |f: &str| std::fs::read(f).map_err(|e| format!("cannot read {f}: {e}"));
    let st = status.map(|s| read(s)).transpose()?;
    let clock =
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis());
    let now = at.map_or(clock as i64, |t| time_ms(t));
    Ok(match check(&read(p)?, &read(k)?, st, now) {
        Ok(line) => (line, 0),
        Err((c, at, code, m)) => (format!("{} {at} {code}: {m}", ["", "FAIL", "BAD_INPUT"][c as usize]), c),
    })
}
