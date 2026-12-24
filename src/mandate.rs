//! tg-verify mandate (FORMAT.md V-11, contract 20.194 h): a signed task mandate, its signer's
//! proof and each hand-off, which may only narrow the one before it, against the public-keys
//! file, offline.

use crate::check::{approval, is_time, passkey, read_keys, sigs, strings, time_ms};
use crate::crypto::{hex, p256_spki_verify, sha256, spki_verify, unb64u};
use crate::json::{is_jcs, parse, J};
use crate::passport::{files, out, signed, window, E};
use crate::tlog::has_exactly;
#[rustfmt::skip]
const BODY: [&str; 13] = ["v", "kind", "tenant", "mandate_id", "agent_id", "goal", "limits", "signer",
    "person_id", "idp_sub", "iat", "exp", "key_size"];
#[rustfmt::skip]
const STEP: [&str; 13] = ["v", "kind", "tenant", "mandate_id", "parent_hash", "from_agent", "from_session",
    "to_agent", "goal", "limits", "iat", "exp", "depth"];
const UNBOUND: &str = "the passkey has no binding (the genesis first admin, or a tenant not on signed \
    bundles): check this mandate with the record export";
fn input(m: &str) -> E {
    (2, "proof", "bad_encoding", m.into())
}
fn fail(code: &'static str, m: impl Into<String>) -> E {
    (1, "proof", code, m.into())
}
/// JCS text of an object with exactly `keys`, v 1 and `kind`.
fn jcs_obj(t: &str, keys: &[&str], kind: &str) -> Option<J> {
    let v = parse(t).ok().filter(|v| is_jcs(t) && has_exactly(v, keys))?;
    (v.int("v") == Some(1) && v.str("kind") == Some(kind)).then_some(v)
}
/// iat before exp, both FORMAT.md 3.3 times, at most seven days apart; in milliseconds.
fn span(v: &J) -> Option<(i64, i64)> {
    let (i, e) = (v.str("iat").filter(|t| is_time(t))?, v.str("exp").filter(|t| is_time(t))?);
    let (i, e) = (time_ms(i), time_ms(e));
    (i < e && e - i <= 7 * 86_400_000).then_some((i, e))
}
fn goal_ok(g: &str) -> bool {
    (1..=1000).contains(&g.chars().count())
}
/// max_calls or max_records: a count, or Some(None) for the stated "none".
fn cap(v: Option<&J>) -> Option<Option<i64>> {
    match v? {
        J::Str(s) if s == "none" => Some(None),
        J::Int(n) if *n >= 0 => Some(Some(*n)),
        _ => None,
    }
}
/// 20.194 b, k: every limits and scope key present, "no limit" stated ("none", "any").
fn limits_ok(l: &J) -> bool {
    let list = |v: Option<&J>| strings(v).is_some_and(|a| (1..=50).contains(&a.len()));
    let scope = |s: &J| {
        has_exactly(s, &["channel", "server_or_service", "tools_or_operations", "targets"])
            && matches!(s.get("channel"), Some(J::Null | J::Str(_)))
            && s.str("server_or_service").is_some_and(|x| !x.is_empty())
            && list(s.get("tools_or_operations"))
            && (s.str("targets") == Some("any") || list(s.get("targets")))
    };
    let code = |c: &str| c.len() == 3 && c.bytes().all(|b| b.is_ascii_uppercase());
    let money = |a: &J| has_exactly(a, &["amount", "currency"]) && a.uint("amount").is_some();
    let amount = |a: &J| a.as_str() == Some("none") || money(a) && a.str("currency").is_some_and(code);
    let keys = ["task", "access", "scopes", "max_calls", "max_records", "amount_limit"];
    has_exactly(l, &keys)
        && (l.get("task") == Some(&J::Null) || l.str("task").is_some_and(|t| !t.is_empty()))
        && matches!(l.str("access"), Some("read" | "write"))
        && l.arr("scopes").is_some_and(|s| (1..=50).contains(&s.len()) && s.iter().all(scope))
        && cap(l.get("max_calls")).is_some()
        && cap(l.get("max_records")).is_some()
        && l.get("amount_limit").is_some_and(amount)
}
/// The body (20.194 a): JCS of kind task_mandate with every field well formed.
fn body(t: &str) -> Option<J> {
    let b = jcs_obj(t, &BODY, "task_mandate")?;
    let ne = |k| b.str(k).is_some_and(|x| !x.is_empty());
    let id = b.str("mandate_id").and_then(|m| m.strip_prefix("tgm_")).is_some_and(|r| {
        r.len() == 22 && r.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    });
    let sg = b.get("signer").filter(|g| has_exactly(g, &["kind", "id"]))?;
    let (null, text) = (|k| b.get(k) == Some(&J::Null), |k| b.str(k).is_some());
    let shaped = match sg.str("kind")? {
        "person" => b.str("person_id") == sg.str("id") && null("idp_sub") && null("key_size"),
        "service" => null("person_id") && null("idp_sub") && null("key_size"),
        "template" => text("person_id") && text("idp_sub") && b.uint("key_size").is_some(),
        _ => false,
    };
    let ok = ne("tenant") && ne("agent_id") && id && b.str("goal").is_some_and(goal_ok);
    let ok = ok && sg.str("id").is_some_and(|i| !i.is_empty()) && shaped && span(&b).is_some();
    (ok && b.get("limits").is_some_and(limits_ok)).then_some(b)
}
/// A hand-off element (20.194 c), every field well formed.
fn step(t: &str) -> Option<J> {
    let d = jcs_obj(t, &STEP, "task_mandate_delegation")?;
    let ne = |k| d.str(k).is_some_and(|x| !x.is_empty());
    let goal = d.get("goal") == Some(&J::Null) || d.str("goal").is_some_and(goal_ok);
    let ok = ["tenant", "mandate_id", "parent_hash", "from_session"].iter().all(|k| d.str(k).is_some());
    let ok =
        ok && ne("from_agent") && ne("to_agent") && d.uint("depth").is_some_and(|n| (1..=8).contains(&n));
    (ok && goal && span(&d).is_some() && d.get("limits").is_some_and(limits_ok)).then_some(d)
}
/// decide()'s glob: "*" matches any run of characters.
fn glob(p: &str, s: &str) -> bool {
    let parts: Vec<&str> = p.split('*').collect();
    let (first, last) = (parts[0], parts[parts.len() - 1]);
    if parts.len() == 1 || !s.starts_with(first) || !s.ends_with(last) || s.len() < first.len() + last.len() {
        return p == s;
    }
    let mut rest = &s[first.len()..s.len() - last.len()];
    parts[1..parts.len() - 1].iter().all(|m| rest.find(m).map(|i| rest = &rest[i + m.len()..]).is_some())
}
/// Parent glob `p` covers every string child glob `c` matches (20.194 c): "*", equal, a child
/// with no "*" that `p` matches, or two prefix globs with the child's prefix the longer.
fn covers(p: &str, c: &str) -> bool {
    fn pre(g: &str) -> Option<&str> {
        g.strip_suffix('*').filter(|x| !x.contains('*'))
    }
    let prefix = matches!((pre(p), pre(c)), (Some(a), Some(b)) if b.starts_with(a));
    p == "*" || p == c || (!c.contains('*') && glob(p, c)) || prefix
}
/// 20.194 c, k: child limits `c` narrower than or equal to parent limits `p`.
fn narrower(c: &J, p: &J) -> Result<(), &'static str> {
    let all = |p: Option<Vec<&str>>, c: Option<Vec<&str>>| {
        let p = p.unwrap_or_default();
        c.unwrap_or_default().iter().all(|c| p.iter().any(|p| covers(p, c)))
    };
    let globs = |s: &J, c: &J, k| all(strings(s.get(k)), strings(c.get(k)));
    let scope = |s: &J, c: &J| {
        let ss = |v: &J| v.str("server_or_service").unwrap_or("").to_string();
        (s.get("channel") == Some(&J::Null) || s.get("channel") == c.get("channel"))
            && (s.str("targets") == Some("any") || c.str("targets").is_none() && globs(s, c, "targets"))
            && covers(&ss(s), &ss(c))
            && globs(s, c, "tools_or_operations")
    };
    let (ps, cs) = (p.arr("scopes").unwrap_or(&[]), c.arr("scopes").unwrap_or(&[]));
    let no_more = |k| cap(p.get(k)).flatten().is_none_or(|a| cap(c.get(k)).flatten().is_some_and(|b| b <= a));
    let (pa, ca) = (p.get("amount_limit").unwrap_or(&J::Null), c.get("amount_limit").unwrap_or(&J::Null));
    let amount = pa.as_str() == Some("none")
        || ca.str("currency") == pa.str("currency") && ca.uint("amount") <= pa.uint("amount");
    let checks = [
        (c.get("task") == p.get("task"), "the task differs from the parent's"),
        (p.str("access") == Some("write") || c.str("access") == Some("read"), "the access is wider"),
        (cs.iter().all(|c| ps.iter().any(|s| scope(s, c))), "a scope is not inside a parent scope"),
        (no_more("max_calls"), "max_calls is wider than the parent's"),
        (no_more("max_records"), "max_records is wider than the parent's"),
        (amount, "amount_limit is dropped, in another currency or higher than the parent's"),
    ];
    checks.iter().find(|x| !x.0).map_or(Ok(()), |x| Err(x.1))
}
/// A passkey assertion `o` (statement, person_id, webauthn; FORMAT.md 4.3, the origin not
/// checked offline) by the passkey whose binding (4.6) customer keys listed with
/// valid_from_time at or before `iat` signed. Ok: whether the binding gives role admin.
fn assertion(pk: &J, proof: &J, o: &J, iat: &str, code: &'static str) -> Result<bool, E> {
    let wa = o.get("webauthn").ok_or_else(|| input("webauthn"))?;
    let st = parse(o.str("statement").unwrap_or("")).unwrap_or(J::Null);
    let p =
        proof.get("passkey").filter(|p| **p != J::Null).ok_or_else(|| fail("binding_missing", UNBOUND))?;
    let text = p.str("binding").ok_or_else(|| input("passkey binding"))?;
    let b = parse(text).ok().filter(|_| is_jcs(text)).ok_or_else(|| input("binding is not JCS"))?;
    let kind = matches!(b.str("kind"), Some("passkey_binding" | "passkey_recover"));
    ensure!(kind && b.str("tenant") == st.str("tenant") =>
        fail("binding_bad", "not a passkey binding of this tenant"));
    let gs = sigs(0, p, "binding_sigs", false).map_err(|f| (2, "proof", f.code, f.message))?;
    let msg = [b"TG-REGISTER-V1\n".as_slice(), text.as_bytes()].concat();
    for g in &gs {
        let listed =
            |k: &&J| k.str("kid") == Some(&g.kid) && k.str("valid_from_time").is_some_and(|f| f <= iat);
        let k = pk.arr("customer_keys").unwrap_or(&[]).iter().find(listed);
        let ok = |k: &J| {
            k.str("alg") == Some(&g.alg) && spki_verify(&g.alg, k.str("spki").unwrap_or(""), &msg, &g.sig)
        };
        ensure!(
            k.is_some_and(ok),
            fail("binding_bad", format!("binding signature by {}: no listed key, or bad", g.kid))
        );
    }
    ensure!(!gs.is_empty(), fail("binding_bad", "the binding has no signature"));
    let cred = b.str("credential_id").unwrap_or("").to_string();
    ensure!(wa.str("credential_id") == Some(&cred) =>
        fail("binding_bad", "the binding is for another credential"));
    let creds = [(cred, passkey(&b, b.str("person_id").unwrap_or("")))].into();
    approval(o, 0, proof.str("rp_id").unwrap_or(""), None, &creds)
        .map_err(|f| fail(code, format!("the passkey assertion does not check ({})", f.code)))?;
    Ok(strings(b.get("roles")).is_some_and(|r| r.contains(&"admin")))
}
/// An admin's approved statement of `kind` naming the signer (a registration or a template).
fn admin(pk: &J, proof: &J, b: &J, kind: &str, field: &str) -> Result<J, E> {
    let at = if kind == "mandate_signer" { "registration" } else { "template" };
    let o = proof.get(at).ok_or_else(|| input(&format!("{kind} approval")))?;
    let t = o.str("statement").ok_or_else(|| input("statement"))?;
    let st = parse(t).ok().filter(|_| is_jcs(t)).ok_or_else(|| input("statement is not JCS"))?;
    let (s, iat, person) = (|k| st.str(k).unwrap_or(""), b.str("iat").unwrap_or(""), o.str("person_id"));
    let id = b.get("signer").and_then(|g| g.str("id")).unwrap_or("");
    let named =
        s("kind") == kind && s("tenant") == b.str("tenant").unwrap_or("") && s("decision") == "approve";
    ensure!(named && s(field) == id && Some(s("person_id")) == person && s("time") <= iat =>
        fail("registration_bad", format!("not an approved {kind} of this tenant naming {id} before iat")));
    ensure!(assertion(pk, proof, o, iat, "registration_bad")? =>
        fail("registration_bad", format!("{} is not an admin", person.unwrap_or(""))));
    Ok(st)
}
/// The proof by signer kind (20.194 a, h).
fn proof(pk: &J, b: &J, text: &str, p: &J) -> Result<(), E> {
    ensure!(p.str("rp_id").is_some(), input("rp_id"));
    let agent = b.str("agent_id").unwrap_or("");
    let any = |st: &J| st.get("agents").is_none_or(|a| *a == J::Null);
    let listed =
        |st: &J| any(st) || st.arr("agents").is_some_and(|a| a.iter().any(|x| x.as_str() == Some(agent)));
    let (msg, iat) = ([b"TG-MANDATE-V1\n".as_slice(), text.as_bytes()].concat(), b.str("iat").unwrap_or(""));
    match b.get("signer").and_then(|g| g.str("kind")) {
        Some("person") => {
            let mut o = vec![("statement".into(), J::Str(text.into()))];
            o.push(("person_id".into(), b.get("person_id").cloned().unwrap_or(J::Null)));
            o.extend(p.get("webauthn").map(|w| ("webauthn".into(), w.clone())));
            assertion(pk, p, &J::Obj(o), iat, "bad_signature").map(|_| ())
        }
        Some("service") => {
            let st = admin(pk, p, b, "mandate_signer", "signer_id")?;
            ensure!(st.str("alg") == Some("ECDSA-P256"), fail("registration_bad", "the signer's alg"));
            ensure!(listed(&st) =>
                fail("signer_mismatch", format!("the signer may not give tasks to {agent}")));
            let sig = p.str("sig").ok_or_else(|| input("sig"))?;
            let ok = unb64u(sig).is_some_and(|s| p256_spki_verify(st.str("spki").unwrap_or(""), &msg, &s));
            ensure!(ok, fail("bad_signature", "the service signature does not check"));
            Ok(())
        }
        _ => {
            let gs = sigs(0, p, "sigs", false).map_err(|f| (2, "proof", f.code, f.message))?;
            let st = admin(pk, p, b, "mandate_template", "template_id")?;
            let (i, e) = span(b).unwrap_or((0, 0));
            let lim = |l: &J| limits_ok(l) && b.get("limits").is_some_and(|c| narrower(c, l).is_ok());
            let within = st.str("goal") == b.str("goal") && listed(&st) && st.get("limits").is_some_and(lim);
            let m = "the mandate is not inside its template (goal, agents, limits or max_s)";
            ensure!(
                within && e - i <= st.int("max_s").unwrap_or(0).saturating_mul(1000),
                fail("template_exceeded", m)
            );
            signed(pk, iat, &msg, &gs).map_err(|(c, m)| fail(c, m))
        }
    }
}
fn check(m: &[u8], k: &[u8], now: i64) -> Result<String, E> {
    let pk = read_keys(k).map_err(|f| (2, "public-keys", f.code, f.message))?;
    let no = |c, m: &str| (2, "mandate", c, m.to_string());
    let d = std::str::from_utf8(m).ok().and_then(|t| parse(t.trim_end()).ok()).filter(J::is_obj);
    let d = d.ok_or_else(|| no("bad_encoding", "not a JSON object"))?;
    ensure!(d.str("format") == Some("trugrant-mandate") && d.int("v") == Some(1) =>
        no("unsupported_version", "format or v"));
    let text = d.str("body").ok_or_else(|| no("bad_encoding", "body is not a string"))?;
    let b = body(text)
        .ok_or_else(|| no("bad_encoding", "body is not JCS of kind task_mandate, every field set"))?;
    let p =
        d.get("proof").filter(|p| p.is_obj()).ok_or_else(|| no("bad_encoding", "proof is not an object"))?;
    let texts = d.get("delegations").map_or(Some(vec![]), |v| strings(Some(v)));
    let texts = texts.ok_or_else(|| no("bad_encoding", "delegations is not a list of strings"))?;
    let m = "a delegation is not JCS of kind task_mandate_delegation, every field set";
    let steps: Option<Vec<J>> = texts.iter().map(|t| step(t)).collect();
    let steps = steps.ok_or_else(|| (2, "delegation", "bad_encoding", m.to_string()))?;
    let other = (1, "mandate", "tenant_mismatch", "the mandate is for another tenant".into());
    ensure!(pk.str("tenant") == b.str("tenant"), other);
    proof(&pk, &b, text, p)?;
    window(&b, "mandate", now)?;
    let (mut parent, mut hash, mut agent) = (&b, hex(&sha256(&[text.as_bytes()])), b.str("agent_id"));
    for (i, (d, t)) in steps.iter().zip(&texts).enumerate() {
        let f = |c, m: &str| (1, "delegation", c, format!("delegation {}: {m}", i + 1));
        let ms = |v: &J| time_ms(v.str("exp").unwrap_or(""));
        let same = |k| d.str(k) == b.str(k);
        let linked = same("tenant") && same("mandate_id") && d.str("parent_hash") == Some(&hash);
        ensure!(linked && d.str("from_agent") == agent && d.uint("depth") == Some(i as u64 + 1) =>
            f("broken_link", "does not follow its parent"));
        fn lim(v: &J) -> &J {
            v.get("limits").unwrap_or(&J::Null)
        }
        narrower(lim(d), lim(parent)).map_err(|m| f("wider", m))?;
        ensure!(ms(d) <= ms(parent), f("wider", "exp is later than the parent's"));
        ensure!(now < ms(d), f("expired", &format!("expired at {}", d.str("exp").unwrap_or(""))));
        (parent, hash, agent) = (d, hex(&sha256(&[t.as_bytes()])), d.str("to_agent"));
    }
    let s = |v: &J, k| v.str(k).unwrap_or("").to_string();
    let g = b.get("signer").unwrap_or(&J::Null);
    let (t, id, n) = (s(&b, "tenant"), s(&b, "mandate_id"), steps.len());
    let last = format!("agent={} delegations={n} exp={}", agent.unwrap_or(""), s(parent, "exp"));
    Ok(format!("PASS mandate tenant={t} id={id} signer={}:{} {last}", s(g, "kind"), s(g, "id")))
}
pub fn run(args: &[String]) -> Result<(String, u8), String> {
    let (m, k, _, now) =
        files(args, "usage: tg-verify mandate <mandate.json> <public-keys.json> [--at <time>]", false)?;
    Ok(out(check(&m, &k, now)))
}
