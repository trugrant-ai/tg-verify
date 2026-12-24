//! Reconciliation of two leg files (FORMAT.md 20.168 h, i): each side's lines joined on the
//! correlation id and classified agreed, mismatched (with the fields that differ),
//! one_sided_ours, one_sided_theirs or unjoined, as a clearing report counts them.

use std::collections::{BTreeMap, BTreeSet};

use crate::json::{jcs, parse, J};

/// One leg line (FORMAT.md 20.168 h).
#[derive(Debug, Clone, PartialEq)]
pub struct Line {
    pub corr: String,
    pub req_hash: String,
    pub act_hash: Option<String>,
    pub disposition: String,
    pub units: Option<u64>,
    pub amount: Option<i64>,
}

/// One classified line.
#[derive(Debug, Clone, PartialEq)]
pub struct Classified {
    pub corr: String,
    pub class: &'static str,
    pub fields: Vec<&'static str>,
    pub ours: Option<Line>,
    pub theirs: Option<Line>,
}

/// The classes, in the order a report counts them.
pub const CLASSES: [&str; 5] = ["agreed", "mismatched", "one_sided_ours", "one_sided_theirs", "unjoined"];

/// The lines of a leg file body; a line without its corr, req_hash, disposition and t is
/// left out (as the reference reader does).
pub fn lines(body: &J) -> Vec<Line> {
    let opt = |l: &J, k: &str| l.get(k).and_then(|v| v.as_str()).map(str::to_string);
    body.arr("lines")
        .unwrap_or(&[])
        .iter()
        .filter_map(|l| {
            l.str("t")?;
            Some(Line {
                corr: l.str("corr")?.into(),
                req_hash: l.str("req_hash")?.into(),
                act_hash: opt(l, "act_hash"),
                disposition: l.str("disposition")?.into(),
                units: l.uint("units"),
                amount: l.int("amount"),
            })
        })
        .collect()
}

/// FORMAT.md 20.168 i: a line with an empty corr, or a corr twice in its own file, is
/// unjoined; a corr on one side only is one-sided; on both, agreed when req_hash, act_hash,
/// disposition, units and amount are equal, else mismatched with those that differ (in that
/// order). Sorted by corr, unjoined lines last (ours before theirs for one corr).
pub fn reconcile(ours: &[Line], theirs: &[Line]) -> Vec<Classified> {
    fn index(l: &[Line]) -> (BTreeMap<String, Line>, Vec<Line>) {
        let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
        for x in l {
            *seen.entry(&x.corr).or_default() += 1;
        }
        let (mut one, mut bad) = (BTreeMap::new(), vec![]);
        for x in l {
            if x.corr.is_empty() || seen[x.corr.as_str()] > 1 {
                bad.push(x.clone());
            } else {
                one.insert(x.corr.clone(), x.clone());
            }
        }
        (one, bad)
    }
    let ((o, ob), (t, tb)) = (index(ours), index(theirs));
    let mut out = vec![];
    for c in o.keys().chain(t.keys()).collect::<BTreeSet<_>>() {
        let (a, b) = (o.get(c).cloned(), t.get(c).cloned());
        let (class, fields) = match (&a, &b) {
            (Some(x), Some(y)) => {
                let diff = [
                    ("req_hash", x.req_hash != y.req_hash),
                    ("act_hash", x.act_hash != y.act_hash),
                    ("disposition", x.disposition != y.disposition),
                    ("units", x.units != y.units),
                    ("amount", x.amount != y.amount),
                ];
                let f: Vec<&'static str> = diff.iter().filter(|d| d.1).map(|d| d.0).collect();
                (if f.is_empty() { "agreed" } else { "mismatched" }, f)
            }
            (Some(_), None) => ("one_sided_ours", vec![]),
            _ => ("one_sided_theirs", vec![]),
        };
        out.push(Classified { corr: c.clone(), class, fields, ours: a, theirs: b });
    }
    let mut bad: Vec<Classified> = ob
        .into_iter()
        .map(|l| (l, true))
        .chain(tb.into_iter().map(|l| (l, false)))
        .map(|(l, mine)| Classified {
            corr: l.corr.clone(),
            class: "unjoined",
            fields: vec![],
            ours: mine.then(|| l.clone()),
            theirs: (!mine).then_some(l),
        })
        .collect();
    bad.sort_by(|a, b| a.corr.cmp(&b.corr).then(b.ours.is_some().cmp(&a.ours.is_some())));
    out.extend(bad);
    out
}

fn body_of(doc: &[u8]) -> Option<J> {
    let d = parse(std::str::from_utf8(doc).ok()?.trim_end()).ok()?;
    parse(d.str("body")?).ok()
}

/// The clearing command: the stdout line, the report (JCS: counts, amounts and the classified
/// lines) and the exit code (0 every line agreed, 1 some line not agreed, 2 bad input).
pub fn run(ours: &[u8], theirs: &[u8]) -> (String, String, u8) {
    let (Some(o), Some(t)) = (body_of(ours), body_of(theirs)) else {
        return ("BAD_INPUT legs bad_encoding: a leg file document with a body".into(), String::new(), 2);
    };
    if o.str("kind") != Some("ic_legs") || t.str("kind") != Some("ic_legs") {
        return ("BAD_INPUT legs bad_encoding: not a leg file (kind ic_legs)".into(), String::new(), 2);
    }
    let all = reconcile(&lines(&o), &lines(&t));
    let mut counts: Vec<(String, J)> = CLASSES.iter().map(|c| (c.to_string(), J::Int(0))).collect();
    let (mut sum_o, mut sum_t) = (0i64, 0i64);
    for l in &all {
        if let Some((_, J::Int(n))) = counts.iter_mut().find(|(k, _)| k == l.class) {
            *n += 1;
        }
        sum_o += l.ours.as_ref().and_then(|x| x.amount).unwrap_or(0);
        sum_t += l.theirs.as_ref().and_then(|x| x.amount).unwrap_or(0);
    }
    let row = |l: &Classified| {
        let f = l.fields.iter().map(|x| J::Str((*x).into())).collect();
        J::Obj(vec![
            ("corr".into(), J::Str(l.corr.clone())),
            ("class".into(), J::Str(l.class.into())),
            ("fields".into(), J::Arr(f)),
        ])
    };
    let summary: Vec<String> = counts.iter().map(|(k, v)| format!("{k}={}", jcs(v))).collect();
    let report = J::Obj(vec![
        ("counts".into(), J::Obj(counts)),
        ("amount_ours".into(), J::Int(sum_o)),
        ("amount_theirs".into(), J::Int(sum_t)),
        ("lines".into(), J::Arr(all.iter().map(row).collect())),
    ]);
    let tail = format!("{} amount_ours={sum_o} amount_theirs={sum_t}", summary.join(" "));
    if all.iter().all(|l| l.class == "agreed") {
        (format!("PASS clearing {tail}"), jcs(&report), 0)
    } else {
        (format!("FAIL clearing not_agreed: {tail}"), jcs(&report), 1)
    }
}
