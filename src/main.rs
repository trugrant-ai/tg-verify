//! tg-verify: checks a TruGrant export file offline (FORMAT.md 11).
//!
//! tg-verify <export.jsonl> <public-keys.json> [--report <path>] [--tlog <anchors.json>] [--tlog-require]
//! tg-verify passport <passport.json> <public-keys.json> [--status <status.json>] [--at <time>]
//! Exit 0 PASS, 1 FAIL, 2 bad input. One line on stdout; a JSON report beside the export.

mod check;
mod crypto;
mod json;
mod passport;
mod tlog;

use json::J;
use std::process::ExitCode;

const USAGE: &str =
    "usage: tg-verify <export.jsonl> <public-keys.json> [--report <path>] [--tlog <anchors.json>] [--tlog-require]";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let r =
        if args.first().is_some_and(|a| a == "passport") { passport::run(&args[1..]) } else { export(&args) };
    match r {
        Ok((line, code)) => {
            println!("{line}");
            ExitCode::from(code)
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(2)
        }
    }
}

/// The export check: the stdout line and exit code, or what goes to stderr (exit 2).
fn export(args: &[String]) -> Result<(String, u8), String> {
    let (mut pos, mut report, mut anchors, mut require, mut ok) = (vec![], None, None, false, true);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--report" => match it.next() {
                Some(v) => report = Some(v.clone()),
                None => ok = false,
            },
            "--tlog" => match it.next() {
                Some(v) => anchors = Some(v.clone()),
                None => ok = false,
            },
            "--tlog-require" => require = true,
            _ => pos.push(a.clone()),
        }
    }
    let ([export, keys], Some(report)) =
        (pos.as_slice(), report.or_else(|| pos.first().map(|e| format!("{e}.report.json"))))
    else {
        return Err(USAGE.into());
    };
    if !ok || require && anchors.is_none() {
        return Err(USAGE.into());
    }
    let read = |p: &str| std::fs::read(p).map_err(|e| format!("cannot read {p}: {e}"));
    let tlog_bytes = anchors.as_deref().map(read).transpose()?;
    let (line, code, report_json) =
        run(&read(export)?, &read(keys)?, tlog_bytes.as_deref().map(|b| (b, require)));
    if let Err(e) = std::fs::write(&report, report_json + "\n") {
        println!("{line}");
        return Err(format!("cannot write report {report}: {e}"));
    }
    Ok((line, code))
}

/// Runs every check (V5 too with `tlog`: the anchors file and --tlog-require); returns the
/// stdout line, the exit code and the report (JCS text).
pub fn run(export: &[u8], keys: &[u8], tlog: Option<(&[u8], bool)>) -> (String, u8, String) {
    let mut o = check::Outcome::default();
    let mut res = check::verify(export, keys, &mut o);
    let mut anchors = 0u64;
    if let (Ok(()), Some((a, require))) = (&res, tlog) {
        match tlog::v5(export, keys, a, require) {
            Ok((n, note)) => {
                anchors = n;
                o.notes.push(note);
            }
            Err(f) => {
                let input = f.code == "tlog_bad_input";
                res = Err(check::Fail {
                    check: if input { "input" } else { "V5" },
                    seq: None,
                    line: None,
                    code: f.code,
                    message: f.message,
                    public_keys: false,
                    anchor: Some(f.anchor),
                });
            }
        }
    }
    let opt = |n: Option<u64>| n.map_or(J::Null, |n| J::Int(n as i64));
    let (line, code, result, failure) = match &res {
        Ok(()) => {
            let mut line = format!(
                "PASS tenant={} entries={}..{} checkpoints={} approvals={}",
                o.tenant.as_deref().unwrap_or(""),
                o.from.unwrap_or(0),
                o.to.unwrap_or(0),
                o.checkpoints,
                o.approvals
            );
            if tlog.is_some() {
                line += &format!(" anchors={anchors}");
            }
            (line, 0, "PASS", J::Null)
        }
        Err(f) => {
            let (result, code, at) = match (f.check, f.public_keys, f.anchor) {
                ("input", _, Some(_)) => ("BAD_INPUT", 2, "tlog".to_string()),
                ("input", true, _) => ("BAD_INPUT", 2, "public-keys".to_string()),
                ("input", false, _) => ("BAD_INPUT", 2, format!("line={}", f.line.unwrap_or(0))),
                ("V5", _, Some(Some(i))) => ("FAIL", 1, format!("V5 anchor={i}")),
                ("V5", _, _) => ("FAIL", 1, "V5".to_string()),
                (c, _, _) => ("FAIL", 1, format!("{c} seq={}", f.seq.unwrap_or(0))),
            };
            let mut failure = vec![
                ("check".into(), J::Str(f.check.into())),
                ("seq".into(), opt(f.seq)),
                ("line".into(), opt(f.line)),
                ("code".into(), J::Str(f.code.into())),
                ("message".into(), J::Str(f.message.clone())),
            ];
            if let Some(a) = f.anchor {
                failure.push(("anchor".into(), opt(a.map(|i| i as u64))));
            }
            (format!("{result} {at} {}: {}", f.code, f.message), code, result, J::Obj(failure))
        }
    };
    let mut report = vec![
        ("format".into(), J::Str("tg-verify-report".into())),
        ("v".into(), J::Int(1)),
        ("tool_version".into(), J::Str(env!("CARGO_PKG_VERSION").into())),
        ("result".into(), J::Str(result.into())),
        ("tenant".into(), o.tenant.clone().map_or(J::Null, J::Str)),
        ("from".into(), opt(o.from)),
        ("to".into(), opt(o.to)),
        ("entries_checked".into(), J::Int(o.entries as i64)),
        ("checkpoints_checked".into(), J::Int(o.checkpoints as i64)),
        ("approvals_checked".into(), J::Int(o.approvals as i64)),
        ("failure".into(), failure),
        ("notes".into(), J::Arr(o.notes.iter().cloned().map(J::Str).collect())),
    ];
    let counts = [("expired", o.expired), ("erased", o.erased), ("withheld", o.withheld)];
    for (k, n) in counts.into_iter().filter(|x| x.1 > 0) {
        report.push((k.into(), J::Int(n as i64)));
    }
    if tlog.is_some() {
        report.push(("anchors_checked".into(), J::Int(anchors as i64)));
    }
    (line, code, json::jcs(&J::Obj(report)))
}
