//! tg-verify: checks a TruGrant export file offline (FORMAT.md 11).
//!
//! tg-verify <export.jsonl> <public-keys.json> [--report <path>]
//! Exit 0 PASS, 1 FAIL, 2 bad input. One line on stdout; a JSON report beside the export.

mod check;
mod crypto;
mod json;

use json::J;
use std::process::ExitCode;

const USAGE: &str = "usage: tg-verify <export.jsonl> <public-keys.json> [--report <path>]";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (export, keys, report) = match args.as_slice() {
        [e, k] => (e, k, format!("{e}.report.json")),
        [e, k, flag, r] if flag == "--report" => (e, k, r.clone()),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    let read = |p: &str| std::fs::read(p).map_err(|e| format!("cannot read {p}: {e}"));
    let (export_bytes, key_bytes) = match (read(export), read(keys)) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(e), _) | (_, Err(e)) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    let (line, code, report_json) = run(&export_bytes, &key_bytes);
    println!("{line}");
    if let Err(e) = std::fs::write(&report, report_json + "\n") {
        eprintln!("cannot write report {report}: {e}");
        return ExitCode::from(2);
    }
    ExitCode::from(code)
}

/// Runs every check; returns the stdout line, the exit code and the report (JCS text).
pub fn run(export: &[u8], keys: &[u8]) -> (String, u8, String) {
    let mut o = check::Outcome::default();
    let res = check::verify(export, keys, &mut o);
    let (line, code, result, failure) = match &res {
        Ok(()) => {
            let line = format!(
                "PASS tenant={} entries={}..{} checkpoints={} approvals={}",
                o.tenant.as_deref().unwrap_or(""),
                o.from.unwrap_or(0),
                o.to.unwrap_or(0),
                o.checkpoints,
                o.approvals
            );
            (line, 0, "PASS", J::Null)
        }
        Err(f) => {
            let (result, code, at) = match (f.check, f.public_keys) {
                ("input", true) => ("BAD_INPUT", 2, "public-keys".to_string()),
                ("input", false) => ("BAD_INPUT", 2, format!("line={}", f.line.unwrap_or(0))),
                (c, _) => ("FAIL", 1, format!("{c} seq={}", f.seq.unwrap_or(0))),
            };
            let opt = |n: Option<u64>| n.map_or(J::Null, |n| J::Int(n as i64));
            let failure = J::Obj(vec![
                ("check".into(), J::Str(f.check.into())),
                ("seq".into(), opt(f.seq)),
                ("line".into(), opt(f.line)),
                ("code".into(), J::Str(f.code.into())),
                ("message".into(), J::Str(f.message.clone())),
            ]);
            (format!("{result} {at} {}: {}", f.code, f.message), code, result, failure)
        }
    };
    let opt = |n: Option<u64>| n.map_or(J::Null, |n| J::Int(n as i64));
    let report = J::Obj(vec![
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
    ]);
    (line, code, json::jcs(&report))
}
