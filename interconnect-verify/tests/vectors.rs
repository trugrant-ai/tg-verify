//! Runs the built tg-interconnect-verify on every vector in vectors/interconnect (verify,
//! action, documents, clearing) and compares with each case's expected.json.

use std::path::{Path, PathBuf};
use std::process::Command;

macro_rules! ensure {
    ($ok:expr, $err:expr) => {
        if !$ok {
            return Err($err);
        }
    };
}
#[allow(dead_code)]
#[path = "../../src/json.rs"]
mod json;
use json::{jcs, parse, J};

fn cases(set: &str) -> Vec<(String, PathBuf)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../vectors/interconnect").join(set);
    let mut d: Vec<_> = std::fs::read_dir(&root)
        .unwrap()
        .map(|e| e.unwrap().path())
        .map(|p| (p.file_name().unwrap().to_string_lossy().to_string(), p))
        .collect();
    d.sort();
    d
}
fn expected(d: &Path) -> J {
    parse(std::fs::read_to_string(d.join("expected.json")).unwrap().trim_end()).unwrap()
}
fn run(args: &[&std::ffi::OsStr]) -> (String, i32) {
    let o = Command::new(env!("CARGO_BIN_EXE_tg-interconnect-verify")).args(args).output().unwrap();
    (String::from_utf8_lossy(&o.stdout).trim_end().to_string(), o.status.code().unwrap_or(-1))
}
/// What differs between the result and expected.json's exit, stdout and stdout_prefix.
fn compare(name: &str, exp: &J, got: &(String, i32), bad: &mut Vec<String>) {
    let (line, exit) = got;
    if exp.int("exit") != Some(i64::from(*exit)) {
        bad.push(format!("{name}: exit {exit} ({line})"));
    }
    if let Some(s) = exp.str("stdout") {
        if s != line {
            bad.push(format!("{name}: stdout {line}"));
        }
    }
    if let Some(p) = exp.str("stdout_prefix") {
        if !line.starts_with(&format!("{p}:")) {
            bad.push(format!("{name}: stdout {line}, not {p}"));
        }
    }
}

#[test]
fn every_request_vector() {
    let all = cases("verify");
    assert!(all.len() >= 20, "found {} request vectors", all.len());
    let mut bad = vec![];
    for (name, d) in &all {
        let exp = expected(d);
        let f = |n: &str| d.join(n).into_os_string();
        let mut args = vec![
            "request".into(),
            f("card.json"),
            f("passport.json"),
            f("gate-cert.json"),
            f("request-attestation.txt"),
            f("request.bin"),
            "--to".into(),
            exp.str("to").unwrap().into(),
            "--at".into(),
            exp.str("at").unwrap().into(),
        ];
        if exp.get("status") == Some(&J::Bool(true)) {
            args.extend(["--status".into(), f("status.json")]);
        }
        if exp.get("seen") == Some(&J::Bool(true)) {
            args.extend(["--seen".into(), f("seen.json")]);
        }
        let a: Vec<&std::ffi::OsStr> = args.iter().map(|x| x.as_os_str()).collect();
        compare(name, &exp, &run(&a), &mut bad);
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

#[test]
fn every_action_vector() {
    let all = cases("action");
    assert!(all.len() >= 4);
    let mut bad = vec![];
    for (name, d) in &all {
        let exp = expected(d);
        let f = |n: &str| d.join(n).into_os_string();
        let at = std::ffi::OsString::from(exp.str("at").unwrap());
        let args = [
            "action".into(),
            f("card.json"),
            f("gate-cert.json"),
            f("action.txt"),
            f("request-attestation.txt"),
            "--at".into(),
            at,
        ];
        let a: Vec<&std::ffi::OsStr> = args.iter().map(|x| x.as_os_str()).collect();
        compare(name, &exp, &run(&a), &mut bad);
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

#[test]
fn every_document_vector() {
    let all = cases("documents");
    assert!(all.len() >= 5);
    let mut bad = vec![];
    for (name, d) in &all {
        let exp = expected(d);
        let (doc, card) = (d.join("document.json"), d.join("card.json"));
        let kind = exp.str("kind").unwrap();
        let (line, exit) =
            run(&["document".as_ref(), doc.as_os_str(), card.as_os_str(), "--kind".as_ref(), kind.as_ref()]);
        if exp.int("exit") != Some(i64::from(exit)) {
            bad.push(format!("{name}: exit {exit} ({line})"));
        }
        match exp.str("code") {
            Some(code) if !line.contains(&format!(" {code}: ")) => bad.push(format!("{name}: {line}")),
            None if line != format!("PASS document kind={kind} tenant={}", tenant(&card)) => {
                bad.push(format!("{name}: {line}"))
            }
            _ => {}
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

fn tenant(card: &Path) -> String {
    let d = parse(std::fs::read_to_string(card).unwrap().trim_end()).unwrap();
    parse(d.str("body").unwrap()).unwrap().str("tenant").unwrap().to_string()
}

#[test]
fn every_clearing_vector() {
    let all = cases("clearing");
    assert!(all.len() >= 5);
    let tmp = std::env::temp_dir().join(format!("tg-ic-verify-test-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    let mut bad = vec![];
    for (name, d) in &all {
        let exp = expected(d);
        let report = tmp.join(format!("{name}.json"));
        let (ours, theirs) = (d.join("ours.json"), d.join("theirs.json"));
        let (line, exit) = run(&[
            "clearing".as_ref(),
            ours.as_os_str(),
            theirs.as_os_str(),
            "--report".as_ref(),
            report.as_os_str(),
        ]);
        let got = parse(std::fs::read_to_string(&report).unwrap().trim_end()).unwrap();
        for k in ["counts", "amount_ours", "amount_theirs", "lines"] {
            if got.get(k).map(jcs) != exp.get(k).map(jcs) {
                bad.push(format!("{name}: {k}"));
            }
        }
        let agreed = exp.get("counts").and_then(|c| c.int("agreed"));
        let all_agreed = exp.arr("lines").map(|l| l.len() as i64) == agreed;
        if (exit == 0) != all_agreed
            || !(line.starts_with("PASS clearing ") || line.starts_with("FAIL clearing "))
        {
            bad.push(format!("{name}: exit {exit} ({line})"));
        }
    }
    let _ = std::fs::remove_dir_all(&tmp);
    assert!(bad.is_empty(), "{bad:#?}");
}

#[test]
fn bad_usage_is_exit_2() {
    assert_eq!(run(&["request".as_ref()]).1, 2);
    assert_eq!(run(&["document".as_ref(), "x".as_ref(), "y".as_ref()]).1, 2);
}
