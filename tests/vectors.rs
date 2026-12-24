//! Runs the built tg-verify on every vector in vectors/verify and compares with expected.json.

use std::path::Path;
use std::process::Command;

fn field<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    // expected.json is pretty-printed: top-level members sit on their own line, indented 2.
    let pat = format!("  \"{key}\": ");
    json.lines().find_map(|l| l.strip_prefix(&pat)).map(|v| v.trim_end_matches(','))
}

/// Every "V3 not applicable...", "Recoveries: ...", custody (20.61 b) and distrust (20.211 a) note in a JSON
/// text, in order.
fn v3_notes(json: &str) -> Vec<&str> {
    const PREFIXES: [&str; 5] = [
        "V3 not applicable",
        "Recoveries: ",
        "Not for production: checkpoints ",
        "TruGrant-managed keys: checkpoints ",
        "Not trusted after ",
    ];
    json.split('"').filter(|t| PREFIXES.iter().any(|p| t.starts_with(p))).collect()
}

#[test]
fn every_verify_vector() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("vectors/verify");
    let tmp = std::env::temp_dir().join(format!("tg-verify-test-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    let mut dirs: Vec<_> = std::fs::read_dir(&root).unwrap().map(|e| e.unwrap().path()).collect();
    dirs.sort();
    assert!(dirs.len() >= 60, "found only {} vectors", dirs.len());
    let mut bad = vec![];
    for d in &dirs {
        let name = d.file_name().unwrap().to_string_lossy().to_string();
        let exp = std::fs::read_to_string(d.join("expected.json")).unwrap();
        let report = tmp.join(format!("{name}.report.json"));
        let o = Command::new(env!("CARGO_BIN_EXE_tg-verify"))
            .arg(d.join("export.jsonl"))
            .arg(d.join("public-keys.json"))
            .arg("--report")
            .arg(&report)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&o.stdout).trim_end().to_string();
        let rep = std::fs::read_to_string(&report).unwrap_or_default();
        let mut why = vec![];
        let exit = o.status.code().unwrap_or(-1).to_string();
        if Some(exit.as_str()) != field(&exp, "exit") {
            why.push(format!("exit {exit}"));
        }
        if let Some(s) = field(&exp, "stdout") {
            if format!("\"{stdout}\"") != s {
                why.push("stdout".to_string());
            }
        }
        if let Some(p) = field(&exp, "stdout_prefix") {
            let p = p.trim_matches('"');
            if !stdout.starts_with(&format!("{p}:")) {
                why.push("stdout_prefix".to_string());
            }
        }
        // The report must agree with expected.json on the failure fields and counts.
        let rv = |k: &str| {
            let pat = format!("\"{k}\":");
            rep.find(&pat).map(|i| {
                let rest = &rep[i + pat.len()..];
                let end = rest.find([',', '}']).unwrap_or(rest.len());
                rest[..end].to_string()
            })
        };
        for k in
            ["seq", "line", "code", "check", "entries_checked", "checkpoints_checked", "approvals_checked"]
        {
            if let Some(want) = field(&exp, k) {
                let got = rv(k).unwrap_or_else(|| "null".into());
                // A PASS report has failure null, so seq/line/code/check are absent there.
                if !(want == "null" && rv("failure").as_deref() == Some("null")) && got != want {
                    why.push(format!("{k}: got {got}, want {want}"));
                }
            }
        }
        // expected.json pins notes for PASS only; the V3 note must match word for word
        // (contract 20.23: with or without "before checkpoint N"), and so must each
        // recovery note (20.45 j).
        if field(&exp, "notes").is_some() && v3_notes(&exp) != v3_notes(&rep) {
            why.push(format!("notes: got {:?}, want {:?}", v3_notes(&rep), v3_notes(&exp)));
        }
        if !why.is_empty() {
            bad.push(format!("{name}: {} | {stdout}", why.join("; ")));
        }
    }
    let _ = std::fs::remove_dir_all(&tmp);
    assert!(bad.is_empty(), "{} of {} vectors differ:\n{}", bad.len(), dirs.len(), bad.join("\n"));
}

/// V5 (FORMAT.md 20.145 j): every vector in vectors/tlog/verify, run with --tlog and the
/// case's "args".
#[test]
fn every_tlog_vector() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("vectors/tlog/verify");
    let tmp = std::env::temp_dir().join(format!("tg-verify-tlog-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    let mut dirs: Vec<_> = std::fs::read_dir(&root).unwrap().map(|e| e.unwrap().path()).collect();
    dirs.sort();
    assert!(dirs.len() >= 15, "found only {} tlog vectors", dirs.len());
    let mut bad = vec![];
    for d in &dirs {
        let name = d.file_name().unwrap().to_string_lossy().to_string();
        let exp = std::fs::read_to_string(d.join("expected.json")).unwrap();
        let report = tmp.join(format!("{name}.report.json"));
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_tg-verify"));
        cmd.arg(d.join("export.jsonl"))
            .arg(d.join("public-keys.json"))
            .arg("--report")
            .arg(&report)
            .arg("--tlog")
            .arg(d.join("anchors.json"));
        if exp.contains("\"--tlog-require\"") {
            cmd.arg("--tlog-require");
        }
        let o = cmd.output().unwrap();
        let stdout = String::from_utf8_lossy(&o.stdout).trim_end().to_string();
        let rep = std::fs::read_to_string(&report).unwrap_or_default();
        let mut why = vec![];
        let exit = o.status.code().unwrap_or(-1).to_string();
        if Some(exit.as_str()) != field(&exp, "exit") {
            why.push(format!("exit {exit}"));
        }
        if let Some(s) = field(&exp, "stdout") {
            if format!("\"{stdout}\"") != s {
                why.push("stdout".to_string());
            }
        }
        if let Some(p) = field(&exp, "stdout_prefix") {
            if !stdout.starts_with(&format!("{}:", p.trim_matches('"'))) {
                why.push("stdout_prefix".to_string());
            }
        }
        for k in ["code", "check", "anchor", "anchors_checked"] {
            if let Some(want) = field(&exp, k) {
                let pat = format!("\"{k}\":");
                let got = rep.find(&pat).map(|i| {
                    let rest = &rep[i + pat.len()..];
                    rest[..rest.find([',', '}']).unwrap_or(rest.len())].to_string()
                });
                if !(want == "null" && got.is_none()) && got.as_deref() != Some(want) {
                    why.push(format!("{k}: got {got:?}, want {want}"));
                }
            }
        }
        if let Some(n) = exp.split("\"notes\": [").nth(1) {
            let want = n.split(']').next().unwrap().trim().trim_end_matches(',');
            if !want.is_empty() && !rep.contains(want.lines().last().unwrap().trim()) {
                why.push("notes".to_string());
            }
        }
        if !why.is_empty() {
            bad.push(format!("{name}: {} | {stdout}", why.join("; ")));
        }
    }
    let _ = std::fs::remove_dir_all(&tmp);
    assert!(bad.is_empty(), "{} of {} tlog vectors differ:\n{}", bad.len(), dirs.len(), bad.join("\n"));
}

/// Runs `tg-verify <cmd> <file> public-keys.json [--status status.json] --at <at>` on every vector
/// in vectors/<cmd>/verify and compares exit and stdout with expected.json.
fn every_vector_of(cmd_name: &str, file: &str, min: usize) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("vectors/{cmd_name}/verify"));
    let mut dirs: Vec<_> = std::fs::read_dir(&root).unwrap().map(|e| e.unwrap().path()).collect();
    dirs.sort();
    assert!(dirs.len() >= min, "found only {} {cmd_name} vectors", dirs.len());
    let mut bad = vec![];
    for d in &dirs {
        let name = d.file_name().unwrap().to_string_lossy().to_string();
        let exp = std::fs::read_to_string(d.join("expected.json")).unwrap();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_tg-verify"));
        cmd.arg(cmd_name).arg(d.join(file)).arg(d.join("public-keys.json"));
        if field(&exp, "status") == Some("true") {
            cmd.arg("--status").arg(d.join("status.json"));
        }
        cmd.arg("--at").arg(field(&exp, "at").unwrap().trim_matches('"'));
        let o = cmd.output().unwrap();
        let stdout = String::from_utf8_lossy(&o.stdout).trim_end().to_string();
        let mut why = vec![];
        let exit = o.status.code().unwrap_or(-1).to_string();
        if Some(exit.as_str()) != field(&exp, "exit") {
            why.push(format!("exit {exit}"));
        }
        if let Some(s) = field(&exp, "stdout") {
            if format!("\"{stdout}\"") != s {
                why.push("stdout".to_string());
            }
        }
        if let Some(p) = field(&exp, "stdout_prefix") {
            if !stdout.starts_with(&format!("{}:", p.trim_matches('"'))) {
                why.push("stdout_prefix".to_string());
            }
        }
        if !why.is_empty() {
            bad.push(format!("{name}: {} | {stdout}", why.join("; ")));
        }
    }
    assert!(bad.is_empty(), "{} of {} {cmd_name} vectors differ:\n{}", bad.len(), dirs.len(), bad.join("\n"));
}

/// Agent passports (FORMAT.md 20.144 g): every vector in vectors/passport/verify.
#[test]
fn every_passport_vector() {
    every_vector_of("passport", "passport.json", 18);
}

/// Signed task mandates (FORMAT.md V-11): every vector in vectors/mandate/verify, run as
/// `tg-verify mandate mandate.json public-keys.json --at <at>`.
#[test]
fn every_mandate_vector() {
    every_vector_of("mandate", "mandate.json", 40);
}

/// The usage line goes to stderr with exit 2; a passport check reads no clock with --at.
#[test]
fn passport_usage() {
    let o = Command::new(env!("CARGO_BIN_EXE_tg-verify")).arg("passport").arg("only-one").output().unwrap();
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).starts_with("usage: tg-verify passport"));
}

/// The usage line goes to stderr with exit 2; a mandate takes no --status.
#[test]
fn mandate_usage() {
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_tg-verify")).arg("mandate").args(args).output().unwrap()
    };
    for args in [&["only-one"][..], &["a.json", "k.json", "--status", "s.json"]] {
        let o = run(args);
        assert_eq!(o.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&o.stderr).starts_with("usage: tg-verify mandate"));
    }
}
