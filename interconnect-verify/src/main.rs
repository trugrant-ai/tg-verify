//! tg-interconnect-verify: see the library (src/lib.rs) and README.md.

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match tg_interconnect_verify::run(&args) {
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
