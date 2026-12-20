//! aegis-core: the Aegis-PQC Deterministic Core CLI (ADR 0001).
//!
//!   aegis-core scan  <dir>                     inventory JSON on stdout                        exit 0 / 2
//!   aegis-core check <dir> --policy <file>     policy report JSON on stdout, summary on stderr exit 0 / 1 / 2
//!   aegis-core rules                           embedded rule table and its SHA-256              exit 0
//!   aegis-core version
//!
//! Exit codes: 0 compliant, 1 policy violation, 2 usage, input or internal error (fail closed: an error is never 0).
//! No LLM calls, no network, no clock, no environment variables are read.

use aegis_detect::{scan, RuleSet};
use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "usage: aegis-core scan <dir> | check <dir> --policy <file> | rules | version";

fn emit<T: serde::Serialize>(v: &T) -> Result<(), String> {
    let s = serde_json::to_string_pretty(v).map_err(|e| e.to_string())?;
    println!("{s}");
    Ok(())
}

fn run(args: &[String]) -> Result<i32, String> {
    let rs = RuleSet::embedded()?;
    match args.first().map(String::as_str) {
        Some("version") => {
            println!("aegis-core {} rules_sha256={}", env!("CARGO_PKG_VERSION"), rs.sha256);
            Ok(0)
        }
        Some("rules") => {
            print!("{}", aegis_detect::RULES_JSON);
            eprintln!("rules_sha256={}", rs.sha256);
            Ok(0)
        }
        Some("scan") if args.len() == 2 => {
            emit(&scan(Path::new(&args[1]), &rs)?)?;
            Ok(0)
        }
        Some("check") if args.len() == 4 && args[2] == "--policy" => {
            let text = std::fs::read_to_string(&args[3]).map_err(|e| format!("policy {}: {e}", args[3]))?;
            let (policy, sha) = aegis_policy::load(&text, &rs)?;
            let inv = scan(Path::new(&args[1]), &rs)?;
            aegis_policy::preflight(&inv)?;
            let rep = aegis_policy::evaluate(&inv, &policy, &sha);
            emit(&rep)?;
            eprintln!(
                "aegis-core check: {} (violations={} long_lines={} waived={} stale_waivers={} excluded={} findings={})",
                if rep.compliant { "COMPLIANT" } else { "VIOLATION" },
                rep.violation_count,
                rep.unmatched_long_lines.len(),
                rep.waived_count,
                rep.stale_waivers.len(),
                rep.excluded_count,
                rep.finding_count
            );
            Ok(rep.exit_code)
        }
        _ => Err(USAGE.into()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let r = std::panic::catch_unwind(|| run(&args));
    match r {
        Ok(Ok(c)) => ExitCode::from(c as u8),
        Ok(Err(e)) => {
            eprintln!("aegis-core: error: {e}");
            ExitCode::from(2)
        }
        Err(_) => ExitCode::from(2),
    }
}
