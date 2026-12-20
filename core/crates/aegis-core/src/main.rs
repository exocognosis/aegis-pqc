//! aegis-core: the Aegis-PQC Deterministic Core CLI (ADR 0001).
//!
//!   aegis-core scan  <dir>                     inventory JSON on stdout                        exit 0 / 2
//!   aegis-core check <dir> --policy <file>     policy report JSON on stdout, summary on stderr exit 0 / 1 / 2
//!   aegis-core equiv <claims.json>             migration claims vs the mode matrix              exit 0 / 1 / 2
//!   aegis-core assess <dir>                    KEX_NOT_AUTH: PQC key exchange, classical auth   exit 0 / 1 / 2
//!   aegis-core providers <manifest> [--deployment production|development]
//!                                              provider bindings vs the registry (config only) exit 0 / 1 / 2
//!   aegis-core candidate <dir> --base <tree>   rollback inverse + dual-verify declaration       exit 0 / 1 / 2
//!   aegis-core cbom <dir> | sarif <dir>         CycloneDX 1.6 CBOM / SARIF 2.1.0 of the scan     exit 0 / 2
//!   aegis-core dsse-pae <payload-type> <payload>  exact DSSE v1 bytes to sign (stdout), sha256 on stderr  exit 0 / 2
//!   aegis-core dsse-envelope <payload-type> <payload> --keyid <id> --sig <file>
//!                                              DSSE envelope from a detached signature (not verified) exit 0 / 2
//!   aegis-core rules | matrix | registry       embedded rule table / mode matrix / registry      exit 0
//!   aegis-core version
//!
//! Exit codes: 0 compliant, 1 policy violation, 2 usage, input or internal error (fail closed: an error is never 0).
//! No LLM calls, no network, no clock, no environment variables are read.

use aegis_detect::{scan, RuleSet};
use std::path::Path;
use std::process::ExitCode;

const USAGE: &str =
    "usage: aegis-core scan <dir> | check <dir> --policy <file> | equiv <claims> | assess <dir> | model-check | providers <manifest> [--deployment production|development] | candidate <dir> --base <tree> | cbom <dir> | sarif <dir> | dsse-pae <type> <payload> | dsse-envelope <type> <payload> --keyid <id> --sig <file> | rules | matrix | registry | version";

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
        Some("matrix") => {
            let m = aegis_policy::matrix::Matrix::embedded(&rs)?;
            print!("{}", aegis_policy::matrix::MATRIX_JSON);
            eprintln!("matrix_sha256={}", m.sha256);
            Ok(0)
        }
        // Exports, not verdicts: 0 when written, 2 on error, never 1.
        Some(kind @ ("cbom" | "sarif")) if args.len() == 2 => {
            let inv = scan(Path::new(&args[1]), &rs)?;
            emit(&if kind == "cbom" { aegis_export::cbom(&inv, &rs) } else { aegis_export::sarif(&inv, &rs) })?;
            Ok(0)
        }
        // Signing hook: the Core emits bytes and assembles; it never signs or verifies (ADR 0001 P4-a).
        Some("dsse-pae") if args.len() == 3 => {
            use std::io::Write;
            let payload = std::fs::read(&args[2]).map_err(|e| format!("{}: {e}", args[2]))?;
            let pae = aegis_export::dsse::pae(&args[1], &payload)?;
            std::io::stdout().write_all(&pae).map_err(|e| e.to_string())?;
            eprintln!("pae_sha256={}", aegis_detect::sha256_hex(&pae));
            Ok(0)
        }
        Some("dsse-envelope") if args.len() == 7 && args[3] == "--keyid" && args[5] == "--sig" => {
            let payload = std::fs::read(&args[2]).map_err(|e| format!("{}: {e}", args[2]))?;
            let sig = std::fs::read(&args[6]).map_err(|e| format!("{}: {e}", args[6]))?;
            emit(&aegis_export::dsse::envelope(&args[1], &payload, &args[4], &sig)?)?;
            eprintln!("signature not verified by aegis-core (no signature implementation in the Core)");
            Ok(0)
        }
        Some("registry") if args.len() == 1 => {
            let m = aegis_policy::matrix::Matrix::embedded(&rs)?;
            let r = aegis_policy::registry::Registry::embedded(&m)?;
            print!("{}", aegis_policy::registry::REGISTRY_JSON);
            eprintln!("registry_sha256={}", r.sha256);
            Ok(0)
        }
        Some("providers") if args.len() == 2 || (args.len() == 4 && args[2] == "--deployment") => {
            let m = aegis_policy::matrix::Matrix::embedded(&rs)?;
            let reg = aegis_policy::registry::Registry::embedded(&m)?;
            let dep = args.get(3).map(String::as_str).unwrap_or("production");
            let rep = aegis_policy::providers::check(Path::new(&args[1]), dep, &reg)?;
            emit(&rep)?;
            let bad = rep.bindings.iter().filter(|b| !b.errors.is_empty()).count();
            eprintln!("aegis-core providers: {} ({bad} of {} bindings non-compliant, deployment {dep}; CMVP status operator-asserted)",
                if rep.compliant { "COMPLIANT" } else { "VIOLATION" }, rep.bindings.len());
            Ok(if rep.compliant { 0 } else { 1 })
        }
        Some("candidate") if args.len() == 4 && args[2] == "--base" => {
            let m = aegis_policy::matrix::Matrix::embedded(&rs)?;
            let reg = aegis_policy::registry::Registry::embedded(&m)?;
            let rep = aegis_policy::candidate::verify(Path::new(&args[1]), Path::new(&args[3]), &m, &reg)?;
            emit(&rep)?;
            eprintln!("aegis-core candidate: {} ({} of {} checks failed)",
                if rep.compliant { "ACCEPTED" } else { "REJECTED" }, rep.violations.len(), rep.checks.len());
            Ok(if rep.compliant { 0 } else { 1 })
        }
        Some("equiv") if args.len() == 2 => {
            let m = aegis_policy::matrix::Matrix::embedded(&rs)?;
            let text = std::fs::read_to_string(&args[1]).map_err(|e| format!("claims {}: {e}", args[1]))?;
            let claims = aegis_policy::matrix::load_claims(&text, &m)?;
            let rep = aegis_policy::matrix::check_claims(&claims, &m, &aegis_detect::sha256_hex(text.as_bytes()));
            emit(&rep)?;
            let bad = rep.results.iter().filter(|r| !r.ok).count();
            eprintln!("aegis-core equiv: {} ({} of {} claims invalid, profile {})",
                if rep.compliant { "VALID" } else { "INVALID" }, bad, rep.results.len(), rep.profile);
            Ok(rep.exit_code)
        }
        Some("assess") if args.len() == 2 => {
            let m = aegis_policy::matrix::Matrix::embedded(&rs)?;
            let root = Path::new(&args[1]);
            let inv = scan(root, &rs)?;
            aegis_policy::preflight(&inv)?;
            let a = aegis_policy::matrix::assess(root, &inv, &m, &rs)?;
            emit(&a)?;
            eprintln!("aegis-core assess: {} (kex={} auth={})",
                if a.compliant { "OK" } else { "KEX_NOT_AUTH" }, a.kex.state, a.auth.state);
            Ok(a.exit_code)
        }
        Some("model-check") if args.len() == 1 => {
            let r = aegis_policy::transition::check();
            emit(&r)?;
            eprintln!("aegis-core model-check: {} ({} configurations, {} distinct outcomes; P1={} P2={} P3={})",
                if r.all_properties_hold { "HOLDS" } else { "VIOLATED" }, r.configurations, r.distinct_outcomes,
                r.p1_agreement, r.p2_downgrade_iff_quantum_and_classical_auth, r.p3_holds);
            Ok(r.exit_code)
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
