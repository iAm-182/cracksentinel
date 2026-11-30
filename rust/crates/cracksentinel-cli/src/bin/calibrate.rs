//! `scanner-calibrate.exe` — Measure and calibrate the Jev semantic adjudicator
//! against a human-labelled corpus manifest (`corpus.json`).

use cracksentinel_cli::FlagParser;
use cracksentinel_core::jev;
use cracksentinel_core::model::Verdict;
use cracksentinel_core::scan;
use serde::Deserialize;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Deserialize)]
struct Manifest {
    #[serde(default)]
    cases: Vec<CaseSpec>,
}

#[derive(Debug, Deserialize)]
struct CaseSpec {
    #[serde(default)]
    path: String,
    #[serde(default)]
    label: String,
    #[serde(default)]
    note: String,
    #[serde(default)]
    split: String,
    #[serde(default)]
    root: String,
}

fn main() {
    let fp = FlagParser::new(
        &[],
        &[
            "manifest",
            "root",
            "threshold",
            "jev-model",
            "jev-url",
            "dump",
            "holdout-every",
        ],
    );
    let args: Vec<String> = std::env::args().skip(1).collect();
    let p = match fp.parse(&args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };

    let manifest_path = p.get_str("manifest", "corpus.json");
    let root = p.get_str("root", ".");
    let threshold = p.get_f64("threshold", 0.5).unwrap_or(0.5);
    let jev_model = p.get_str("jev-model", jev::DEFAULT_MODEL);
    let jev_url = p.get_str("jev-url", jev::DEFAULT_BASE_URL);
    let dump = p.get_str("dump", "");
    let holdout_every = p.get_usize("holdout-every", 3).unwrap_or(3);

    let raw = match fs::read(&manifest_path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("manifest read error: {e}");
            std::process::exit(1);
        }
    };
    let m: Manifest = match serde_json::from_slice(&raw) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("manifest parse error: {e}");
            std::process::exit(1);
        }
    };
    if m.cases.is_empty() {
        eprintln!("the manifest has no cases");
        std::process::exit(1);
    }

    let client = jev::Client::new("", &jev_url, &jev_model);
    if !client.enabled() {
        eprintln!("no API key (set {})", jev::ENV_KEY);
        std::process::exit(1);
    }

    let cfg = scan::Config {
        workers: 2,
        max_size_mb: 512,
        skip_assets: true,
        use_cache: false,
        full_read_mb: 32,
        extract_depth: 2,
        extract_max_mb: 500,
        ..Default::default()
    };

    let mut cases: Vec<jev::Case> = Vec::new();
    for c in &m.cases {
        let case_root = if !c.root.is_empty() { &c.root } else { &root };
        let cp = Path::new(&c.path);
        let full_path: PathBuf = if cp.is_absolute() {
            cp.to_path_buf()
        } else {
            Path::new(case_root).join(cp)
        };
        if let Err(e) = fs::metadata(&full_path) {
            eprintln!("skipping {}: {e}", c.path);
            continue;
        }
        let (res, mut ev) = match scan::scan_one(cfg.clone(), &full_path) {
            Ok(pair) => pair,
            Err(e) => {
                eprintln!("skipping {}: {e}", c.path);
                continue;
            }
        };
        let want = match c.label.as_str() {
            "malicious" | "mal" | "bad" => jev::Label::Malicious,
            "legitimate" | "legit" | "clean" | "benign" => jev::Label::Legitimate,
            other => {
                eprintln!("skipping {}: unknown label {other:?}", c.path);
                continue;
            }
        };
        ev.deterministic_score = res.score;
        ev.deterministic_verdict = res.verdict.as_str().to_string();
        let name = cp
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| c.path.clone());
        cases.push(jev::Case {
            name,
            evidence: ev,
            want,
            note: c.note.clone(),
            split: c.split.clone(),
            deterministic_verdict: res.verdict.as_str().to_string(),
            deterministic_malicious: res.verdict == Verdict::Malicious,
        });
    }

    let cases = jev::assign_splits(&cases, holdout_every);
    let cal = match client.calibrate(&cases, threshold) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("calibration error: {e}");
            std::process::exit(1);
        }
    };
    println!("{}", cal.summary());

    if !dump.is_empty() {
        if let Ok(b) = serde_json::to_vec_pretty(&cal) {
            if fs::write(&dump, b).is_ok() {
                println!("\nwrote {dump}");
            }
        }
    }
    if cal.f1 < 0.9 && cal.total > 0 {
        eprintln!(
            "\nwarning: the adjudicator is not calibrated on this corpus yet (F1 below 0.90)"
        );
    }
}
