//! `scanner-batch.exe` — Mass batch scanner for N game folders/archives.
//!
//! Writes:
//! - `<out>/batch-report.json`
//! - `<out>/batch-report.md`
//! - `<out>/disputed.json` (queue for `scanner-label.exe`)

use chrono::Local;
use cracksentinel_cli::FlagParser;
use cracksentinel_core::jev;
use cracksentinel_core::model::{JudgeResult, Summary, Verdict};
use cracksentinel_core::online;
use cracksentinel_core::scan::{self, Scanner};
use cracksentinel_core::yara;
use serde::Serialize;
use std::collections::HashSet;
use std::fmt::Write as _;
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, Clone, Serialize)]
struct GameReport {
    name: String,
    path: String,
    verdict: String,
    max_score: i32,
    files_scanned: usize,
    malicious: usize,
    suspicious: usize,
    clean: usize,
    duration_ms: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    flagged: Vec<FlaggedFileInfo>,
}

#[derive(Debug, Clone, Serialize)]
struct FlaggedFileInfo {
    path: String,
    score: i32,
    verdict: String,
    top_rule: String,
    top_detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    judge: Option<JudgeResult>,
    #[serde(default, skip_serializing_if = "is_false")]
    needs_human: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    reason: String,
}

fn is_false(b: &bool) -> bool {
    !*b
}

#[derive(Debug, Clone, Serialize)]
struct BatchReport {
    generated_at: String,
    games: Vec<GameReport>,
    disputed: Vec<FlaggedFileInfo>,
}

fn main() {
    let fp = FlagParser::new(
        &["no-yara", "online", "jev"],
        &[
            "list",
            "parent",
            "out",
            "workers",
            "max-size",
            "extract-depth",
            "extract-mb",
            "tmp-dir",
            "cache",
            "jev-calibration",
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

    let list_file = p.get_str("list", "");
    let parent_dir = p.get_str("parent", "");
    let out_dir = PathBuf::from(p.get_str("out", "batch-reports"));
    let workers = p.get_usize("workers", 3).unwrap_or(3);
    let max_size_mb = p.get_i64("max-size", 512).unwrap_or(512);
    let extract_depth = p.get_usize("extract-depth", 2).unwrap_or(2);
    let extract_max_mb = p.get_i64("extract-mb", 500).unwrap_or(500);
    let tmp_dir = p.get_str("tmp-dir", "");
    let cache_path = PathBuf::from(p.get_str("cache", ".gamecrack-cache.jsonl"));
    let no_yara = p.get_bool("no-yara", false);
    let online_flag = p.get_bool("online", false);
    let jev_on = p.get_bool("jev", false);
    let jev_calib = p.get_str("jev-calibration", "");

    let targets = match collect_targets(&list_file, &parent_dir, &p.positionals) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    };
    if targets.is_empty() {
        eprintln!(
            r"usage: scanner-batch [-list games.txt | -parent E:\Games | <folder1> <folder2>...] [-out reports/]"
        );
        std::process::exit(1);
    }
    if let Err(e) = fs::create_dir_all(&out_dir) {
        eprintln!("out dir error: {e}");
        std::process::exit(1);
    }

    let tmp_opt = if tmp_dir.trim().is_empty() {
        None
    } else {
        Some(PathBuf::from(&tmp_dir))
    };

    let yr = if !no_yara {
        yara::Runner::new(None, true, tmp_opt.as_deref())
            .ok()
            .map(Arc::new)
    } else {
        None
    };

    let oc = if online_flag {
        let vt = std::env::var("VT_API_KEY").unwrap_or_default();
        let mb = std::env::var("MB_API_KEY").unwrap_or_default();
        Some(Arc::new(online::Client::new(
            &vt,
            &mb,
            Duration::from_secs(16),
        )))
    } else {
        None
    };

    let judge = if jev_on {
        let j = Arc::new(jev::Client::new("", jev::DEFAULT_BASE_URL, jev::DEFAULT_MODEL));
        if !j.enabled() {
            eprintln!("warning: -jev enabled but TYPESAFE_API_KEY unset");
            None
        } else {
            Some(j)
        }
    } else {
        None
    };

    let calib = if !jev_calib.is_empty() {
        jev::Calibrator::load(Path::new(&jev_calib))
            .ok()
            .map(Arc::new)
    } else {
        None
    };

    let mut rep = BatchReport {
        generated_at: Local::now().to_rfc3339(),
        games: Vec::new(),
        disputed: Vec::new(),
    };
    println!("CrackSentinel Batch — {} target(s)\n", targets.len());

    for (i, target) in targets.iter().enumerate() {
        let name = target
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| target.to_string_lossy().into_owned());
        print!("[{}/{}] {} ... ", i + 1, targets.len(), name);
        let st = match fs::metadata(target) {
            Ok(m) => m,
            Err(e) => {
                println!("SKIP ({e})");
                continue;
            }
        };

        let cfg = scan::Config {
            root: target.clone(),
            workers,
            max_size_mb,
            skip_assets: true,
            use_cache: true,
            cache_path: cache_path.clone(),
            quiet: true,
            full_read_mb: 32,
            online: oc.clone(),
            yara: yr.clone(),
            extract_depth,
            extract_max_mb,
            temp_dir: tmp_opt.clone(),
            carve: true,
            carve_max_mb: 16384,
            judge: judge.clone(),
            judge_min: 30,
            judge_max: 100,
            judge_max_files: 8,
            judge_concurrency: 4,
            judge_validate: true,
            judge_claim_threshold: 0.5,
            judge_threshold: 0.3,
            judge_calibration: calib.clone(),
            ..Default::default()
        };

        let sc = match Scanner::new(cfg) {
            Ok(s) => s,
            Err(e) => {
                println!("ERR ({e})");
                continue;
            }
        };
        let res = if st.is_dir() {
            sc.run()
        } else {
            sc.scan_files(&[target.clone()])
        };
        sc.close();

        let sum = match res {
            Ok(s) => s,
            Err(e) => {
                println!("ERR ({e})");
                continue;
            }
        };

        let gr = build_game_report(&name, &target.to_string_lossy(), &sum);
        println!(
            "{} (max={}, mal={}, sus={}, clean={}, {}ms)",
            gr.verdict, gr.max_score, gr.malicious, gr.suspicious, gr.clean, gr.duration_ms
        );
        for fl in &gr.flagged {
            if fl.needs_human {
                rep.disputed.push(fl.clone());
            }
        }
        rep.games.push(gr);
    }

    let json_path = out_dir.join("batch-report.json");
    write_pretty_json(&json_path, &rep);

    let disputed_path = out_dir.join("disputed.json");
    write_pretty_json(&disputed_path, &rep.disputed);

    let md_path = out_dir.join("batch-report.md");
    write_batch_markdown(&md_path, &rep);

    println!(
        "\nDone: {} game(s), {} file(s) need human review",
        rep.games.len(),
        rep.disputed.len()
    );
    println!("  JSON     : {}", json_path.display());
    println!("  Markdown : {}", md_path.display());
    println!(
        "  Disputed : {}  (label via: scanner-label -in {})",
        disputed_path.display(),
        disputed_path.display()
    );
}

fn build_game_report(name: &str, path: &str, sum: &Summary) -> GameReport {
    let mut gr = GameReport {
        name: name.to_string(),
        path: path.to_string(),
        verdict: "CLEAN".to_string(),
        max_score: 0,
        files_scanned: sum.files_scanned,
        malicious: sum.malicious,
        suspicious: sum.suspicious,
        clean: sum.clean,
        duration_ms: sum.duration_ms,
        flagged: Vec::new(),
    };
    for r in &sum.results {
        if r.skipped {
            continue;
        }
        if r.score > gr.max_score {
            gr.max_score = r.score;
        }
        if r.verdict == Verdict::Malicious {
            gr.verdict = "MALICIOUS".to_string();
        } else if r.verdict == Verdict::Suspicious && gr.verdict != "MALICIOUS" {
            gr.verdict = "SUSPICIOUS".to_string();
        }
        let judge_troj = r
            .judge
            .as_ref()
            .is_some_and(|j| j.classification == jev::CLASS_TROJANIZED);
        if r.verdict == Verdict::Clean && !judge_troj {
            continue;
        }
        let (mut top_r, mut top_d) = (String::new(), String::new());
        for f in &r.findings {
            if f.severity > 0 {
                top_r = f.rule.clone();
                top_d = f.detail.clone();
                break;
            }
        }
        let mut needs_human = false;
        let mut reason = String::new();
        if let Some(ref j) = r.judge {
            let judge_mal = j.classification == jev::CLASS_TROJANIZED;
            if r.verdict == Verdict::Malicious && !judge_mal {
                needs_human = true;
                reason = format!("scanner=MALICIOUS but Jev={}", j.classification);
            } else if r.verdict == Verdict::Clean && judge_mal {
                needs_human = true;
                reason = "scanner=CLEAN but Jev=trojanized".to_string();
            }
        } else if r.verdict == Verdict::Suspicious {
            needs_human = true;
            reason = "ambiguous SUSPICIOUS score — needs ground truth".to_string();
        }
        gr.flagged.push(FlaggedFileInfo {
            path: r.path.clone(),
            score: r.score,
            verdict: r.verdict.as_str().to_string(),
            top_rule: top_r,
            top_detail: top_d,
            judge: r.judge.clone(),
            needs_human,
            reason,
        });
    }
    gr
}

fn collect_targets(
    list_file: &str,
    parent_dir: &str,
    args: &[String],
) -> Result<Vec<PathBuf>, String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let mut add = |raw: &str| {
        let s = raw.trim().trim_matches(|c| c == '"' || c == '\'').trim();
        if s.is_empty() || s.starts_with('#') {
            return;
        }
        let p = PathBuf::from(s);
        let abs = if p.is_absolute() {
            p
        } else {
            std::env::current_dir()
                .map(|c| c.join(&p))
                .unwrap_or(p)
        };
        let key = abs.to_string_lossy().into_owned();
        if seen.insert(key) {
            out.push(abs);
        }
    };

    if !list_file.is_empty() {
        let f = File::open(list_file).map_err(|e| e.to_string())?;
        for line in BufReader::new(f).lines().map_while(Result::ok) {
            add(&line);
        }
    }
    if !parent_dir.is_empty() {
        let rd = fs::read_dir(parent_dir).map_err(|e| e.to_string())?;
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') {
                continue;
            }
            add(&entry.path().to_string_lossy());
        }
    }
    for a in args {
        add(a);
    }
    Ok(out)
}

fn write_pretty_json<T: Serialize>(path: &Path, v: &T) {
    if let Ok(b) = serde_json::to_vec_pretty(v) {
        let _ = fs::write(path, b);
    }
}

fn write_batch_markdown(path: &Path, rep: &BatchReport) {
    let mut sb = String::new();
    sb.push_str("# CrackSentinel Batch Report\n\n");
    let _ = writeln!(
        sb,
        "- Generated: {}\n- Targets: {}\n- Needs human review: {}\n",
        rep.generated_at,
        rep.games.len(),
        rep.disputed.len()
    );
    sb.push_str("| Game | Verdict | Max Score | Malicious | Suspicious | Clean | Duration |\n");
    sb.push_str("|---|---|---:|---:|---:|---:|---:|\n");
    for g in &rep.games {
        let _ = writeln!(
            sb,
            "| `{}` | **{}** | {} | {} | {} | {} | {} ms |",
            g.name, g.verdict, g.max_score, g.malicious, g.suspicious, g.clean, g.duration_ms
        );
    }
    if !rep.disputed.is_empty() {
        sb.push_str("\n## NEEDS A HUMAN\n\n");
        for d in &rep.disputed {
            let _ = writeln!(
                sb,
                "- `{}` ({} {}) — {} (`{}`)",
                d.path, d.verdict, d.score, d.reason, d.top_rule
            );
        }
    }
    let _ = fs::write(path, sb);
}
