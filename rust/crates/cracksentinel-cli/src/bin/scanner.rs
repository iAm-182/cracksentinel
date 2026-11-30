//! `scanner.exe` — CrackSentinel CLI scanner, Download Guard watcher,
//! REA/Ghidra deep-dive runner, and Web UI server.

use cracksentinel_cli::{env_or, split_csv, FlagParser};
use cracksentinel_core::deep;
use cracksentinel_core::jev;
use cracksentinel_core::model::{DeepReport, FileResult, Finding, Summary};
use cracksentinel_core::online;
use cracksentinel_core::report;
use cracksentinel_core::scan::{self, Scanner};
use cracksentinel_core::sigfeed;
use cracksentinel_core::telemetry;
use cracksentinel_core::ui;
use cracksentinel_core::version;
use cracksentinel_core::watch;
use cracksentinel_core::yara::{self, YaraError};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn main() {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let _ = sigfeed::global().load_local(&dir.join("data").join("live-signatures.json"));
        }
    }

    let args: Vec<String> = std::env::args().skip(1).collect();
    for a in &args {
        match a.as_str() {
            "-version" | "--version" | "-v" => {
                println!("{}", version::full_string());
                return;
            }
            "-help" | "--help" | "-h" => {
                usage();
                return;
            }
            _ => {}
        }
    }

    if let Some(first) = args.first().map(String::as_str) {
        match first {
            "deep" => {
                run_deep(&args[1..]);
                return;
            }
            "watch" => {
                run_watch(&args[1..]);
                return;
            }
            "ui" => {
                run_ui(&args[1..]);
                return;
            }
            _ => {}
        }
    }
    run_scan(&args);
}

fn usage() {
    print!(
        r#"CrackSentinel — defensive malware scanner for cracked-game folders

usage:
  scanner.exe ui [flags]                 launch Drag & Drop Web UI + extension bridge
  scanner.exe <path...> [flags]          scan one or more folders/files (single or mass)
  scanner.exe deep <file> [flags]        REA/Ghidra static deep-dive
  scanner.exe watch <folder> [flags]     real-time download guard + quarantine + toast
  scanner.exe -version                   print build identity

scan flags:
  -workers N        parallel workers (default 3)
  -max-size MB      skip files larger than N MB (default 512)
  -skip-assets      skip game asset extensions (default true)
  -exclude LIST     comma-separated extra extensions to skip
  -online           VirusTotal / MalwareBazaar hash reputation
  -vt-key K         VirusTotal API key (or VT_API_KEY env)
  -mb-key K         MalwareBazaar key (or MB_API_KEY env)
  -vt-interval S    min seconds between online lookups (default 16)
  -no-cache         disable the SHA-256 cache
  -cache PATH       cache file path
  -yara-rules DIR   directory of external .yar rules
  -no-yara          disable the YARA layer
  -extract-depth N  scan inside containers N levels deep (default 2, 0 = off)
  -extract-mb MB    max MB of inner files per container (default 500)
  -tmp-dir DIR      where container extraction happens (default: system temp)
  -deep-threshold N auto-run REA static analysis on PEs scoring >= N (default 40, 0 = off)
  -deep-max N       max files to auto-escalate per scan (default 3)
  -deep-budget S    total seconds budget for auto-escalation (default 240)
  -detonate         behavioral detonation of suspicious PEs (docker + wine)
  -detonate-min N   static score that triggers detonation (default 30)
  -detonator-dir D  detonator Dockerfile context (default "detonator")
  -no-unpack        disable UPX auto-unpack
  -telemetry-url U  shared-reputation worker base URL (opt-in)
  -telemetry-key K  shared-reputation ingest key
  -json PATH        write JSON report
  -md PATH          write Markdown report
  -html PATH        write standalone HTML report
  -top N            max flagged files shown in the console summary (default 50)
  -quiet            only print the summary

semantic adjudication (advisory, needs TYPESAFE_API_KEY):
  -jev              ask the model to tell a legit crack from a trojanized one
  -jev-min N        only adjudicate files scoring at least N (default 30)
  -jev-max N        only adjudicate files scoring at most N (default 100)
  -jev-override     let a confident adjudication change the final verdict
  -jev-confidence F minimum confidence for an override (default 0.9)
  -jev-max-files N  max files adjudicated per scan (default 8)
  -jev-concurrency N max concurrent adjudication calls (default 4)
  -jev-model NAME   model id (default jev-latest)
  -jev-url URL      System One endpoint
"#
    );
}

fn is_known_runtime_dll(r: &FileResult) -> bool {
    r.findings.iter().any(|f| f.rule == "known_runtime_dll")
}

fn escalate(sum: &mut Summary, threshold: i32, max_n: usize, budget_sec: u64) {
    let mut flagged: Vec<usize> = sum
        .results
        .iter()
        .enumerate()
        .filter(|(_, r)| {
            !r.skipped
                && r.deep.is_none()
                && r.score >= threshold
                && r.file_type == "pe"
                && !is_known_runtime_dll(r)
        })
        .map(|(i, _)| i)
        .collect();
    flagged.sort_by(|&a, &b| sum.results[b].score.cmp(&sum.results[a].score));
    if flagged.is_empty() {
        return;
    }
    println!(
        "\nDEEP ESCALATION: {} candidate PE file(s) (threshold={} max={} budget={}s)",
        flagged.len(),
        threshold,
        max_n,
        budget_sec
    );
    let start = Instant::now();
    let mut done = 0usize;
    for idx in flagged {
        if done >= max_n {
            println!(
                "  ... {} more skipped (deep-max reached)",
                sum.results.len().saturating_sub(done)
            );
            break;
        }
        if start.elapsed().as_secs_f64() > budget_sec as f64 {
            println!("  budget exhausted");
            break;
        }
        let r = &mut sum.results[idx];
        println!("  [{}/{}] {} (score {})", done + 1, max_n, r.path, r.score);
        match deep::run_report(Path::new(&r.path), Duration::from_secs(300)) {
            Err(e) => {
                r.deep = Some(DeepReport {
                    rea_available: false,
                    errors: vec![e.clone()],
                    ..Default::default()
                });
                println!("    FAILED: {e}");
            }
            Ok(rep) => {
                println!(
                    "    REA: {} tools, {} procedures, {} string hits, {} func hits, {}ms",
                    rep.server_tools,
                    rep.procedures,
                    rep.string_hits.len(),
                    rep.func_hits.len(),
                    rep.elapsed_ms
                );
                r.findings.push(Finding {
                    rule: "deep_escalated".to_string(),
                    category: "analysis".to_string(),
                    severity: 0,
                    detail: format!(
                        "REA static: {} procedures, {} IOC string hits, {} suspicious funcs",
                        rep.procedures,
                        rep.string_hits.len(),
                        rep.func_hits.len()
                    ),
                });
                r.deep = Some(rep);
                done += 1;
            }
        }
    }
    println!("DEEP ESCALATION done: {done} analyzed\n");
}

fn die(msg: &str) -> ! {
    eprintln!("{msg}");
    std::process::exit(1);
}

fn parse_or_die(fp: &FlagParser, args: &[String]) -> cracksentinel_cli::ParsedArgs {
    match fp.parse(args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    }
}

fn opt_path(s: &str) -> Option<PathBuf> {
    if s.trim().is_empty() {
        None
    } else {
        Some(PathBuf::from(s))
    }
}

fn run_scan(args: &[String]) {
    let fp = FlagParser::new(
        &[
            "skip-assets",
            "no-cache",
            "quiet",
            "online",
            "no-yara",
            "detonate",
            "no-unpack",
            "jev",
            "jev-override",
            "jev-validate",
            "carve",
        ],
        &[
            "workers",
            "max-size",
            "exclude",
            "cache",
            "json",
            "md",
            "html",
            "top",
            "vt-key",
            "mb-key",
            "vt-interval",
            "yara-rules",
            "extract-depth",
            "extract-mb",
            "tmp-dir",
            "deep-threshold",
            "deep-max",
            "deep-budget",
            "detonate-min",
            "detonator-dir",
            "telemetry-url",
            "telemetry-key",
            "jev-min",
            "jev-max",
            "jev-confidence",
            "jev-max-files",
            "jev-concurrency",
            "jev-model",
            "jev-url",
            "jev-claim-threshold",
            "jev-threshold",
            "jev-calibration",
            "carve-max-mb",
        ],
    );
    let p = parse_or_die(&fp, args);

    let mut workers = p.get_usize("workers", 3).unwrap_or_else(|e| die(&e));
    let max_size_mb = p.get_i64("max-size", 512).unwrap_or_else(|e| die(&e));
    let skip_assets = p.get_bool("skip-assets", true);
    let excludes = split_csv(&p.get_str("exclude", ""));
    let no_cache = p.get_bool("no-cache", false);
    let cache_path = p.get_str("cache", ".gamecrack-cache.jsonl");
    let quiet = p.get_bool("quiet", false);
    let json_out = p.get_str("json", "");
    let md_out = p.get_str("md", "");
    let html_out = p.get_str("html", "");
    let top = p.get_usize("top", 50).unwrap_or_else(|e| die(&e));
    let online_flag = p.get_bool("online", false);
    let vt_key = env_or(p.get_str("vt-key", ""), "VT_API_KEY");
    let mb_key = env_or(p.get_str("mb-key", ""), "MB_API_KEY");
    let vt_interval_s = p.get_u64("vt-interval", 16).unwrap_or_else(|e| die(&e));
    let no_yara = p.get_bool("no-yara", false);
    let yara_rules = p.get_str("yara-rules", "");
    let extract_dep = p.get_usize("extract-depth", 2).unwrap_or_else(|e| die(&e));
    let extract_mb = p.get_i64("extract-mb", 500).unwrap_or_else(|e| die(&e));
    let tmp_dir = p.get_str("tmp-dir", "");
    let deep_threshold = p.get_i32("deep-threshold", 40).unwrap_or_else(|e| die(&e));
    let deep_max = p.get_usize("deep-max", 3).unwrap_or_else(|e| die(&e));
    let deep_budget = p.get_u64("deep-budget", 240).unwrap_or_else(|e| die(&e));
    let detonate_flag = p.get_bool("detonate", false);
    let detonate_min = p.get_i32("detonate-min", 30).unwrap_or_else(|e| die(&e));
    let detonator_dir = p.get_str("detonator-dir", "detonator");
    let no_unpack = p.get_bool("no-unpack", false);
    let telemetry_url = env_or(p.get_str("telemetry-url", ""), "TELEMETRY_URL");
    let telemetry_key = env_or(p.get_str("telemetry-key", ""), "TELEMETRY_KEY");
    let jev_on = p.get_bool("jev", false);
    let jev_min = p.get_i32("jev-min", 30).unwrap_or_else(|e| die(&e));
    let jev_max = p.get_i32("jev-max", 100).unwrap_or_else(|e| die(&e));
    let jev_override = p.get_bool("jev-override", false);
    let jev_confidence = p.get_f64("jev-confidence", 0.9).unwrap_or_else(|e| die(&e));
    let jev_max_files = p.get_usize("jev-max-files", 8).unwrap_or_else(|e| die(&e));
    let jev_conc = p
        .get_usize("jev-concurrency", 4)
        .unwrap_or_else(|e| die(&e));
    let jev_model = p.get_str("jev-model", jev::DEFAULT_MODEL);
    let jev_url = p.get_str("jev-url", jev::DEFAULT_BASE_URL);
    let jev_validate = p.get_bool("jev-validate", true);
    let jev_claim_threshold = p
        .get_f64("jev-claim-threshold", 0.5)
        .unwrap_or_else(|e| die(&e));
    let jev_threshold = p.get_f64("jev-threshold", 0.3).unwrap_or_else(|e| die(&e));
    let jev_calib = p.get_str("jev-calibration", "");
    let carve = p.get_bool("carve", true);
    let carve_max_mb = p
        .get_i64("carve-max-mb", 16384)
        .unwrap_or_else(|e| die(&e));

    let targets: Vec<PathBuf> = if p.positionals.is_empty() {
        vec![PathBuf::from(".")]
    } else {
        p.positionals.iter().map(PathBuf::from).collect()
    };
    let root = targets[0].clone();
    let mut single_file = false;
    if targets.len() == 1 {
        let meta = fs::metadata(&root).unwrap_or_else(|e| die(&format!("path error: {e}")));
        single_file = !meta.is_dir();
        if single_file && !meta.is_file() {
            die(&format!("path error: not a regular file: {}", root.display()));
        }
    } else {
        for t in &targets {
            if let Err(e) = fs::metadata(t) {
                die(&format!("path error: {}: {e}", t.display()));
            }
        }
    }

    let cpu = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    if workers == 0 {
        workers = 1;
    }
    if workers > cpu {
        eprintln!("warning: {workers} workers > {cpu} CPUs, capping");
        workers = cpu;
    }

    let oc = if online_flag {
        let c = Arc::new(online::Client::new(
            &vt_key,
            &mb_key,
            Duration::from_secs(vt_interval_s),
        ));
        if !c.enabled() {
            eprintln!("warning: -online requested but no VT_API_KEY/MB_API_KEY or -vt-key/-mb-key given; online lookups disabled");
        }
        Some(c)
    } else {
        None
    };

    let tmp_opt = opt_path(&tmp_dir);
    let yr = if !no_yara {
        let rdir = opt_path(&yara_rules);
        match yara::Runner::new(rdir.as_deref(), true, tmp_opt.as_deref()) {
            Ok(r) => Some(Arc::new(r)),
            Err(YaraError::BinaryMissing) => {
                eprintln!("warning: yara binary not in PATH - YARA layer disabled (builtin rules still apply via internal engine)");
                None
            }
            Err(e) => {
                eprintln!("warning: yara init error: {e}");
                None
            }
        }
    } else {
        None
    };

    let tel = if !telemetry_url.is_empty() {
        let t = Arc::new(telemetry::Client::new(&telemetry_url, &telemetry_key));
        if !t.enabled() {
            eprintln!("warning: -telemetry-url given but no key (use -telemetry-key or TELEMETRY_KEY env); telemetry disabled");
        }
        Some(t)
    } else {
        None
    };

    let judge = if jev_on {
        let j = Arc::new(jev::Client::new("", &jev_url, &jev_model));
        if !j.enabled() {
            eprintln!(
                "warning: -jev requested but no API key (set {} or TYPESAFE_API_KEY); adjudication disabled",
                jev::ENV_KEY
            );
            None
        } else {
            Some(j)
        }
    } else {
        None
    };

    let calib = if !jev_calib.is_empty() {
        match jev::Calibrator::load(Path::new(&jev_calib)) {
            Ok(c) => {
                println!("{}", c.describe());
                Some(Arc::new(c))
            }
            Err(e) => die(&format!("calibration load error: {e}")),
        }
    } else {
        None
    };

    let online_enabled = oc.as_ref().is_some_and(|c| c.enabled());
    let tel_enabled = tel.as_ref().is_some_and(|t| t.enabled());
    let jev_enabled = judge.is_some();

    let cfg = scan::Config {
        root: root.clone(),
        workers,
        max_size_mb,
        skip_assets,
        excludes,
        use_cache: !no_cache,
        cache_path: PathBuf::from(&cache_path),
        quiet,
        full_read_mb: 32,
        online: oc.clone(),
        yara: yr.clone(),
        extract_depth: extract_dep,
        extract_max_mb: extract_mb,
        detonate: detonate_flag,
        detonate_min,
        detonator_dir,
        no_unpack,
        telemetry: tel,
        temp_dir: tmp_opt,
        judge,
        judge_min: jev_min,
        judge_max: jev_max,
        judge_override: jev_override,
        judge_min_confidence: jev_confidence,
        judge_max_files: jev_max_files,
        judge_concurrency: jev_conc,
        judge_validate: jev_validate,
        judge_claim_threshold: jev_claim_threshold,
        judge_threshold: jev_threshold,
        judge_calibration: calib,
        carve,
        carve_max_mb,
        ..Default::default()
    };

    print!(
        "CrackSentinel {}  target={}  workers={}  max_size={}MB  skip_assets={}  yara={}  online={}  extract_depth={}",
        version::short(),
        root.display(),
        cfg.workers,
        cfg.max_size_mb,
        cfg.skip_assets,
        yr.is_some(),
        online_enabled,
        cfg.extract_depth
    );
    if tel_enabled {
        print!("  telemetry=on");
    }
    if jev_enabled {
        print!("  jev=on");
    }
    println!();

    let scanner = Scanner::new(cfg).unwrap_or_else(|e| die(&format!("scanner init error: {e}")));
    if let Some(tp) = scanner.temp_path() {
        println!("extraction temp: {}", tp.display());
    }

    let mut sum = if targets.len() > 1 {
        scanner.scan_paths(&targets)
    } else if single_file {
        scanner.scan_files(&[root.clone()])
    } else {
        scanner.run()
    }
    .unwrap_or_else(|e| {
        scanner.close();
        die(&format!("scan error: {e}"));
    });
    scanner.close();

    if deep_threshold > 0 {
        escalate(&mut sum, deep_threshold, deep_max, deep_budget);
    }

    report::print_summary(&sum, top);
    if let Some(ref c) = oc {
        println!(
            "online lookups this run: {} (cached results skip API)",
            c.lookups()
        );
    }

    let root_str = root.to_string_lossy();
    if !json_out.is_empty() {
        if let Err(e) = report::write_json(Path::new(&json_out), &sum) {
            eprintln!("json write error: {e}");
        } else {
            println!("JSON report: {json_out}");
        }
    }
    if !md_out.is_empty() {
        if let Err(e) = report::write_markdown(Path::new(&md_out), &sum, &root_str) {
            eprintln!("md write error: {e}");
        } else {
            println!("Markdown report: {md_out}");
        }
    }
    if !html_out.is_empty() {
        if let Err(e) =
            report::write_html(Path::new(&html_out), &sum, &root_str, &version::full_string())
        {
            eprintln!("html write error: {e}");
        } else {
            println!("HTML report: {html_out}");
        }
    }
}

fn run_watch(args: &[String]) {
    let fp = FlagParser::new(
        &[
            "once",
            "quarantine",
            "toast",
            "skip-assets",
            "no-cache",
            "carve",
            "no-unpack",
            "online",
            "no-yara",
            "quiet",
            "jev",
            "jev-override",
            "jev-validate",
        ],
        &[
            "interval",
            "settle",
            "notify-url",
            "threat",
            "notify-at",
            "workers",
            "max-size",
            "exclude",
            "cache",
            "tmp-dir",
            "vt-key",
            "mb-key",
            "vt-interval",
            "yara-rules",
            "extract-depth",
            "extract-mb",
            "telemetry-url",
            "telemetry-key",
            "jev-min",
            "jev-max",
            "jev-confidence",
            "jev-max-files",
            "jev-concurrency",
            "jev-model",
            "jev-url",
            "jev-claim-threshold",
            "jev-threshold",
        ],
    );
    let p = parse_or_die(&fp, args);

    let root = p
        .positionals
        .first()
        .cloned()
        .unwrap_or_else(|| ".".to_string());
    let interval = p.get_u64("interval", 5).unwrap_or_else(|e| die(&e));
    let settle = p.get_u64("settle", 2).unwrap_or_else(|e| die(&e));
    let once = p.get_bool("once", false);
    let quarantine = p.get_bool("quarantine", false);
    let toast = p.get_bool("toast", true);
    let notify_url = p.get_str("notify-url", "");
    let threat = p.get_i32("threat", 70).unwrap_or_else(|e| die(&e));
    let notify_at = p.get_i32("notify-at", 30).unwrap_or_else(|e| die(&e));
    let workers = p.get_usize("workers", 3).unwrap_or_else(|e| die(&e));
    let max_size_mb = p.get_i64("max-size", 512).unwrap_or_else(|e| die(&e));
    let skip_assets = p.get_bool("skip-assets", true);
    let excludes = split_csv(&p.get_str("exclude", ""));
    let no_cache = p.get_bool("no-cache", false);
    let cache_path = p.get_str("cache", ".gamecrack-cache.jsonl");
    let tmp_dir = p.get_str("tmp-dir", "");
    let carve = p.get_bool("carve", true);
    let no_unpack = p.get_bool("no-unpack", false);
    let online_flag = p.get_bool("online", false);
    let vt_key = env_or(p.get_str("vt-key", ""), "VT_API_KEY");
    let mb_key = env_or(p.get_str("mb-key", ""), "MB_API_KEY");
    let vt_interval_s = p.get_u64("vt-interval", 16).unwrap_or_else(|e| die(&e));
    let no_yara = p.get_bool("no-yara", false);
    let yara_rules = p.get_str("yara-rules", "");
    let extract_dep = p.get_usize("extract-depth", 2).unwrap_or_else(|e| die(&e));
    let extract_mb = p.get_i64("extract-mb", 500).unwrap_or_else(|e| die(&e));
    let quiet = p.get_bool("quiet", false);
    let telemetry_url = env_or(p.get_str("telemetry-url", ""), "TELEMETRY_URL");
    let telemetry_key = env_or(p.get_str("telemetry-key", ""), "TELEMETRY_KEY");
    let jev_on = p.get_bool("jev", false);
    let jev_min = p.get_i32("jev-min", 30).unwrap_or_else(|e| die(&e));
    let jev_max = p.get_i32("jev-max", 100).unwrap_or_else(|e| die(&e));
    let jev_override = p.get_bool("jev-override", false);
    let jev_confidence = p.get_f64("jev-confidence", 0.9).unwrap_or_else(|e| die(&e));
    let jev_max_files = p.get_usize("jev-max-files", 8).unwrap_or_else(|e| die(&e));
    let jev_conc = p
        .get_usize("jev-concurrency", 4)
        .unwrap_or_else(|e| die(&e));
    let jev_model = p.get_str("jev-model", jev::DEFAULT_MODEL);
    let jev_url = p.get_str("jev-url", jev::DEFAULT_BASE_URL);
    let jev_validate = p.get_bool("jev-validate", true);
    let jev_claim_threshold = p
        .get_f64("jev-claim-threshold", 0.5)
        .unwrap_or_else(|e| die(&e));
    let jev_threshold = p.get_f64("jev-threshold", 0.3).unwrap_or_else(|e| die(&e));

    let oc = if online_flag {
        let c = Arc::new(online::Client::new(
            &vt_key,
            &mb_key,
            Duration::from_secs(vt_interval_s),
        ));
        if !c.enabled() {
            eprintln!("warning: -online requested but no API key configured");
        }
        Some(c)
    } else {
        None
    };

    let tmp_opt = opt_path(&tmp_dir);
    let yr = if !no_yara {
        let rdir = opt_path(&yara_rules);
        match yara::Runner::new(rdir.as_deref(), true, tmp_opt.as_deref()) {
            Ok(r) => Some(Arc::new(r)),
            Err(YaraError::BinaryMissing) => None,
            Err(e) => {
                if !quiet {
                    eprintln!("warning: yara: {e}");
                }
                None
            }
        }
    } else {
        None
    };

    let judge = if jev_on {
        let j = Arc::new(jev::Client::new("", &jev_url, &jev_model));
        if !j.enabled() {
            eprintln!(
                "warning: -jev requested but no API key (set {}); adjudication disabled",
                jev::ENV_KEY
            );
            None
        } else {
            Some(j)
        }
    } else {
        None
    };

    let tel = if !telemetry_url.is_empty() {
        Some(Arc::new(telemetry::Client::new(
            &telemetry_url,
            &telemetry_key,
        )))
    } else {
        None
    };

    let cfg = watch::Config {
        root: PathBuf::from(&root),
        interval_sec: interval,
        settle_sec: settle,
        once,
        quarantine,
        toast,
        notify_url,
        threat_score: threat,
        notify_score: notify_at,
        quiet,
        scan: scan::Config {
            root: PathBuf::from(&root),
            workers,
            max_size_mb,
            skip_assets,
            excludes,
            use_cache: !no_cache,
            cache_path: PathBuf::from(&cache_path),
            temp_dir: tmp_opt,
            carve,
            carve_max_mb: 16384,
            no_unpack,
            quiet,
            full_read_mb: 32,
            online: oc,
            yara: yr.clone(),
            extract_depth: extract_dep,
            extract_max_mb: extract_mb,
            telemetry: tel,
            judge,
            judge_min: jev_min,
            judge_max: jev_max,
            judge_override: jev_override,
            judge_min_confidence: jev_confidence,
            judge_max_files: jev_max_files,
            judge_concurrency: jev_conc,
            judge_validate: jev_validate,
            judge_claim_threshold: jev_claim_threshold,
            judge_threshold: jev_threshold,
            ..Default::default()
        },
        ..Default::default()
    };

    let res = watch::run(cfg);
    if let Err(e) = res {
        die(&format!("watch error: {e}"));
    }
}

fn run_ui(args: &[String]) {
    let fp = FlagParser::new(
        &["no-open", "public", "no-yara", "online"],
        &[
            "addr",
            "workers",
            "max-size",
            "extract-depth",
            "extract-mb",
            "tmp-dir",
            "cache",
            "corpus",
            "watch",
            "allowed-origin",
            "access-key",
            "max-upload-mb",
            "max-concurrent",
            "yara-rules",
            "vt-key",
            "mb-key",
            "vt-interval",
        ],
    );
    let p = parse_or_die(&fp, args);

    let addr = p.get_str("addr", "127.0.0.1:8787");
    let workers = p.get_usize("workers", 3).unwrap_or_else(|e| die(&e));
    let max_size_mb = p.get_i64("max-size", 512).unwrap_or_else(|e| die(&e));
    let extract_depth = p.get_usize("extract-depth", 2).unwrap_or_else(|e| die(&e));
    let extract_max_mb = p.get_i64("extract-mb", 500).unwrap_or_else(|e| die(&e));
    let tmp_dir = p.get_str("tmp-dir", "");
    let cache_path = p.get_str("cache", ".gamecrack-cache.jsonl");
    let corpus_path = p.get_str("corpus", "corpus.json");
    let no_open = p.get_bool("no-open", false);
    let watch_dir = p.get_str("watch", "");
    let public_mode = p.get_bool("public", false);
    let allowed_origins = split_csv(&p.get_str("allowed-origin", ""));
    let access_key = env_or(p.get_str("access-key", ""), "SENTINEL_ACCESS_KEY");
    let max_upload_mb = p.get_i64("max-upload-mb", 0).unwrap_or_else(|e| die(&e));
    let max_concurrent = p.get_usize("max-concurrent", 0).unwrap_or_else(|e| die(&e));
    let no_yara = p.get_bool("no-yara", false);
    let yara_rules = p.get_str("yara-rules", "");
    let online_flag = p.get_bool("online", false);
    let vt_key = env_or(p.get_str("vt-key", ""), "VT_API_KEY");
    let mb_key = env_or(p.get_str("mb-key", ""), "MB_API_KEY");
    let vt_interval_s = p.get_u64("vt-interval", 16).unwrap_or_else(|e| die(&e));

    let oc = if online_flag || !vt_key.is_empty() || !mb_key.is_empty() {
        Some(Arc::new(online::Client::new(
            &vt_key,
            &mb_key,
            Duration::from_secs(vt_interval_s),
        )))
    } else {
        None
    };

    let tmp_opt = opt_path(&tmp_dir);
    let yr = if !no_yara {
        let rdir = opt_path(&yara_rules);
        yara::Runner::new(rdir.as_deref(), true, tmp_opt.as_deref())
            .ok()
            .map(Arc::new)
    } else {
        None
    };

    let data_dir = if !public_mode {
        std::env::current_exe()
            .ok()
            .and_then(|e| e.parent().map(|d| d.join("data")))
            .unwrap_or_default()
    } else {
        PathBuf::new()
    };

    let srv = ui::Server::new(ui::Options {
        addr,
        workers,
        max_size_mb,
        extract_depth,
        extract_max_mb,
        temp_dir: PathBuf::from(&tmp_dir),
        data_dir,
        quarantine_dir: PathBuf::new(),
        cache_path: PathBuf::from(&cache_path),
        corpus_path: PathBuf::from(&corpus_path),
        online: oc,
        yara: yr.clone(),
        open_browser: !no_open && !public_mode,
        desktop_mode: false,
        on_quit: None,
        watch_dir,
        public_mode,
        allowed_origins,
        access_key,
        max_upload_mb,
        max_concurrent,
    });

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap_or_else(|e| die(&format!("tokio runtime error: {e}")));

    let res = rt.block_on(async { srv.listen_and_serve().await });
    srv.stop_background_services();
    if let Err(e) = res {
        die(&format!("ui server error: {e}"));
    }
}

fn run_deep(args: &[String]) {
    let fp = FlagParser::new(&[], &["out", "timeout"]);
    let p = parse_or_die(&fp, args);
    let out_path = p.get_str("out", "deep-report.json");
    let timeout_s = p.get_u64("timeout", 300).unwrap_or_else(|e| die(&e));
    let Some(target) = p.positionals.first() else {
        die("usage: scanner deep [flags] <file>");
    };
    let out_opt = opt_path(&out_path);
    if let Err(e) = deep::run(
        Path::new(target),
        Duration::from_secs(timeout_s),
        out_opt.as_deref(),
    ) {
        die(&format!("deep error: {e}"));
    }
}
