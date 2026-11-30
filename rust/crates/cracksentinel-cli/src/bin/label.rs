//! `scanner-label.exe` — Interactive ground-truth corpus labeling tool.
//!
//! Reads a disputed queue (`disputed.json` or `batch-report.json`) and lets a
//! human accept or correct each label into `corpus.json`.

use chrono::Local;
use cracksentinel_cli::FlagParser;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::Path;

#[derive(Debug, Deserialize)]
struct DisputedJudge {
    #[serde(default)]
    classification: String,
    #[serde(default)]
    is_trojanized: f64,
    #[serde(default)]
    confidence: f64,
}

#[derive(Debug, Deserialize)]
struct DisputedItem {
    #[serde(default)]
    path: String,
    #[serde(default)]
    score: i32,
    #[serde(default)]
    verdict: String,
    #[serde(default)]
    top_rule: String,
    #[serde(default)]
    top_detail: String,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    judge: Option<DisputedJudge>,
}

#[derive(Debug, Deserialize)]
struct BatchWrapper {
    #[serde(default)]
    disputed: Vec<DisputedItem>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CorpusCase {
    path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    root: String,
    label: String,
    note: String,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct CorpusDoc {
    #[serde(rename = "_comment", default, skip_serializing_if = "String::is_empty")]
    comment: String,
    #[serde(default)]
    cases: Vec<CorpusCase>,
}

fn main() {
    let fp = FlagParser::new(&[], &["in", "corpus"]);
    let args: Vec<String> = std::env::args().skip(1).collect();
    let p = match fp.parse(&args) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };

    let in_path = p.get_str("in", "batch-reports/disputed.json");
    let corpus_path = p.get_str("corpus", "corpus.json");

    let items = match load_disputed(Path::new(&in_path)) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("read error: {e}");
            std::process::exit(1);
        }
    };
    if items.is_empty() {
        println!("No disputed items to label.");
        return;
    }

    let mut doc = match load_corpus(Path::new(&corpus_path)) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("corpus error: {e}");
            std::process::exit(1);
        }
    };

    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let mut added = 0usize;

    for (i, it) in items.iter().enumerate() {
        println!("\n[{}/{}] {}", i + 1, items.len(), it.path);
        println!(
            "  Scanner : {} (score={})  top={}: {}",
            it.verdict, it.score, it.top_rule, it.top_detail
        );
        if !it.reason.is_empty() {
            println!("  Why     : {}", it.reason);
        }
        if let Some(ref j) = it.judge {
            println!(
                "  Jev hint: {} (trojanized={:.0}%, conf={:.0}%) [advisory only]",
                j.classification,
                j.is_trojanized * 100.0,
                j.confidence * 100.0
            );
        }
        print!("  Label [l=legitimate, m=malicious, s=skip, q=quit]: ");
        let _ = io::stdout().flush();
        let mut line = String::new();
        let _ = reader.read_line(&mut line);
        let choice = line.trim().to_ascii_lowercase();
        if choice == "q" {
            break;
        }
        let label = match choice.as_str() {
            "l" | "legit" | "legitimate" => "legitimate",
            "m" | "mal" | "malicious" => "malicious",
            _ => {
                println!("  -> skipped");
                continue;
            }
        };

        print!("  Optional note (Enter to auto-fill): ");
        let _ = io::stdout().flush();
        let mut note_line = String::new();
        let _ = reader.read_line(&mut note_line);
        let mut note = note_line.trim().to_string();
        if note.is_empty() {
            note = format!(
                "REAL ({}): scanner {} {} ({})",
                Local::now().format("%Y-%m-%d"),
                it.verdict,
                it.score,
                it.top_rule
            );
        }
        upsert_case(&mut doc, &it.path, label, &note);
        added += 1;
        if let Err(e) = save_corpus(Path::new(&corpus_path), &doc) {
            eprintln!("save error: {e}");
            std::process::exit(1);
        }
        println!("  -> saved as {label}");
    }

    println!(
        "\nDone: {} label(s) saved to {} (total {} cases)",
        added,
        corpus_path,
        doc.cases.len()
    );
}

fn load_disputed(path: &Path) -> Result<Vec<DisputedItem>, String> {
    let b = fs::read(path).map_err(|e| e.to_string())?;
    if let Ok(list) = serde_json::from_slice::<Vec<DisputedItem>>(&b) {
        return Ok(list);
    }
    let wrapper: BatchWrapper = serde_json::from_slice(&b).map_err(|e| e.to_string())?;
    Ok(wrapper.disputed)
}

fn load_corpus(path: &Path) -> Result<CorpusDoc, String> {
    match fs::read(path) {
        Ok(b) => serde_json::from_slice(&b).map_err(|e| e.to_string()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(CorpusDoc::default()),
        Err(e) => Err(e.to_string()),
    }
}

fn upsert_case(doc: &mut CorpusDoc, target_path: &str, label: &str, note: &str) {
    let tp = Path::new(target_path);
    let (root, rel) = if tp.is_absolute() {
        (
            tp.parent()
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default(),
            tp.file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| target_path.to_string()),
        )
    } else {
        (String::new(), target_path.replace('\\', "/"))
    };
    for c in &mut doc.cases {
        if c.path == rel && c.root == root {
            c.label = label.to_string();
            c.note = note.to_string();
            return;
        }
    }
    doc.cases.push(CorpusCase {
        path: rel,
        root,
        label: label.to_string(),
        note: note.to_string(),
    });
}

fn save_corpus(path: &Path, doc: &CorpusDoc) -> Result<(), String> {
    let b = serde_json::to_vec_pretty(doc).map_err(|e| e.to_string())?;
    fs::write(path, b).map_err(|e| e.to_string())
}
