//! Cross-platform YARA CLI runner with embedded base64 builtin rules and
//! self-repairing rule compilation.
//!
//! Improvements over Go:
//! - Accepts an explicit `tmp_dir` so temporary combined `.yar` files stay on
//!   the user's designated volume (`E:`) instead of crowding `C:`.
//! - Proper tokenizer handles `/* ... */` block comments, `//` line comments,
//!   string literals, and `/.../` regexes when splitting rule blocks.

use crate::procutil::hide_window;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use once_cell::sync::Lazy;
use regex::Regex;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const BUILTIN_RULES_B64: &str = include_str!("../../../../internal/yara/rules/builtin.yar.b64");

static RULE_START: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?m)^[ \t]*(?:private[ \t]+|global[ \t]+)*rule[ \t]+([A-Za-z_][A-Za-z0-9_]*)")
        .unwrap()
});
static FAILING_RULE: Lazy<Regex> = Lazy::new(|| Regex::new(r#"rule "([^"]+)""#).unwrap());

#[derive(Debug, Clone)]
pub struct YaraMatch {
    pub rule: String,
    pub path: String,
}

#[derive(Debug, Clone)]
pub struct Runner {
    bin: PathBuf,
    rules_file: PathBuf,
    tmp_dir: PathBuf,
    timeout: Duration,
    pub rules_loaded: usize,
    pub rules_dropped: usize,
    pub dropped_names: Vec<String>,
}

#[derive(Debug, Clone)]
pub enum YaraError {
    BinaryMissing,
    Other(String),
}

impl std::fmt::Display for YaraError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            YaraError::BinaryMissing => f.write_str("yara binary not found in PATH"),
            YaraError::Other(s) => f.write_str(s),
        }
    }
}

pub fn binary_available() -> bool {
    resolve_binary().is_some()
}

pub fn resolve_binary() -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            for rel in [
                "tools/yara64.exe",
                "tools/yara.exe",
                "tools/yara",
                "yara64.exe",
                "yara.exe",
            ] {
                let p = dir.join(rel);
                if p.is_file() {
                    return Some(p);
                }
            }
        }
    }
    for fixed in [
        r"E:\tools\yara\yara64.exe",
        r"E:\tools\yara\yara.exe",
        r"E:\tools\bin\yara64.exe",
    ] {
        let p = Path::new(fixed);
        if p.is_file() {
            return Some(p.to_path_buf());
        }
    }
    for name in ["yara", "yara64", "yara32", "yara64.exe", "yara.exe"] {
        if let Some(found) = find_in_path(name) {
            return Some(found);
        }
    }
    None
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let p = dir.join(name);
        if p.is_file() {
            return Some(p);
        }
        #[cfg(windows)]
        if !name.to_ascii_lowercase().ends_with(".exe") {
            let pe = dir.join(format!("{}.exe", name));
            if pe.is_file() {
                return Some(pe);
            }
        }
    }
    None
}

impl Runner {
    pub fn new(
        rules_dir: Option<&Path>,
        use_builtin: bool,
        base_tmp: Option<&Path>,
    ) -> Result<Self, YaraError> {
        let bin = resolve_binary().ok_or(YaraError::BinaryMissing)?;
        let mut dirs = Vec::new();
        if let Some(rd) = rules_dir {
            if !rd.is_dir() {
                return Err(YaraError::Other(format!(
                    "yara rules dir invalid: {}",
                    rd.display()
                )));
            }
            dirs.push(rd.to_path_buf());
        }

        let tmp_parent = base_tmp
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| {
                let _ = std::fs::create_dir_all(p);
                p.to_path_buf()
            })
            .unwrap_or_else(std::env::temp_dir);

        let unique = format!(
            "gc-yara-{}-{}",
            std::process::id(),
            chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0)
        );
        let tmp_dir = tmp_parent.join(unique);
        std::fs::create_dir_all(&tmp_dir).map_err(|e| YaraError::Other(e.to_string()))?;

        if use_builtin || rules_dir.is_none() {
            let cleaned_b64: String = BUILTIN_RULES_B64
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            let raw = STANDARD
                .decode(cleaned_b64.as_bytes())
                .map_err(|e| YaraError::Other(format!("yara builtin rules decode: {}", e)))?;
            let builtin_path = tmp_dir.join("builtin.yar");
            std::fs::write(&builtin_path, raw).map_err(|e| YaraError::Other(e.to_string()))?;
            dirs.push(tmp_dir.clone());
        }

        let blocks = collect_rules(&dirs);
        if blocks.is_empty() {
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return Err(YaraError::Other("no .yar rules found".into()));
        }

        let combined = tmp_dir.join("combined.yar");
        let mut runner = Runner {
            bin,
            rules_file: combined.clone(),
            tmp_dir: tmp_dir.clone(),
            timeout: Duration::from_secs(60),
            rules_loaded: 0,
            rules_dropped: 0,
            dropped_names: Vec::new(),
        };

        if let Err(e) = runner.compile_with_repair(&combined, blocks) {
            let _ = std::fs::remove_dir_all(&tmp_dir);
            return Err(YaraError::Other(e));
        }

        Ok(runner)
    }

    fn compile_with_repair(&mut self, path: &Path, mut live: Vec<RuleBlock>) -> Result<(), String> {
        let mut dropped: HashSet<String> = HashSet::new();
        let devnull = if cfg!(windows) { "NUL" } else { "/dev/null" };

        for _attempt in 0..64 {
            let rendered = render_blocks(&live);
            std::fs::write(path, rendered).map_err(|e| e.to_string())?;

            let mut cmd = Command::new(&self.bin);
            cmd.args(["-w"])
                .arg(path)
                .arg(devnull)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            hide_window(&mut cmd);
            let output = run_with_timeout(cmd, Duration::from_secs(60))?;
            if output.status.success() {
                self.rules_loaded = live.len();
                self.rules_dropped = dropped.len();
                let mut names: Vec<String> = dropped.into_iter().collect();
                names.sort();
                self.dropped_names = names;
                return Ok(());
            }
            let combined_text = format!(
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let Some(caps) = FAILING_RULE.captures(&combined_text) else {
                if combined_text.contains("could not open file") {
                    return Err(format!(
                        "yara could not read combined rules file ({}). Host antivirus likely blocked it; add temp dir exclusion or pass -no-yara",
                        combined_text.trim()
                    ));
                }
                return Err(format!("yara rules failed to compile: {}", combined_text.trim()));
            };
            let name = caps[1].to_string();
            if !dropped.insert(name.clone()) {
                return Err(format!("yara rules failed to compile: {}", combined_text.trim()));
            }
            live.retain(|b| b.name != name);
        }
        Err(format!(
            "yara rules did not compile after dropping {} rule(s)",
            dropped.len()
        ))
    }

    pub fn scan(&self, target: &Path) -> Result<Vec<YaraMatch>, String> {
        let mut cmd = Command::new(&self.bin);
        cmd.args(["-w"])
            .arg(&self.rules_file)
            .arg(target)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        hide_window(&mut cmd);
        let output = run_with_timeout(cmd, self.timeout)?;
        if !output.status.success() {
            return Err(format!(
                "yara exited with {}: {}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        let text = String::from_utf8_lossy(&output.stdout);
        let target_str = target.to_string_lossy().into_owned();
        let mut matches = Vec::new();
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() {
                continue;
            }
            if let Some((rule, path)) = line.split_once(' ') {
                matches.push(YaraMatch {
                    rule: rule.to_string(),
                    path: path.trim().to_string(),
                });
            } else {
                matches.push(YaraMatch {
                    rule: line.to_string(),
                    path: target_str.clone(),
                });
            }
        }
        Ok(matches)
    }
}

impl Drop for Runner {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.tmp_dir);
    }
}

pub(crate) fn run_with_timeout(
    mut cmd: Command,
    timeout: Duration,
) -> Result<std::process::Output, String> {
    let mut child = cmd.spawn().map_err(|e| e.to_string())?;
    let start = Instant::now();
    // Drain stdout/stderr on helper threads so pipes never deadlock while polling wait.
    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let out_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut p) = stdout_pipe {
            let _ = std::io::Read::read_to_end(p, &mut buf);
        }
        buf
    });
    let err_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut p) = stderr_pipe {
            let _ = std::io::Read::read_to_end(p, &mut buf);
        }
        buf
    });

    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("process timeout".into());
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(e) => return Err(e.to_string()),
        }
    };
    let stdout = out_handle.join().unwrap_or_default();
    let stderr = err_handle.join().unwrap_or_default();
    Ok(std::process::Output {
        status,
        stdout,
        stderr,
    })
}

#[derive(Debug, Clone)]
struct RuleBlock {
    name: String,
    text: String,
}

fn collect_rules(dirs: &[PathBuf]) -> Vec<RuleBlock> {
    let mut blocks = Vec::new();
    let mut seen = HashSet::new();
    for d in dirs {
        let Ok(rd) = std::fs::read_dir(d) else {
            continue;
        };
        let mut entries: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && p.extension()
                        .and_then(|s| s.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("yar"))
            })
            .collect();
        entries.sort();
        for p in entries {
            let Ok(src) = std::fs::read_to_string(&p) else {
                continue;
            };
            for rb in split_rules(&src) {
                if !rb.name.is_empty() && seen.insert(rb.name.clone()) {
                    blocks.push(rb);
                }
            }
        }
    }
    blocks
}

fn split_rules(src: &str) -> Vec<RuleBlock> {
    let mut out = Vec::new();
    let mut cur: Vec<&str> = Vec::new();
    let mut depth: i32 = 0;
    let mut in_rule = false;
    let mut seen_brace = false;
    let mut in_block_comment = false;
    let mut name = String::new();

    for line in src.split('\n') {
        if !in_rule {
            if !in_block_comment {
                if let Some(caps) = RULE_START.captures(line) {
                    in_rule = true;
                    name = caps[1].to_string();
                    cur.clear();
                    cur.push(line);
                    let (d, opened) = count_braces(line, &mut in_block_comment);
                    depth = d;
                    seen_brace = opened;
                    if seen_brace && depth <= 0 {
                        out.push(RuleBlock {
                            name: std::mem::take(&mut name),
                            text: cur.join("\n"),
                        });
                        cur.clear();
                        in_rule = false;
                        seen_brace = false;
                        depth = 0;
                    }
                    continue;
                }
            }
            let _ = count_braces(line, &mut in_block_comment);
            continue;
        }
        cur.push(line);
        let (d, opened) = count_braces(line, &mut in_block_comment);
        if opened {
            seen_brace = true;
        }
        depth += d;
        if seen_brace && depth <= 0 {
            out.push(RuleBlock {
                name: std::mem::take(&mut name),
                text: cur.join("\n"),
            });
            cur.clear();
            in_rule = false;
            seen_brace = false;
            depth = 0;
        }
    }
    out
}

fn count_braces(line: &str, in_block_comment: &mut bool) -> (i32, bool) {
    let b = line.as_bytes();
    let mut depth = 0i32;
    let mut opened = false;
    let mut in_str = false;
    let mut i = 0usize;

    while i < b.len() {
        let c = b[i];
        if *in_block_comment {
            if c == b'*' && b.get(i + 1) == Some(&b'/') {
                *in_block_comment = false;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if in_str {
            if c == b'\\' {
                i += 2;
                continue;
            }
            if c == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        match c {
            b'"' => {
                in_str = true;
                i += 1;
            }
            b'/' if b.get(i + 1) == Some(&b'/') => break,
            b'/' if b.get(i + 1) == Some(&b'*') => {
                *in_block_comment = true;
                i += 2;
            }
            b'{' => {
                depth += 1;
                opened = true;
                i += 1;
            }
            b'}' => {
                depth -= 1;
                i += 1;
            }
            _ => i += 1,
        }
    }
    (depth, opened)
}

fn render_blocks(blocks: &[RuleBlock]) -> String {
    let mut out = String::new();
    for b in blocks {
        out.push_str(&b.text);
        out.push_str("\n\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_rules_with_block_comments_and_braces_in_strings() {
        let src = r#"
/* rule Fake { condition: true } */
rule FirstRule {
  strings:
    $a = "hello { world }"
  condition:
    $a
}
rule SecondRule {
  condition: true
}
"#;
        let blocks = split_rules(src);
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0].name, "FirstRule");
        assert_eq!(blocks[1].name, "SecondRule");
    }
}
