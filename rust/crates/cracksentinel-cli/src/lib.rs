//! Shared Go-compatible CLI flag parser for all CrackSentinel executables.
//!
//! Supports:
//! - Single-dash (`-workers 3`, `-no-cache`) and double-dash (`--workers 3`) flags
//! - Inline (`-skip-assets=false`, `-workers=4`) and space-separated (`-workers 4`) values
//! - Positional arguments freely intermixed before, between, or after flags
//! - `--` end-of-flags terminator

use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone)]
pub struct FlagParser {
    bool_flags: HashSet<String>,
    val_flags: HashSet<String>,
}

#[derive(Debug, Default)]
pub struct ParsedArgs {
    bools: HashMap<String, bool>,
    values: HashMap<String, String>,
    pub positionals: Vec<String>,
}

impl FlagParser {
    pub fn new(bool_names: &[&str], value_names: &[&str]) -> Self {
        Self {
            bool_flags: bool_names.iter().map(|s| (*s).to_string()).collect(),
            val_flags: value_names.iter().map(|s| (*s).to_string()).collect(),
        }
    }

    pub fn parse(&self, args: &[String]) -> Result<ParsedArgs, String> {
        let mut out = ParsedArgs::default();
        let mut i = 0usize;
        while i < args.len() {
            let raw = &args[i];
            if raw == "--" {
                out.positionals.extend(args[i + 1..].iter().cloned());
                break;
            }
            if raw.starts_with('-') && raw.len() > 1 {
                let stripped = raw
                    .strip_prefix("--")
                    .or_else(|| raw.strip_prefix('-'))
                    .unwrap_or(raw);
                let (name, inline_val) = match stripped.split_once('=') {
                    Some((k, v)) => (k, Some(v)),
                    None => (stripped, None),
                };
                if self.bool_flags.contains(name) {
                    let b = match inline_val {
                        None => true,
                        Some(v) => parse_go_bool(name, v)?,
                    };
                    out.bools.insert(name.to_string(), b);
                    i += 1;
                    continue;
                }
                if self.val_flags.contains(name) {
                    let val = match inline_val {
                        Some(v) => v.to_string(),
                        None => {
                            if i + 1 >= args.len() {
                                return Err(format!("flag needs an argument: -{name}"));
                            }
                            i += 1;
                            args[i].clone()
                        }
                    };
                    out.values.insert(name.to_string(), val);
                    i += 1;
                    continue;
                }
                return Err(format!("flag provided but not defined: -{name}"));
            }
            out.positionals.push(raw.clone());
            i += 1;
        }
        Ok(out)
    }
}

impl ParsedArgs {
    pub fn get_bool(&self, name: &str, default: bool) -> bool {
        self.bools.get(name).copied().unwrap_or(default)
    }

    pub fn get_str(&self, name: &str, default: &str) -> String {
        self.values
            .get(name)
            .cloned()
            .unwrap_or_else(|| default.to_string())
    }

    pub fn get_usize(&self, name: &str, default: usize) -> Result<usize, String> {
        match self.values.get(name) {
            None => Ok(default),
            Some(v) => v
                .trim()
                .parse::<usize>()
                .map_err(|_| format!("invalid integer value {v:?} for flag -{name}")),
        }
    }

    pub fn get_i32(&self, name: &str, default: i32) -> Result<i32, String> {
        match self.values.get(name) {
            None => Ok(default),
            Some(v) => v
                .trim()
                .parse::<i32>()
                .map_err(|_| format!("invalid integer value {v:?} for flag -{name}")),
        }
    }

    pub fn get_i64(&self, name: &str, default: i64) -> Result<i64, String> {
        match self.values.get(name) {
            None => Ok(default),
            Some(v) => v
                .trim()
                .parse::<i64>()
                .map_err(|_| format!("invalid integer value {v:?} for flag -{name}")),
        }
    }

    pub fn get_u64(&self, name: &str, default: u64) -> Result<u64, String> {
        match self.values.get(name) {
            None => Ok(default),
            Some(v) => v
                .trim()
                .parse::<u64>()
                .map_err(|_| format!("invalid integer value {v:?} for flag -{name}")),
        }
    }

    pub fn get_f64(&self, name: &str, default: f64) -> Result<f64, String> {
        match self.values.get(name) {
            None => Ok(default),
            Some(v) => v
                .trim()
                .parse::<f64>()
                .map_err(|_| format!("invalid float value {v:?} for flag -{name}")),
        }
    }
}

fn parse_go_bool(name: &str, raw: &str) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "t" | "true" | "yes" | "on" => Ok(true),
        "0" | "f" | "false" | "no" | "off" => Ok(false),
        _ => Err(format!("invalid boolean value {raw:?} for flag -{name}")),
    }
}

pub fn split_csv(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

pub fn env_or(val: String, env_name: &str) -> String {
    if !val.is_empty() {
        val
    } else {
        std::env::var(env_name).unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_go_style_flags_with_reordered_positionals() {
        let fp = FlagParser::new(
            &["no-cache", "skip-assets", "jev"],
            &["workers", "json", "jev-confidence"],
        );
        let args: Vec<String> = [
            "test_data",
            "-no-cache",
            "--workers",
            "4",
            "-skip-assets=false",
            "-json=out.json",
            "-jev",
            "-jev-confidence",
            "0.85",
            "second_folder",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();

        let p = fp.parse(&args).expect("parse flags");
        assert!(p.get_bool("no-cache", false));
        assert!(!p.get_bool("skip-assets", true));
        assert!(p.get_bool("jev", false));
        assert_eq!(p.get_usize("workers", 3).unwrap(), 4);
        assert_eq!(p.get_str("json", ""), "out.json");
        assert!((p.get_f64("jev-confidence", 0.9).unwrap() - 0.85).abs() < 1e-9);
        assert_eq!(p.positionals, vec!["test_data", "second_folder"]);
    }

    #[test]
    fn rejects_unknown_flag_and_respects_double_dash() {
        let fp = FlagParser::new(&["quiet"], &["workers"]);
        let bad: Vec<String> = vec!["-bogus".into()];
        assert!(fp.parse(&bad).is_err());

        let dd: Vec<String> = vec!["-quiet".into(), "--".into(), "-not-a-flag".into()];
        let p = fp.parse(&dd).unwrap();
        assert!(p.get_bool("quiet", false));
        assert_eq!(p.positionals, vec!["-not-a-flag"]);
    }
}
