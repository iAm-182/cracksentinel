use memchr::memmem;
use once_cell::sync::Lazy;
use regex::Regex;
use serde::Deserialize;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::time::{Duration, Instant};

use crate::mcpclient;
use crate::model::{DeepFuncHit, DeepReport, DeepStringHit, DotnetInfo, GoDep, GoInfo};
use crate::obf::s as obf;
use crate::pe;

static IOC_PATTERNS: Lazy<Vec<String>> = Lazy::new(|| {
    [
        "LT84MjU1MQ==",
        "PjMpOTUoPg==",
        "Lj82Pz0oOzc=",
        "HT8uGykjNDkRPyMJLjsuPw==",
        "CT8uDTM0PjUtKRI1NTEfIg==",
        "LTs2Nj8udD47Lg==",
        "FjU9MzR6HjsuOw==",
        "OTU1MTM/KXQpKzYzLj8=",
        "GSgjKi4PNCooNS4/OS4eOy47",
        "DwgWHjUtNDY1Oz4ONRwzNj8=",
        "GSg/Oy4/CD83NS4/DjIoPzs+",
        "DSgzLj8KKDU5PykpFz83NSgj",
        "DDMoLi87Nhs2NjU5HyI=",
        "KjUtPygpMj82Ng==",
        "OTc+dD8iPw==",
        "KTkyLjspMSk=",
        "OTUqI3czLj83",
        "Mi4uKmB1dQ==",
    ]
    .iter()
    .map(|b| obf(b))
    .collect()
});

static SUSPICIOUS_FUNCS: Lazy<Vec<String>> = Lazy::new(|| {
    [
        "HT8uGykjNDkRPyMJLjsuPw==",
        "CT8uDTM0PjUtKRI1NTEfIg==",
        "DSgzLj8KKDU5PykpFz83NSgj",
        "GSg/Oy4/CD83NS4/DjIoPzs+",
        "DDMoLi87Nhs2NjU5HyI=",
        "GSgjKi4PNCooNS4/OS4eOy47",
        "DwgWHjUtNDY1Oz4ONRwzNj8=",
        "DTM0HyI/OQ==",
    ]
    .iter()
    .map(|b| obf(b))
    .collect()
});

static RE_PROC_NAME: Lazy<Regex> =
    Lazy::new(|| Regex::new(&obf("eDQ7Nz94BilwYAYpcHhyAQR4ByFrdmtoaidzeA==")).unwrap());
static RE_COUNT: Lazy<Regex> =
    Lazy::new(|| Regex::new(&obf("eDk1LzQueAYpcGAGKXByBj5xcw==")).unwrap());

fn rea_command() -> Vec<String> {
    if let Ok(v) = std::env::var(obf("CB8bBRcZCgUZFRcXGxQe")) {
        let parts: Vec<String> = v.split_whitespace().map(|s| s.to_string()).collect();
        if !parts.is_empty() {
            return parts;
        }
    }
    [
        "OTc+dD8iPw==",
        "dT4=",
        "dTk=",
        "NCoi",
        "dyM=",
        "KD87dzs9PzQuKRpsdG90ag==",
        "Nzkq",
    ]
    .iter()
    .map(|b| obf(b))
    .collect()
}

pub fn run_report(path: &Path, timeout: Duration) -> Result<DeepReport, String> {
    let t0 = Instant::now();
    let abs_path = fs::canonicalize(path)
        .map(|p| {
            let s = p.to_string_lossy();
            s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
        })
        .unwrap_or_else(|_| path.to_string_lossy().into_owned());
    let mut rep = DeepReport::default();

    let client = mcpclient::Client::spawn(&rea_command(), &[], timeout)
        .map_err(|e| format!("spawn REA MCP: {e}"))?;

    client
        .initialize(&obf("PTs3PzkoOzkxdz4/Pyo="))
        .map_err(|e| format!("initialize REA MCP: {e}"))?;

    let tools = client
        .list_tools()
        .map_err(|e| format!("tools/list: {e}"))?;
    rep.server_tools = tools.len();
    rep.rea_available = !tools.is_empty();

    let find = |sub: &str| -> String {
        let sub_low = sub.to_ascii_lowercase();
        for t in &tools {
            if t.name.to_ascii_lowercase().contains(&sub_low) {
                return t.name.clone();
            }
        }
        String::new()
    };

    let mut open = find(&obf("NSo/NAU4MzQ7KCM="));
    if open.is_empty() {
        open = find(&obf("NSo/NAU="));
    }
    let k_path = obf("KjsuMg==");
    if !open.is_empty() {
        match client.call_tool_text(&open, serde_json::json!({ k_path.clone(): abs_path })) {
            Ok(txt) => rep.open_output = truncate(&txt, 2000),
            Err(txt) => {
                rep.open_output = truncate(&txt, 2000);
                rep.errors
                    .push(format!("open_binary: {}", truncate(&txt, 200)));
            }
        }
    } else {
        rep.errors
            .push("no open_binary tool on REA server".to_string());
    }

    let mut ss = find(&obf("KT87KDkyBSkuKDM0PSk="));
    if ss.is_empty() {
        ss = find(&obf("KS4oMzQ9KQ=="));
    }
    let k_pattern = obf("KjsuLj8oNA==");
    if !ss.is_empty() {
        for p in IOC_PATTERNS.iter() {
            if let Ok(txt) = client.call_tool_text(&ss, serde_json::json!({ k_pattern.clone(): p }))
            {
                if !txt.trim().is_empty() {
                    rep.string_hits.push(DeepStringHit {
                        pattern: p.clone(),
                        output: truncate(&txt, 600),
                    });
                }
            }
        }
    } else {
        rep.errors
            .push("no string-search tool on REA server".to_string());
    }

    let lp = find(&obf("NjMpLgUqKDU5Pz4vKD8p"));
    if !lp.is_empty() {
        if let Ok(txt) = client.call_tool_text(&lp, serde_json::json!({ obf("NjM3My4="): 1000 })) {
            rep.procedures = proc_count(&txt);
        }
    }

    let sp = find(&obf("KT87KDkyBSooNTk/Pi8oPyk="));
    let mut pc = find(&obf("Kig1OT8+Lyg/BSopPy8+NQU5NT4/"));
    if pc.is_empty() {
        pc = find(&obf("Kik/Lz41BTk1Pj8="));
    }
    if pc.is_empty() {
        pc = find(&obf("OzQ7NiMgPwU8LzQ5LjM1NA=="));
    }
    if !sp.is_empty() && !pc.is_empty() {
        let k_proc = obf("Kig1OT8+Lyg/");
        for fn_name in SUSPICIOUS_FUNCS.iter() {
            let Ok(txt) =
                client.call_tool_text(&sp, serde_json::json!({ k_pattern.clone(): fn_name }))
            else {
                continue;
            };
            if txt.trim().is_empty() || !has_matches(&txt) {
                continue;
            }
            for name in proc_names(&txt) {
                let code = client
                    .call_tool_text(&pc, serde_json::json!({ k_proc.clone(): name }))
                    .unwrap_or_default();
                rep.func_hits.push(DeepFuncHit {
                    name,
                    pseudocode: truncate(&code, 1500),
                });
            }
        }
    } else {
        rep.errors
            .push("procedure search/pseudocode tools not found".to_string());
    }

    let gob = find(&obf("PTUFODM0Oygj"));
    if !gob.is_empty() && looks_like_go(Path::new(&abs_path)) {
        match client.call_tool_text(&gob, serde_json::json!({ k_path.clone(): abs_path })) {
            Err(txt) => rep
                .errors
                .push(format!("inspect_go_binary: {}", truncate(&txt, 200))),
            Ok(txt) => {
                if let Some(gi) = parse_go_info(&txt) {
                    rep.go = Some(gi);
                } else {
                    rep.errors
                        .push("inspect_go_binary: unrecognized output".to_string());
                }
            }
        }
    }

    let mfa = find(&obf("Nzs0Oz0/PgU7KC4zPDs5Lg=="));
    if !mfa.is_empty() && looks_like_dotnet(Path::new(&abs_path)) {
        let res = client
            .call_tool_text(
                &mfa,
                serde_json::json!({ k_path.clone(): abs_path, obf("Pj8uOzM2"): obf("KS83NzsoIw==") }),
            )
            .or_else(|_| client.call_tool_text(&mfa, serde_json::json!({ k_path: abs_path })));
        match res {
            Err(txt) => rep
                .errors
                .push(format!("inspect_managed_artifact: {}", truncate(&txt, 200))),
            Ok(txt) => {
                if let Some(di) = parse_dotnet_info(&txt) {
                    rep.dotnet = Some(di);
                } else {
                    rep.errors
                        .push("inspect_managed_artifact: unrecognized output".to_string());
                }
            }
        }
    }

    rep.elapsed_ms = t0.elapsed().as_millis() as i64;
    Ok(rep)
}

pub fn run(path: &Path, timeout: Duration, out_path: Option<&Path>) -> Result<(), String> {
    let rep = run_report(path, timeout)?;
    if let Some(out) = out_path.filter(|p| !p.as_os_str().is_empty()) {
        let b = serde_json::to_vec_pretty(&rep).map_err(|e| e.to_string())?;
        if let Err(e) = fs::write(out, b) {
            eprintln!("write deep report error: {e}");
        } else {
            println!("Deep report: {}", out.display());
        }
    }
    println!("REA deep-dive: {}", path.display());
    println!("  tools on server : {}", rep.server_tools);
    println!("  procedures      : {}", rep.procedures);
    println!("  string IOC hits : {}", rep.string_hits.len());
    for h in &rep.string_hits {
        println!("    - {:24} {}", h.pattern, first_line(&h.output, 90));
    }
    println!("  suspicious funcs: {}", rep.func_hits.len());
    for f in &rep.func_hits {
        println!("    - {} ({} chars pseudocode)", f.name, f.pseudocode.len());
    }
    if let Some(ref g) = rep.go {
        println!(
            "  go: {} module={} deps={}",
            g.go_version,
            g.module_path,
            g.dependencies.len()
        );
    }
    if let Some(ref d) = rep.dotnet {
        println!(
            "  dotnet: assembly={} version={} target={}",
            d.assembly, d.version, d.target_framework
        );
    }
    if !rep.errors.is_empty() {
        println!("  warnings: {}", rep.errors.join("; "));
    }
    println!("  elapsed: {} ms", rep.elapsed_ms);
    Ok(())
}

fn truncate(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars).collect();
        out.push_str("...");
        out
    }
}

fn first_line(s: &str, max_chars: usize) -> String {
    let trimmed = s.trim();
    let line = trimmed.lines().next().unwrap_or("").trim();
    truncate(line, max_chars)
}

fn has_matches(s: &str) -> bool {
    let k1 = obf("eCg7LQUoPykvNi54YAEH");
    let k2 = obf("eDQ1KDc7NjMgPz4FKD8pLzYueGABBw==");
    if s.contains(&k1) || s.contains(&k2) {
        let k3 = obf("eCg7LQUoPykvNi54YAEh");
        let k4 = obf("eDQ1KDc7NjMgPz4FKD8pLzYueGABIQ==");
        return s.contains(&k3) || s.contains(&k4);
    }
    !s.is_empty()
}

fn proc_names(s: &str) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let dot_exe = obf("dD8iPw==");
    for cap in RE_PROC_NAME.captures_iter(s) {
        let n = cap[1].to_string();
        if seen.contains(&n) || n.contains(&dot_exe) {
            continue;
        }
        seen.insert(n.clone());
        out.push(n);
        if out.len() >= 4 {
            break;
        }
    }
    out
}

fn proc_count(s: &str) -> usize {
    if let Some(cap) = RE_COUNT.captures(s) {
        if let Ok(n) = cap[1].parse::<usize>() {
            if n > 0 {
                return n;
            }
        }
    }
    s.lines().filter(|l| !l.trim().is_empty()).count()
}

pub fn looks_like_go(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let needle = obf("HTV6OC8zNj4zNDxg").into_bytes();
    let finder = memmem::Finder::new(&needle);
    const WIN: usize = 1 << 20;
    let mut buf = vec![0u8; WIN + 15];
    let mut carry = 0usize;
    loop {
        let n = match f.read(&mut buf[carry..]) {
            Ok(0) => return false,
            Ok(n) => n,
            Err(_) => return false,
        };
        let total = carry + n;
        if finder.find(&buf[..total]).is_some() {
            return true;
        }
        if total >= 15 {
            buf.copy_within(total - 15..total, 0);
            carry = 15;
        } else {
            carry = total;
        }
    }
}

fn looks_like_dotnet(path: &Path) -> bool {
    pe::analyze(path).map(|i| i.dotnet).unwrap_or(false)
}

#[derive(Deserialize, Default)]
struct GoEvidence {
    #[serde(default)]
    normalized_result: GoNorm,
}
#[derive(Deserialize, Default)]
struct GoNorm {
    #[serde(default)]
    build_info: GoBuildInfo,
}
#[derive(Deserialize, Default)]
struct GoBuildInfo {
    #[serde(default)]
    go_version: String,
    #[serde(default)]
    module: GoMod,
}
#[derive(Deserialize, Default)]
struct GoMod {
    #[serde(default)]
    path: String,
    #[serde(default)]
    main: GoMain,
    #[serde(default)]
    dependencies: Vec<GoMain>,
    #[serde(default)]
    settings: Vec<GoSetting>,
}
#[derive(Deserialize, Default)]
struct GoMain {
    #[serde(default)]
    path: String,
    #[serde(default)]
    version: String,
}
#[derive(Deserialize, Default)]
struct GoSetting {
    #[serde(default)]
    key: String,
    #[serde(default)]
    value: String,
}

pub fn parse_go_info(txt: &str) -> Option<GoInfo> {
    let ev: GoEvidence = serde_json::from_str(txt).ok()?;
    let bi = ev.normalized_result.build_info;
    if bi.go_version.is_empty() && bi.module.path.is_empty() {
        return None;
    }
    let mut settings = BTreeMap::new();
    for s in bi.module.settings {
        settings.insert(s.key, s.value);
    }
    Some(GoInfo {
        go_version: bi.go_version,
        module_path: bi.module.path,
        main_path: bi.module.main.path,
        main_version: bi.module.main.version,
        dependencies: bi
            .module
            .dependencies
            .into_iter()
            .map(|d| GoDep {
                path: d.path,
                version: d.version,
            })
            .collect(),
        settings,
    })
}

pub fn parse_dotnet_info(txt: &str) -> Option<DotnetInfo> {
    let raw: Value = serde_json::from_str(txt).ok()?;
    let root = raw.as_object()?;
    let nr = root
        .get(&obf("NDUoNzs2MyA/PgUoPykvNi4="))
        .and_then(|v| v.as_object())
        .unwrap_or(root);

    let assembly = find_key(
        nr,
        &[
            &obf("OykpPzc4NiMFNDs3Pw=="),
            &obf("OykpPzc4NiM="),
            &obf("NDs3Pw=="),
        ],
    );
    let version = find_key(
        nr,
        &[
            &obf("OykpPzc4NiMFLD8oKTM1NA=="),
            &obf("LD8oKTM1NA=="),
            &obf("OykpPzc4NiMsPygpMzU0"),
        ],
    );
    let target = find_key(
        nr,
        &[
            &obf("LjsoPT8uBTwoOzc/LTUoMQ=="),
            &obf("PCg7Nz8tNSgx"),
            &obf("LjsoPT8uPCg7Nz8tNSgx"),
        ],
    );
    let module = find_key(
        nr,
        &[
            &obf("NzU+LzY/"),
            &obf("NzU+LzY/BTQ7Nz8="),
            &obf("NzU+LzY/NDs3Pw=="),
        ],
    );
    let mvid = find_key(nr, &[&obf("NywzPg=="), &obf("NzU+LzY/BSw/KCkzNTQFMz4=")]);

    let summary_key = find_key(nr, &[&obf("KS83NzsoIw=="), &obf("Pj8pOSgzKi4zNTQ=")]);
    let summary = if !summary_key.is_empty() {
        truncate(&summary_key, 400)
    } else {
        truncate(&first_line(txt, 400), 400)
    };
    if assembly.is_empty()
        && version.is_empty()
        && target.is_empty()
        && module.is_empty()
        && mvid.is_empty()
    {
        return None;
    }
    Some(DotnetInfo {
        assembly,
        version,
        target_framework: target,
        module,
        mvid,
        summary,
    })
}

fn find_key(m: &Map<String, Value>, names: &[&str]) -> String {
    for &name in names {
        let s = find_key_one(m, &name.to_ascii_lowercase());
        if !s.is_empty() {
            return s;
        }
    }
    String::new()
}

fn find_key_one(root: &Map<String, Value>, name_low: &str) -> String {
    let mut level: Vec<&Map<String, Value>> = vec![root];
    for _depth in 0..=6 {
        if level.is_empty() {
            break;
        }
        let mut next = Vec::new();
        for obj in &level {
            let mut keys: Vec<&String> = obj.keys().collect();
            keys.sort();
            for k in &keys {
                if k.to_ascii_lowercase() == name_low {
                    if let Some(s) = obj.get(*k).and_then(|v| v.as_str()) {
                        if !s.is_empty() {
                            return s.to_string();
                        }
                    }
                }
            }
            for k in &keys {
                if let Some(sub) = obj.get(*k).and_then(|v| v.as_object()) {
                    next.push(sub);
                }
            }
        }
        level = next;
    }
    String::new()
}
