pub mod container;
pub mod judge;

use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant, UNIX_EPOCH};
use walkdir::WalkDir;

use crate::authenticode;
use crate::cache::{self, Cache};
use crate::deobf;
use crate::filetype::{self, Kind};
use crate::jev;
use crate::known;
use crate::model::{FileResult, Finding, Summary, Verdict};
use crate::motw;
use crate::online;
use crate::pe;
use crate::procutil::hide_window;
use crate::rules::{self, trunc_str, MatchInput};
use crate::sandbox;
use crate::sigfeed;
use crate::telemetry;
use crate::text;
use crate::unpack;
use crate::yara::{self, run_with_timeout};

pub use container::extractors_available;

pub const CAPABILITY_CAP: i32 = 35;
pub const SIGNED_CAPABILITY_CAP: i32 = 15;
pub const RUNTIME_CAPABILITY_CAP: i32 = 12;
const QUARANTINE_DIR_NAME: &str = ".quarantine";

static UNPACK_SEQ: AtomicU64 = AtomicU64::new(1);

pub type ProgressCallback = Arc<dyn Fn(usize, &FileResult) + Send + Sync>;

#[derive(Clone)]
pub struct Config {
    pub root: PathBuf,
    pub workers: usize,
    pub max_size_mb: i64,
    pub skip_assets: bool,
    pub excludes: Vec<String>,
    pub use_cache: bool,
    pub cache_path: PathBuf,
    pub quiet: bool,
    pub full_read_mb: i64,
    pub verbose_hits: bool,
    pub online: Option<Arc<online::Client>>,
    pub yara: Option<Arc<yara::Runner>>,
    pub extract_depth: usize,
    pub extract_max_mb: i64,
    pub detonate: bool,
    pub detonate_min: i32,
    pub detonator_dir: String,
    pub no_unpack: bool,
    pub telemetry: Option<Arc<telemetry::Client>>,
    pub temp_dir: Option<PathBuf>,
    pub judge: Option<Arc<jev::Client>>,
    pub judge_min: i32,
    pub judge_max: i32,
    pub judge_override: bool,
    pub judge_min_confidence: f64,
    pub judge_max_files: usize,
    pub judge_concurrency: usize,
    pub judge_validate: bool,
    pub judge_claim_threshold: f64,
    pub judge_threshold: f64,
    pub judge_calibration: Option<Arc<jev::Calibrator>>,
    pub carve: bool,
    pub carve_max_mb: i64,
    pub on_progress: Option<ProgressCallback>,
    pub cancel: Option<Arc<AtomicBool>>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            root: PathBuf::new(),
            workers: 4,
            max_size_mb: 512,
            skip_assets: true,
            excludes: Vec::new(),
            use_cache: true,
            cache_path: PathBuf::from(".gamecrack-cache.jsonl"),
            quiet: false,
            full_read_mb: 32,
            verbose_hits: false,
            online: None,
            yara: None,
            extract_depth: 1,
            extract_max_mb: 512,
            detonate: false,
            detonate_min: 30,
            detonator_dir: "detonator".to_string(),
            no_unpack: false,
            telemetry: None,
            temp_dir: None,
            judge: None,
            judge_min: 20,
            judge_max: 85,
            judge_override: false,
            judge_min_confidence: 0.7,
            judge_max_files: 8,
            judge_concurrency: 4,
            judge_validate: false,
            judge_claim_threshold: 0.5,
            judge_threshold: 0.3,
            judge_calibration: None,
            carve: false,
            carve_max_mb: 16 * 1024,
            on_progress: None,
            cancel: None,
        }
    }
}

pub(crate) struct JudgeBudgetState {
    pub used: usize,
    pub warned: bool,
}

struct JudgeSem {
    count: Mutex<usize>,
    limit: usize,
    cvar: Condvar,
}

pub(crate) struct JudgePermit<'a>(&'a JudgeSem);
impl Drop for JudgePermit<'_> {
    fn drop(&mut self) {
        let mut c = self.0.count.lock().unwrap();
        *c = c.saturating_sub(1);
        self.0.cvar.notify_one();
    }
}

struct DetState {
    failed: bool,
}

struct UpxState {
    probed: bool,
    path: Option<PathBuf>,
}

pub struct Scanner {
    pub(crate) cfg: Config,
    cache: Option<Cache>,
    tmp: Mutex<Option<PathBuf>>,
    det_state: Mutex<DetState>,
    upx_state: Mutex<UpxState>,
    warned: Mutex<HashSet<String>>,
    pub(crate) judge_state: Mutex<JudgeBudgetState>,
    judge_sem: Option<JudgeSem>,
}

enum ScanTask {
    Scan(PathBuf),
    CarveSkipped(PathBuf, i64),
}

impl Scanner {
    pub fn new(mut cfg: Config) -> Result<Self, String> {
        if cfg.workers == 0 {
            cfg.workers = 1;
        }
        if cfg.full_read_mb <= 0 {
            cfg.full_read_mb = 32;
        }
        let judge_sem = if cfg.judge.as_ref().is_some_and(|j| j.enabled()) {
            let conc = if cfg.judge_concurrency == 0 {
                4
            } else {
                cfg.judge_concurrency
            };
            Some(JudgeSem {
                count: Mutex::new(0),
                limit: conc,
                cvar: Condvar::new(),
            })
        } else {
            None
        };

        let mut tmp_dir_path = None;
        if cfg.extract_depth > 0 {
            let base = cfg
                .temp_dir
                .clone()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(std::env::temp_dir);
            let _ = fs::create_dir_all(&base);
            let created = create_unique_dir(&base, "gc-extract-").or_else(|_| {
                let fallback = create_unique_dir(&std::env::temp_dir(), "gc-extract-");
                if let (Some(ref wanted), Ok(ref fb)) = (&cfg.temp_dir, &fallback) {
                    eprintln!(
                        "warning: -tmp-dir {:?} unavailable, falling back to {:?}",
                        wanted, fb
                    );
                }
                fallback
            })?;
            tmp_dir_path = Some(created);
        }

        let cache = if cfg.use_cache {
            Some(Cache::open(&cfg.cache_path).map_err(|e| e.to_string())?)
        } else {
            None
        };

        Ok(Self {
            cfg,
            cache,
            tmp: Mutex::new(tmp_dir_path),
            det_state: Mutex::new(DetState { failed: false }),
            upx_state: Mutex::new(UpxState {
                probed: false,
                path: None,
            }),
            warned: Mutex::new(HashSet::new()),
            judge_state: Mutex::new(JudgeBudgetState {
                used: 0,
                warned: false,
            }),
            judge_sem,
        })
    }

    pub fn temp_path(&self) -> Option<PathBuf> {
        self.tmp.lock().ok()?.clone()
    }

    pub(crate) fn tmp_path(&self) -> Option<PathBuf> {
        self.temp_path()
    }

    fn ensure_tmp_dir(&self) -> Option<PathBuf> {
        let mut g = self.tmp.lock().ok()?;
        if g.is_some() {
            return g.clone();
        }
        let base = self
            .cfg
            .temp_dir
            .clone()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(std::env::temp_dir);
        let _ = fs::create_dir_all(&base);
        let dir = create_unique_dir(&base, "gc-extract-")
            .or_else(|_| create_unique_dir(&std::env::temp_dir(), "gc-extract-"))
            .ok()?;
        *g = Some(dir.clone());
        Some(dir)
    }

    pub fn close(&self) {
        if let Some(ref c) = self.cache {
            c.flush();
        }
        if let Ok(mut g) = self.tmp.lock() {
            if let Some(p) = g.take() {
                let _ = fs::remove_dir_all(p);
            }
        }
    }

    pub(crate) fn warn_once(&self, msg: &str) {
        if let Ok(mut w) = self.warned.lock() {
            if w.insert(msg.to_string()) {
                eprintln!("{msg}");
            }
        }
    }

    pub(crate) fn is_canceled(&self) -> bool {
        self.cfg
            .cancel
            .as_ref()
            .is_some_and(|c| c.load(Ordering::Relaxed))
    }

    pub(crate) fn acquire_judge_permit(&self) -> Option<JudgePermit<'_>> {
        let sem = self.judge_sem.as_ref()?;
        let mut c = sem.count.lock().unwrap();
        while *c >= sem.limit {
            c = sem.cvar.wait(c).unwrap();
        }
        *c += 1;
        Some(JudgePermit(sem))
    }

    fn flush_telemetry(&self, sum: &Summary) {
        let Some(ref tc) = self.cfg.telemetry else {
            return;
        };
        if !tc.enabled() {
            return;
        }
        let mut entries = Vec::new();
        for r in &sum.results {
            if r.skipped || r.sha256.is_empty() {
                continue;
            }
            let rules: Vec<String> = r.findings.iter().take(6).map(|f| f.rule.clone()).collect();
            entries.push(telemetry::ReportEntry {
                sha: r.sha256.clone(),
                verdict: r.verdict.as_str().to_string(),
                score: r.score,
                rules,
            });
        }
        if let Err(e) = tc.report_batch(&entries) {
            self.warn_once(&format!("warning: telemetry report failed: {e}"));
            return;
        }
        if !self.cfg.quiet {
            println!(
                "telemetry: contributed {} verdict(s) to shared reputation",
                entries.len()
            );
        }
    }

    fn upx_bin(&self) -> Option<PathBuf> {
        let mut st = self.upx_state.lock().unwrap();
        if !st.probed {
            st.probed = true;
            st.path = container::find_in_path("upx");
        }
        st.path.clone()
    }

    fn try_unpack_upx(&self, path: &Path) -> Option<PathBuf> {
        let bin = self.upx_bin()?;
        let tmp = self.ensure_tmp_dir()?;
        let base = path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "sample.exe".to_string());
        let out = tmp.join(format!(
            "upx{}_{}",
            UNPACK_SEQ.fetch_add(1, Ordering::Relaxed),
            base
        ));
        let mut cmd = Command::new(&bin);
        cmd.args(["-d", "-q", "-o"])
            .arg(&out)
            .arg(path)
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        hide_window(&mut cmd);
        match run_with_timeout(cmd, Duration::from_secs(120)) {
            Ok(o) if o.status.success() => {
                if fs::metadata(&out).map(|m| m.len() > 0).unwrap_or(false) {
                    Some(out)
                } else {
                    let _ = fs::remove_file(&out);
                    None
                }
            }
            _ => {
                let _ = fs::remove_file(&out);
                None
            }
        }
    }

    fn detonate(&self, path: &Path) -> Option<sandbox::Report> {
        let mut st = self.det_state.lock().unwrap();
        if st.failed {
            return None;
        }
        let image = "cracksentinel-detonator";
        if !sandbox::image_exists(image) {
            for _ in 0..3 {
                std::thread::sleep(Duration::from_secs(2));
                if sandbox::image_exists(image) {
                    break;
                }
            }
        }
        if !sandbox::image_exists(image) {
            let dir = if self.cfg.detonator_dir.is_empty() {
                "detonator"
            } else {
                &self.cfg.detonator_dir
            };
            eprintln!("note: building detonator image {image} (one time, takes several minutes)...");
            if let Err(e) = sandbox::build_image(image, dir) {
                st.failed = true;
                eprintln!("warning: detonator image build failed: {e}");
                return None;
            }
        }
        match sandbox::detonate(path, image, 150, self.cfg.temp_dir.as_deref()) {
            Ok(rep) => Some(rep),
            Err(e) => {
                eprintln!("warning: detonation {}: {e}", path.display());
                None
            }
        }
    }

    pub fn run(&self) -> Result<Summary, String> {
        let root = self.cfg.root.clone();
        self.scan_paths(&[root])
    }

    /// Scan arbitrary files and/or directories in parallel using a bounded
    /// worker pool. Improvements over Go:
    /// - Skipped oversized files are carved inside worker threads (not blocking WalkDir)
    /// - Cancellation stops directory traversal AND in-flight workers promptly.
    pub fn scan_paths(&self, targets: &[PathBuf]) -> Result<Summary, String> {
        let start = Instant::now();
        let mut tasks = Vec::new();
        let mut seen = HashSet::new();
        let mut scanned_dirs = Vec::new();
        let mut walked = 0usize;

        for t in targets {
            if t.as_os_str().is_empty() || self.is_canceled() {
                continue;
            }
            let abs = normalize_abs(t);
            let Ok(meta) = fs::metadata(&abs) else {
                continue;
            };
            if meta.is_dir() {
                scanned_dirs.push(abs.clone());
                let mut it = WalkDir::new(&abs).into_iter();
                while let Some(entry_res) = it.next() {
                    if self.is_canceled() {
                        break;
                    }
                    let Ok(entry) = entry_res else {
                        continue;
                    };
                    let path = entry.path();
                    if entry.file_type().is_dir() {
                        if path != abs.as_path() {
                            let name = entry.file_name().to_string_lossy();
                            if name.starts_with('.')
                                || name.eq_ignore_ascii_case("$RECYCLE.BIN")
                                || name.eq_ignore_ascii_case("System Volume Information")
                                || name.eq_ignore_ascii_case(QUARANTINE_DIR_NAME)
                            {
                                it.skip_current_dir();
                                continue;
                            }
                        }
                        continue;
                    }
                    if !entry.file_type().is_file() {
                        continue;
                    }
                    let key = path.to_string_lossy().into_owned();
                    if !seen.insert(key) {
                        continue;
                    }
                    walked += 1;
                    if self.skip_file(path) {
                        let sz = entry.metadata().map(|m| m.len() as i64).unwrap_or(0);
                        tasks.push(ScanTask::CarveSkipped(path.to_path_buf(), sz));
                    } else {
                        tasks.push(ScanTask::Scan(path.to_path_buf()));
                    }
                }
            } else if meta.is_file() {
                let key = abs.to_string_lossy().into_owned();
                if seen.insert(key) {
                    walked += 1;
                    tasks.push(ScanTask::Scan(abs));
                }
            }
        }

        let (mut all, scanned) = self.execute_tasks(tasks);
        for dir in &scanned_dirs {
            apply_folder_heuristics(dir, &mut all);
        }
        let mut sum = self.summarize(all, scanned, walked);
        sum.duration_ms = start.elapsed().as_millis() as i64;
        self.flush_telemetry(&sum);
        Ok(sum)
    }

    pub fn scan_files(&self, paths: &[PathBuf]) -> Result<Summary, String> {
        let start = Instant::now();
        let walked = paths.len();
        let mut tasks = Vec::new();
        for p in paths {
            if self.skip_file(p) {
                continue;
            }
            tasks.push(ScanTask::Scan(p.clone()));
        }
        let (all, scanned) = self.execute_tasks(tasks);
        let mut sum = self.summarize(all, scanned, walked);
        sum.duration_ms = start.elapsed().as_millis() as i64;
        self.flush_telemetry(&sum);
        Ok(sum)
    }

    fn execute_tasks(&self, tasks: Vec<ScanTask>) -> (Vec<FileResult>, usize) {
        let workers = self.cfg.workers.max(1).min(tasks.len().max(1));
        let queue = Mutex::new(tasks.into_iter());
        let results = Mutex::new(Vec::new());
        let scanned = AtomicUsize::new(0);

        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| loop {
                    if self.is_canceled() {
                        break;
                    }
                    let task = {
                        let mut q = queue.lock().unwrap();
                        q.next()
                    };
                    let Some(task) = task else {
                        break;
                    };
                    let r = match task {
                        ScanTask::Scan(p) => self.scan_file(&p, 0, false),
                        ScanTask::CarveSkipped(p, sz) => self.carve_skipped(&p, sz),
                    };
                    if !r.skipped {
                        let n = scanned.fetch_add(1, Ordering::Relaxed) + 1;
                        if let Some(ref cb) = self.cfg.on_progress {
                            cb(n, &r);
                        }
                        if !self.cfg.quiet && r.verdict != Verdict::Clean {
                            println!(
                                "[{}] {}  {}  {}",
                                r.verdict,
                                r.score,
                                trunc_path(&r.path, 90),
                                top_finding(&r)
                            );
                        }
                    }
                    results.lock().unwrap().push(r);
                });
            }
        });

        let all = results.into_inner().unwrap();
        (all, scanned.load(Ordering::Relaxed))
    }

    fn summarize(&self, mut all: Vec<FileResult>, scanned: usize, walked: usize) -> Summary {
        all.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.path.cmp(&b.path)));
        let mut sum = Summary {
            files_scanned: scanned,
            files_skipped: walked.saturating_sub(scanned),
            bytes_scanned: 0,
            clean: 0,
            suspicious: 0,
            malicious: 0,
            duration_ms: 0,
            results: all,
        };
        for r in &sum.results {
            if r.skipped {
                continue;
            }
            sum.bytes_scanned += r.size;
            match r.verdict {
                Verdict::Clean => sum.clean += 1,
                Verdict::Suspicious => sum.suspicious += 1,
                Verdict::Malicious => sum.malicious += 1,
            }
        }
        sum
    }

    fn carve_skipped(&self, path: &Path, size: i64) -> FileResult {
        let mut res = FileResult {
            path: path.to_string_lossy().into_owned(),
            size,
            verdict: Verdict::Clean,
            skipped: true,
            ..Default::default()
        };
        let mut cache_key = String::new();
        if self.cache.is_some() && self.cfg.carve && size > 32 * 1024 * 1024 {
            cache_key = fast_carve_key(path, size);
            if !cache_key.is_empty() {
                if let Some(e) = self.cache.as_ref().and_then(|c| c.get(&cache_key)) {
                    if e.version == cache::CURRENT_VERSION {
                        if e.score == 0 && e.findings.is_empty() {
                            res.cached = true;
                            return res;
                        }
                        res.findings = e.findings;
                        res.skipped = false;
                        res.file_type = "data".to_string();
                        res.score = e.score;
                        res.verdict = Verdict::from_str_lossy(&e.verdict);
                        res.cached = true;
                        return res;
                    }
                }
            }
        }
        let findings = self.carve_into(Vec::new(), path, size, 0);
        if findings.is_empty() {
            if let Some(ref c) = self.cache {
                if !cache_key.is_empty() {
                    c.put_full(
                        &cache_key,
                        &FileResult {
                            verdict: Verdict::Clean,
                            file_type: "data".to_string(),
                            ..Default::default()
                        },
                        "",
                    );
                }
            }
            return res;
        }
        let has_actionable = findings
            .iter()
            .any(|f| f.severity > 0 || f.rule == "embedded_pe");
        if !has_actionable {
            if let Some(ref c) = self.cache {
                if !cache_key.is_empty() {
                    c.put_full(
                        &cache_key,
                        &FileResult {
                            verdict: Verdict::Clean,
                            file_type: "data".to_string(),
                            ..Default::default()
                        },
                        "",
                    );
                }
            }
            return res;
        }
        res.findings = findings;
        res.skipped = false;
        res.file_type = "data".to_string();
        let (score, verdict, extra) = compute_score(&res.findings, &[], false);
        res.findings.extend(extra);
        res.score = score;
        res.verdict = verdict;
        if let Some(ref c) = self.cache {
            if !cache_key.is_empty() {
                c.put_full(&cache_key, &res, "");
            }
        }
        res
    }

    fn carve_into(&self, mut findings: Vec<Finding>, path: &Path, size: i64, depth: usize) -> Vec<Finding> {
        if !self.cfg.carve {
            return findings;
        }
        let limit = if self.cfg.carve_max_mb <= 0 {
            16 * 1024 * 1024 * 1024
        } else {
            self.cfg.carve_max_mb * 1024 * 1024
        };
        if size > limit {
            return findings;
        }
        let window = if self.cfg.full_read_mb <= 0 {
            32 * 1024 * 1024
        } else {
            self.cfg.full_read_mb * 1024 * 1024
        };
        if size <= window {
            return findings;
        }
        let t0 = Instant::now();
        let carves = match pe::carve_pes(path, 8) {
            Ok(c) => c,
            Err(e) => {
                findings.push(Finding {
                    rule: "carve_failed".to_string(),
                    category: "packing".to_string(),
                    severity: 0,
                    detail: format!(
                        "could not search {:.1} MB for embedded executables: {e}",
                        size as f64 / (1 << 20) as f64
                    ),
                });
                return findings;
            }
        };
        let elapsed = t0.elapsed().as_secs_f64();
        if carves.is_empty() {
            findings.push(Finding {
                rule: "carved".to_string(),
                category: "packing".to_string(),
                severity: 0,
                detail: format!(
                    "searched {:.1} MB of data for embedded executables and found none ({elapsed:.1} s)",
                    size as f64 / (1 << 20) as f64
                ),
            });
            return findings;
        }
        let tmp_opt = self.tmp_path();
        for c in &carves {
            findings.push(Finding {
                rule: "embedded_pe".to_string(),
                category: "packing".to_string(),
                severity: 32,
                detail: c.describe(),
            });
            let Some(ref tmp) = tmp_opt else {
                findings.push(Finding {
                    rule: "carve_no_tmp".to_string(),
                    category: "packing".to_string(),
                    severity: 0,
                    detail: "no extraction directory: the embedded executable was found but not analysed".to_string(),
                });
                continue;
            };
            if c.size > 0 {
                let dst = tmp.join(format!(
                    "carve_{}_{}.exe",
                    UNPACK_SEQ.fetch_add(1, Ordering::Relaxed),
                    c.offset
                ));
                match pe::extract_embedded(path, c.offset, 0, &dst) {
                    Err(e) => {
                        findings.push(Finding {
                            rule: "carve_extract_failed".to_string(),
                            category: "packing".to_string(),
                            severity: 0,
                            detail: format!("could not extract the embedded executable: {e}"),
                        });
                    }
                    Ok(()) => {
                        let sub = self.scan_file(&dst, depth + 1, true);
                        let _ = fs::remove_file(&dst);
                        findings.push(Finding {
                            rule: "embedded_analysis".to_string(),
                            category: "packing".to_string(),
                            severity: 0,
                            detail: format!(
                                "the embedded executable was extracted and analysed: {}, score {}, {} finding(s)",
                                sub.verdict,
                                sub.score,
                                sub.findings.len()
                            ),
                        });
                        for mut f in sub.findings {
                            if f.severity <= 0 {
                                continue;
                            }
                            f.detail = format!("[embedded] {}", f.detail);
                            findings.push(f);
                        }
                    }
                }
            }
        }
        findings.push(Finding {
            rule: "carved".to_string(),
            category: "packing".to_string(),
            severity: 0,
            detail: format!(
                "searched {:.1} MB of data for embedded executables and found {} ({elapsed:.1} s)",
                size as f64 / (1 << 20) as f64,
                carves.len()
            ),
        });
        findings
    }

    fn skip_file(&self, path: &Path) -> bool {
        let Ok(meta) = fs::metadata(path) else {
            return true;
        };
        let sz = meta.len() as i64;
        if sz > self.cfg.max_size_mb * 1024 * 1024 {
            let is_container = self.cfg.extract_depth > 0 && filetype::is_expandable_container(path);
            if !is_container || sz > 8 * 1024 * 1024 * 1024 {
                return true;
            }
        }
        let ext = path
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| format!(".{}", s.to_ascii_lowercase()))
            .unwrap_or_default();
        for ex in &self.cfg.excludes {
            if !ex.is_empty() && ext.eq_ignore_ascii_case(ex) {
                return true;
            }
        }
        if self.cfg.skip_assets && filetype::classify(path) == Kind::Asset {
            return true;
        }
        false
    }

    pub fn scan_file(&self, path: &Path, depth: usize, sub: bool) -> FileResult {
        self.scan_file_evidence(path, depth, sub).0
    }

    /// Single-read file scan pipeline: reads/hashes once and passes `&[u8]`
    /// to filetype, PE analyzer, Authenticode, string extractors, deobfuscator,
    /// and AutoIt/Inno detectors, avoiding Go's 10x redundant `CreateFile` opens.
    pub fn scan_file_evidence(&self, path: &Path, depth: usize, sub: bool) -> (FileResult, jev::Evidence) {
        let t0 = Instant::now();
        let path_str = path.to_string_lossy().into_owned();
        let Ok(meta) = fs::metadata(path) else {
            return (
                FileResult {
                    path: path_str,
                    verdict: Verdict::Clean,
                    scan_ms: t0.elapsed().as_millis() as i64,
                    ..Default::default()
                },
                jev::Evidence::default(),
            );
        };
        let file_size = meta.len() as i64;
        let mut res = FileResult {
            path: path_str.clone(),
            size: file_size,
            ..Default::default()
        };

        let (sha, read_bytes, tail_bytes) = hash_and_head(path, self.cfg.full_read_mb);
        let whole_in_mem = file_size >= 0 && (read_bytes.len() as i64) >= file_size;
        res.sha256 = sha.clone();
        let kind = if !read_bytes.is_empty() {
            filetype::classify_with_bytes(path, &read_bytes)
        } else {
            filetype::classify(path)
        };
        res.file_type = kind.as_report_type().to_string();

        let online_on = self.cfg.online.as_ref().is_some_and(|o| o.enabled());
        if let Some(ref cache) = self.cache {
            if !sha.is_empty() && !online_on && !sub {
                if let Some(e) = cache.get(&sha) {
                    if e.version == cache::CURRENT_VERSION {
                        res.verdict = Verdict::from_str_lossy(&e.verdict);
                        res.score = e.score;
                        if !e.file_type.is_empty() {
                            res.file_type = e.file_type;
                        }
                        res.imphash = e.imphash;
                        res.packer = e.packer;
                        res.signed = e.signed;
                        res.signer = e.signer;
                        res.signature_status = e.signature_status;
                        res.findings = e.findings;
                        res.download_source = motw::read_motw(path);
                        res.cached = true;
                        res.scan_ms = t0.elapsed().as_millis() as i64;
                        return (res, jev::Evidence::default());
                    }
                }
            }
        }

        let mut pe_info: Option<pe::Info> = None;
        let mut pe_err = String::new();
        if kind == Kind::PE {
            let pe_res = if !read_bytes.is_empty() {
                let tail_slice = tail_bytes.as_deref().map(|t| {
                    if t.len() > 64 * 1024 {
                        &t[t.len() - 64 * 1024..]
                    } else {
                        t
                    }
                });
                pe::analyze_bytes(&read_bytes, file_size, tail_slice)
            } else {
                pe::analyze(path)
            };
            match pe_res {
                Ok(pi) => {
                    res.imphash = pi.imphash.clone();
                    res.packer = pi.packer.clone();
                    for sec in &pi.sections {
                        res.sections.push(format!("{}:{:.2}", sec.name, sec.entropy));
                    }
                    pe_info = Some(pi);
                }
                Err(e) => pe_err = e,
            }
        }

        // Authenticode BEFORE rules::match_rules so tampered/self-signed binaries
        // never receive the verified-publisher capability discount.
        let mut auth_findings = Vec::new();
        if kind == Kind::PE {
            let vr_res = if whole_in_mem && !read_bytes.is_empty() {
                Ok(authenticode::verify_bytes(&read_bytes))
            } else {
                authenticode::verify(path)
            };
            match vr_res {
                Ok(vr) if vr.signed() => {
                    res.signature_status = vr.status.as_str().to_string();
                    res.signer = vr.signer.clone();
                    match vr.status {
                        authenticode::Status::Intact => {
                            res.signed = !vr.self_signed;
                            auth_findings.push(Finding {
                                rule: "signed_by".to_string(),
                                category: "info".to_string(),
                                severity: 0,
                                detail: format!(
                                    "signed by {:?} (chain intact, {} certificate(s))",
                                    vr.signer, vr.chain
                                ),
                            });
                            if vr.self_signed {
                                auth_findings.push(Finding {
                                    rule: "self_signed_certificate".to_string(),
                                    category: "trust".to_string(),
                                    severity: 10,
                                    detail: format!(
                                        "the signature is self-signed ({:?}) - it proves nothing about the publisher, and a crack often signs itself to look legitimate",
                                        vr.signer
                                    ),
                                });
                            }
                            if vr.expired {
                                auth_findings.push(Finding {
                                    rule: "expired_certificate".to_string(),
                                    category: "trust".to_string(),
                                    severity: 5,
                                    detail: format!(
                                        "the signing certificate expired on {} (a signature timestamped while it was valid can still be valid)",
                                        vr.not_after
                                    ),
                                });
                            }
                        }
                        authenticode::Status::Mismatch => {
                            res.signed = false;
                            auth_findings.push(Finding {
                                rule: "signature_mismatch".to_string(),
                                category: "tampering".to_string(),
                                severity: 40,
                                detail: format!(
                                    "the file claims a signature from {:?} but the content no longer matches it - it was modified after signing",
                                    vr.signer
                                ),
                            });
                        }
                        _ => {
                            res.signed = false;
                            auth_findings.push(Finding {
                                rule: "signed_unreadable".to_string(),
                                category: "info".to_string(),
                                severity: 0,
                                detail: "the file carries a certificate table but the signature could not be parsed".to_string(),
                            });
                        }
                    }
                }
                Ok(_) => {
                    res.signature_status = "none".to_string();
                }
                Err(_) => {}
            }
        }

        let mut strs: Vec<String> = Vec::new();
        let mut extra_pre_findings: Vec<Finding> = Vec::new();
        if kind == Kind::PE {
            if !read_bytes.is_empty() {
                let ascii_slice = &read_bytes[..read_bytes.len().min(8 * 1024 * 1024)];
                let utf16_slice = &read_bytes[..read_bytes.len().min(4 * 1024 * 1024)];
                strs = dedup_cap(text::extract_ascii_bytes(ascii_slice, 6), 20_000);
                strs.extend(dedup_cap(text::extract_utf16_bytes(utf16_slice, 6), 10_000));
            } else {
                strs = dedup_cap(text::extract_ascii_file(path, 8 * 1024 * 1024, 6), 20_000);
                strs.extend(dedup_cap(
                    text::extract_utf16_file(path, 4 * 1024 * 1024, 6),
                    10_000,
                ));
            }
            if let Some(ref pi) = pe_info {
                if !pi.recovered_symbols.is_empty() {
                    strs.extend(pi.recovered_symbols.iter().cloned());
                }
            }
            if !read_bytes.is_empty() && !res.signed {
                let (stack_strs, xor_strs) = deobf::extract_stack_and_xor_strings(&read_bytes);
                if !stack_strs.is_empty() {
                    let preview = trunc_str(&stack_strs.join(", "), 80);
                    let cnt = stack_strs.len();
                    strs.extend(stack_strs);
                    extra_pre_findings.push(Finding {
                        rule: "pe_stack_strings".to_string(),
                        category: "evasion".to_string(),
                        severity: 12,
                        detail: format!(
                            "reconstructed {cnt} stack-built string(s) from machine code: {preview}"
                        ),
                    });
                }
                if !xor_strs.is_empty() {
                    let first = trunc_str(&xor_strs[0], 90);
                    strs.extend(xor_strs);
                    extra_pre_findings.push(Finding {
                        rule: "xor_obfuscated_c2".to_string(),
                        category: "evasion".to_string(),
                        severity: 50,
                        detail: format!(
                            "decoded single-byte XOR-obfuscated C2/stealer string in binary: {first}"
                        ),
                    });
                }
            }
        } else if !read_bytes.is_empty() {
            strs = dedup_cap(text::extract_ascii_bytes(&read_bytes, 6), 20_000);
            strs.extend(dedup_cap(text::extract_utf16_bytes(&read_bytes, 6), 10_000));
        }

        let low_ext = path
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| format!(".{}", s.to_ascii_lowercase()))
            .unwrap_or_default();

        // Static script deobfuscation & Ren'Py .rpyc
        if kind == Kind::Script {
            if low_ext == ".rpyc" {
                let rpyc_strs = unpack::inspect_rpyc(path);
                if !rpyc_strs.is_empty() {
                    strs.extend(dedup_cap(rpyc_strs, 8000));
                }
            } else if !read_bytes.is_empty() && deobf::can_deobfuscate_ext(path) {
                let dr = deobf::deobfuscate_script(&low_ext, &read_bytes);
                if !dr.lines.is_empty() {
                    strs.extend(dr.lines);
                }
                for tc in dr.techniques {
                    if tc == "utf16_bom_smuggling" {
                        extra_pre_findings.push(Finding {
                            rule: "batcloak_bom_smuggling".to_string(),
                            category: "evasion".to_string(),
                            severity: 45,
                            detail: "script uses fake UTF-16 BOM header over ASCII commands (BatCloak/Asian-codepage AV bypass)".to_string(),
                        });
                    } else if tc == "batch_var_obfuscation" || tc == "base64_compressed_layer" {
                        extra_pre_findings.push(Finding {
                            rule: "script_deobfuscated".to_string(),
                            category: "evasion".to_string(),
                            severity: 15,
                            detail: format!(
                                "static script deobfuscator unwrapped {tc} ({} layer(s))",
                                dr.layers_found
                            ),
                        });
                    }
                }
            }
        }

        // MS-SHLLINK (.lnk) parser + >1 MB zero-padding inflation check
        if kind == Kind::Shortcut && low_ext == ".lnk" {
            let li = unpack::parse_lnk(path);
            if li.valid {
                strs.extend(li.extracted_strings);
                if !li.arguments.is_empty() {
                    let dr = deobf::deobfuscate_script(".ps1", li.arguments.as_bytes());
                    strs.extend(dr.lines);
                }
                if li.zero_padded {
                    extra_pre_findings.push(Finding {
                        rule: "lnk_size_inflated".to_string(),
                        category: "evasion".to_string(),
                        severity: 45,
                        detail: format!(
                            "Windows .lnk shortcut artificially inflated to {} with padding bytes to masquerade as a full game installer",
                            human_mb(li.file_size)
                        ),
                    });
                }
            }
        }

        // .torrent / .jar / .ts4script static inspection
        if kind == Kind::Archive {
            if low_ext == ".torrent" && file_size <= (32 << 20) {
                if let Ok(trep) = unpack::inspect_torrent(path) {
                    if trep.valid {
                        extra_pre_findings.push(Finding {
                            rule: "torrent_inspected".to_string(),
                            category: "info".to_string(),
                            severity: 0,
                            detail: format!(
                                "inspected .torrent metadata ({:?}: {} file(s), total {:.1} MB, {} tracker(s))",
                                trep.name,
                                trep.file_count,
                                trep.total_size as f64 / (1 << 20) as f64,
                                trep.trackers.len()
                            ),
                        });
                        for tf in trep.findings {
                            extra_pre_findings.push(Finding {
                                rule: tf.rule,
                                category: tf.category,
                                severity: tf.severity,
                                detail: tf.detail,
                            });
                        }
                        strs.extend(trep.extracted_strings);
                    }
                }
            } else if (low_ext == ".jar" || low_ext == ".ts4script") && file_size <= (128 << 20) {
                if let Ok(jrep) = unpack::inspect_jar_or_mod_zip(path, 600) {
                    if jrep.class_count > 0 || jrep.pyc_count > 0 {
                        extra_pre_findings.push(Finding {
                            rule: "javamod_inspected".to_string(),
                            category: "info".to_string(),
                            severity: 0,
                            detail: format!(
                                "inspected mod archive bytecode ({} .class, {} .pyc, {} constant-pool strings)",
                                jrep.class_count,
                                jrep.pyc_count,
                                jrep.extracted_strings.len()
                            ),
                        });
                    }
                    if jrep.fractureiser_like {
                        extra_pre_findings.push(Finding {
                            rule: "java_mod_fractureiser".to_string(),
                            category: "dropper".to_string(),
                            severity: 55,
                            detail: "Java .jar mod combines Runtime.exec/URLClassLoader with external C2/webhook/stealer strings (Fractureiser-style mod malware)".to_string(),
                        });
                    }
                    if !jrep.extracted_strings.is_empty() {
                        let mod_path = format!("{path_str}:mod_bytecode");
                        let (mut jm_finds, _) = rules::match_rules(&MatchInput {
                            kind: Kind::Script,
                            pe: None,
                            strs: &jrep.extracted_strings,
                            bytes: &[],
                            path: &mod_path,
                            signed: false,
                        });
                        jm_finds.extend(sigfeed::global().match_file("", &jrep.extracted_strings));
                        for mut jf in jm_finds {
                            if jf.severity > 0 {
                                jf.detail = format!("[mod-bytecode] {}", jf.detail);
                                extra_pre_findings.push(jf);
                            }
                        }
                    }
                }
            }
        }

        let (mut findings, mut whitelist) = rules::match_rules(&MatchInput {
            kind,
            pe: pe_info.as_ref(),
            strs: &strs,
            bytes: &read_bytes,
            path: &path_str,
            signed: res.signed,
        });
        findings.extend(auth_findings);
        findings.extend(extra_pre_findings);

        // BUG FIX over Go: actually scan the 1 MB tail of oversized files (>full_read_mb)!
        if let Some(ref tail) = tail_bytes {
            let tail_strs = dedup_cap(text::extract_ascii_bytes(tail, 6), 4000);
            let (f2, _) = rules::match_rules(&MatchInput {
                kind,
                pe: None,
                strs: &tail_strs,
                bytes: tail,
                path: &path_str,
                signed: res.signed,
            });
            let mut have_rules: HashSet<String> =
                findings.iter().map(|f| f.rule.clone()).collect();
            for f in f2 {
                if f.severity > 0 && have_rules.insert(f.rule.clone()) {
                    findings.push(f);
                }
            }
        }

        let live_hits = sigfeed::global().match_file(&sha, &strs);
        if !live_hits.is_empty() {
            findings.extend(live_hits);
        }
        if !pe_err.is_empty() {
            findings.push(Finding {
                rule: "pe_parse".to_string(),
                category: "info".to_string(),
                severity: 1,
                detail: format!("PE parse failed: {pe_err}"),
            });
        }
        let disguised = if !read_bytes.is_empty() {
            filetype::is_disguised_pe_bytes(path, &read_bytes)
        } else {
            filetype::is_disguised_pe(path)
        };
        if kind == Kind::PE && disguised {
            findings.push(Finding {
                rule: "masquerading_pe".to_string(),
                category: "evasion".to_string(),
                severity: 35,
                detail: format!(
                    "genuine PE executable disguised under non-executable extension {:?}",
                    low_ext
                ),
            });
        }

        // Mark-of-the-Web (:Zone.Identifier)
        if !sub {
            if let Some(src) = motw::read_motw(path) {
                if !src.host_url.is_empty() || !src.referrer_url.is_empty() {
                    let mut origin_det = format!("zone={}", src.zone_name);
                    if !src.host_url.is_empty() {
                        origin_det.push_str(&format!(" host={}", trunc_str(&src.host_url, 100)));
                    }
                    if !src.referrer_url.is_empty() {
                        origin_det.push_str(&format!(" ref={}", trunc_str(&src.referrer_url, 80)));
                    }
                    findings.push(Finding {
                        rule: "download_origin".to_string(),
                        category: "info".to_string(),
                        severity: 0,
                        detail: origin_det,
                    });
                    if src.zone_id >= 3 {
                        let base = path
                            .file_name()
                            .map(|s| s.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        let ua =
                            motw::analyze_url(&src.host_url, &src.referrer_url, &base, file_size);
                        for uf in ua.findings {
                            if uf.severity > 0 {
                                findings.push(uf);
                            }
                        }
                    }
                }
                res.download_source = Some(src);
            }
        }

        if let Some(ref mut pi) = pe_info {
            if pi.no_raw_sections >= 2 {
                findings.push(Finding {
                    rule: "crypter_no_raw_sections".to_string(),
                    category: "packing".to_string(),
                    severity: 25,
                    detail: format!(
                        "{} section(s) have a virtual size but no data on disk - the code is unpacked into memory at run time (crypter)",
                        pi.no_raw_sections
                    ),
                });
            }
            if pi.encrypted_size > (1 << 20) {
                findings.push(Finding {
                    rule: "encrypted_payload".to_string(),
                    category: "packing".to_string(),
                    severity: 20,
                    detail: format!(
                        "{:.1} MB of high-entropy section data (encrypted or compressed payload)",
                        pi.encrypted_size as f64 / (1 << 20) as f64
                    ),
                });
            }
            if pi.odd_sections.len() >= 2 {
                findings.push(Finding {
                    rule: "nonstandard_sections".to_string(),
                    category: "packing".to_string(),
                    severity: 10,
                    detail: format!("non-standard section names: {}", pi.odd_sections.join(", ")),
                });
            }
            findings.extend(evaluate_deep_pe_heuristics(&path_str, file_size, pi, &res));

            if !sub && !self.cfg.no_unpack && pi.has_pyinstaller {
                if let Some((py_scripts, py_strs)) =
                    unpack::extract_pyinstaller_strings(path, 24 << 20)
                {
                    findings.push(Finding {
                        rule: "pyinstaller_unpacked".to_string(),
                        category: "packing".to_string(),
                        severity: 0,
                        detail: format!(
                            "PyInstaller CArchive unpacked in memory: {} entry script(s) ({}), {} strings analysed",
                            py_scripts.len(),
                            py_scripts.join(", "),
                            py_strs.len()
                        ),
                    });
                    let py_path = format!("{path_str}:pyinstaller");
                    let (mut py_finds, _) = rules::match_rules(&MatchInput {
                        kind: Kind::Script,
                        pe: None,
                        strs: &py_strs,
                        bytes: &[],
                        path: &py_path,
                        signed: res.signed,
                    });
                    py_finds.extend(sigfeed::global().match_file("", &py_strs));
                    for mut pf in py_finds {
                        if pf.severity <= 0 {
                            continue;
                        }
                        pf.detail = format!("[pyinstaller] {}", pf.detail);
                        findings.push(pf);
                    }
                }
            }

            if pi.is_go_binary || pi.is_rust_binary {
                let lang = match (pi.is_go_binary, pi.is_rust_binary) {
                    (true, true) => "Go+Rust",
                    (false, true) => "Rust",
                    _ => "Go",
                };
                findings.push(Finding {
                    rule: "modern_lang_binary".to_string(),
                    category: "info".to_string(),
                    severity: 0,
                    detail: format!(
                        "{lang} compiled binary ({} symbol/crate name(s) recovered from metadata)",
                        pi.recovered_symbols.len()
                    ),
                });
            }

            if !sub && pi.dotnet {
                let dn = self.inspect_dotnet_and_mods(path, depth, &res, &findings);
                findings.extend(dn);
            }

            if !sub && file_size <= (256 << 20) {
                let sw = if whole_in_mem && !read_bytes.is_empty() {
                    let mut info = unpack::ScriptWrapperInfo::default();
                    unpack::autoit::detect_script_wrapper_bytes(&read_bytes, 0, &mut info);
                    info
                } else {
                    unpack::detect_script_wrapper(path)
                };
                if sw.has_autoit && !res.signed {
                    findings.push(Finding {
                        rule: "autoit_compiled_exe".to_string(),
                        category: "packing".to_string(),
                        severity: 20,
                        detail: format!(
                            "compiled AutoIt v3 script container ({} at offset 0x{:x}) — common wrapper for FUD stealers/trainers",
                            sw.autoit_variant, sw.autoit_offset
                        ),
                    });
                }
                if sw.has_inno_setup && pi.overlay_format.is_empty() {
                    pi.overlay_format = "innosetup".to_string();
                    findings.push(Finding {
                        rule: "innosetup_detected".to_string(),
                        category: "info".to_string(),
                        severity: 0,
                        detail: format!("Inno Setup installer header: {}", sw.inno_version_hdr),
                    });
                }
            }

            if is_native_mod_path(&path_str) && has_mod_shell_or_exfil(&findings, &strs) {
                findings.push(Finding {
                    rule: "gamemod_trojan_plugin".to_string(),
                    category: "dropper".to_string(),
                    severity: 50,
                    detail: "game mod plugin (.asi / mod DLL) contains shell execution or external C2/exfiltration indicators".to_string(),
                });
            }
        }

        if kind == Kind::PE && file_size > (1 << 20) && strs.len() < 5 {
            findings.push(Finding {
                rule: "no_readable_strings".to_string(),
                category: "packing".to_string(),
                severity: 20,
                detail: format!(
                    "a {:.1} MB binary with no readable strings - the payload is encrypted or packed",
                    file_size as f64 / (1 << 20) as f64
                ),
            });
        }

        findings = self.carve_into(findings, path, file_size, depth);
        res.findings = findings;

        let mut packer = pe_info
            .as_ref()
            .map(|p| p.packer.clone())
            .unwrap_or_default();
        if !packer.is_empty() {
            res.packer = packer.clone();
        }
        if packer.is_empty() && kind == Kind::PE {
            let p = if !read_bytes.is_empty() {
                pe::detect_packer_sections_bytes(&read_bytes)
            } else {
                pe::detect_packer_sections(path)
            };
            if !p.is_empty() {
                packer = p.clone();
                res.packer = p.clone();
                res.findings.push(Finding {
                    rule: "packer".to_string(),
                    category: "packing".to_string(),
                    severity: 15,
                    detail: format!(
                        "packer/obfuscation: {p} (section names; full PE parse failed)"
                    ),
                });
            }
        }

        // UPX auto-unpack
        if !sub && !self.cfg.no_unpack && kind == Kind::PE && is_upx(&packer) {
            if let Some(up) = self.try_unpack_upx(path) {
                let inner = self.scan_file(&up, depth + 1, true);
                let _ = fs::remove_file(&up);
                res.findings.push(Finding {
                    rule: "auto_unpacked".to_string(),
                    category: "packing".to_string(),
                    severity: 0,
                    detail: format!("UPX-packed, unpacked image rescanned (score {})", inner.score),
                });
                for mut f in inner.findings {
                    f.detail = format!("[unpacked] {}", f.detail);
                    res.findings.push(f);
                }
            } else if self.upx_bin().is_some() {
                res.findings.push(Finding {
                    rule: "unpack_failed".to_string(),
                    category: "packing".to_string(),
                    severity: 2,
                    detail: "UPX section present but upx -d failed (tampered packer?)".to_string(),
                });
            }
        }

        // YARA
        if let Some(ref yara_runner) = self.cfg.yara {
            if file_size < 200 * 1024 * 1024
                && matches!(
                    kind,
                    Kind::PE
                        | Kind::Script
                        | Kind::Archive
                        | Kind::Doc
                        | Kind::Shortcut
                        | Kind::Unknown
                )
            {
                if let Ok(matches) = yara_runner.scan(path) {
                    let already: HashSet<String> = res
                        .findings
                        .iter()
                        .filter(|f| f.severity > 0)
                        .map(|f| f.category.clone())
                        .collect();
                    let mut ys = 0i32;
                    for m in matches {
                        let mut sev = 20i32;
                        if m.rule.to_ascii_lowercase().contains("info") {
                            sev = 0;
                        }
                        let cat = rules::yara_category(&m.rule);
                        let is_dup = !cat.is_empty() && already.contains(cat);
                        if is_dup {
                            sev = 0;
                        }
                        if sev > 0 && ys + sev > 40 {
                            continue;
                        }
                        ys += sev;
                        let mut detail = format!("yara rule match: {}", m.rule);
                        if sev == 0 && is_dup {
                            detail.push_str(" (duplicate of internal engine — not counted twice)");
                        }
                        res.findings.push(Finding {
                            rule: format!("yara:{}", m.rule),
                            category: "yara".to_string(),
                            severity: sev,
                            detail,
                        });
                    }
                }
            }
        }

        // Online VT / MalwareBazaar
        let mut online_res: Option<online::ResultEntry> = None;
        let mut online_json = String::new();
        if online_on && !sub && !sha.is_empty() {
            let mut have_cache = false;
            if let Some(ref c) = self.cache {
                if let Some(e) = c.get(&sha) {
                    if !e.online.is_empty() {
                        if let Ok(r) = serde_json::from_str::<online::ResultEntry>(&e.online) {
                            if r.err.is_empty() || r.not_found {
                                have_cache = true;
                                online_json = e.online;
                                if r.found {
                                    online_res = Some(r);
                                }
                            }
                        }
                    }
                }
            }
            if !have_cache {
                if let Some(ref oc) = self.cfg.online {
                    let r = oc.lookup_hash(&sha);
                    if r.err.is_empty() {
                        if let Ok(s) = serde_json::to_string(&r) {
                            online_json = s;
                        }
                        if r.found {
                            online_res = Some(r);
                        }
                    }
                }
            }
            if let Some(ref r) = online_res {
                let delta = online::score_delta(r);
                if delta != 0 {
                    res.findings.push(Finding {
                        rule: format!("online_{}", r.provider),
                        category: "reputation".to_string(),
                        severity: delta,
                        detail: online::describe(r),
                    });
                }
            }
        }

        // Shared telemetry
        if let Some(ref tc) = self.cfg.telemetry {
            if tc.enabled() && !sha.is_empty() {
                match tc.lookup(&sha) {
                    Err(e) => self.warn_once(&format!("warning: telemetry lookup failed: {e}")),
                    Ok(rep) => {
                        let delta = telemetry::score_delta(Some(&rep));
                        if delta != 0 {
                            res.findings.push(Finding {
                                rule: "shared_rep".to_string(),
                                category: "reputation".to_string(),
                                severity: delta,
                                detail: telemetry::describe(&rep),
                            });
                        }
                    }
                }
            }
        }

        // Docker Wine behavioural detonation
        if self.cfg.detonate && kind == Kind::PE && self.cfg.detonate_min > 0 {
            let base: i32 = res.findings.iter().map(|f| f.severity).sum();
            if base >= self.cfg.detonate_min && base < 70 {
                if let Some(rep) = self.detonate(path) {
                    if !rep.error.is_empty() {
                        res.findings.push(Finding {
                            rule: "behav_failed".to_string(),
                            category: "behavioral".to_string(),
                            severity: 0,
                            detail: format!("behavioural sandbox did not complete: {}", rep.error),
                        });
                    } else {
                        res.findings.extend(behavioral_findings(&rep));
                    }
                }
            }
        }

        // Known benign runtime DLL / verified repack utility allowlist
        if kind == Kind::PE
            && res.signature_status != "mismatch"
            && pe_info
                .as_ref()
                .map(|pi| pi.no_raw_sections < 2 && pi.direct_syscall_stubs < 2 && !pi.peb_ldr_walk)
                .unwrap_or(true)
            && online_res.as_ref().map(|r| r.malicious < 5).unwrap_or(true)
            && !has_intent_findings(&res.findings)
        {
            let rt = known::runtime_label(&path_str);
            if !rt.is_empty() {
                whitelist.push("RUNTIME_DLL".to_string());
                res.findings.push(Finding {
                    rule: "known_runtime_dll".to_string(),
                    category: "info".to_string(),
                    severity: 0,
                    detail: format!(
                        "known runtime library ({rt}) — capability findings capped; no payload indicators found"
                    ),
                });
            } else {
                let ut = known::utility_label(&path_str, &strs);
                if !ut.is_empty() {
                    whitelist.push("RUNTIME_DLL".to_string());
                    res.findings.push(Finding {
                        rule: "known_runtime_dll".to_string(),
                        category: "info".to_string(),
                        severity: 0,
                        detail: format!(
                            "verified repack utility ({ut}) — capability findings capped; no payload indicators found"
                        ),
                    });
                }
            }
        }

        let (score, verdict, extra) = compute_score(&res.findings, &whitelist, res.signed);
        res.findings.extend(extra);
        res.score = score;
        res.verdict = verdict;

        let is_emu = whitelist.iter().any(|w| w == "EMU_STEAMAPI");
        let force_mal = online_res
            .as_ref()
            .is_some_and(|r| online::force_malicious(r, is_emu));
        if force_mal {
            res.verdict = Verdict::Malicious;
        }

        if depth < self.cfg.extract_depth
            && low_ext != ".torrent"
            && (kind == Kind::Archive || filetype::is_expandable_container(path))
        {
            self.expand_container(path, depth, &mut res);
        } else if !sub
            && depth < self.cfg.extract_depth
            && kind == Kind::PE
            && is_expandable_installer_pe(pe_info.as_ref(), &strs, file_size)
        {
            self.expand_installer_pe(path, depth, &mut res);
        }

        let ev = judge::build_evidence(&res, &strs);
        self.judge_file(&mut res, &strs, &whitelist, force_mal);
        if let Some(ref c) = self.cache {
            if !sha.is_empty() && !sub {
                c.put_full(&sha, &res, &online_json);
            }
        }
        res.scan_ms = t0.elapsed().as_millis() as i64;
        (res, ev)
    }

    fn inspect_dotnet_and_mods(
        &self,
        path: &Path,
        depth: usize,
        res: &FileResult,
        cur_findings: &[Finding],
    ) -> Vec<Finding> {
        let dest = if !self.cfg.no_unpack {
            self.ensure_tmp_dir().map(|td| {
                td.join(format!(
                    "costura_{}",
                    UNPACK_SEQ.fetch_add(1, Ordering::Relaxed)
                ))
            })
        } else {
            None
        };
        let Ok(rep) = unpack::inspect_dotnet(path, dest.as_deref(), 32 << 20) else {
            if let Some(ref d) = dest {
                let _ = fs::remove_dir_all(d);
            }
            return Vec::new();
        };
        if !rep.is_dotnet {
            if let Some(ref d) = dest {
                let _ = fs::remove_dir_all(d);
            }
            return Vec::new();
        }
        let mut out = Vec::new();
        let path_str = path.to_string_lossy().into_owned();

        let mut combined = Vec::with_capacity(rep.user_strings.len() + rep.metadata_strings.len());
        combined.extend(rep.user_strings);
        combined.extend(rep.metadata_strings);
        if !combined.is_empty() {
            let dn_path = format!("{path_str}:dotnet_metadata");
            let (mut dn_finds, _) = rules::match_rules(&MatchInput {
                kind: Kind::Script,
                pe: None,
                strs: &combined,
                bytes: &[],
                path: &dn_path,
                signed: res.signed,
            });
            dn_finds.extend(sigfeed::global().match_file("", &combined));
            let mut already: HashSet<String> =
                cur_findings.iter().map(|f| f.rule.clone()).collect();
            for mut df in dn_finds {
                if df.severity <= 0 || !already.insert(df.rule.clone()) {
                    continue;
                }
                df.detail = format!("[dotnet-il] {}", df.detail);
                out.push(df);
            }
        }

        if !rep.costura_dlls.is_empty() {
            out.push(Finding {
                rule: "dotnet_costura_packed".to_string(),
                category: "packing".to_string(),
                severity: 14,
                detail: format!(
                    ".NET Costura.Fody embedded compressed assembly ({} DLL(s): {})",
                    rep.costura_dlls.len(),
                    trunc_str(&rep.costura_dlls.join(", "), 90)
                ),
            });
        }

        for ext_file in &rep.extracted_files {
            let ep = Path::new(ext_file);
            let inner = self.scan_file(ep, depth + 1, true);
            let base = ep
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| ext_file.clone());
            out.push(Finding {
                rule: "costura_unpacked".to_string(),
                category: "packing".to_string(),
                severity: 0,
                detail: format!(
                    "Costura embedded DLL {:?} decompressed & scanned -> {} (score {})",
                    base, inner.verdict, inner.score
                ),
            });
            for mut f in inner.findings {
                if f.severity <= 0 {
                    continue;
                }
                f.detail = format!("[costura:{base}] {}", f.detail);
                out.push(f);
            }
        }
        if let Some(ref d) = dest {
            let _ = fs::remove_dir_all(d);
        }

        if rep.is_game_mod_plugin || is_native_mod_path(&path_str) {
            let mut all_check = cur_findings.to_vec();
            all_check.extend(out.iter().cloned());
            if has_mod_shell_or_exfil(&all_check, &combined) {
                out.push(Finding {
                    rule: "gamemod_trojan_plugin".to_string(),
                    category: "dropper".to_string(),
                    severity: 50,
                    detail: "Unity/Harmony game mod plugin (BepInEx/MelonLoader) invokes external process execution or C2/stealer APIs".to_string(),
                });
            }
        }
        out
    }

    fn expand_installer_pe(&self, path: &Path, depth: usize, res: &mut FileResult) {
        let out = self.expand_container_inner(path, depth);
        if !out.expanded {
            return;
        }
        res.findings.push(Finding {
            rule: "installer_unpacked".to_string(),
            category: "container".to_string(),
            severity: 0,
            detail: format!(
                "SFX/NSIS installer unpacked ({}): inspected {} inner file(s) ({})",
                out.method,
                out.file_count,
                human_mb(out.total_bytes)
            ),
        });
        res.findings.extend(out.extra);
        res.findings.extend(out.nested);
        if out.max_score > 0 {
            res.findings.push(Finding {
                rule: "nested_worst".to_string(),
                category: "container".to_string(),
                severity: 0,
                detail: format!(
                    "worst member inside installer: {} -> {} ({})",
                    out.top_path, out.max_verdict, out.max_score
                ),
            });
            if out.max_verdict > res.verdict
                || (out.max_score > res.score && out.max_verdict == res.verdict)
            {
                res.score = out.max_score;
                res.verdict = out.max_verdict;
            }
        }
    }
}

impl Drop for Scanner {
    fn drop(&mut self) {
        self.close();
    }
}

pub fn scan_one(mut cfg: Config, path: &Path) -> Result<(FileResult, jev::Evidence), String> {
    if cfg.workers == 0 {
        cfg.workers = 1;
    }
    if cfg.full_read_mb <= 0 {
        cfg.full_read_mb = 32;
    }
    let s = Scanner::new(cfg)?;
    let out = s.scan_file_evidence(path, 0, false);
    s.close();
    Ok(out)
}

pub fn is_import_only_combo(rule: &str) -> bool {
    rule == "combo_keylog_exfil" || rule == "combo_stealer_stack"
}

pub fn has_intent_findings(findings: &[Finding]) -> bool {
    for f in findings {
        if f.severity <= 0 || f.category == "reputation" {
            continue;
        }
        if !rules::is_capability(&f.rule) && !is_import_only_combo(&f.rule) {
            return true;
        }
    }
    false
}

pub fn compute_score(findings: &[Finding], whitelist: &[String], signed: bool) -> (i32, Verdict, Vec<Finding>) {
    let mut is_runtime_dll = false;
    let mut non_runtime_wl = 0usize;
    for w in whitelist {
        if w == "RUNTIME_DLL" {
            is_runtime_dll = true;
        } else {
            non_runtime_wl += 1;
        }
    }
    let mut cap_score = 0i32;
    let mut intent_score = 0i32;
    let mut local_intent_score = 0i32;
    for f in findings {
        if rules::is_capability(&f.rule) || (is_runtime_dll && is_import_only_combo(&f.rule)) {
            cap_score += f.severity;
        } else {
            intent_score += f.severity;
            if f.category != "reputation" && f.severity > 0 {
                local_intent_score += f.severity;
            }
        }
    }
    let mut cap = if signed {
        SIGNED_CAPABILITY_CAP
    } else {
        CAPABILITY_CAP
    };
    if is_runtime_dll && local_intent_score == 0 && cap > RUNTIME_CAPABILITY_CAP {
        cap = RUNTIME_CAPABILITY_CAP;
    }
    if cap_score > cap {
        cap_score = cap;
    }
    let mut score = (cap_score + intent_score).clamp(0, 100);
    if non_runtime_wl > 0 && score < 60 {
        score = (score - 15).max(0);
    }
    let mut extra = Vec::new();
    if whitelist.iter().any(|w| w == "EMU_STEAMAPI") {
        extra.push(Finding {
            rule: "emu_steamapi".to_string(),
            category: "info".to_string(),
            severity: 0,
            detail: "Steam-emulator-like DLL: hooking imports are normal here; capped at SUSPICIOUS, review imports manually".to_string(),
        });
        if score > 59 {
            score = 59;
        }
    }
    let verdict = if score >= 70 {
        Verdict::Malicious
    } else if score >= 30 {
        Verdict::Suspicious
    } else {
        Verdict::Clean
    };
    (score, verdict, extra)
}

fn behavioral_findings(r: &sandbox::Report) -> Vec<Finding> {
    let mut out = Vec::new();
    for c in r.connects.iter().take(3) {
        out.push(Finding {
            rule: "behav_network_connect".to_string(),
            category: "behavioral".to_string(),
            severity: 12,
            detail: format!(
                "outbound connect attempt to {c} (no external network in sandbox = C2 attempt)"
            ),
        });
    }
    for f in r.files_dropped.iter().take(3) {
        out.push(Finding {
            rule: "behav_file_drop".to_string(),
            category: "behavioral".to_string(),
            severity: 15,
            detail: format!("wrote file: {f}"),
        });
    }
    for p in r.child_procs.iter().take(3) {
        let low = p.to_ascii_lowercase();
        let sev = if low.contains("powershell")
            || low.contains("cmd")
            || low.contains("wscript")
            || low.contains("cscript")
        {
            25
        } else {
            15
        };
        out.push(Finding {
            rule: "behav_child_process".to_string(),
            category: "behavioral".to_string(),
            severity: sev,
            detail: format!("spawned: {p}"),
        });
    }
    if !r.stdout_note.is_empty() {
        out.push(Finding {
            rule: "behav_output".to_string(),
            category: "behavioral".to_string(),
            severity: 0,
            detail: r.stdout_note.clone(),
        });
    }
    match r.exit_code.as_str() {
        "137" => out.push(Finding {
            rule: "behav_killed".to_string(),
            category: "behavioral".to_string(),
            severity: 5,
            detail: "sample was still running when the sandbox window closed (SIGKILL)".to_string(),
        }),
        "139" => out.push(Finding {
            rule: "behav_crash".to_string(),
            category: "behavioral".to_string(),
            severity: 5,
            detail: "sample crashed with SIGSEGV during detonation".to_string(),
        }),
        _ => {}
    }
    out
}

fn is_upx(packer: &str) -> bool {
    packer == "UPX!" || packer == "UPX0" || packer == "UPX1" || packer.starts_with("UPX")
}

fn is_native_mod_path(path: &str) -> bool {
    let norm = path.replace('\\', "/").to_ascii_lowercase();
    if norm.ends_with(".asi") {
        return true;
    }
    norm.ends_with(".dll")
        && (norm.contains("/bepinex/plugins/")
            || norm.contains("/bepinex/patchers/")
            || norm.contains("/melonloader/mods/")
            || norm.contains("/mods/")
            || norm.contains("/scripts/"))
}

fn has_mod_shell_or_exfil(findings: &[Finding], strs: &[String]) -> bool {
    if findings
        .iter()
        .any(|f| f.severity >= 30 && !rules::is_capability(&f.rule))
    {
        return true;
    }
    let mut has_proc = false;
    let mut has_target = false;
    for s in strs {
        let l = s.to_ascii_lowercase();
        if l == "processstartinfo"
            || l.contains("diagnostics.process")
            || l == "shellexecutea"
            || l == "shellexecutew"
            || l == "winexec"
            || l == "urldownloadtofilea"
            || l == "urldownloadtofilew"
        {
            has_proc = true;
        }
        if l.contains("powershell")
            || l.contains("cmd.exe")
            || l.contains("mshta")
            || l.contains("discord.com/api/webhooks")
            || l.contains("api.telegram.org/bot")
            || l.contains("pastebin.com/raw")
            || l.contains("paste.ee/r/")
            || l.contains("raw.githubusercontent.com")
            || l.contains("gofile.io")
        {
            has_target = true;
        }
    }
    has_proc && has_target
}

fn is_microsoft_signed(res: &FileResult) -> bool {
    res.signed && res.signer.to_ascii_lowercase().contains("microsoft")
}

fn evaluate_deep_pe_heuristics(
    path: &str,
    file_size: i64,
    pi: &pe::Info,
    res: &FileResult,
) -> Vec<Finding> {
    let mut out = Vec::new();
    let norm = path.replace('\\', "/");
    let base = norm.rsplit('/').next().unwrap_or(&norm).to_ascii_lowercase();
    let ms_signed = is_microsoft_signed(res);

    if pi.is_dll && known::is_hijackable_system_dll(path) && !ms_signed {
        let mut reasons = Vec::new();
        if pi.forwarded_exports >= 2 {
            let tgt = pi.forward_targets.join(",");
            if !tgt.is_empty() {
                reasons.push(format!(
                    "{} forwarded exports -> {tgt} (AheadLib proxy)",
                    pi.forwarded_exports
                ));
            } else {
                reasons.push(format!(
                    "{} forwarded exports (AheadLib proxy)",
                    pi.forwarded_exports
                ));
            }
        }
        if pi.peb_ldr_walk {
            reasons.push("PEB->LDR shellcode module walk".to_string());
        }
        if pi.direct_syscall_stubs >= 2 {
            reasons.push(format!("{} direct syscall stubs", pi.direct_syscall_stubs));
        }
        if !pi.rwx_sections.is_empty() {
            reasons.push(format!("RWX section {}", pi.rwx_sections.join(",")));
        }
        if pi.import_n > 0 && pi.import_n <= 5 && pi.encrypted_size > 32 * 1024 && !res.signed {
            reasons.push("minimal imports + encrypted payload".to_string());
        }
        if !reasons.is_empty() {
            out.push(Finding {
                rule: "dll_sideload_proxy".to_string(),
                category: "evasion".to_string(),
                severity: 45,
                detail: format!(
                    "unsigned system-named DLL {:?} exhibits sideloading/proxy traits: {}",
                    base,
                    reasons.join("; ")
                ),
            });
        }
    }

    if pi.direct_syscall_stubs >= 2
        && !ms_signed
        && base != "ntdll.dll"
        && base != "win32u.dll"
        && base != "wow64cpu.dll"
    {
        out.push(Finding {
            rule: "direct_syscall_stubs".to_string(),
            category: "evasion".to_string(),
            severity: 40,
            detail: format!(
                "{} direct x64 NT syscall stub(s) (mov r10,rcx; mov eax,SSN; syscall) — AV/EDR userland hook bypass",
                pi.direct_syscall_stubs
            ),
        });
    }

    if pi.peb_ldr_walk
        && !res.signed
        && (pi.import_n < 15 || !pi.rwx_sections.is_empty() || !pi.abnormal_ep_section.is_empty())
    {
        out.push(Finding {
            rule: "peb_ldr_shellcode".to_string(),
            category: "evasion".to_string(),
            severity: 35,
            detail: "executable code walks PEB->Ldr module list directly (shellcode / reflective API resolution)".to_string(),
        });
    }

    if !res.signed {
        if !pi.rwx_sections.is_empty() {
            out.push(Finding {
                rule: "pe_rwx_section".to_string(),
                category: "packing".to_string(),
                severity: 18,
                detail: format!(
                    "writable + executable (RWX) PE section(s): {}",
                    pi.rwx_sections.join(", ")
                ),
            });
        }
        if !pi.abnormal_ep_section.is_empty() {
            out.push(Finding {
                rule: "pe_abnormal_ep".to_string(),
                category: "packing".to_string(),
                severity: 18,
                detail: format!(
                    "PE entry point resides in non-standard section {:?}",
                    pi.abnormal_ep_section
                ),
            });
        }
        if pi.tls_suspicious {
            out.push(Finding {
                rule: "pe_tls_suspicious".to_string(),
                category: "evasion".to_string(),
                severity: 20,
                detail: format!(
                    "{} TLS callback(s) pointing outside standard .text code section (pre-main execution)",
                    pi.tls_callbacks
                ),
            });
        }
        if pi.overlay_size >= 64 * 1024
            && pi.overlay_entropy >= 7.55
            && pi.overlay_format.is_empty()
            && !pi.has_pyinstaller
        {
            out.push(Finding {
                rule: "pe_encrypted_overlay".to_string(),
                category: "packing".to_string(),
                severity: 20,
                detail: format!(
                    "unexplained high-entropy PE overlay ({}, entropy {:.2}) — hidden encrypted payload candidate",
                    human_mb(pi.overlay_size),
                    pi.overlay_entropy
                ),
            });
        }
        if !pi.dotnet
            && file_size > 50 * 1024
            && pi.import_n > 0
            && pi.import_n <= 4
            && pi.encrypted_size > 16 * 1024
        {
            out.push(Finding {
                rule: "pe_api_hashing_loader".to_string(),
                category: "evasion".to_string(),
                severity: 22,
                detail: format!(
                    "tiny import table ({} import(s)) with encrypted section data — dynamic API-hashing loader pattern",
                    pi.import_n
                ),
            });
        }
    }
    out
}

fn is_expandable_installer_pe(pi: Option<&pe::Info>, strs: &[String], size: i64) -> bool {
    if size <= 16 * 1024 || size > 256 * 1024 * 1024 || container::find_7z().is_none() {
        return false;
    }
    if let Some(p) = pi {
        if matches!(
            p.overlay_format.as_str(),
            "nsis" | "7z" | "rar" | "zip" | "cab"
        ) {
            return true;
        }
    }
    strs.iter().any(|s| {
        s.contains("NullsoftInst")
            || s.contains("Nullsoft.NSIS")
            || s.contains("7z SFX")
            || s.contains(";!@Install@!UTF-8!")
    })
}

pub fn apply_folder_heuristics(root: &Path, all: &mut Vec<FileResult>) {
    if root.as_os_str().is_empty() {
        return;
    }
    if !root.join("renpy").is_dir() || root.join("game").is_dir() {
        return;
    }
    let data_dir = root.join("data");
    let Ok(entries) = fs::read_dir(&data_dir) else {
        return;
    };
    let mut blob_path = PathBuf::new();
    let mut blob_size = 0i64;
    let mut blob_ent = 0.0f64;
    let mut has_hidden_key = false;

    for e in entries.flatten() {
        let Ok(ft) = e.file_type() else {
            continue;
        };
        if ft.is_dir() {
            continue;
        }
        let Ok(meta) = e.metadata() else {
            continue;
        };
        let sz = meta.len() as i64;
        let name = e.file_name().to_string_lossy().into_owned();
        if name.starts_with('.') && sz > 0 && sz <= 1024 {
            has_hidden_key = true;
        }
        let ext = Path::new(&name)
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| format!(".{}", s.to_ascii_lowercase()))
            .unwrap_or_default();
        if sz >= 500 * 1024 && !container::is_normal_data_ext(&ext) {
            let p = e.path();
            let ent = sample_file_entropy(&p);
            if ent >= 7.5 {
                blob_path = p;
                blob_size = sz;
                blob_ent = ent;
            }
        }
    }
    if blob_path.as_os_str().is_empty() {
        return;
    }
    let base = blob_path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut det = format!(
        "decoy Ren'Py SDK game folder: no game/ directory, carries high-entropy encrypted blob {:?} ({}, entropy {:.2})",
        base,
        human_mb(blob_size),
        blob_ent
    );
    if has_hidden_key {
        det.push_str(" + hidden key file in data/");
    }
    let f = Finding {
        rule: "decoy_renpy_dropper".to_string(),
        category: "dropper".to_string(),
        severity: 75,
        detail: det,
    };
    let blob_str = blob_path.to_string_lossy().into_owned();
    for item in all.iter_mut() {
        if item.path.eq_ignore_ascii_case(&blob_str) {
            item.skipped = false;
            item.findings.push(f);
            if item.score < 75 {
                item.score = 75;
            }
            item.verdict = Verdict::Malicious;
            return;
        }
    }
    all.push(FileResult {
        path: blob_str,
        size: blob_size,
        file_type: "data".to_string(),
        score: 75,
        verdict: Verdict::Malicious,
        findings: vec![f],
        ..Default::default()
    });
}

fn sample_file_entropy(path: &Path) -> f64 {
    let Ok(mut f) = File::open(path) else {
        return 0.0;
    };
    let Ok(meta) = f.metadata() else {
        return 0.0;
    };
    let sz = meta.len();
    const CHUNK: usize = 256 * 1024;
    let mut buf = vec![0u8; CHUNK];
    let mut best = 0.0f64;
    if let Ok(n) = f.read(&mut buf) {
        if n > 0 {
            best = calc_entropy(&buf[..n]);
        }
    }
    if sz > CHUNK as u64 {
        let mid = (sz - CHUNK as u64) / 2;
        if f.seek(SeekFrom::Start(mid)).is_ok() {
            if let Ok(n) = f.read(&mut buf) {
                if n > 0 {
                    let e = calc_entropy(&buf[..n]);
                    if e > best {
                        best = e;
                    }
                }
            }
        }
    }
    best
}

fn calc_entropy(b: &[u8]) -> f64 {
    if b.is_empty() {
        return 0.0;
    }
    let mut freq = [0usize; 256];
    for &x in b {
        freq[x as usize] += 1;
    }
    let fn_len = b.len() as f64;
    let mut ent = 0.0f64;
    for c in freq {
        if c == 0 {
            continue;
        }
        let p = c as f64 / fn_len;
        ent -= p * p.log2();
    }
    ent
}

fn fast_carve_key(path: &Path, size: i64) -> String {
    let Ok(mut f) = File::open(path) else {
        return String::new();
    };
    let Ok(meta) = f.metadata() else {
        return String::new();
    };
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let mut h = Sha256::new();
    let mut hdr = [0u8; 16];
    hdr[0..8].copy_from_slice(&(size as u64).to_le_bytes());
    hdr[8..16].copy_from_slice(&mtime_ns.to_le_bytes());
    h.update(hdr);
    let mut buf = vec![0u8; 64 * 1024];
    if let Ok(n) = f.read(&mut buf) {
        if n > 0 {
            h.update(&buf[..n]);
        }
    }
    if size > buf.len() as i64 {
        let off = (size as u64).saturating_sub(buf.len() as u64);
        if f.seek(SeekFrom::Start(off)).is_ok() {
            if let Ok(n) = f.read(&mut buf) {
                if n > 0 {
                    h.update(&buf[..n]);
                }
            }
        }
    }
    format!("carve:{}", hex::encode(h.finalize()))
}

fn hash_and_head(path: &Path, full_read_mb: i64) -> (String, Vec<u8>, Option<Vec<u8>>) {
    let Ok(mut f) = File::open(path) else {
        return (String::new(), Vec::new(), None);
    };
    let limit = (full_read_mb.max(1) as usize) * 1024 * 1024;
    let file_len = f.metadata().map(|m| m.len() as usize).unwrap_or(0);
    let mut h = Sha256::new();
    let mut whole = Vec::with_capacity(file_len.min(limit).min(4 << 20));
    let mut buf = vec![0u8; 1 << 20];
    let mut total = 0usize;
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                h.update(&buf[..n]);
                total += n;
                if whole.len() < limit {
                    let take = (limit - whole.len()).min(n);
                    whole.extend_from_slice(&buf[..take]);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    let sha = hex::encode(h.finalize());
    if total > whole.len() {
        let tail_len = (1 << 20).min(total);
        let mut tail = vec![0u8; tail_len];
        if f.seek(SeekFrom::End(-(tail_len as i64))).is_ok() {
            if let Ok(n) = f.read(&mut tail) {
                tail.truncate(n);
                return (sha, whole, Some(tail));
            }
        }
    }
    (sha, whole, None)
}

fn dedup_cap(input: Vec<String>, cap: usize) -> Vec<String> {
    let mut seen = HashSet::with_capacity(input.len().min(cap));
    let mut out = Vec::with_capacity(input.len().min(cap));
    for s in input {
        if s.len() < 4 || !seen.insert(s.clone()) {
            continue;
        }
        out.push(s);
        if out.len() >= cap {
            break;
        }
    }
    out
}

pub(crate) fn human_mb(b: i64) -> String {
    format!("{:.1} MB", b as f64 / 1024.0 / 1024.0)
}

fn trunc_path(p: &str, max_chars: usize) -> String {
    let count = p.chars().count();
    if count <= max_chars {
        p.to_string()
    } else {
        let skip = count - max_chars;
        let tail: String = p.chars().skip(skip).collect();
        format!("...{tail}")
    }
}

fn top_finding(r: &FileResult) -> String {
    let mut best = String::new();
    let mut sev = -1i32;
    for f in &r.findings {
        if f.severity > sev {
            sev = f.severity;
            best = format!("{}: {}", f.rule, trunc_str(&f.detail, 70));
        }
    }
    best
}

fn normalize_abs(p: &Path) -> PathBuf {
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(p))
            .unwrap_or_else(|_| p.to_path_buf())
    };
    let s = abs.to_string_lossy();
    if let Some(stripped) = s.strip_prefix(r"\\?\") {
        PathBuf::from(stripped)
    } else {
        abs
    }
}

fn create_unique_dir(base: &Path, prefix: &str) -> Result<PathBuf, String> {
    let pid = std::process::id();
    for attempt in 0..1000u32 {
        let seq = UNPACK_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = base.join(format!("{prefix}{pid}-{seq}-{attempt}"));
        match fs::create_dir(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.to_string()),
        }
    }
    Err("could not create unique temp dir".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn compute_score_caps_capabilities_and_respects_intent() {
        let cap_findings = vec![
            Finding {
                rule: "imp_keylogger".into(),
                category: "keylogger".into(),
                severity: 30,
                detail: "hook".into(),
            },
            Finding {
                rule: "imp_injection".into(),
                category: "injection".into(),
                severity: 25,
                detail: "inject".into(),
            },
        ];
        // Unsigned capabilities capped at 35 -> SUSPICIOUS
        let (sc, vd, _) = compute_score(&cap_findings, &[], false);
        assert_eq!(sc, 35);
        assert_eq!(vd, Verdict::Suspicious);

        // Signed capabilities capped at 15 -> CLEAN
        let (sc_signed, vd_signed, _) = compute_score(&cap_findings, &[], true);
        assert_eq!(sc_signed, 15);
        assert_eq!(vd_signed, Verdict::Clean);

        // Runtime DLL with no intent capped at 12 -> CLEAN
        let (sc_rt, vd_rt, _) = compute_score(&cap_findings, &["RUNTIME_DLL".into()], false);
        assert_eq!(sc_rt, 12);
        assert_eq!(vd_rt, Verdict::Clean);

        // EMU_STEAMAPI capped at 59 -> SUSPICIOUS
        let mut with_intent = cap_findings;
        with_intent.push(Finding {
            rule: "packed".into(),
            category: "packing".into(),
            severity: 40,
            detail: "upx".into(),
        });
        let (sc_emu, vd_emu, extra) = compute_score(&with_intent, &["EMU_STEAMAPI".into()], false);
        assert_eq!(sc_emu, 59);
        assert_eq!(vd_emu, Verdict::Suspicious);
        assert!(extra.iter().any(|f| f.rule == "emu_steamapi"));
    }

    #[test]
    fn scans_zip_container_and_detects_inner_malicious_script() {
        let dir = tempfile::tempdir().unwrap();
        let zip_path = dir.path().join("crack.zip");
        {
            let f = File::create(&zip_path).unwrap();
            let mut zw = zip::ZipWriter::new(f);
            let opts = zip::write::SimpleFileOptions::default();
            zw.start_file("nested/drop.ps1", opts).unwrap();
            zw.write_all(
                b"powershell -w hidden -enc AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nhttps://discord.com/api/webhooks/1234567890123456/abcdef1234567890abcdef\n",
            )
            .unwrap();
            zw.finish().unwrap();
        }
        let cfg = Config {
            root: dir.path().to_path_buf(),
            workers: 2,
            use_cache: false,
            quiet: true,
            extract_depth: 1,
            extract_max_mb: 32,
            temp_dir: Some(dir.path().to_path_buf()),
            ..Default::default()
        };
        let sc = Scanner::new(cfg).unwrap();
        let sum = sc.run().unwrap();
        sc.close();
        assert_eq!(sum.malicious, 1);
        let zres = sum.results.iter().find(|r| r.path.ends_with("crack.zip")).unwrap();
        assert_eq!(zres.verdict, Verdict::Malicious);
        assert!(zres.findings.iter().any(|f| f.rule == "container_expanded"));
    }

    #[test]
    fn decoy_renpy_folder_heuristic_flags_high_entropy_blob() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("renpy")).unwrap();
        fs::create_dir_all(dir.path().join("data")).unwrap();
        fs::write(dir.path().join("data").join(".key"), b"secret").unwrap();
        // High-entropy 600 KB blob with non-standard extension
        let mut blob = vec![0u8; 600 * 1024];
        let mut x = 0x1234_5678_9abc_def0u64;
        for b in &mut blob {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *b = (x & 0xFF) as u8;
        }
        fs::write(dir.path().join("data").join("payload.xyz"), &blob).unwrap();
        let mut all = Vec::new();
        apply_folder_heuristics(dir.path(), &mut all);
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].verdict, Verdict::Malicious);
        assert!(all[0].findings.iter().any(|f| f.rule == "decoy_renpy_dropper"));
    }
}
