//! Post-install Windows PC security & persistence audit, Discord/Steam client
//! integrity verification, live `VirtualQueryEx` + `ReadProcessMemory` process
//! hollowing / reflective PE detector, and hardened 1-Click Auto-Fix.
//!
//! Security improvement over Go:
//! - Elevated 1-Click Auto-Fix passes PowerShell commands strictly via UTF-16LE
//!   `-EncodedCommand` (`procutil::encode_powershell_command`) instead of
//!   interpolating untrusted registry/task names into `-Command "..."`.

use chrono::Local;
use once_cell::sync::Lazy;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use walkdir::WalkDir;

use crate::authenticode;
use crate::procutil::{encode_powershell_command, hide_window};
use crate::yara::run_with_timeout;

pub const CLEAN_DISCORD_INDEX_JS: &str = "module.exports = require('./core.asar');";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Finding {
    pub category: String,
    pub risk: String,
    pub title: String,
    pub location: String,
    pub command: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub fix_action: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub fix_target: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub fix_label: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Report {
    pub scanned_at: String,
    pub duration_ms: i64,
    pub supported: bool,
    pub status: String,
    pub high_count: usize,
    pub medium_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub realtime_protection: Option<bool>,
    pub checked_locations: usize,
    pub findings: Vec<Finding>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
}

#[derive(Debug, Deserialize, Default)]
struct RawAutorun {
    #[serde(default)]
    hive: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    val: String,
}

#[derive(Debug, Deserialize, Default)]
struct RawStartupFile {
    #[serde(default)]
    name: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    target: String,
}

#[derive(Debug, Deserialize, Default)]
struct RawTask {
    #[serde(default)]
    name: String,
    #[serde(default)]
    path: String,
    #[serde(default)]
    action: String,
}

#[derive(Debug, Deserialize, Default)]
struct RawAuditPayload {
    #[serde(default)]
    realtime_disabled: Option<bool>,
    #[serde(default)]
    exclusion_paths: Vec<String>,
    #[serde(default)]
    exclusion_exts: Vec<String>,
    #[serde(default)]
    exclusion_procs: Vec<String>,
    #[serde(default)]
    autoruns: Vec<RawAutorun>,
    #[serde(default)]
    startup_files: Vec<RawStartupFile>,
    #[serde(default)]
    tasks: Vec<RawTask>,
    #[serde(default)]
    hosts_tampered: Vec<String>,
}

static RE_SUSP_USER_DROP_DIR: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)(\\appdata\\roaming\\|\\appdata\\local\\temp\\|\\users\\public\\|\\programdata\\|\\perflogs\\|%temp%|%appdata%)").unwrap()
});
static RE_SUSP_LOLBIN_CMD: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)(powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|cmd\.exe\s+/c|-enc|-w\s+hidden|frombase64string|http://|https://)").unwrap()
});
static RE_BROAD_DEFENDER_EX: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)^([a-z]:\\?$|.*\\appdata(\\|$)|.*\\temp(\\|$)|.*\\users\\public|.*\\programdata(\\|$)|.*\\downloads(\\|$))").unwrap()
});

const BENIGN_AUTORUN_SUBS: &[&str] = &[
    r"\microsoft\onedrive\",
    r"\microsoft\teams\",
    r"\microsoft\edge\",
    r"\google\chrome\",
    r"\spotify\",
    r"\discord\update.exe",
    r"\valve\steam\",
    r"\epic games\",
    r"\riot games\",
    r"\bravesoftware\",
    r"\mozilla firefox\",
    r"\nvidia corporation\",
    r"\amd\",
    r"\realtek\",
];

pub fn run() -> Report {
    let t0 = Instant::now();
    let mut rep = Report {
        scanned_at: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
        supported: cfg!(windows),
        status: "SAFE".to_string(),
        ..Default::default()
    };
    if !cfg!(windows) {
        rep.error = "Fitur Audit Keamanan PC khusus untuk sistem operasi Windows.".to_string();
        return rep;
    }

    let ps_script = r#"
$ErrorActionPreference = 'SilentlyContinue'
$out = @{
  realtime_disabled = $null
  exclusion_paths   = @()
  exclusion_exts    = @()
  exclusion_procs   = @()
  autoruns          = @()
  startup_files     = @()
  tasks             = @()
  hosts_tampered    = @()
}

try {
  $mp = Get-MpPreference
  if ($null -ne $mp) {
    $out.realtime_disabled = [bool]$mp.DisableRealtimeMonitoring
    if ($mp.ExclusionPath) { $out.exclusion_paths = @($mp.ExclusionPath | Where-Object { $_ }) }
    if ($mp.ExclusionExtension) { $out.exclusion_exts = @($mp.ExclusionExtension | Where-Object { $_ }) }
    if ($mp.ExclusionProcess) { $out.exclusion_procs = @($mp.ExclusionProcess | Where-Object { $_ }) }
  }
} catch {}

$rkPaths = @(
  'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
  'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
  'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
  'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
  'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
)
foreach ($rk in $rkPaths) {
  if (Test-Path $rk) {
    $props = Get-ItemProperty -Path $rk
    foreach ($p in $props.PSObject.Properties) {
      if ($p.Name -notmatch '^PS(Path|ParentPath|ChildName|Drive|Provider)$' -and $p.Value) {
        $out.autoruns += @{ hive = $rk; name = [string]$p.Name; val = [string]$p.Value }
      }
    }
  }
}

$stDirs = @(
  [Environment]::GetFolderPath('Startup'),
  [Environment]::GetFolderPath('CommonStartup')
)
$ws = New-Object -ComObject WScript.Shell
foreach ($sd in $stDirs) {
  if ($sd -and (Test-Path $sd)) {
    foreach ($f in (Get-ChildItem -Path $sd -File -Force)) {
      if ($f.Name -ieq 'desktop.ini') { continue }
      $tgt = $f.FullName
      if ($f.Extension -ieq '.lnk') {
        try {
          $sc = $ws.CreateShortcut($f.FullName)
          $tgt = ($sc.TargetPath + ' ' + $sc.Arguments).Trim()
        } catch {}
      }
      $out.startup_files += @{ name = $f.Name; path = $f.FullName; target = $tgt }
    }
  }
}

try {
  foreach ($t in (Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft\*' -and $_.State -ne 'Disabled' })) {
    foreach ($a in $t.Actions) {
      $act = ([string]$a.Execute + ' ' + [string]$a.Arguments).Trim()
      if ($act) {
        $out.tasks += @{ name = $t.TaskName; path = $t.TaskPath; action = $act }
      }
    }
  }
} catch {}

$hostsFile = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
if (Test-Path $hostsFile) {
  foreach ($line in (Get-Content $hostsFile)) {
    $t = $line.Trim()
    if ($t -and -not $t.StartsWith('#')) {
      if ($t -match '(?i)(virustotal|malwarebytes|windowsupdate|defender|kaspersky|bitdefender|avast|eset)') {
        $out.hosts_tampered += $t
      }
    }
  }
}

$out | ConvertTo-Json -Depth 5 -Compress
"#;
    let enc = encode_powershell_command(ps_script);
    let mut cmd = Command::new("powershell.exe");
    cmd.args(["-NoProfile", "-WindowStyle", "Hidden", "-EncodedCommand", &enc])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    hide_window(&mut cmd);

    let out = match run_with_timeout(cmd, Duration::from_secs(15)) {
        Ok(o) => o,
        Err(e) => {
            rep.error = format!("Gagal membaca data audit sistem: {e}");
            rep.duration_ms = t0.elapsed().as_millis() as i64;
            return rep;
        }
    };
    if !out.status.success() && out.stdout.is_empty() {
        rep.error = format!(
            "Gagal membaca data audit sistem: exit {:?}",
            out.status.code()
        );
        rep.duration_ms = t0.elapsed().as_millis() as i64;
        return rep;
    }

    // PowerShell on Windows may output UTF-8 BOM or single-object arrays; normalize cleanly.
    let raw_str = String::from_utf8_lossy(&out.stdout);
    let clean_json = raw_str.trim().trim_start_matches('\u{feff}');
    let raw: RawAuditPayload = match serde_json::from_str(clean_json) {
        Ok(r) => r,
        Err(_) => {
            rep.error = "Gagal mem-parsing output audit sistem.".to_string();
            rep.duration_ms = t0.elapsed().as_millis() as i64;
            return rep;
        }
    };

    rep.checked_locations =
        8 + raw.autoruns.len() + raw.startup_files.len() + raw.tasks.len();
    if let Some(disabled) = raw.realtime_disabled {
        rep.realtime_protection = Some(!disabled);
    }

    let (mem_findings, procs_scanned) = scan_injected_processes();
    let (client_findings, clients_checked) = scan_client_integrity();
    rep.checked_locations += procs_scanned + clients_checked;

    evaluate_raw_audit(&raw, &mut rep);

    for cf in client_findings.into_iter().rev() {
        if cf.risk == "HIGH" {
            rep.high_count += 1;
            rep.status = "CRITICAL".to_string();
        }
        rep.findings.insert(0, cf);
    }
    for mf in mem_findings.into_iter().rev() {
        if mf.risk == "HIGH" {
            rep.high_count += 1;
            rep.status = "CRITICAL".to_string();
        }
        rep.findings.insert(0, mf);
    }
    rep.duration_ms = t0.elapsed().as_millis() as i64;
    rep
}

fn evaluate_raw_audit(raw: &RawAuditPayload, rep: &mut Report) {
    let mut add = |f: Finding| {
        if f.risk == "HIGH" {
            rep.high_count += 1;
        } else if f.risk == "MEDIUM" {
            rep.medium_count += 1;
        }
        rep.findings.push(f);
    };

    if raw.realtime_disabled == Some(true) {
        add(Finding {
            category: "defender".into(),
            risk: "HIGH".into(),
            title: "Windows Defender Real-Time Protection Mati!".into(),
            location: "Windows Security (DisableRealtimeMonitoring = True)".into(),
            command: "RealtimeMonitoring: Disabled".into(),
            reason: "Proteksi real-time Windows Defender sedang nonaktif (sering dimatikan diam-diam oleh crack bervirus atau jika Anda memakai antivirus pihak ketiga).".into(),
            fix_action: "enable_defender_realtime".into(),
            fix_target: "true".into(),
            fix_label: "Aktifkan Defender".into(),
        });
    }

    for ex in &raw.exclusion_paths {
        let t = ex.trim();
        if t.is_empty() {
            continue;
        }
        if RE_BROAD_DEFENDER_EX.is_match(t) {
            add(Finding {
                category: "defender".into(),
                risk: "HIGH".into(),
                title: "Pengecualian Windows Defender Berbahaya (Folder Rawan Malware)".into(),
                location: "Defender ExclusionPath".into(),
                command: t.to_string(),
                reason: "Malware crack sangat sering menambahkan C:\\, %APPDATA%, %TEMP%, atau ProgramData ke ExclusionPath agar virusnya tidak terdeteksi Defender!".into(),
                fix_action: "remove_defender_exclusion_path".into(),
                fix_target: t.to_string(),
                fix_label: "Hapus Exclusion".into(),
            });
        } else {
            add(Finding {
                category: "defender".into(),
                risk: "MEDIUM".into(),
                title: "Folder Masuk Daftar Pengecualian Defender".into(),
                location: "Defender ExclusionPath".into(),
                command: t.to_string(),
                reason: "Pastikan Anda sendiri yang mengecualikan folder ini, bukan ditambahkan otomatis oleh installer mencurigakan.".into(),
                fix_action: "remove_defender_exclusion_path".into(),
                fix_target: t.to_string(),
                fix_label: "Hapus Exclusion".into(),
            });
        }
    }

    for ext in &raw.exclusion_exts {
        let low = ext.trim().to_ascii_lowercase();
        if matches!(
            low.as_str(),
            ".exe" | "exe" | ".dll" | "dll" | ".ps1" | "ps1" | ".bat" | "bat"
        ) {
            add(Finding {
                category: "defender".into(),
                risk: "HIGH".into(),
                title: "Ekstensi Executable Dikecualikan dari Antivirus!".into(),
                location: "Defender ExclusionExtension".into(),
                command: ext.clone(),
                reason: "Mengecualikan seluruh file .exe/.dll/.ps1 membuat semua virus kebal terhadap Windows Defender!".into(),
                fix_action: "remove_defender_exclusion_ext".into(),
                fix_target: ext.clone(),
                fix_label: "Hapus Exclusion".into(),
            });
        }
    }

    for pr in &raw.exclusion_procs {
        let low = pr.trim().to_ascii_lowercase();
        if low.contains("powershell")
            || low.contains("cmd.exe")
            || low.contains("mshta")
            || low.contains("rundll32")
            || low.contains("regsvr32")
        {
            add(Finding {
                category: "defender".into(),
                risk: "HIGH".into(),
                title: "Proses Sistem Dikecualikan dari Antivirus!".into(),
                location: "Defender ExclusionProcess".into(),
                command: pr.clone(),
                reason: "Mengecualikan powershell/cmd/rundll32 dari Defender adalah teknik klasik trojan/RAT!".into(),
                fix_action: "remove_defender_exclusion_proc".into(),
                fix_target: pr.clone(),
                fix_label: "Hapus Exclusion".into(),
            });
        }
    }

    for ar in &raw.autoruns {
        if is_known_benign_autorun(&ar.val) {
            continue;
        }
        let has_lol = RE_SUSP_LOLBIN_CMD.is_match(&ar.val);
        let has_drop = RE_SUSP_USER_DROP_DIR.is_match(&ar.val);
        if has_lol && has_drop {
            add(Finding {
                category: "autorun".into(),
                risk: "HIGH".into(),
                title: "Autorun Registry Mencurigakan (Script + Folder Temp/AppData)".into(),
                location: format!("{}\\{}", ar.hive, ar.name),
                command: ar.val.clone(),
                reason: "Menjalankan script/LOLBin otomatis saat login Windows dari folder AppData/Temp/Public — pola utama RAT & Stealer!".into(),
                fix_action: "delete_registry_value".into(),
                fix_target: format!("{}|{}", ar.hive, ar.name),
                fix_label: "Hapus Autorun".into(),
            });
        } else if has_lol || has_drop {
            add(Finding {
                category: "autorun".into(),
                risk: "MEDIUM".into(),
                title: "Program Startup Registry Non-Standar".into(),
                location: format!("{}\\{}", ar.hive, ar.name),
                command: ar.val.clone(),
                reason: "Berjalan otomatis dari lokasi user/script saat Windows menyala — periksa apakah ini aplikasi resmi Anda.".into(),
                fix_action: "delete_registry_value".into(),
                fix_target: format!("{}|{}", ar.hive, ar.name),
                fix_label: "Hapus Autorun".into(),
            });
        }
    }

    for sf in &raw.startup_files {
        if is_known_benign_autorun(&sf.target) {
            continue;
        }
        let ext = Path::new(&sf.name)
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| format!(".{}", s.to_ascii_lowercase()))
            .unwrap_or_default();
        let is_script = matches!(
            ext.as_str(),
            ".vbs" | ".vbe" | ".bat" | ".cmd" | ".ps1" | ".js" | ".hta" | ".wsf"
        );
        if is_script
            || RE_SUSP_LOLBIN_CMD.is_match(&sf.target)
            || RE_SUSP_USER_DROP_DIR.is_match(&sf.target)
        {
            let risk = if is_script || RE_SUSP_LOLBIN_CMD.is_match(&sf.target) {
                "HIGH"
            } else {
                "MEDIUM"
            };
            add(Finding {
                category: "startup".into(),
                risk: risk.into(),
                title: format!("File Mencurigakan di Folder Startup Windows: {}", sf.name),
                location: sf.path.clone(),
                command: sf.target.clone(),
                reason: "File script/shortcut di folder Startup otomatis dieksekusi setiap PC menyala.".into(),
                fix_action: "quarantine_file".into(),
                fix_target: sf.path.clone(),
                fix_label: "Karantina Startup".into(),
            });
        }
    }

    for tk in &raw.tasks {
        if is_known_benign_autorun(&tk.action) {
            continue;
        }
        let has_lol = RE_SUSP_LOLBIN_CMD.is_match(&tk.action);
        let has_drop = RE_SUSP_USER_DROP_DIR.is_match(&tk.action);
        if has_lol && has_drop {
            add(Finding {
                category: "schtask".into(),
                risk: "HIGH".into(),
                title: format!("Scheduled Task Berbahaya: {}", tk.name),
                location: format!("{}{}", tk.path, tk.name),
                command: tk.action.clone(),
                reason: "Tugas terjadwal menjalankan PowerShell/LOLBin ke arah AppData/Temp/Public — teknik persistensi favorit Lumma/AsyncRAT/XWorm!".into(),
                fix_action: "delete_scheduled_task".into(),
                fix_target: format!("{}{}", tk.path, tk.name),
                fix_label: "Hapus Task".into(),
            });
        } else if has_lol {
            add(Finding {
                category: "schtask".into(),
                risk: "MEDIUM".into(),
                title: format!("Scheduled Task Menjalankan Script/Shell: {}", tk.name),
                location: format!("{}{}", tk.path, tk.name),
                command: tk.action.clone(),
                reason: "Tugas terjadwal memanggil PowerShell/cmd/wscript — pastikan tugas ini milik aplikasi yang Anda kenal.".into(),
                fix_action: "delete_scheduled_task".into(),
                fix_target: format!("{}{}", tk.path, tk.name),
                fix_label: "Hapus Task".into(),
            });
        }
    }

    for hl in &raw.hosts_tampered {
        add(Finding {
            category: "hosts".into(),
            risk: "HIGH".into(),
            title: "File Hosts Memblokir Domain Antivirus / Windows Update!".into(),
            location: r"C:\Windows\System32\drivers\etc\hosts".into(),
            command: hl.clone(),
            reason: "Malware membelokkan domain antivirus/VirusTotal/Windows Update di file hosts agar tidak bisa diakses!".into(),
            fix_action: "clean_hosts_file".into(),
            fix_target: hl.clone(),
            fix_label: "Pulihkan Hosts".into(),
        });
    }

    rep.status = if rep.high_count > 0 {
        "CRITICAL".to_string()
    } else if rep.medium_count > 0 {
        "WARNING".to_string()
    } else {
        "SAFE".to_string()
    };
}

fn is_known_benign_autorun(cmd: &str) -> bool {
    let low = cmd.to_ascii_lowercase();
    if RE_SUSP_LOLBIN_CMD.is_match(&low) {
        return false;
    }
    BENIGN_AUTORUN_SUBS.iter().any(|sub| low.contains(sub))
}

// ---------------------------------------------------------------------------
// Discord & Steam Client Integrity
// ---------------------------------------------------------------------------

pub fn inspect_discord_index_js(path: &Path) -> Option<Finding> {
    let raw = fs::read_to_string(path).ok()?;
    let content = raw.trim().trim_start_matches('\u{feff}').trim();
    let normalized = content.replace('"', "'");
    let normalized = normalized.trim_end_matches(';').trim();
    if normalized == "module.exports = require('./core.asar')" {
        return None;
    }
    let mut preview: String = content.chars().take(180).collect();
    if content.chars().count() > 180 {
        preview.push_str("...");
    }
    preview = preview.replace(['\r', '\n'], " ");
    let path_str = path.to_string_lossy().into_owned();
    Some(Finding {
        category: "discord_steam".into(),
        risk: "HIGH".into(),
        title: "Aplikasi Discord Terinfeksi Script Pencuri Token (Discord Core Injection)!".into(),
        location: path_str.clone(),
        command: preview,
        reason: "File index.js di dalam discord_desktop_core telah disuntik kode tambahan (pola PirateStealer/BlueTiger/Lumma) yang menyadap token, password, & kartu/billing Discord setiap kali aplikasi dibuka!".into(),
        fix_action: "reset_discord_index".into(),
        fix_target: path_str,
        fix_label: "Bersihkan Injeksi Discord".into(),
    })
}

fn scan_client_integrity() -> (Vec<Finding>, usize) {
    let mut findings = Vec::new();
    let mut checked = 0usize;
    let mut roots: Vec<PathBuf> = Vec::new();

    if let Ok(local_app) = std::env::var("LOCALAPPDATA") {
        for client in ["Discord", "DiscordPTB", "DiscordCanary", "Lightcord"] {
            let d = PathBuf::from(&local_app).join(client);
            if d.is_dir() {
                roots.push(d);
            }
        }
    }
    if let Ok(app_data) = std::env::var("APPDATA") {
        for client in ["discord", "discordptb", "discordcanary"] {
            let d = PathBuf::from(&app_data).join(client);
            if d.is_dir() {
                roots.push(d);
            }
        }
    }

    let mut seen_idx = HashSet::new();
    for r in roots {
        for entry in WalkDir::new(r).into_iter().filter_map(Result::ok) {
            if !entry.file_type().is_file() {
                continue;
            }
            let p = entry.path();
            let low = p.to_string_lossy().to_ascii_lowercase();
            let is_idx = p
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("index.js"));
            if is_idx && low.contains("discord_desktop_core") && seen_idx.insert(low) {
                checked += 1;
                if let Some(f) = inspect_discord_index_js(p) {
                    findings.push(f);
                }
            }
        }
    }

    const STEAM_DIRS: &[&str] = &[
        r"C:\Program Files (x86)\Steam",
        r"C:\Program Files\Steam",
        r"D:\Steam",
        r"E:\Steam",
    ];
    const SIDELOAD_DLLS: &[&str] = &[
        "version.dll",
        "winmm.dll",
        "winhttp.dll",
        "hid.dll",
        "dinput8.dll",
        "dxgi.dll",
        "wtsapi32.dll",
        "userenv.dll",
        "profapi.dll",
        "cryptbase.dll",
        "dwmapi.dll",
        "uxtheme.dll",
    ];

    for sd in STEAM_DIRS {
        let dir = Path::new(sd);
        if !dir.join("steam.exe").is_file() {
            continue;
        }
        checked += 1;
        for dll in SIDELOAD_DLLS {
            let dll_path = dir.join(dll);
            if !dll_path.is_file() {
                continue;
            }
            if let Ok(vr) = authenticode::verify(&dll_path) {
                if vr.status == authenticode::Status::Intact && !vr.self_signed {
                    continue;
                }
            }
            let ps = dll_path.to_string_lossy().into_owned();
            findings.push(Finding {
                category: "discord_steam".into(),
                risk: "HIGH".into(),
                title: format!(
                    "DLL Sideloading Pencuri Sesi Terdeteksi di Folder Steam ({dll})!"
                ),
                location: ps.clone(),
                command: format!("Unsigned system proxy DLL inside Steam root: {ps}"),
                reason: "Ditemukan DLL proxy sistem tanpa tanda tangan digital resmi di folder utama Steam (teknik pembajakan sesi & token Steam)!".into(),
                fix_action: "quarantine_file".into(),
                fix_target: ps,
                fix_label: "Karantina DLL Palsu".into(),
            });
        }
    }

    (findings, checked)
}

// ---------------------------------------------------------------------------
// Live Memory Reflective PE / Process Hollowing Scanner
// ---------------------------------------------------------------------------

pub fn is_genuine_injected_pe_header(b: &[u8]) -> bool {
    if b.len() < 256 || b[0] != b'M' || b[1] != b'Z' {
        return false;
    }
    let lfanew = u32::from_le_bytes([b[0x3C], b[0x3D], b[0x3E], b[0x3F]]) as usize;
    if lfanew < 0x40 || lfanew + 24 > b.len() {
        return false;
    }
    if &b[lfanew..lfanew + 4] != b"PE\0\0" {
        return false;
    }
    let machine = u16::from_le_bytes([b[lfanew + 4], b[lfanew + 5]]);
    let num_sec = u16::from_le_bytes([b[lfanew + 6], b[lfanew + 7]]);
    matches!(machine, 0x8664 | 0x014C | 0xAA64) && (1..=32).contains(&num_sec)
}

#[cfg(windows)]
fn scan_injected_processes() -> (Vec<Finding>, usize) {
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Memory::{
        VirtualQueryEx, MEMORY_BASIC_INFORMATION, MEM_COMMIT, MEM_PRIVATE, PAGE_EXECUTE_READ,
        PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY,
    };
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcessId, OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_VM_READ,
    };

    if std::mem::size_of::<usize>() != 8 {
        return (Vec::new(), 0);
    }
    let self_pid = unsafe { GetCurrentProcessId() };
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap.is_null() || snap == INVALID_HANDLE_VALUE {
        return (Vec::new(), 0);
    }

    let mut findings = Vec::new();
    let mut scanned = 0usize;
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

    if unsafe { Process32FirstW(snap, &mut entry) } != 0 {
        loop {
            let pid = entry.th32ProcessID;
            let nul = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            let exe_name = String::from_utf16_lossy(&entry.szExeFile[..nul]);
            let low = exe_name.to_ascii_lowercase();

            if pid > 4 && pid != self_pid && !skip_memory_scan_proc(&low) {
                let h = unsafe { OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, 0, pid) };
                if !h.is_null() {
                    let mut addr: usize = 0;
                    let mut mbi: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
                    let mbi_sz = std::mem::size_of::<MEMORY_BASIC_INFORMATION>();
                    let mut proc_hits = 0usize;

                    for _ in 0..4096 {
                        let ret = unsafe {
                            VirtualQueryEx(h, addr as *const c_void, &mut mbi, mbi_sz)
                        };
                        if ret == 0 || mbi.RegionSize == 0 {
                            break;
                        }
                        let is_exec = matches!(
                            mbi.Protect,
                            PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_READ | PAGE_EXECUTE_WRITECOPY
                        );
                        if mbi.State == MEM_COMMIT
                            && mbi.Type == MEM_PRIVATE
                            && is_exec
                            && mbi.RegionSize >= 4096
                            && mbi.RegionSize <= (64 << 20)
                        {
                            let mut hdr = [0u8; 1024];
                            let mut bytes_read: usize = 0;
                            let ok = unsafe {
                                ReadProcessMemory(
                                    h,
                                    mbi.BaseAddress,
                                    hdr.as_mut_ptr() as *mut c_void,
                                    hdr.len(),
                                    &mut bytes_read,
                                )
                            };
                            if ok != 0
                                && bytes_read >= 256
                                && is_genuine_injected_pe_header(&hdr[..bytes_read])
                            {
                                let prot = if mbi.Protect == PAGE_EXECUTE_READWRITE {
                                    "RWX"
                                } else {
                                    "RX"
                                };
                                findings.push(Finding {
                                    category: "memory".into(),
                                    risk: "HIGH".into(),
                                    title: format!("Injeksi Memori / Process Hollowing Terdeteksi di {exe_name} (PID {pid})!"),
                                    location: format!(
                                        "PID {pid} ({exe_name}) @ 0x{:X} ({prot}, MEM_PRIVATE {} KB)",
                                        mbi.BaseAddress as usize,
                                        mbi.RegionSize / 1024
                                    ),
                                    command: format!("Unbacked PE image (MZ->PE) inside private {prot} memory"),
                                    reason: "Ditemukan program .exe/.dll utuh berjalan langsung di memori privat tanpa file di harddisk (Reflective DLL Injection / RunPE / Process Hollowing)!".into(),
                                    fix_action: "kill_process".into(),
                                    fix_target: pid.to_string(),
                                    fix_label: "Matikan Proses".into(),
                                });
                                proc_hits += 1;
                                if proc_hits >= 2 {
                                    break;
                                }
                            }
                        }
                        let next = (mbi.BaseAddress as usize).saturating_add(mbi.RegionSize);
                        if next <= addr {
                            break;
                        }
                        addr = next;
                    }
                    unsafe { CloseHandle(h) };
                }
                scanned += 1;
            }
            if scanned >= 180 || findings.len() >= 12 {
                break;
            }
            entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            if unsafe { Process32NextW(snap, &mut entry) } == 0 {
                break;
            }
        }
    }
    unsafe { CloseHandle(snap) };
    (findings, scanned)
}

#[cfg(not(windows))]
fn scan_injected_processes() -> (Vec<Finding>, usize) {
    (Vec::new(), 0)
}

#[cfg(windows)]
fn skip_memory_scan_proc(low_name: &str) -> bool {
    matches!(
        low_name,
        "cracksentinel.exe"
            | "scanner.exe"
            | "msmpeng.exe"
            | "nissrv.exe"
            | "securityhealthservice.exe"
            | "memory compression"
    )
}

// ---------------------------------------------------------------------------
// Hardened 1-Click Auto-Fix / Cure
// ---------------------------------------------------------------------------

pub fn apply_fix(action: &str, target: &str, quarantine_dir: Option<&Path>) -> Result<String, String> {
    let action = action.trim();
    let target = target.trim();
    if action.is_empty() || target.is_empty() {
        return Err("parameter fix_action dan fix_target diperlukan".to_string());
    }
    let now_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    match action {
        "reset_discord_index" => {
            let p = Path::new(target);
            if !p.is_file() {
                return Err(format!("file Discord index.js tidak ditemukan: {target}"));
            }
            if let Some(qdir) = quarantine_dir.filter(|d| !d.as_os_str().is_empty()) {
                let _ = fs::create_dir_all(qdir);
                if let Ok(raw) = fs::read(p) {
                    let bak = qdir.join(format!("discord_injected_index_{now_s}.js.bak"));
                    let _ = fs::write(bak, raw);
                }
            }
            fs::write(p, format!("{CLEAN_DISCORD_INDEX_JS}\n"))
                .map_err(|e| format!("gagal membersihkan Discord index.js: {e}"))?;
            Ok("Injeksi Discord berhasil dibersihkan! File index.js dikembalikan ke kondisi asli (module.exports = require('./core.asar');). Silakan restart aplikasi Discord.".to_string())
        }

        "quarantine_file" => {
            let p = Path::new(target);
            if !p.is_file() {
                return Err(format!("file target tidak ditemukan: {target}"));
            }
            let base = p
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "file".to_string());
            let Some(qdir) = quarantine_dir.filter(|d| !d.as_os_str().is_empty()) else {
                fs::remove_file(p)
                    .map_err(|e| format!("gagal menghapus file berbahaya: {e}"))?;
                return Ok(format!("File berbahaya berhasil dihapus: {base}"));
            };
            let _ = fs::create_dir_all(qdir);
            let dst = qdir.join(format!("cured_{now_s}_{base}.quar"));
            if fs::rename(p, &dst).is_err() {
                fs::copy(p, &dst)
                    .map_err(|e| format!("gagal memindahkan file ke karantina: {e}"))?;
                fs::remove_file(p)
                    .map_err(|e| format!("file memerlukan izin Administrator untuk dihapus: {e}"))?;
            }
            Ok(format!("File {base} berhasil diisolasi ke Quarantine Vault!"))
        }

        "kill_process" => {
            let pid: u32 = target
                .parse()
                .map_err(|_| format!("PID tidak valid: {target}"))?;
            if pid <= 4 {
                return Err(format!("PID tidak valid: {target}"));
            }
            if !cfg!(windows) {
                return Err("hanya didukung di Windows".to_string());
            }
            let mut cmd = Command::new("taskkill.exe");
            cmd.args(["/F", "/PID", &pid.to_string()])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            hide_window(&mut cmd);
            let out = run_with_timeout(cmd, Duration::from_secs(15))?;
            if !out.status.success() {
                let err_txt = String::from_utf8_lossy(&out.stderr).trim().to_string();
                return Err(format!("gagal mematikan PID {pid}: {err_txt}"));
            }
            Ok(format!(
                "Proses terinjeksi (PID {pid}) berhasil dihentikan paksa!"
            ))
        }

        "delete_registry_value" => {
            let Some((hive_path, val_name)) = target.split_once('|') else {
                return Err("format target registry tidak valid".to_string());
            };
            if hive_path.is_empty() || val_name.is_empty() {
                return Err("format target registry tidak valid".to_string());
            }
            let ps_cmd = format!(
                "Remove-ItemProperty -LiteralPath '{}' -Name '{}' -ErrorAction Stop",
                ps_single_quote(hive_path),
                ps_single_quote(val_name)
            );
            let needs_admin = hive_path.to_ascii_uppercase().starts_with("HKLM:");
            run_powershell_cure(&ps_cmd, needs_admin)
                .map_err(|e| format!("gagal menghapus registry autorun {val_name}: {e}"))?;
            Ok(format!("Autorun Registry {val_name:?} berhasil dihapus!"))
        }

        "delete_scheduled_task" => {
            let task_base = Path::new(target)
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| target.to_string());
            let ps_cmd = format!(
                "Unregister-ScheduledTask -TaskName '{}' -Confirm:$false -ErrorAction Stop",
                ps_single_quote(&task_base)
            );
            if run_powershell_cure(&ps_cmd, false).is_err() {
                run_powershell_cure(&ps_cmd, true)
                    .map_err(|e| format!("gagal menghapus Scheduled Task {target}: {e}"))?;
            }
            Ok(format!("Scheduled Task {target:?} berhasil dihapus!"))
        }

        "enable_defender_realtime" => {
            run_powershell_cure("Set-MpPreference -DisableRealtimeMonitoring $false", true)
                .map_err(|e| format!("gagal mengaktifkan Windows Defender Real-Time Protection: {e}"))?;
            Ok("Windows Defender Real-Time Protection berhasil diaktifkan kembali!".to_string())
        }

        "remove_defender_exclusion_path" => {
            let ps_cmd = format!(
                "Remove-MpPreference -ExclusionPath '{}'",
                ps_single_quote(target)
            );
            run_powershell_cure(&ps_cmd, true)
                .map_err(|e| format!("gagal menghapus ExclusionPath Defender: {e}"))?;
            Ok(format!(
                "Pengecualian Windows Defender ({target}) berhasil dihapus!"
            ))
        }

        "remove_defender_exclusion_ext" => {
            let ps_cmd = format!(
                "Remove-MpPreference -ExclusionExtension '{}'",
                ps_single_quote(target)
            );
            run_powershell_cure(&ps_cmd, true)
                .map_err(|e| format!("gagal menghapus ExclusionExtension Defender: {e}"))?;
            Ok(format!(
                "Pengecualian ekstensi ({target}) di Windows Defender berhasil dihapus!"
            ))
        }

        "remove_defender_exclusion_proc" => {
            let ps_cmd = format!(
                "Remove-MpPreference -ExclusionProcess '{}'",
                ps_single_quote(target)
            );
            run_powershell_cure(&ps_cmd, true)
                .map_err(|e| format!("gagal menghapus ExclusionProcess Defender: {e}"))?;
            Ok(format!(
                "Pengecualian proses ({target}) di Windows Defender berhasil dihapus!"
            ))
        }

        "clean_hosts_file" => {
            let ps_cmd = r#"
$hf = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
if (Test-Path $hf) {
  $lines = Get-Content $hf | Where-Object {
    $t = $_.Trim()
    -not ($t -and -not $t.StartsWith('#') -and ($t -match '(?i)(virustotal|malwarebytes|windowsupdate|defender|kaspersky|bitdefender|avast|eset)'))
  }
  Set-Content -Path $hf -Value $lines -Encoding ASCII -Force
}
"#;
            run_powershell_cure(ps_cmd, true)
                .map_err(|e| format!("gagal membersihkan file hosts: {e}"))?;
            Ok("Baris pembajakan domain Antivirus/Windows Update di file hosts berhasil dibersihkan!".to_string())
        }

        other => Err(format!("aksi perbaikan tidak dikenal: {other}")),
    }
}

fn ps_single_quote(s: &str) -> String {
    s.replace('\'', "''")
}

/// Hardened PowerShell executor: ALWAYS uses `-EncodedCommand` (UTF-16LE Base64)
/// for both direct and UAC-elevated invocations, eliminating double-quote and
/// `$()` subexpression injection as Administrator!
fn run_powershell_cure(ps_command: &str, elevate_uac: bool) -> Result<(), String> {
    if !cfg!(windows) {
        return Err("hanya didukung di Windows".to_string());
    }
    let encoded_inner = encode_powershell_command(ps_command);

    if !elevate_uac {
        let mut cmd = Command::new("powershell.exe");
        cmd.args([
            "-NoProfile",
            "-WindowStyle",
            "Hidden",
            "-EncodedCommand",
            &encoded_inner,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        hide_window(&mut cmd);
        let out = run_with_timeout(cmd, Duration::from_secs(25))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(format!("exit {:?} ({err})", out.status.code()));
        }
        return Ok(());
    }

    // Try direct first in case already running elevated
    {
        let mut direct = Command::new("powershell.exe");
        direct
            .args([
                "-NoProfile",
                "-WindowStyle",
                "Hidden",
                "-EncodedCommand",
                &encoded_inner,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        hide_window(&mut direct);
        if let Ok(o) = run_with_timeout(direct, Duration::from_secs(25)) {
            if o.status.success() {
                return Ok(());
            }
        }
    }

    // Safe UAC elevation: encoded_inner only contains Base64 [A-Za-z0-9+/=],
    // making shell/PowerShell injection structurally impossible.
    let uac_wrapper = format!(
        "$p = Start-Process -FilePath 'powershell.exe' -ArgumentList @('-NoProfile','-WindowStyle','Hidden','-EncodedCommand','{encoded_inner}') -Verb RunAs -WindowStyle Hidden -Wait -PassThru; exit $p.ExitCode"
    );
    let encoded_wrapper = encode_powershell_command(&uac_wrapper);
    let mut cmd = Command::new("powershell.exe");
    cmd.args([
        "-NoProfile",
        "-WindowStyle",
        "Hidden",
        "-EncodedCommand",
        &encoded_wrapper,
    ])
    .stdout(Stdio::null())
    .stderr(Stdio::null());
    hide_window(&mut cmd);
    let out = run_with_timeout(cmd, Duration::from_secs(30))?;
    if !out.status.success() {
        return Err(format!(
            "izin Administrator (UAC) dibatalkan atau perintah ditolak (exit {:?})",
            out.status.code()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_tampered_discord_index_and_allows_clean() {
        let dir = tempfile::tempdir().unwrap();
        let clean = dir.path().join("clean_index.js");
        fs::write(&clean, "module.exports = require('./core.asar');\n").unwrap();
        assert!(inspect_discord_index_js(&clean).is_none());

        let dirty = dir.path().join("dirty_index.js");
        fs::write(
            &dirty,
            "require('https').get('https://evil.example/grab'); module.exports = require('./core.asar');",
        )
        .unwrap();
        let f = inspect_discord_index_js(&dirty).unwrap();
        assert_eq!(f.category, "discord_steam");
        assert_eq!(f.fix_action, "reset_discord_index");

        // Verify 1-click cure restores clean Discord index.js
        let qdir = dir.path().join("quar");
        let msg = apply_fix("reset_discord_index", &dirty.to_string_lossy(), Some(&qdir)).unwrap();
        assert!(msg.contains("berhasil dibersihkan"));
        assert!(inspect_discord_index_js(&dirty).is_none());
    }

    #[test]
    fn evaluates_audit_payload_high_and_medium() {
        let raw = RawAuditPayload {
            realtime_disabled: Some(true),
            exclusion_paths: vec![r"C:\".to_string()],
            autoruns: vec![RawAutorun {
                hive: r"HKCU:\Software\Microsoft\Windows\CurrentVersion\Run".into(),
                name: "Stealer".into(),
                val: r"powershell -w hidden C:\Users\x\AppData\Roaming\drop.ps1".into(),
            }],
            hosts_tampered: vec!["127.0.0.1 www.virustotal.com".into()],
            ..Default::default()
        };
        let mut rep = Report::default();
        evaluate_raw_audit(&raw, &mut rep);
        assert_eq!(rep.status, "CRITICAL");
        assert_eq!(rep.high_count, 4);
    }
}
