//! Windows Explorer right-click integration (`HKCU\Software\Classes`) and
//! login autostart (`HKCU\...\Run\CrackSentinelGuard`) — zero UAC required.

use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::procutil::{encode_powershell_command, hide_window};
use crate::yara::run_with_timeout;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ContextMenuStatus {
    pub supported: bool,
    pub context_menu_enabled: bool,
    pub autostart_guard_enabled: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub registered_target: String,
}

pub fn status() -> ContextMenuStatus {
    if !cfg!(windows) {
        return ContextMenuStatus {
            supported: false,
            ..Default::default()
        };
    }
    let ps = r#"
$ErrorActionPreference = 'SilentlyContinue'
$cm = Test-Path 'HKCU:\Software\Classes\Directory\shell\CrackSentinel\command'
$tgt = ''
if ($cm) {
  $tgt = (Get-ItemProperty 'HKCU:\Software\Classes\Directory\shell\CrackSentinel\command').'(default)'
}
$runVal = (Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run').CrackSentinelGuard
Write-Output ("CM=" + [int]$cm)
Write-Output ("AUTO=" + [int]([bool]$runVal))
Write-Output ("TGT=" + [string]$tgt)
"#;
    let enc = encode_powershell_command(ps);
    let mut cmd = Command::new("powershell.exe");
    cmd.args(["-NoProfile", "-WindowStyle", "Hidden", "-EncodedCommand", &enc])
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    hide_window(&mut cmd);
    let mut st = ContextMenuStatus {
        supported: true,
        ..Default::default()
    };
    if let Ok(out) = run_with_timeout(cmd, Duration::from_secs(10)) {
        for raw in String::from_utf8_lossy(&out.stdout).lines() {
            let ln = raw.trim();
            if ln == "CM=1" {
                st.context_menu_enabled = true;
            } else if ln == "AUTO=1" {
                st.autostart_guard_enabled = true;
            } else if let Some(rest) = ln.strip_prefix("TGT=") {
                st.registered_target = rest.to_string();
            }
        }
    }
    st
}

pub fn set_context_menu(enable: bool, exe_path: &Path) -> Result<(), String> {
    if !cfg!(windows) {
        return Err("fitur klik-kanan Explorer hanya tersedia di Windows".to_string());
    }
    if enable {
        let abs_raw = fs::canonicalize(exe_path).unwrap_or_else(|_| exe_path.to_path_buf());
        let abs_exe = abs_raw
            .to_string_lossy()
            .strip_prefix(r"\\?\")
            .map(|s| s.to_string())
            .unwrap_or_else(|| abs_raw.to_string_lossy().into_owned());
        let ps = r#"
$ErrorActionPreference = 'Stop'
$exe = $env:CS_EXE
$roots = @(
  @{ path = 'HKCU:\Software\Classes\*\shell\CrackSentinel'; arg = '"%1"' },
  @{ path = 'HKCU:\Software\Classes\Directory\shell\CrackSentinel'; arg = '"%1"' },
  @{ path = 'HKCU:\Software\Classes\Directory\Background\shell\CrackSentinel'; arg = '"%V"' }
)
foreach ($r in $roots) {
  New-Item -Path ($r.path + '\command') -Force | Out-Null
  Set-ItemProperty -Path $r.path -Name '(default)' -Value 'Scan with CrackSentinel'
  Set-ItemProperty -Path $r.path -Name 'Icon' -Value "$exe,0"
  $cmdStr = '"' + $exe + '" ' + $r.arg
  Set-ItemProperty -Path ($r.path + '\command') -Name '(default)' -Value $cmdStr
}
"#;
        let enc = encode_powershell_command(ps);
        let mut cmd = Command::new("powershell.exe");
        cmd.args(["-NoProfile", "-WindowStyle", "Hidden", "-EncodedCommand", &enc])
            .env("CS_EXE", &abs_exe)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        hide_window(&mut cmd);
        let out = run_with_timeout(cmd, Duration::from_secs(15))?;
        if !out.status.success() {
            let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(format!("exit {:?}: {msg}", out.status.code()));
        }
        return Ok(());
    }

    let ps_del = r#"
$ErrorActionPreference = 'SilentlyContinue'
Remove-Item -Path 'HKCU:\Software\Classes\*\shell\CrackSentinel' -Recurse -Force
Remove-Item -Path 'HKCU:\Software\Classes\Directory\shell\CrackSentinel' -Recurse -Force
Remove-Item -Path 'HKCU:\Software\Classes\Directory\Background\shell\CrackSentinel' -Recurse -Force
"#;
    let enc = encode_powershell_command(ps_del);
    let mut cmd = Command::new("powershell.exe");
    cmd.args(["-NoProfile", "-WindowStyle", "Hidden", "-EncodedCommand", &enc])
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    hide_window(&mut cmd);
    let _ = run_with_timeout(cmd, Duration::from_secs(10));
    Ok(())
}

pub fn set_background_guard_autostart(enable: bool, exe_path: &Path) -> Result<(), String> {
    if !cfg!(windows) {
        return Err("fitur autostart hanya tersedia di Windows".to_string());
    }
    if enable {
        let abs_raw = fs::canonicalize(exe_path).unwrap_or_else(|_| exe_path.to_path_buf());
        let abs_exe = abs_raw
            .to_string_lossy()
            .strip_prefix(r"\\?\")
            .map(|s| s.to_string())
            .unwrap_or_else(|| abs_raw.to_string_lossy().into_owned());
        let ps = r#"
$ErrorActionPreference = 'Stop'
$val = '"' + $env:CS_EXE + '" --background'
New-Item -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Force | Out-Null
Set-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'CrackSentinelGuard' -Value $val
"#;
        let enc = encode_powershell_command(ps);
        let mut cmd = Command::new("powershell.exe");
        cmd.args(["-NoProfile", "-WindowStyle", "Hidden", "-EncodedCommand", &enc])
            .env("CS_EXE", &abs_exe)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        hide_window(&mut cmd);
        let out = run_with_timeout(cmd, Duration::from_secs(15))?;
        if !out.status.success() {
            let msg = String::from_utf8_lossy(&out.stderr).trim().to_string();
            return Err(format!("exit {:?}: {msg}", out.status.code()));
        }
        return Ok(());
    }

    let ps_del = r#"Remove-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name 'CrackSentinelGuard' -ErrorAction SilentlyContinue"#;
    let enc = encode_powershell_command(ps_del);
    let mut cmd = Command::new("powershell.exe");
    cmd.args(["-NoProfile", "-WindowStyle", "Hidden", "-EncodedCommand", &enc])
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    hide_window(&mut cmd);
    let _ = run_with_timeout(cmd, Duration::from_secs(10));
    Ok(())
}
