use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Status {
    pub supported: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub exe_path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub hint: String,
}

pub fn check_availability() -> Status {
    if !cfg!(windows) {
        return Status {
            supported: false,
            exe_path: String::new(),
            hint: "Windows Sandbox hanya tersedia di Windows 10/11 Pro/Enterprise.".to_string(),
        };
    }
    let sys_root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_string());
    let p = Path::new(&sys_root).join("System32").join("WindowsSandbox.exe");
    if p.exists() {
        return Status {
            supported: true,
            exe_path: p.to_string_lossy().into_owned(),
            hint: String::new(),
        };
    }
    if let Ok(lp) = which_exe("WindowsSandbox.exe") {
        return Status {
            supported: true,
            exe_path: lp.to_string_lossy().into_owned(),
            hint: String::new(),
        };
    }
    Status {
        supported: false,
        exe_path: String::new(),
        hint: "WindowsSandbox.exe belum aktif. Aktifkan lewat 'Turn Windows features on or off' -> centang 'Windows Sandbox' (khusus Windows 10/11 Pro).".to_string(),
    }
}

fn which_exe(name: &str) -> Result<PathBuf, ()> {
    let path_var = std::env::var_os("PATH").ok_or(())?;
    for dir in std::env::split_paths(&path_var) {
        let cand = dir.join(name);
        if cand.is_file() {
            return Ok(cand);
        }
    }
    Err(())
}

fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Generate a hardened, network-isolated, read-only Windows Sandbox `.wsb` XML
/// configuration mounting the host target folder read-only at `C:\Sample`.
pub fn build_wsb_xml(host_target: &Path) -> Result<(Vec<u8>, String, String), String> {
    let st = fs::metadata(host_target).map_err(|e| e.to_string())?;
    let (host_dir, target_base) = if st.is_dir() {
        (host_target.to_path_buf(), String::new())
    } else {
        (
            host_target
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .to_path_buf(),
            host_target
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default(),
        )
    };
    let abs_dir_raw = fs::canonicalize(&host_dir).unwrap_or(host_dir);
    let abs_dir_str = abs_dir_raw
        .to_string_lossy()
        .strip_prefix(r"\\?\")
        .map(|s| s.to_string())
        .unwrap_or_else(|| abs_dir_raw.to_string_lossy().into_owned());

    // Keep filenames safe from PowerShell double-quote/subexpression expansion by
    // stripping control chars and using a Base64-safe single-quoted literal or
    // neutralizing `$`, `` ` ``, `"`, and `'`.
    let mut logon_cmd = String::from(
        r#"powershell.exe -NoExit -Command "Write-Host '=== CRACKSENTINEL ISOLATED WINDOWS SANDBOX ===' -ForegroundColor Cyan; Write-Host 'Internet: DISABLED | Host Folder: READ-ONLY | Clipboard: BLOCKED' -ForegroundColor Green; explorer.exe 'C:\Sample'"#,
    );
    if !target_base.is_empty() {
        let safe_name: String = target_base
            .chars()
            .filter(|c| !c.is_control() && *c != '"' && *c != '$' && *c != '`')
            .map(|c| if c == '\'' { ' ' } else { c })
            .collect();
        logon_cmd.push_str(&format!(
            r#"; Write-Host ('File siap diuji manual di C:\Sample\' + '{}') -ForegroundColor Yellow""#,
            safe_name
        ));
    } else {
        logon_cmd.push('"');
    }

    let xml = format!(
        "<Configuration>\n  <VGpu>Disable</VGpu>\n  <Networking>Disable</Networking>\n  <ClipboardRedirection>Disable</ClipboardRedirection>\n  <PrinterRedirection>Disable</PrinterRedirection>\n  <AudioInput>Disable</AudioInput>\n  <VideoInput>Disable</VideoInput>\n  <ProtectedClient>Enable</ProtectedClient>\n  <MemoryInMB>2048</MemoryInMB>\n  <MappedFolders>\n    <MappedFolder>\n      <HostFolder>{}</HostFolder>\n      <SandboxFolder>C:\\Sample</SandboxFolder>\n      <ReadOnly>true</ReadOnly>\n    </MappedFolder>\n  </MappedFolders>\n  <LogonCommand>\n    <Command>{}</Command>\n  </LogonCommand>\n</Configuration>\n",
        xml_escape(&abs_dir_str),
        xml_escape(&logon_cmd)
    );

    Ok((xml.into_bytes(), abs_dir_str, target_base))
}

pub fn prepare_and_launch(
    host_target: &Path,
    out_dir: Option<&Path>,
    auto_launch: bool,
) -> Result<(String, bool, String), String> {
    let (xml_data, _, _) = build_wsb_xml(host_target)?;
    let dir = out_dir
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(std::env::temp_dir);
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let wsb_path = dir.join(format!("CrackSentinel-Sandbox-{ts}.wsb"));
    fs::write(&wsb_path, xml_data).map_err(|e| e.to_string())?;
    let wsb_str = wsb_path.to_string_lossy().into_owned();

    let st = check_availability();
    if !st.supported {
        return Ok((wsb_str, false, st.hint));
    }
    if auto_launch {
        match Command::new(&st.exe_path).arg(&wsb_path).spawn() {
            Ok(_) => Ok((
                wsb_str,
                true,
                "Windows Sandbox terisolasi berhasil dibuka (Internet OFF, Read-Only).".to_string(),
            )),
            Err(e) => Ok((
                wsb_str,
                false,
                format!("Gagal menjalankan WindowsSandbox.exe: {e}"),
            )),
        }
    } else {
        Ok((wsb_str, false, "File konfigurasi .wsb siap dijalankan.".to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_hardened_read_only_wsb() {
        let dir = tempfile::tempdir().unwrap();
        let sample = dir.path().join("setup&$(calc).exe");
        fs::write(&sample, b"MZ").unwrap();
        let (xml_bytes, _, _) = build_wsb_xml(&sample).unwrap();
        let xml = String::from_utf8(xml_bytes).unwrap();
        assert!(xml.contains("<Networking>Disable</Networking>"));
        assert!(xml.contains("<ReadOnly>true</ReadOnly>"));
        assert!(xml.contains("<ClipboardRedirection>Disable</ClipboardRedirection>"));
        assert!(xml.contains("<ProtectedClient>Enable</ProtectedClient>"));
        assert!(!xml.contains("$(calc)"));
    }
}
