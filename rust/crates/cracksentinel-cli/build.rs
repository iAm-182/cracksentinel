fn main() {
    println!("cargo:rerun-if-changed=../../../assets/cracksentinel.ico");
    println!("cargo:rerun-if-env-changed=CS_VERSION");

    #[cfg(windows)]
    {
        let ver = std::env::var("CS_VERSION")
            .ok()
            .map(|s| s.trim().trim_start_matches(['v', 'V']).to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| env!("CARGO_PKG_VERSION").to_string());

        let mut res = winresource::WindowsResource::new();
        let ico = std::path::Path::new("../../../assets/cracksentinel.ico");
        if ico.exists() {
            res.set_icon(ico.to_str().unwrap_or("../../../assets/cracksentinel.ico"));
        }
        res.set("ProductName", "CrackSentinel");
        res.set("FileDescription", "CrackSentinel — Defensive Game Malware Scanner");
        res.set("ProductVersion", &ver);
        res.set("FileVersion", &ver);
        res.set_manifest(
            r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity version="2.6.0.0" processorArchitecture="*" name="CrackSentinel" type="win32"/>
  <description>CrackSentinel — Defensive Game Malware Scanner</description>
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false"/>
      </requestedPrivileges>
    </security>
  </trustInfo>
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
    </windowsSettings>
  </application>
</assembly>"#,
        );
        if let Err(e) = res.compile() {
            println!("cargo:warning=winresource compile skipped: {}", e);
        }
    }
}
