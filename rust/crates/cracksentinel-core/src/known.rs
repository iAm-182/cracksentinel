//! Benign game/language runtime DLL allowlist, hijackable system DLLs, and
//! structurally verified repack utilities.
//!
//! Matching this list NEVER blindly whitelists a file: the scanner only applies
//! a capability cap when NO intent/payload IOC, signature mismatch, crypter
//! layout, sideload proxy, direct syscall stubs, or VT consensus is present.

const EXACT_RUNTIME_DLLS: &[(&str, &str)] = &[
    ("librenpython.dll", "Ren'Py embedded Python runtime"),
    ("libwinpthread-1.dll", "MinGW POSIX threads runtime"),
    ("libstdc++-6.dll", "GNU C++ standard runtime"),
    ("libglesv2.dll", "ANGLE OpenGL ES runtime"),
    ("libegl.dll", "ANGLE EGL runtime"),
    ("openal32.dll", "OpenAL audio runtime"),
    ("ucrtbase.dll", "Windows Universal C Runtime"),
    ("unityplayer.dll", "Unity game engine runtime"),
    ("mono-2.0-bdwgc.dll", "Mono/.NET game runtime"),
    ("bink2w64.dll", "RAD Bink video runtime"),
    ("binkw64.dll", "RAD Bink video runtime"),
    ("bink2w32.dll", "RAD Bink video runtime"),
    ("v8.dll", "V8 JavaScript engine runtime"),
    ("ffmpeg.dll", "FFmpeg multimedia runtime"),
    ("zlib1.dll", "zlib compression runtime"),
    ("lz4.dll", "LZ4 compression runtime"),
    ("zstd.dll", "Zstandard compression runtime"),
    ("libzstd.dll", "Zstandard compression runtime"),
    ("vulkan-1.dll", "Vulkan graphics loader"),
    ("dxcompiler.dll", "DirectX Shader Compiler"),
    ("dxil.dll", "DirectX Intermediate Language runtime"),
    ("ogg.dll", "Ogg Vorbis audio runtime"),
    ("opus.dll", "Opus audio runtime"),
    ("steam_api.dll", ""),
    ("steam_api64.dll", ""),
];

const PREFIX_RUNTIME_DLLS: &[(&str, &str)] = &[
    ("libpython", "Python shared runtime"),
    ("python3", "Python shared runtime"),
    ("python2", "Python shared runtime"),
    ("pthreadvc", "pthreads-win32 runtime"),
    ("libgcc_s_", "GCC runtime library"),
    ("d3dcompiler_", "DirectX HLSL compiler runtime"),
    ("d3dx9_", "DirectX 9 runtime"),
    ("d3dx10_", "DirectX 10 runtime"),
    ("d3dx11_", "DirectX 11 runtime"),
    ("xinput", "DirectX XInput controller runtime"),
    ("oo2core_", "RAD Oodle game compression runtime"),
    ("amd_fidelityfx", "AMD FidelityFX graphics runtime"),
    ("qt5", "Qt5 framework runtime"),
    ("qt6", "Qt6 framework runtime"),
    ("sdl2", "SDL2 game media runtime"),
    ("sdl3", "SDL3 game media runtime"),
    ("libcurl", "libcurl HTTP client runtime"),
    ("vcruntime", "Microsoft Visual C++ runtime"),
    ("msvcp", "Microsoft Visual C++ STL runtime"),
    ("msvcr", "Microsoft Visual C runtime"),
    ("api-ms-win-", "Windows API set shim"),
    ("fmod", "FMOD game audio runtime"),
    ("wwise", "Audiokinetic Wwise audio runtime"),
    ("physx", "NVIDIA PhysX runtime"),
    ("nvngx_", "NVIDIA DLSS/NGX runtime"),
    ("amd_ags_", "AMD GPU Services runtime"),
    ("avcodec-", "FFmpeg codec runtime"),
    ("avformat-", "FFmpeg format runtime"),
    ("avutil-", "FFmpeg utility runtime"),
    ("swscale-", "FFmpeg scaler runtime"),
    ("swresample-", "FFmpeg resampler runtime"),
    ("libcrypto-", "OpenSSL crypto runtime"),
    ("libssl-", "OpenSSL TLS runtime"),
    ("vorbis", "Ogg Vorbis audio runtime"),
    ("freetype", "FreeType font runtime"),
    ("harfbuzz", "HarfBuzz text shaping runtime"),
];

const HIJACKABLE_SYSTEM_DLLS: &[&str] = &[
    "version.dll",
    "winmm.dll",
    "winhttp.dll",
    "wtsapi32.dll",
    "dwmapi.dll",
    "uxtheme.dll",
    "propsys.dll",
    "ntmarta.dll",
    "cryptbase.dll",
    "profapi.dll",
    "secur32.dll",
    "dbghelp.dll",
    "wer.dll",
    "iphlpapi.dll",
    "msimg32.dll",
    "hid.dll",
    "oleacc.dll",
    "userenv.dll",
    "netapi32.dll",
    "cscapi.dll",
];

pub fn cross_base(path: &str) -> String {
    let norm = path.replace('\\', "/");
    let base = norm.rsplit('/').next().unwrap_or(&norm);
    base.to_ascii_lowercase()
}

pub fn runtime_label(path: &str) -> &'static str {
    let base = cross_base(path);
    if !base.ends_with(".dll") {
        return "";
    }
    for &(name, label) in EXACT_RUNTIME_DLLS {
        if base == name {
            return label;
        }
    }
    for &(prefix, label) in PREFIX_RUNTIME_DLLS {
        if base.starts_with(prefix) {
            return label;
        }
    }
    ""
}

pub fn is_runtime_dll(path: &str) -> bool {
    !runtime_label(path).is_empty()
}

pub fn is_hijackable_system_dll(path: &str) -> bool {
    let base = cross_base(path);
    HIJACKABLE_SYSTEM_DLLS.iter().any(|&d| d == base)
}

pub fn utility_label(path: &str, strs: &[String]) -> &'static str {
    let base = cross_base(path);
    if !base.ends_with(".exe") || strs.is_empty() {
        return "";
    }
    if base.starts_with("unins") && base.len() == "unins000.exe".len() {
        let bytes = base.as_bytes();
        if bytes[5].is_ascii_digit() && bytes[6].is_ascii_digit() && bytes[7].is_ascii_digit() {
            for s in strs {
                let l = s.to_ascii_lowercase();
                if l.contains("inno setup")
                    || l.contains("jr.inno.setup")
                    || l.contains("inno_setup")
                {
                    return "Inno Setup uninstaller";
                }
            }
        }
    }
    if base == "quicksfv.exe" {
        for s in strs {
            let l = s.to_ascii_lowercase();
            if l.contains("quicksfv") || l.contains("quick sfv") {
                return "QuickSFV checksum verifier";
            }
        }
    }
    ""
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_and_hijackable_checks() {
        assert_eq!(runtime_label(r"C:\Game\librenpython.dll"), "Ren'Py embedded Python runtime");
        assert_eq!(runtime_label(r"C:\Game\steam_api64.dll"), "");
        assert!(is_runtime_dll("/opt/game/SDL2_mixer.dll"));
        assert!(is_hijackable_system_dll(r"E:\Games\foo\version.dll"));
        assert!(!is_hijackable_system_dll(r"E:\Games\foo\dxgi.dll"));
        assert_eq!(
            utility_label(r"E:\Games\unins000.exe", &["Inno Setup Uninstall".into()]),
            "Inno Setup uninstaller"
        );
    }
}
