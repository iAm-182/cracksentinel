//! Native Windows System Tray (`Shell_NotifyIconW`) with right-click context menu.

use std::sync::Arc;

#[derive(Clone, Default)]
pub struct Callbacks {
    pub tooltip: String,
    pub on_open_dashboard: Option<Arc<dyn Fn(&str) + Send + Sync>>,
    pub get_shield_state: Option<Arc<dyn Fn() -> (bool, bool, bool) + Send + Sync>>,
    pub on_toggle_process: Option<Arc<dyn Fn() + Send + Sync>>,
    pub on_toggle_ransom: Option<Arc<dyn Fn() + Send + Sync>>,
    pub on_quit: Option<Arc<dyn Fn() + Send + Sync>>,
}

#[cfg(windows)]
mod imp {
    use super::Callbacks;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};
    use std::sync::{mpsc, Mutex};
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::Shell::{
        ExtractIconExW, Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE,
        NOTIFYICONDATAW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu,
        DispatchMessageW, GetCursorPos, GetMessageW, LoadIconW, LoadImageW, PostMessageW,
        PostQuitMessage, RegisterClassExW, SetForegroundWindow, TrackPopupMenu, TranslateMessage,
        HICON, IDI_SHIELD, IMAGE_ICON, LR_LOADFROMFILE, MF_CHECKED, MF_SEPARATOR, MF_STRING, MSG,
        TPM_NONOTIFY, TPM_RETURNCMD, TPM_RIGHTBUTTON, WM_APP, WM_CLOSE, WM_CONTEXTMENU, WM_DESTROY,
        WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_RBUTTONUP, WNDCLASSEXW,
    };

    const WM_TRAY_CALLBACK: u32 = WM_APP + 1;
    const CMD_OPEN_DASH: usize = 1001;
    const CMD_TOGGLE_PROC: usize = 1002;
    const CMD_TOGGLE_RANS: usize = 1003;
    const CMD_OPEN_AUDIT: usize = 1004;
    const CMD_QUIT_APP: usize = 1005;

    static ACTIVE_CALLBACKS: Mutex<Option<Callbacks>> = Mutex::new(None);
    static ACTIVE_HWND: Mutex<usize> = Mutex::new(0);

    pub struct Instance {
        inner: Mutex<Inner>,
    }

    struct Inner {
        hwnd: usize,
        running: bool,
    }

    // SAFETY: Raw Windows HWND / NOTIFYICONDATAW handles are only touched under mutex
    // via Win32 message-posting / Shell_NotifyIconW APIs which are thread-safe.
    unsafe impl Send for Instance {}
    unsafe impl Sync for Instance {}

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    fn copy_wide(dst: &mut [u16], s: &str) {
        let w = to_wide(s);
        let n = w.len().min(dst.len().saturating_sub(1));
        dst[..n].copy_from_slice(&w[..n]);
        if !dst.is_empty() {
            dst[n] = 0;
        }
    }

    unsafe fn load_tray_icon() -> HICON {
        if let Ok(exe) = std::env::current_exe() {
            let exe_w = to_wide(&exe.to_string_lossy());
            let mut h_large: HICON = null_mut();
            let mut h_small: HICON = null_mut();
            ExtractIconExW(exe_w.as_ptr(), 0, &mut h_large, &mut h_small, 1);
            if !h_small.is_null() {
                return h_small;
            }
            if !h_large.is_null() {
                return h_large;
            }
            if let Some(dir) = exe.parent() {
                let ico = dir.join("assets").join("cracksentinel.ico");
                let ico_w = to_wide(&ico.to_string_lossy());
                let h = LoadImageW(null_mut(), ico_w.as_ptr(), IMAGE_ICON, 16, 16, LR_LOADFROMFILE);
                if !h.is_null() {
                    return h as HICON;
                }
            }
        }
        LoadIconW(null_mut(), IDI_SHIELD)
    }

    unsafe extern "system" fn tray_wnd_proc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_TRAY_CALLBACK => {
                let ev = (lparam as u32) & 0xFFFF;
                if ev == WM_LBUTTONDBLCLK || ev == WM_LBUTTONUP {
                    if let Ok(g) = ACTIVE_CALLBACKS.lock() {
                        if let Some(cb) = g.as_ref().and_then(|c| c.on_open_dashboard.clone()) {
                            std::thread::spawn(move || cb(""));
                        }
                    }
                } else if ev == WM_RBUTTONUP || ev == WM_CONTEXTMENU {
                    show_context_menu(hwnd);
                }
                return 0;
            }
            WM_CLOSE | WM_DESTROY => {
                PostQuitMessage(0);
                return 0;
            }
            _ => {}
        }
        DefWindowProcW(hwnd, msg, wparam, lparam)
    }

    unsafe fn show_context_menu(hwnd: HWND) {
        let h_menu = CreatePopupMenu();
        if h_menu.is_null() {
            return;
        }
        let cb_opt = ACTIVE_CALLBACKS.lock().ok().and_then(|g| g.clone());
        let (proc_on, ransom_on) = cb_opt
            .as_ref()
            .and_then(|c| c.get_shield_state.as_ref())
            .map(|f| {
                let (p, r, _) = f();
                (p, r)
            })
            .unwrap_or((false, false));

        let add_item = |flags: u32, id: usize, label: &str| {
            let w = to_wide(label);
            AppendMenuW(h_menu, flags, id, w.as_ptr());
        };

        add_item(MF_STRING, CMD_OPEN_DASH, "Buka Dashboard CrackSentinel");
        AppendMenuW(h_menu, MF_SEPARATOR, 0, null());
        add_item(
            MF_STRING | if proc_on { MF_CHECKED } else { 0 },
            CMD_TOGGLE_PROC,
            "Active Process Shield (NtSuspendProcess)",
        );
        add_item(
            MF_STRING | if ransom_on { MF_CHECKED } else { 0 },
            CMD_TOGGLE_RANS,
            "Anti-Ransomware Canary Guard",
        );
        add_item(MF_STRING, CMD_OPEN_AUDIT, "Audit Keamanan PC & Discord/Steam");
        AppendMenuW(h_menu, MF_SEPARATOR, 0, null());
        add_item(MF_STRING, CMD_QUIT_APP, "Keluar (Tutup CrackSentinel)");

        let mut pt = POINT { x: 0, y: 0 };
        GetCursorPos(&mut pt);
        SetForegroundWindow(hwnd);
        let cmd = TrackPopupMenu(
            h_menu,
            TPM_RIGHTBUTTON | TPM_RETURNCMD | TPM_NONOTIFY,
            pt.x,
            pt.y,
            0,
            hwnd,
            null(),
        ) as usize;
        DestroyMenu(h_menu);

        let Some(cb) = cb_opt else {
            return;
        };
        match cmd {
            CMD_OPEN_DASH => {
                if let Some(f) = cb.on_open_dashboard {
                    std::thread::spawn(move || f(""));
                }
            }
            CMD_TOGGLE_PROC => {
                if let Some(f) = cb.on_toggle_process {
                    std::thread::spawn(move || f());
                }
            }
            CMD_TOGGLE_RANS => {
                if let Some(f) = cb.on_toggle_ransom {
                    std::thread::spawn(move || f());
                }
            }
            CMD_OPEN_AUDIT => {
                if let Some(f) = cb.on_open_dashboard {
                    std::thread::spawn(move || f("audit"));
                }
            }
            CMD_QUIT_APP => {
                PostMessageW(hwnd, WM_CLOSE, 0, 0);
                if let Some(f) = cb.on_quit {
                    std::thread::spawn(move || f());
                }
            }
            _ => {}
        }
    }

    impl Instance {
        pub fn start(cb: Callbacks) -> Self {
            if let Ok(mut g) = ACTIVE_CALLBACKS.lock() {
                *g = Some(cb.clone());
            }
            let (tx, rx) = mpsc::channel::<usize>();
            let tooltip = if cb.tooltip.is_empty() {
                "CrackSentinel — Game Malware Guard".to_string()
            } else {
                cb.tooltip
            };

            std::thread::spawn(move || unsafe {
                let h_inst = GetModuleHandleW(null());
                let cls_name = to_wide("CrackSentinelTrayWndClass");
                let wc = WNDCLASSEXW {
                    cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
                    style: 0,
                    lpfnWndProc: Some(tray_wnd_proc),
                    cbClsExtra: 0,
                    cbWndExtra: 0,
                    hInstance: h_inst,
                    hIcon: null_mut(),
                    hCursor: null_mut(),
                    hbrBackground: null_mut(),
                    lpszMenuName: null(),
                    lpszClassName: cls_name.as_ptr(),
                    hIconSm: null_mut(),
                };
                RegisterClassExW(&wc);

                let title = to_wide("CrackSentinelTray");
                let hwnd = CreateWindowExW(
                    0,
                    cls_name.as_ptr(),
                    title.as_ptr(),
                    0,
                    0,
                    0,
                    0,
                    0,
                    null_mut(),
                    null_mut(),
                    h_inst,
                    null(),
                );
                if hwnd.is_null() {
                    let _ = tx.send(0);
                    return;
                }

                let h_icon = load_tray_icon();
                let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
                nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
                nid.hWnd = hwnd;
                nid.uID = 1;
                nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
                nid.uCallbackMessage = WM_TRAY_CALLBACK;
                nid.hIcon = h_icon;
                copy_wide(&mut nid.szTip, &tooltip);

                Shell_NotifyIconW(NIM_ADD, &nid);
                if let Ok(mut g) = ACTIVE_HWND.lock() {
                    *g = hwnd as usize;
                }
                let _ = tx.send(hwnd as usize);

                let mut msg: MSG = std::mem::zeroed();
                while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
                Shell_NotifyIconW(NIM_DELETE, &nid);
            });

            let hwnd = rx.recv().unwrap_or(0);
            Self {
                inner: Mutex::new(Inner {
                    hwnd,
                    running: hwnd != 0,
                }),
            }
        }

        pub fn stop(&self) {
            if let Ok(mut g) = self.inner.lock() {
                if !g.running {
                    return;
                }
                g.running = false;
                if g.hwnd != 0 {
                    unsafe {
                        // Posting WM_CLOSE ends GetMessageW on the tray thread,
                        // which then removes the tray icon via Shell_NotifyIconW(NIM_DELETE).
                        PostMessageW(g.hwnd as HWND, WM_CLOSE, 0, 0);
                    }
                }
            }
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::Callbacks;
    pub struct Instance;
    impl Instance {
        pub fn start(_cb: Callbacks) -> Self {
            Self
        }
        pub fn stop(&self) {}
    }
}

pub use imp::Instance;

pub fn start(cb: Callbacks) -> Instance {
    Instance::start(cb)
}
