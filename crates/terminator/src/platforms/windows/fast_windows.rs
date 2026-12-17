//! Synthand fork: find an app's top-level windows straight from Win32 (a Toolhelp process
//! snapshot plus a z-order walk of top-level windows) instead of desktop-wide UI Automation
//! scans. On some machines those scans stall for ~60 s per call (seen with Terminator
//! v0.24.32: `find_pid_for_process`, the `get_window_tree` window matcher and the
//! `process:` selector), while asking UI Automation for one known window is fast.
//!
//! Everything here is plain Win32 and returns in milliseconds; callers fall back to the old
//! UI Automation path when it finds nothing.

use std::collections::HashMap;
use std::time::Instant;

use tracing::debug;
use windows::Win32::Foundation::{CloseHandle, HWND};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GetTopWindow, GetWindow, GetWindowLongPtrW, GetWindowThreadProcessId, IsIconic,
    IsWindowVisible, GWL_EXSTYLE, GW_HWNDNEXT, GW_OWNER, WS_EX_TOOLWINDOW,
};

/// Same matching rule as the engine's `process:` selector: "chrome" matches "chrome.exe",
/// and either name may be a prefix of the other. Both sides lowercase, without ".exe".
pub fn process_name_matches(process_lower: &str, expected_lower: &str) -> bool {
    process_lower == expected_lower
        || process_lower.starts_with(expected_lower)
        || expected_lower.starts_with(process_lower)
}

fn clean_name(name: &str) -> String {
    let lower = name.to_lowercase();
    lower.strip_suffix(".exe").unwrap_or(&lower).to_string()
}

/// pid -> process name (lowercase, without ".exe"), from one Toolhelp snapshot.
pub fn process_names() -> HashMap<u32, String> {
    let mut out = HashMap::new();
    unsafe {
        let Ok(snapshot) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return out;
        };
        if snapshot.is_invalid() {
            return out;
        }
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        if Process32FirstW(snapshot, &mut entry).is_ok() {
            loop {
                let raw = &entry.szExeFile;
                let len = raw.iter().position(|&c| c == 0).unwrap_or(raw.len());
                out.insert(entry.th32ProcessID, clean_name(&String::from_utf16_lossy(&raw[..len])));
                if Process32NextW(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snapshot);
    }
    out
}

/// One app window as the user sees it: visible, top-level, not owned by another window,
/// not a tool window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AppWindow {
    pub hwnd: isize,
    pub pid: u32,
    pub minimized: bool,
}

/// Every visible app window on the desktop, front-most first.
pub fn app_windows() -> Vec<AppWindow> {
    let mut out = Vec::new();
    unsafe {
        let mut hwnd: HWND = match GetTopWindow(None) {
            Ok(h) => h,
            Err(_) => return out,
        };
        // a desktop has a few thousand top-level windows at most; the cap guards a cycle
        for _ in 0..20_000 {
            if hwnd.0.is_null() {
                break;
            }
            if IsWindowVisible(hwnd).as_bool() {
                let owned = GetWindow(hwnd, GW_OWNER).map(|o| !o.0.is_null()).unwrap_or(false);
                let ex_style = GetWindowLongPtrW(hwnd, GWL_EXSTYLE);
                let tool = (ex_style & WS_EX_TOOLWINDOW.0 as isize) != 0;
                if !owned && !tool {
                    let mut pid = 0u32;
                    GetWindowThreadProcessId(hwnd, Some(&mut pid));
                    if pid > 0 {
                        out.push(AppWindow {
                            hwnd: hwnd.0 as isize,
                            pid,
                            minimized: IsIconic(hwnd).as_bool(),
                        });
                    }
                }
            }
            hwnd = match GetWindow(hwnd, GW_HWNDNEXT) {
                Ok(h) => h,
                Err(_) => break,
            };
        }
    }
    out
}

/// Windows of one process, front-most first, minimized ones last.
pub fn windows_for_pid(pid: u32) -> Vec<AppWindow> {
    let start = Instant::now();
    let mut wins: Vec<AppWindow> = app_windows().into_iter().filter(|w| w.pid == pid).collect();
    wins.sort_by_key(|w| w.minimized); // stable: keeps z-order within each group
    debug!(
        "[FAST_WINDOWS] {} window(s) for pid {} in {}ms",
        wins.len(),
        pid,
        start.elapsed().as_millis()
    );
    wins
}

/// Windows of every process whose name matches (same rule as `process:`), front-most first,
/// minimized ones last.
pub fn windows_for_process(name: &str) -> Vec<AppWindow> {
    let start = Instant::now();
    let expected = clean_name(name);
    let names = process_names();
    let mut wins: Vec<AppWindow> = app_windows()
        .into_iter()
        .filter(|w| {
            names
                .get(&w.pid)
                .map(|n| process_name_matches(n, &expected))
                .unwrap_or(false)
        })
        .collect();
    wins.sort_by_key(|w| w.minimized);
    debug!(
        "[FAST_WINDOWS] {} window(s) for process '{}' in {}ms",
        wins.len(),
        name,
        start.elapsed().as_millis()
    );
    wins
}

/// The PID of the front-most app window of a matching process (what a person would call
/// "the app"), or None.
pub fn pid_for_process(name: &str) -> Option<u32> {
    windows_for_process(name).first().map(|w| w.pid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_matching_follows_the_process_selector_rule() {
        assert!(process_name_matches("notepad", "notepad"));
        assert!(process_name_matches("chrome", "chrom"));
        assert!(process_name_matches("msedge", "msedgewebview2")); // prefix rule, as upstream
        assert!(process_name_matches("code", "code - insiders"));
        assert!(!process_name_matches("notepad", "calc"));
        assert_eq!(clean_name("Notepad.EXE"), "notepad");
    }

    #[test]
    fn live_desktop_lookups_are_fast() {
        // the test runner itself has no window; the shell almost always does
        let t = Instant::now();
        let all = app_windows();
        let _ = windows_for_process("explorer");
        let _ = pid_for_process("definitely-not-running-xyz");
        assert!(t.elapsed().as_millis() < 2000, "took {:?}", t.elapsed());
        assert!(all.iter().all(|w| w.pid > 0));
        assert!(pid_for_process("definitely-not-running-xyz").is_none());
    }
}
