//! Shared helpers: app paths, file logging, hidden process execution, strings.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Mutex;

pub const APP_NAME: &str = "VelvetRope";
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;

static LOG_LOCK: Mutex<()> = Mutex::new(());

/// %LOCALAPPDATA%\VelvetRope (created on demand).
pub fn data_dir() -> PathBuf {
    let base = std::env::var("LOCALAPPDATA").map(PathBuf::from).unwrap_or_else(|_| std::env::temp_dir());
    let dir = base.join(APP_NAME);
    let _ = fs::create_dir_all(&dir);
    dir
}

pub fn logs_dir() -> PathBuf {
    let dir = data_dir().join("logs");
    let _ = fs::create_dir_all(&dir);
    dir
}

pub fn log_path() -> PathBuf {
    logs_dir().join("velvetrope.log")
}

fn local_time() -> windows_sys::Win32::Foundation::SYSTEMTIME {
    use windows_sys::Win32::System::SystemInformation::GetLocalTime;
    let mut st = unsafe { std::mem::zeroed() };
    unsafe { GetLocalTime(&mut st) };
    st
}

/// Local wall-clock "HH:MM:SS".
pub fn clock() -> String {
    let st = local_time();
    format!("{:02}:{:02}:{:02}", st.wHour, st.wMinute, st.wSecond)
}

pub fn timestamp() -> String {
    let st = local_time();
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond)
}

/// Append a line to the log file (rotates at 1 MB, keeps one old file).
pub fn log_file(line: &str) {
    let _g = LOG_LOCK.lock();
    let path = log_path();
    if fs::metadata(&path).map(|m| m.len() > 1_000_000).unwrap_or(false) {
        let _ = fs::rename(&path, logs_dir().join("velvetrope.old.log"));
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&path) {
        let _ = writeln!(f, "[{}] {}", timestamp(), line);
    }
}

pub struct CmdOutput {
    pub ok: bool,
    pub stdout: String,
    pub stderr: String,
}

/// Run a program hidden and wait for it.
pub fn run_hidden(program: &str, args: &[&str]) -> CmdOutput {
    match Command::new(program).args(args).creation_flags(CREATE_NO_WINDOW).output() {
        Ok(o) => CmdOutput {
            ok: o.status.success(),
            stdout: String::from_utf8_lossy(&o.stdout).trim().to_string(),
            stderr: String::from_utf8_lossy(&o.stderr).trim().to_string(),
        },
        Err(e) => CmdOutput { ok: false, stdout: String::new(), stderr: e.to_string() },
    }
}

pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn from_wide(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

pub fn exe_path() -> PathBuf {
    std::env::current_exe().unwrap_or_default()
}

/// Case-insensitive key for a Windows path (forward slashes and trailing dots ignored).
pub fn path_key(p: &str) -> String {
    p.trim().trim_matches('"').replace('/', "\\").to_lowercase()
}

pub fn is_admin() -> bool {
    unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 }
}

pub fn open_external(target: &str) {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    let op = wide("open");
    let t = wide(target);
    unsafe {
        ShellExecuteW(std::ptr::null_mut(), op.as_ptr(), t.as_ptr(), std::ptr::null(), std::ptr::null(), SW_SHOWNORMAL);
    }
}

/// Escape text for inclusion in XML element content / attribute values.
pub fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&apos;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_keys_are_case_and_slash_insensitive() {
        assert_eq!(path_key("C:/Games/COD.exe"), path_key(r"c:\games\cod.EXE"));
        assert_eq!(path_key("  \"C:\\A\\b.exe\" "), r"c:\a\b.exe");
    }

    #[test]
    fn wide_roundtrip() {
        assert_eq!(from_wide(&wide("Hällo")), "Hällo");
    }

    #[test]
    fn xml_escaping() {
        assert_eq!(xml_escape(r#"a&b<"c">'"#), "a&amp;b&lt;&quot;c&quot;&gt;&apos;");
    }
}
