//! Windows integration: start-with-Windows task, running programs, exe
//! descriptions and cleanup of the old "Internet Controller" firewall changes.

use crate::util::{self, from_wide, path_key, run_hidden, wide, xml_escape};
use serde::Serialize;
use std::collections::HashSet;
use std::path::Path;

pub const TASK_NAME: &str = "VelvetRope";

// ------------------------------------------------------------- autostart --

/// Task Scheduler XML for a logon task that runs elevated without a UAC
/// prompt, works on battery, and never gets killed for running "too long".
pub fn task_xml(exe: &str, user: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>AMOx</Author>
    <Description>Starts VelvetRope in the tray when you sign in.</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{user}</UserId>
      <Delay>PT5S</Delay>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{user}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>false</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>"{exe}"</Command>
      <Arguments>--autostart</Arguments>
    </Exec>
  </Actions>
</Task>
"#,
        exe = xml_escape(exe),
        user = xml_escape(user),
    )
}

fn current_user() -> String {
    let user = std::env::var("USERNAME").unwrap_or_default();
    match std::env::var("USERDOMAIN") {
        Ok(d) if !d.is_empty() => format!("{d}\\{user}"),
        _ => user,
    }
}

pub fn autostart_enabled() -> bool {
    run_hidden("schtasks.exe", &["/Query", "/TN", TASK_NAME]).ok
}

pub fn set_autostart(on: bool) -> Result<(), String> {
    if !on {
        if autostart_enabled() {
            let r = run_hidden("schtasks.exe", &["/Delete", "/F", "/TN", TASK_NAME]);
            if !r.ok {
                return Err(format!("Could not remove the startup task: {}", r.stderr));
            }
        }
        return Ok(());
    }
    let xml = task_xml(&util::exe_path().to_string_lossy(), &current_user());
    let file = std::env::temp_dir().join(format!("velvetrope-task-{}.xml", std::process::id()));
    // schtasks expects UTF-16 LE with a BOM for XML declared as UTF-16.
    let mut bytes = vec![0xFF, 0xFE];
    bytes.extend(xml.encode_utf16().flat_map(|c| c.to_le_bytes()));
    std::fs::write(&file, bytes).map_err(|e| e.to_string())?;
    let r = run_hidden("schtasks.exe", &["/Create", "/F", "/TN", TASK_NAME, "/XML", &file.to_string_lossy()]);
    let _ = std::fs::remove_file(&file);
    if r.ok {
        Ok(())
    } else {
        Err(format!("Could not create the startup task: {} {}", r.stdout, r.stderr).trim().to_string())
    }
}

// --------------------------------------------------------- file metadata --

/// The FileDescription from an exe's version resource, if any.
pub fn file_description(path: &str) -> Option<String> {
    use windows_sys::Win32::Storage::FileSystem::{GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW};
    let w = wide(path);
    unsafe {
        let size = GetFileVersionInfoSizeW(w.as_ptr(), std::ptr::null_mut());
        if size == 0 {
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        if GetFileVersionInfoW(w.as_ptr(), 0, size, buf.as_mut_ptr() as _) == 0 {
            return None;
        }
        // Find the first language/codepage pair.
        let mut ptr: *mut core::ffi::c_void = std::ptr::null_mut();
        let mut len = 0u32;
        let q = wide("\\VarFileInfo\\Translation");
        let mut pairs = vec![(0x0409u16, 0x04B0u16), (0x0409, 0x04E4), (0x0000, 0x04B0)];
        if VerQueryValueW(buf.as_ptr() as _, q.as_ptr(), &mut ptr, &mut len) != 0 && len >= 4 {
            let t = std::slice::from_raw_parts(ptr as *const u16, 2);
            pairs.insert(0, (t[0], t[1]));
        }
        for (lang, cp) in pairs {
            let q = wide(&format!("\\StringFileInfo\\{lang:04x}{cp:04x}\\FileDescription"));
            if VerQueryValueW(buf.as_ptr() as _, q.as_ptr(), &mut ptr, &mut len) != 0 && len > 1 {
                let s = from_wide(std::slice::from_raw_parts(ptr as *const u16, len as usize)).trim().to_string();
                if !s.is_empty() {
                    return Some(s);
                }
            }
        }
    }
    None
}

/// A friendly display name: file description, else the file name without ".exe".
pub fn display_name(path: &str) -> String {
    let stem = Path::new(path).file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| path.to_string());
    match file_description(path) {
        Some(d) if d.len() <= 60 && !d.eq_ignore_ascii_case("application") => d,
        _ => stem,
    }
}

// --------------------------------------------------------- running apps --

#[derive(Debug, Clone, Serialize)]
pub struct RunningApp {
    pub name: String,
    pub path: String,
    pub file: String,
    pub count: u32,
}

/// Programs running right now (one entry per executable, Windows' own
/// components and VelvetRope itself left out), sorted by name.
pub fn running_apps() -> Vec<RunningApp> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
    use windows_sys::Win32::System::Threading::{OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION};

    let win = std::env::var("SystemRoot").map(|s| path_key(&s) + "\\").unwrap_or_else(|_| "c:\\windows\\".into());
    let me = path_key(&util::exe_path().to_string_lossy());
    let mut by_path: Vec<RunningApp> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return by_path;
        }
        let mut pe: PROCESSENTRY32W = std::mem::zeroed();
        pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = Process32FirstW(snap, &mut pe) != 0;
        while ok {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pe.th32ProcessID);
            if !h.is_null() {
                let mut buf = [0u16; 1024];
                let mut n = buf.len() as u32;
                if QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut n) != 0 {
                    let path = String::from_utf16_lossy(&buf[..n as usize]);
                    let key = path_key(&path);
                    if !key.starts_with(&win) && key != me && !key.ends_with("\\msedgewebview2.exe") {
                        if seen.insert(key.clone()) {
                            let file = Path::new(&path).file_name().map(|f| f.to_string_lossy().to_string()).unwrap_or_default();
                            by_path.push(RunningApp { name: String::new(), path, file, count: 1 });
                        } else if let Some(a) = by_path.iter_mut().find(|a| path_key(&a.path) == key) {
                            a.count += 1;
                        }
                    }
                }
                CloseHandle(h);
            }
            ok = Process32NextW(snap, &mut pe) != 0;
        }
        CloseHandle(snap);
    }
    for a in &mut by_path {
        a.name = display_name(&a.path);
    }
    by_path.sort_by_key(|a| a.name.to_lowercase());
    by_path
}

/// Full image path of a process, if it can be opened.
pub fn process_path(pid: u32) -> Option<String> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION};
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let mut buf = [0u16; 1024];
        let mut n = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut n) != 0;
        CloseHandle(h);
        ok.then(|| String::from_utf16_lossy(&buf[..n as usize]))
    }
}

/// Paths of every running executable (cheap: no version info), de-duplicated.
pub fn running_exe_paths() -> Vec<String> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
    let mut out: Vec<String> = Vec::new();
    let mut seen = HashSet::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return out;
        }
        let mut pe: PROCESSENTRY32W = std::mem::zeroed();
        pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = Process32FirstW(snap, &mut pe) != 0;
        while ok {
            if let Some(p) = process_path(pe.th32ProcessID) {
                if seen.insert(path_key(&p)) {
                    out.push(p);
                }
            }
            ok = Process32NextW(snap, &mut pe) != 0;
        }
        CloseHandle(snap);
    }
    out
}

/// Terminate every other running VelvetRope.exe (used by the emergency restore).
pub fn kill_other_instances() -> usize {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::*;
    use windows_sys::Win32::System::Threading::{GetCurrentProcessId, OpenProcess, TerminateProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE};
    let mut killed = 0;
    unsafe {
        let me = GetCurrentProcessId();
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return 0;
        }
        let mut pe: PROCESSENTRY32W = std::mem::zeroed();
        pe.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = Process32FirstW(snap, &mut pe) != 0;
        while ok {
            let name = from_wide(&pe.szExeFile);
            if pe.th32ProcessID != me && name.eq_ignore_ascii_case("VelvetRope.exe") {
                let h = OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, 0, pe.th32ProcessID);
                if !h.is_null() {
                    if TerminateProcess(h, 1) != 0 {
                        WaitForSingleObject(h, 5000);
                        killed += 1;
                    }
                    CloseHandle(h);
                }
            }
            ok = Process32NextW(snap, &mut pe) != 0;
        }
        CloseHandle(snap);
    }
    killed
}

// ------------------------------------------------- legacy (v2) cleanup --

/// v2 ("Internet Controller") switched the whole Windows Firewall to
/// "block outbound" and added rules named `BladeTurboControl_*`. If it was
/// left on, undo exactly that. Returns a description when something changed.
pub fn cleanup_legacy_firewall() -> Option<String> {
    let probe = run_hidden(
        "powershell.exe",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "@(Get-NetFirewallRule -DisplayName 'BladeTurboControl_*' -ErrorAction SilentlyContinue).Count; \
             (Get-NetFirewallProfile | Where-Object { $_.DefaultOutboundAction -eq 'Block' }).Count",
        ],
    );
    let mut lines = probe.stdout.lines().map(|l| l.trim().parse::<u32>().unwrap_or(0));
    let rules = lines.next().unwrap_or(0);
    let blocked_profiles = lines.next().unwrap_or(0);
    if rules == 0 {
        // No sign of v2: never touch a firewall policy someone else chose.
        return None;
    }
    let mut done = Vec::new();
    if blocked_profiles > 0 {
        run_hidden("netsh.exe", &["advfirewall", "set", "allprofiles", "firewallpolicy", "blockinbound,allowoutbound"]);
        done.push("Windows Firewall outbound policy reset to Allow");
    }
    run_hidden(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", "Get-NetFirewallRule -DisplayName 'BladeTurboControl_*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule"],
    );
    done.push("old Internet Controller firewall rules removed");
    Some(done.join("; "))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn task_xml_is_elevated_battery_safe_and_escaped() {
        let x = task_xml(r"C:\Program Files\A&B\VelvetRope.exe", r"PC\Sam");
        assert!(x.contains("<RunLevel>HighestAvailable</RunLevel>"));
        assert!(x.contains("<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>"));
        assert!(x.contains("<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>"));
        assert!(x.contains("<ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"));
        assert!(x.contains(r#"<Command>"C:\Program Files\A&amp;B\VelvetRope.exe"</Command>"#));
        assert!(x.contains(r"<UserId>PC\Sam</UserId>"));
        assert!(x.contains("<Arguments>--autostart</Arguments>"));
    }

    #[test]
    fn describes_system_binaries() {
        let np = format!("{}\\System32\\notepad.exe", std::env::var("SystemRoot").unwrap());
        let d = file_description(&np);
        assert!(d.is_some(), "notepad has a version resource");
        assert_eq!(display_name("C:\\nope\\My Game.exe"), "My Game");
    }

    #[test]
    fn running_apps_excludes_windows() {
        let win = path_key(&std::env::var("SystemRoot").unwrap());
        for a in running_apps() {
            assert!(!path_key(&a.path).starts_with(&(win.clone() + "\\")), "{}", a.path);
            assert!(!a.name.is_empty());
        }
    }
}
