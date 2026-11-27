#![windows_subsystem = "windows"]
//! VelvetRope installer / uninstaller (one self-contained exe).
//!
//!   VelvetRope_Setup.exe               install or update
//!   VelvetRope_Setup.exe /uninstall    remove (Apps & Features calls this)
//!   add /quiet to either for a silent run

use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use winreg::enums::*;
use winreg::RegKey;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const APP_EXE: &[u8] = include_bytes!("../../target/release/VelvetRope.exe");
const WV2_DLL: &[u8] = include_bytes!("../../dist/WebView2Loader.dll");

const APP_NAME: &str = "VelvetRope";
const VERSION: &str = env!("CARGO_PKG_VERSION");
const EXE_NAME: &str = "VelvetRope.exe";
const UNINSTALLER: &str = "Uninstall VelvetRope.exe";
const TASK_NAME: &str = "VelvetRope";
const UNINSTALL_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\VelvetRope";
const WEBVIEW2_KEYS: [&str; 2] = [
    r"SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
    r"SOFTWARE\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}",
];
const SHORTCUT_MAIN: &str = "VelvetRope.lnk";
const SHORTCUT_RESTORE: &str = "VelvetRope - Restore internet.lnk";

// The previous name of this project (v2, "Internet Controller").
const OLD_DIR: &str = r"C:\Program Files\AMOx\Internet Controller";
const OLD_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\AMOx_InternetController";
const OLD_EXE: &str = "InternetController.exe";

fn quiet() -> bool {
    std::env::args().any(|a| a.eq_ignore_ascii_case("/quiet") || a.eq_ignore_ascii_case("/s"))
}

fn install_dir() -> PathBuf {
    PathBuf::from(std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into())).join(APP_NAME)
}

fn hidden(program: &str, args: &[&str]) -> bool {
    Command::new(program).args(args).creation_flags(CREATE_NO_WINDOW).output().map(|o| o.status.success()).unwrap_or(false)
}

fn ask(title: &str, text: &str) -> bool {
    if quiet() {
        return true;
    }
    rfd::MessageDialog::new().set_title(title).set_description(text).set_buttons(rfd::MessageButtons::YesNo).show()
        == rfd::MessageDialogResult::Yes
}

fn info(title: &str, text: &str, error: bool) {
    if quiet() {
        return;
    }
    rfd::MessageDialog::new()
        .set_title(title)
        .set_description(text)
        .set_level(if error { rfd::MessageLevel::Error } else { rfd::MessageLevel::Info })
        .show();
}

fn main() {
    if std::env::args().any(|a| a.eq_ignore_ascii_case("/uninstall")) {
        uninstall();
        return;
    }

    let upgrading = install_dir().join(EXE_NAME).exists();
    let intro = format!(
        "VelvetRope {VERSION} will be installed to:\n{}\n\n\
         • Start menu shortcuts, including \"Restore internet\" for emergencies\n\
         • A desktop shortcut\n\
         • Listed in Apps & Features with an uninstaller\n\n\
         Nothing changes on your network until you turn blocking on.\n\nContinue?",
        install_dir().display()
    );
    if !ask(if upgrading { "Update VelvetRope" } else { "Install VelvetRope" }, &intro) {
        return;
    }

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let has_webview = WEBVIEW2_KEYS.iter().any(|k| hklm.open_subkey(k).is_ok() || hkcu.open_subkey(k).is_ok());
    if !has_webview {
        if ask(
            "Microsoft WebView2 is required",
            "VelvetRope's window uses the Microsoft Edge WebView2 Runtime, which is not installed on this PC.\n\n\
             Open Microsoft's download page now? Install the \"Evergreen Bootstrapper\", then run this setup again.",
        ) {
            let _ = Command::new("explorer.exe").arg("https://developer.microsoft.com/microsoft-edge/webview2/").spawn();
        }
        return;
    }

    // Stop running copies. Killing VelvetRope closes its filter session, which
    // restores normal internet, so files can be replaced safely.
    let installed = install_dir().join(EXE_NAME);
    if installed.exists() {
        let _ = Command::new(&installed).args(["--restore", "--quiet"]).creation_flags(CREATE_NO_WINDOW).status();
    }
    hidden("taskkill.exe", &["/F", "/IM", EXE_NAME]);
    hidden("taskkill.exe", &["/F", "/IM", OLD_EXE]);
    std::thread::sleep(std::time::Duration::from_millis(700));

    if let Err(e) = install() {
        info("VelvetRope setup", &format!("Installation failed:\n{e}"), true);
        return;
    }
    let migrated = remove_old_version();
    // Undo the old version's firewall changes if they are still in place.
    let _ = Command::new(install_dir().join(EXE_NAME)).args(["--restore", "--quiet"]).creation_flags(CREATE_NO_WINDOW).status();

    let mut done = format!("VelvetRope {VERSION} is installed.");
    if migrated {
        done.push_str("\n\nThe old \"Internet Controller\" app was removed and its firewall changes were undone. VelvetRope replaces it.");
    }
    if quiet() {
        return;
    }
    done.push_str("\n\nStart VelvetRope now?");
    if ask("VelvetRope installed", &done) {
        let _ = Command::new(install_dir().join(EXE_NAME)).current_dir(install_dir()).spawn();
    }
}

fn install() -> Result<(), String> {
    let dir = install_dir();
    fs::create_dir_all(&dir).map_err(|e| format!("Could not create {}: {e}", dir.display()))?;
    let exe = dir.join(EXE_NAME);
    fs::write(&exe, APP_EXE).map_err(|e| format!("Could not write {EXE_NAME}: {e}"))?;
    fs::write(dir.join("WebView2Loader.dll"), WV2_DLL).map_err(|e| format!("WebView2Loader.dll: {e}"))?;
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    let uninst = dir.join(UNINSTALLER);
    if me != uninst {
        fs::copy(&me, &uninst).map_err(|e| format!("uninstaller: {e}"))?;
    }

    shortcuts(&exe, &dir, true);

    // If "Start with Windows" was on, re-point the task at this exe (same XML, new path).
    if hidden("schtasks.exe", &["/Query", "/TN", TASK_NAME]) {
        let _ = Command::new(&exe).arg("--refresh-autostart").creation_flags(CREATE_NO_WINDOW).status();
    }

    let (key, _) = RegKey::predef(HKEY_LOCAL_MACHINE).create_subkey(UNINSTALL_KEY).map_err(|e| format!("Registry: {e}"))?;
    let size_kb = ((APP_EXE.len() * 2 + WV2_DLL.len()) / 1024) as u32;
    let _ = key.set_value("DisplayName", &APP_NAME);
    let _ = key.set_value("DisplayVersion", &VERSION);
    let _ = key.set_value("Publisher", &"AMOx");
    let _ = key.set_value("InstallLocation", &dir.to_string_lossy().to_string());
    let _ = key.set_value("DisplayIcon", &format!("{},0", exe.display()));
    let _ = key.set_value("UninstallString", &format!("\"{}\" /uninstall", uninst.display()));
    let _ = key.set_value("QuietUninstallString", &format!("\"{}\" /uninstall /quiet", uninst.display()));
    let _ = key.set_value("URLInfoAbout", &"https://github.com/AMOvx/VelvetRope");
    let _ = key.set_value("EstimatedSize", &size_kb);
    let _ = key.set_value("NoModify", &1u32);
    let _ = key.set_value("NoRepair", &1u32);
    Ok(())
}

fn ps(script: &str) {
    hidden("powershell.exe", &["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script]);
}

fn shortcuts(exe: &Path, dir: &Path, create: bool) {
    let folders = "@([Environment]::GetFolderPath('CommonDesktopDirectory'), [Environment]::GetFolderPath('CommonPrograms'))";
    if create {
        let exe_s = exe.display().to_string().replace('\'', "''");
        let dir_s = dir.display().to_string().replace('\'', "''");
        ps(&format!(
            "$ws=New-Object -ComObject WScript.Shell; \
             foreach($p in {folders}) {{ \
               $s=$ws.CreateShortcut((Join-Path $p '{SHORTCUT_MAIN}')); $s.TargetPath='{exe_s}'; $s.WorkingDirectory='{dir_s}'; \
               $s.IconLocation='{exe_s},0'; $s.Description='Only the apps on your list get internet'; $s.Save() }}; \
             $sm=[Environment]::GetFolderPath('CommonPrograms'); \
             $r=$ws.CreateShortcut((Join-Path $sm '{SHORTCUT_RESTORE}')); $r.TargetPath='{exe_s}'; $r.Arguments='--restore'; \
             $r.WorkingDirectory='{dir_s}'; $r.IconLocation='{exe_s},0'; $r.Description='Emergency: remove every VelvetRope rule and restore normal internet'; $r.Save()"
        ));
    } else {
        ps(&format!(
            "foreach($p in {folders}) {{ Remove-Item (Join-Path $p '{SHORTCUT_MAIN}'),(Join-Path $p '{SHORTCUT_RESTORE}') -Force -ErrorAction SilentlyContinue }}"
        ));
    }
}

/// Removes the v2 "Internet Controller" install. Returns true if one was found.
fn remove_old_version() -> bool {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let found = Path::new(OLD_DIR).exists() || hklm.open_subkey(OLD_KEY).is_ok();
    if !found {
        return false;
    }
    let _ = fs::remove_dir_all(OLD_DIR);
    let _ = fs::remove_dir(r"C:\Program Files\AMOx"); // only if now empty
    let _ = hklm.delete_subkey_all(OLD_KEY);
    ps("Remove-Item \"$env:PUBLIC\\Desktop\\Internet Controller.lnk\",\"$env:USERPROFILE\\Desktop\\Internet Controller.lnk\" -Force -ErrorAction SilentlyContinue; \
        Remove-Item \"$env:ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\AMOx\\Internet Controller\" -Recurse -Force -ErrorAction SilentlyContinue; \
        $d=\"$env:ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\AMOx\"; if ((Test-Path $d) -and -not (Get-ChildItem $d)) { Remove-Item $d -Force }");
    true
}

fn uninstall() {
    let dir = install_dir();
    if !ask("Uninstall VelvetRope", "Remove VelvetRope from this PC?\n\nNormal internet is restored for every program.") {
        return;
    }
    let exe = dir.join(EXE_NAME);
    // Close the app (its filters vanish with it) and sweep any leftovers.
    if exe.exists() {
        let _ = Command::new(&exe).args(["--restore", "--quiet"]).creation_flags(CREATE_NO_WINDOW).status();
    }
    hidden("taskkill.exe", &["/F", "/IM", EXE_NAME]);
    hidden("schtasks.exe", &["/Delete", "/F", "/TN", TASK_NAME]);
    shortcuts(&exe, &dir, false);
    let _ = RegKey::predef(HKEY_LOCAL_MACHINE).delete_subkey_all(UNINSTALL_KEY);
    std::thread::sleep(std::time::Duration::from_millis(400));
    for f in [EXE_NAME, "WebView2Loader.dll"] {
        let _ = fs::remove_file(dir.join(f));
    }
    // The uninstaller cannot delete itself while running: remove the folder after we exit.
    let cmd = format!("ping 127.0.0.1 -n 3 >nul & rmdir /S /Q \"{}\"", dir.display());
    let _ = Command::new("cmd.exe").args(["/C", &cmd]).creation_flags(CREATE_NO_WINDOW).spawn();

    let data = std::env::var("LOCALAPPDATA").map(|l| PathBuf::from(l).join(APP_NAME)).unwrap_or_default();
    if data.exists() && !quiet() && ask("Remove your settings too?", &format!("Delete your VelvetRope list, settings and log?\n\n{}", data.display())) {
        let _ = fs::remove_dir_all(&data);
    }
    info("VelvetRope removed", "VelvetRope was uninstalled and normal internet is in place.", false);
}
