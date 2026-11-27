#![windows_subsystem = "windows"]

use std::fs;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Command;
use winreg::enums::*;
use winreg::RegKey;

const CREATE_NO_WINDOW: u32 = 0x08000000;

const APP_EXE: &[u8] = include_bytes!("../../dist/InternetController.exe");
const WV2_DLL: &[u8] = include_bytes!("../../dist/WebView2Loader.dll");
const APP_ICO: &[u8] = include_bytes!("../../assets/icon.ico");

const APP_NAME: &str = "Internet Controller";
const EXE_NAME: &str = "InternetController.exe";
const INSTALL_DIR: &str = r"C:\Program Files\AMOx\Internet Controller";
const UNINSTALL_KEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\AMOx_InternetController";

const EMERGENCY_BAT: &str = "@echo off\r\n\
title Internet Controller (AMOx) - Emergency Normal Internet Restore\r\n\
netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound\r\n\
powershell -NoProfile -ExecutionPolicy Bypass -Command \"Get-NetFirewallRule -DisplayName 'BladeTurboControl_*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue\"\r\n\
netsh int tcp set global autotuninglevel=normal\r\n\
netsh int tcp set global ecncapability=default\r\n\
ipconfig /flushdns\r\n\
echo DONE! Your laptop internet is 100%% back to NORMAL.\r\n\
pause\r\n";

fn main() {
    let confirm = rfd::MessageDialog::new()
        .set_title("Internet Controller v2.0 Setup — by AMOx")
        .set_description(
            "Welcome to Internet Controller v2.0 Setup (Author: AMOx)\n\n\
            This installer will:\n\
            • Install Internet Controller into C:\\Program Files\\AMOx\\Internet Controller\n\
            • Install emergency RESTORE_NORMAL_INTERNET.bat safety script\n\
            • Create Desktop & Start Menu shortcuts with custom Cyber-Blue logo\n\
            • Register Internet Controller in Windows Apps & Features (with Uninstaller)\n\
            • Configure Zero-Resource System Tray mode\n\n\
            Click OK to install now.",
        )
        .set_buttons(rfd::MessageButtons::OkCancel)
        .show();

    if confirm != rfd::MessageDialogResult::Ok {
        return;
    }

    let _ = Command::new("taskkill.exe")
        .args(["/F", "/IM", EXE_NAME])
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    if let Err(e) = install_all() {
        rfd::MessageDialog::new()
            .set_title("Internet Controller Setup — Error")
            .set_level(rfd::MessageLevel::Error)
            .set_description(&format!("Installation failed:\n{}", e))
            .show();
        return;
    }

    let launch = rfd::MessageDialog::new()
        .set_title("Internet Controller v2.0 Installed!")
        .set_description(
            "Internet Controller (by AMOx) has been installed cleanly!\n\n\
            Desktop & Start Menu shortcuts have been created.\n\
            Remember: Close (X) minimizes to System Tray at 0% GPU/CPU.\n\n\
            Launch Internet Controller now?",
        )
        .set_buttons(rfd::MessageButtons::YesNo)
        .show();

    if launch == rfd::MessageDialogResult::Yes {
        let exe_path = Path::new(INSTALL_DIR).join(EXE_NAME);
        let _ = Command::new(&exe_path).current_dir(INSTALL_DIR).spawn();
    }
}

fn install_all() -> Result<(), String> {
    let dir = Path::new(INSTALL_DIR);
    fs::create_dir_all(dir).map_err(|e| format!("Could not create {}: {}", INSTALL_DIR, e))?;

    let exe_path = dir.join(EXE_NAME);
    let dll_path = dir.join("WebView2Loader.dll");
    let ico_path = dir.join("icon.ico");
    let bat_path = dir.join("RESTORE_NORMAL_INTERNET.bat");
    let uninst_path = dir.join("Uninstall.bat");

    fs::write(&exe_path, APP_EXE).map_err(|e| format!("Write exe failed: {}", e))?;
    fs::write(&dll_path, WV2_DLL).map_err(|e| format!("Write WebView2Loader.dll failed: {}", e))?;
    fs::write(&ico_path, APP_ICO).map_err(|e| format!("Write icon.ico failed: {}", e))?;
    fs::write(&bat_path, EMERGENCY_BAT).map_err(|e| format!("Write emergency bat failed: {}", e))?;

    let uninst_script = format!(
        "@echo off\r\n\
        title Uninstall {APP_NAME} (AMOx)\r\n\
        taskkill /F /IM {EXE_NAME} >nul 2>&1\r\n\
        netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound >nul 2>&1\r\n\
        powershell -NoProfile -ExecutionPolicy Bypass -Command \"Get-NetFirewallRule -DisplayName 'BladeTurboControl_*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue\" >nul 2>&1\r\n\
        del /F /Q \"%PUBLIC%\\Desktop\\{APP_NAME}.lnk\" >nul 2>&1\r\n\
        del /F /Q \"%USERPROFILE%\\Desktop\\{APP_NAME}.lnk\" >nul 2>&1\r\n\
        rmdir /S /Q \"%ProgramData%\\Microsoft\\Windows\\Start Menu\\Programs\\AMOx\\{APP_NAME}\" >nul 2>&1\r\n\
        reg delete \"HKLM\\{UNINSTALL_KEY}\" /f >nul 2>&1\r\n\
        start /b \"\" cmd /c \"ping 127.0.0.1 -n 2 >nul & rmdir /S /Q \\\"{INSTALL_DIR}\\\"\"\r\n\
        echo {APP_NAME} has been uninstalled and normal internet restored.\r\n"
    );
    fs::write(&uninst_path, uninst_script).map_err(|e| format!("Write uninstaller failed: {}", e))?;

    let ps_shortcuts = format!(
        "$ws = New-Object -ComObject WScript.Shell; \
        $d = [Environment]::GetFolderPath('CommonDesktopDirectory'); \
        $s1 = $ws.CreateShortcut(\"$d\\{APP_NAME}.lnk\"); \
        $s1.TargetPath = '{exe}'; $s1.WorkingDirectory = '{dir}'; $s1.IconLocation = '{ico}'; $s1.Description = '{APP_NAME} by AMOx'; $s1.Save(); \
        $sm = \"$env:ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\AMOx\\{APP_NAME}\"; \
        New-Item -ItemType Directory -Force -Path $sm | Out-Null; \
        $s2 = $ws.CreateShortcut(\"$sm\\{APP_NAME}.lnk\"); \
        $s2.TargetPath = '{exe}'; $s2.WorkingDirectory = '{dir}'; $s2.IconLocation = '{ico}'; $s2.Description = '{APP_NAME} by AMOx'; $s2.Save();",
        exe = exe_path.display(),
        dir = INSTALL_DIR,
        ico = ico_path.display()
    );
    let _ = Command::new("powershell.exe")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &ps_shortcuts])
        .creation_flags(CREATE_NO_WINDOW)
        .output();

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let (key, _) = hklm
        .create_subkey(UNINSTALL_KEY)
        .map_err(|e| format!("Registry error: {}", e))?;
    let _ = key.set_value("DisplayName", &APP_NAME);
    let _ = key.set_value("Publisher", &"AMOx");
    let _ = key.set_value("DisplayVersion", &"2.0.0");
    let _ = key.set_value("InstallLocation", &INSTALL_DIR);
    let _ = key.set_value("DisplayIcon", &ico_path.to_string_lossy().to_string());
    let _ = key.set_value("UninstallString", &format!("cmd.exe /c \"{}\"", uninst_path.display()));
    let _ = key.set_value("NoModify", &1u32);
    let _ = key.set_value("NoRepair", &1u32);

    Ok(())
}
