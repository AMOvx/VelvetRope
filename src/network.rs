use serde::Serialize;
use std::collections::HashSet;
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Command;
use winreg::enums::*;
use winreg::RegKey;

const CREATE_NO_WINDOW: u32 = 0x08000000;
const RULE_PREFIX: &str = "BladeTurboControl_";

#[derive(Debug, Clone, Serialize)]
pub struct RunningAppInfo {
    pub name: String,
    pub exe_path: String,
}

pub struct NetworkController;

impl NetworkController {
    pub fn new() -> Self {
        Self
    }

    pub fn is_lockdown_active(&self) -> bool {
        let (_, out) = Self::run("netsh", &["advfirewall", "show", "allprofiles"]);
        out.to_lowercase().contains("blockinbound,blockoutbound")
    }

    pub fn get_running_apps(&self) -> Vec<RunningAppInfo> {
        let (_, out) = Self::run(
            "powershell.exe",
            &[
                "-NoProfile",
                "-Command",
                "$win=$env:SystemRoot; Get-Process | Where-Object { $_.Path -and -not $_.Path.StartsWith($win,'OrdinalIgnoreCase') } | Select-Object -Unique ProcessName, Path | Sort-Object ProcessName | ForEach-Object { \"$($_.ProcessName)|$($_.Path)\" }",
            ],
        );

        let mut seen = HashSet::new();
        let mut apps = Vec::new();
        for line in out.lines() {
            if let Some((name, path)) = line.split_once('|') {
                let p = path.trim();
                if !p.is_empty() && Path::new(p).exists() && seen.insert(p.to_lowercase()) {
                    apps.push(RunningAppInfo {
                        name: name.trim().to_string(),
                        exe_path: p.to_string(),
                    });
                }
            }
        }
        apps
    }

    pub fn enable_game_only_internet(&self, allowed_paths: &[String], allow_dns_dhcp: bool) -> Vec<String> {
        let mut log = Vec::new();
        let mut valid: Vec<String> = Vec::new();
        let mut seen = HashSet::new();
        for p in allowed_paths {
            let trimmed = p.trim();
            if !trimmed.is_empty() && Path::new(trimmed).exists() && seen.insert(trimmed.to_lowercase()) {
                valid.push(trimmed.to_string());
            }
        }
        if valid.is_empty() {
            log.push("ERROR: Add at least 1 valid program/game (.exe) before locking the internet!".into());
            return log;
        }

        let (code, _) = Self::run("netsh", &["advfirewall", "set", "allprofiles", "state", "on"]);
        if code != 0 {
            log.push("ERROR: Could not verify Windows Defender Firewall state. Aborting for safety.".into());
            return log;
        }

        Self::remove_all_tool_rules();

        if allow_dns_dhcp {
            Self::run("netsh", &["advfirewall", "firewall", "add", "rule", &format!("name={}Allow_DNS_UDP", RULE_PREFIX), "dir=out", "action=allow", "protocol=UDP", "remoteport=53", "enable=yes"]);
            Self::run("netsh", &["advfirewall", "firewall", "add", "rule", &format!("name={}Allow_DNS_TCP", RULE_PREFIX), "dir=out", "action=allow", "protocol=TCP", "remoteport=53", "enable=yes"]);
            Self::run("netsh", &["advfirewall", "firewall", "add", "rule", &format!("name={}Allow_DHCP", RULE_PREFIX), "dir=out", "action=allow", "protocol=UDP", "remoteport=67-68", "enable=yes"]);
            Self::run("netsh", &["advfirewall", "firewall", "add", "rule", &format!("name={}Allow_ICMP", RULE_PREFIX), "dir=out", "action=allow", "protocol=icmpv4", "enable=yes"]);
            log.push("Firewall: Essential DNS (53), DHCP (67-68) & ICMP Ping allowed.".into());
        }

        let mut added = 0usize;
        for (i, exe) in valid.iter().enumerate() {
            let stem = Path::new(exe)
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("App");
            let safe: String = stem.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-').collect();
            let safe = if safe.is_empty() { "App".to_string() } else { safe };

            let (c1, _) = Self::run("netsh", &[
                "advfirewall", "firewall", "add", "rule",
                &format!("name={}Allow_{}_{}_Out", RULE_PREFIX, i + 1, safe),
                "dir=out", "action=allow", &format!("program={}", exe), "enable=yes",
            ]);
            let (c2, _) = Self::run("netsh", &[
                "advfirewall", "firewall", "add", "rule",
                &format!("name={}Allow_{}_{}_In", RULE_PREFIX, i + 1, safe),
                "dir=in", "action=allow", &format!("program={}", exe), "enable=yes",
            ]);
            if c1 == 0 && c2 == 0 {
                added += 1;
                log.push(format!("Firewall ALLOWED: {}", Path::new(exe).file_name().and_then(|s| s.to_str()).unwrap_or(exe)));
            }
        }

        if added == 0 {
            Self::remove_all_tool_rules();
            log.push("ABORTED: No app rules succeeded; internet left NORMAL for safety.".into());
            return log;
        }

        let (lock_code, _) = Self::run("netsh", &["advfirewall", "set", "allprofiles", "firewallpolicy", "blockinbound,blockoutbound"]);
        if lock_code == 0 {
            log.push(format!("LOCKDOWN ACTIVE: All other laptop apps BLOCKED. Only {} chosen app(s) allowed.", added));
        } else {
            log.push(format!("ERROR: Firewall policy switch returned code {}.", lock_code));
        }
        log
    }

    pub fn apply_low_latency_tweaks(&self) -> Vec<String> {
        let mut log = Vec::new();
        Self::run("netsh", &["int", "tcp", "set", "global", "autotuninglevel=normal"]);
        Self::run("netsh", &["int", "tcp", "set", "global", "ecncapability=disabled"]);
        Self::run("netsh", &["int", "tcp", "set", "global", "timestamps=disabled"]);
        Self::run("ipconfig", &["/flushdns"]);
        log.push("TCP/IP Stack: ECN Disabled, Timestamps Disabled, AutoTuning Normal, DNS Flushed.".into());

        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        if let Ok((k, _)) = hklm.create_subkey(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile") {
            let _ = k.set_value("NetworkThrottlingIndex", &0xFFFFFFFFu32);
        }
        let n = Self::set_nagle_on_active_interfaces(true);
        log.push(format!("Low-Latency Registry: Nagle DISABLED (TCPNoDelay=1, TcpAckFrequency=1) on {} interface(s).", n));
        log
    }

    pub fn return_to_normal(&self) -> Vec<String> {
        let mut log = Vec::new();
        Self::run("netsh", &["advfirewall", "set", "allprofiles", "firewallpolicy", "blockinbound,allowoutbound"]);
        Self::remove_all_tool_rules();
        log.push("Firewall: Restored NORMAL internet (BlockInbound, AllowOutbound) & cleaned all BladeTurboControl rules.".into());

        Self::run("netsh", &["int", "tcp", "set", "global", "autotuninglevel=normal"]);
        Self::run("netsh", &["int", "tcp", "set", "global", "ecncapability=default"]);
        Self::run("ipconfig", &["/flushdns"]);

        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        if let Ok((k, _)) = hklm.create_subkey(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile") {
            let _ = k.set_value("NetworkThrottlingIndex", &10u32);
        }
        Self::set_nagle_on_active_interfaces(false);
        log.push("Network Tweaks: Restored default Windows TCP/IP, Nagle, and NetworkThrottlingIndex.".into());
        log
    }

    fn remove_all_tool_rules() {
        Self::run(
            "powershell.exe",
            &[
                "-NoProfile",
                "-Command",
                &format!("Get-NetFirewallRule -DisplayName '{}*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue", RULE_PREFIX),
            ],
        );
    }

    fn set_nagle_on_active_interfaces(disable_nagle: bool) -> u32 {
        let mut count = 0;
        let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
        if let Ok(ifaces) = hklm.open_subkey_with_flags(r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces", KEY_READ | KEY_WRITE) {
            for name in ifaces.enum_keys().flatten() {
                if let Ok(sub) = ifaces.open_subkey_with_flags(&name, KEY_READ | KEY_WRITE) {
                    let dhcp_ip: String = sub.get_value("DhcpIPAddress").unwrap_or_default();
                    let static_ips: Vec<String> = sub.get_value("IPAddress").unwrap_or_default();
                    let has_ip = (!dhcp_ip.is_empty() && dhcp_ip != "0.0.0.0")
                        || static_ips.iter().any(|ip| !ip.is_empty() && ip != "0.0.0.0");
                    if !has_ip {
                        continue;
                    }
                    if disable_nagle {
                        let _ = sub.set_value("TCPNoDelay", &1u32);
                        let _ = sub.set_value("TcpAckFrequency", &1u32);
                    } else {
                        let _ = sub.delete_value("TCPNoDelay");
                        let _ = sub.delete_value("TcpAckFrequency");
                    }
                    count += 1;
                }
            }
        }
        count
    }

    fn run(cmd: &str, args: &[&str]) -> (i32, String) {
        match Command::new(cmd).args(args).creation_flags(CREATE_NO_WINDOW).output() {
            Ok(o) => (
                o.status.code().unwrap_or(-1),
                String::from_utf8_lossy(&o.stdout).to_string(),
            ),
            Err(_) => (-1, String::new()),
        }
    }
}
