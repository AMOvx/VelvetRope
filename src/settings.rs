//! Persistent user settings (%LOCALAPPDATA%\VelvetRope\settings.json).

use crate::util;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CloseAction {
    /// Ask the first time the window is closed.
    Ask,
    Tray,
    Quit,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct AllowedApp {
    pub path: String,
    /// Friendly name (file description, or the file name).
    pub name: String,
    pub enabled: bool,
    /// Also allow every other .exe inside this program's folder (launchers,
    /// crash reporters, helper processes shipped with the game).
    pub include_folder: bool,
}

impl Default for AllowedApp {
    fn default() -> Self {
        Self { path: String::new(), name: String::new(), enabled: true, include_folder: false }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub apps: Vec<AllowedApp>,
    /// Let every app reach devices on the local network (printers, NAS, casting).
    pub allow_lan: bool,
    /// Let Windows' DNS client and DHCP keep working so allowed apps can resolve names.
    pub allow_dns: bool,
    /// Keep VPNs, ping boosters and local proxies working while blocking
    /// (they carry the allowed apps' traffic).
    pub keep_tunnels: bool,
    /// Re-enable blocking after a restart if it was on when the PC shut down.
    pub resume_after_restart: bool,
    /// Blocking was on the last time we checked (used by `resume_after_restart`).
    pub was_active: bool,
    pub close_action: CloseAction,
    pub start_with_windows: bool,
    pub start_minimized: bool,
    pub first_run_done: bool,
    pub theme: String,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            apps: Vec::new(),
            allow_lan: true,
            allow_dns: true,
            keep_tunnels: true,
            resume_after_restart: false,
            was_active: false,
            close_action: CloseAction::Ask,
            start_with_windows: false,
            start_minimized: true,
            first_run_done: false,
            theme: "system".into(),
        }
    }
}

impl Settings {
    pub fn path() -> std::path::PathBuf {
        util::data_dir().join("settings.json")
    }

    pub fn load() -> Self {
        Self::load_from(&Self::path())
    }

    pub fn load_from(path: &Path) -> Self {
        fs::read_to_string(path).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_default()
    }

    pub fn save(&self) {
        self.save_to(&Self::path());
    }

    pub fn save_to(&self, path: &Path) {
        if let Ok(json) = serde_json::to_string_pretty(self) {
            let tmp = path.with_extension("json.tmp");
            if fs::write(&tmp, json).is_ok() {
                let _ = fs::rename(&tmp, path);
            }
        }
    }

    /// Add a program; returns false if it is already on the list.
    pub fn add_app(&mut self, path: &str, name: String) -> bool {
        let key = util::path_key(path);
        if key.is_empty() || self.apps.iter().any(|a| util::path_key(&a.path) == key) {
            return false;
        }
        self.apps.push(AllowedApp { path: path.trim().trim_matches('"').to_string(), name, ..Default::default() });
        true
    }

    pub fn find_app_mut(&mut self, path: &str) -> Option<&mut AllowedApp> {
        let key = util::path_key(path);
        self.apps.iter_mut().find(|a| util::path_key(&a.path) == key)
    }

    pub fn remove_app(&mut self, path: &str) -> bool {
        let key = util::path_key(path);
        let before = self.apps.len();
        self.apps.retain(|a| util::path_key(&a.path) != key);
        before != self.apps.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_safe() {
        let s = Settings::default();
        assert!(s.apps.is_empty());
        assert!(s.allow_dns && s.allow_lan && s.keep_tunnels);
        assert!(!s.resume_after_restart, "blocking must not survive a reboot unless the user opts in");
        assert_eq!(s.close_action, CloseAction::Ask);
    }

    #[test]
    fn add_dedupes_case_insensitively() {
        let mut s = Settings::default();
        assert!(s.add_app(r"C:\Games\Game.exe", "Game".into()));
        assert!(!s.add_app(r"c:/games/GAME.EXE", "Game".into()));
        assert!(s.add_app(r"C:\Games\Launcher.exe", "Launcher".into()));
        assert_eq!(s.apps.len(), 2);
        assert!(s.remove_app(r"C:\GAMES\game.exe"));
        assert_eq!(s.apps.len(), 1);
        s.find_app_mut(r"c:\games\launcher.exe").unwrap().enabled = false;
        assert!(!s.apps[0].enabled);
    }

    #[test]
    fn roundtrip_and_tolerates_missing_fields() {
        let dir = std::env::temp_dir().join(format!("vr-settings-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("settings.json");
        let mut s = Settings::default();
        s.add_app(r"C:\x\y.exe", "Y".into());
        s.resume_after_restart = true;
        s.save_to(&p);
        let back = Settings::load_from(&p);
        assert_eq!(back.apps, s.apps);
        assert!(back.resume_after_restart);

        // Older or hand-edited files with missing keys still load with defaults.
        fs::write(&p, r#"{"apps":[{"path":"C:\\a.exe"}]}"#).unwrap();
        let partial = Settings::load_from(&p);
        assert_eq!(partial.apps.len(), 1);
        assert!(partial.apps[0].enabled);
        assert!(partial.allow_dns);

        // Corrupt files fall back to defaults instead of crashing.
        fs::write(&p, "{not json").unwrap();
        assert!(Settings::load_from(&p).apps.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }
}
