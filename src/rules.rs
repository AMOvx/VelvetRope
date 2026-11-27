//! Pure policy logic: which executables are allowed, and which address ranges
//! count as "local network". No Windows APIs here so it is fully unit-testable.

use crate::netinfo::NetSnapshot;
use crate::settings::Settings;
use crate::util::path_key;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

/// Limits for "include every .exe in this folder" so a mistaken pick such as
/// `C:\` cannot add thousands of programs.
pub const FOLDER_MAX_DEPTH: usize = 4;
pub const FOLDER_MAX_EXES: usize = 400;

/// What the filter engine needs to build a policy.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Policy {
    pub exes: Vec<PathBuf>,
    pub allow_lan: bool,
    pub allow_dns: bool,
    /// The real subnets and gateways of this PC's (non-tunnel) adapters, on
    /// top of the standard private ranges. Covers routers that use public
    /// ranges for their LAN.
    pub lan_v4: Vec<V4Net>,
    pub lan_v6: Vec<V6Net>,
    /// VPN server addresses the tunnel needs to reach.
    pub endpoints_v4: Vec<V4Net>,
    /// A tunnel adapter is up: let kernel-mode UDP (WireGuard, OpenVPN DCO,
    /// booster drivers) carry the tunnel.
    pub kernel_udp: bool,
}

#[derive(Debug, Default)]
pub struct PolicyReport {
    /// Enabled list entries whose file no longer exists.
    pub missing: Vec<String>,
    /// Extra helper executables picked up from "include folder".
    pub from_folders: usize,
    /// VPN / booster / proxy programs allowed automatically.
    pub auto_apps: Vec<String>,
    /// Names of tunnel adapters that are up.
    pub tunnels: Vec<String>,
}

fn push_exe(seen: &mut HashSet<String>, exes: &mut Vec<PathBuf>, p: PathBuf) -> bool {
    if seen.insert(path_key(&p.to_string_lossy())) {
        exes.push(p);
        true
    } else {
        false
    }
}

/// Build the policy from settings and the current network scan: enabled apps
/// that exist, folder expansions, and (if "keep VPNs working" is on) the
/// running VPN / booster / proxy clients, de-duplicated case-insensitively.
pub fn build_policy(s: &Settings, net: &NetSnapshot) -> (Policy, PolicyReport) {
    let mut seen = HashSet::new();
    let mut exes = Vec::new();
    let mut report = PolicyReport::default();
    for app in s.apps.iter().filter(|a| a.enabled) {
        let p = PathBuf::from(&app.path);
        if !p.is_file() {
            report.missing.push(app.path.clone());
            continue;
        }
        push_exe(&mut seen, &mut exes, p.clone());
        if app.include_folder {
            if let Some(dir) = p.parent() {
                for extra in exes_in_folder(dir) {
                    if push_exe(&mut seen, &mut exes, extra) {
                        report.from_folders += 1;
                    }
                }
            }
        }
    }

    let mut policy = Policy { allow_lan: s.allow_lan, allow_dns: s.allow_dns, ..Default::default() };
    report.tunnels = net.adapters.iter().filter(|a| a.tunnel).map(|a| a.name.clone()).collect();

    if s.keep_tunnels {
        let mut auto: Vec<&String> = net.tunnel_apps.iter().chain(net.proxy_apps.iter()).collect();
        auto.sort_by_key(|p| path_key(p));
        auto.dedup_by_key(|p| path_key(p));
        for app in auto {
            let p = PathBuf::from(app);
            if !p.is_file() {
                continue;
            }
            let mut added = push_exe(&mut seen, &mut exes, p.clone());
            // VPN suites keep their engines next to (or below) the main exe.
            if let Some(dir) = p.parent() {
                for extra in exes_in_folder(dir).into_iter().filter(|e| !is_installer(e)).take(60) {
                    added |= push_exe(&mut seen, &mut exes, extra);
                }
            }
            if added {
                report.auto_apps.push(app.clone());
            }
        }
        policy.endpoints_v4 = net.vpn_endpoints_v4.iter().map(|&ip| V4Net { addr: ip, prefix: 32 }).collect();
        policy.kernel_udp = net.tunnel_up();
    }

    if s.allow_lan {
        for a in net.adapters.iter().filter(|a| !a.tunnel) {
            for &(ip, prefix) in &a.v4 {
                // Ignore absurdly wide "subnets" so a bad adapter can't open the internet.
                if (8..=32).contains(&prefix) {
                    let net4 = V4Net { addr: ip & V4Net { addr: 0, prefix }.mask(), prefix };
                    if !policy.lan_v4.contains(&net4) {
                        policy.lan_v4.push(net4);
                    }
                }
            }
            for &gw in &a.gateways_v4 {
                let g = V4Net { addr: gw, prefix: 32 };
                if !policy.lan_v4.contains(&g) {
                    policy.lan_v4.push(g);
                }
            }
            for &(ip, prefix) in &a.v6 {
                if (48..=128).contains(&prefix) {
                    let n = V6Net { addr: mask_v6(ip, prefix), prefix };
                    if !policy.lan_v6.contains(&n) {
                        policy.lan_v6.push(n);
                    }
                }
            }
        }
    }
    policy.exes = exes;
    (policy, report)
}

/// Uninstallers and redistributable installers never need the internet to run a tunnel.
fn is_installer(p: &Path) -> bool {
    let stem = p.file_stem().map(|s| s.to_string_lossy().to_lowercase()).unwrap_or_default();
    stem.starts_with("unins") || stem.starts_with("vc_redist") || stem.starts_with("vcredist") || stem.starts_with("tap-windows")
}

pub fn mask_v6(mut ip: [u8; 16], prefix: u8) -> [u8; 16] {
    for (i, b) in ip.iter_mut().enumerate() {
        let bits = (prefix as i32 - (i as i32) * 8).clamp(0, 8) as u32;
        *b &= if bits == 0 { 0 } else { 0xFFu8 << (8 - bits) };
    }
    ip
}

/// All .exe files under `dir` (bounded depth and count), sorted for stable output.
pub fn exes_in_folder(dir: &Path) -> Vec<PathBuf> {
    // Refuse drive roots and Windows/Program Files roots: far too broad.
    if is_too_broad(dir) {
        return Vec::new();
    }
    let mut out = Vec::new();
    walk(dir, 0, &mut out);
    out.sort();
    out.truncate(FOLDER_MAX_EXES);
    out
}

fn walk(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if depth > FOLDER_MAX_DEPTH || out.len() >= FOLDER_MAX_EXES {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else { return };
    let mut subdirs = Vec::new();
    for e in rd.flatten() {
        let Ok(ft) = e.file_type() else { continue };
        let p = e.path();
        if ft.is_dir() {
            subdirs.push(p);
        } else if ft.is_file() && p.extension().map(|x| x.eq_ignore_ascii_case("exe")).unwrap_or(false) {
            out.push(p);
            if out.len() >= FOLDER_MAX_EXES {
                return;
            }
        }
    }
    subdirs.sort();
    for d in subdirs {
        walk(&d, depth + 1, out);
    }
}

pub fn is_too_broad(dir: &Path) -> bool {
    let k = path_key(&dir.to_string_lossy());
    let k = k.trim_end_matches('\\');
    // "c:" style drive roots
    if k.len() <= 2 {
        return true;
    }
    let env_root = |var: &str| std::env::var(var).map(|v| path_key(&v).trim_end_matches('\\').to_string()).ok();
    for var in ["SystemRoot", "ProgramFiles", "ProgramFiles(x86)", "ProgramData", "USERPROFILE", "LOCALAPPDATA", "APPDATA"] {
        if env_root(var).as_deref() == Some(k) {
            return true;
        }
    }
    // Anything under Windows itself.
    if let Some(win) = env_root("SystemRoot") {
        if k.starts_with(&format!("{win}\\")) {
            return true;
        }
    }
    false
}

/// IPv4 network in host byte order with a prefix length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct V4Net {
    pub addr: u32,
    pub prefix: u8,
}

impl V4Net {
    pub fn mask(&self) -> u32 {
        if self.prefix == 0 {
            0
        } else {
            u32::MAX << (32 - self.prefix as u32)
        }
    }
    #[cfg(test)]
    pub fn contains(&self, ip: u32) -> bool {
        ip & self.mask() == self.addr & self.mask()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct V6Net {
    pub addr: [u8; 16],
    pub prefix: u8,
}

const fn v4(a: u8, b: u8, c: u8, d: u8, prefix: u8) -> V4Net {
    V4Net { addr: u32::from_be_bytes([a, b, c, d]), prefix }
}

/// Private, link-local, multicast and broadcast ranges: "the local network".
pub const LAN_V4: [V4Net; 6] = [
    v4(10, 0, 0, 0, 8),
    v4(172, 16, 0, 0, 12),
    v4(192, 168, 0, 0, 16),
    v4(169, 254, 0, 0, 16),
    v4(224, 0, 0, 0, 4),
    v4(255, 255, 255, 255, 32),
];

pub const LAN_V6: [V6Net; 3] = [
    // fe80::/10 link-local
    V6Net { addr: [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], prefix: 10 },
    // fc00::/7 unique local
    V6Net { addr: [0xfc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], prefix: 7 },
    // ff00::/8 multicast
    V6Net { addr: [0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], prefix: 8 },
];

#[cfg(test)]
pub fn is_lan_v4(ip: [u8; 4]) -> bool {
    let n = u32::from_be_bytes(ip);
    LAN_V4.iter().any(|net| net.contains(n))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::AllowedApp;

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("vr-rules-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn lan_ranges() {
        assert!(is_lan_v4([192, 168, 1, 20]));
        assert!(is_lan_v4([10, 200, 3, 4]));
        assert!(is_lan_v4([172, 16, 0, 1]));
        assert!(is_lan_v4([172, 31, 255, 255]));
        assert!(!is_lan_v4([172, 32, 0, 1]));
        assert!(is_lan_v4([169, 254, 9, 9]));
        assert!(is_lan_v4([239, 255, 255, 250])); // SSDP multicast
        assert!(is_lan_v4([255, 255, 255, 255]));
        assert!(!is_lan_v4([8, 8, 8, 8]));
        assert!(!is_lan_v4([1, 1, 1, 1]));
        assert!(!is_lan_v4([11, 0, 0, 1]));
        assert_eq!(V4Net { addr: 0, prefix: 0 }.mask(), 0);
        assert_eq!(LAN_V4[1].mask(), 0xFFF0_0000);
    }

    #[test]
    fn policy_skips_disabled_and_missing_and_dedupes() {
        let d = tmpdir("policy");
        let game = d.join("Game.exe");
        let helper = d.join("bin").join("Helper.exe");
        fs::create_dir_all(helper.parent().unwrap()).unwrap();
        fs::write(&game, b"MZ").unwrap();
        fs::write(&helper, b"MZ").unwrap();
        fs::write(d.join("readme.txt"), b"x").unwrap();

        let mut s = Settings::default();
        s.apps = vec![
            AllowedApp { path: game.to_string_lossy().into(), name: "Game".into(), ..Default::default() },
            AllowedApp { path: game.to_string_lossy().to_uppercase(), name: "dupe".into(), ..Default::default() },
            AllowedApp { path: d.join("Gone.exe").to_string_lossy().into(), name: "Gone".into(), ..Default::default() },
            AllowedApp { path: helper.to_string_lossy().into(), enabled: false, ..Default::default() },
        ];
        let (p, r) = build_policy(&s, &NetSnapshot::default());
        assert_eq!(p.exes, vec![game.clone()]);
        assert_eq!(r.missing.len(), 1);
        assert!(p.allow_dns && p.allow_lan);

        // include_folder picks up helpers in sub-folders, not other file types.
        s.apps[0].include_folder = true;
        let (p, r) = build_policy(&s, &NetSnapshot::default());
        assert_eq!(p.exes.len(), 2);
        assert!(p.exes.contains(&helper));
        assert_eq!(r.from_folders, 1);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn empty_list_gives_empty_policy() {
        let (p, _) = build_policy(&Settings::default(), &NetSnapshot::default());
        assert!(p.exes.is_empty());
    }

    #[test]
    fn network_scan_feeds_lan_and_vpn() {
        use crate::netinfo::Adapter;
        let d = tmpdir("vpn");
        let vpn_dir = d.join("ZoogVPN");
        let engine = vpn_dir.join("Resources").join("openvpn").join("openvpn.exe");
        fs::create_dir_all(engine.parent().unwrap()).unwrap();
        fs::write(vpn_dir.join("ZoogVPN.exe"), b"MZ").unwrap();
        fs::write(&engine, b"MZ").unwrap();
        let net = NetSnapshot {
            adapters: vec![
                Adapter {
                    name: "Wi-Fi".into(),
                    v4: vec![(0xA9A9_A919, 24)],
                    gateways_v4: vec![0xA9A9_A901],
                    v6: vec![([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8], 64)],
                    ..Default::default()
                },
                Adapter { name: "ZoogVPN TUN".into(), tunnel: true, v4: vec![(0x0A14_6406, 1)], ..Default::default() },
            ],
            vpn_endpoints_v4: vec![0x5DB8_D822],
            tunnel_apps: vec![vpn_dir.join("ZoogVPN.exe").to_string_lossy().into()],
            proxy_apps: vec![],
        };
        let mut s = Settings::default();
        let (p, r) = build_policy(&s, &net);
        // The router's public-range LAN (169.169.169.0/24) and gateway count as local.
        assert!(p.lan_v4.contains(&V4Net { addr: 0xA9A9_A900, prefix: 24 }));
        assert!(p.lan_v4.contains(&V4Net { addr: 0xA9A9_A901, prefix: 32 }));
        // A tunnel adapter's subnet is never treated as LAN, especially a /1.
        assert!(!p.lan_v4.iter().any(|n| n.prefix < 8));
        assert_eq!(p.lan_v6, vec![V6Net { addr: [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], prefix: 64 }]);
        // The VPN client and its engine are allowed automatically, plus the server endpoint.
        assert!(p.exes.contains(&engine));
        assert_eq!(r.auto_apps.len(), 1);
        assert_eq!(r.tunnels, vec!["ZoogVPN TUN".to_string()]);
        assert_eq!(p.endpoints_v4, vec![V4Net { addr: 0x5DB8_D822, prefix: 32 }]);
        assert!(p.kernel_udp);

        // Turning the options off removes all of it.
        s.keep_tunnels = false;
        s.allow_lan = false;
        let (p, r) = build_policy(&s, &net);
        assert!(p.exes.is_empty() && p.endpoints_v4.is_empty() && !p.kernel_udp && p.lan_v4.is_empty());
        assert!(r.auto_apps.is_empty());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn v6_masking() {
        let ip = [0x20, 0x01, 0x0d, 0xb8, 0xaa, 0xbb, 0xcc, 0xdd, 1, 2, 3, 4, 5, 6, 7, 8];
        assert_eq!(mask_v6(ip, 64), [0x20, 0x01, 0x0d, 0xb8, 0xaa, 0xbb, 0xcc, 0xdd, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(mask_v6(ip, 52)[6], 0xc0);
        assert_eq!(mask_v6(ip, 128), ip);
    }

    #[test]
    fn broad_folders_are_refused() {
        assert!(is_too_broad(Path::new("C:\\")));
        assert!(is_too_broad(Path::new("c:")));
        if let Ok(w) = std::env::var("SystemRoot") {
            assert!(is_too_broad(Path::new(&w)));
            assert!(is_too_broad(&Path::new(&w).join("System32")));
            assert!(exes_in_folder(&Path::new(&w).join("System32")).is_empty());
        }
        if let Ok(pf) = std::env::var("ProgramFiles") {
            assert!(is_too_broad(Path::new(&pf)));
            assert!(!is_too_broad(&Path::new(&pf).join("Some Game")));
        }
    }
}
