//! Network environment scan: adapters, local subnets, VPN / ping-booster
//! tunnels, their server endpoints, and local proxies.
//!
//! VelvetRope re-scans on start, every time blocking is turned on, and every
//! few seconds while it is on. If anything changes (an adapter comes up, a VPN
//! connects, a booster starts) the rules are rebuilt so the new adapter keeps
//! working: no lost ping, no broken VPN, no stuck proxy.

use crate::util::{from_wide, path_key, wide};
use serde::Serialize;
use std::collections::BTreeSet;
use std::path::Path;

#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct Adapter {
    pub name: String,
    pub description: String,
    pub tunnel: bool,
    /// (address, on-link prefix) in host byte order.
    pub v4: Vec<(u32, u8)>,
    pub v6: Vec<([u8; 16], u8)>,
    pub gateways_v4: Vec<u32>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct NetSnapshot {
    /// Adapters that are up (loopback excluded).
    pub adapters: Vec<Adapter>,
    /// Remote IPv4 addresses of VPN servers (host routes that bypass a tunnel).
    pub vpn_endpoints_v4: Vec<u32>,
    /// Running VPN / ping booster / proxy clients (full exe paths).
    pub tunnel_apps: Vec<String>,
    /// Programs listening on the system proxy port(s) on localhost.
    pub proxy_apps: Vec<String>,
}

impl NetSnapshot {
    pub fn tunnel_up(&self) -> bool {
        self.adapters.iter().any(|a| a.tunnel)
    }

    /// Changes whenever anything that affects the rules changes.
    pub fn fingerprint(&self) -> String {
        let mut parts: Vec<String> = self
            .adapters
            .iter()
            .map(|a| format!("{}|{}|{:?}|{:?}|{:?}", a.name, a.tunnel, a.v4, a.v6, a.gateways_v4))
            .collect();
        parts.sort();
        let mut tail: Vec<String> = self.vpn_endpoints_v4.iter().map(|e| e.to_string()).collect();
        tail.extend(self.tunnel_apps.iter().map(|p| path_key(p)));
        tail.extend(self.proxy_apps.iter().map(|p| path_key(p)));
        tail.sort();
        format!("{}#{}", parts.join(";"), tail.join(";"))
    }
}

pub fn fmt_v4(ip: u32) -> String {
    let b = ip.to_be_bytes();
    format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
}

// ------------------------------------------------------------ pure rules --

const TUNNEL_WORDS: [&str; 26] = [
    "tap-windows", "tap-", "wintun", "wireguard", "openvpn", "data channel offload", "tun", "vpn", "tunnel",
    "exitlag", "zerotier", "tailscale", "hamachi", "radmin", "nordlynx", "warp", "cloudflare", "sstp", "l2tp",
    "pptp", "ikev2", "ppp", "noping", "wtfast", "mudfish", "gearup",
];

/// Is this adapter a VPN / booster / virtual tunnel?
pub fn is_tunnel_adapter(if_type: u32, name: &str, description: &str) -> bool {
    // IF_TYPE_PPP, IF_TYPE_PROP_VIRTUAL, IF_TYPE_TUNNEL
    if matches!(if_type, 23 | 53 | 131) {
        return true;
    }
    let text = format!("{} {}", name, description).to_lowercase();
    // Hyper-V / WSL / VirtualBox host-only adapters are local virtual switches, not tunnels.
    if text.contains("hyper-v") || text.contains("vethernet") || text.contains("virtualbox") || text.contains("vmware") {
        return false;
    }
    TUNNEL_WORDS.iter().any(|w| text.contains(w))
}

/// Executable names of VPN clients, ping boosters and proxy tools. When one of
/// these is running VelvetRope keeps it (and helpers in its folder) online,
/// because every allowed app's traffic goes through it.
const TUNNEL_APPS: [&str; 62] = [
    "openvpn", "openvpn-gui", "openvpnserv", "openvpnserv2", "openvpnconnect", "openconnect", "wireguard", "wg",
    "amneziawg", "awg", "zoogvpn", "nordvpn", "nordvpn-service", "nordsec", "protonvpn", "protonvpnservice",
    "protonvpn.wireguardservice", "expressvpn", "expressvpnd", "surfshark", "surfshark.service", "windscribe",
    "windscribeservice", "mullvad-daemon", "mullvad vpn", "pia-service", "pia-client", "cyberghost", "hotspotshield",
    "hsscp", "ipvanish", "tunnelbear", "vyprvpn", "warp-svc", "warp-taskbar", "tailscaled", "tailscale-ipn",
    "zerotier-one_x64", "zerotier_desktop_ui", "hamachi-2", "rvrvpngui", "rvcontrolsvc", "softether", "vpnclient",
    "exitlag", "exitlagpm", "wtfast", "noping", "mudfish", "mudrun", "gearup", "gearupbooster", "lagofast",
    "outline", "ss-local", "shadowsocks", "v2ray", "xray", "sing-box", "clash", "clash-verge", "proxifier",
];

pub fn is_tunnel_app(path: &str) -> bool {
    let stem = Path::new(path).file_stem().map(|s| s.to_string_lossy().to_lowercase()).unwrap_or_default();
    TUNNEL_APPS.iter().any(|n| stem == *n)
}

/// Localhost ports from a WinINET proxy string such as
/// `127.0.0.1:7890` or `http=localhost:8080;https=127.0.0.1:8443`.
pub fn local_proxy_ports(proxy_server: &str) -> Vec<u16> {
    let mut ports = BTreeSet::new();
    for part in proxy_server.split(';') {
        let hostport = part.rsplit('=').next().unwrap_or("").trim();
        let hostport = hostport.trim_start_matches("http://").trim_start_matches("socks=").trim_start_matches("socks://");
        let Some((host, port)) = hostport.rsplit_once(':') else { continue };
        let host = host.trim_matches(|c| c == '[' || c == ']').to_lowercase();
        if host == "127.0.0.1" || host == "localhost" || host == "::1" || host.starts_with("127.") {
            if let Ok(p) = port.parse::<u16>() {
                ports.insert(p);
            }
        }
    }
    ports.into_iter().collect()
}

// --------------------------------------------------------------- scanning --

pub fn scan(running_exes: &[String]) -> NetSnapshot {
    let adapters = adapters();
    let tunnel_up = adapters.iter().any(|a| a.tunnel);
    let vpn_endpoints_v4 = if tunnel_up { vpn_endpoints(&adapters) } else { Vec::new() };
    let mut tunnel_apps: Vec<String> = running_exes.iter().filter(|p| is_tunnel_app(p)).cloned().collect();
    tunnel_apps.sort_by_key(|p| path_key(p));
    tunnel_apps.dedup_by_key(|p| path_key(p));
    NetSnapshot { adapters, vpn_endpoints_v4, tunnel_apps, proxy_apps: proxy_apps() }
}

fn adapters() -> Vec<Adapter> {
    use windows_sys::Win32::NetworkManagement::IpHelper::*;
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC, SOCKADDR_IN, SOCKADDR_IN6};
    let mut out = Vec::new();
    let flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    let mut size: u32 = 32 * 1024;
    let mut buf: Vec<u64> = Vec::new();
    for _ in 0..4 {
        buf = vec![0u64; size as usize / 8 + 1];
        let rc = unsafe { GetAdaptersAddresses(AF_UNSPEC as u32, flags, std::ptr::null(), buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH, &mut size) };
        if rc == 0 {
            break;
        }
        if rc != 111 {
            // not ERROR_BUFFER_OVERFLOW
            return out;
        }
    }
    unsafe {
        let mut p = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        while !p.is_null() {
            let a = &*p;
            p = a.Next;
            if a.OperStatus != 1 || a.IfType == 24 {
                continue; // not up, or loopback
            }
            let name = pwstr(a.FriendlyName);
            let description = pwstr(a.Description);
            let mut ad = Adapter { tunnel: is_tunnel_adapter(a.IfType, &name, &description), name, description, ..Default::default() };
            let mut u = a.FirstUnicastAddress;
            while !u.is_null() {
                let ua = &*u;
                u = ua.Next;
                let sa = ua.Address.lpSockaddr;
                if sa.is_null() {
                    continue;
                }
                if (*sa).sa_family == AF_INET {
                    let sin = &*(sa as *const SOCKADDR_IN);
                    ad.v4.push((u32::from_be(sin.sin_addr.S_un.S_addr), ua.OnLinkPrefixLength));
                } else if (*sa).sa_family == AF_INET6 {
                    let sin6 = &*(sa as *const SOCKADDR_IN6);
                    ad.v6.push((sin6.sin6_addr.u.Byte, ua.OnLinkPrefixLength));
                }
            }
            let mut g = a.FirstGatewayAddress;
            while !g.is_null() {
                let ga = &*g;
                g = ga.Next;
                let sa = ga.Address.lpSockaddr;
                if !sa.is_null() && (*sa).sa_family == AF_INET {
                    let sin = &*(sa as *const SOCKADDR_IN);
                    ad.gateways_v4.push(u32::from_be(sin.sin_addr.S_un.S_addr));
                }
            }
            if !ad.v4.is_empty() || !ad.v6.is_empty() {
                out.push(ad);
            }
        }
    }
    out
}

unsafe fn pwstr(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut n = 0;
    while *p.add(n) != 0 {
        n += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
}

/// VPN clients (OpenVPN and friends) add a /32 route to their server through
/// the real gateway so the encrypted traffic bypasses the tunnel. Those are
/// the endpoints the tunnel itself needs to reach.
fn vpn_endpoints(adapters: &[Adapter]) -> Vec<u32> {
    use windows_sys::Win32::NetworkManagement::IpHelper::*;
    use windows_sys::Win32::Networking::WinSock::AF_INET;
    let gateways: BTreeSet<u32> = adapters.iter().filter(|a| !a.tunnel).flat_map(|a| a.gateways_v4.iter().copied()).collect();
    let mut out = BTreeSet::new();
    unsafe {
        let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
        if GetIpForwardTable2(AF_INET, &mut table) != 0 || table.is_null() {
            return Vec::new();
        }
        let n = (*table).NumEntries as usize;
        let rows = std::slice::from_raw_parts((*table).Table.as_ptr(), n);
        for r in rows {
            if r.DestinationPrefix.PrefixLength != 32 {
                continue;
            }
            let dest = u32::from_be(r.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr);
            let hop = u32::from_be(r.NextHop.Ipv4.sin_addr.S_un.S_addr);
            if hop != 0 && gateways.contains(&hop) && !is_special_v4(dest) {
                out.insert(dest);
            }
        }
        FreeMibTable(table as *const _);
    }
    out.into_iter().collect()
}

fn is_special_v4(ip: u32) -> bool {
    let b = ip.to_be_bytes();
    b[0] == 127 || b[0] == 0 || b[0] >= 224 || ip == u32::MAX
}

/// Programs that own the localhost port of the system proxy (Clash, v2rayN,
/// Proxifier, Fiddler...). Apps on the list talk to the proxy over localhost;
/// the proxy itself then needs to reach the internet.
fn proxy_apps() -> Vec<String> {
    let Some(server) = system_proxy() else { return Vec::new() };
    let ports = local_proxy_ports(&server);
    if ports.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for pid in listening_pids(&ports) {
        if let Some(p) = crate::system::process_path(pid) {
            if !out.iter().any(|x: &String| path_key(x) == path_key(&p)) {
                out.push(p);
            }
        }
    }
    out
}

fn system_proxy() -> Option<String> {
    use windows_sys::Win32::System::Registry::*;
    let key = wide(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
    unsafe {
        let mut enabled: u32 = 0;
        let mut sz = 4u32;
        if RegGetValueW(HKEY_CURRENT_USER, key.as_ptr(), wide("ProxyEnable").as_ptr(), RRF_RT_REG_DWORD, std::ptr::null_mut(), &mut enabled as *mut u32 as _, &mut sz) != 0
            || enabled == 0
        {
            return None;
        }
        let mut buf = [0u16; 1024];
        let mut sz = (buf.len() * 2) as u32;
        if RegGetValueW(HKEY_CURRENT_USER, key.as_ptr(), wide("ProxyServer").as_ptr(), RRF_RT_REG_SZ, std::ptr::null_mut(), buf.as_mut_ptr() as _, &mut sz) != 0 {
            return None;
        }
        Some(from_wide(&buf))
    }
}

fn listening_pids(ports: &[u16]) -> Vec<u32> {
    use windows_sys::Win32::NetworkManagement::IpHelper::*;
    use windows_sys::Win32::Networking::WinSock::AF_INET;
    let mut size = 0u32;
    unsafe {
        GetExtendedTcpTable(std::ptr::null_mut(), &mut size, 0, AF_INET as u32, TCP_TABLE_OWNER_PID_LISTENER, 0);
        if size == 0 {
            return Vec::new();
        }
        let mut buf = vec![0u64; size as usize / 8 + 1];
        if GetExtendedTcpTable(buf.as_mut_ptr() as _, &mut size, 0, AF_INET as u32, TCP_TABLE_OWNER_PID_LISTENER, 0) != 0 {
            return Vec::new();
        }
        let t = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
        let rows = std::slice::from_raw_parts(t.table.as_ptr(), t.dwNumEntries as usize);
        let mut pids: Vec<u32> = rows
            .iter()
            .filter(|r| ports.contains(&u16::from_be(r.dwLocalPort as u16)))
            .map(|r| r.dwOwningPid)
            .collect();
        pids.sort();
        pids.dedup();
        pids
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tunnel_adapters() {
        assert!(is_tunnel_adapter(53, "ZoogVPN TUN", "Wintun Userspace Tunnel"));
        assert!(is_tunnel_adapter(6, "OpenVPN TAP-Windows6 #2", "TAP-Windows Adapter V9"));
        assert!(is_tunnel_adapter(6, "ExitLag", "ExitLag Network Adapter"));
        assert!(is_tunnel_adapter(131, "x", "y"));
        assert!(is_tunnel_adapter(6, "NordLynx", "NordLynx Tunnel"));
        assert!(!is_tunnel_adapter(71, "Wi-Fi", "Intel(R) Wireless-AC 9560 160MHz"));
        assert!(!is_tunnel_adapter(6, "Ethernet", "Realtek PCIe GbE Family Controller"));
        assert!(!is_tunnel_adapter(6, "vEthernet (WSL)", "Hyper-V Virtual Ethernet Adapter"));
    }

    #[test]
    fn tunnel_apps() {
        assert!(is_tunnel_app(r"C:\Program Files (x86)\ZoogVPN\Resources\openvpn\openvpn.exe"));
        assert!(is_tunnel_app(r"C:\Program Files (x86)\ZoogVPN\ZoogVPN.exe"));
        assert!(is_tunnel_app(r"C:\Program Files\ExitLag\ExitLag.exe"));
        assert!(is_tunnel_app(r"C:\Program Files\Cloudflare\Cloudflare WARP\warp-svc.exe"));
        assert!(!is_tunnel_app(r"C:\Games\cod.exe"));
        assert!(!is_tunnel_app(r"C:\Program Files\Google\Chrome\Application\chrome.exe"));
    }

    #[test]
    fn proxy_strings() {
        assert_eq!(local_proxy_ports("127.0.0.1:7890"), vec![7890]);
        assert_eq!(local_proxy_ports("http=localhost:8080;https=127.0.0.1:8443;ftp=10.0.0.1:21"), vec![8080, 8443]);
        assert_eq!(local_proxy_ports("proxy.corp.example:3128"), Vec::<u16>::new());
        assert_eq!(local_proxy_ports("socks=127.0.0.1:1080"), vec![1080]);
        assert!(local_proxy_ports("").is_empty());
    }

    #[test]
    fn fingerprint_changes_with_adapters() {
        let mut s = NetSnapshot::default();
        let a = s.fingerprint();
        s.adapters.push(Adapter { name: "VPN".into(), tunnel: true, v4: vec![(0x0a000001, 24)], ..Default::default() });
        let b = s.fingerprint();
        assert_ne!(a, b);
        assert!(s.tunnel_up());
        s.tunnel_apps.push(r"C:\x\openvpn.exe".into());
        assert_ne!(b, s.fingerprint());
        assert_eq!(fmt_v4(0xA9A9A901), "169.169.169.1");
    }

    #[test]
    fn live_scan_runs() {
        // Must not crash on the real machine; contents depend on the PC.
        let s = scan(&crate::system::running_exe_paths());
        println!("{s:#?}");
        for a in &s.adapters {
            assert!(!a.name.is_empty());
        }
    }
}
