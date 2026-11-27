//! Windows Filtering Platform (WFP) engine.
//!
//! Safety model: every filter lives in a *dynamic* WFP session. Windows deletes
//! all of a dynamic session's objects the moment its engine handle closes:
//! when VelvetRope turns blocking off, quits, crashes, is killed by Task
//! Manager or the uninstaller, or the PC restarts. Nothing is ever written to
//! the persistent firewall store, so normal internet cannot get stuck "off".
//!
//! Policy (evaluated in our own sub-layer, highest weight wins):
//!   15  permit loopback (localhost)
//!   13  permit local network ranges         (optional, "allow LAN")
//!   12  permit each allowed program
//!   11  permit core networking for Windows: DNS client + DHCP (svchost only),
//!       inbound ICMP and IPv6 neighbour discovery   (optional, "keep DNS")
//!    0  block everything else  (hard block: lower sub-layers cannot override)
//! on ALE connect (outbound) and ALE receive/accept (inbound), IPv4 and IPv6.
//!
//! Our permits are *soft*: if Windows Firewall or another product blocks an
//! allowed program, that block still wins. VelvetRope only ever removes access.

use crate::rules::{Policy, LAN_V4, LAN_V6};
use crate::util::wide;
use std::ffi::c_void;
use std::path::Path;
use std::ptr::{null, null_mut};
use windows_sys::core::GUID;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

/// Our sub-layer. Fixed so the emergency restore can find leftovers.
pub const SUBLAYER_KEY: GUID = GUID::from_u128(0x5f1d_9c7e_3a2b_4c8d_9e61_7b04_a3c5_d2e8);

const IPPROTO_ICMP: u8 = 1;
const IPPROTO_UDP: u8 = 17;
const IPPROTO_ICMPV6: u8 = 58;

const W_LOOPBACK: u8 = 15;
const W_LAN: u8 = 13;
const W_APP: u8 = 12;
const W_CORE: u8 = 11;
const W_BLOCK: u8 = 0;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Dir {
    Out,
    In,
}

#[derive(Clone, Copy)]
struct Layer {
    key: GUID,
    v6: bool,
    dir: Dir,
    label: &'static str,
}

const LAYERS: [Layer; 4] = [
    Layer { key: FWPM_LAYER_ALE_AUTH_CONNECT_V4, v6: false, dir: Dir::Out, label: "out v4" },
    Layer { key: FWPM_LAYER_ALE_AUTH_CONNECT_V6, v6: true, dir: Dir::Out, label: "out v6" },
    Layer { key: FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, v6: false, dir: Dir::In, label: "in v4" },
    Layer { key: FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, v6: true, dir: Dir::In, label: "in v6" },
];

pub fn guid_eq(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

pub fn describe_error(code: u32) -> String {
    let what = match code {
        5 => "access denied (VelvetRope must run as administrator)",
        0x8032_0009 => "object already exists",
        0x8032_0008 | 0x8032_0003 => "not found",
        0x8032_000D => "a WFP transaction is already in progress",
        0x8032_0006 => "the Base Filtering Engine is not running",
        0x0000_06D9 | 0x8007_06D9 => "the Base Filtering Engine service is not available",
        0x8007_0002 | 2 => "file not found",
        0x8007_0003 | 3 => "path not found",
        _ => "",
    };
    if what.is_empty() {
        format!("error 0x{code:08X}")
    } else {
        format!("{what} (0x{code:08X})")
    }
}

fn check(code: u32, ctx: &str) -> Result<(), String> {
    if code == 0 {
        Ok(())
    } else {
        Err(format!("{ctx}: {}", describe_error(code)))
    }
}

/// A WFP application ID (kernel device path) allocated by WFP.
pub struct AppId(*mut FWP_BYTE_BLOB);

impl AppId {
    pub fn from_path(path: &Path) -> Result<Self, String> {
        let w = wide(&path.to_string_lossy());
        let mut blob: *mut FWP_BYTE_BLOB = null_mut();
        let rc = unsafe { FwpmGetAppIdFromFileName0(w.as_ptr(), &mut blob) };
        if rc != 0 || blob.is_null() {
            return Err(describe_error(rc));
        }
        Ok(Self(blob))
    }

    #[cfg(test)]
    /// The device path WFP will match against, e.g. `\device\harddiskvolume3\games\x.exe`.
    pub fn device_path(&self) -> String {
        unsafe {
            let b = &*self.0;
            let words = std::slice::from_raw_parts(b.data as *const u16, b.size as usize / 2);
            crate::util::from_wide(words)
        }
    }
}

impl Drop for AppId {
    fn drop(&mut self) {
        unsafe { FwpmFreeMemory0(&mut self.0 as *mut _ as *mut *mut c_void) };
    }
}

// --------------------------------------------------------------- conditions --

fn cond(field: GUID, match_type: FWP_MATCH_TYPE, ty: FWP_DATA_TYPE, val: FWP_CONDITION_VALUE0_0) -> FWPM_FILTER_CONDITION0 {
    FWPM_FILTER_CONDITION0 { fieldKey: field, matchType: match_type, conditionValue: FWP_CONDITION_VALUE0 { r#type: ty, Anonymous: val } }
}
fn c_app(id: &AppId) -> FWPM_FILTER_CONDITION0 {
    cond(FWPM_CONDITION_ALE_APP_ID, FWP_MATCH_EQUAL, FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0_0 { byteBlob: id.0 })
}
fn c_blob(b: &mut FWP_BYTE_BLOB) -> FWPM_FILTER_CONDITION0 {
    cond(FWPM_CONDITION_ALE_APP_ID, FWP_MATCH_EQUAL, FWP_BYTE_BLOB_TYPE, FWP_CONDITION_VALUE0_0 { byteBlob: b })
}

/// The application ID WFP uses for traffic from kernel-mode sockets: the
/// UTF-16 string "System" including its terminator.
pub struct OwnedBlob {
    _data: Box<[u16]>,
    pub blob: FWP_BYTE_BLOB,
}

pub fn system_app_id() -> OwnedBlob {
    let mut data: Box<[u16]> = wide("System").into_boxed_slice();
    let blob = FWP_BYTE_BLOB { size: (data.len() * 2) as u32, data: data.as_mut_ptr() as *mut u8 };
    OwnedBlob { _data: data, blob }
}

fn c_loopback() -> FWPM_FILTER_CONDITION0 {
    cond(FWPM_CONDITION_FLAGS, FWP_MATCH_FLAGS_ALL_SET, FWP_UINT32, FWP_CONDITION_VALUE0_0 { uint32: FWP_CONDITION_FLAG_IS_LOOPBACK })
}
fn c_proto(p: u8) -> FWPM_FILTER_CONDITION0 {
    cond(FWPM_CONDITION_IP_PROTOCOL, FWP_MATCH_EQUAL, FWP_UINT8, FWP_CONDITION_VALUE0_0 { uint8: p })
}
fn c_rport(p: u16) -> FWPM_FILTER_CONDITION0 {
    cond(FWPM_CONDITION_IP_REMOTE_PORT, FWP_MATCH_EQUAL, FWP_UINT16, FWP_CONDITION_VALUE0_0 { uint16: p })
}
fn c_lport(p: u16) -> FWPM_FILTER_CONDITION0 {
    cond(FWPM_CONDITION_IP_LOCAL_PORT, FWP_MATCH_EQUAL, FWP_UINT16, FWP_CONDITION_VALUE0_0 { uint16: p })
}
fn c_lport_range(r: &mut FWP_RANGE0) -> FWPM_FILTER_CONDITION0 {
    cond(FWPM_CONDITION_IP_LOCAL_PORT, FWP_MATCH_RANGE, FWP_RANGE_TYPE, FWP_CONDITION_VALUE0_0 { rangeValue: r })
}
fn c_v4(m: &mut FWP_V4_ADDR_AND_MASK) -> FWPM_FILTER_CONDITION0 {
    cond(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_EQUAL, FWP_V4_ADDR_MASK, FWP_CONDITION_VALUE0_0 { v4AddrMask: m })
}
fn c_v6(m: &mut FWP_V6_ADDR_AND_MASK) -> FWPM_FILTER_CONDITION0 {
    cond(FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_MATCH_EQUAL, FWP_V6_ADDR_MASK, FWP_CONDITION_VALUE0_0 { v6AddrMask: m })
}
fn u16_value(v: u16) -> FWP_VALUE0 {
    FWP_VALUE0 { r#type: FWP_UINT16, Anonymous: FWP_VALUE0_0 { uint16: v } }
}

// ------------------------------------------------------------------- engine --

#[derive(Debug, Default, Clone)]
pub struct ApplyReport {
    pub allowed: usize,
    pub filters: usize,
    /// (path, reason) for programs that could not be allowed.
    pub failed: Vec<(String, String)>,
}

pub struct Firewall {
    engine: HANDLE,
    filters: Vec<u64>,
}

// The engine handle is only used behind a Mutex.
unsafe impl Send for Firewall {}

impl Firewall {
    /// Open a dynamic WFP session and create our sub-layer.
    pub fn open() -> Result<Self, String> {
        let name = wide("VelvetRope");
        let desc = wide("VelvetRope app allow-list (dynamic session: removed automatically when VelvetRope exits)");
        let mut session: FWPM_SESSION0 = unsafe { std::mem::zeroed() };
        session.displayData.name = name.as_ptr() as *mut u16;
        session.displayData.description = desc.as_ptr() as *mut u16;
        session.flags = FWPM_SESSION_FLAG_DYNAMIC;
        session.txnWaitTimeoutInMSec = 10_000;
        let mut engine: HANDLE = null_mut();
        let rc = unsafe { FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), &session, &mut engine) };
        check(rc, "Could not open the Windows Filtering Platform")?;
        let fw = Self { engine, filters: Vec::new() };
        fw.add_sublayer()?;
        Ok(fw)
    }

    fn add_sublayer(&self) -> Result<(), String> {
        let name = wide("VelvetRope");
        let desc = wide("Only programs on the VelvetRope list may use the network");
        let mut sl: FWPM_SUBLAYER0 = unsafe { std::mem::zeroed() };
        sl.subLayerKey = SUBLAYER_KEY;
        sl.displayData.name = name.as_ptr() as *mut u16;
        sl.displayData.description = desc.as_ptr() as *mut u16;
        sl.weight = 0xFFFF;
        let rc = unsafe { FwpmSubLayerAdd0(self.engine, &sl, null_mut()) };
        if rc == 0x8032_0009 {
            // A leftover from an earlier session that was not cleaned up yet.
            return Err("VelvetRope's filter layer already exists (is another copy running?). Use \"Restore internet\" and try again.".into());
        }
        check(rc, "Could not create the VelvetRope filter layer")
    }

    pub fn is_active(&self) -> bool {
        !self.filters.is_empty()
    }

    /// True while our sub-layer still exists (it disappears if the Base
    /// Filtering Engine restarts).
    pub fn is_intact(&self) -> bool {
        let mut p: *mut FWPM_SUBLAYER0 = null_mut();
        let rc = unsafe { FwpmSubLayerGetByKey0(self.engine, &SUBLAYER_KEY, &mut p) };
        if rc == 0 && !p.is_null() {
            unsafe { FwpmFreeMemory0(&mut p as *mut _ as *mut *mut c_void) };
            true
        } else {
            false
        }
    }

    fn add_filter(
        &self,
        layer: &Layer,
        name: &str,
        weight: u8,
        action: u32,
        hard: bool,
        conds: &mut [FWPM_FILTER_CONDITION0],
    ) -> Result<u64, u32> {
        let wname = wide(&format!("VelvetRope: {name} ({})", layer.label));
        let mut f: FWPM_FILTER0 = unsafe { std::mem::zeroed() };
        f.displayData.name = wname.as_ptr() as *mut u16;
        f.layerKey = layer.key;
        f.subLayerKey = SUBLAYER_KEY;
        f.weight = FWP_VALUE0 { r#type: FWP_UINT8, Anonymous: FWP_VALUE0_0 { uint8: weight } };
        f.numFilterConditions = conds.len() as u32;
        f.filterCondition = if conds.is_empty() { null_mut() } else { conds.as_mut_ptr() };
        f.action.r#type = action;
        if hard {
            f.flags = FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT;
        }
        let mut id = 0u64;
        let rc = unsafe { FwpmFilterAdd0(self.engine, &f, null_mut(), &mut id) };
        if rc == 0 {
            Ok(id)
        } else {
            Err(rc)
        }
    }

    /// Replace the current policy with `policy`, atomically. On any error in
    /// the core filters the transaction is aborted and the previous state is kept.
    pub fn apply(&mut self, policy: &Policy) -> Result<ApplyReport, String> {
        // Resolve app IDs first (outside the transaction).
        let mut report = ApplyReport::default();
        let mut ids = Vec::new();
        for exe in &policy.exes {
            match AppId::from_path(exe) {
                Ok(id) => ids.push((exe.to_string_lossy().to_string(), id)),
                Err(e) => report.failed.push((exe.to_string_lossy().to_string(), e)),
            }
        }
        let svchost = std::env::var("SystemRoot")
            .map(|r| Path::new(&r).join("System32").join("svchost.exe"))
            .ok()
            .and_then(|p| AppId::from_path(&p).ok());

        check(unsafe { FwpmTransactionBegin0(self.engine, 0) }, "Could not start a WFP transaction")?;
        let result = self.build(policy, &ids, svchost.as_ref(), &mut report);
        match result {
            Ok(new_ids) => {
                if let Err(e) = check(unsafe { FwpmTransactionCommit0(self.engine) }, "Could not commit the filters") {
                    unsafe { FwpmTransactionAbort0(self.engine) };
                    return Err(e);
                }
                self.filters = new_ids;
                report.filters = self.filters.len();
                Ok(report)
            }
            Err(e) => {
                unsafe { FwpmTransactionAbort0(self.engine) };
                Err(e)
            }
        }
    }

    fn build(
        &self,
        policy: &Policy,
        apps: &[(String, AppId)],
        svchost: Option<&AppId>,
        report: &mut ApplyReport,
    ) -> Result<Vec<u64>, String> {
        for id in &self.filters {
            let rc = unsafe { FwpmFilterDeleteById0(self.engine, *id) };
            if rc != 0 && rc != 0x8032_0003 {
                return Err(format!("Could not remove an old filter: {}", describe_error(rc)));
            }
        }
        let mut out = Vec::new();
        let core = |rc: Result<u64, u32>, what: &str, out: &mut Vec<u64>| -> Result<(), String> {
            match rc {
                Ok(id) => {
                    out.push(id);
                    Ok(())
                }
                Err(code) => Err(format!("Could not add the {what} filter: {}", describe_error(code))),
            }
        };
        let mut app_ok = vec![true; apps.len()];

        for layer in &LAYERS {
            core(self.add_filter(layer, "block everything else", W_BLOCK, FWP_ACTION_BLOCK, true, &mut []), "block", &mut out)?;
            core(self.add_filter(layer, "allow localhost", W_LOOPBACK, FWP_ACTION_PERMIT, false, &mut [c_loopback()]), "loopback", &mut out)?;

            if policy.allow_lan {
                // Standard private ranges plus this PC's real adapter subnets and gateways.
                let mut v4m: Vec<FWP_V4_ADDR_AND_MASK> =
                    LAN_V4.iter().chain(policy.lan_v4.iter()).map(|n| FWP_V4_ADDR_AND_MASK { addr: n.addr, mask: n.mask() }).collect();
                let mut v6m: Vec<FWP_V6_ADDR_AND_MASK> =
                    LAN_V6.iter().chain(policy.lan_v6.iter()).map(|n| FWP_V6_ADDR_AND_MASK { addr: n.addr, prefixLength: n.prefix }).collect();
                let mut conds: Vec<FWPM_FILTER_CONDITION0> =
                    if layer.v6 { v6m.iter_mut().map(c_v6).collect() } else { v4m.iter_mut().map(c_v4).collect() };
                core(self.add_filter(layer, "allow local network", W_LAN, FWP_ACTION_PERMIT, false, &mut conds), "local network", &mut out)?;
            }

            // VPN servers: the tunnel's own encrypted traffic must get out.
            if !layer.v6 && !policy.endpoints_v4.is_empty() {
                let mut m: Vec<FWP_V4_ADDR_AND_MASK> = policy.endpoints_v4.iter().map(|n| FWP_V4_ADDR_AND_MASK { addr: n.addr, mask: n.mask() }).collect();
                let mut conds: Vec<FWPM_FILTER_CONDITION0> = m.iter_mut().map(c_v4).collect();
                core(self.add_filter(layer, "allow VPN server", W_LAN, FWP_ACTION_PERMIT, false, &mut conds), "VPN server", &mut out)?;
            }

            // Kernel-mode tunnels (WireGuard, OpenVPN DCO, booster drivers) send UDP as "System".
            if policy.kernel_udp {
                let mut sys = system_app_id();
                core(
                    self.add_filter(layer, "allow kernel tunnel traffic", W_CORE, FWP_ACTION_PERMIT, false, &mut [c_blob(&mut sys.blob), c_proto(IPPROTO_UDP)]),
                    "kernel tunnel",
                    &mut out,
                )?;
            }

            if policy.allow_dns {
                if let Some(svc) = svchost {
                    if layer.dir == Dir::Out {
                        core(self.add_filter(layer, "allow Windows DNS client", W_CORE, FWP_ACTION_PERMIT, false, &mut [c_app(svc), c_rport(53)]), "DNS", &mut out)?;
                        let dhcp_server = if layer.v6 { 547 } else { 67 };
                        core(
                            self.add_filter(layer, "allow DHCP", W_CORE, FWP_ACTION_PERMIT, false, &mut [c_app(svc), c_proto(IPPROTO_UDP), c_rport(dhcp_server)]),
                            "DHCP",
                            &mut out,
                        )?;
                    } else {
                        let dhcp_client = if layer.v6 { 546 } else { 68 };
                        core(
                            self.add_filter(layer, "allow DHCP replies", W_CORE, FWP_ACTION_PERMIT, false, &mut [c_app(svc), c_proto(IPPROTO_UDP), c_lport(dhcp_client)]),
                            "DHCP",
                            &mut out,
                        )?;
                    }
                }
                // ICMP keeps path-MTU discovery and IPv6 router/neighbour discovery working.
                if layer.dir == Dir::In {
                    let p = if layer.v6 { IPPROTO_ICMPV6 } else { IPPROTO_ICMP };
                    core(self.add_filter(layer, "allow ICMP control messages", W_CORE, FWP_ACTION_PERMIT, false, &mut [c_proto(p)]), "ICMP", &mut out)?;
                } else if layer.v6 {
                    // For ICMP, the "local port" condition carries the ICMP type: 133-137 = NDP.
                    let mut r = FWP_RANGE0 { valueLow: u16_value(133), valueHigh: u16_value(137) };
                    core(
                        self.add_filter(layer, "allow IPv6 neighbour discovery", W_CORE, FWP_ACTION_PERMIT, false, &mut [c_proto(IPPROTO_ICMPV6), c_lport_range(&mut r)]),
                        "NDP",
                        &mut out,
                    )?;
                }
            }

            for (i, (path, id)) in apps.iter().enumerate() {
                let name = Path::new(path).file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
                match self.add_filter(layer, &format!("allow {name}"), W_APP, FWP_ACTION_PERMIT, false, &mut [c_app(id)]) {
                    Ok(fid) => out.push(fid),
                    Err(code) => {
                        if app_ok[i] {
                            report.failed.push((path.clone(), describe_error(code)));
                        }
                        app_ok[i] = false;
                    }
                }
            }
        }
        report.allowed = app_ok.iter().filter(|ok| **ok).count();
        Ok(out)
    }
}

impl Drop for Firewall {
    fn drop(&mut self) {
        // Closing a dynamic session deletes all of its filters and the sub-layer.
        unsafe { FwpmEngineClose0(self.engine) };
    }
}

/// Emergency cleanup from a separate process: delete any filter in our
/// sub-layer, then the sub-layer itself. Returns how many filters were removed.
pub fn purge_leftovers() -> Result<usize, String> {
    let mut engine: HANDLE = null_mut();
    let rc = unsafe { FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), null(), &mut engine) };
    check(rc, "Could not open the Windows Filtering Platform")?;
    let mut removed = 0;
    unsafe {
        let mut eh: HANDLE = null_mut();
        if FwpmFilterCreateEnumHandle0(engine, null(), &mut eh) == 0 {
            let mut doomed = Vec::new();
            loop {
                let mut entries: *mut *mut FWPM_FILTER0 = null_mut();
                let mut n = 0u32;
                if FwpmFilterEnum0(engine, eh, 500, &mut entries, &mut n) != 0 || n == 0 {
                    break;
                }
                for i in 0..n as usize {
                    let f = &**entries.add(i);
                    if guid_eq(&f.subLayerKey, &SUBLAYER_KEY) {
                        doomed.push(f.filterId);
                    }
                }
                FwpmFreeMemory0(&mut entries as *mut _ as *mut *mut c_void);
                if n < 500 {
                    break;
                }
            }
            FwpmFilterDestroyEnumHandle0(engine, eh);
            for id in doomed {
                if FwpmFilterDeleteById0(engine, id) == 0 {
                    removed += 1;
                }
            }
        }
        FwpmSubLayerDeleteByKey0(engine, &SUBLAYER_KEY);
        FwpmEngineClose0(engine);
    }
    Ok(removed)
}

/// True if a VelvetRope sub-layer exists anywhere (owned by any process).
pub fn sublayer_exists() -> bool {
    let mut engine: HANDLE = null_mut();
    if unsafe { FwpmEngineOpen0(null(), RPC_C_AUTHN_WINNT, null(), null(), &mut engine) } != 0 {
        return false;
    }
    let mut p: *mut FWPM_SUBLAYER0 = null_mut();
    let rc = unsafe { FwpmSubLayerGetByKey0(engine, &SUBLAYER_KEY, &mut p) };
    unsafe {
        if !p.is_null() {
            FwpmFreeMemory0(&mut p as *mut _ as *mut *mut c_void);
        }
        FwpmEngineClose0(engine);
    }
    rc == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn error_text() {
        assert!(describe_error(5).contains("administrator"));
        assert!(describe_error(0x8032_0009).contains("already exists"));
        assert_eq!(describe_error(0x1234), "error 0x00001234");
    }

    #[test]
    fn guid_compare() {
        assert!(guid_eq(&SUBLAYER_KEY, &SUBLAYER_KEY));
        assert!(!guid_eq(&SUBLAYER_KEY, &FWPM_LAYER_ALE_AUTH_CONNECT_V4));
    }

    #[test]
    fn layers_cover_both_directions_and_families() {
        assert!(LAYERS.iter().any(|l| l.dir == Dir::Out && !l.v6));
        assert!(LAYERS.iter().any(|l| l.dir == Dir::Out && l.v6));
        assert!(LAYERS.iter().any(|l| l.dir == Dir::In && !l.v6));
        assert!(LAYERS.iter().any(|l| l.dir == Dir::In && l.v6));
    }

    /// App IDs resolve without admin rights; useful to check path handling.
    #[test]
    fn app_id_for_system_binary() {
        let cmd = Path::new(&std::env::var("SystemRoot").unwrap()).join("System32").join("cmd.exe");
        let id = AppId::from_path(&cmd).expect("app id");
        let dp = id.device_path();
        assert!(dp.starts_with("\\device\\"), "{dp}");
        assert!(dp.ends_with("\\windows\\system32\\cmd.exe"), "{dp}");
        assert!(AppId::from_path(Path::new("C:\\definitely\\not\\here.exe")).is_err());
    }
}
