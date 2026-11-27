#![windows_subsystem = "windows"]
//! VelvetRope: only the programs on your list may use the internet.
//!
//!   VelvetRope.exe                     open the window (or show the running copy)
//!   VelvetRope.exe --autostart         started by the logon task (tray only)
//!   VelvetRope.exe --restore [--quiet] emergency: restore normal internet now
//!   VelvetRope.exe --refresh-autostart re-create the logon task (installer)
//!   VelvetRope.exe --test-lock <seconds> <exe>...
//!                                      allow only <exe> for N seconds, then exit
//!                                      (used to verify blocking; see README)

mod netinfo;
mod rules;
mod settings;
mod system;
mod util;
mod wfp;

use serde_json::{json, Value};
use settings::{CloseAction, Settings};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;
use tao::dpi::LogicalSize;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy};
use tao::platform::windows::{IconExtWindows, WindowBuilderExtWindows};
use tao::window::{Icon as WinIcon, WindowBuilder};
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon as TrayIco, MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use wry::{DragDropEvent, WebViewBuilder};

const INDEX_HTML: &str = include_str!("../ui/index.html");
const REPO_URL: &str = "https://github.com/AMOvx/VelvetRope";

#[derive(Debug)]
enum UserEvent {
    Js(String),
    Show,
    Hide,
    Quit,
    /// Blocking on/off changed: update tray icon, tooltip and menu.
    State { active: bool, tooltip: String },
    /// Open the file picker (must run on the UI thread to be owned by the window).
    Pick(Value),
}

type Proxy = EventLoopProxy<UserEvent>;

struct App {
    settings: Mutex<Settings>,
    /// Open WFP session while blocking is on. Dropping it removes every filter.
    fw: Mutex<Option<wfp::Firewall>>,
    active: AtomicBool,
    last: Mutex<Value>,
    /// Latest network scan and its fingerprint (rules were built from it).
    net: Mutex<netinfo::NetSnapshot>,
    net_fp: Mutex<String>,
}

fn scan_network() -> netinfo::NetSnapshot {
    netinfo::scan(&system::running_exe_paths())
}

fn short_name(p: &str) -> String {
    std::path::Path::new(p).file_name().map(|f| f.to_string_lossy().to_string()).unwrap_or_else(|| p.to_string())
}

/// What the UI shows in the "Network" panel.
fn network_json(n: &netinfo::NetSnapshot) -> Value {
    let adapters: Vec<Value> = n
        .adapters
        .iter()
        .map(|a| {
            json!({
                "name": a.name,
                "description": a.description,
                "tunnel": a.tunnel,
                "v4": a.v4.iter().map(|(ip, p)| format!("{}/{}", netinfo::fmt_v4(*ip), p)).collect::<Vec<_>>(),
                "gateway": a.gateways_v4.first().map(|g| netinfo::fmt_v4(*g)),
            })
        })
        .collect();
    json!({
        "adapters": adapters,
        "tunnel_apps": n.tunnel_apps.iter().map(|p| short_name(p)).collect::<Vec<_>>(),
        "proxy_apps": n.proxy_apps.iter().map(|p| short_name(p)).collect::<Vec<_>>(),
        "endpoints": n.vpn_endpoints_v4.iter().map(|e| netinfo::fmt_v4(*e)).collect::<Vec<_>>(),
    })
}

fn emit(px: &Proxy, event: &str, payload: Value) {
    let js = format!("window.vr && window.vr.on({}, {});", json!(event), payload);
    let _ = px.send_event(UserEvent::Js(js));
}

fn log(px: &Proxy, level: &str, msg: impl Into<String>) {
    let m = msg.into();
    util::log_file(&m);
    emit(px, "log", json!({ "t": util::clock(), "level": level, "msg": m }));
}

// ----------------------------------------------------------- blocking core --

fn status(app: &App) -> Value {
    let s = app.settings.lock().unwrap();
    let enabled = s.apps.iter().filter(|a| a.enabled).count();
    json!({
        "active": app.active.load(Ordering::SeqCst),
        "enabled_apps": enabled,
        "last": app.last.lock().unwrap().clone(),
    })
}

fn tooltip(app: &App) -> String {
    if app.active.load(Ordering::SeqCst) {
        let n = app.last.lock().unwrap()["allowed"].as_u64().unwrap_or(0);
        format!("VelvetRope: blocking ON, {n} app{} allowed", if n == 1 { "" } else { "s" })
    } else {
        "VelvetRope: off, normal internet".to_string()
    }
}

fn publish_state(app: &App, px: &Proxy) {
    let _ = px.send_event(UserEvent::State { active: app.active.load(Ordering::SeqCst), tooltip: tooltip(app) });
    emit(px, "status", status(app));
}

/// Turn blocking on (or re-apply the current list while it is on).
fn enable(app: &App, px: &Proxy) -> Result<(), String> {
    let net = scan_network();
    let (policy, report) = rules::build_policy(&app.settings.lock().unwrap(), &net);
    for m in &report.missing {
        log(px, "warn", format!("Skipped (file not found): {m}"));
    }
    let mut guard = app.fw.lock().unwrap();
    if guard.is_none() {
        *guard = Some(wfp::Firewall::open()?);
    }
    let fw = guard.as_mut().unwrap();
    let was_on = fw.is_active();
    let r = fw.apply(&policy)?;
    drop(guard);
    for (p, e) in &r.failed {
        log(px, "warn", format!("Could not allow {p}: {e}"));
    }
    app.active.store(true, Ordering::SeqCst);
    *app.last.lock().unwrap() = json!({
        "allowed": r.allowed,
        "filters": r.filters,
        "helpers": report.from_folders,
        "missing": report.missing.len(),
        "failed": r.failed.len(),
        "since": util::clock(),
        "tunnels": report.tunnels,
        "auto_apps": report.auto_apps.iter().map(|p| short_name(p)).collect::<Vec<_>>(),
    });
    if !report.auto_apps.is_empty() {
        let names: Vec<String> = report.auto_apps.iter().map(|p| short_name(p)).collect();
        log(px, "info", format!("Kept working automatically (VPN / booster / proxy): {}", names.join(", ")));
    }
    if !report.tunnels.is_empty() {
        log(px, "info", format!("Tunnel adapter(s) up: {}. Their traffic stays filtered per program.", report.tunnels.join(", ")));
    }
    *app.net_fp.lock().unwrap() = net.fingerprint();
    *app.net.lock().unwrap() = net;
    emit(px, "network", network_json(&app.net.lock().unwrap()));
    {
        let mut s = app.settings.lock().unwrap();
        if !s.was_active {
            s.was_active = true;
            s.save();
        }
    }
    let extra = if report.from_folders > 0 { format!(" (+{} helper exe(s) from their folders)", report.from_folders) } else { String::new() };
    let msg = if r.allowed == 0 {
        "Blocking ON: no programs are allowed, the whole PC is offline".to_string()
    } else {
        format!("Blocking {}: only {} program(s) may use the internet{extra}", if was_on { "updated" } else { "ON" }, r.allowed)
    };
    log(px, "on", msg);
    publish_state(app, px);
    Ok(())
}

/// Turn blocking off. Closing the dynamic session removes every filter, so
/// this cannot leave anything behind.
fn disable(app: &App, px: &Proxy, reason: &str) {
    let had = app.fw.lock().unwrap().take().is_some();
    app.active.store(false, Ordering::SeqCst);
    {
        let mut s = app.settings.lock().unwrap();
        if s.was_active {
            s.was_active = false;
            s.save();
        }
    }
    if had {
        log(px, "off", format!("Blocking OFF: normal internet restored{reason}"));
    }
    publish_state(app, px);
}

fn reapply_if_active(app: &App, px: &Proxy) {
    if app.active.load(Ordering::SeqCst) {
        if let Err(e) = enable(app, px) {
            log(px, "error", format!("Could not update the rules: {e}"));
        }
    }
}

/// Every few seconds, make sure our filters still exist. If the Base
/// Filtering Engine was restarted the session is gone (= normal internet);
/// re-apply so the user's choice keeps holding, or report it off.
fn spawn_watchdog(app: Arc<App>, px: Proxy) {
    thread::spawn(move || loop {
        thread::sleep(Duration::from_secs(4));
        if !app.active.load(Ordering::SeqCst) {
            continue;
        }
        let intact = app.fw.lock().unwrap().as_ref().map(|f| f.is_intact()).unwrap_or(false);
        if intact {
            // Adapters, VPNs, boosters or proxies changed? Rebuild so the new
            // setup keeps working (and nothing new slips through).
            let net = scan_network();
            if net.fingerprint() != *app.net_fp.lock().unwrap() {
                log(&px, "info", "Network changed (adapter, VPN, booster or proxy). Updating the rules…");
                if let Err(e) = enable(&app, &px) {
                    log(&px, "error", format!("Could not update the rules: {e}"));
                }
            }
            continue;
        }
        {
            log(&px, "warn", "The Windows filter engine dropped VelvetRope's rules (service restart?). Re-applying…");
            app.fw.lock().unwrap().take();
            if let Err(e) = enable(&app, &px) {
                app.active.store(false, Ordering::SeqCst);
                log(&px, "error", format!("Could not re-apply, blocking is OFF: {e}"));
                publish_state(&app, &px);
            }
        }
    });
}

// --------------------------------------------------------------- the list --

fn resolve_shortcut(path: &str) -> Option<String> {
    let ps = format!("(New-Object -ComObject WScript.Shell).CreateShortcut('{}').TargetPath", path.replace('\'', "''"));
    let r = util::run_hidden("powershell.exe", &["-NoProfile", "-NonInteractive", "-Command", &ps]);
    let t = r.stdout.trim().to_string();
    if r.ok && !t.is_empty() {
        Some(t)
    } else {
        None
    }
}

/// Add programs to the list. Accepts .exe files and shortcuts to them.
fn add_paths(app: &App, px: &Proxy, paths: &[String]) -> Value {
    let mut added = Vec::new();
    let mut rejected = Vec::new();
    for raw in paths {
        let mut p = raw.trim().trim_matches('"').to_string();
        if p.to_lowercase().ends_with(".lnk") {
            match resolve_shortcut(&p) {
                Some(t) => p = t,
                None => {
                    rejected.push(json!({ "path": raw, "why": "shortcut has no target" }));
                    continue;
                }
            }
        }
        let pb = PathBuf::from(&p);
        if !pb.extension().map(|e| e.eq_ignore_ascii_case("exe")).unwrap_or(false) {
            rejected.push(json!({ "path": raw, "why": "not an .exe program" }));
            continue;
        }
        if !pb.is_file() {
            rejected.push(json!({ "path": raw, "why": "file not found" }));
            continue;
        }
        let name = system::display_name(&p);
        if app.settings.lock().unwrap().add_app(&p, name.clone()) {
            log(px, "info", format!("Added to the list: {name} ({p})"));
            added.push(p);
        } else {
            rejected.push(json!({ "path": raw, "why": "already on the list" }));
        }
    }
    if !added.is_empty() {
        app.settings.lock().unwrap().save();
        reapply_if_active(app, px);
    }
    let apps = app.settings.lock().unwrap().apps.clone();
    emit(px, "apps", json!(apps));
    json!({ "added": added, "rejected": rejected, "apps": apps })
}

// --------------------------------------------------------------------- IPC --

fn handle(app: &Arc<App>, px: &Proxy, msg: &Value) -> Result<Value, String> {
    let cmd = msg["cmd"].as_str().unwrap_or("");
    let save = |f: &dyn Fn(&mut Settings)| {
        let mut s = app.settings.lock().unwrap();
        f(&mut s);
        s.save();
        s.clone()
    };
    match cmd {
        "init" => {
            let s = app.settings.lock().unwrap().clone();
            Ok(json!({
                "version": util::APP_VERSION,
                "settings": s,
                "status": status(app),
                "admin": util::is_admin(),
                "autostart": system::autostart_enabled(),
                "log_path": util::log_path(),
                "data_dir": util::data_dir(),
            }))
        }
        "status" => Ok(status(app)),
        "network" => {
            let n = scan_network();
            let v = network_json(&n);
            *app.net.lock().unwrap() = n;
            Ok(v)
        }
        "running" => Ok(json!(system::running_apps())),
        "add" => {
            let paths: Vec<String> = serde_json::from_value(msg["paths"].clone()).unwrap_or_default();
            Ok(add_paths(app, px, &paths))
        }
        "remove" => {
            let path = msg["path"].as_str().unwrap_or("");
            let s = save(&|s| {
                s.remove_app(path);
            });
            log(px, "info", format!("Removed from the list: {path}"));
            reapply_if_active(app, px);
            Ok(json!(s.apps))
        }
        "update_app" => {
            let path = msg["path"].as_str().unwrap_or("").to_string();
            let enabled = msg["enabled"].as_bool();
            let folder = msg["include_folder"].as_bool();
            let s = save(&|s| {
                if let Some(a) = s.find_app_mut(&path) {
                    if let Some(e) = enabled {
                        a.enabled = e;
                    }
                    if let Some(f) = folder {
                        a.include_folder = f;
                    }
                }
            });
            reapply_if_active(app, px);
            Ok(json!(s.apps))
        }
        "set_active" => {
            if msg["on"].as_bool().unwrap_or(false) {
                enable(app, px)?;
            } else {
                disable(app, px, "");
            }
            Ok(status(app))
        }
        "restore" => {
            emergency_restore_inprocess(app, px);
            Ok(status(app))
        }
        "settings_set" => {
            let v = &msg["settings"];
            if let Some(b) = v["start_with_windows"].as_bool() {
                system::set_autostart(b)?;
                log(px, "info", if b { "VelvetRope will start with Windows (in the tray, no UAC prompt)" } else { "Start with Windows turned off" });
            }
            let s = save(&|s| {
                if let Ok(c) = serde_json::from_value::<CloseAction>(v["close_action"].clone()) {
                    s.close_action = c;
                }
                for (k, slot) in [
                    ("start_with_windows", &mut s.start_with_windows),
                    ("start_minimized", &mut s.start_minimized),
                    ("resume_after_restart", &mut s.resume_after_restart),
                    ("allow_lan", &mut s.allow_lan),
                    ("allow_dns", &mut s.allow_dns),
                    ("keep_tunnels", &mut s.keep_tunnels),
                    ("first_run_done", &mut s.first_run_done),
                ] {
                    if let Some(b) = v[k].as_bool() {
                        *slot = b;
                    }
                }
                if let Some(t) = v["theme"].as_str() {
                    s.theme = t.to_string();
                }
            });
            if v.get("allow_lan").is_some() || v.get("allow_dns").is_some() || v.get("keep_tunnels").is_some() {
                reapply_if_active(app, px);
            }
            Ok(json!({ "settings": s, "autostart": system::autostart_enabled() }))
        }
        "open" => {
            match msg["what"].as_str().unwrap_or("") {
                "logs" => util::open_external(&util::logs_dir().to_string_lossy()),
                "github" => util::open_external(REPO_URL),
                "folder" => {
                    let p = PathBuf::from(msg["path"].as_str().unwrap_or(""));
                    if let Some(d) = p.parent() {
                        util::open_external(&d.to_string_lossy());
                    }
                }
                _ => return Err("unknown target".into()),
            }
            Ok(json!(true))
        }
        "close_choice" => {
            let to_tray = msg["action"].as_str() == Some("tray");
            if msg["remember"].as_bool().unwrap_or(false) {
                save(&|s| s.close_action = if to_tray { CloseAction::Tray } else { CloseAction::Quit });
            }
            let _ = px.send_event(if to_tray { UserEvent::Hide } else { UserEvent::Quit });
            Ok(json!(true))
        }
        "hide" => {
            let _ = px.send_event(UserEvent::Hide);
            Ok(json!(true))
        }
        "quit" => {
            let _ = px.send_event(UserEvent::Quit);
            Ok(json!(true))
        }
        _ => Err(format!("unknown command {cmd}")),
    }
}

fn reply(px: &Proxy, id: &Value, r: Result<Value, String>) {
    let v = match r {
        Ok(data) => json!({ "id": id, "ok": true, "data": data }),
        Err(e) => json!({ "id": id, "ok": false, "error": e }),
    };
    emit(px, "reply", v);
}

fn emergency_restore_inprocess(app: &App, px: &Proxy) {
    disable(app, px, "");
    match wfp::purge_leftovers() {
        Ok(n) if n > 0 => log(px, "off", format!("Removed {n} leftover filter(s)")),
        Ok(_) => {}
        Err(e) => log(px, "warn", e),
    }
    if let Some(m) = system::cleanup_legacy_firewall() {
        log(px, "off", m);
    }
    log(px, "off", "Emergency restore complete: normal internet for every program");
}

// --------------------------------------------------------- CLI modes ------

fn message(title: &str, text: &str, error: bool) {
    rfd::MessageDialog::new()
        .set_title(title)
        .set_description(text)
        .set_level(if error { rfd::MessageLevel::Error } else { rfd::MessageLevel::Info })
        .show();
}

/// `--restore`: works even if the main window is frozen or gone.
fn cli_restore(quiet: bool) {
    util::log_file("Emergency restore requested (--restore)");
    let killed = system::kill_other_instances();
    let purged = wfp::purge_leftovers();
    let legacy = system::cleanup_legacy_firewall();
    let mut s = Settings::load();
    s.was_active = false;
    s.save();
    let mut lines = vec!["Normal internet is restored for every program.".to_string()];
    if killed > 0 {
        lines.push(format!("Closed {killed} running VelvetRope window(s)."));
    }
    match purged {
        Ok(n) if n > 0 => lines.push(format!("Removed {n} leftover filter(s).")),
        Ok(_) => {}
        Err(e) => lines.push(format!("Note: {e}")),
    }
    if let Some(l) = legacy {
        lines.push(format!("Also fixed: {l}."));
    }
    let text = lines.join("\n");
    util::log_file(&text.replace('\n', " "));
    if !quiet {
        message("VelvetRope: internet restored", &text, false);
    }
}

/// `--test-lock <seconds> <exe>...`: verification helper. Allows only the given
/// programs for N seconds (max 300), writes progress to the log, then exits;
/// exiting closes the session, which restores normal internet.
fn cli_test_lock(args: &[String]) -> i32 {
    let secs: u64 = args.first().and_then(|s| s.parse().ok()).unwrap_or(20).min(300);
    // Same policy builder as the app: the given programs plus automatic
    // adapter / VPN / proxy handling with default settings.
    let mut s = Settings::default();
    for a in args.iter().skip(1) {
        s.add_app(a, short_name(a));
    }
    let net = scan_network();
    let (policy, report) = rules::build_policy(&s, &net);
    util::log_file(&format!(
        "TEST-LOCK policy: exes={:?} lan_v4={} endpoints={:?} kernel_udp={} tunnels={:?} auto={:?} missing={:?}",
        policy.exes,
        policy.lan_v4.len(),
        net.vpn_endpoints_v4.iter().map(|e| netinfo::fmt_v4(*e)).collect::<Vec<_>>(),
        policy.kernel_udp,
        report.tunnels,
        report.auto_apps,
        report.missing
    ));
    let mut fw = match wfp::Firewall::open() {
        Ok(f) => f,
        Err(e) => {
            util::log_file(&format!("TEST-LOCK failed to open: {e}"));
            return 2;
        }
    };
    match fw.apply(&policy) {
        Ok(r) => util::log_file(&format!("TEST-LOCK ON for {secs}s: {} allowed, {} filters, failed {:?}", r.allowed, r.filters, r.failed)),
        Err(e) => {
            util::log_file(&format!("TEST-LOCK apply failed: {e}"));
            return 3;
        }
    }
    let marker = util::data_dir().join("test-lock.active");
    let _ = std::fs::write(&marker, util::timestamp());
    thread::sleep(Duration::from_secs(secs));
    drop(fw);
    let _ = std::fs::remove_file(&marker);
    util::log_file("TEST-LOCK OFF: session closed, normal internet");
    0
}

// -------------------------------------------------------- single instance --

fn single_instance() -> bool {
    use windows_sys::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS};
    use windows_sys::Win32::System::Threading::{CreateMutexW, OpenEventW, SetEvent, EVENT_MODIFY_STATE};
    let name = util::wide("Local\\VelvetRope.Instance");
    unsafe {
        let h = CreateMutexW(std::ptr::null(), 0, name.as_ptr());
        if !h.is_null() && GetLastError() == ERROR_ALREADY_EXISTS {
            let ev = util::wide("Local\\VelvetRope.Show");
            let e = OpenEventW(EVENT_MODIFY_STATE, 0, ev.as_ptr());
            if !e.is_null() {
                SetEvent(e);
            }
            return false;
        }
        // The mutex handle is intentionally kept for the process lifetime.
    }
    true
}

fn listen_for_second_instance(px: Proxy) {
    use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject, INFINITE};
    thread::spawn(move || unsafe {
        let ev = util::wide("Local\\VelvetRope.Show");
        let h = CreateEventW(std::ptr::null(), 0, 0, ev.as_ptr());
        if h.is_null() {
            return;
        }
        loop {
            if WaitForSingleObject(h, INFINITE) == 0 {
                let _ = px.send_event(UserEvent::Show);
            }
        }
    });
}

// -------------------------------------------------------------------- main --

fn main() {
    let args: Vec<String> = std::env::args().collect();
    std::panic::set_hook(Box::new(|info| util::log_file(&format!("PANIC: {info}"))));

    if args.iter().any(|a| a == "--restore") {
        cli_restore(args.iter().any(|a| a == "--quiet"));
        return;
    }
    if args.iter().any(|a| a == "--refresh-autostart") {
        // Used by the installer after an update: re-create the logon task for this exe.
        if let Err(e) = system::set_autostart(true) {
            util::log_file(&e);
        }
        return;
    }
    if let Some(i) = args.iter().position(|a| a == "--test-lock") {
        std::process::exit(cli_test_lock(&args[i + 1..]));
    }
    if !single_instance() {
        return;
    }
    if !util::is_admin() {
        message("VelvetRope", "VelvetRope needs administrator rights to control network access.\n\nRight-click it and choose \"Run as administrator\".", true);
        return;
    }
    util::log_file(&format!("VelvetRope {} starting ({})", util::APP_VERSION, util::exe_path().display()));

    let autostart = args.iter().any(|a| a == "--autostart" || a == "--minimized");
    let settings = Settings::load();
    let start_hidden = autostart && settings.start_minimized && settings.first_run_done;
    let resume = settings.was_active && settings.resume_after_restart;
    let was_left_on = settings.was_active && !settings.resume_after_restart;

    let app = Arc::new(App {
        settings: Mutex::new(settings),
        fw: Mutex::new(None),
        active: AtomicBool::new(false),
        last: Mutex::new(json!({})),
        net: Mutex::new(netinfo::NetSnapshot::default()),
        net_fp: Mutex::new(String::new()),
    });

    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();
    listen_for_second_instance(proxy.clone());

    // ---- tray
    let menu = Menu::new();
    let m_open = MenuItem::new("Open VelvetRope", true, None);
    let m_toggle = MenuItem::new("Turn blocking on", true, None);
    let m_restore = MenuItem::new("Restore normal internet now", true, None);
    let m_quit = MenuItem::new("Quit (restores normal internet)", true, None);
    let _ = menu.append_items(&[
        &m_open,
        &PredefinedMenuItem::separator(),
        &m_toggle,
        &m_restore,
        &PredefinedMenuItem::separator(),
        &m_quit,
    ]);
    let ids = (m_open.id().clone(), m_toggle.id().clone(), m_restore.id().clone(), m_quit.id().clone());
    let icon_off = TrayIco::from_resource(1, None).ok();
    let icon_on = TrayIco::from_resource(2, None).ok();
    let mut tb = TrayIconBuilder::new().with_menu(Box::new(menu)).with_menu_on_left_click(false).with_tooltip(tooltip(&app));
    if let Some(i) = icon_off.clone() {
        tb = tb.with_icon(i);
    }
    let tray = tb.build().ok();

    {
        let px = proxy.clone();
        let app = Arc::clone(&app);
        MenuEvent::set_event_handler(Some(move |e: MenuEvent| {
            let (open, toggle, restore, quit) = &ids;
            if e.id == *open {
                let _ = px.send_event(UserEvent::Show);
            } else if e.id == *quit {
                let _ = px.send_event(UserEvent::Quit);
            } else if e.id == *toggle {
                let (a, p) = (Arc::clone(&app), px.clone());
                thread::spawn(move || {
                    if a.active.load(Ordering::SeqCst) {
                        disable(&a, &p, " (from the tray)");
                    } else if let Err(err) = enable(&a, &p) {
                        log(&p, "error", format!("Could not turn blocking on: {err}"));
                        let _ = p.send_event(UserEvent::Show);
                    }
                });
            } else if e.id == *restore {
                let (a, p) = (Arc::clone(&app), px.clone());
                thread::spawn(move || emergency_restore_inprocess(&a, &p));
            }
        }));
    }
    {
        let px = proxy.clone();
        TrayIconEvent::set_event_handler(Some(move |e: TrayIconEvent| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = e {
                let _ = px.send_event(UserEvent::Show);
            }
        }));
    }

    // ---- window (icon from the exe's own resource so it is never blank)
    let icon_big = WinIcon::from_resource(1, None).ok();
    let window = WindowBuilder::new()
        .with_title("VelvetRope")
        .with_inner_size(LogicalSize::new(1080.0, 740.0))
        .with_min_inner_size(LogicalSize::new(860.0, 600.0))
        .with_visible(!start_hidden)
        .with_window_icon(icon_big.clone())
        .with_taskbar_icon(icon_big)
        .build(&event_loop)
        .expect("window");

    let mut ctx = wry::WebContext::new(Some(util::data_dir().join("WebView2")));
    let ipc_app = Arc::clone(&app);
    let ipc_px = proxy.clone();
    let drop_app = Arc::clone(&app);
    let drop_px = proxy.clone();
    let webview = WebViewBuilder::with_web_context(&mut ctx)
        .with_html(INDEX_HTML)
        .with_background_color((20, 17, 23, 255))
        .with_drag_drop_handler(move |e| {
            if let DragDropEvent::Drop { paths, .. } = e {
                let list: Vec<String> = paths.iter().map(|p| p.to_string_lossy().to_string()).collect();
                let (a, p) = (Arc::clone(&drop_app), drop_px.clone());
                thread::spawn(move || {
                    let r = add_paths(&a, &p, &list);
                    emit(&p, "added", r);
                });
            }
            true
        })
        .with_ipc_handler(move |req| {
            let body = req.body().to_string();
            let Ok(msg) = serde_json::from_str::<Value>(&body) else { return };
            if msg["cmd"] == "pick" {
                let _ = ipc_px.send_event(UserEvent::Pick(msg["id"].clone()));
                return;
            }
            let app = Arc::clone(&ipc_app);
            let px = ipc_px.clone();
            thread::spawn(move || {
                let r = handle(&app, &px, &msg);
                reply(&px, &msg["id"], r);
            });
        })
        .build(&window)
        .expect("Microsoft Edge WebView2 Runtime is required");

    // ---- startup state
    {
        let (a, p) = (Arc::clone(&app), proxy.clone());
        thread::spawn(move || {
            if wfp::sublayer_exists() {
                if let Ok(n) = wfp::purge_leftovers() {
                    log(&p, "warn", format!("Removed {n} leftover filter(s) from an earlier session"));
                }
            }
            let marker = util::data_dir().join("legacy-checked");
            if !marker.exists() {
                if let Some(m) = system::cleanup_legacy_firewall() {
                    log(&p, "warn", format!("Fixed settings left by the old Internet Controller: {m}"));
                }
                let _ = std::fs::write(&marker, util::timestamp());
            }
            if resume {
                log(&p, "info", "Blocking was on before the restart and \"Keep blocking after restart\" is set: turning it back on");
                if let Err(e) = enable(&a, &p) {
                    log(&p, "error", format!("Could not turn blocking back on: {e}"));
                }
            } else if was_left_on {
                let mut s = a.settings.lock().unwrap();
                s.was_active = false;
                s.save();
                drop(s);
                log(&p, "info", "Blocking was on when VelvetRope last closed. It is off now: normal internet.");
            }
            publish_state(&a, &p);
        });
    }
    spawn_watchdog(Arc::clone(&app), proxy.clone());

    let la = Arc::clone(&app);
    let lpx = proxy.clone();
    event_loop.run(move |event, _, flow| {
        *flow = ControlFlow::Wait;
        let quit = |flow: &mut ControlFlow| {
            let had = la.fw.lock().unwrap().take().is_some();
            util::log_file(if had { "VelvetRope exited: blocking removed, normal internet" } else { "VelvetRope exited" });
            *flow = ControlFlow::Exit;
        };
        match event {
            Event::UserEvent(UserEvent::Js(s)) => {
                let _ = webview.evaluate_script(&s);
            }
            Event::UserEvent(UserEvent::Show) => {
                let _ = webview.evaluate_script("window.vr && window.vr.on('rescan', null);");
                window.set_visible(true);
                window.set_minimized(false);
                window.set_focus();
            }
            Event::UserEvent(UserEvent::Hide) => window.set_visible(false),
            Event::UserEvent(UserEvent::State { active, tooltip }) => {
                if let Some(tr) = &tray {
                    let _ = tr.set_tooltip(Some(&tooltip));
                    let _ = tr.set_icon(if active { icon_on.clone() } else { icon_off.clone() });
                }
                m_toggle.set_text(if active { "Turn blocking off" } else { "Turn blocking on" });
                window.set_title(if active { "VelvetRope: blocking on" } else { "VelvetRope" });
            }
            Event::UserEvent(UserEvent::Pick(id)) => {
                let files = rfd::FileDialog::new()
                    .set_title("Choose programs that may use the internet")
                    .add_filter("Programs", &["exe"])
                    .set_parent(&window)
                    .pick_files()
                    .unwrap_or_default();
                let paths: Vec<String> = files.iter().map(|p| p.to_string_lossy().to_string()).collect();
                let (a, p) = (Arc::clone(&la), lpx.clone());
                thread::spawn(move || {
                    let r = add_paths(&a, &p, &paths);
                    reply(&p, &id, Ok(r));
                });
            }
            Event::UserEvent(UserEvent::Quit) => quit(flow),
            Event::WindowEvent { event: WindowEvent::CloseRequested, .. } => {
                let action = la.settings.lock().unwrap().close_action;
                match action {
                    CloseAction::Tray => window.set_visible(false),
                    CloseAction::Quit => quit(flow),
                    CloseAction::Ask => {
                        let _ = webview.evaluate_script("window.vr && window.vr.on('close_prompt', null);");
                    }
                }
            }
            _ => {}
        }
    });
}
