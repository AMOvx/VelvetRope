#![windows_subsystem = "windows"]

mod network;

use network::NetworkController;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::thread;
use tao::dpi::LogicalSize;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tao::window::WindowBuilder;
use tray_icon::menu::{Menu, MenuEvent, MenuItem};
use tray_icon::{Icon as TrayIconImg, MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use wry::WebViewBuilder;

const INDEX_HTML: &str = include_str!("../ui/index.html");

#[derive(Debug)]
enum UserEvent {
    EvalJs(String),
    TrayShow,
    TrayRestoreNormal,
    TrayQuit,
}

#[derive(Deserialize)]
#[serde(tag = "cmd")]
enum IpcCommand {
    #[serde(rename = "get_status")]
    GetStatus,
    #[serde(rename = "get_running_apps")]
    GetRunningApps,
    #[serde(rename = "browse_exes")]
    BrowseExes,
    #[serde(rename = "lock_internet")]
    LockInternet { paths: Vec<String>, allow_dns: bool },
    #[serde(rename = "return_normal_internet")]
    ReturnNormalInternet,
    #[serde(rename = "apply_net_tweaks")]
    ApplyNetTweaks,
}

#[derive(Serialize)]
struct NetStatusPayload {
    locked: bool,
}

fn push_event(proxy: &tao::event_loop::EventLoopProxy<UserEvent>, name: &str, payload: &impl Serialize) {
    if let Ok(json) = serde_json::to_string(payload) {
        let js = format!(
            "window.__onRustEvent && window.__onRustEvent({}, {});",
            serde_json::to_string(name).unwrap(),
            json
        );
        let _ = proxy.send_event(UserEvent::EvalJs(js));
    }
}

fn push_log(proxy: &tao::event_loop::EventLoopProxy<UserEvent>, msg: impl Into<String>) {
    let s = msg.into();
    push_event(proxy, "log", &s);
}

fn main() {
    let net = Arc::new(NetworkController::new());
    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();

    // System Tray with embedded Blue Shield Icon Resource #1
    let tray_menu = Menu::new();
    let item_open = MenuItem::new("Open Internet Controller", true, None);
    let item_normal = MenuItem::new("Return to Normal Internet", true, None);
    let item_quit = MenuItem::new("Quit Completely", true, None);
    let open_id = item_open.id().clone();
    let normal_id = item_normal.id().clone();
    let quit_id = item_quit.id().clone();
    let _ = tray_menu.append(&item_open);
    let _ = tray_menu.append(&item_normal);
    let _ = tray_menu.append(&item_quit);

    let tray_icon = TrayIconImg::from_resource(1, Some((32, 32))).ok();
    let mut tray_builder = TrayIconBuilder::new()
        .with_menu(Box::new(tray_menu))
        .with_tooltip("Internet Controller — by AMOx (Zero-Resource Tray Mode)");
    if let Some(ico) = tray_icon {
        tray_builder = tray_builder.with_icon(ico);
    }
    let _tray = tray_builder.build().ok();

    {
        let px = proxy.clone();
        MenuEvent::set_event_handler(Some(move |ev: MenuEvent| {
            if ev.id == open_id {
                let _ = px.send_event(UserEvent::TrayShow);
            } else if ev.id == normal_id {
                let _ = px.send_event(UserEvent::TrayRestoreNormal);
            } else if ev.id == quit_id {
                let _ = px.send_event(UserEvent::TrayQuit);
            }
        }));
    }
    {
        let px = proxy.clone();
        TrayIconEvent::set_event_handler(Some(move |ev: TrayIconEvent| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = ev
            {
                let _ = px.send_event(UserEvent::TrayShow);
            }
        }));
    }

    let window = WindowBuilder::new()
        .with_title("Internet Controller — by AMOx")
        .with_inner_size(LogicalSize::new(1040.0, 760.0))
        .with_min_inner_size(LogicalSize::new(900.0, 650.0))
        .build(&event_loop)
        .expect("Failed to create window");

    let ipc_net = Arc::clone(&net);
    let ipc_proxy = proxy.clone();

    let mut web_ctx = {
        let base = std::env::var("LOCALAPPDATA").unwrap_or_else(|_| std::env::temp_dir().to_string_lossy().to_string());
        let data_dir = std::path::PathBuf::from(base).join("AMOx").join("InternetController").join("WebView2");
        let _ = std::fs::create_dir_all(&data_dir);
        wry::WebContext::new(Some(data_dir))
    };

    let webview = WebViewBuilder::with_web_context(&mut web_ctx)
        .with_html(INDEX_HTML)
        .with_ipc_handler(move |req| {
            let body = req.body().to_string();
            let n = Arc::clone(&ipc_net);
            let px = ipc_proxy.clone();
            thread::spawn(move || {
                let Ok(cmd) = serde_json::from_str::<IpcCommand>(&body) else {
                    return;
                };
                match cmd {
                    IpcCommand::GetStatus => {
                        push_event(&px, "net_status", &NetStatusPayload { locked: n.is_lockdown_active() });
                    }
                    IpcCommand::GetRunningApps => {
                        let apps = n.get_running_apps();
                        push_event(&px, "running_apps", &apps);
                    }
                    IpcCommand::BrowseExes => {
                        if let Some(files) = rfd::FileDialog::new()
                            .set_title("Select Game or Program Executables (.exe)")
                            .add_filter("Executables", &["exe"])
                            .pick_files()
                        {
                            let paths: Vec<String> = files
                                .into_iter()
                                .map(|p| p.to_string_lossy().to_string())
                                .collect();
                            push_event(&px, "browsed_exes", &paths);
                        }
                    }
                    IpcCommand::LockInternet { paths, allow_dns } => {
                        push_log(&px, "Activating Game-Only Internet Lockdown...");
                        for line in n.enable_game_only_internet(&paths, allow_dns) {
                            push_log(&px, line);
                        }
                        push_event(&px, "net_status", &NetStatusPayload { locked: n.is_lockdown_active() });
                    }
                    IpcCommand::ReturnNormalInternet => {
                        push_log(&px, "Restoring NORMAL Internet & network defaults...");
                        for line in n.return_to_normal() {
                            push_log(&px, line);
                        }
                        push_event(&px, "net_status", &NetStatusPayload { locked: n.is_lockdown_active() });
                    }
                    IpcCommand::ApplyNetTweaks => {
                        push_log(&px, "Applying low-latency gaming network tweaks...");
                        for line in n.apply_low_latency_tweaks() {
                            push_log(&px, line);
                        }
                    }
                }
            });
        })
        .build(&window)
        .expect("Failed to initialize WebView2");

    let loop_net = Arc::clone(&net);
    let loop_proxy = proxy.clone();

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        match event {
            Event::UserEvent(UserEvent::EvalJs(script)) => {
                let _ = webview.evaluate_script(&script);
            }
            Event::UserEvent(UserEvent::TrayShow) => {
                window.set_visible(true);
                window.set_minimized(false);
                window.set_focus();
                let _ = webview.evaluate_script("window.__setPaused && window.__setPaused(false);");
            }
            Event::UserEvent(UserEvent::TrayRestoreNormal) => {
                let n = Arc::clone(&loop_net);
                let px = loop_proxy.clone();
                thread::spawn(move || {
                    for line in n.return_to_normal() {
                        push_log(&px, line);
                    }
                    push_event(&px, "net_status", &NetStatusPayload { locked: n.is_lockdown_active() });
                });
            }
            Event::UserEvent(UserEvent::TrayQuit) => {
                if loop_net.is_lockdown_active() {
                    let choice = rfd::MessageDialog::new()
                        .set_title("Internet Lockdown Still Active")
                        .set_description("Game-Only Internet Lockdown is still ACTIVE.\n\nRestore NORMAL INTERNET before quitting?")
                        .set_buttons(rfd::MessageButtons::YesNoCancel)
                        .show();
                    match choice {
                        rfd::MessageDialogResult::Yes => {
                            let _ = loop_net.return_to_normal();
                            *control_flow = ControlFlow::Exit;
                        }
                        rfd::MessageDialogResult::No => {
                            *control_flow = ControlFlow::Exit;
                        }
                        _ => {}
                    }
                } else {
                    *control_flow = ControlFlow::Exit;
                }
            }
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                // Close (X) hides to System Tray & pauses all 3D shaders to 0% GPU/CPU!
                let _ = webview.evaluate_script("window.__setPaused && window.__setPaused(true);");
                window.set_visible(false);
            }
            Event::WindowEvent {
                event: WindowEvent::Focused(focused),
                ..
            } => {
                if !focused && window.is_minimized() {
                    let _ = webview.evaluate_script("window.__setPaused && window.__setPaused(true);");
                } else if focused {
                    let _ = webview.evaluate_script("window.__setPaused && window.__setPaused(false);");
                }
            }
            _ => {}
        }
    });
}
