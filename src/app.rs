//! Desktop app mode (built with `--features app`, started by double-clicking):
//! runs the proxy and UI in the background, opens the UI in the default
//! browser, and on macOS / Windows puts an icon in the menu bar / system tray
//! with Open, Open browser and Quit. Launching it again while it runs just
//! opens the UI. Errors go to `<data dir>/app.log` (and an alert on macOS).

use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::Result;

fn state_file(data_dir: &Path) -> PathBuf {
    data_dir.join("app.json")
}

/// Forget the running-instance record (on quit).
pub fn forget(data_dir: &Path) {
    let f = state_file(data_dir);
    if let Ok(s) = std::fs::read_to_string(&f) {
        if s.contains(&format!("\"pid\":{}", std::process::id())) {
            let _ = std::fs::remove_file(f);
        }
    }
}

/// Minimal local HTTP request to our own UI (no client needed).
fn local_http(ui: SocketAddr, method: &str, path: &str) -> Option<String> {
    let mut s = TcpStream::connect_timeout(&ui, Duration::from_millis(800)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
    let body = if method == "POST" { "{}" } else { "" };
    write!(s, "{method} {path} HTTP/1.1\r\nHost: {ui}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).ok()?;
    let mut out = String::new();
    s.read_to_string(&mut out).ok()?;
    Some(out)
}

/// The UI address of an instance that is already running, if any.
fn running_instance(data_dir: &Path) -> Option<SocketAddr> {
    let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(state_file(data_dir)).ok()?).ok()?;
    let ui: SocketAddr = v["ui"].as_str()?.parse().ok()?;
    local_http(ui, "GET", "/api/info").filter(|r| r.contains("leaf_spki_sha256")).map(|_| ui)
}

pub fn open_url(url: &str) {
    if std::env::var_os("STROBES_NO_BROWSER").is_some() {
        return; // tests and headless use
    }
    #[cfg(target_os = "macos")]
    let r = std::process::Command::new("open").arg(url).spawn();
    #[cfg(windows)]
    let r = {
        use std::os::windows::process::CommandExt;
        // CREATE_NO_WINDOW: no console flash.
        std::process::Command::new("cmd").args(["/C", "start", "", url]).creation_flags(0x0800_0000).spawn()
    };
    #[cfg(not(any(target_os = "macos", windows)))]
    let r = std::process::Command::new("xdg-open").arg(url).spawn();
    if let Err(e) = r {
        eprintln!("could not open {url}: {e}");
    }
}

/// Report a fatal startup error where a double-clicked app can show it.
fn fatal(data_dir: &Path, msg: &str) -> ! {
    let _ = std::fs::create_dir_all(data_dir);
    let _ = std::fs::write(data_dir.join("app.log"), format!("Strobes Proxy could not start:\n{msg}\n"));
    eprintln!("Strobes Proxy could not start: {msg}");
    #[cfg(target_os = "macos")]
    {
        let text = msg.replace('\\', "\\\\").replace('"', "'");
        let _ = std::process::Command::new("osascript")
            .args(["-e", &format!("display alert \"Strobes Proxy could not start\" message \"{text}\" as critical")])
            .status();
    }
    std::process::exit(1)
}

pub fn run() -> Result<()> {
    let args = crate::parse_args()?;
    let data_dir = args.data_dir.clone();
    let _ = std::fs::create_dir_all(&data_dir);
    if let Some(ui) = running_instance(&data_dir) {
        open_url(&format!("http://{ui}/"));
        return Ok(());
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let dd = data_dir.clone();
    std::thread::spawn(move || {
        let rt = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
            Ok(rt) => rt,
            Err(e) => fatal(&dd, &e.to_string()),
        };
        if let Err(e) = rt.block_on(crate::serve(args, Some(tx))) {
            fatal(&dd, &format!("{e:#}"));
        }
    });
    let ready = match rx.recv_timeout(Duration::from_secs(60)) {
        Ok(r) => r,
        Err(_) => fatal(&data_dir, "the proxy did not start within 60 seconds"),
    };
    let _ = std::fs::write(
        state_file(&data_dir),
        format!("{{\"ui\":\"{}\",\"proxy\":\"{}\",\"pid\":{}}}", ready.ui, ready.proxy, std::process::id()),
    );
    let ui_url = format!("http://{}/", ready.ui);
    open_url(&ui_url);
    tray::run(ready)
}

#[cfg(all(feature = "app", any(target_os = "macos", windows)))]
mod tray {
    use std::time::{Duration, Instant};

    use tao::{
        event::{Event, StartCause},
        event_loop::{ControlFlow, EventLoopBuilder},
    };
    use tray_icon::{
        menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem},
        Icon, TrayIconBuilder,
    };

    pub fn run(ready: crate::Ready) -> ! {
        #[allow(unused_mut)]
        let mut event_loop = EventLoopBuilder::new().build();
        #[cfg(target_os = "macos")]
        {
            // Menu-bar app: no Dock icon.
            use tao::platform::macos::{ActivationPolicy, EventLoopExtMacOS};
            event_loop.set_activation_policy(ActivationPolicy::Accessory);
        }
        let menu = Menu::new();
        let info = MenuItem::new(format!("Proxy listening on {}", ready.proxy), false, None);
        let open = MenuItem::new("Open Strobes Proxy", true, None);
        let browser = MenuItem::new("Open Browser Through the Proxy", true, None);
        let quit = MenuItem::new("Quit Strobes Proxy", true, None);
        let _ = menu.append_items(&[&info, &PredefinedMenuItem::separator(), &open, &browser, &PredefinedMenuItem::separator(), &quit]);
        let (open_id, browser_id, quit_id) = (open.id().clone(), browser.id().clone(), quit.id().clone());
        let ui = ready.ui;
        let state = ready.state;
        let mut menu = Some(menu);
        let mut tray = None;
        let events = MenuEvent::receiver();
        event_loop.run(move |event, _, control_flow| {
            *control_flow = ControlFlow::WaitUntil(Instant::now() + Duration::from_millis(200));
            if let Event::NewEvents(StartCause::Init) = event {
                // The icon must be created once the event loop is running.
                let (icon, template) = if cfg!(target_os = "macos") {
                    (Icon::from_rgba(include_bytes!("../assets/tray-template-44.rgba").to_vec(), 44, 44), true)
                } else {
                    (Icon::from_rgba(include_bytes!("../assets/tray-color-32.rgba").to_vec(), 32, 32), false)
                };
                if let (Some(m), Ok(icon)) = (menu.take(), icon) {
                    let b = TrayIconBuilder::new().with_menu(Box::new(m)).with_tooltip(format!("Strobes Proxy ({})", ui));
                    // macOS draws template icons in the menu-bar colour (light / dark).
                    #[cfg(target_os = "macos")]
                    let b = if template { b.with_icon_templated(icon) } else { b.with_icon(icon) };
                    #[cfg(not(target_os = "macos"))]
                    let b = { let _ = template; b.with_icon(icon) };
                    tray = b.build().ok();
                }
            }
            while let Ok(ev) = events.try_recv() {
                if ev.id == open_id {
                    super::open_url(&format!("http://{ui}/"));
                } else if ev.id == browser_id {
                    std::thread::spawn(move || super::local_http(ui, "POST", "/api/browser"));
                } else if ev.id == quit_id {
                    let _ = tray.take();
                    crate::shutdown(&state);
                }
            }
        })
    }
}

#[cfg(not(all(feature = "app", any(target_os = "macos", windows))))]
mod tray {
    /// No tray here (Linux): the app keeps running until Quit in the UI.
    pub fn run(_ready: crate::Ready) -> ! {
        loop {
            std::thread::park();
        }
    }
}
