//! The native desktop window (wry + tao): no browser, no console.
use crate::system;
use std::process::Child;
use tao::dpi::LogicalSize;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tao::window::{Icon, WindowBuilder};
use wry::{WebContext, WebViewBuilder};

const LOADING: &str = "<html><body style=\"margin:0;background:#000;color:#b9ffc9;font:16px monospace;display:grid;place-items:center;height:100vh;text-align:center\"><div><div style=\"color:#00ff41;letter-spacing:.3em;font-weight:700;font-size:20px\">PACKET MONITOR_</div><p>%MSG%</p></div></body></html>";

pub enum Start { Url(String), Wait { port: u16, token: String, child: Child } }

enum Ev { Go(String), Html(String) }

fn icon() -> Option<Icon> {
    let dec = png::Decoder::new(std::io::Cursor::new(system::ICON_PNG));
    let mut r = dec.read_info().ok()?;
    let mut buf = vec![0; r.output_buffer_size()];
    let info = r.next_frame(&mut buf).ok()?;
    buf.truncate(info.buffer_size());
    Icon::from_rgba(buf, info.width, info.height).ok()
}

pub fn run(start: Start, on_close: impl Fn() + 'static) -> Result<(), String> {
    let event_loop = EventLoopBuilder::<Ev>::with_user_event().build();
    let window = WindowBuilder::new().with_title(system::APP_NAME).with_inner_size(LogicalSize::new(1520.0, 960.0))
        .with_min_inner_size(LogicalSize::new(1100.0, 700.0)).with_window_icon(icon()).build(&event_loop).map_err(|e| e.to_string())?;
    let mut ctx = WebContext::new(Some(system::app_dir().join("webview")));
    let mut b = WebViewBuilder::new_with_web_context(&mut ctx).with_background_color((0, 0, 0, 255));
    let mut waiter = None;
    b = match start {
        Start::Url(u) => b.with_url(u),
        Start::Wait { port, token, child } => { waiter = Some((port, token, child)); b.with_html(LOADING.replace("%MSG%", "Waiting for administrator permission…")) }
    };
    #[cfg(target_os = "linux")]
    let webview = { use tao::platform::unix::WindowExtUnix; use wry::WebViewBuilderExtUnix; b.build_gtk(window.default_vbox().ok_or("no GTK box")?).map_err(|e| e.to_string())? };
    #[cfg(not(target_os = "linux"))]
    let webview = b.build(&window).map_err(|e| e.to_string())?;

    let mut shutdown: Option<(u16, String)> = None;
    if let Some((port, token, mut child)) = waiter {
        let proxy = event_loop.create_proxy();
        std::thread::spawn(move || {
            let addr: std::net::SocketAddr = format!("127.0.0.1:{}", port).parse().unwrap();
            for _ in 0..300 {
                if let Ok(Some(_)) = child.try_wait() {
                    let _ = proxy.send_event(Ev::Html(LOADING.replace("%MSG%", "Permission was denied or the capture could not start.<br>Close this window and try again.")));
                    return;
                }
                if std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(300)).is_ok() {
                    let _ = proxy.send_event(Ev::Go(format!("http://127.0.0.1:{}", port)));
                    return;
                }
                std::thread::sleep(std::time::Duration::from_millis(400));
            }
            let _ = proxy.send_event(Ev::Html(LOADING.replace("%MSG%", "The capture backend did not start in time.")));
        });
        shutdown = Some((port, token));
    }
    let shutdown = std::cell::RefCell::new(shutdown);
    event_loop.run(move |event, _, flow| {
        *flow = ControlFlow::Wait;
        match event {
            Event::UserEvent(Ev::Go(u)) => { let _ = webview.load_url(&u); }
            Event::UserEvent(Ev::Html(h)) => { let _ = webview.load_html(&h); }
            Event::WindowEvent { event: WindowEvent::CloseRequested, .. } => {
                if let Some((port, token)) = shutdown.borrow().as_ref() {
                    let _ = std::net::TcpStream::connect(format!("127.0.0.1:{}", port)).and_then(|mut s| {
                        use std::io::Write;
                        write!(s, "POST /api/shutdown?token={} HTTP/1.0\r\nHost: 127.0.0.1:{}\r\nContent-Length: 0\r\n\r\n", token, port)
                    });
                    std::thread::sleep(std::time::Duration::from_millis(400));
                }
                on_close();
                *flow = ControlFlow::Exit;
            }
            _ => {}
        }
    });
}
