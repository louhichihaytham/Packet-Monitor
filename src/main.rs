#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
//! Packet Monitor: Wireshark-style packet analysis with per-app traffic, in a native window.
mod capture;
mod dfilter;
mod dissect;
mod logging;
mod model;
mod monitor;
mod parse;
mod pcapio;
mod procmap;
mod server;
mod streams;
mod system;
#[cfg(feature = "gui")]
mod window;
#[cfg(test)]
mod tests;

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

const HELP: &str = "Packet Monitor — live packet analysis with per-app traffic

USAGE: packet-monitor [OPTIONS]
  --ifaces a,b*        capture only these interfaces (default: all)
  --exclude x*,y       skip interfaces matching these patterns
  --no-loopback        do not capture loopback
  --list-ifaces        list interfaces and exit
  -f, --filter BPF     capture filter, e.g. \"tcp port 443\"
  -p, --port N         dashboard port (default 8080)
  --host ADDR          dashboard address (default 127.0.0.1)
  -w, --pcap FILE      also write all packets to a pcap file
  --browser            use the web browser instead of the desktop window
  --serve              headless: capture and serve only
  --no-elevate         do not ask for administrator/root rights
  --verbose            also print log messages to the terminal
  --install-shortcut   create the launcher with the app icon
  --show-log           print the log file location
  -V, --version / -h, --help";

#[derive(Default, Clone)]
struct Args {
    ifaces: String, exclude: String, no_loopback: bool, list: bool, filter: String, host: String, port: u16, pcap: Option<String>,
    browser: bool, serve: bool, no_elevate: bool, verbose: bool, shortcut: bool, show_log: bool, token: String, raw: Vec<String>,
}

fn parse_args() -> Result<Args, String> {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    let mut a = Args { host: "127.0.0.1".into(), port: 8080, raw: raw.clone(), ..Default::default() };
    let mut it = raw.into_iter();
    while let Some(x) = it.next() {
        let mut val = |name: &str| it.next().ok_or(format!("{} needs a value", name));
        match x.as_str() {
            "--ifaces" => a.ifaces = val("--ifaces")?, "--exclude" => a.exclude = val("--exclude")?, "--no-loopback" => a.no_loopback = true,
            "--list-ifaces" => a.list = true, "-f" | "--filter" => a.filter = val("--filter")?, "--host" => a.host = val("--host")?,
            "-p" | "--port" => a.port = val("--port")?.parse().map_err(|_| "bad port")?, "-w" | "--pcap" => a.pcap = Some(val("--pcap")?),
            "--browser" => a.browser = true, "--serve" => a.serve = true, "--no-elevate" => a.no_elevate = true, "--verbose" => a.verbose = true,
            "--install-shortcut" => a.shortcut = true, "--show-log" => a.show_log = true, "--token" => a.token = val("--token")?,
            "-V" | "--version" => { println!("{}", env!("CARGO_PKG_VERSION")); std::process::exit(0) }
            "-h" | "--help" => { println!("{}", HELP); std::process::exit(0) }
            other => return Err(format!("unknown option {}\n\n{}", other, HELP)),
        }
    }
    Ok(a)
}

fn split(s: &str) -> Vec<String> { s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect() }

fn free_port(host: &str, preferred: u16) -> Result<u16, String> {
    (preferred..preferred.saturating_add(20)).find(|p| std::net::TcpListener::bind((host, *p)).is_ok()).ok_or(format!("No free port found near {}. Use --port.", preferred))
}

/// Arguments to hand to an elevated backend (the window stays with the normal user).
fn passthrough(a: &Args) -> Vec<String> {
    let mut v = Vec::new();
    for (f, x) in [("--ifaces", &a.ifaces), ("--exclude", &a.exclude), ("-f", &a.filter)] { if !x.is_empty() { v.push(f.to_string()); v.push(x.clone()); } }
    if let Some(p) = &a.pcap { v.push("-w".into()); v.push(p.clone()); }
    if a.no_loopback { v.push("--no-loopback".into()); }
    v
}

fn run() -> Result<(), String> {
    system::attach_console();
    let args = parse_args()?;
    if args.show_log { println!("{}", logging::log_path().display()); return Ok(()); }
    if args.list {
        for i in capture::discover() { println!("{:<28} {:<18} {}{}", i.label, if i.ip.is_empty() { "-" } else { &i.ip }, if i.loopback { "(loopback) " } else { "" }, i.desc); }
        return Ok(());
    }
    if args.shortcut { println!("{}", system::install_shortcut()?); return Ok(()); }
    logging::init(args.verbose);

    #[cfg(feature = "gui")]
    let gui = !args.serve && !args.browser;
    #[cfg(not(feature = "gui"))]
    let gui = false;

    // Linux: the window runs as the normal user, only the capture backend gets root.
    #[cfg(all(unix, feature = "gui"))]
    if gui && !system::is_admin() && !args.no_elevate {
        let port = free_port("127.0.0.1", args.port)?;
        let mut token = [0u8; 12];
        getrandom::fill(&mut token).map_err(|e| e.to_string())?;
        let token: String = token.iter().map(|b| format!("{:02x}", b)).collect();
        let mut prefix = system::elevation_prefix().ok_or("Need root for packet capture and neither sudo nor pkexec was found. Run with sudo.")?;
        let prog = prefix.remove(0);
        let mut cmd = std::process::Command::new(prog);
        cmd.args(prefix).arg(system::exe_path()).args(["--serve", "--no-elevate", "--port", &port.to_string(), "--token", &token]).args(passthrough(&args));
        let child = cmd.spawn().map_err(|e| format!("could not start the capture backend: {}", e))?;
        return window::run(window::Start::Wait { port, token, child }, || {});
    }

    if !system::is_admin() && !args.no_elevate {
        system::relaunch_elevated(&args.raw);
        log::warn!("not running as administrator/root: capture and app detection will probably fail");
    }

    let procmap = procmap::ProcMap::new();
    let mon = monitor::Monitor::new(procmap.clone(), args.pcap.as_deref());
    *mon.bpf.lock().unwrap() = args.filter.clone();
    procmap.start();
    let cap = capture::Capture::new(mon.clone(), capture::Select { include: split(&args.ifaces), exclude: split(&args.exclude), loopback: !args.no_loopback }, args.filter.clone());
    cap.start().map_err(|e| format!("Could not start the capture: {}", e))?;

    let host = if gui { "127.0.0.1".to_string() } else { args.host.clone() };
    let port = if args.token.is_empty() { free_port(&host, args.port)? } else { args.port };
    let (cap2, pm2) = (cap.clone(), procmap.clone());
    let ctx = Arc::new(server::Ctx {
        mon: mon.clone(), capture: cap.clone(), token: (!args.token.is_empty()).then(|| args.token.clone()), last_seen: AtomicU64::new(model::now_secs() as u64),
        on_shutdown: Box::new(move || { cap2.stop(); pm2.stop(); std::process::exit(0) }),
    });
    server::serve(ctx.clone(), &host, port)?;
    let url = format!("http://{}:{}", if host == "0.0.0.0" { "127.0.0.1" } else { &host }, port);
    log::info!("dashboard at {}", url);

    if !args.token.is_empty() {                                   // backend for a window owned by another process
        loop {
            std::thread::sleep(std::time::Duration::from_secs(5));
            if model::now_secs() as u64 - ctx.last_seen.load(Ordering::Relaxed) > 120 { cap.stop(); procmap.stop(); return Ok(()); }
        }
    }
    #[cfg(feature = "gui")]
    if gui {
        let (c, p) = (cap.clone(), procmap.clone());
        window::run(window::Start::Url(url), move || { c.stop(); p.stop(); })?;
        return Ok(());
    }
    if !args.serve && !args.no_elevate { system::open_browser(&url); }
    loop { std::thread::sleep(std::time::Duration::from_secs(3600)); }
}

fn main() {
    if let Err(e) = run() {
        system::show_error(&e);
        std::process::exit(1);
    }
}
