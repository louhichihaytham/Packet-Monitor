//! Live capture on every interface, with automatic restart when an adapter disappears.
use crate::monitor::Monitor;
use crate::parse::link_from_dlt;
use pcap::{Active, Capture as PCap, Device};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Default)]
pub struct Select { pub include: Vec<String>, pub exclude: Vec<String>, pub loopback: bool }

pub fn glob(pat: &str, text: &str) -> bool {
    let (p, t): (Vec<char>, Vec<char>) = (pat.to_lowercase().chars().collect(), text.to_lowercase().chars().collect());
    fn go(p: &[char], t: &[char]) -> bool {
        match p.first() {
            None => t.is_empty(),
            Some('*') => (0..=t.len()).any(|i| go(&p[1..], &t[i..])),
            Some('?') => !t.is_empty() && go(&p[1..], &t[1..]),
            Some(c) => t.first() == Some(c) && go(&p[1..], &t[1..]),
        }
    }
    go(&p, &t)
}

pub struct IfaceInfo { pub name: String, pub label: String, pub desc: String, pub ip: String, pub loopback: bool }

pub fn discover() -> Vec<IfaceInfo> {
    Device::list().unwrap_or_default().into_iter().map(|d| {
        let desc = d.desc.clone().unwrap_or_default();
        let loopback = d.flags.is_loopback() || d.name == "lo" || desc.to_lowercase().contains("loopback");
        let label = if cfg!(windows) && !desc.is_empty() { desc.clone() } else { d.name.clone() };
        let ip = d.addresses.iter().find(|a| a.addr.is_ipv4()).or(d.addresses.first()).map(|a| a.addr.to_string()).unwrap_or_default();
        IfaceInfo { name: d.name, label, desc, ip, loopback }
    }).collect()
}

fn selected(sel: &Select) -> Vec<Device> {
    let info = discover();
    Device::list().unwrap_or_default().into_iter().filter(|d| {
        let Some(i) = info.iter().find(|i| i.name == d.name) else { return false };
        if i.loopback && !sel.loopback { return false; }
        if i.name == "any" || i.name.starts_with("nflog") || i.name.starts_with("nfqueue") || i.name.starts_with("dbus") || i.name.starts_with("usbmon") { return false; }
        let hit = |p: &String| [&i.name, &i.label, &i.desc].iter().any(|s| glob(p, s));
        if !sel.include.is_empty() && !sel.include.iter().any(hit) { return false; }
        !sel.exclude.iter().any(hit)
    }).collect()
}

pub struct Capture {
    mon: Arc<Monitor>,
    sel: Select,
    bpf: Mutex<String>,
    stop: Mutex<Arc<AtomicBool>>,
    alive: Arc<AtomicUsize>,
    expected: AtomicUsize,
    started: Mutex<Instant>,
    quit: AtomicBool,
}

impl Capture {
    pub fn new(mon: Arc<Monitor>, sel: Select, bpf: String) -> Arc<Capture> {
        Arc::new(Capture { mon, sel, bpf: Mutex::new(bpf), stop: Mutex::new(Arc::new(AtomicBool::new(false))), alive: Arc::new(AtomicUsize::new(0)),
                           expected: AtomicUsize::new(0), started: Mutex::new(Instant::now()), quit: AtomicBool::new(false) })
    }

    fn open(dev: Device, bpf: &str) -> Result<PCap<Active>, String> {
        let mut cap = PCap::from_device(dev).map_err(|e| e.to_string())?.promisc(true).snaplen(65535).timeout(100).immediate_mode(true).open().map_err(|e| e.to_string())?;
        if !bpf.is_empty() { cap.filter(bpf, true).map_err(|e| format!("capture filter rejected: {}", e))?; }
        Ok(cap)
    }

    fn launch(&self) -> Result<usize, String> {
        let bpf = self.bpf.lock().unwrap().clone();
        let stop = Arc::new(AtomicBool::new(false));
        *self.stop.lock().unwrap() = stop.clone();
        self.alive.store(0, Ordering::SeqCst);
        let (mut labels, mut n) = (Vec::new(), 0usize);
        let info = discover();
        for dev in selected(&self.sel) {
            let label = info.iter().find(|i| i.name == dev.name).map(|i| i.label.clone()).unwrap_or(dev.name.clone());
            let cap = match Self::open(dev.clone(), &bpf) {
                Ok(c) => c,
                Err(e) => { if e.contains("filter") { stop.store(true, Ordering::SeqCst); return Err(e); } log::warn!("skipping {}: {}", label, e); continue; }
            };
            let link = link_from_dlt(cap.get_datalink().0);
            let (mon, stop2, alive, lab) = (self.mon.clone(), stop.clone(), self.alive.clone(), label.clone());
            alive.fetch_add(1, Ordering::SeqCst);
            std::thread::Builder::new().name(format!("cap-{}", label)).spawn(move || {
                let mut cap = cap;
                while !stop2.load(Ordering::Relaxed) {
                    match cap.next_packet() {
                        Ok(p) => {
                            let ts = p.header.ts.tv_sec as f64 + p.header.ts.tv_usec as f64 / 1e6;
                            mon.handle(&lab, link, ts, p.data, p.header.len as usize);
                        }
                        Err(pcap::Error::TimeoutExpired) => continue,
                        Err(e) => { log::error!("capture on {} stopped: {}", lab, e); break; }
                    }
                }
                alive.fetch_sub(1, Ordering::SeqCst);
            }).ok();
            labels.push(label);
            n += 1;
        }
        if n == 0 { return Err("no usable network interface (run as administrator/root; on Windows install Npcap)".into()); }
        labels.sort();
        log::info!("capturing on {}", labels.join(", "));
        *self.mon.ifaces.lock().unwrap() = labels;
        self.expected.store(n, Ordering::SeqCst);
        *self.started.lock().unwrap() = Instant::now();
        Ok(n)
    }

    fn halt(&self) {
        self.stop.lock().unwrap().store(true, Ordering::SeqCst);
        for _ in 0..40 { if self.alive.load(Ordering::SeqCst) == 0 { break; } std::thread::sleep(Duration::from_millis(50)); }
    }

    pub fn start(self: &Arc<Self>) -> Result<(), String> {
        self.launch()?;
        let me = self.clone();
        std::thread::Builder::new().name("capture-watchdog".into()).spawn(move || {
            while !me.quit.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_secs(3));
                if me.started.lock().unwrap().elapsed() < Duration::from_secs(6) { continue; }
                if me.alive.load(Ordering::SeqCst) < me.expected.load(Ordering::SeqCst) {
                    log::error!("a capture thread stopped; restarting capture");
                    me.halt();
                    if let Err(e) = me.launch() { log::error!("restart failed: {}", e); *me.started.lock().unwrap() = Instant::now(); }
                }
            }
        }).ok();
        Ok(())
    }

    /// Restart with a new BPF capture filter; the old one is kept if the new one is invalid.
    pub fn set_filter(&self, bpf: &str) -> Result<(), String> {
        if !bpf.is_empty() {
            let dead = PCap::dead(pcap::Linktype::ETHERNET).map_err(|e| e.to_string())?;
            dead.compile(bpf, true).map_err(|e| format!("Capture filter rejected: {}", e))?;
        }
        self.halt();
        let old = std::mem::replace(&mut *self.bpf.lock().unwrap(), bpf.to_string());
        if let Err(e) = self.launch() {
            *self.bpf.lock().unwrap() = old;
            let _ = self.launch();
            return Err(e);
        }
        *self.mon.bpf.lock().unwrap() = bpf.to_string();
        Ok(())
    }

    pub fn stop(&self) { self.quit.store(true, Ordering::SeqCst); self.halt(); }
}
