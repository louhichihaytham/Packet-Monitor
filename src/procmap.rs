//! Map network sockets to the process that owns them, so traffic can be grouped by app.
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant};

const CONN_TTL: Duration = Duration::from_secs(30);
const INTERVAL: Duration = Duration::from_millis(1000);
const TICK: Duration = Duration::from_millis(250);

pub fn norm_ip(ip: &str) -> String {
    let ip = ip.split('%').next().unwrap_or("");
    match ip.parse::<IpAddr>() {
        Ok(IpAddr::V6(v6)) => match v6.to_ipv4_mapped() { Some(v4) => v4.to_string(), None => v6.to_string() },
        Ok(a) => a.to_string(),
        Err(_) => ip.to_lowercase(),
    }
}

type Key = (bool, String, u16);

struct Table {
    sockets: HashMap<Key, (u32, Instant)>,
    local_ips: HashSet<String>,
}

pub struct ProcMap {
    table: RwLock<Table>,
    names: Mutex<HashMap<u32, (String, String, Instant)>>,
    sys: Mutex<sysinfo::System>,
    pub error: Mutex<String>,
    wake: (Mutex<bool>, Condvar),
    stop: AtomicBool,
    tick: Mutex<Option<Box<dyn Fn() + Send + Sync>>>,
}

impl ProcMap {
    pub fn new() -> Arc<ProcMap> {
        let mut local: HashSet<String> = ["0.0.0.0", "::", "127.0.0.1", "::1"].iter().map(|s| s.to_string()).collect();
        if let Ok(list) = if_addrs::get_if_addrs() { for i in list { local.insert(norm_ip(&i.ip().to_string())); } }
        Arc::new(ProcMap {
            table: RwLock::new(Table { sockets: HashMap::new(), local_ips: local }),
            names: Mutex::new(HashMap::new()),
            sys: Mutex::new(sysinfo::System::new()),
            error: Mutex::new(String::new()),
            wake: (Mutex::new(false), Condvar::new()),
            stop: AtomicBool::new(false),
            tick: Mutex::new(None),
        })
    }

    #[cfg(test)]
    pub fn test_setup(&self, local: &[&str], sockets: &[(bool, &str, u16, u32, &str, &str)]) {
        let mut t = self.table.write().unwrap();
        t.local_ips = local.iter().map(|s| s.to_string()).chain(["0.0.0.0".to_string(), "::".to_string(), "127.0.0.1".to_string()]).collect();
        for (tcp, ip, port, pid, name, exe) in sockets {
            t.sockets.insert((*tcp, ip.to_string(), *port), (*pid, Instant::now()));
            self.names.lock().unwrap().insert(*pid, (name.to_string(), exe.to_string(), Instant::now() + Duration::from_secs(1_000_000)));
        }
    }

    pub fn set_tick(&self, f: Box<dyn Fn() + Send + Sync>) { *self.tick.lock().unwrap() = Some(f); }
    pub fn poke(&self) { *self.wake.0.lock().unwrap() = true; self.wake.1.notify_one(); }
    pub fn stop(&self) { self.stop.store(true, Ordering::SeqCst); self.poke(); }
    pub fn is_local(&self, ip: &str) -> bool { self.table.read().unwrap().local_ips.contains(ip) }
    pub fn error(&self) -> String { self.error.lock().unwrap().clone() }

    pub fn refresh(&self) {
        use netstat2::{get_sockets_info, AddressFamilyFlags, ProtocolFlags, ProtocolSocketInfo};
        let socks = match get_sockets_info(AddressFamilyFlags::IPV4 | AddressFamilyFlags::IPV6, ProtocolFlags::TCP | ProtocolFlags::UDP) {
            Ok(s) => s,
            Err(e) => { *self.error.lock().unwrap() = format!("cannot read the socket table: {}", e); return; }
        };
        self.error.lock().unwrap().clear();
        let now = Instant::now();
        let mut fresh = Vec::new();
        for s in socks {
            let Some(&pid) = s.associated_pids.iter().find(|p| **p != 0) else { continue };
            let (tcp, ip, port) = match &s.protocol_socket_info {
                ProtocolSocketInfo::Tcp(t) => (true, t.local_addr, t.local_port),
                ProtocolSocketInfo::Udp(u) => (false, u.local_addr, u.local_port),
            };
            fresh.push(((tcp, norm_ip(&ip.to_string()), port), pid));
        }
        let mut ips: HashSet<String> = ["0.0.0.0", "::", "127.0.0.1", "::1"].iter().map(|s| s.to_string()).collect();
        if let Ok(list) = if_addrs::get_if_addrs() { for i in list { ips.insert(norm_ip(&i.ip().to_string())); } }
        let mut t = self.table.write().unwrap();
        for (k, pid) in fresh { t.sockets.insert(k, (pid, now)); }
        t.sockets.retain(|_, v| now.duration_since(v.1) < CONN_TTL);
        t.local_ips = ips;
        let mut n = self.names.lock().unwrap();
        if n.len() > 2000 { n.clear(); }
    }

    pub fn lookup(&self, tcp: bool, ip: &str, port: u16) -> Option<u32> {
        let t = self.table.read().unwrap();
        for k in [(tcp, ip.to_string(), port), (tcp, "0.0.0.0".to_string(), port), (tcp, "::".to_string(), port)] {
            if let Some(v) = t.sockets.get(&k) { return Some(v.0); }
        }
        None
    }

    pub fn info(&self, pid: u32) -> (String, String) {
        let now = Instant::now();
        if let Some(c) = self.names.lock().unwrap().get(&pid) {
            if now.duration_since(c.2) < Duration::from_secs(120) { return (c.0.clone(), c.1.clone()); }
        }
        let (mut name, mut exe) = (format!("pid {}", pid), String::new());
        {
            use sysinfo::{Pid, ProcessesToUpdate};
            let mut sys = self.sys.lock().unwrap();
            let p = Pid::from_u32(pid);
            sys.refresh_processes(ProcessesToUpdate::Some(&[p]), true);
            if let Some(pr) = sys.process(p) {
                let n = pr.name().to_string_lossy().to_string();
                if !n.is_empty() { name = n; }
                exe = pr.exe().map(|e| e.to_string_lossy().to_string()).unwrap_or_default();
            }
        }
        if !exe.is_empty() && name.len() >= 15 {      // Linux truncates names to 15 characters
            if let Some(base) = std::path::Path::new(&exe).file_name() { name = base.to_string_lossy().to_string(); }
        }
        self.names.lock().unwrap().insert(pid, (name.clone(), exe.clone(), now));
        (name, exe)
    }

    pub fn start(self: &Arc<Self>) {
        self.refresh();
        let me = self.clone();
        std::thread::Builder::new().name("process-map".into()).spawn(move || me.run()).ok();
    }

    fn run(&self) {
        let (mut last_refresh, mut last_cost, mut last_tick) = (Instant::now(), Duration::ZERO, Instant::now());
        while !self.stop.load(Ordering::SeqCst) {
            let woke = {
                let (m, cv) = &self.wake;
                let g = m.lock().unwrap();
                let (mut g, _) = cv.wait_timeout_while(g, TICK, |w| !*w).unwrap();
                std::mem::replace(&mut *g, false)
            };
            let since = last_refresh.elapsed();
            let cost = last_cost * 4;                                     // never spend more than ~20% of a core here
            if since >= INTERVAL.max(cost) || (woke && since >= Duration::from_millis(100).max(cost)) {
                let t0 = Instant::now();
                self.refresh();
                last_cost = t0.elapsed();
                last_refresh = Instant::now();
            } else if woke {
                std::thread::sleep(Duration::from_millis(50));            // too soon: regular refresh will cover it
            }
            if last_tick.elapsed() >= TICK {
                last_tick = Instant::now();
                if let Some(f) = self.tick.lock().unwrap().as_ref() { f(); }
            }
        }
    }
}
