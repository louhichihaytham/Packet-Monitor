//! Packet store, per-app statistics, alert detection.
use crate::dfilter::Filter;
use crate::model::*;
use crate::parse::{self, Link};
use crate::procmap::{norm_ip, ProcMap};
use serde_json::{json, Value};
use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{Hash, Hasher};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const RING_SIZE: usize = 10_000;
pub const RAW_MAX: usize = 4096;
const TIMELINE: i64 = 90;
const PENDING_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_PENDING: usize = 30_000;
const DUP_WINDOW: Duration = Duration::from_millis(50);
const SCAN_PORTS: usize = 20;
const SCAN_WINDOW: f64 = 10.0;
const SYN_FLOOD_PPS: u32 = 300;
const ALERT_COOLDOWN: f64 = 60.0;
pub const MAX_FILE_PACKETS: usize = 200_000;

pub fn service(port: u16) -> &'static str {
    match port {
        20 => "ftp-data", 21 => "ftp", 22 => "ssh", 23 => "telnet", 25 => "smtp", 53 => "dns", 67 | 68 => "dhcp", 80 => "http",
        110 => "pop3", 123 => "ntp", 135 => "msrpc", 137 | 139 => "netbios", 143 => "imap", 161 => "snmp", 389 => "ldap", 443 => "https",
        445 => "smb", 465 => "smtps", 514 => "syslog", 587 => "submission", 993 => "imaps", 995 => "pop3s", 1433 => "mssql",
        1900 => "ssdp", 3306 => "mysql", 3389 => "rdp", 5353 => "mdns", 5432 => "postgres", 6379 => "redis", 8080 => "http-alt",
        8443 => "https-alt", _ => "",
    }
}
fn known(p: u16) -> bool { !service(p).is_empty() }
fn service_port(s: u16, d: u16) -> u16 { if known(d) { d } else if known(s) { s } else { s.min(d) } }

#[derive(Default)]
pub struct Stats {
    pub pkts: u64, pub bytes: u64, pub up: u64, pub down: u64,
    pub proto: HashMap<String, u64>,
    pub remote: HashMap<String, u64>,
    pub ports: HashMap<(String, u16), u64>,
    pub ifaces: HashMap<String, u64>,
    pub convs: HashMap<(String, String), (u64, u64)>,
    pub domains: HashMap<String, (u64, f64)>,
    pub hosts: HashSet<String>,
    pub buckets: HashMap<i64, [u64; 4]>,
    // app-only
    pub pids: HashSet<u32>, pub exe: String, pub last: f64,
}

impl Stats {
    fn add(&mut self, r: &Rec) {
        let size = r.size as u64;
        self.pkts += 1;
        self.bytes += size;
        let sec = r.ts as i64;
        let b = self.buckets.entry(sec).or_insert([0; 4]);
        b[0] += 1;
        b[1] += size;
        match r.dir.as_str() { "out" => { self.up += size; b[2] += size; } "in" => { self.down += size; b[3] += size; } _ => {} }
        if self.buckets.len() > TIMELINE as usize + 20 { self.buckets.retain(|k, _| *k >= sec - TIMELINE - 5); }
        *self.proto.entry(r.proto.clone()).or_default() += 1;
        *self.ifaces.entry(if r.iface.is_empty() { "?".into() } else { r.iface.clone() }).or_default() += size;
        let peers: Vec<&String> = match r.dir.as_str() { "out" => vec![&r.dst], "in" => vec![&r.src], "transit" => vec![&r.src, &r.dst], _ => vec![] };
        for p in peers { if !p.is_empty() { *self.remote.entry(p.clone()).or_default() += size; self.hosts.insert(p.clone()); } }
        if let (false, Some(sp), Some(dp)) = (r.l4.is_empty(), r.sport, r.dport) { *self.ports.entry((r.l4.clone(), service_port(sp, dp))).or_default() += 1; }
        if !r.src.is_empty() && !r.dst.is_empty() {
            let key = if r.src <= r.dst { (r.src.clone(), r.dst.clone()) } else { (r.dst.clone(), r.src.clone()) };
            let c = self.convs.entry(key).or_default();
            c.0 += 1;
            c.1 += size;
        }
        if !r.domain.is_empty() { let d = self.domains.entry(r.domain.clone()).or_insert((0, r.ts)); d.0 += 1; d.1 = r.ts; }
        self.trim();
    }
    fn trim(&mut self) {
        if self.convs.len() > 5000 { let mut v: Vec<_> = self.convs.drain().collect(); v.sort_by_key(|x| std::cmp::Reverse((x.1).1)); v.truncate(2000); self.convs = v.into_iter().collect(); }
        if self.domains.len() > 3000 { let mut v: Vec<_> = self.domains.drain().collect(); v.sort_by(|a, b| b.1 .1.partial_cmp(&a.1 .1).unwrap()); v.truncate(1500); self.domains = v.into_iter().collect(); }
        if self.remote.len() > 5000 { let mut v: Vec<_> = self.remote.drain().collect(); v.sort_by_key(|x| std::cmp::Reverse(x.1)); v.truncate(2000); self.remote = v.into_iter().collect(); }
        if self.ports.len() > 3000 { let mut v: Vec<_> = self.ports.drain().collect(); v.sort_by_key(|x| std::cmp::Reverse(x.1)); v.truncate(1000); self.ports = v.into_iter().collect(); }
        if self.hosts.len() > 50_000 { self.hosts.clear(); }
    }
}

struct Stored { rec: Rec, raw: Vec<u8>, link: Link }
struct Pending { t: Instant, rec: Rec, raw: Vec<u8>, link: Link, ep: (bool, String, u16), ep2: Option<(bool, String, u16)> }

#[derive(Clone, serde::Serialize)]
pub struct Alert { pub ts: f64, pub level: String, pub title: String, pub detail: String }

struct Inner {
    ring: VecDeque<Stored>,
    next_id: u64,
    t0: Option<f64>,
    total: Stats,
    apps: HashMap<String, Stats>,
    pending: VecDeque<Pending>,
    alerts: VecDeque<Alert>,
    scan: HashMap<String, VecDeque<(f64, u16)>>,
    arp: HashMap<String, String>,
    cooldown: HashMap<String, f64>,
    syn: HashMap<i64, u32>,
    recent: HashMap<u64, Instant>,
    pcap: Option<pcap_file::pcap::PcapWriter<std::fs::File>>,
}

impl Inner {
    fn fresh(&mut self) {
        self.ring.clear();
        self.pending.clear();
        self.t0 = None;
        self.total = Stats::default();
        self.apps.clear();
        self.alerts.clear();
        self.scan.clear();
        self.arp.clear();
        self.cooldown.clear();
        self.syn.clear();
    }
}

pub struct Monitor {
    inner: Mutex<Inner>,
    pub procmap: Arc<ProcMap>,
    pub paused: AtomicBool,
    pub loading: AtomicBool,
    pub errors: AtomicU64,
    started: f64,
    pub ifaces: Mutex<Vec<String>>,
    pub bpf: Mutex<String>,
    pub source: Mutex<String>,
}

impl Monitor {
    pub fn new(procmap: Arc<ProcMap>, pcap_path: Option<&str>) -> Arc<Monitor> {
        let pcap = pcap_path.and_then(|p| {
            let f = std::fs::File::create(p).ok()?;
            let hdr = pcap_file::pcap::PcapHeader { datalink: pcap_file::DataLink::ETHERNET, ..Default::default() };
            pcap_file::pcap::PcapWriter::with_header(f, hdr).ok()
        });
        let m = Arc::new(Monitor {
            inner: Mutex::new(Inner {
                ring: VecDeque::new(), next_id: 1, t0: None, total: Stats::default(), apps: HashMap::new(), pending: VecDeque::new(),
                alerts: VecDeque::new(), scan: HashMap::new(), arp: HashMap::new(), cooldown: HashMap::new(), syn: HashMap::new(),
                recent: HashMap::new(), pcap,
            }),
            procmap: procmap.clone(), paused: AtomicBool::new(false), loading: AtomicBool::new(false), errors: AtomicU64::new(0),
            started: now_secs(), ifaces: Mutex::new(vec![]), bpf: Mutex::new(String::new()), source: Mutex::new(String::new()),
        });
        let weak = Arc::downgrade(&m);
        procmap.set_tick(Box::new(move || { if let Some(m) = weak.upgrade() { m.resolve_pending(); } }));
        m
    }

    // ------------------------------------------------------------------ ingest
    pub fn handle(&self, iface: &str, link: Link, ts: f64, data: &[u8], wire_len: usize) {
        if self.paused.load(Ordering::Relaxed) { return; }
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.handle_inner(iface, link, ts, data, wire_len, false)));
        if r.is_err() {
            let n = self.errors.fetch_add(1, Ordering::Relaxed);
            if n < 20 { log::error!("packet handler panicked (packet skipped)"); }
        }
    }

    fn handle_inner(&self, iface: &str, link: Link, ts: f64, data: &[u8], wire_len: usize, offline: bool) {
        let raw = &data[..data.len().min(RAW_MAX)];
        if !offline {
            let mut h = DefaultHasher::new();
            iface.hash(&mut h);
            data.hash(&mut h);
            let key = h.finish();
            let mut g = self.inner.lock().unwrap();
            let now = Instant::now();
            if let Some(t) = g.recent.remove(&key) { if now.duration_since(t) < DUP_WINDOW { return; } }
            g.recent.insert(key, now);
            if g.recent.len() > 4000 { g.recent.retain(|_, t| now.duration_since(*t) < DUP_WINDOW); }
        }
        let mut rec = parse::parse(data, link, ts, wire_len);
        rec.iface = iface.to_string();
        let mut ep = None;
        let mut ep2 = None;
        if offline {
            rec.dir = String::new();
            rec.app = APP_FILE.into();
        } else {
            let (e1, e2) = self.classify(&mut rec);
            ep = e1;
            ep2 = e2;
        }
        let mut g = self.inner.lock().unwrap();
        if let (Some(w), false) = (g.pcap.as_mut(), offline) {
            let d = Duration::from_secs_f64(ts.max(0.0));
            let _ = w.write_packet(&pcap_file::pcap::PcapPacket::new(d, wire_len as u32, data));
        }
        if rec.app.is_empty() {
            let ep = ep.unwrap();
            g.pending.push_back(Pending { t: Instant::now(), rec, raw: raw.to_vec(), link, ep, ep2 });
            if g.pending.len() > MAX_PENDING {
                let mut old = g.pending.pop_front().unwrap();
                if !self.apply_owner(&mut old.rec, &old.ep, old.ep2.as_ref()) { old.rec.app = APP_UNKNOWN.into(); }
                self.commit(&mut g, old.rec, old.raw, old.link);
            }
        } else {
            self.commit(&mut g, rec, raw.to_vec(), link);
        }
    }

    /// Fills dir/app. When the owning process is not known yet, app stays empty (the packet waits in `pending`).
    fn classify(&self, r: &mut Rec) -> (Option<(bool, String, u16)>, Option<(bool, String, u16)>) {
        let (src, dst) = (norm_ip(&r.src), norm_ip(&r.dst));
        let (sl, dl) = (self.procmap.is_local(&src), self.procmap.is_local(&dst));
        r.dir = if r.src.is_empty() { "" } else if sl && dl { "local" } else if sl { "out" } else if dl { "in" } else { "transit" }.into();
        if r.dir == "transit" { r.app = APP_OTHER.into(); return (None, None); }
        if !r.l4.is_empty() && !r.dir.is_empty() {
            let tcp = r.l4 == "tcp";
            let (ip, port) = if r.dir == "in" { (dst.clone(), r.dport.unwrap_or(0)) } else { (src.clone(), r.sport.unwrap_or(0)) };
            let ep = (tcp, ip, port);
            let ep2 = if r.dir == "local" { Some((tcp, dst, r.dport.unwrap_or(0))) } else { None };
            if self.apply_owner(r, &ep, ep2.as_ref()) { return (None, None); }
            self.procmap.poke();
            return (Some(ep), ep2);
        }
        r.app = APP_SYSTEM.into();
        (None, None)
    }

    fn apply_owner(&self, r: &mut Rec, ep: &(bool, String, u16), ep2: Option<&(bool, String, u16)>) -> bool {
        let pid = self.procmap.lookup(ep.0, &ep.1, ep.2).or_else(|| ep2.and_then(|e| self.procmap.lookup(e.0, &e.1, e.2)));
        match pid {
            Some(pid) => { let (name, exe) = self.procmap.info(pid); r.pid = Some(pid); r.exe = exe; r.app = name; true }
            None => false,
        }
    }

    pub fn resolve_pending(&self) { self.resolve_pending_at(Instant::now()); }

    pub fn resolve_pending_at(&self, now: Instant) {
        let mut g = self.inner.lock().unwrap();
        if g.pending.is_empty() { return; }
        let items: Vec<Pending> = g.pending.drain(..).collect();
        for mut p in items {
            if self.apply_owner(&mut p.rec, &p.ep, p.ep2.as_ref()) {
                self.commit(&mut g, p.rec, p.raw, p.link);
            } else if now.duration_since(p.t) >= PENDING_TIMEOUT {
                p.rec.app = APP_UNKNOWN.into();
                self.commit(&mut g, p.rec, p.raw, p.link);
            } else {
                g.pending.push_back(p);
            }
        }
    }

    fn commit(&self, g: &mut Inner, mut r: Rec, raw: Vec<u8>, link: Link) {
        r.id = g.next_id;
        g.next_id += 1;
        if g.t0.is_none() { g.t0 = Some(r.ts); }
        if g.ring.len() >= RING_SIZE { g.ring.pop_front(); }
        g.total.add(&r);
        let a = g.apps.entry(r.app.clone()).or_default();
        a.add(&r);
        if let Some(p) = r.pid { a.pids.insert(p); }
        if !r.exe.is_empty() { a.exe = r.exe.clone(); }
        a.last = r.ts;
        self.detect(g, &r);
        g.ring.push_back(Stored { rec: r, raw, link });
    }

    fn alert(g: &mut Inner, key: String, level: &str, title: &str, detail: String, now: f64) {
        if now - g.cooldown.get(&key).copied().unwrap_or(0.0) < ALERT_COOLDOWN { return; }
        g.cooldown.insert(key, now);
        g.alerts.push_front(Alert { ts: now, level: level.into(), title: title.into(), detail });
        g.alerts.truncate(200);
    }

    fn detect(&self, g: &mut Inner, r: &Rec) {
        let now = r.ts;
        if r.proto == "ARP" && r.info.contains("is at") {
            if let Some(old) = g.arp.get(&r.src).cloned() {
                if old != r.src_mac { Self::alert(g, format!("arp{}", r.src), "high", "Possible ARP spoofing", format!("{} changed from {} to {}", r.src, old, r.src_mac), now); }
            }
            g.arp.insert(r.src.clone(), r.src_mac.clone());
        }
        if let (Some(dp), true) = (r.dport, r.flags == "S" || r.proto == "UDP") {
            let q = g.scan.entry(r.src.clone()).or_default();
            q.push_back((now, dp));
            while q.front().map(|f| now - f.0 > SCAN_WINDOW).unwrap_or(false) { q.pop_front(); }
            let ports: HashSet<u16> = q.iter().map(|x| x.1).collect();
            if ports.len() >= SCAN_PORTS {
                Self::alert(g, format!("scan{}", r.src), "high", "Port scan detected", format!("{} probed {} ports in {}s (last target {})", r.src, ports.len(), SCAN_WINDOW as i64, r.dst), now);
            }
            if g.scan.len() > 5000 { g.scan.clear(); }
        }
        if r.flags == "S" {
            let sec = now as i64;
            let c = g.syn.entry(sec).or_default();
            *c += 1;
            if *c == SYN_FLOOD_PPS {
                Self::alert(g, "syn".into(), "high", "SYN flood suspected", format!("{}+ SYN packets in one second (latest to {})", SYN_FLOOD_PPS, r.dst), now);
            }
            g.syn.retain(|k, _| *k >= sec - 5);
        }
        if r.proto == "DNS" && r.domain.len() > 60 {
            Self::alert(g, format!("dns{}", r.src), "medium", "Unusually long DNS name", format!("{} queried {}…  (possible tunnelling)", r.src, r.domain.chars().take(80).collect::<String>()), now);
        }
    }

    // ------------------------------------------------------------------ views
    pub fn snapshot(&self, app: Option<&str>) -> Value {
        let g = self.inner.lock().unwrap();
        let empty = Stats::default();
        let s: &Stats = match app { Some(a) => g.apps.get(a).unwrap_or(&empty), None => &g.total };
        let now = now_secs() as i64;
        let timeline: Vec<Value> = (now - TIMELINE..now).map(|sec| { let b = s.buckets.get(&sec).copied().unwrap_or([0; 4]); json!([sec, b[0], b[1], b[2], b[3]]) }).collect();
        let last = s.buckets.get(&(now - 1)).copied().unwrap_or([0; 4]);
        let top = |m: &HashMap<String, u64>, n: usize| -> Vec<Value> { let mut v: Vec<_> = m.iter().collect(); v.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0))); v.into_iter().take(n).map(|(k, c)| json!([k, c])).collect() };
        let mut ports: Vec<_> = s.ports.iter().collect();
        ports.sort_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
        let ports: Vec<Value> = ports.into_iter().take(8).map(|((p, n), c)| json!([p, n, service(*n), c])).collect();
        let mut convs: Vec<_> = s.convs.iter().collect();
        convs.sort_by(|a, b| (b.1 .1).cmp(&a.1 .1).then(a.0.cmp(b.0)));
        let convs: Vec<Value> = convs.into_iter().take(8).map(|((a, b), v)| json!([a, b, v.0, v.1])).collect();
        let mut doms: Vec<_> = s.domains.iter().collect();
        doms.sort_by(|a, b| b.1 .1.partial_cmp(&a.1 .1).unwrap());
        let doms: Vec<Value> = doms.into_iter().take(12).map(|(d, v)| json!([d, v.0])).collect();
        let mut apps: Vec<Value> = g.apps.iter().map(|(name, a)| {
            let top = a.domains.iter().max_by_key(|(_, v)| v.0).map(|(d, _)| d.clone()).unwrap_or_default();
            json!({"name": name, "pids": a.pids.len(), "pkts": a.pkts, "bytes": a.bytes, "up": a.up, "down": a.down, "last": a.last, "domain": top, "exe": a.exe})
        }).collect();
        apps.sort_by(|a, b| b["bytes"].as_u64().cmp(&a["bytes"].as_u64()));
        let t = now_secs();
        let active = apps.iter().filter(|a| t - a["last"].as_f64().unwrap_or(0.0) < 10.0 && ![APP_SYSTEM, APP_OTHER, APP_UNKNOWN].contains(&a["name"].as_str().unwrap_or(""))).count();
        apps.truncate(60);
        let err = self.procmap.error();
        let ifs: HashMap<&String, &u64> = s.ifaces.iter().collect();
        json!({
            "uptime": (t - self.started) as u64, "paused": self.paused.load(Ordering::Relaxed), "errors": self.errors.load(Ordering::Relaxed),
            "t0": g.t0, "source": *self.source.lock().unwrap(), "loading": self.loading.load(Ordering::Relaxed),
            "bpf": *self.bpf.lock().unwrap(), "total_pkts": g.total.pkts, "captured": *self.ifaces.lock().unwrap(),
            "resolver": {"ok": err.is_empty(), "message": err},
            "scope": {"app": app.unwrap_or(""), "pkts": s.pkts, "bytes": s.bytes, "up": s.up, "down": s.down},
            "pps": last[0], "up_bps": last[2] * 8, "down_bps": last[3] * 8, "hosts": s.hosts.len(), "apps_active": active,
            "timeline": timeline, "protocols": s.proto, "remote": top(&s.remote, 8), "ports": ports, "convs": convs, "domains": doms,
            "ifaces": ifs, "apps": apps, "alerts": g.alerts.iter().take(40).collect::<Vec<_>>(),
        })
    }

    pub fn packets_since(&self, since: u64, limit: usize, app: Option<&str>, f: Option<&Filter>) -> Vec<Rec> {
        let g = self.inner.lock().unwrap();
        let mut out = Vec::new();
        for st in g.ring.iter().rev() {
            if st.rec.id <= since { break; }
            if let Some(a) = app { if st.rec.app != a { continue; } }
            if let Some(f) = f { if !f.matches(&st.rec) { continue; } }
            out.push(st.rec.clone());
            if out.len() >= limit { break; }
        }
        out.reverse();
        out
    }

    pub fn get_packet(&self, id: u64) -> Option<(Rec, Vec<u8>, Link)> {
        let g = self.inner.lock().unwrap();
        let first = g.ring.front()?.rec.id;
        let st = g.ring.get(id.checked_sub(first)? as usize)?;
        Some((st.rec.clone(), st.raw.clone(), st.link))
    }

    /// Run `f` over the buffered packets (records plus raw bytes), oldest first.
    pub fn with_ring<T>(&self, f: impl for<'a> FnOnce(&mut dyn Iterator<Item = (&'a Rec, &'a [u8], Link)>) -> T) -> T {
        let g = self.inner.lock().unwrap();
        let mut it = g.ring.iter().map(|s| (&s.rec, s.raw.as_slice(), s.link));
        f(&mut it)
    }

    pub fn clear(&self) {
        self.inner.lock().unwrap().fresh();
    }

    pub fn toggle_pause(&self) -> bool {
        if !self.source.lock().unwrap().is_empty() {          // leaving an opened file: back to live capture
            self.clear();
            self.source.lock().unwrap().clear();
            self.paused.store(false, Ordering::SeqCst);
            return false;
        }
        let v = !self.paused.load(Ordering::SeqCst);
        self.paused.store(v, Ordering::SeqCst);
        v
    }

    pub fn load_pcap(self: &Arc<Self>, path: String) {
        self.paused.store(true, Ordering::SeqCst);
        self.clear();
        *self.source.lock().unwrap() = path.clone();
        self.loading.store(true, Ordering::SeqCst);
        let me = self.clone();
        std::thread::Builder::new().name("pcap-loader".into()).spawn(move || {
            if let Err(e) = crate::pcapio::read_file(&path, |ts, link, data, wire| me.handle_offline(ts, link, data, wire), MAX_FILE_PACKETS) {
                log::error!("could not read {}: {}", path, e);
            }
            me.loading.store(false, Ordering::SeqCst);
        }).ok();
    }

    fn handle_offline(&self, ts: f64, link: Link, data: &[u8], wire: usize) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.handle_inner("file", link, ts, data, wire, true)));
    }
}
