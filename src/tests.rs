use crate::capture::{Capture, Select};
use crate::model::*;
use crate::monitor::Monitor;
use crate::parse::{self, Link};
use crate::procmap::ProcMap;
use crate::server::{self, Ctx};
use std::io::{Read, Write};
use std::sync::atomic::AtomicU64;
use std::sync::Arc;
use std::time::{Duration, Instant};

const ME: [u8; 4] = [10, 0, 0, 2];

fn eth(et: u16, p: Vec<u8>) -> Vec<u8> {
    let mut v = vec![0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
    v.extend(et.to_be_bytes());
    v.extend(p);
    v
}
fn ipv4(s: [u8; 4], d: [u8; 4], proto: u8, p: &[u8]) -> Vec<u8> {
    let mut v = vec![0x45, 0, 0, 0, 0, 1, 0x40, 0, 64, proto, 0, 0];
    v.extend(s);
    v.extend(d);
    v.extend(p);
    let n = v.len() as u16;
    v[2..4].copy_from_slice(&n.to_be_bytes());
    v
}
fn tcp(sp: u16, dp: u16, seq: u32, flags: u8, p: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend(sp.to_be_bytes());
    v.extend(dp.to_be_bytes());
    v.extend(seq.to_be_bytes());
    v.extend(0u32.to_be_bytes());
    v.extend([0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
    v.extend(p);
    v
}
fn udp(sp: u16, dp: u16, p: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend(sp.to_be_bytes());
    v.extend(dp.to_be_bytes());
    v.extend(((8 + p.len()) as u16).to_be_bytes());
    v.extend([0, 0]);
    v.extend(p);
    v
}
fn dns_query(name: &str) -> Vec<u8> {
    let mut v = vec![0x12, 0x34, 0x01, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for l in name.split('.') { v.push(l.len() as u8); v.extend(l.bytes()); }
    v.extend([0, 0, 1, 0, 1]);
    v
}
fn frame_tcp(s: [u8; 4], d: [u8; 4], sp: u16, dp: u16, seq: u32, flags: u8, p: &[u8]) -> Vec<u8> { eth(0x0800, ipv4(s, d, 6, &tcp(sp, dp, seq, flags, p))) }
fn frame_udp(s: [u8; 4], d: [u8; 4], sp: u16, dp: u16, p: &[u8]) -> Vec<u8> { eth(0x0800, ipv4(s, d, 17, &udp(sp, dp, p))) }

fn monitor() -> Arc<Monitor> {
    let pm = ProcMap::new();
    pm.test_setup(&["10.0.0.2"], &[(true, "10.0.0.2", 5000, 1234, "firefox", "/usr/bin/firefox"), (false, "0.0.0.0", 6000, 4321, "syncthing", "/usr/bin/syncthing")]);
    Monitor::new(pm, None)
}
fn feed(m: &Monitor, data: &[u8]) { m.handle("eth0", Link::Ethernet, now_secs(), data, data.len()); std::thread::sleep(Duration::from_millis(2)); }
fn recs(m: &Monitor) -> Vec<Rec> { m.packets_since(0, 1000, None, None) }
fn after(m: &Monitor, ms: u64) { m.resolve_pending_at(Instant::now() + Duration::from_millis(ms)); }

#[test]
fn parses_protocols() {
    let dns = parse::parse(&frame_udp(ME, [8, 8, 8, 8], 6000, 53, &dns_query("example.com")), Link::Ethernet, 1.0, 100);
    assert_eq!((dns.proto.as_str(), dns.domain.as_str(), dns.dport), ("DNS", "example.com", Some(53)));
    let http = parse::parse(&frame_tcp(ME, [1, 2, 3, 4], 5000, 80, 1, 0x18, b"GET /x HTTP/1.1\r\nHost: foo.test\r\n\r\n"), Link::Ethernet, 1.0, 100);
    assert_eq!((http.proto.as_str(), http.domain.as_str(), http.flags.as_str()), ("HTTP", "foo.test", "PA"));
    let syn = parse::parse(&frame_tcp(ME, [1, 2, 3, 4], 5000, 443, 1, 0x02, b""), Link::Ethernet, 1.0, 60);
    assert_eq!((syn.proto.as_str(), syn.flags.as_str(), syn.ttl), ("TCP", "S", Some(64)));
    let icmp = parse::parse(&eth(0x0800, ipv4(ME, [1, 1, 1, 1], 1, &[8, 0, 0, 0, 0, 0, 0, 0])), Link::Ethernet, 1.0, 60);
    assert_eq!((icmp.proto.as_str(), icmp.icmp_type), ("ICMP", Some(8)));
    let mut arp = vec![0, 1, 8, 0, 6, 4, 0, 1, 1, 2, 3, 4, 5, 6, 10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 10, 0, 0, 2];
    arp.truncate(28);
    let a = parse::parse(&eth(0x0806, arp), Link::Ethernet, 1.0, 42);
    assert!(a.proto == "ARP" && a.info.contains("Who has 10.0.0.2"), "{:?}", a);
}

#[test]
fn tls_sni_is_found() {
    let name = b"secure.example.org";
    let sni = [&[0u8][..], &(name.len() as u16).to_be_bytes(), name].concat();
    let list = [&(sni.len() as u16).to_be_bytes()[..], &sni].concat();
    let ext = [&[0u8, 0][..], &(list.len() as u16).to_be_bytes(), &list].concat();
    let body = [&[3u8, 3][..], &[0u8; 32], &[0u8], &[0, 2, 0x13, 1], &[1, 0], &(ext.len() as u16).to_be_bytes(), &ext].concat();
    let hs = [&[1u8][..], &(body.len() as u32).to_be_bytes()[1..], &body].concat();
    let rec = [&[0x16u8, 3, 1][..], &(hs.len() as u16).to_be_bytes(), &hs].concat();
    assert_eq!(parse::tls_sni(&rec).as_deref(), Some("secure.example.org"));
    assert_eq!(parse::tls_sni(b"not tls"), None);
}

#[test]
fn tree_has_ranges_and_filters() {
    let m = monitor();
    feed(&m, &frame_tcp(ME, [1, 2, 3, 4], 5000, 80, 1, 0x18, b"GET / HTTP/1.1\r\nHost: foo.test\r\n\r\n"));
    let (rec, raw, link) = m.get_packet(1).unwrap();
    let tree = crate::dissect::dissect(&rec, &raw, link);
    assert!(tree[0].title.starts_with("Frame 1:"));
    let ip = tree.iter().find(|n| n.title.starts_with("Internet Protocol Version 4")).unwrap();
    let src = ip.children.iter().find(|c| c.text.starts_with("Source Address")).unwrap();
    assert_eq!(src.range, Some([26, 30]));
    assert_eq!(src.filter.as_deref(), Some("ip.src == 10.0.0.2"));
    assert!(tree.iter().any(|n| n.title == "Hypertext Transfer Protocol"));
}

#[test]
fn attributes_traffic_to_apps() {
    let m = monitor();
    feed(&m, &frame_tcp(ME, [93, 184, 216, 34], 5000, 443, 1, 0x18, b"hello"));
    feed(&m, &frame_tcp([93, 184, 216, 34], ME, 443, 5000, 1, 0x10, b""));
    feed(&m, &frame_udp([8, 8, 4, 4], ME, 22000, 6000, b"x"));
    feed(&m, &eth(0x0800, ipv4(ME, [1, 1, 1, 1], 1, &[8, 0, 0, 0, 0, 0, 0, 0])));
    feed(&m, &frame_tcp([192, 168, 5, 5], [192, 168, 5, 6], 1111, 80, 1, 0x02, b""));
    let r = recs(&m);
    assert_eq!(r.iter().map(|x| x.app.as_str()).collect::<Vec<_>>(), ["firefox", "firefox", "syncthing", APP_SYSTEM, APP_OTHER]);
    assert_eq!(r.iter().map(|x| x.dir.as_str()).collect::<Vec<_>>(), ["out", "in", "in", "out", "transit"]);
    let snap = m.snapshot(Some("firefox"));
    assert_eq!(snap["scope"]["pkts"], 2);
    assert!(snap["scope"]["up"].as_u64().unwrap() > 0 && snap["scope"]["down"].as_u64().unwrap() > 0);
    assert_eq!(m.snapshot(Some("nope"))["scope"]["pkts"], 0);
}

#[test]
fn unknown_sockets_wait_then_resolve_or_become_unknown() {
    let m = monitor();
    feed(&m, &frame_tcp(ME, [1, 2, 3, 4], 7777, 80, 1, 0x02, b""));
    assert_eq!(recs(&m).len(), 0, "held while the socket table catches up");
    m.procmap.test_setup(&["10.0.0.2"], &[(true, "10.0.0.2", 7777, 1234, "firefox", "/usr/bin/firefox")]);
    after(&m, 0);
    assert_eq!(recs(&m)[0].app, "firefox");
    feed(&m, &frame_tcp(ME, [1, 2, 3, 4], 7778, 80, 1, 0x02, b""));
    after(&m, 4000);
    assert_eq!(recs(&m)[1].app, APP_UNKNOWN);
}

#[test]
fn duplicate_copies_are_dropped() {
    let m = monitor();
    let p = frame_tcp(ME, [1, 2, 3, 4], 5000, 80, 1, 0x18, b"dup");
    m.handle("lo", Link::Ethernet, 1.0, &p, p.len());
    m.handle("lo", Link::Ethernet, 1.0, &p, p.len());
    assert_eq!(recs(&m).len(), 1);
    std::thread::sleep(Duration::from_millis(70));
    m.handle("lo", Link::Ethernet, 1.0, &p, p.len());
    assert_eq!(recs(&m).len(), 2);
}

#[test]
fn alerts_fire() {
    let m = monitor();
    for p in 1..30u16 { feed(&m, &frame_tcp([10, 0, 0, 9], ME, 1000, p, p as u32, 0x02, b"")); }
    after(&m, 4000);
    let s = m.snapshot(None);
    assert!(s["alerts"].as_array().unwrap().iter().any(|a| a["title"] == "Port scan detected"));
    let m2 = monitor();
    let arp = |mac: u8| eth(0x0806, vec![0, 1, 8, 0, 6, 4, 0, 2, mac, mac, mac, mac, mac, mac, 10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 10, 0, 0, 2]);
    feed(&m2, &arp(0xaa));
    feed(&m2, &arp(0xbb));
    assert!(m2.snapshot(None)["alerts"].as_array().unwrap().iter().any(|a| a["title"] == "Possible ARP spoofing"));
}

#[test]
fn pause_and_clear() {
    let m = monitor();
    m.paused.store(true, std::sync::atomic::Ordering::SeqCst);
    feed(&m, &frame_tcp(ME, [1, 1, 1, 1], 5000, 80, 1, 0x02, b""));
    assert_eq!(m.snapshot(None)["scope"]["pkts"], 0);
    m.paused.store(false, std::sync::atomic::Ordering::SeqCst);
    feed(&m, &frame_tcp(ME, [1, 1, 1, 2], 5000, 80, 1, 0x02, b""));
    m.clear();
    assert_eq!(m.snapshot(None)["scope"]["pkts"], 0);
}

#[test]
fn follow_stream_reassembles_both_directions() {
    let m = monitor();
    let s = [93, 184, 216, 34];
    feed(&m, &frame_tcp(ME, s, 5000, 80, 100, 0x02, b""));
    feed(&m, &frame_tcp(s, ME, 80, 5000, 900, 0x12, b""));
    feed(&m, &frame_tcp(ME, s, 5000, 80, 101, 0x18, b"GET /x HTTP/1.1\r\n\r\n"));
    feed(&m, &frame_tcp(s, ME, 80, 5000, 901, 0x18, b"HTTP/1.1 200 OK\r\n\r\nhello"));
    std::thread::sleep(Duration::from_millis(60));
    feed(&m, &frame_tcp(s, ME, 80, 5000, 901, 0x18, b"HTTP/1.1 200 OK\r\n\r\nhello"));          // retransmission
    let v = m.with_ring(|it| crate::streams::follow(it, 3)).unwrap();
    assert_eq!(v["client"], "10.0.0.2:5000");
    let chunks = v["chunks"].as_array().unwrap();
    assert_eq!(chunks.len(), 2);
    assert!(chunks[0]["text"].as_str().unwrap().starts_with("GET /x"));
    assert!(chunks[1]["text"].as_str().unwrap().ends_with("hello"));
    assert_eq!(v["server_bytes"], 24);
    let udp = monitor();
    feed(&udp, &eth(0x0800, ipv4(ME, [1, 1, 1, 1], 1, &[8, 0, 0, 0, 0, 0, 0, 0])));
    assert!(udp.with_ring(|it| crate::streams::follow(it, 1)).is_err());
}

fn http(port: u16, method: &str, path: &str, body: &[u8], headers: &str) -> (u16, String) {
    let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(s, "{} {} HTTP/1.0\r\nHost: 127.0.0.1:{}\r\n{}Content-Length: {}\r\n\r\n", method, path, port, headers, body.len()).unwrap();
    s.write_all(body).unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).unwrap();
    let text = String::from_utf8_lossy(&out).to_string();
    let code = text[9..12].parse().unwrap();
    (code, text.split_once("\r\n\r\n").map(|x| x.1.to_string()).unwrap_or_default())
}

#[test]
fn http_api_end_to_end() {
    let m = monitor();
    feed(&m, &frame_udp(ME, [8, 8, 8, 8], 6000, 53, &dns_query("example.com")));
    feed(&m, &frame_tcp(ME, [1, 2, 3, 4], 5000, 80, 1, 0x18, b"GET / HTTP/1.1\r\nHost: foo.test\r\n\r\n"));
    let cap = Capture::new(m.clone(), Select::default(), String::new());
    let ctx = Arc::new(Ctx { mon: m.clone(), capture: cap, token: Some("tok".into()), last_seen: AtomicU64::new(0), on_shutdown: Box::new(|| {}) });
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    server::serve(ctx, "127.0.0.1", port).unwrap();
    std::thread::sleep(Duration::from_millis(200));

    let (c, b) = http(port, "GET", "/", b"", "");
    assert!(c == 200 && b.contains("Packet Monitor"));
    assert_eq!(http(port, "GET", "/static/app.js", b"", "").0, 200);
    let (_, b) = http(port, "GET", "/api/packets?since=0", b"", "");
    assert_eq!(serde_json::from_str::<serde_json::Value>(&b).unwrap().as_array().unwrap().len(), 2);
    let (_, b) = http(port, "GET", "/api/packets?since=0&filter=dns", b"", "");
    assert_eq!(serde_json::from_str::<serde_json::Value>(&b).unwrap()[0]["proto"], "DNS");
    let (c, b) = http(port, "GET", "/api/packets?since=0&filter=nonsense%20%3D%3D%201", b"", "");
    assert!(c == 400 && b.contains("nonsense"));
    assert!(http(port, "GET", "/api/filter/check?filter=tcp", b"", "").1.contains("true"));
    let (_, b) = http(port, "GET", "/api/packet/2", b"", "");
    let v: serde_json::Value = serde_json::from_str(&b).unwrap();
    assert!(!v["bytes"].as_str().unwrap().is_empty() && v["tree"][0]["title"].as_str().unwrap().starts_with("Frame 2"));
    assert_eq!(http(port, "GET", "/api/packet/999", b"", "").0, 404);
    assert!(http(port, "GET", "/api/stream/2", b"", "").1.contains("GET /"));

    // save the DNS packet, then open it again as a capture file
    let (c, b) = http(port, "POST", "/api/save/pcap?filter=dns", b"", "");
    assert_eq!(c, 200, "{}", b);
    let path = serde_json::from_str::<serde_json::Value>(&b).unwrap()["path"].as_str().unwrap().to_string();
    let (c, _) = http(port, "POST", "/api/open_pcap", format!("{{\"path\":\"{}\"}}", path).as_bytes(), "Content-Type: application/json\r\n");
    assert_eq!(c, 200);
    for _ in 0..50 { if !m.loading.load(std::sync::atomic::Ordering::SeqCst) { break; } std::thread::sleep(Duration::from_millis(50)); }
    let r = recs(&m);
    assert!(r.len() == 1 && r[0].proto == "DNS" && r[0].app == APP_FILE, "{:?}", r);
    assert!(http(port, "GET", "/api/stats", b"", "").1.contains(&path.replace('\\', "\\\\")));
    assert!(http(port, "POST", "/api/pause", b"", "").1.contains("false"));          // back to live
    let _ = std::fs::remove_file(&path);

    assert_eq!(http(port, "POST", "/api/clear", b"", "Origin: http://evil.example\r\n").0, 403);
    assert_eq!(http(port, "POST", "/api/shutdown?token=nope", b"", "").0, 403);
    assert_eq!(http(port, "POST", "/api/shutdown?token=tok", b"", "").0, 200);
}
