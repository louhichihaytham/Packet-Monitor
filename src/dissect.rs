//! Wireshark-style protocol tree for one packet, with byte ranges and "apply as filter" hints.
use crate::model::Rec;
use crate::parse::{self, mac_str, Link, L3, L4};
use serde::Serialize;

#[derive(Serialize)]
pub struct Child { pub text: String, #[serde(skip_serializing_if = "Option::is_none")] pub range: Option<[usize; 2]>, #[serde(skip_serializing_if = "Option::is_none")] pub filter: Option<String> }
#[derive(Serialize)]
pub struct Node { pub title: String, pub range: Option<[usize; 2]>, pub expanded: bool, pub children: Vec<Child> }

fn c(text: impl Into<String>, a: usize, b: usize) -> Child { Child { text: text.into(), range: Some([a, b]), filter: None } }
fn cf(text: impl Into<String>, a: usize, b: usize, f: String) -> Child { Child { text: text.into(), range: Some([a, b]), filter: Some(f) } }
fn plain(text: impl Into<String>) -> Child { Child { text: text.into(), range: None, filter: None } }

fn utc(ts: f64) -> String {
    let secs = ts.floor() as i64;
    let nanos = ((ts - ts.floor()) * 1e9) as u32;
    let (days, rem) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:09} UTC", y, m, d, rem / 3600, rem % 3600 / 60, rem % 60, nanos)
}

fn proto_name(p: u8) -> String {
    match p { 1 => "ICMP (1)".into(), 6 => "TCP (6)".into(), 17 => "UDP (17)".into(), 58 => "ICMPv6 (58)".into(), n => format!("protocol {}", n) }
}

pub fn dissect(rec: &Rec, raw: &[u8], link: Link) -> Vec<Node> {
    let n = raw.len();
    let lay = parse::layout(raw, link);
    let mut names: Vec<&str> = Vec::new();
    if lay.eth.is_some() { names.push("eth"); }
    match &lay.l3 { L3::V4(_) => names.push("ip"), L3::V6(_) => names.push("ipv6"), L3::Arp(_) => names.push("arp"), L3::None => {} }
    match &lay.l4 { L4::Tcp(_) => names.push("tcp"), L4::Udp(_) => names.push("udp"), L4::Icmp(i) => names.push(if i.v6 { "icmpv6" } else { "icmp" }), L4::None => {} }
    match rec.proto.as_str() { "DNS" => names.push("dns"), "HTTP" => names.push("http"), "TLS" => names.push("tls"), _ => {} }

    let app = format!("{}{}", rec.app, rec.pid.map(|p| format!(" (pid {})", p)).unwrap_or_default());
    let mut tree = vec![Node {
        title: format!("Frame {}: {} bytes on wire ({} bits), {} bytes captured", rec.id, rec.size, rec.size * 8, n),
        range: Some([0, n]), expanded: false,
        children: vec![
            Child { text: format!("Interface: {}", if rec.iface.is_empty() { "—" } else { &rec.iface }), range: None, filter: (!rec.iface.is_empty()).then(|| format!("iface == \"{}\"", rec.iface)) },
            plain(format!("Arrival Time: {}", utc(rec.ts))),
            plain(format!("Epoch Time: {:.9} seconds", rec.ts)),
            Child { text: format!("Frame Number: {}", rec.id), range: None, filter: Some(format!("frame.number == {}", rec.id)) },
            plain(format!("Frame Length: {} bytes ({} bits)", rec.size, rec.size * 8)),
            plain(format!("Capture Length: {} bytes ({} bits)", n, n * 8)),
            Child { text: format!("Application: {}", app), range: None, filter: Some(format!("app == \"{}\"", rec.app)) },
            plain(format!("Executable: {}", if rec.exe.is_empty() { "—" } else { &rec.exe })),
            plain(format!("Direction: {}", if rec.dir.is_empty() { "—" } else { &rec.dir })),
            plain(format!("Protocols in frame: {}", if names.is_empty() { "—".to_string() } else { names.join(":") })),
        ],
    }];

    if let Some(e) = &lay.eth {
        let (s, d) = (mac_str(&e.src), mac_str(&e.dst));
        let mut ch = vec![cf(format!("Destination: {}", d), 0, 6, format!("eth.dst == {}", d)), cf(format!("Source: {}", s), 6, 12, format!("eth.src == {}", s))];
        let tp = |et: u16| match et { 0x0800 => "IPv4", 0x86dd => "IPv6", 0x0806 => "ARP", _ => "other" };
        if let Some(v) = e.vlan { ch.push(c(format!("VLAN ID: {}", v), 14, 16)); }
        ch.push(c(format!("Type: {} (0x{:04x})", tp(e.ethertype), e.ethertype), e.hdr_len - 2, e.hdr_len));
        tree.push(Node { title: format!("Ethernet II, Src: {}, Dst: {}", s, d), range: Some([0, e.hdr_len]), expanded: true, children: ch });
    } else if link != Link::Other && lay.l3_off > 0 {
        tree.push(Node { title: format!("Link layer ({:?}), {} header bytes", link, lay.l3_off), range: Some([0, lay.l3_off]), expanded: false, children: vec![] });
    }

    match &lay.l3 {
        L3::V4(ip) => {
            let o = ip.off;
            let fl = format!("{}{}", if ip.flags & 2 != 0 { "Don't fragment " } else { "" }, if ip.flags & 1 != 0 { "More fragments" } else { "" });
            tree.push(Node { title: format!("Internet Protocol Version 4, Src: {}, Dst: {}", ip.src, ip.dst), range: Some([o, o + ip.hdr_len]), expanded: true, children: vec![
                c("Version: 4", o, o + 1), c(format!("Header Length: {} bytes", ip.hdr_len), o, o + 1), c("Differentiated Services", o + 1, o + 2),
                c(format!("Total Length: {}", ip.total), o + 2, o + 4), c(format!("Identification: 0x{:04x} ({})", ip.id, ip.id), o + 4, o + 6),
                c(format!("Flags: 0x{:x} {}", ip.flags, fl.trim()), o + 6, o + 8), c(format!("Fragment Offset: {}", ip.frag), o + 6, o + 8),
                cf(format!("Time to Live: {}", ip.ttl), o + 8, o + 9, format!("ip.ttl == {}", ip.ttl)), c(format!("Protocol: {}", proto_name(ip.proto)), o + 9, o + 10),
                c(format!("Header Checksum: 0x{:04x}", ip.chksum), o + 10, o + 12),
                cf(format!("Source Address: {}", ip.src), o + 12, o + 16, format!("ip.src == {}", ip.src)),
                cf(format!("Destination Address: {}", ip.dst), o + 16, o + 20, format!("ip.dst == {}", ip.dst)) ] });
        }
        L3::V6(ip) => {
            let o = ip.off;
            tree.push(Node { title: format!("Internet Protocol Version 6, Src: {}, Dst: {}", ip.src, ip.dst), range: Some([o, o + ip.hdr_len]), expanded: true, children: vec![
                c("Version: 6", o, o + 1), c(format!("Payload Length: {}", ip.plen), o + 4, o + 6), c(format!("Next Header: {}", proto_name(ip.nh)), o + 6, o + 7),
                c(format!("Hop Limit: {}", ip.hlim), o + 7, o + 8),
                cf(format!("Source Address: {}", ip.src), o + 8, o + 24, format!("ipv6.src == {}", ip.src)),
                cf(format!("Destination Address: {}", ip.dst), o + 24, o + 40, format!("ipv6.dst == {}", ip.dst)) ] });
        }
        L3::Arp(a) => {
            let o = a.off;
            tree.push(Node { title: format!("Address Resolution Protocol ({})", if a.op == 1 { "request" } else if a.op == 2 { "reply" } else { "other" }), range: Some([o, o + 28]), expanded: true, children: vec![
                c("Hardware type: Ethernet (1)", o, o + 2), c("Protocol type: IPv4 (0x0800)", o + 2, o + 4), c(format!("Opcode: {} ({})", if a.op == 1 { "request" } else { "reply" }, a.op), o + 6, o + 8),
                c(format!("Sender MAC address: {}", mac_str(&a.sha)), o + 8, o + 14), cf(format!("Sender IP address: {}", a.spa), o + 14, o + 18, format!("arp.src.proto_ipv4 == {}", a.spa)),
                c(format!("Target MAC address: {}", mac_str(&a.tha)), o + 18, o + 24), cf(format!("Target IP address: {}", a.tpa), o + 24, o + 28, format!("arp.dst.proto_ipv4 == {}", a.tpa)) ] });
        }
        L3::None => {}
    }

    let (pa, pb) = lay.payload;
    let pl = parse::payload(raw, &lay);
    match &lay.l4 {
        L4::Tcp(t) => {
            let o = t.off;
            let flag_names: Vec<&str> = [(1, "FIN"), (2, "SYN"), (4, "RST"), (8, "PSH"), (0x10, "ACK"), (0x20, "URG"), (0x40, "ECE"), (0x80, "CWR")].iter().filter(|(b, _)| t.flags & b != 0).map(|(_, n)| *n).collect();
            let mut ch = vec![
                cf(format!("Source Port: {}", t.sport), o, o + 2, format!("tcp.srcport == {}", t.sport)), cf(format!("Destination Port: {}", t.dport), o + 2, o + 4, format!("tcp.dstport == {}", t.dport)),
                c(format!("Sequence Number: {}", t.seq), o + 4, o + 8), c(format!("Acknowledgment Number: {}", t.ack), o + 8, o + 12),
                c(format!("Header Length: {} bytes", t.hdr_len), o + 12, o + 13),
                c(format!("Flags: 0x{:03x} ({})", t.flags, if flag_names.is_empty() { "none".to_string() } else { flag_names.join(", ") }), o + 13, o + 14),
            ];
            for (bit, name, f) in [(2u8, "SYN", "syn"), (0x10, "ACK", "ack"), (1, "FIN", "fin"), (4, "RST", "reset"), (8, "PSH", "push")] {
                if t.flags & bit != 0 { ch.push(Child { text: format!("    {}: Set", name), range: Some([o + 13, o + 14]), filter: Some(format!("tcp.flags.{} == 1", f)) }); }
            }
            ch.extend([c(format!("Window: {}", t.window), o + 14, o + 16), c(format!("Checksum: 0x{:04x}", t.chksum), o + 16, o + 18), c(format!("Urgent Pointer: {}", t.urg), o + 18, o + 20), plain(format!("TCP payload: {} bytes", pl.len()))]);
            tree.push(Node { title: format!("Transmission Control Protocol, Src Port: {}, Dst Port: {}, Seq: {}, Ack: {}, Len: {}", t.sport, t.dport, t.seq, t.ack, pl.len()), range: Some([o, o + t.hdr_len]), expanded: true, children: ch });
        }
        L4::Udp(u) => {
            let o = u.off;
            tree.push(Node { title: format!("User Datagram Protocol, Src Port: {}, Dst Port: {}", u.sport, u.dport), range: Some([o, o + 8]), expanded: true, children: vec![
                cf(format!("Source Port: {}", u.sport), o, o + 2, format!("udp.srcport == {}", u.sport)), cf(format!("Destination Port: {}", u.dport), o + 2, o + 4, format!("udp.dstport == {}", u.dport)),
                c(format!("Length: {}", u.len), o + 4, o + 6), c(format!("Checksum: 0x{:04x}", u.chksum), o + 6, o + 8) ] });
        }
        L4::Icmp(i) => {
            let o = i.off;
            tree.push(Node { title: if i.v6 { "Internet Control Message Protocol v6".into() } else { "Internet Control Message Protocol".into() }, range: Some([o, o + 4]), expanded: true, children: vec![
                cf(format!("Type: {} ({})", i.typ, parse::icmp_name(i.v6, i.typ)), o, o + 1, format!("icmp.type == {}", i.typ)), c(format!("Code: {}", i.code), o + 1, o + 2), c(format!("Checksum: 0x{:04x}", i.chksum), o + 2, o + 4) ] });
        }
        L4::None => {}
    }

    // application layer
    if rec.proto == "DNS" {
        if let Some(d) = parse::dns_parse(pl) {
            let mut ch = vec![c(format!("Transaction ID: 0x{:04x}", d.id), pa, pa + 2),
                c(format!("Flags: 0x{:04x} ({}, opcode {}, rcode {})", d.flags, if d.flags & 0x8000 != 0 { "response" } else { "query" }, (d.flags >> 11) & 0xf, d.flags & 0xf), pa + 2, pa + 4),
                c(format!("Questions: {}, Answer RRs: {}, Authority RRs: {}, Additional RRs: {}", d.qd, d.an, d.ns, d.ar), pa + 4, pa + 12)];
            for (name, t) in &d.questions { ch.push(Child { text: format!("Query: {}  type {}", name, parse::dns_type_name(*t)), range: Some([pa + 12, pb]), filter: Some(format!("dns.qry.name == \"{}\"", name)) }); }
            for a in &d.answers { ch.push(plain(format!("Answer: {}", a))); }
            tree.push(Node { title: format!("Domain Name System ({})", if d.flags & 0x8000 != 0 { "response" } else { "query" }), range: Some([pa, pb]), expanded: true, children: ch });
        }
    } else if rec.proto == "HTTP" {
        let text = String::from_utf8_lossy(&pl[..pl.len().min(4096)]).to_string();
        let head = text.split("\r\n\r\n").next().unwrap_or("");
        let mut ch = Vec::new();
        let mut off = pa;
        for (i, line) in head.split("\r\n").take(30).enumerate() {
            let len = line.len() + 2;
            let f = if i == 0 { None } else if line.to_lowercase().starts_with("host:") { Some(format!("http.host == \"{}\"", line[5..].trim())) } else { None };
            ch.push(Child { text: line.to_string(), range: Some([off, (off + len).min(pb)]), filter: f });
            off += len;
        }
        tree.push(Node { title: "Hypertext Transfer Protocol".into(), range: Some([pa, pb]), expanded: true, children: ch });
    } else if rec.proto == "TLS" && pl.len() >= 5 {
        let ctype = match pl[0] { 20 => "Change Cipher Spec", 21 => "Alert", 22 => "Handshake", 23 => "Application Data", _ => "Record" };
        let mut ch = vec![c(format!("Content Type: {} ({})", ctype, pl[0]), pa, pa + 1), c(format!("Version: 0x{:02x}{:02x}", pl[1], pl[2]), pa + 1, pa + 3), c(format!("Length: {}", parse::be16(pl, 3)), pa + 3, pa + 5)];
        if pl[0] == 22 && pl.len() > 5 { ch.push(c(format!("Handshake Type: {}", match pl[5] { 1 => "Client Hello (1)".to_string(), 2 => "Server Hello (2)".to_string(), n => format!("type {}", n) }), pa + 5, pa + 6)); }
        if !rec.domain.is_empty() { ch.push(Child { text: format!("Server Name: {}", rec.domain), range: None, filter: Some(format!("tls.sni == \"{}\"", rec.domain)) }); }
        tree.push(Node { title: "Transport Layer Security".into(), range: Some([pa, pb]), expanded: true, children: ch });
    } else if !pl.is_empty() && !matches!(lay.l4, L4::Icmp(_)) {
        tree.push(Node { title: format!("Data ({} bytes)", pl.len()), range: Some([pa, pb]), expanded: false, children: vec![
            c(format!("Text: {}", parse::printable(pl, 200)), pa, pb.min(pa + 200)),
            plain(format!("Hex: {}{}", pl.iter().take(48).map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join(" "), if pl.len() > 48 { " …" } else { "" })) ] });
    }
    if lay.l3_off == 0 && matches!(lay.l3, L3::None) && lay.eth.is_none() {
        tree.push(Node { title: "Could not decode this packet".into(), range: Some([0, n]), expanded: true, children: vec![] });
    }
    tree
}
