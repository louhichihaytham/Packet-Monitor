//! Packet decoding: finds every header (with byte offsets) and builds the flat record.
use crate::model::Rec;
use std::net::{Ipv4Addr, Ipv6Addr};

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Link { Ethernet, Null, RawIp, Sll, Sll2, Other }

pub fn link_from_dlt(dlt: i32) -> Link {
    match dlt { 1 => Link::Ethernet, 0 => Link::Null, 12 | 101 => Link::RawIp, 113 => Link::Sll, 276 => Link::Sll2, _ => Link::Other }
}

pub fn be16(b: &[u8], i: usize) -> u16 { u16::from_be_bytes([b[i], b[i + 1]]) }
pub fn be32(b: &[u8], i: usize) -> u32 { u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]) }
pub fn mac_str(m: &[u8]) -> String { m.iter().map(|b| format!("{:02x}", b)).collect::<Vec<_>>().join(":") }

#[derive(Clone, Debug)]
pub struct Eth { pub dst: [u8; 6], pub src: [u8; 6], pub ethertype: u16, pub hdr_len: usize, pub vlan: Option<u16> }
#[derive(Clone, Debug)]
pub struct Ip4 { pub off: usize, pub hdr_len: usize, pub total: usize, pub id: u16, pub flags: u8, pub frag: u16, pub ttl: u8, pub proto: u8, pub chksum: u16, pub src: Ipv4Addr, pub dst: Ipv4Addr }
#[derive(Clone, Debug)]
pub struct Ip6 { pub off: usize, pub hdr_len: usize, pub plen: usize, pub hlim: u8, pub nh: u8, pub src: Ipv6Addr, pub dst: Ipv6Addr }
#[derive(Clone, Debug)]
pub struct Arp { pub off: usize, pub op: u16, pub sha: [u8; 6], pub spa: Ipv4Addr, pub tha: [u8; 6], pub tpa: Ipv4Addr }
#[derive(Clone, Debug)]
pub struct Tcp { pub off: usize, pub hdr_len: usize, pub sport: u16, pub dport: u16, pub seq: u32, pub ack: u32, pub flags: u8, pub window: u16, pub chksum: u16, pub urg: u16 }
#[derive(Clone, Debug)]
pub struct Udp { pub off: usize, pub sport: u16, pub dport: u16, pub len: u16, pub chksum: u16 }
#[derive(Clone, Debug)]
pub struct Icmp { pub off: usize, pub v6: bool, pub typ: u8, pub code: u8, pub chksum: u16 }

#[derive(Clone, Debug)]
pub enum L3 { None, V4(Ip4), V6(Ip6), Arp(Arp) }
#[derive(Clone, Debug)]
pub enum L4 { None, Tcp(Tcp), Udp(Udp), Icmp(Icmp) }

#[derive(Clone, Debug)]
pub struct Layout {
    pub link: Link,
    pub eth: Option<Eth>,
    pub l3_off: usize,
    pub l3: L3,
    pub l4: L4,
    pub l3_end: usize,
    pub payload: (usize, usize),
}

pub fn layout(raw: &[u8], link: Link) -> Layout {
    let mut lay = Layout { link, eth: None, l3_off: 0, l3: L3::None, l4: L4::None, l3_end: raw.len(), payload: (raw.len(), raw.len()) };
    let (l3_off, ethertype) = match link {
        Link::Ethernet => {
            if raw.len() < 14 { return lay; }
            let mut et = be16(raw, 12);
            let (mut hl, mut vlan) = (14, None);
            if (et == 0x8100 || et == 0x88a8) && raw.len() >= 18 {
                vlan = Some(be16(raw, 14) & 0x0fff);
                et = be16(raw, 16);
                hl = 18;
            }
            lay.eth = Some(Eth { dst: raw[0..6].try_into().unwrap(), src: raw[6..12].try_into().unwrap(), ethertype: et, hdr_len: hl, vlan });
            (hl, et)
        }
        Link::Null => {
            if raw.len() < 4 { return lay; }
            let mut fam = u32::from_le_bytes(raw[0..4].try_into().unwrap());
            if fam > 255 { fam = fam.swap_bytes(); }
            (4, if fam == 2 { 0x0800 } else if matches!(fam, 10 | 24 | 28 | 30) { 0x86dd } else { 0 })
        }
        Link::RawIp => (0, match raw.first().map(|b| b >> 4) { Some(4) => 0x0800, Some(6) => 0x86dd, _ => 0 }),
        Link::Sll => { if raw.len() < 16 { return lay; } (16, be16(raw, 14)) }
        Link::Sll2 => { if raw.len() < 20 { return lay; } (20, be16(raw, 0)) }
        Link::Other => return lay,
    };
    lay.l3_off = l3_off;
    let b = &raw[l3_off.min(raw.len())..];
    let mut l4_proto = 0u8;
    let mut l4_off = 0usize;
    let mut fragment = false;
    match ethertype {
        0x0800 if b.len() >= 20 && b[0] >> 4 == 4 => {
            let hl = ((b[0] & 0xf) as usize) * 4;
            if hl >= 20 && b.len() >= hl {
                let total = be16(b, 2) as usize;
                let ff = be16(b, 6);
                let ip = Ip4 {
                    off: l3_off, hdr_len: hl, total, id: be16(b, 4), flags: (ff >> 13) as u8, frag: ff & 0x1fff, ttl: b[8], proto: b[9],
                    chksum: be16(b, 10), src: Ipv4Addr::new(b[12], b[13], b[14], b[15]), dst: Ipv4Addr::new(b[16], b[17], b[18], b[19]),
                };
                if total >= hl { lay.l3_end = raw.len().min(l3_off + total); }
                fragment = ip.frag != 0;
                l4_proto = ip.proto;
                l4_off = l3_off + hl;
                lay.l3 = L3::V4(ip);
            }
        }
        0x86dd if b.len() >= 40 && b[0] >> 4 == 6 => {
            let plen = be16(b, 4) as usize;
            let mut nh = b[6];
            let mut off = 40usize;
            for _ in 0..8 {
                match nh {
                    0 | 43 | 60 if b.len() >= off + 2 => { let l = (b[off + 1] as usize + 1) * 8; nh = b[off]; off += l; }
                    44 if b.len() >= off + 8 => { nh = b[off]; off += 8; fragment = true; }
                    _ => break,
                }
            }
            let mut s = [0u8; 16];
            let mut d = [0u8; 16];
            s.copy_from_slice(&b[8..24]);
            d.copy_from_slice(&b[24..40]);
            if plen > 0 { lay.l3_end = raw.len().min(l3_off + 40 + plen); }
            lay.l3 = L3::V6(Ip6 { off: l3_off, hdr_len: off, plen, hlim: b[7], nh, src: Ipv6Addr::from(s), dst: Ipv6Addr::from(d) });
            l4_proto = nh;
            l4_off = l3_off + off;
        }
        0x0806 if b.len() >= 28 => {
            lay.l3 = L3::Arp(Arp {
                off: l3_off, op: be16(b, 6), sha: b[8..14].try_into().unwrap(), spa: Ipv4Addr::new(b[14], b[15], b[16], b[17]),
                tha: b[18..24].try_into().unwrap(), tpa: Ipv4Addr::new(b[24], b[25], b[26], b[27]),
            });
        }
        _ => {}
    }
    if fragment || l4_off == 0 || l4_off > lay.l3_end { return lay; }
    let t = &raw[l4_off..lay.l3_end];
    match l4_proto {
        6 if t.len() >= 20 => {
            let hl = (((t[12] >> 4) as usize) * 4).max(20).min(t.len());
            lay.l4 = L4::Tcp(Tcp { off: l4_off, hdr_len: hl, sport: be16(t, 0), dport: be16(t, 2), seq: be32(t, 4), ack: be32(t, 8), flags: t[13], window: be16(t, 14), chksum: be16(t, 16), urg: be16(t, 18) });
            lay.payload = (l4_off + hl, lay.l3_end);
        }
        17 if t.len() >= 8 => {
            let len = be16(t, 4);
            lay.l4 = L4::Udp(Udp { off: l4_off, sport: be16(t, 0), dport: be16(t, 2), len, chksum: be16(t, 6) });
            let end = if len >= 8 { lay.l3_end.min(l4_off + len as usize) } else { lay.l3_end };
            lay.payload = (l4_off + 8, end);
        }
        1 | 58 if t.len() >= 4 => {
            lay.l4 = L4::Icmp(Icmp { off: l4_off, v6: l4_proto == 58, typ: t[0], code: t[1], chksum: be16(t, 2) });
            lay.payload = ((l4_off + 8).min(lay.l3_end), lay.l3_end);
        }
        _ => {}
    }
    lay
}

pub fn payload<'a>(raw: &'a [u8], lay: &Layout) -> &'a [u8] {
    let (a, b) = lay.payload;
    if a <= b && b <= raw.len() { &raw[a..b] } else { &[] }
}

pub fn tcp_flag_string(f: u8) -> String {
    let mut s = String::new();
    for (bit, ch) in [(0x01, 'F'), (0x02, 'S'), (0x04, 'R'), (0x08, 'P'), (0x10, 'A'), (0x20, 'U'), (0x40, 'E'), (0x80, 'C')] {
        if f & bit != 0 { s.push(ch); }
    }
    s
}

pub fn printable(data: &[u8], n: usize) -> String {
    data.iter().take(n).map(|&b| if (32..127).contains(&b) { b as char } else { '.' }).collect()
}

// ------------------------------------------------------------------------- //
// Application layers
// ------------------------------------------------------------------------- //
const HTTP_METHODS: [&[u8]; 7] = [b"GET ", b"POST ", b"PUT ", b"HEAD ", b"DELETE ", b"OPTIONS ", b"PATCH "];

pub fn is_http_request(p: &[u8]) -> bool { HTTP_METHODS.iter().any(|m| p.starts_with(m)) }
pub fn is_http_response(p: &[u8]) -> bool { p.starts_with(b"HTTP/1.") }

pub fn http_head(p: &[u8]) -> (String, String) {
    let text = String::from_utf8_lossy(&p[..p.len().min(2048)]).to_string();
    let mut lines = text.split("\r\n");
    let first = lines.next().unwrap_or("").chars().take(100).collect::<String>();
    let host = lines.take(20).find_map(|l| {
        let lower = l.to_ascii_lowercase();
        lower.strip_prefix("host:").map(|_| l[5..].trim().to_string())
    }).unwrap_or_default();
    (first, host)
}

pub fn tls_sni(d: &[u8]) -> Option<String> {
    let g = |i: usize| d.get(i).copied();
    if g(0)? != 0x16 || g(5)? != 0x01 { return None; }
    let mut pos = 43usize;
    pos += 1 + g(pos)? as usize;
    pos += 2 + u16::from_be_bytes([g(pos)?, g(pos + 1)?]) as usize;
    pos += 1 + g(pos)? as usize;
    let end = pos + 2 + u16::from_be_bytes([g(pos)?, g(pos + 1)?]) as usize;
    pos += 2;
    while pos + 4 <= end {
        let ext = u16::from_be_bytes([g(pos)?, g(pos + 1)?]);
        let len = u16::from_be_bytes([g(pos + 2)?, g(pos + 3)?]) as usize;
        if ext == 0 {
            let nlen = u16::from_be_bytes([g(pos + 7)?, g(pos + 8)?]) as usize;
            return d.get(pos + 9..pos + 9 + nlen).map(|s| String::from_utf8_lossy(s).to_string());
        }
        pos += 4 + len;
    }
    None
}

pub fn is_tls_record(p: &[u8]) -> bool { p.len() >= 5 && (20..=23).contains(&p[0]) && p[1] == 3 && p[2] <= 4 }

pub struct Dns { pub id: u16, pub flags: u16, pub qd: u16, pub an: u16, pub ns: u16, pub ar: u16, pub questions: Vec<(String, u16)>, pub answers: Vec<String> }

fn dns_name(m: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    let mut jumped = false;
    let mut end = 0usize;
    for _ in 0..64 {
        let l = *m.get(pos)? as usize;
        if l == 0 { if !jumped { end = pos + 1; } return Some((name, end)); }
        if l & 0xc0 == 0xc0 {
            let ptr = ((l & 0x3f) << 8) | *m.get(pos + 1)? as usize;
            if !jumped { end = pos + 2; }
            jumped = true;
            pos = ptr;
            continue;
        }
        let label = m.get(pos + 1..pos + 1 + l)?;
        if !name.is_empty() { name.push('.'); }
        name.push_str(&String::from_utf8_lossy(label));
        pos += 1 + l;
    }
    None
}

pub fn dns_parse(m: &[u8]) -> Option<Dns> {
    if m.len() < 12 { return None; }
    let (qd, an, ns, ar) = (be16(m, 4), be16(m, 6), be16(m, 8), be16(m, 10));
    if qd == 0 || qd > 16 { return None; }
    let mut pos = 12;
    let mut questions = Vec::new();
    for _ in 0..qd {
        let (n, p) = dns_name(m, pos)?;
        if p + 4 > m.len() { return None; }
        questions.push((n, be16(m, p)));
        pos = p + 4;
    }
    let mut answers = Vec::new();
    for _ in 0..an.min(16) {
        let Some((n, p)) = dns_name(m, pos) else { break };
        if p + 10 > m.len() { break; }
        let (typ, rdlen) = (be16(m, p), be16(m, p + 8) as usize);
        let rd = p + 10;
        let data = match (typ, m.get(rd..rd + rdlen)) {
            (1, Some(b)) if b.len() == 4 => format!("A {}", Ipv4Addr::new(b[0], b[1], b[2], b[3])),
            (28, Some(b)) if b.len() == 16 => { let mut a = [0u8; 16]; a.copy_from_slice(b); format!("AAAA {}", Ipv6Addr::from(a)) }
            (5, _) => format!("CNAME {}", dns_name(m, rd).map(|x| x.0).unwrap_or_default()),
            (t, _) => format!("type {}", t),
        };
        answers.push(format!("{}: {}", n, data));
        pos = rd + rdlen;
    }
    Some(Dns { id: be16(m, 0), flags: be16(m, 2), qd, an, ns, ar, questions, answers })
}

pub fn dns_type_name(t: u16) -> String {
    match t { 1 => "A", 2 => "NS", 5 => "CNAME", 6 => "SOA", 12 => "PTR", 15 => "MX", 16 => "TXT", 28 => "AAAA", 33 => "SRV", 65 => "HTTPS", 255 => "ANY", _ => return format!("type {}", t) }.to_string()
}

pub fn icmp_name(v6: bool, t: u8) -> String {
    if v6 {
        return match t { 128 => "Echo request", 129 => "Echo reply", 133 => "Router solicitation", 134 => "Router advertisement", 135 => "Neighbor solicitation", 136 => "Neighbor advertisement", 1 => "Unreachable", _ => return format!("type {}", t) }.to_string();
    }
    match t { 0 => "Echo reply", 3 => "Unreachable", 5 => "Redirect", 8 => "Echo request", 11 => "Time exceeded", _ => return format!("type {}", t) }.to_string()
}

// ------------------------------------------------------------------------- //
// Record
// ------------------------------------------------------------------------- //
pub fn parse(raw: &[u8], link: Link, ts: f64, wire_len: usize) -> Rec {
    let lay = layout(raw, link);
    let mut r = Rec { ts, size: wire_len.max(raw.len()), proto: "Other".into(), ..Default::default() };
    if let Some(e) = &lay.eth {
        r.src_mac = mac_str(&e.src);
        r.dst_mac = mac_str(&e.dst);
    }
    match &lay.l3 {
        L3::Arp(a) => {
            r.proto = "ARP".into();
            r.src = a.spa.to_string();
            r.dst = a.tpa.to_string();
            r.src_mac = mac_str(&a.sha);
            r.info = if a.op == 1 { format!("Who has {}? Tell {}", a.tpa, a.spa) } else { format!("{} is at {}", a.spa, mac_str(&a.sha)) };
            return r;
        }
        L3::V4(ip) => { r.src = ip.src.to_string(); r.dst = ip.dst.to_string(); r.ttl = Some(ip.ttl); }
        L3::V6(ip) => { r.src = ip.src.to_string(); r.dst = ip.dst.to_string(); r.ttl = Some(ip.hlim); }
        L3::None => { r.info = format!("{} bytes, unsupported link or protocol", raw.len()); return r; }
    }
    let pl = payload(raw, &lay);
    match &lay.l4 {
        L4::Tcp(t) => {
            r.proto = "TCP".into();
            r.l4 = "tcp".into();
            r.sport = Some(t.sport);
            r.dport = Some(t.dport);
            r.flags = tcp_flag_string(t.flags);
            r.info = format!("{} → {} [{}] seq={} len={}", t.sport, t.dport, r.flags, t.seq, pl.len());
            if is_http_request(pl) {
                let (first, host) = http_head(pl);
                r.proto = "HTTP".into();
                r.info = format!("{}  host={}", first, host);
                r.domain = host;
            } else if is_http_response(pl) {
                r.proto = "HTTP".into();
                r.info = http_head(pl).0;
            } else if let Some(sni) = tls_sni(pl) {
                r.proto = "TLS".into();
                r.info = format!("ClientHello  sni={}", sni);
                r.domain = sni;
            } else if is_tls_record(pl) {
                r.proto = "TLS".into();
                r.info = format!("{} [{}] len={}", match pl[0] { 20 => "Change Cipher Spec", 21 => "Alert", 22 => "Handshake", _ => "Application Data" }, r.flags, pl.len());
            }
        }
        L4::Udp(u) => {
            r.proto = "UDP".into();
            r.l4 = "udp".into();
            r.sport = Some(u.sport);
            r.dport = Some(u.dport);
            r.info = format!("{} → {} len={}", u.sport, u.dport, u.len);
            if [u.sport, u.dport].iter().any(|p| matches!(p, 53 | 5353 | 5355)) {
                if let Some(d) = dns_parse(pl) {
                    r.proto = "DNS".into();
                    let q = d.questions.first().map(|q| q.0.clone()).unwrap_or_default();
                    r.info = format!("{}  {}", if d.flags & 0x8000 != 0 { "Response" } else { "Query" }, q);
                    r.domain = q;
                }
            }
        }
        L4::Icmp(i) => {
            r.proto = if i.v6 { "ICMPv6".into() } else { "ICMP".into() };
            r.icmp_type = Some(i.typ);
            r.icmp_code = Some(i.code);
            r.info = format!("{} (code {})", icmp_name(i.v6, i.typ), i.code);
        }
        L4::None => { r.info = format!("{} → {}", r.src, r.dst); }
    }
    r.payload = printable(pl, 120);
    r
}
