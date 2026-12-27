//! Wireshark-style display filters, e.g.  ip.addr == 10.0.0.0/8 && tcp.port == 443 && app == "curl"
//! Operators: == != > < >= <= (eq ne gt lt ge le), contains, matches, in {..}; logic: && || ! and or not.
use crate::model::Rec;
use regex::{Regex, RegexBuilder};
use std::net::IpAddr;

#[derive(Debug, Clone)]
pub struct FilterError { pub msg: String, pub pos: usize }
fn err<T>(msg: impl Into<String>, pos: usize) -> Result<T, FilterError> { Err(FilterError { msg: msg.into(), pos }) }

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind { Bool, Int, Float, Ip, Str, IStr, Mac }

#[derive(Clone, Debug)]
enum V { I(i64), F(f64), S(String) }

fn kind_of(name: &str) -> Option<Kind> {
    use Kind::*;
    Some(match name {
        "frame" | "eth" | "ip" | "ipv6" | "arp" | "icmp" | "icmpv6" | "tcp" | "udp" | "dns" | "http" | "http.request" | "tls" | "ssl" => Bool,
        "frame.number" | "frame.len" | "frame.cap_len" | "app.pid" | "ip.ttl" | "icmp.type" | "icmp.code" | "tcp.srcport" | "tcp.dstport"
        | "tcp.port" | "tcp.flags" | "tcp.flags.fin" | "tcp.flags.syn" | "tcp.flags.reset" | "tcp.flags.rst" | "tcp.flags.push"
        | "tcp.flags.psh" | "tcp.flags.ack" | "tcp.flags.urg" | "udp.srcport" | "udp.dstport" | "udp.port" => Int,
        "frame.time_epoch" => Float,
        "ip.src" | "ip.dst" | "ip.addr" | "ipv6.src" | "ipv6.dst" | "ipv6.addr" | "arp.src.proto_ipv4" | "arp.dst.proto_ipv4" => Ip,
        "http.request.method" => Str,
        "frame.interface_name" | "iface" | "direction" | "app" | "app.path" | "dns.qry.name" | "http.host" | "tls.sni"
        | "tls.handshake.extensions_server_name" => IStr,
        "eth.src" | "eth.dst" | "eth.addr" => Mac,
        _ => return None,
    })
}

fn tcp_bits(r: &Rec) -> Option<i64> {
    if r.l4 != "tcp" { return None; }
    let mut v = 0;
    for c in r.flags.chars() {
        v |= match c { 'F' => 1, 'S' => 2, 'R' => 4, 'P' => 8, 'A' => 0x10, 'U' => 0x20, 'E' => 0x40, 'C' => 0x80, _ => 0 };
    }
    Some(v)
}
fn is_ip(r: &Rec) -> bool { r.proto != "ARP" && !r.src.is_empty() && !r.src.contains(':') }
fn is_ip6(r: &Rec) -> bool { r.proto != "ARP" && r.src.contains(':') }
fn s(x: &str) -> Vec<V> { if x.is_empty() { vec![] } else { vec![V::S(x.to_string())] } }
fn one<T: Into<i64>>(x: Option<T>) -> Vec<V> { x.map(|v| vec![V::I(v.into())]).unwrap_or_default() }
fn b(cond: bool) -> Vec<V> { if cond { vec![V::I(1)] } else { vec![] } }
fn ports(r: &Rec, l4: &str, which: u8) -> Vec<V> {
    if r.l4 != l4 { return vec![]; }
    let (Some(a), Some(c)) = (r.sport, r.dport) else { return vec![] };
    match which { 0 => vec![V::I(a as i64)], 1 => vec![V::I(c as i64)], _ => vec![V::I(a as i64), V::I(c as i64)] }
}
fn flag(r: &Rec, mask: i64) -> Vec<V> { tcp_bits(r).map(|v| vec![V::I((v & mask != 0) as i64)]).unwrap_or_default() }

fn values(name: &str, r: &Rec) -> Vec<V> {
    match name {
        "frame" => vec![V::I(1)],
        "frame.number" => vec![V::I(r.id as i64)],
        "frame.len" | "frame.cap_len" => vec![V::I(r.size as i64)],
        "frame.time_epoch" => vec![V::F(r.ts)],
        "frame.interface_name" | "iface" => s(&r.iface),
        "direction" => s(&r.dir),
        "app" => s(&r.app),
        "app.pid" => one(r.pid),
        "app.path" => s(&r.exe),
        "eth" => b(!r.src_mac.is_empty()),
        "eth.src" => s(&r.src_mac),
        "eth.dst" => s(&r.dst_mac),
        "eth.addr" => [&r.src_mac, &r.dst_mac].iter().filter(|m| !m.is_empty()).map(|m| V::S((*m).clone())).collect(),
        "ip" => b(is_ip(r)),
        "ip.src" => if is_ip(r) { s(&r.src) } else { vec![] },
        "ip.dst" => if is_ip(r) { s(&r.dst) } else { vec![] },
        "ip.addr" => if is_ip(r) { vec![V::S(r.src.clone()), V::S(r.dst.clone())] } else { vec![] },
        "ip.ttl" => if is_ip(r) { one(r.ttl) } else { vec![] },
        "ipv6" => b(is_ip6(r)),
        "ipv6.src" => if is_ip6(r) { s(&r.src) } else { vec![] },
        "ipv6.dst" => if is_ip6(r) { s(&r.dst) } else { vec![] },
        "ipv6.addr" => if is_ip6(r) { vec![V::S(r.src.clone()), V::S(r.dst.clone())] } else { vec![] },
        "arp" => b(r.proto == "ARP"),
        "arp.src.proto_ipv4" => if r.proto == "ARP" { s(&r.src) } else { vec![] },
        "arp.dst.proto_ipv4" => if r.proto == "ARP" { s(&r.dst) } else { vec![] },
        "icmp" => b(r.proto == "ICMP"),
        "icmp.type" => one(r.icmp_type),
        "icmp.code" => one(r.icmp_code),
        "icmpv6" => b(r.proto == "ICMPv6"),
        "tcp" => b(r.l4 == "tcp"),
        "tcp.srcport" => ports(r, "tcp", 0),
        "tcp.dstport" => ports(r, "tcp", 1),
        "tcp.port" => ports(r, "tcp", 2),
        "tcp.flags" => one(tcp_bits(r)),
        "tcp.flags.fin" => flag(r, 1),
        "tcp.flags.syn" => flag(r, 2),
        "tcp.flags.reset" | "tcp.flags.rst" => flag(r, 4),
        "tcp.flags.push" | "tcp.flags.psh" => flag(r, 8),
        "tcp.flags.ack" => flag(r, 0x10),
        "tcp.flags.urg" => flag(r, 0x20),
        "udp" => b(r.l4 == "udp"),
        "udp.srcport" => ports(r, "udp", 0),
        "udp.dstport" => ports(r, "udp", 1),
        "udp.port" => ports(r, "udp", 2),
        "dns" => b(r.proto == "DNS"),
        "dns.qry.name" => if r.proto == "DNS" { s(&r.domain) } else { vec![] },
        "http" | "http.request" => b(r.proto == "HTTP"),
        "http.request.method" => if r.proto == "HTTP" { s(r.info.split(' ').next().unwrap_or("")) } else { vec![] },
        "http.host" => if r.proto == "HTTP" { s(&r.domain) } else { vec![] },
        "tls" | "ssl" => b(r.proto == "TLS"),
        "tls.sni" | "tls.handshake.extensions_server_name" => if r.proto == "TLS" { s(&r.domain) } else { vec![] },
        _ => vec![],
    }
}

#[derive(Clone, Copy, Debug)]
enum Op { Eq, Ne, Gt, Lt, Ge, Le }

#[derive(Clone, Debug)]
enum Lit { Int(i64), Float(f64), Range(i64, i64), Net(IpAddr, u8), Str(String) }

#[derive(Debug)]
enum Expr {
    True,
    Or(Box<Expr>, Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Not(Box<Expr>),
    Present(String),
    Cmp(String, Kind, Op, Lit),
    In(String, Kind, Vec<Lit>),
    Contains(String, Kind, String),
    Matches(String, Regex),
}

fn ip_u128(a: IpAddr) -> u128 { match a { IpAddr::V4(v) => u32::from(v) as u128, IpAddr::V6(v) => u128::from(v) } }
fn net_has(net: IpAddr, prefix: u8, ip: IpAddr) -> bool {
    match (net, ip) {
        (IpAddr::V4(n), IpAddr::V4(i)) => { let m = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix.min(32)) }; u32::from(n) & m == u32::from(i) & m }
        (IpAddr::V6(n), IpAddr::V6(i)) => { let m = if prefix == 0 { 0 } else { u128::MAX << (128 - prefix.min(128)) }; u128::from(n) & m == u128::from(i) & m }
        _ => false,
    }
}

fn lit_eq(kind: Kind, v: &V, lit: &Lit) -> bool {
    match (kind, v, lit) {
        (Kind::Int, V::I(a), Lit::Int(b)) => a == b,
        (Kind::Int, V::I(a), Lit::Range(lo, hi)) => a >= lo && a <= hi,
        (Kind::Float, V::F(a), Lit::Float(b)) => a == b,
        (Kind::Ip, V::S(a), Lit::Net(n, p)) => a.parse::<IpAddr>().map(|ip| net_has(*n, *p, ip)).unwrap_or(false),
        (Kind::IStr | Kind::Mac, V::S(a), Lit::Str(b)) => a.eq_ignore_ascii_case(b),
        (Kind::Str, V::S(a), Lit::Str(b)) => a == b,
        _ => false,
    }
}

fn lit_order(kind: Kind, v: &V, lit: &Lit) -> Option<std::cmp::Ordering> {
    match (kind, v, lit) {
        (Kind::Int, V::I(a), Lit::Int(b)) => Some(a.cmp(b)),
        (Kind::Float, V::F(a), Lit::Float(b)) => a.partial_cmp(b),
        (Kind::Ip, V::S(a), Lit::Net(n, _)) => a.parse::<IpAddr>().ok().map(|ip| ip_u128(ip).cmp(&ip_u128(*n))),
        _ => None,
    }
}

impl Expr {
    fn eval(&self, r: &Rec) -> bool {
        match self {
            Expr::True => true,
            Expr::Or(a, b) => a.eval(r) || b.eval(r),
            Expr::And(a, b) => a.eval(r) && b.eval(r),
            Expr::Not(a) => !a.eval(r),
            Expr::Present(f) => !values(f, r).is_empty(),
            Expr::Cmp(f, k, op, lit) => {
                let vs = values(f, r);
                match op {
                    Op::Eq => vs.iter().any(|v| lit_eq(*k, v, lit)),
                    Op::Ne => !vs.is_empty() && !vs.iter().any(|v| lit_eq(*k, v, lit)),
                    _ => vs.iter().any(|v| match lit_order(*k, v, lit) {
                        Some(o) => match op { Op::Gt => o.is_gt(), Op::Lt => o.is_lt(), Op::Ge => o.is_ge(), _ => o.is_le() },
                        None => false,
                    }),
                }
            }
            Expr::In(f, k, lits) => values(f, r).iter().any(|v| lits.iter().any(|l| lit_eq(*k, v, l))),
            Expr::Contains(f, k, needle) => values(f, r).iter().any(|v| match v {
                V::S(x) => if *k == Kind::IStr { x.to_lowercase().contains(&needle.to_lowercase()) } else { x.contains(needle.as_str()) },
                _ => false,
            }),
            Expr::Matches(f, re) => values(f, r).iter().any(|v| matches!(v, V::S(x) if re.is_match(x))),
        }
    }
}

pub struct Filter(Expr);
impl Filter {
    pub fn matches(&self, r: &Rec) -> bool { self.0.eval(r) }
}

#[derive(Debug, Clone, PartialEq)]
enum TK { Str, Op, Word }
#[derive(Debug, Clone)]
struct Tok { k: TK, t: String, pos: usize }

fn tokenize(text: &str) -> Result<Vec<Tok>, FilterError> {
    let cs: Vec<char> = text.chars().collect();
    let (mut i, mut out) = (0usize, Vec::new());
    while i < cs.len() {
        let c = cs[i];
        if c.is_whitespace() { i += 1; continue; }
        let start = i;
        if c == '"' {
            i += 1;
            let mut t = String::new();
            loop {
                match cs.get(i) {
                    None => return err("Unterminated string", start),
                    Some('\\') if i + 1 < cs.len() => { t.push(cs[i + 1]); i += 2; }
                    Some('"') => { i += 1; break; }
                    Some(&ch) => { t.push(ch); i += 1; }
                }
            }
            out.push(Tok { k: TK::Str, t, pos: start });
            continue;
        }
        let two: String = cs[i..(i + 2).min(cs.len())].iter().collect();
        if ["||", "&&", "==", "!=", ">=", "<="].contains(&two.as_str()) {
            out.push(Tok { k: TK::Op, t: two, pos: start });
            i += 2;
            continue;
        }
        if "()!<>{}".contains(c) {
            out.push(Tok { k: TK::Op, t: c.to_string(), pos: start });
            i += 1;
            continue;
        }
        let mut t = String::new();
        while i < cs.len() && !cs[i].is_whitespace() && !"()!<>={}&|\"".contains(cs[i]) { t.push(cs[i]); i += 1; }
        if t.is_empty() { return err(format!("Unexpected character {:?}", c), start); }
        out.push(Tok { k: TK::Word, t, pos: start });
    }
    Ok(out)
}

struct P { toks: Vec<Tok>, i: usize, len: usize }

impl P {
    fn peek(&self) -> Option<&Tok> { self.toks.get(self.i) }
    fn take(&mut self) -> Option<Tok> { let t = self.toks.get(self.i).cloned(); self.i += 1; t }
    fn is(&self, vals: &[&str]) -> bool {
        self.peek().map(|t| t.k != TK::Str && vals.contains(&t.t.to_lowercase().as_str())).unwrap_or(false)
    }
    fn or(&mut self) -> Result<Expr, FilterError> {
        let mut l = self.and()?;
        while self.is(&["||", "or"]) { self.take(); l = Expr::Or(Box::new(l), Box::new(self.and()?)); }
        Ok(l)
    }
    fn and(&mut self) -> Result<Expr, FilterError> {
        let mut l = self.not()?;
        while self.is(&["&&", "and"]) { self.take(); l = Expr::And(Box::new(l), Box::new(self.not()?)); }
        Ok(l)
    }
    fn not(&mut self) -> Result<Expr, FilterError> {
        if self.is(&["!", "not"]) { self.take(); return Ok(Expr::Not(Box::new(self.not()?))); }
        self.primary()
    }
    fn primary(&mut self) -> Result<Expr, FilterError> {
        let Some(t) = self.take() else { return err("Filter ends unexpectedly", self.len) };
        if t.k == TK::Op && t.t == "(" {
            let e = self.or()?;
            return match self.take() { Some(c) if c.t == ")" => Ok(e), Some(c) => err("Missing closing parenthesis", c.pos), None => err("Missing closing parenthesis", self.len) };
        }
        if t.k != TK::Word { return err(format!("Unexpected {:?}", t.t), t.pos); }
        let name = t.t.to_lowercase();
        let Some(kind) = kind_of(&name) else { return err(format!("\"{}\" is neither a field nor a protocol name", t.t), t.pos) };
        let op_word = self.peek().filter(|n| n.k != TK::Str).map(|n| n.t.to_lowercase());
        let cmp = op_word.as_deref().and_then(|w| match w {
            "==" | "eq" => Some(Op::Eq), "!=" | "ne" => Some(Op::Ne), ">" | "gt" => Some(Op::Gt), "<" | "lt" => Some(Op::Lt),
            ">=" | "ge" => Some(Op::Ge), "<=" | "le" => Some(Op::Le), _ => None });
        let special = op_word.as_deref().filter(|w| ["contains", "matches", "in"].contains(w)).map(|w| w.to_string());
        if cmp.is_none() && special.is_none() { return Ok(Expr::Present(name)); }
        self.take();
        if kind == Kind::Bool { return err(format!("\"{}\" cannot be compared; use it on its own", t.t), t.pos); }
        if special.as_deref() == Some("in") {
            let Some(o) = self.take() else { return err("Expected '{' after 'in'", self.len) };
            if o.t != "{" { return err("Expected '{' after 'in'", o.pos); }
            let mut lits = Vec::new();
            loop {
                let Some(x) = self.take() else { return err("Missing closing '}'", self.len) };
                if x.k == TK::Op && x.t == "}" { break; }
                lits.push(lit(kind, &x)?);
            }
            if lits.is_empty() { return err("Empty set", o.pos); }
            return Ok(Expr::In(name, kind, lits));
        }
        let Some(v) = self.take() else { return err("Missing value after the operator", self.len) };
        if v.k == TK::Op { return err("Missing value after the operator", v.pos); }
        match special.as_deref() {
            Some("contains") | Some("matches") => {
                if matches!(kind, Kind::Int | Kind::Float | Kind::Bool) { return err(format!("\"{}\" does not work on numeric field \"{}\"", special.unwrap(), t.t), v.pos); }
                if special.as_deref() == Some("contains") { return Ok(Expr::Contains(name, kind, v.t)); }
                let re = RegexBuilder::new(&v.t).case_insensitive(kind == Kind::IStr).build().map_err(|e| FilterError { msg: format!("Bad regular expression: {}", e).lines().next().unwrap_or("").to_string(), pos: v.pos })?;
                Ok(Expr::Matches(name, re))
            }
            _ => Ok(Expr::Cmp(name, kind, cmp.unwrap(), lit(kind, &v)?)),
        }
    }
}

fn lit(kind: Kind, t: &Tok) -> Result<Lit, FilterError> {
    let text = t.t.as_str();
    match kind {
        Kind::Int | Kind::Float => {
            if kind == Kind::Int {
                if let Some((a, b)) = text.split_once("..") {
                    let p = |x: &str| parse_int(x).ok_or(FilterError { msg: format!("{:?} is not a valid number", x), pos: t.pos });
                    return Ok(Lit::Range(p(a)?, p(b)?));
                }
                if text.eq_ignore_ascii_case("true") { return Ok(Lit::Int(1)); }
                if text.eq_ignore_ascii_case("false") { return Ok(Lit::Int(0)); }
                return parse_int(text).map(Lit::Int).ok_or(FilterError { msg: format!("{:?} is not a valid number", text), pos: t.pos });
            }
            text.parse::<f64>().map(Lit::Float).map_err(|_| FilterError { msg: format!("{:?} is not a valid number", text), pos: t.pos })
        }
        Kind::Ip => {
            let (a, p) = text.split_once('/').map(|(a, p)| (a, p.parse::<u8>().ok())).unwrap_or((text, None));
            match a.parse::<IpAddr>() {
                Ok(ip) => Ok(Lit::Net(ip, p.unwrap_or(if ip.is_ipv4() { 32 } else { 128 }))),
                Err(_) => err(format!("{:?} is not a valid IP address", text), t.pos),
            }
        }
        Kind::Mac => Ok(Lit::Str(text.to_lowercase().replace('-', ":"))),
        _ => Ok(Lit::Str(text.to_string())),
    }
}
fn parse_int(x: &str) -> Option<i64> {
    if let Some(h) = x.strip_prefix("0x").or_else(|| x.strip_prefix("0X")) { i64::from_str_radix(h, 16).ok() } else { x.parse().ok() }
}

pub fn compile(text: &str) -> Result<Filter, FilterError> {
    let toks = tokenize(text)?;
    if toks.is_empty() { return Ok(Filter(Expr::True)); }
    let mut p = P { toks, i: 0, len: text.chars().count() };
    let e = p.or()?;
    if let Some(t) = p.peek() { return err(format!("Unexpected {:?}", t.t), t.pos); }
    Ok(Filter(e))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn rec() -> Rec {
        Rec { id: 5, size: 100, ts: 1.0, iface: "eth0".into(), dir: "out".into(), app: "curl".into(), pid: Some(12), exe: "/usr/bin/curl".into(),
              src_mac: "aa:bb:cc:dd:ee:ff".into(), dst_mac: "11:22:33:44:55:66".into(), src: "10.1.2.3".into(), dst: "93.184.216.34".into(),
              proto: "TLS".into(), l4: "tcp".into(), sport: Some(40000), dport: Some(443), flags: "S".into(), ttl: Some(64),
              domain: "Example.com".into(), info: "x".into(), ..Default::default() }
    }
    #[test]
    fn filters() {
        let r = rec();
        for (f, want) in [
            ("ip.addr == 10.0.0.0/8", true), ("ip.addr == 8.8.8.8", false), ("tcp.port == 443 && !udp", true), ("tcp.port == 80 || udp", false),
            ("app == \"CURL\"", true), ("app != \"firefox\"", true), ("tcp.flags.syn == 1 && tcp.flags.ack == 0", true),
            ("tls.sni contains \"example\"", true), ("tls.sni matches \"^ex.*com$\"", true), ("tcp.port in {80 443 8000..8100}", true),
            ("tcp.port in {80 8080}", false), ("ip.addr != 10.1.2.3", false), ("frame.len > 50 && frame.len <= 100", true),
            ("(dns or tls) and ip.dst == 93.184.216.0/24", true), ("arp", false), ("", true), ("eth.src == AA:BB:CC:DD:EE:FF", true),
            ("direction == out", true),
        ] { assert_eq!(compile(f).unwrap().matches(&r), want, "{}", f); }
    }
    #[test]
    fn bad_filters() {
        for f in ["foo == 1", "tcp.port ==", "ip.addr == banana", "(tcp", "tcp &&", "tcp.port contains 4"] { assert!(compile(f).is_err(), "{}", f); }
    }
}
