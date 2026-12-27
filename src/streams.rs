//! Follow TCP/UDP stream: rebuild the conversation a packet belongs to.
use crate::model::Rec;
use crate::parse::{self, Link, L3, L4};
use serde_json::{json, Value};

const MAX_OUT: usize = 600_000;

fn text(data: &[u8]) -> String {
    data.iter().map(|&b| if (32..127).contains(&b) || matches!(b, 9 | 10 | 13) { b as char } else { '.' }).collect()
}

pub fn follow<'a>(ring: &mut dyn Iterator<Item = (&'a Rec, &'a [u8], Link)>, id: u64) -> Result<Value, String> {
    let all: Vec<_> = ring.collect();
    let base = all.iter().find(|x| x.0.id == id).map(|x| x.0).ok_or("Packet is no longer in the buffer")?;
    if base.l4.is_empty() || base.sport.is_none() { return Err("Follow Stream works on TCP and UDP packets.".into()); }
    let a = (base.src.clone(), base.sport.unwrap());
    let b = (base.dst.clone(), base.dport.unwrap_or(0));
    let same = |r: &Rec| {
        if r.l4 != base.l4 { return false; }
        let (x, y) = ((r.src.clone(), r.sport.unwrap_or(0)), (r.dst.clone(), r.dport.unwrap_or(0)));
        (x == a && y == b) || (x == b && y == a)
    };
    let segs: Vec<_> = all.iter().filter(|x| same(x.0)).collect();
    let first = segs.iter().find(|x| x.0.l4 == "tcp" && x.0.flags == "S").unwrap_or(&segs[0]).0;
    let cep = (first.src.clone(), first.sport.unwrap_or(0));
    let sep = if cep == a { b.clone() } else { a.clone() };

    let mut chunks: Vec<(u8, Vec<u8>)> = Vec::new();
    let mut nxt: [Option<u32>; 2] = [None, None];
    let mut sizes = [0usize; 2];
    let mut used = 0usize;
    for (r, raw, link) in segs.iter() {
        let lay = parse::layout(raw, *link);
        let d: usize = if (r.src.clone(), r.sport.unwrap_or(0)) == cep { 0 } else { 1 };
        let mut data = parse::payload(raw, &lay).to_vec();
        let declared = match &lay.l3 {
            L3::V4(ip) => (ip.off + ip.total).saturating_sub(lay.payload.0),
            L3::V6(ip) => (ip.off + 40 + ip.plen).saturating_sub(lay.payload.0),
            _ => data.len(),
        }
        .max(data.len());
        if let L4::Tcp(t) = &lay.l4 {
            let mut seq = t.seq;
            if (r.flags.contains('S') || r.flags.contains('F')) && nxt[d].is_none() { seq = seq.wrapping_add(1); }
            if let (Some(n), true) = (nxt[d], declared > 0) {
                let end = seq.wrapping_add(declared as u32);
                if (end.wrapping_sub(n) as i32) <= 0 { continue; }                      // retransmission
                if (seq.wrapping_sub(n) as i32) < 0 {                                   // partial overlap
                    let skip = n.wrapping_sub(seq) as usize;
                    data = data.get(skip..).unwrap_or(&[]).to_vec();
                    seq = n;
                }
            }
            if declared > 0 { nxt[d] = Some(seq.wrapping_add(declared as u32)); } else if nxt[d].is_none() { nxt[d] = Some(seq); }
        }
        if data.is_empty() { continue; }
        sizes[d] += declared;
        if used >= MAX_OUT { continue; }
        used += data.len();
        match chunks.last_mut() {
            Some((cd, buf)) if *cd == d as u8 => buf.extend_from_slice(&data),
            _ => chunks.push((d as u8, data)),
        }
    }
    let out: Vec<Value> = chunks.iter().map(|(d, c)| json!({"d": d, "text": text(c), "hex": c.iter().map(|b| format!("{:02x}", b)).collect::<String>()})).collect();
    Ok(json!({
        "proto": base.l4.to_uppercase(), "client": format!("{}:{}", cep.0, cep.1), "server": format!("{}:{}", sep.0, sep.1),
        "packets": segs.len(), "client_bytes": sizes[0], "server_bytes": sizes[1], "chunks": out, "truncated": used >= MAX_OUT,
        "filter": format!("ip.addr == {} && ip.addr == {} && {l}.port == {} && {l}.port == {}", first.src, first.dst, first.sport.unwrap_or(0), first.dport.unwrap_or(0), l = base.l4),
    }))
}
