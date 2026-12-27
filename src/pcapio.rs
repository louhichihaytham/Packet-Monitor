//! Reading and writing capture files (.pcap and .pcapng in, .pcap out).
use crate::parse::{link_from_dlt, Link};
use pcap_file::pcap::{PcapHeader, PcapPacket, PcapReader, PcapWriter};
use pcap_file::pcapng::{Block, PcapNgReader};
use std::fs::File;
use std::io::Read;
use std::time::Duration;

pub fn read_file(path: &str, mut cb: impl FnMut(f64, Link, &[u8], usize), max: usize) -> Result<(), String> {
    let mut magic = [0u8; 4];
    File::open(path).and_then(|mut f| f.read_exact(&mut magic)).map_err(|e| e.to_string())?;
    let file = File::open(path).map_err(|e| e.to_string())?;
    let mut n = 0usize;
    if magic == [0x0a, 0x0d, 0x0d, 0x0a] {
        let mut r = PcapNgReader::new(file).map_err(|e| e.to_string())?;
        let mut links: Vec<i32> = Vec::new();
        while let Some(block) = r.next_block() {
            match block.map_err(|e| e.to_string())? {
                Block::InterfaceDescription(i) => links.push(u32::from(i.linktype) as i32),
                Block::EnhancedPacket(p) => {
                    let link = link_from_dlt(*links.get(p.interface_id as usize).unwrap_or(&1));
                    cb(p.timestamp.as_secs_f64(), link, &p.data, p.original_len as usize);
                    n += 1;
                }
                _ => {}
            }
            if n >= max { break; }
        }
    } else {
        let mut r = PcapReader::new(file).map_err(|e| e.to_string())?;
        let link = link_from_dlt(u32::from(r.header().datalink) as i32);
        while let Some(p) = r.next_packet() {
            let p = p.map_err(|e| e.to_string())?;
            cb(p.timestamp.as_secs_f64(), link, &p.data, p.orig_len as usize);
            n += 1;
            if n >= max { break; }
        }
    }
    Ok(())
}

/// Write Ethernet packets to a classic pcap file. Returns how many were written.
pub fn write_file<'a>(path: &str, packets: impl Iterator<Item = (f64, &'a [u8], usize, Link)>) -> Result<usize, String> {
    let f = File::create(path).map_err(|e| e.to_string())?;
    let hdr = PcapHeader { datalink: pcap_file::DataLink::ETHERNET, ..Default::default() };
    let mut w = PcapWriter::with_header(f, hdr).map_err(|e| e.to_string())?;
    let mut n = 0;
    for (ts, data, wire, link) in packets {
        if link != Link::Ethernet { continue; }
        w.write_packet(&PcapPacket::new(Duration::from_secs_f64(ts.max(0.0)), wire as u32, data)).map_err(|e| e.to_string())?;
        n += 1;
    }
    Ok(n)
}
