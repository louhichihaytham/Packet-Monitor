//! The flat record every packet is turned into (this is what the dashboard receives).
use serde::Serialize;

#[derive(Serialize, Clone, Default, Debug)]
pub struct Rec {
    pub id: u64,
    pub ts: f64,
    pub size: usize,
    pub proto: String,
    pub src: String,
    pub dst: String,
    pub sport: Option<u16>,
    pub dport: Option<u16>,
    pub flags: String,
    pub ttl: Option<u8>,
    pub l4: String,
    pub icmp_type: Option<u8>,
    pub icmp_code: Option<u8>,
    pub info: String,
    pub domain: String,
    pub payload: String,
    pub src_mac: String,
    pub dst_mac: String,
    pub iface: String,
    pub dir: String,
    pub app: String,
    pub pid: Option<u32>,
    pub exe: String,
}

pub const APP_SYSTEM: &str = "System";
pub const APP_OTHER: &str = "Other devices";
pub const APP_UNKNOWN: &str = "Unknown";
pub const APP_FILE: &str = "Capture file";

pub fn now_secs() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}
