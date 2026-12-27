//! HTTP server for the dashboard (static files + JSON API), on 127.0.0.1.
use crate::capture::Capture;
use crate::dfilter;
use crate::dissect;
use crate::model::now_secs;
use crate::monitor::Monitor;
use crate::parse::Link;
use crate::{pcapio, streams, system};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::Cursor;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tiny_http::{Header, Method, Request, Response, Server};

type Resp = Response<Cursor<Vec<u8>>>;

pub struct Ctx {
    pub mon: Arc<Monitor>,
    pub capture: Arc<Capture>,
    pub token: Option<String>,
    pub last_seen: AtomicU64,
    pub on_shutdown: Box<dyn Fn() + Send + Sync>,
}

const INDEX: &str = include_str!("../assets/index.html");
const CSS: &str = include_str!("../assets/style.css");
const JS: &str = include_str!("../assets/app.js");
const ICON_PNG: &[u8] = include_bytes!("../assets/icon.png");
const ICON_ICO: &[u8] = include_bytes!("../assets/icon.ico");

fn hdr(k: &str, v: &str) -> Header { Header::from_bytes(k.as_bytes(), v.as_bytes()).unwrap() }
fn json_resp(code: u16, v: &Value) -> Resp { Response::from_data(serde_json::to_vec(v).unwrap()).with_status_code(code).with_header(hdr("Content-Type", "application/json")).with_header(hdr("Cache-Control", "no-store")) }
fn bytes_resp(ct: &str, data: Vec<u8>) -> Resp { Response::from_data(data).with_header(hdr("Content-Type", ct)).with_header(hdr("Cache-Control", "no-cache")) }
fn err(code: u16, msg: &str) -> Resp { json_resp(code, &json!({ "error": msg })) }

fn parse_query(q: &str) -> HashMap<String, String> {
    q.split('&').filter(|s| !s.is_empty()).map(|kv| {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        (urlencoding::decode(k).map(|c| c.into_owned()).unwrap_or_default(), urlencoding::decode(v).map(|c| c.into_owned()).unwrap_or_default())
    }).collect()
}

fn header_of(rq: &Request, name: &str) -> Option<String> { rq.headers().iter().find(|h| h.field.as_str().as_str().eq_ignore_ascii_case(name)).map(|h| h.value.to_string()) }

fn compile(q: &HashMap<String, String>) -> Result<Option<dfilter::Filter>, Resp> {
    match q.get("filter").map(|s| s.trim()).filter(|s| !s.is_empty()) {
        None => Ok(None),
        Some(t) => dfilter::compile(t).map(Some).map_err(|e| json_resp(400, &json!({"error": e.msg, "pos": e.pos}))),
    }
}

fn csv_cell(s: &str) -> String { if s.contains([',', '"', '\n']) { format!("\"{}\"", s.replace('"', "\"\"")) } else { s.to_string() } }

fn handle(ctx: &Ctx, rq: &mut Request) -> Resp {
    let url = rq.url().to_string();
    let (path, query) = url.split_once('?').unwrap_or((&url, ""));
    let q = parse_query(query);
    let method = rq.method().clone();
    if path.starts_with("/api/") { ctx.last_seen.store(now_secs() as u64, Ordering::Relaxed); }
    if method == Method::Post {
        if let (Some(origin), Some(host)) = (header_of(rq, "Origin"), header_of(rq, "Host")) {
            if origin != format!("http://{}", host) { return err(403, "cross-origin request refused"); }
        }
    }
    let app = q.get("app").map(|s| s.as_str()).filter(|s| !s.is_empty());
    let mon = &ctx.mon;
    match (method, path) {
        (Method::Get, "/") => bytes_resp("text/html; charset=utf-8", INDEX.as_bytes().to_vec()),
        (Method::Get, "/static/style.css") => bytes_resp("text/css; charset=utf-8", CSS.as_bytes().to_vec()),
        (Method::Get, "/static/app.js") => bytes_resp("text/javascript; charset=utf-8", JS.as_bytes().to_vec()),
        (Method::Get, "/static/icon.png") | (Method::Get, "/favicon.ico") => bytes_resp("image/png", ICON_PNG.to_vec()),
        (Method::Get, "/static/icon.ico") => bytes_resp("image/x-icon", ICON_ICO.to_vec()),
        (Method::Get, "/api/stats") => json_resp(200, &mon.snapshot(app)),
        (Method::Get, "/api/filter/check") => match dfilter::compile(q.get("filter").map(|s| s.trim()).unwrap_or("")) {
            Ok(_) => json_resp(200, &json!({"ok": true})),
            Err(e) => json_resp(200, &json!({"ok": false, "error": e.msg, "pos": e.pos})),
        },
        (Method::Get, "/api/packets") => {
            let f = match compile(&q) { Ok(f) => f, Err(r) => return r };
            let since = q.get("since").and_then(|s| s.parse().ok()).unwrap_or(0);
            let limit = q.get("limit").and_then(|s| s.parse::<usize>().ok()).unwrap_or(500).min(3000);
            json_resp(200, &serde_json::to_value(mon.packets_since(since, limit, app, f.as_ref())).unwrap())
        }
        (Method::Get, p) if p.starts_with("/api/packet/") => {
            let Some(id) = p["/api/packet/".len()..].parse::<u64>().ok() else { return err(400, "bad id") };
            match mon.get_packet(id) {
                None => err(404, "Packet is no longer in the buffer"),
                Some((rec, raw, link)) => {
                    let mut v = serde_json::to_value(&rec).unwrap();
                    v["bytes"] = json!(raw.iter().map(|b| format!("{:02x}", b)).collect::<String>());
                    v["tree"] = serde_json::to_value(dissect::dissect(&rec, &raw, link)).unwrap();
                    json_resp(200, &v)
                }
            }
        }
        (Method::Get, p) if p.starts_with("/api/stream/") => {
            let Some(id) = p["/api/stream/".len()..].parse::<u64>().ok() else { return err(400, "bad id") };
            match mon.with_ring(|it| streams::follow(it, id)) { Ok(v) => json_resp(200, &v), Err(e) => err(400, &e) }
        }
        (Method::Post, "/api/pause") => json_resp(200, &json!({"paused": mon.toggle_pause()})),
        (Method::Post, "/api/clear") => { mon.clear(); json_resp(200, &json!({"ok": true})) }
        (Method::Post, "/api/capture") => {
            let mut body = String::new();
            let _ = rq.as_reader().read_to_string(&mut body);
            let f = serde_json::from_str::<Value>(&body).ok().and_then(|v| v["filter"].as_str().map(|s| s.trim().to_string())).unwrap_or_default();
            match ctx.capture.set_filter(&f) { Ok(()) => json_resp(200, &json!({"ok": true, "filter": f})), Err(e) => err(400, &e) }
        }
        (Method::Post, "/api/open_pcap") => {
            let mut body = Vec::new();
            let _ = rq.as_reader().read_to_end(&mut body);
            let is_json = header_of(rq, "Content-Type").map(|c| c.contains("json")).unwrap_or(false);
            let path = if is_json {
                serde_json::from_slice::<Value>(&body).ok().and_then(|v| v["path"].as_str().map(String::from))
            } else if !body.is_empty() {
                let p = std::env::temp_dir().join(format!("packet-monitor-{}.pcap", std::process::id()));
                std::fs::write(&p, &body).ok().map(|_| p.to_string_lossy().to_string())
            } else { None };
            match path.filter(|p| std::path::Path::new(p).is_file()) {
                Some(p) => { mon.load_pcap(p); json_resp(200, &json!({"ok": true})) }
                None => err(400, "File not found"),
            }
        }
        (Method::Post, "/api/save/pcap") | (Method::Post, "/api/save/csv") => {
            let f = match compile(&q) { Ok(f) => f, Err(r) => return r };
            let pcap = path.ends_with("pcap");
            let name = format!("{}-{}.{}", if pcap { "capture" } else { "packets" }, now_secs() as u64, if pcap { "pcap" } else { "csv" });
            let out = system::downloads_dir().join(name);
            let res: Result<usize, String> = mon.with_ring(|it| {
                let rows: Vec<_> = it.filter(|(r, _, _)| app.map_or(true, |a| r.app == a) && f.as_ref().map_or(true, |f| f.matches(r))).collect();
                if pcap {
                    pcapio::write_file(&out.to_string_lossy(), rows.iter().map(|(r, raw, link)| (r.ts, *raw, r.size, *link)))
                } else {
                    let mut s = String::from("No.,Time,App,PID,Interface,Direction,Protocol,Source,Src port,Destination,Dst port,Length,Flags,Info\n");
                    for (r, _, _) in &rows {
                        s.push_str(&format!("{},{:.6},{},{},{},{},{},{},{},{},{},{},{},{}\n", r.id, r.ts, csv_cell(&r.app), r.pid.map(|p| p.to_string()).unwrap_or_default(), csv_cell(&r.iface), r.dir, r.proto,
                            csv_cell(&r.src), r.sport.map(|p| p.to_string()).unwrap_or_default(), csv_cell(&r.dst), r.dport.map(|p| p.to_string()).unwrap_or_default(), r.size, r.flags, csv_cell(&r.info)));
                    }
                    std::fs::write(&out, s).map(|_| rows.len()).map_err(|e| e.to_string())
                }
            });
            match res { Ok(0) => err(400, "No packets to save"), Ok(n) => json_resp(200, &json!({"ok": true, "path": out.to_string_lossy(), "packets": n})), Err(e) => err(500, &e) }
        }
        (Method::Post, "/api/shutdown") => {
            if ctx.token.is_none() || q.get("token") != ctx.token.as_ref() { return err(403, "forbidden"); }
            (ctx.on_shutdown)();
            json_resp(200, &json!({"ok": true}))
        }
        _ => err(404, "not found"),
    }
}

pub fn serve(ctx: Arc<Ctx>, host: &str, port: u16) -> Result<(), String> {
    let server = Arc::new(Server::http(format!("{}:{}", host, port)).map_err(|e| e.to_string())?);
    for i in 0..6 {
        let (server, ctx) = (server.clone(), ctx.clone());
        std::thread::Builder::new().name(format!("http-{}", i)).spawn(move || {
            for mut rq in server.incoming_requests() {
                let resp = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| handle(&ctx, &mut rq))).unwrap_or_else(|_| err(500, "internal error"));
                let _ = rq.respond(resp);
            }
        }).ok();
    }
    Ok(())
}

#[allow(dead_code)]
fn _link_used(_: Link) {}
