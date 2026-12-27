//! File logging and crash diagnostics (no console needed).
use log::{Level, LevelFilter, Log, Metadata, Record};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::sync::Mutex;

struct Logger { file: Mutex<Option<File>>, stderr: bool }

impl Log for Logger {
    fn enabled(&self, m: &Metadata) -> bool { m.level() <= Level::Info }
    fn log(&self, r: &Record) {
        if !self.enabled(r.metadata()) { return; }
        let t = crate::model::now_secs();
        let line = format!("{:.3} {:<5} {}: {}\n", t, r.level(), std::thread::current().name().unwrap_or("?"), r.args());
        if let Some(f) = self.file.lock().unwrap().as_mut() { let _ = f.write_all(line.as_bytes()); }
        if self.stderr { eprint!("{}", line); }
    }
    fn flush(&self) {}
}

pub fn log_path() -> std::path::PathBuf { crate::system::app_dir().join("packet-monitor.log") }

pub fn init(verbose: bool) {
    let path = log_path();
    if std::fs::metadata(&path).map(|m| m.len() > 1_000_000).unwrap_or(false) { let _ = std::fs::rename(&path, path.with_extension("log.1")); }
    let file = OpenOptions::new().create(true).append(true).open(&path).ok();
    let _ = log::set_boxed_logger(Box::new(Logger { file: Mutex::new(file), stderr: verbose }));
    log::set_max_level(LevelFilter::Info);
    std::panic::set_hook(Box::new(|info| {
        let bt = std::backtrace::Backtrace::force_capture();
        log::error!("panic: {}\n{}", info, bt);
        if std::thread::current().name() == Some("main") {
            crate::system::show_error(&format!("Packet Monitor hit an unexpected error.\n\nDetails were saved to:\n{}", log_path().display()));
        }
    }));
    log::info!("---- Packet monitor {} starting (pid {}) ----", env!("CARGO_PKG_VERSION"), std::process::id());
}
