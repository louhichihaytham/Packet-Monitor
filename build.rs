fn main() {
    // Windows: embed the app icon and a manifest that asks for administrator rights at launch.
    if std::env::var("CARGO_CFG_TARGET_OS").map(|s| s == "windows").unwrap_or(false) {
        #[cfg(windows)]
        { let _ = embed_resource::compile("app.rc", embed_resource::NONE); }
    }
    println!("cargo:rerun-if-changed=assets");
}
