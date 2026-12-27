//! OS helpers: privileges, elevation, app folders, error dialogs, shortcuts, browser (Linux and Windows).
use std::path::PathBuf;
use std::process::{Command, Stdio};

pub const APP_NAME: &str = "Packet Monitor";
pub const ICON_PNG: &[u8] = include_bytes!("../assets/icon.png");

fn home() -> PathBuf {
    std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" }).map(PathBuf::from).unwrap_or_else(std::env::temp_dir)
}

pub fn app_dir() -> PathBuf {
    let p = if cfg!(windows) {
        std::env::var_os("LOCALAPPDATA").map(PathBuf::from).unwrap_or_else(home).join("PacketMonitor")
    } else {
        std::env::var_os("XDG_CACHE_HOME").map(PathBuf::from).unwrap_or_else(|| home().join(".cache")).join("packet-monitor")
    };
    let _ = std::fs::create_dir_all(&p);
    p
}

pub fn downloads_dir() -> PathBuf {
    let base = std::env::var_os("SUDO_USER").and_then(|u| (!cfg!(windows)).then(|| PathBuf::from("/home").join(u))).filter(|p| p.exists()).unwrap_or_else(home);
    let d = base.join("Downloads");
    if std::fs::create_dir_all(&d).is_ok() { d } else { std::env::temp_dir() }
}

#[cfg(unix)]
pub fn is_admin() -> bool { unsafe { libc::geteuid() == 0 } }
#[cfg(windows)]
pub fn is_admin() -> bool { unsafe { windows_sys::Win32::UI::Shell::IsUserAnAdmin() != 0 } }

#[cfg(windows)]
fn wide(s: &str) -> Vec<u16> { s.encode_utf16().chain(std::iter::once(0)).collect() }

/// Windows: attach to the parent console so --help/--list-ifaces print when run from a terminal.
pub fn attach_console() {
    #[cfg(windows)]
    unsafe { windows_sys::Win32::System::Console::AttachConsole(u32::MAX); }
}

pub fn exe_path() -> PathBuf { std::env::current_exe().unwrap_or_else(|_| PathBuf::from("packet-monitor")) }

pub fn is_tty() -> bool { use std::io::IsTerminal; std::io::stdin().is_terminal() }

/// Command prefix that runs a program as root (Linux): sudo in a terminal, pkexec from a desktop launcher.
pub fn elevation_prefix() -> Option<Vec<String>> {
    let has = |t: &str| Command::new("sh").arg("-c").arg(format!("command -v {}", t)).stdout(Stdio::null()).stderr(Stdio::null()).status().map(|s| s.success()).unwrap_or(false);
    if is_tty() && has("sudo") { Some(vec!["sudo".into()]) } else if has("pkexec") { Some(vec!["pkexec".into()]) } else if has("sudo") { Some(vec!["sudo".into()]) } else { None }
}

/// Restart this program with administrator/root rights. Returns only if that was not possible.
pub fn relaunch_elevated(args: &[String]) {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        let exe = wide(&exe_path().to_string_lossy());
        let params = wide(&args.iter().map(|a| if a.contains(' ') { format!("\"{}\"", a) } else { a.clone() }).collect::<Vec<_>>().join(" "));
        let rc = ShellExecuteW(std::ptr::null_mut(), wide("runas").as_ptr(), exe.as_ptr(), params.as_ptr(), std::ptr::null(), 1);
        if rc as isize > 32 { std::process::exit(0); }
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        if let Some(mut p) = elevation_prefix() {
            let prog = p.remove(0);
            let err = Command::new(prog).args(p).arg(exe_path()).args(args).exec();
            log::error!("could not re-run with root rights: {}", err);
        }
    }
}

pub fn show_error(text: &str) {
    log::error!("{}", text);
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_ICONERROR};
        MessageBoxW(std::ptr::null_mut(), wide(text).as_ptr(), wide(APP_NAME).as_ptr(), MB_ICONERROR);
        return;
    }
    #[cfg(unix)]
    {
        for (prog, args) in [("zenity", vec!["--error".to_string(), "--title".into(), APP_NAME.into(), "--text".into(), text.into()]), ("kdialog", vec!["--error".into(), text.into()]), ("notify-send", vec![APP_NAME.into(), text.into()])] {
            if Command::new(prog).args(&args).status().map(|s| s.success()).unwrap_or(false) { return; }
        }
        eprintln!("{}: {}", APP_NAME, text);
    }
}

pub fn open_browser(url: &str) {
    #[cfg(windows)]
    { let _ = Command::new("cmd").args(["/C", "start", "", url]).spawn(); }
    #[cfg(unix)]
    {
        let user = std::env::var("SUDO_USER").ok().or_else(|| std::env::var("PKEXEC_UID").ok().and_then(|uid| {
            Command::new("id").args(["-nu", &uid]).output().ok().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        }));
        let _ = match user.filter(|u| u != "root" && is_admin()) {
            Some(u) => Command::new("sudo").args(["-u", &u, "xdg-open", url]).stdout(Stdio::null()).stderr(Stdio::null()).spawn(),
            None => Command::new("xdg-open").arg(url).stdout(Stdio::null()).stderr(Stdio::null()).spawn(),
        };
    }
}

pub fn install_shortcut() -> Result<String, String> {
    let exe = exe_path();
    #[cfg(windows)]
    {
        let ps = format!("$w=New-Object -ComObject WScript.Shell;$d=[Environment]::GetFolderPath('Desktop');$m=[Environment]::GetFolderPath('Programs');\
            foreach($dir in @($d,$m)){{$s=$w.CreateShortcut((Join-Path $dir '{n}.lnk'));$s.TargetPath='{e}';$s.WorkingDirectory='{w}';$s.IconLocation='{e},0';$s.Description='Network traffic monitor by app';$s.Save()}}",
            n = APP_NAME, e = exe.display(), w = exe.parent().map(|p| p.display().to_string()).unwrap_or_default());
        let st = Command::new("powershell").args(["-NoProfile", "-NonInteractive", "-Command", &ps]).status().map_err(|e| e.to_string())?;
        return if st.success() { Ok("Shortcuts created on the Desktop and in the Start menu.".into()) } else { Err("could not create the shortcuts".into()) };
    }
    #[cfg(unix)]
    {
        let base = std::env::var_os("XDG_DATA_HOME").map(PathBuf::from).unwrap_or_else(|| home().join(".local/share"));
        let icons = base.join("icons");
        let apps = base.join("applications");
        std::fs::create_dir_all(&icons).and_then(|_| std::fs::create_dir_all(&apps)).map_err(|e| e.to_string())?;
        let icon = icons.join("packet-monitor.png");
        std::fs::write(&icon, ICON_PNG).map_err(|e| e.to_string())?;
        let entry = format!("[Desktop Entry]\nType=Application\nName={}\nComment=Network traffic monitor by app\nExec=\"{}\"\nIcon={}\nTerminal=false\nCategories=Network;System;Monitor;\nStartupWMClass=packet-monitor\n",
            APP_NAME, exe.display(), icon.display());
        let path = apps.join("packet-monitor.desktop");
        std::fs::write(&path, entry).map_err(|e| e.to_string())?;
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755));
        Ok(format!("Launcher created: {} (find 'Packet Monitor' in your applications menu).", path.display()))
    }
}
