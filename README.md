# Packet Monitor (Rust)

Wireshark-style packet analysis with **per-app traffic**, in a native desktop window (no browser, no console).
One 4.5 MB executable. Capture on **all interfaces at once**, group traffic by the program that owns each
connection, filter with Wireshark's display-filter syntax, follow streams, open and save `.pcap` files.

> Only capture on networks you own or are authorised to monitor. Captures can contain sensitive data.

## Features
- Three themes (Hacker green, JARVIS red, Light), a live network radar, per-app download/upload, alerts
  (port scans, SYN floods, ARP spoofing, DNS tunnelling)
- **Packets page like Wireshark**: display filter bar with live validation (`ip.addr == 10.0.0.0/8 && tcp.port == 443 &&
  app == "curl"`), packet list / protocol tree / hex bytes with field highlighting, colouring rules, Follow TCP/UDP
  stream, right-click "Apply as filter", marks, capture filter (BPF) you can change while running, open `.pcap` /
  `.pcapng`, save `.pcap` (honours the display filter), CSV export
- Decodes Ethernet (+VLAN), Linux cooked, loopback, IPv4/IPv6, TCP, UDP, ICMP/ICMPv6, ARP, DNS, HTTP, TLS (SNI)

Display filter fields: `ip.addr ip.src ip.dst ip.ttl ipv6.* eth.* arp icmp icmp.type tcp.port tcp.srcport tcp.dstport
tcp.flags.syn/ack/fin/reset/push/urg udp.port dns.qry.name http.host http.request.method tls.sni frame.number frame.len
frame.time_epoch iface direction app app.pid app.path` and protocol names; operators `== != > < >= <= contains matches
in {80 443 8000..8100}`; logic `&& || ! ( )` / `and or not`; CIDR such as `192.168.0.0/16`.

## Download
Prebuilt `PacketMonitor.exe` (Windows) and a Linux binary are attached to each [Release](../../releases).
Windows still needs Npcap installed (see below).

## Build and run

### Linux
```bash
sudo apt install build-essential pkg-config libpcap-dev libwebkit2gtk-4.1-dev libgtk-3-dev   # build needs
./build-linux.sh                    # -> dist/packet-monitor
./dist/packet-monitor --install-shortcut   # once: adds "Packet Monitor" with its icon to the applications menu
```
The window runs as you; only the capture backend is started with root (a pkexec or sudo prompt appears).
To run a prebuilt binary you need these runtime packages: `libwebkit2gtk-4.1-0 libgtk-3-0 libpcap0.8`.

### Windows
1. Install Rust (MSVC toolchain), the [Npcap SDK](https://npcap.com/#download) (for linking) and set
   `LIB` to its `Lib\x64` folder, then run `build-windows.bat` -> `dist\PacketMonitor.exe`.
2. On the PC that runs it: [Npcap](https://npcap.com) with "WinPcap API-compatible mode" and the Edge WebView2 runtime
   (built into Windows 11 and current Windows 10).
The exe carries the app icon, has no console window and asks for administrator rights when started.
`PacketMonitor.exe --install-shortcut` adds Desktop and Start-menu shortcuts.

## Options
`--ifaces a,b*` `--exclude veth*` `--no-loopback` `--list-ifaces` `-f "tcp port 443"` `-p 8080` `-w file.pcap`
`--browser` (use your browser instead of the window) `--serve` (headless) `--no-elevate` `--verbose` `--install-shortcut`
`--show-log`. The app is silent: it writes `packet-monitor.log` to `%LOCALAPPDATA%\PacketMonitor` (Windows) or
`~/.cache/packet-monitor` (Linux).

## Develop
```bash
cargo test --no-default-features    # 12 tests, no GUI libraries needed
cargo run --release -- --browser    # run with the dashboard in your browser
```
Layout: `parse.rs` decoding, `dissect.rs` protocol tree, `dfilter.rs` filter language, `monitor.rs` store/stats/alerts,
`procmap.rs` socket-to-process map, `capture.rs` libpcap threads with auto-restart, `streams.rs` Follow Stream,
`pcapio.rs` files, `server.rs` local HTTP API, `window.rs` native window (wry/tao), `system.rs` OS helpers,
`assets/` the dashboard UI (embedded in the binary).

## Limitations
- Windows and the elevated launch path on Linux have not been tested yet (this was built and tested on Linux).
- Very short-lived connections (a one-packet DNS lookup) can close before their owner is seen and show as `Unknown`.
- Only the newest 10,000 packets are kept for the list, details and Follow Stream (4 KB of each packet).
- No TLS decryption, no TCP analysis flags, no `.pcapng` writing, no coloring-rule editor.
