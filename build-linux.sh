#!/usr/bin/env bash
# Build the Linux binary. Needs: rust (cargo), libpcap-dev, libwebkit2gtk-4.1-dev, libgtk-3-dev, pkg-config
set -e
cd "$(dirname "$0")"
cargo build --release
mkdir -p dist && cp target/release/packet-monitor dist/packet-monitor
echo "Built dist/packet-monitor. Run it, then use --install-shortcut once to add it to your applications menu."
