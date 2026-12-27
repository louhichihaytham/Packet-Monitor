@echo off
rem Build PacketMonitor.exe on Windows.
rem Needs: Rust (rustup, MSVC toolchain), the Npcap SDK (https://npcap.com/#download) for linking,
rem        and set the LIB variable to its library folder first, for example:
rem            set LIB=%LIB%;C:\Npcap-SDK\Lib\x64
rem At run time the PC needs Npcap installed (tick "WinPcap API-compatible mode") and the Edge WebView2 runtime
rem (already part of Windows 11 and current Windows 10).
cd /d "%~dp0"
cargo build --release || exit /b 1
if not exist dist mkdir dist
copy /y target\release\packet-monitor.exe dist\PacketMonitor.exe
echo Built dist\PacketMonitor.exe (asks for administrator rights when started).
