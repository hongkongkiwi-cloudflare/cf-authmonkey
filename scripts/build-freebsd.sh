#!/bin/sh
# Build the release binary on FreeBSD — the OPNsense box itself or a VM.
# Needs a C toolchain (base system) and `pkg install rust`.
set -eu

cd "$(dirname "$0")/.."
echo "==> rustc $(rustc --version)"
cargo build --release --locked
BIN=target/release/authmonkey
strip -S "$BIN" 2>/dev/null || true
echo "==> $BIN"
file "$BIN" | head -1
echo "==> copy to the box:"
echo "    scp $BIN root@192.168.30.1:/usr/local/bin/authmonkey"
echo "    scp deploy/os_authmonkey root@192.168.30.1:/usr/local/etc/rc.d/os_authmonkey"
echo "    ssh root@192.168.30.1 'chmod 755 /usr/local/bin/authmonkey /usr/local/etc/rc.d/os_authmonkey'"
