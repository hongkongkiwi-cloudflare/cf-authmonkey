#!/bin/sh
# Build a native FreeBSD/OPNsense .pkg archive (os-gatekeeper-<version>.pkg).
# Run on FreeBSD/OPNsense (uses `pkg create`), or stage the package tree on
# macOS/Linux.
#
# Ship the service binary inside the package by pointing GATEKEEPER_BIN at a
# FreeBSD build of gatekeeper (see ../../scripts/build-freebsd.sh):
#   GATEKEEPER_BIN=../target/release/gatekeeper sh scripts/build-pkg.sh
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
DEFAULT_ABI="$(pkg config ABI 2>/dev/null || echo FreeBSD:15:amd64)"
ABI="${GATEKEEPER_ABI:-${DEFAULT_ABI}}"
DEFAULT_VERSION="$(awk -F= '/^PLUGIN_VERSION/ {gsub(/[ \t]/, "", $2); print $2; exit}' "$REPO_ROOT/Makefile" 2>/dev/null || echo 0.2.0)"
VERSION="${GATEKEEPER_PLUGIN_VERSION:-${DEFAULT_VERSION:-0.3.0}}"
STAGE="$REPO_ROOT/dist/pkg-stage"
OUT_DIR="$REPO_ROOT/dist"

rm -rf "$STAGE"
mkdir -p "$STAGE/usr/local" "$OUT_DIR"

cp -R "$REPO_ROOT/src/etc" "$REPO_ROOT/src/opnsense" "$STAGE/usr/local/"

if [ -n "${GATEKEEPER_BIN:-}" ]; then
    install -m 0755 "$GATEKEEPER_BIN" "$STAGE/usr/local/bin/gatekeeper"
else
    echo "==> NOTE: GATEKEEPER_BIN not set; package will not contain the service binary." >&2
fi

chmod 0755 "$STAGE/usr/local/etc/rc.d/os_gatekeeper" \
           "$STAGE/usr/local/opnsense/scripts/OPNsense/GateKeeper/"* 2>/dev/null || true

(cd "$STAGE" && find usr -type f | sed 's|^|/|' | sort) > "$STAGE/plist"

cat >"$STAGE/+MANIFEST" <<EOF
name: "os-gatekeeper"
version: "${VERSION}"
origin: "www/os-gatekeeper"
categories: ["www"]
licenses: ["BSD2CLAUSE"]
comment: "GateKeeper Identity Provider: forward-auth SSO with own user database"
www: "https://github.com/hongkongkiwi/opnsense-os-gatekeeper"
maintainer: "andy@starship.nexus"
prefix: "/"
abi: "${ABI}"
desc: "OPNsense plugin for the GateKeeper identity provider: a Rust forward-auth SSO service with its own user database, external Google/GitHub/OIDC login, and per-app access policies behind Caddy."
scripts: {
  post-install: "if [ -f /usr/local/etc/rc.d/configd ]; then /usr/local/etc/rc.d/configd restart; fi\nif [ -f /usr/local/opnsense/mvc/script/run_migrations.php ]; then /usr/local/opnsense/mvc/script/run_migrations.php OPNsense/GateKeeper; fi\nif [ -x /usr/local/sbin/configctl ]; then /usr/local/sbin/configctl template reload OPNsense/GateKeeper >/dev/null 2>&1 || true; fi\nif [ -f /usr/local/etc/rc.configure_plugins ]; then /usr/local/etc/rc.configure_plugins POST_INSTALL; fi"
  pre-deinstall: "[ -x /usr/local/etc/rc.d/os_gatekeeper ] && /usr/local/etc/rc.d/os_gatekeeper stop >/dev/null 2>&1 || true"
  post-deinstall: "if [ -f /usr/local/etc/rc.configure_plugins ]; then /usr/local/etc/rc.configure_plugins POST_DEINSTALL; fi"
}
EOF

if command -v pkg >/dev/null 2>&1 && [ "$(uname -s)" = "FreeBSD" ]; then
    pkg create -M "$STAGE/+MANIFEST" -r "$STAGE" -p "$STAGE/plist" -o "$OUT_DIR"
    ls -lh "$OUT_DIR/os-gatekeeper-${VERSION}.pkg"
else
    echo "==> Staged FreeBSD package manifest & plist in $STAGE (run on FreeBSD with 'pkg create' to emit .pkg)"
fi
