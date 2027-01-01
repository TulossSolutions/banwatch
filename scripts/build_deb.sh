#!/bin/sh
set -eu

# Build a Debian (.deb) package for BanWatch.
# Requires: dpkg-deb, python3.

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
OUT_DIR="${OUT_DIR:-$REPO_ROOT/dist}"

VERSION=$(python3 -c "import sys; sys.path.insert(0, '$REPO_ROOT'); from banwatch_core import __version__; print(__version__)")
PKG_NAME="banwatch"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT INT TERM

mkdir -p "$OUT_DIR"
mkdir -p \
    "$STAGE/DEBIAN" \
    "$STAGE/usr/bin" \
    "$STAGE/usr/lib/banwatch" \
    "$STAGE/lib/systemd/system"

cp -R "$REPO_ROOT/banwatch_core" "$STAGE/usr/lib/banwatch/banwatch_core"
find "$STAGE/usr/lib/banwatch/banwatch_core" -name '__pycache__' -type d -exec rm -rf {} +

cat > "$STAGE/usr/bin/banwatch" <<'EOF'
#!/usr/bin/env python3
import sys
sys.path.insert(0, "/usr/lib/banwatch")
from banwatch_core.cli import main

if __name__ == "__main__":
    main()
EOF
chmod 755 "$STAGE/usr/bin/banwatch"

cat > "$STAGE/lib/systemd/system/banwatch.service" <<'EOF'
[Unit]
Description=BanWatch - brute-force quarantine daemon
After=network.target

[Service]
Type=forking
PIDFile=/var/run/banwatch.pid
ExecStart=/usr/bin/banwatch enable
ExecStop=/usr/bin/banwatch disable
ExecReload=/bin/kill -HUP $MAINPID
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
chmod 644 "$STAGE/lib/systemd/system/banwatch.service"

cat > "$STAGE/DEBIAN/control" <<EOF
Package: ${PKG_NAME}
Version: ${VERSION}
Section: admin
Priority: optional
Architecture: all
Depends: python3 (>= 3.8)
Maintainer: TulossSolutions <hello@tuloss.com>
Description: Lightweight Fail2ban alternative with UFW-like simplicity
 Watches SSH, web, database, mail, FTP, and VPN logs (files and journald),
 scores suspicious activity, and quarantines attacking IPs via nftables,
 iptables/ip6tables, ufw, or Cloudflare.
EOF

cat > "$STAGE/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "configure" ] && command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
fi
exit 0
EOF
chmod 755 "$STAGE/DEBIAN/postinst"

cat > "$STAGE/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -e
if [ "$1" = "remove" ] && command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now banwatch.service >/dev/null 2>&1 || true
fi
exit 0
EOF
chmod 755 "$STAGE/DEBIAN/prerm"

cat > "$STAGE/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
fi
exit 0
EOF
chmod 755 "$STAGE/DEBIAN/postrm"

DEB_PATH="$OUT_DIR/${PKG_NAME}_${VERSION}_all.deb"
dpkg-deb --build "$STAGE" "$DEB_PATH"
echo "Built $DEB_PATH"
