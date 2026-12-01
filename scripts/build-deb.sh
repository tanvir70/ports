#!/usr/bin/env bash
set -euo pipefail

RAW_VERSION="${1:-1.0.0}"
VERSION="${RAW_VERSION#v}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${ROOT_DIR}/dist"
PKG_NAME="ubuntu-ports"
OUT_DEB="${DIST_DIR}/${PKG_NAME}_${VERSION}_all.deb"

STAGING_DIR="$(mktemp -d)"
trap 'rm -rf "$STAGING_DIR"' EXIT

PKG_ROOT="${STAGING_DIR}/${PKG_NAME}_${VERSION}_all"
mkdir -p \
  "${PKG_ROOT}/DEBIAN" \
  "${PKG_ROOT}/usr/bin" \
  "${PKG_ROOT}/usr/share/${PKG_NAME}/ports_app" \
  "${PKG_ROOT}/usr/share/applications" \
  "${PKG_ROOT}/usr/share/doc/${PKG_NAME}"

cp "${ROOT_DIR}"/ports_app/*.py "${PKG_ROOT}/usr/share/${PKG_NAME}/ports_app/"

cat > "${PKG_ROOT}/usr/bin/ubuntu-ports" <<'EOF'
#!/usr/bin/env python3
"""System-installed entrypoint for Ubuntu Port Inspector."""

import sys

sys.path.insert(0, "/usr/share/ubuntu-ports")

from ports_app.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
EOF
chmod 0755 "${PKG_ROOT}/usr/bin/ubuntu-ports"

sed 's|^Exec=.*|Exec=ubuntu-ports|' \
  "${ROOT_DIR}/ubuntu-ports.desktop" \
  > "${PKG_ROOT}/usr/share/applications/ubuntu-ports.desktop"
chmod 0644 "${PKG_ROOT}/usr/share/applications/ubuntu-ports.desktop"

cp "${ROOT_DIR}/LICENSE" "${PKG_ROOT}/usr/share/doc/${PKG_NAME}/copyright"

cat > "${PKG_ROOT}/DEBIAN/control" <<EOF
Package: ${PKG_NAME}
Version: ${VERSION}
Section: net
Priority: optional
Architecture: all
Maintainer: tanvir70 <tanvir.anjum@bracits.com>
Homepage: https://github.com/tanvir70/ports
Depends: python3 (>= 3.10), python3-gi, gir1.2-gtk-4.0, gir1.2-adw-1, iproute2
Recommends: polkitd | policykit-1
Description: Minimalist Ubuntu GTK 4 + Libadwaita port and application inspector
 Shows which local TCP/UDP ports are listening or actively connected and
 which application, systemd service, or Docker container owns them.
EOF

mkdir -p "${DIST_DIR}"
dpkg-deb --build --root-owner-group "${PKG_ROOT}" "${OUT_DEB}"
echo "Built ${OUT_DEB}"
