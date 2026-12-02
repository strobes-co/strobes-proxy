#!/bin/bash
# Build Strobes-Proxy-<version>-linux-<arch>.AppImage from a release binary built
# with --features app. Usage: packaging/linux-appimage.sh <version> <binary> [out-dir]
set -euo pipefail
VERSION="$1"; BIN="$2"; OUT="${3:-dist}"
cd "$(dirname "$0")/.."
ARCH="$(uname -m)"
APPDIR="$(mktemp -d)/StrobesProxy.AppDir"
mkdir -p "$APPDIR/usr/bin" "$APPDIR/usr/share/icons/hicolor/256x256/apps" "$OUT"
cp "$BIN" "$APPDIR/usr/bin/strobes-proxy"
cp assets/icon-256.png "$APPDIR/strobes-proxy.png"
cp assets/icon-256.png "$APPDIR/usr/share/icons/hicolor/256x256/apps/strobes-proxy.png"
cat > "$APPDIR/strobes-proxy.desktop" <<DESK
[Desktop Entry]
Type=Application
Name=Strobes Proxy
Comment=Intercepting HTTP/HTTPS proxy and web testing suite
Exec=strobes-proxy
Icon=strobes-proxy
Categories=Development;Network;
Terminal=false
DESK
cat > "$APPDIR/AppRun" <<'RUN'
#!/bin/sh
HERE="$(dirname "$(readlink -f "$0")")"
exec "$HERE/usr/bin/strobes-proxy" "$@"
RUN
chmod +x "$APPDIR/AppRun" "$APPDIR/usr/bin/strobes-proxy"
TOOL="appimagetool-$ARCH.AppImage"
[ -x "$TOOL" ] || { curl -fsSL -o "$TOOL" "https://github.com/AppImage/appimagetool/releases/download/continuous/$TOOL"; chmod +x "$TOOL"; }
OUTFILE="$OUT/Strobes-Proxy-$VERSION-linux-$ARCH.AppImage"
ARCH="$ARCH" "./$TOOL" --appimage-extract-and-run --no-appstream "$APPDIR" "$OUTFILE"
echo "$OUTFILE"
