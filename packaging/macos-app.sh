#!/bin/bash
# Build "Strobes Proxy.app" (universal: Apple Silicon + Intel) and a .dmg.
# Usage: packaging/macos-app.sh <version> [out-dir]
set -euo pipefail
VERSION="${1:-0.0.0}"; OUT="${2:-dist}"
cd "$(dirname "$0")/.."
for t in aarch64-apple-darwin x86_64-apple-darwin; do
  rustup target add "$t" >/dev/null 2>&1 || true
  cargo build --release --locked --features app --target "$t"
done
APP="$OUT/Strobes Proxy.app"
rm -rf "$APP"; mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
lipo -create -output "$APP/Contents/MacOS/strobes-proxy" \
  target/aarch64-apple-darwin/release/strobes-proxy target/x86_64-apple-darwin/release/strobes-proxy
cp assets/AppIcon.icns "$APP/Contents/Resources/AppIcon.icns"
cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>Strobes Proxy</string>
  <key>CFBundleDisplayName</key><string>Strobes Proxy</string>
  <key>CFBundleIdentifier</key><string>co.strobes.proxy</string>
  <key>CFBundleExecutable</key><string>strobes-proxy</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>${VERSION}</string>
  <key>CFBundleVersion</key><string>${VERSION}</string>
  <key>LSMinimumSystemVersion</key><string>11.0</string>
  <key>LSUIElement</key><true/>
  <key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST
# Ad-hoc signature so the bundle is consistent (not a Developer ID signature).
codesign --force --deep --sign - "$APP"
DMG="$OUT/Strobes-Proxy-${VERSION}-macos-universal.dmg"
STAGE="$(mktemp -d)"; cp -R "$APP" "$STAGE/"; ln -s /Applications "$STAGE/Applications"
rm -f "$DMG"; hdiutil create -volname "Strobes Proxy" -srcfolder "$STAGE" -ov -format UDZO "$DMG" >/dev/null
rm -rf "$STAGE"
echo "$DMG"
