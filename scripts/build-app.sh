#!/bin/bash
# Builds dist/No-Mo.app and signs it. Universal when Xcode is installed.
# Signs with a Developer ID identity when one is in the keychain, otherwise ad hoc.
set -euo pipefail

cd "$(dirname "$0")/.."
version="${1:-0.1.0}"
app="dist/No-Mo.app"

# A universal build needs full Xcode. With only the Command Line Tools, build for this Mac's own chip.
arch_flags=(--arch arm64 --arch x86_64)
if ! xcodebuild -version >/dev/null 2>&1; then
  echo "Xcode not found: building for $(uname -m) only."
  arch_flags=()
fi
swift build -c release ${arch_flags[@]+"${arch_flags[@]}"}
products="$(swift build -c release ${arch_flags[@]+"${arch_flags[@]}"} --show-bin-path)"

rm -rf "$app"
mkdir -p "$app/Contents/MacOS"
cp "$products/NoMo" "$app/Contents/MacOS/NoMo"

cat > "$app/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key><string>No-Mo</string>
    <key>CFBundleDisplayName</key><string>No-Mo</string>
    <key>CFBundleIdentifier</key><string>com.daringdesigns.no-mo</string>
    <key>CFBundleExecutable</key><string>NoMo</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleShortVersionString</key><string>${version}</string>
    <key>CFBundleVersion</key><string>${version}</string>
    <key>LSMinimumSystemVersion</key><string>13.0</string>
    <key>LSApplicationCategoryType</key><string>public.app-category.utilities</string>
    <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
PLIST

identity="$(security find-identity -v -p codesigning | awk -F'"' '/Developer ID Application/ {print $2; exit}')"
if [ -n "$identity" ]; then
    codesign --force --options runtime --timestamp --sign "$identity" "$app"
    echo "Signed with: $identity"
else
    codesign --force --sign - "$app"
    echo "Signed ad hoc (no Developer ID identity found)"
fi

codesign --verify --strict "$app"
echo "Built $app"
