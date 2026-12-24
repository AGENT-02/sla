#!/usr/bin/env bash
# Zero-Theos macOS build script using Apple's Xcode iPhoneOS SDK.
# Usage:
#   chmod +x build_macos.sh
#   ./build_macos.sh "https://snapkm-license-server.YOUR_SUBDOMAIN.workers.dev" "YOUR_SIGNING_SECRET"
#
# Output:
#   ../dist/SnapKM.framework/   (ready to inject into your IPA and sign!)
#   ../dist/SnapKM.framework.zip

set -euo pipefail

SERVER_URL="${1:?Usage: $0 <SERVER_URL> <SIGNING_SECRET>}"
SIGNING_SECRET="${2:?Usage: $0 <SERVER_URL> <SIGNING_SECRET>}"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
SDK_PATH="$(xcrun --sdk iphoneos --show-sdk-path)"
BUILD_DIR="$SCRIPT_DIR/build"
DIST_DIR="$ROOT_DIR/dist"

DYLIB_NAME="RuntimeAuditProbe.dylib"
ALLOWLIST_UUID="0BBEB94D-5FC1-3FD2-87FE-C1BE2544677E"

rm -rf "$BUILD_DIR" "$DIST_DIR"
mkdir -p "$BUILD_DIR" "$DIST_DIR"

COMMON_FLAGS=(
  -isysroot "$SDK_PATH"
  -miphoneos-version-min=16.0
  -dynamiclib
  -fobjc-arc
  -O2
  -fvisibility=hidden
  -framework Foundation
  -framework UIKit
  -framework Security
  -install_name "@rpath/$DYLIB_NAME"
  "-DLG_SERVER_URL=\"$SERVER_URL\""
  "-DLG_SIGNING_SECRET=\"$SIGNING_SECRET\""
)

echo "[1/5] Compiling arm64 slice..."
xcrun --sdk iphoneos clang -arch arm64 "${COMMON_FLAGS[@]}" \
  "$SCRIPT_DIR/LicenseGate.m" -o "$BUILD_DIR/RuntimeAuditProbe_arm64.dylib"

echo "[2/5] Compiling arm64e slice..."
xcrun --sdk iphoneos clang -arch arm64e "${COMMON_FLAGS[@]}" \
  "$SCRIPT_DIR/LicenseGate.m" -o "$BUILD_DIR/RuntimeAuditProbe_arm64e.dylib"

echo "[3/5] Combining into universal fat dylib..."
lipo -create \
  "$BUILD_DIR/RuntimeAuditProbe_arm64.dylib" \
  "$BUILD_DIR/RuntimeAuditProbe_arm64e.dylib" \
  -output "$BUILD_DIR/$DYLIB_NAME"

echo "[4/5] Aligning LC_UUID for SnapKM SKGuardCheckNow allowlist..."
python3 "$ROOT_DIR/scripts/patch_snapkm.py" patch-uuid "$BUILD_DIR/$DYLIB_NAME" --uuid "$ALLOWLIST_UUID"
chmod 755 "$BUILD_DIR/$DYLIB_NAME"

echo "[5/5] Packaging final SnapKM.framework..."
cp -R "$ROOT_DIR/patched_framework/SnapKM.framework" "$DIST_DIR/SnapKM.framework"
rm -f "$DIST_DIR/SnapKM.framework/LicenseGate.dylib"
cp "$BUILD_DIR/$DYLIB_NAME" "$DIST_DIR/SnapKM.framework/$DYLIB_NAME"
chmod 755 "$DIST_DIR/SnapKM.framework/SnapKM" "$DIST_DIR/SnapKM.framework/$DYLIB_NAME"
chmod 644 "$DIST_DIR/SnapKM.framework/Info.plist"

(cd "$DIST_DIR" && zip -qr SnapKM.framework.zip SnapKM.framework)

echo ""
echo "[DONE] Built and packaged:"
echo "  Framework folder : $DIST_DIR/SnapKM.framework"
echo "  Zipped framework : $DIST_DIR/SnapKM.framework.zip"
echo ""
echo "Inject SnapKM.framework into your IPA and re-sign with Sideloadly / ESign / Feather / zsign."
echo "(If your signer does not sign nested dylibs inside .framework folders, also copy"
echo " $DYLIB_NAME into Payload/<App>.app/Frameworks/$DYLIB_NAME — SnapKM"
echo " uses @rpath/$DYLIB_NAME so both locations work automatically.)"
