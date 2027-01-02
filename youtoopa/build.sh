#!/bin/bash
# Build an unsigned YouToopa IPA on macOS (requires Xcode).
set -euo pipefail
cd "$(dirname "$0")"

xcodebuild \
  -project YouToopa.xcodeproj \
  -scheme YouToopa \
  -configuration Release \
  -sdk iphoneos \
  -derivedDataPath build/DerivedData \
  CODE_SIGNING_ALLOWED=NO \
  CODE_SIGNING_REQUIRED=NO \
  build

APP="build/DerivedData/Build/Products/Release-iphoneos/YouToopa.app"
rm -rf build/Payload YouToopa.ipa
mkdir -p build/Payload
cp -R "$APP" build/Payload/
(cd build && zip -qry ../YouToopa.ipa Payload)
echo "Built unsigned IPA: $(pwd)/YouToopa.ipa"
echo "Sign it with your usual tool (AltStore / SideStore / Feather / cert) before installing."
