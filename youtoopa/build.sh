#!/bin/bash
# Build an unsigned YouToopa IPA on macOS (requires Xcode).
set -euo pipefail
cd "$(dirname "$0")"

# Always (re)generate the 1024 icon: dark bg, red rounded rect, white play.
# Stdlib-only PNG writer; overwrites any CI placeholder.
python3 - "YouToopa/Assets.xcassets/AppIcon.appiconset/icon-1024.png" <<'PYEOF'
import struct, sys, zlib
S=1024; rows=[]
def rr(x,y,x0,y0,x1,y1,r):
    cx=min(max(x,x0+r),x1-r); cy=min(max(y,y0+r),y1-r)
    return (x-cx)**2+(y-cy)**2<=r*r if (x<x0+r or x>x1-r) and (y<y0+r or y>y1-r) else x0<=x<=x1 and y0<=y<=y1
for y in range(S):
    row=bytearray()
    for x in range(S):
        tri=420<=x<=660 and abs(y-512)<=(660-x)*0.62
        if tri: px=(255,255,255,255)
        elif rr(x,y,212,312,812,712,110): px=(255,0,0,255)
        else: px=(15,15,15,255)
        row+=bytes(px)
    rows.append(b"\x00"+bytes(row))
raw=b"".join(rows)
def chunk(t,d): return struct.pack(">I",len(d))+t+d+struct.pack(">I",zlib.crc32(t+d)&0xFFFFFFFF)
png=b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR",struct.pack(">IIBBBBB",S,S,8,6,0,0,0))+chunk(b"IDAT",zlib.compress(raw,6))+chunk(b"IEND",b"")
open(sys.argv[1],"wb").write(png); print("icon",len(png))
PYEOF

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
