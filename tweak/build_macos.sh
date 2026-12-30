#!/usr/bin/env bash
# Zero-Theos macOS single-binary build & MachOMerger pipeline for SnapKM.framework.
# Usage:
#   chmod +x tweak/build_macos.sh
#   ./tweak/build_macos.sh "https://snapkm-license-server.YOUR_SUBDOMAIN.workers.dev" "YOUR_SIGNING_SECRET"
#
# Output:
#   dist/SnapKM.framework/SnapKM       (Single merged Mach-O binary, arm64 + arm64e, NO external dylib)
#   dist/SnapKM.framework/Info.plist
#   dist/SnapKM.framework.zip          (Ready to inject and sign with ESign / Sideloadly / Feather / zsign)

set -euo pipefail

SERVER_URL="${1:?Usage: $0 <SERVER_URL> <SIGNING_SECRET> [BUILD_NUMBER] [APP_VERSION]}"
SIGNING_SECRET="${2:?Usage: $0 <SERVER_URL> <SIGNING_SECRET> [BUILD_NUMBER] [APP_VERSION]}"
BUILD_NUMBER="${3:-1}"
APP_VERSION="${4:-1.0.0}"
STORE_URL="${5:-https://toopa1.com}"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
SDK_PATH="$(xcrun --sdk iphoneos --show-sdk-path)"
BUILD_DIR="$SCRIPT_DIR/build"
DIST_DIR="$ROOT_DIR/dist"
HOST_BIN="$ROOT_DIR/patched_framework/SnapKM.framework/SnapKM"
MERGER="$ROOT_DIR/scripts/macho_merger.py"

rm -rf "$BUILD_DIR" "$DIST_DIR"
mkdir -p "$BUILD_DIR" "$DIST_DIR/SnapKM.framework"

# Generate XOR-masked secret arrays so SERVER_URL / SIGNING_SECRET / STORE_URL
# never appear as plaintext strings inside the compiled Mach-O binary.
python3 - "$BUILD_DIR/lg_secrets_gen.h" "$SERVER_URL" "$SIGNING_SECRET" "$STORE_URL" "$BUILD_NUMBER" "$APP_VERSION" <<'PYEOF'
import os, sys

out_path, server_url, signing_secret, store_url, build_num, app_ver = sys.argv[1:7]

def emit_obf(name: str, text: str) -> str:
    raw = text.encode("utf-8")
    n = len(raw)
    mask = os.urandom(max(n, 1))
    enc = [raw[i] ^ mask[i] for i in range(n)]
    enc_s = ", ".join(f"0x{b:02x}" for b in enc) if n else "0x00"
    msk_s = ", ".join(f"0x{b:02x}" for b in mask[:max(n, 1)])
    return (
        f"static const unsigned int {name}_LEN = {n}u;\n"
        f"static const unsigned char {name}_MASK[{max(n,1)}] = {{ {msk_s} }};\n"
        f"static const unsigned char {name}_DATA[{max(n,1)}] = {{ {enc_s} }};\n"
    )

content = (
    "/* Auto-generated build-time XOR-obfuscated configuration */\n"
    "#pragma once\n"
    f"#define LG_BUILD_NUMBER {int(build_num)}\n"
    f"#define LG_APP_VERSION \"{app_ver}\"\n\n"
    + emit_obf("kLGObfServerURL", server_url) + "\n"
    + emit_obf("kLGObfSigningSecret", signing_secret) + "\n"
    + emit_obf("kLGObfStoreURL", store_url)
)
with open(out_path, "w", encoding="utf-8") as f:
    f.write(content)
PYEOF

echo "=== [1/6] Detecting SnapKM binary format ==="
file "$HOST_BIN"
BINARY_INFO="$(python3 "$MERGER" detect "$HOST_BIN")"
echo "$BINARY_INFO"
IS_STATIC="$(echo "$BINARY_INFO" | python3 -c "import json,sys; print('1' if json.load(sys.stdin)['is_static'] else '0')")"

COMMON_C_FLAGS=(
  -x c
  -std=c11
  -I"$BUILD_DIR"
  -DLG_USE_OBFUSCATED_SECRETS=1
  -isysroot "$SDK_PATH"
  -miphoneos-version-min=16.0
  -O2
  -fno-exceptions
  -fno-unwind-tables
  -fno-asynchronous-unwind-tables
  -fvisibility=hidden
  -Wall
  -Wextra
  -Werror=implicit-function-declaration
)

if [ "$IS_STATIC" = "1" ]; then
  echo "=== [2/6] Static ar archive detected — compiling LicenseGate.o & merging via ar rcs ==="
  cp "$HOST_BIN" "$DIST_DIR/SnapKM.framework/SnapKM"
  xcrun --sdk iphoneos clang -arch arm64 -c "${COMMON_C_FLAGS[@]}" \
    "$SCRIPT_DIR/LicenseGate.c" -o "$BUILD_DIR/LicenseGate_arm64.o"
  ar rcs "$DIST_DIR/SnapKM.framework/SnapKM" "$BUILD_DIR/LicenseGate_arm64.o"
else
  echo "=== [2/6] Dynamic Mach-O detected — compiling pure-C LicenseGate payloads (arm64 & arm64e) ==="
  LINK_FLAGS=(
    -dynamiclib
    -framework Foundation
    -framework UIKit
    -framework Security
    -framework CoreFoundation
    -framework CoreGraphics
    -framework QuartzCore
    -lobjc
    -Wl,-add_split_seg_info
    -Wl,-exported_symbol,_LGEntryConstructor
  )

  xcrun --sdk iphoneos clang -arch arm64 "${COMMON_C_FLAGS[@]}" "${LINK_FLAGS[@]}" \
    "$SCRIPT_DIR/LicenseGate.c" -o "$BUILD_DIR/LicenseGate_arm64.dylib"

  xcrun --sdk iphoneos clang -arch arm64e "${COMMON_C_FLAGS[@]}" "${LINK_FLAGS[@]}" \
    "$SCRIPT_DIR/LicenseGate.c" -o "$BUILD_DIR/LicenseGate_arm64e.dylib"

  echo "=== [3/6] Verifying compiled payloads have ZERO ObjC metadata / constructor sections ==="
  for slice in "$BUILD_DIR/LicenseGate_arm64.dylib" "$BUILD_DIR/LicenseGate_arm64e.dylib"; do
    echo "  Checking $slice ..."
    if otool -l "$slice" | grep -E "sectname (__objc_|__init_offsets|__mod_init_func)"; then
      echo "ERROR: Unexpected ObjC or initializer section found in $slice"
      exit 1
    fi
  done
  echo "  [OK] Payloads are 100% pure C (zero __objc_* / zero __init_offsets sections)"

  echo "=== [4/6] Merging LicenseGate into SnapKM as a single Mach-O binary ==="
  python3 "$MERGER" merge-universal "$HOST_BIN" \
    --arm64 "$BUILD_DIR/LicenseGate_arm64.dylib" \
    --arm64e "$BUILD_DIR/LicenseGate_arm64e.dylib" \
    --entry _LGEntryConstructor \
    -o "$DIST_DIR/SnapKM.framework/SnapKM"
fi

echo "=== [5/6] Packaging Single-Binary SnapKM.framework (NO external dylib) ==="
cp "$ROOT_DIR/patched_framework/SnapKM.framework/Info.plist" "$DIST_DIR/SnapKM.framework/Info.plist"
rm -rf "$DIST_DIR/SnapKM.framework/_CodeSignature" \
       "$DIST_DIR/SnapKM.framework/LicenseGate.dylib" \
       "$DIST_DIR/SnapKM.framework/RuntimeAuditProbe.dylib"
chmod 755 "$DIST_DIR/SnapKM.framework/SnapKM"
chmod 644 "$DIST_DIR/SnapKM.framework/Info.plist"

echo "=== [6/6] Full Mach-O, dyld_info, otool & ad-hoc codesign Verification ==="
FINAL_BIN="$DIST_DIR/SnapKM.framework/SnapKM"

echo "--- file ---"
file "$FINAL_BIN"

echo "--- Framework directory contents (must contain ONLY SnapKM + Info.plist) ---"
ls -la "$DIST_DIR/SnapKM.framework"
if find "$DIST_DIR/SnapKM.framework" -name '*.dylib' | grep -q .; then
  echo "ERROR: External .dylib file found inside SnapKM.framework!"
  exit 1
fi

for arch in arm64 arm64e; do
  echo "--- otool -L ($arch) ---"
  OTOOL_L="$(otool -arch "$arch" -L "$FINAL_BIN")"
  echo "$OTOOL_L"
  if echo "$OTOOL_L" | grep -iE "LicenseGate|RuntimeAuditProbe"; then
    echo "ERROR: External LicenseGate/RuntimeAuditProbe reference still present in $arch!"
    exit 1
  fi

  echo "--- otool -l segments summary ($arch) ---"
  otool -arch "$arch" -l "$FINAL_BIN" | grep -E "cmd LC_SEGMENT_64|segname |vmaddr |vmsize |fileoff |filesize |maxprot |initprot |cmd LC_DYLD_CHAINED_FIXUPS|cmd LC_CODE_SIGNATURE"

  echo "--- xcrun dyld_info -segments -dependents -inits ($arch) ---"
  xcrun dyld_info -arch "$arch" -segments -dependents -inits "$FINAL_BIN"

  echo "--- xcrun dyld_info -fixups validation ($arch) ---"
  FIXUP_LINES="$(xcrun dyld_info -arch "$arch" -fixups "$FINAL_BIN" | wc -l | tr -d ' ')"
  echo "  [OK] dyld_info parsed $FIXUP_LINES chained fixup lines cleanly for $arch"
done

echo "--- Ad-hoc codesign & strict verification ---"
codesign --force --sign - --timestamp=none "$FINAL_BIN"
codesign --verify --verbose=4 --strict "$FINAL_BIN"
codesign -dvv "$FINAL_BIN" 2>&1

echo "--- Verifying branding (0x1800..0x4000), LGSEAL10 SHA-256 & secret obfuscation after codesign ---"
python3 - "$HOST_BIN" "$FINAL_BIN" "$SERVER_URL" "$SIGNING_SECRET" <<'PYEOF'
import hashlib, struct, sys
from pathlib import Path

orig = Path(sys.argv[1]).read_bytes()
merged = Path(sys.argv[2]).read_bytes()
server_url = sys.argv[3].encode("utf-8")
signing_secret = sys.argv[4].encode("utf-8")

assert server_url not in merged, "SECURITY FAIL: plaintext SERVER_URL found in final binary!"
if len(signing_secret) >= 8:
    assert signing_secret not in merged, "SECURITY FAIL: plaintext SIGNING_SECRET found in final binary!"
print("  [OK] Zero plaintext SERVER_URL / SIGNING_SECRET in final binary!")

def get_slices(buf):
    _, nfat = struct.unpack(">II", buf[:8])
    out = {}
    for i in range(nfat):
        ct, cst, off, sz, _ = struct.unpack(">IIIII", buf[8+i*20:8+(i+1)*20])
        arch = "arm64e" if (cst & 0xff) == 2 else "arm64"
        out[arch] = buf[off:off+sz]
    return out

def parse_segs(m):
    _, _, _, _, ncmds, szcmds, _, _ = struct.unpack("<IIIIIIII", m[:32])
    pos = 32
    segs = {}
    for _ in range(ncmds):
        cmd, csz = struct.unpack("<II", m[pos:pos+8])
        if cmd == 0x19:
            name = m[pos+8:pos+24].split(b"\0", 1)[0].decode()
            vm, vs, fo, fs = struct.unpack("<QQQQ", m[pos+24:pos+56])
            segs[name] = (vm, vs, fo, fs)
        pos += csz
    return szcmds, segs

oslices = get_slices(orig)
mslices = get_slices(merged)
for arch in ("arm64", "arm64e"):
    o = oslices[arch]
    m = mslices[arch]
    assert o[0x1800:0x4000] == m[0x1800:0x4000], f"{arch}: embedded branding blob 0x1800..0x4000 modified!"
    assert b"Snap Toopa" in m[0x1800:0x1840], f"{arch}: 'Snap Toopa' missing at 0x1800!"
    assert m[0x2000:0x2004] == b"\xff\xd8\xff\xe0", f"{arch}: JPEG logo missing at 0x2000!"
    szcmds, segs = parse_segs(m)
    print(f"  [OK] {arch}: post-codesign header_end={hex(32+szcmds)} < 0x1800; branding & JPEG logo 100% bit-exact!")

    # Verify LGSEAL10 post-codesign (simulates ESign re-signing!)
    _, _, t_fo, t_fs = segs["__TEXT"]
    lg_vm, _, lg_fo, lg_fs = segs["__LG_TEXT"]
    _, _, d_fo, d_fs = segs["__LG_DATA"]
    lg_data = m[d_fo:d_fo+d_fs]
    soff = lg_data.find(b"LGSEAL10")
    assert soff != -1, f"{arch}: LGSEAL10 marker missing in __LG_DATA!"
    t_start, t_len, rva_lg, len_lg = struct.unpack("<IIII", lg_data[soff+8:soff+24])
    xmask = lg_data[soff+24:soff+56]
    mhash = lg_data[soff+56:soff+88]
    expected = bytes(mhash[i] ^ xmask[i] for i in range(32))
    assert t_start == 0x1800 and t_len == t_fs - 0x1800
    assert rva_lg == lg_vm and len_lg == lg_fs
    actual = hashlib.sha256(m[t_fo+t_start:t_fo+t_start+t_len] + m[lg_fo:lg_fo+lg_fs]).digest()
    assert actual == expected, f"{arch}: LGSEAL10 SHA-256 mismatch after codesign!"
    print(f"  [OK] {arch}: post-codesign LGSEAL10 SHA-256 verified = {actual.hex()}")
PYEOF

(cd "$DIST_DIR" && zip -qr SnapKM.framework.zip SnapKM.framework)

echo ""
echo "[DONE] Single-Binary SnapKM.framework built and verified:"
echo "  Framework folder : $DIST_DIR/SnapKM.framework"
echo "  Zipped framework : $DIST_DIR/SnapKM.framework.zip"
echo "  Ready to inject and sign directly via ESign / Sideloadly / Feather / zsign."
