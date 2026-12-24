#!/usr/bin/env python3
"""
patch_snapkm.py — Mach-O Fat Binary Inspector, Initializer Neutralizer, Dylib Linker & UUID Aligner
Works on iOS arm64 / arm64e universal frameworks using __TEXT,__init_offsets (iOS 16+).
Uses Python standard library only.
"""

import argparse
import json
import os
import shutil
import struct
import sys
from pathlib import Path

FAT_MAGIC = 0xCAFEBABE
MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19
LC_LOAD_DYLIB = 0x0C
LC_ID_DYLIB = 0x0D
LC_UUID = 0x1B
LC_ENCRYPTION_INFO_64 = 0x2C
LC_CODE_SIGNATURE = 0x1D
ARM64_RET = struct.pack("<I", 0xD65F03C0)

DEFAULT_DYLIB_PATH = "@rpath/RuntimeAuditProbe.dylib"
ALLOWLIST_UUID_STR = "0BBEB94D-5FC1-3FD2-87FE-C1BE2544677E"
ALLOWLIST_UUID_BYTES = bytes.fromhex(ALLOWLIST_UUID_STR.replace("-", ""))


def parse_fat_slices(data: bytes):
    magic, nfat = struct.unpack(">II", data[:8])
    if magic != FAT_MAGIC:
        raise ValueError(f"Expected fat Mach-O (0xcafebabe), got {hex(magic)}")
    slices = []
    for i in range(nfat):
        cputype, cpusubtype, offset, size, align = struct.unpack(
            ">IIIII", data[8 + i * 20 : 8 + (i + 1) * 20]
        )
        arch = "arm64e" if (cpusubtype & 0xFF) == 2 else "arm64"
        slices.append(
            {
                "index": i,
                "arch": arch,
                "cputype": cputype,
                "cpusubtype": cpusubtype,
                "offset": offset,
                "size": size,
                "align": align,
            }
        )
    return slices


def inspect_slice(sl: bytes):
    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved = (
        struct.unpack("<IIIIIIII", sl[:32])
    )
    if magic != MH_MAGIC_64:
        raise ValueError(f"Expected 64-bit Mach-O slice, got {hex(magic)}")

    pos = 32
    init_off = init_sz = 0
    text_off = text_sz = 0
    first_sect_off = len(sl)
    load_dylibs = []
    commands = []
    cryptid = 0

    for idx in range(ncmds):
        cmd, cmdsize = struct.unpack("<II", sl[pos : pos + 8])
        commands.append((idx, cmd, cmdsize, pos))
        if cmd == LC_SEGMENT_64:
            nsects = struct.unpack("<I", sl[pos + 64 : pos + 68])[0]
            spos = pos + 72
            for _ in range(nsects):
                sectname = sl[spos : spos + 16].rstrip(b"\x00").decode(errors="replace")
                addr, ssize, soff = struct.unpack("<QQI", sl[spos + 32 : spos + 52])
                if soff > 0 and soff < first_sect_off:
                    first_sect_off = soff
                if sectname == "__init_offsets":
                    init_off, init_sz = soff, ssize
                elif sectname == "__text":
                    text_off, text_sz = soff, ssize
                spos += 80
        elif cmd == LC_LOAD_DYLIB:
            str_off = struct.unpack("<I", sl[pos + 8 : pos + 12])[0]
            name = (
                sl[pos + str_off : pos + cmdsize]
                .split(b"\x00", 1)[0]
                .decode(errors="replace")
            )
            load_dylibs.append(name)
        elif cmd == LC_ENCRYPTION_INFO_64:
            _, _, cryptid = struct.unpack("<III", sl[pos + 8 : pos + 20])
        pos += cmdsize

    rvas = []
    if init_off and init_sz:
        rvas = list(struct.unpack(f"<{init_sz // 4}I", sl[init_off : init_off + init_sz]))

    ret_rva = None
    if text_off and text_sz:
        for off in range(text_off, text_off + text_sz, 4):
            if sl[off : off + 4] == ARM64_RET:
                ret_rva = off
                break

    header_end = 32 + sizeofcmds
    free_header_bytes = first_sect_off - header_end

    return {
        "ncmds": ncmds,
        "sizeofcmds": sizeofcmds,
        "header_end": header_end,
        "first_sect_off": first_sect_off,
        "free_header_bytes": free_header_bytes,
        "cryptid": cryptid,
        "init_off": init_off,
        "init_sz": init_sz,
        "init_rvas": rvas,
        "ret_rva": ret_rva,
        "load_dylibs": load_dylibs,
        "commands": commands,
    }


def build_lc_load_dylib(dylib_path: str) -> bytes:
    name_bytes = dylib_path.encode("utf-8") + b"\x00"
    raw_len = 24 + len(name_bytes)
    cmdsize = (raw_len + 7) & ~7  # 8-byte aligned
    pad_len = cmdsize - raw_len
    return (
        struct.pack(
            "<IIIIII",
            LC_LOAD_DYLIB,
            cmdsize,
            24,  # name offset
            2,  # timestamp
            0x00010000,  # current_version 1.0.0
            0x00010000,  # compatibility_version 1.0.0
        )
        + name_bytes
        + (b"\x00" * pad_len)
    )


def cmd_inspect(binary_path: Path):
    data = binary_path.read_bytes()
    slices = parse_fat_slices(data)
    report = {}
    for s in slices:
        sl = data[s["offset"] : s["offset"] + s["size"]]
        info = inspect_slice(sl)
        report[s["arch"]] = {
            "init_count": len(info["init_rvas"]),
            "init_rvas": [hex(x) for x in info["init_rvas"]],
            "ret_rva": hex(info["ret_rva"]) if info["ret_rva"] is not None else None,
            "free_header_bytes": info["free_header_bytes"],
            "cryptid": info["cryptid"],
            "has_runtime_audit_probe": any("RuntimeAuditProbe" in d for d in info["load_dylibs"]),
            "has_license_gate": any("LicenseGate" in d for d in info["load_dylibs"]),
            "ncmds": info["ncmds"],
            "sizeofcmds": info["sizeofcmds"],
        }
    print(json.dumps(report, indent=2))


def cmd_patch_uuid(dylib_path: Path, uuid_str: str):
    """Patch LC_UUID in every slice of a thin or universal Mach-O dylib."""
    uuid_bytes = bytes.fromhex(uuid_str.replace("-", ""))
    if len(uuid_bytes) != 16:
        raise ValueError(f"Expected 16-byte UUID, got {len(uuid_bytes)} bytes")

    buf = bytearray(dylib_path.read_bytes())
    magic = struct.unpack(">I", buf[:4])[0]
    if magic == FAT_MAGIC:
        slices = parse_fat_slices(bytes(buf))
    else:
        slices = [{"arch": "thin", "offset": 0, "size": len(buf)}]

    for s in slices:
        start = s["offset"]
        end = start + s["size"]
        sl = buf[start:end]
        info = inspect_slice(bytes(sl))
        uuid_cmds = [c for c in info["commands"] if c[1] == LC_UUID]
        if len(uuid_cmds) != 1:
            raise RuntimeError(f"{s['arch']}: expected 1 LC_UUID, found {len(uuid_cmds)}")
        _idx, _cmd, cmdsize, pos = uuid_cmds[0]
        if cmdsize != 24:
            raise RuntimeError(f"{s['arch']}: unexpected LC_UUID cmdsize {cmdsize}")
        if pos + cmdsize > info["sizeofcmds"]:
            raise RuntimeError(
                f"{s['arch']}: LC_UUID end {hex(pos + cmdsize)} exceeds SKGuardCheckNow sizeofcmds {hex(info['sizeofcmds'])}"
            )
        buf[start + pos + 8 : start + pos + 24] = uuid_bytes
        print(f"[OK] Patched LC_UUID ({s['arch']}) -> {uuid_str}")

    dylib_path.write_bytes(bytes(buf))


def cmd_patch(input_fw: Path, output_fw: Path, dylib_path: str, json_out: Path | None):
    if output_fw.exists():
        shutil.rmtree(output_fw)
    shutil.copytree(input_fw, output_fw)

    # Remove old Apple code signature so signing tools re-sign cleanly
    codesig_dir = output_fw / "_CodeSignature"
    if codesig_dir.exists():
        shutil.rmtree(codesig_dir)

    binary_path = output_fw / "SnapKM"
    if not binary_path.exists():
        raise FileNotFoundError(f"Expected Mach-O executable at {binary_path}")

    buf = bytearray(binary_path.read_bytes())
    slices = parse_fat_slices(bytes(buf))
    extracted_rvas = {}

    lc_bytes = build_lc_load_dylib(dylib_path)

    for s in slices:
        start = s["offset"]
        end = start + s["size"]
        sl = bytearray(buf[start:end])
        info = inspect_slice(bytes(sl))

        if info["cryptid"] != 0:
            raise RuntimeError(f"Slice {s['arch']} is encrypted (cryptid={info['cryptid']})")
        if not info["init_rvas"]:
            raise RuntimeError(f"Slice {s['arch']} has no __TEXT,__init_offsets entries")
        if info["ret_rva"] is None:
            raise RuntimeError(f"Slice {s['arch']} has no ARM64 `ret` instruction in __text")

        # 1. Save original RVAs for the license server
        extracted_rvas[s["arch"]] = [hex(x) for x in info["init_rvas"]]

        # 2. Neutralize every __TEXT,__init_offsets entry to point at `ret`
        patched_table = struct.pack(
            f"<{len(info['init_rvas'])}I", *([info["ret_rva"]] * len(info["init_rvas"]))
        )
        sl[info["init_off"] : info["init_off"] + info["init_sz"]] = patched_table

        # 3. Inject non-weak LC_LOAD_DYLIB before LC_CODE_SIGNATURE (canonical order)
        if dylib_path not in info["load_dylibs"]:
            if info["free_header_bytes"] < len(lc_bytes):
                raise RuntimeError(
                    f"Not enough header padding in {s['arch']}: "
                    f"need {len(lc_bytes)}, have {info['free_header_bytes']}"
                )
            hdr_end = info["header_end"]
            if any(b != 0 for b in sl[hdr_end : hdr_end + len(lc_bytes)]):
                raise RuntimeError(f"Non-zero bytes in header padding of {s['arch']}")

            last_cmd = info["commands"][-1]
            if last_cmd[1] == LC_CODE_SIGNATURE:
                cs_pos = last_cmd[3]
                cs_sz = last_cmd[2]
                cs_bytes = bytes(sl[cs_pos : cs_pos + cs_sz])
                sl[cs_pos : cs_pos + len(lc_bytes) + cs_sz] = lc_bytes + cs_bytes
            else:
                sl[hdr_end : hdr_end + len(lc_bytes)] = lc_bytes

            new_ncmds = info["ncmds"] + 1
            new_sizeofcmds = info["sizeofcmds"] + len(lc_bytes)
            sl[16:24] = struct.pack("<II", new_ncmds, new_sizeofcmds)

        buf[start:end] = sl

    binary_path.write_bytes(bytes(buf))
    os.chmod(binary_path, 0o755)

    # Re-parse and verify output Mach-O integrity
    verify_data = binary_path.read_bytes()
    for s in parse_fat_slices(verify_data):
        vinfo = inspect_slice(verify_data[s["offset"] : s["offset"] + s["size"]])
        assert all(r == vinfo["ret_rva"] for r in vinfo["init_rvas"]), (
            f"Verification failed: non-ret initializer left in {s['arch']}"
        )
        assert dylib_path in vinfo["load_dylibs"], (
            f"Verification failed: {dylib_path} not found in {s['arch']}"
        )
        codesig_cmds = [c for c in vinfo["commands"] if c[1] == LC_CODE_SIGNATURE]
        if codesig_cmds:
            assert vinfo["commands"][-1][1] == LC_CODE_SIGNATURE, (
                f"Verification failed: LC_CODE_SIGNATURE is not final load command in {s['arch']}"
            )

    if json_out:
        json_out.parent.mkdir(parents=True, exist_ok=True)
        json_out.write_text(json.dumps(extracted_rvas, indent=2) + "\n")

    print(f"[OK] Patched framework written to: {output_fw}")
    print(f"[OK] Injected LC_LOAD_DYLIB: {dylib_path}")
    for arch, rvas in extracted_rvas.items():
        print(f"[OK] Neutralized {len(rvas)} initializers in {arch} slice")


def main():
    p = argparse.ArgumentParser(description="Inspect and patch SnapKM.framework")
    sub = p.add_subparsers(dest="cmd", required=True)

    p_ins = sub.add_parser("inspect", help="Inspect Mach-O slices and initializers")
    p_ins.add_argument("binary", type=Path)

    p_pat = sub.add_parser("patch", help="Neutralize initializers and inject LC_LOAD_DYLIB")
    p_pat.add_argument("input_framework", type=Path)
    p_pat.add_argument("output_framework", type=Path)
    p_pat.add_argument(
        "--dylib-path",
        default=DEFAULT_DYLIB_PATH,
        help=f"Install path to inject via LC_LOAD_DYLIB (default: {DEFAULT_DYLIB_PATH})",
    )
    p_pat.add_argument(
        "--rvas-out",
        type=Path,
        default=None,
        help="Optional JSON file to save extracted original RVAs for the license server",
    )

    p_uuid = sub.add_parser("patch-uuid", help="Patch LC_UUID on all slices of companion dylib")
    p_uuid.add_argument("dylib", type=Path)
    p_uuid.add_argument(
        "--uuid",
        default=ALLOWLIST_UUID_STR,
        help=f"Target LC_UUID (default: {ALLOWLIST_UUID_STR})",
    )

    args = p.parse_args()
    if args.cmd == "inspect":
        cmd_inspect(args.binary)
    elif args.cmd == "patch":
        cmd_patch(args.input_framework, args.output_framework, args.dylib_path, args.rvas_out)
    elif args.cmd == "patch-uuid":
        cmd_patch_uuid(args.dylib, args.uuid)


if __name__ == "__main__":
    main()
