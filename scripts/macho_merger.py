#!/usr/bin/env python3
"""
macho_merger.py — MH_DYLIB Single-Binary Mach-O Merger for iOS arm64 / arm64e
Adapted from opa334/Dopamine's BaseBin/MachOMerger architecture for general MH_DYLIB
frameworks (preserving host RVAs/ObjC metadata in-place while merging payload segments,
LC_DYLD_CHAINED_FIXUPS imports/rebases, LC_SEGMENT_SPLIT_INFO verification,
LC_SYMTAB/LC_DYSYMTAB indirect symbols, 16KB page alignment, __LINKEDIT-last layout,
and __TEXT,__init_offsets constructor wiring).

Zero third-party dependencies (Python 3 standard library only).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

PAGE_SIZE = 0x4000  # 16KB page alignment for iOS arm64 / arm64e

# Mach-O magic constants
FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA
MH_MAGIC_64 = 0xFEEDFACF
AR_MAGIC = b"!<arch>\n"

# Mach-O file types
MH_DYLIB = 6

# Load command constants
LC_SEGMENT_64 = 0x19
LC_SYMTAB = 0x02
LC_DYSYMTAB = 0x0B
LC_LOAD_DYLIB = 0x0C
LC_ID_DYLIB = 0x0D
LC_UUID = 0x1B
LC_CODE_SIGNATURE = 0x1D
LC_SEGMENT_SPLIT_INFO = 0x1E
LC_FUNCTION_STARTS = 0x26
LC_DATA_IN_CODE = 0x29
LC_DYLIB_CODE_SIGN_DRS = 0x2A
LC_ENCRYPTION_INFO_64 = 0x2C
LC_BUILD_VERSION = 0x32
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_RPATH = 0x8000001C
LC_REEXPORT_DYLIB = 0x8000001F
LC_LOAD_UPWARD_DYLIB = 0x80000023
LC_DYLD_EXPORTS_TRIE = 0x80000033
LC_DYLD_CHAINED_FIXUPS = 0x80000034

DYLIB_LOAD_CMDS = {
    LC_LOAD_DYLIB,
    LC_LOAD_WEAK_DYLIB,
    LC_REEXPORT_DYLIB,
    LC_LOAD_UPWARD_DYLIB,
}

# Section types (flags & 0xFF)
S_ZEROFILL = 0x01
S_NON_LAZY_SYMBOL_POINTERS = 0x06
S_LAZY_SYMBOL_POINTERS = 0x07
S_SYMBOL_STUBS = 0x08
S_MOD_INIT_FUNC_POINTERS = 0x09
S_GB_ZEROFILL = 0x0C
S_INIT_FUNC_OFFSETS = 0x16

# Chained fixups constants
DYLD_CHAINED_IMPORT = 1
DYLD_CHAINED_IMPORT_ADDEND = 2
DYLD_CHAINED_IMPORT_ADDEND64 = 3

DYLD_CHAINED_PTR_ARM64E = 1
DYLD_CHAINED_PTR_64 = 2
DYLD_CHAINED_PTR_64_OFFSET = 6
DYLD_CHAINED_PTR_ARM64E_USERLAND = 9
DYLD_CHAINED_PTR_ARM64E_USERLAND24 = 12
DYLD_CHAINED_PTR_START_NONE = 0xFFFF

INDIRECT_SYMBOL_LOCAL = 0x80000000
INDIRECT_SYMBOL_ABS = 0x40000000

# Forbidden Objective-C metadata sections in payload (must be pure C / dynamic ObjC runtime)
FORBIDDEN_PAYLOAD_SECTIONS = {
    "__objc_classlist",
    "__objc_nlclslist",
    "__objc_catlist",
    "__objc_nlcatlist",
    "__objc_selrefs",
    "__objc_classrefs",
    "__objc_superrefs",
    "__objc_protolist",
    "__objc_data",
    "__objc_const",
    "__objc_imageinfo",
    "__objc_stubs",
}

STRIP_DYLIB_PATTERNS = ("licensegate", "runtimeauditprobe")
MAGIC_REPLACEMENT = 0xD0D0D0D0  # From Dopamine MachOMerger


def align_up(val: int, align: int) -> int:
    return (val + align - 1) & ~(align - 1)


def pad_bytes(buf: bytearray, align: int) -> None:
    rem = len(buf) % align
    if rem:
        buf.extend(b"\x00" * (align - rem))


@dataclass
class Section64:
    sectname: str
    segname: str
    addr: int
    size: int
    offset: int
    align: int
    reloff: int
    nreloc: int
    flags: int
    reserved1: int
    reserved2: int
    reserved3: int

    def pack(self) -> bytes:
        return struct.pack(
            "<16s16sQQIIIIIIII",
            self.sectname.encode("utf-8")[:16].ljust(16, b"\x00"),
            self.segname.encode("utf-8")[:16].ljust(16, b"\x00"),
            self.addr,
            self.size,
            self.offset,
            self.align,
            self.reloff,
            self.nreloc,
            self.flags,
            self.reserved1,
            self.reserved2,
            self.reserved3,
        )


@dataclass
class Segment64:
    segname: str
    vmaddr: int
    vmsize: int
    fileoff: int
    filesize: int
    maxprot: int
    initprot: int
    flags: int
    sections: List[Section64] = field(default_factory=list)
    data: bytearray = field(default_factory=bytearray)

    def pack_load_command(self) -> bytes:
        cmdsize = 72 + len(self.sections) * 80
        hdr = struct.pack(
            "<II16sQQQQIIII",
            LC_SEGMENT_64,
            cmdsize,
            self.segname.encode("utf-8")[:16].ljust(16, b"\x00"),
            self.vmaddr,
            self.vmsize,
            self.fileoff,
            self.filesize,
            self.maxprot,
            self.initprot,
            len(self.sections),
            self.flags,
        )
        return hdr + b"".join(s.pack() for s in self.sections)


@dataclass
class RawLoadCommand:
    cmd: int
    data: bytes  # full load command bytes including cmd & cmdsize


@dataclass
class MachOSlice:
    cputype: int
    cpusubtype: int
    filetype: int
    flags: int
    reserved: int
    raw: bytes
    segments: List[Segment64] = field(default_factory=list)
    linkedit_seg: Optional[Segment64] = None
    other_cmds: List[RawLoadCommand] = field(default_factory=list)
    dylib_cmds: List[Tuple[int, str, RawLoadCommand]] = field(default_factory=list)
    chained_fixups: Optional[Tuple[int, int]] = None
    exports_trie: Optional[Tuple[int, int]] = None
    function_starts: Optional[Tuple[int, int]] = None
    data_in_code: Optional[Tuple[int, int]] = None
    dylib_code_sign_drs: Optional[Tuple[int, int]] = None
    split_info: Optional[Tuple[int, int]] = None
    symtab: Optional[Tuple[int, int, int, int]] = None  # symoff, nsyms, stroff, strsize
    dysymtab: Optional[Tuple[int, ...]] = None  # 18 uint32s
    cryptid: int = 0
    first_sect_off: int = 0
    orig_header_end: int = 0
    header_data_start: int = 0

    def slice_bytes(self, off: int, sz: int) -> bytes:
        if sz == 0:
            return b""
        if off + sz > len(self.raw):
            raise ValueError(f"Out-of-bounds linkedit slice: off={hex(off)} sz={hex(sz)} file={hex(len(self.raw))}")
        return self.raw[off : off + sz]


def parse_macho_slice(raw: bytes) -> MachOSlice:
    if len(raw) < 32:
        raise ValueError("Input too small to be a 64-bit Mach-O")
    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved = struct.unpack(
        "<IIIIIIII", raw[:32]
    )
    if magic != MH_MAGIC_64:
        raise ValueError(f"Expected 64-bit Mach-O (0xfeedfacf), got {hex(magic)}")

    sl = MachOSlice(
        cputype=cputype,
        cpusubtype=cpusubtype,
        filetype=filetype,
        flags=flags,
        reserved=reserved,
        raw=raw,
        first_sect_off=len(raw),
        orig_header_end=32 + sizeofcmds,
    )

    pos = 32
    dylib_ordinal = 0
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack("<II", raw[pos : pos + 8])
        cmd_bytes = raw[pos : pos + cmdsize]

        if cmd == LC_SEGMENT_64:
            segname = raw[pos + 8 : pos + 24].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
            vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, sflags = struct.unpack(
                "<QQQQIIII", raw[pos + 24 : pos + 72]
            )
            sects: List[Section64] = []
            spos = pos + 72
            for _ in range(nsects):
                sname = raw[spos : spos + 16].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                sgname = raw[spos + 16 : spos + 32].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                addr, ssize, soff, salign, reloff, nreloc, secflags, r1, r2, r3 = struct.unpack(
                    "<QQIIIIIIII", raw[spos + 32 : spos + 80]
                )
                if soff > 0 and soff < sl.first_sect_off:
                    sl.first_sect_off = soff
                sects.append(
                    Section64(
                        sectname=sname,
                        segname=sgname,
                        addr=addr,
                        size=ssize,
                        offset=soff,
                        align=salign,
                        reloff=reloff,
                        nreloc=nreloc,
                        flags=secflags,
                        reserved1=r1,
                        reserved2=r2,
                        reserved3=r3,
                    )
                )
                spos += 80

            seg = Segment64(
                segname=segname,
                vmaddr=vmaddr,
                vmsize=vmsize,
                fileoff=fileoff,
                filesize=filesize,
                maxprot=maxprot,
                initprot=initprot,
                flags=sflags,
                sections=sects,
                data=bytearray(raw[fileoff : fileoff + filesize]),
            )
            if segname == "__LINKEDIT":
                sl.linkedit_seg = seg
            else:
                sl.segments.append(seg)
        elif cmd == LC_CODE_SIGNATURE:
            # Intentionally stripped; codesign will emit a fresh signature
            pass
        else:
            rc = RawLoadCommand(cmd=cmd, data=cmd_bytes)
            sl.other_cmds.append(rc)
            if cmd in DYLIB_LOAD_CMDS:
                dylib_ordinal += 1
                str_off = struct.unpack("<I", cmd_bytes[8:12])[0]
                dpath = cmd_bytes[str_off:].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                sl.dylib_cmds.append((dylib_ordinal, dpath, rc))
            elif cmd == LC_DYLD_CHAINED_FIXUPS:
                sl.chained_fixups = struct.unpack("<II", cmd_bytes[8:16])
            elif cmd == LC_DYLD_EXPORTS_TRIE:
                sl.exports_trie = struct.unpack("<II", cmd_bytes[8:16])
            elif cmd == LC_FUNCTION_STARTS:
                sl.function_starts = struct.unpack("<II", cmd_bytes[8:16])
            elif cmd == LC_DATA_IN_CODE:
                sl.data_in_code = struct.unpack("<II", cmd_bytes[8:16])
            elif cmd == LC_DYLIB_CODE_SIGN_DRS:
                sl.dylib_code_sign_drs = struct.unpack("<II", cmd_bytes[8:16])
            elif cmd == LC_SEGMENT_SPLIT_INFO:
                sl.split_info = struct.unpack("<II", cmd_bytes[8:16])
            elif cmd == LC_SYMTAB:
                sl.symtab = struct.unpack("<IIII", cmd_bytes[8:24])
            elif cmd == LC_DYSYMTAB:
                sl.dysymtab = struct.unpack("<18I", cmd_bytes[8:80])
            elif cmd == LC_ENCRYPTION_INFO_64:
                _, _, sl.cryptid = struct.unpack("<III", cmd_bytes[8:20])

        pos += cmdsize

    # Detect any embedded non-zero data (e.g. SnapKM branding/logo at 0x1800..0x3FFF)
    # stored in the Mach-O header padding between load commands and first section.
    limit = min(sl.first_sect_off, len(raw))
    first_nz = limit
    for p_off in range(sl.orig_header_end, limit):
        if raw[p_off] != 0:
            first_nz = p_off
            break
    sl.header_data_start = first_nz

    return sl


# =========================================================================
# Chained Fixups Parsing, Relocation & Serialization
# =========================================================================

@dataclass
class ChainedStartsInSegment:
    size: int
    page_size: int
    pointer_format: int
    segment_offset: int
    max_valid_pointer: int
    page_starts: List[int]
    raw_tail: bytes  # any extra bytes past page_starts (e.g., chain_starts)

    def pack(self) -> bytes:
        body = bytearray(
            struct.pack(
                "<IHHQIH",
                0,  # placeholder size
                self.page_size,
                self.pointer_format,
                self.segment_offset,
                self.max_valid_pointer,
                len(self.page_starts),
            )
        )
        for ps in self.page_starts:
            body.extend(struct.pack("<H", ps))
        body.extend(self.raw_tail)
        pad_bytes(body, 4)
        struct.pack_into("<I", body, 0, len(body))
        return bytes(body)


@dataclass
class ChainedImport:
    lib_ordinal: int
    weak: int
    name: str
    addend: int = 0


@dataclass
class ChainedFixupsData:
    version: int
    imports_format: int
    symbols_format: int
    seg_starts: List[Optional[ChainedStartsInSegment]]
    imports: List[ChainedImport]


def parse_chained_fixups(blob: bytes) -> ChainedFixupsData:
    if len(blob) < 28:
        raise ValueError("Chained fixups blob too small")
    (
        version,
        starts_off,
        imports_off,
        syms_off,
        imports_count,
        imports_fmt,
        syms_fmt,
    ) = struct.unpack("<IIIIIII", blob[:28])
    if version != 0:
        raise ValueError(f"Unsupported chained fixups version: {version}")
    if syms_fmt != 0:
        raise ValueError(f"Unsupported chained fixups symbols_format: {syms_fmt}")

    seg_count = struct.unpack("<I", blob[starts_off : starts_off + 4])[0]
    seg_starts: List[Optional[ChainedStartsInSegment]] = []
    for i in range(seg_count):
        rel = struct.unpack("<I", blob[starts_off + 4 + i * 4 : starts_off + 8 + i * 4])[0]
        if rel == 0:
            seg_starts.append(None)
            continue
        off = starts_off + rel
        ssz, pg_sz, ptr_fmt, seg_off, max_valid, pg_cnt = struct.unpack("<IHHQIH", blob[off : off + 22])
        ps_start = off + 22
        ps_end = ps_start + pg_cnt * 2
        page_starts = list(struct.unpack(f"<{pg_cnt}H", blob[ps_start:ps_end]))
        raw_tail = blob[ps_end : off + ssz]
        # Strip trailing alignment zero bytes when re-packing cleanly
        if all(b == 0 for b in raw_tail):
            raw_tail = b""
        seg_starts.append(
            ChainedStartsInSegment(
                size=ssz,
                page_size=pg_sz,
                pointer_format=ptr_fmt,
                segment_offset=seg_off,
                max_valid_pointer=max_valid,
                page_starts=page_starts,
                raw_tail=raw_tail,
            )
        )

    imports: List[ChainedImport] = []
    for i in range(imports_count):
        if imports_fmt == DYLD_CHAINED_IMPORT:
            val = struct.unpack("<I", blob[imports_off + i * 4 : imports_off + (i + 1) * 4])[0]
            lib_ord = val & 0xFF
            weak = (val >> 8) & 1
            name_off = val >> 9
            addend = 0
        elif imports_fmt == DYLD_CHAINED_IMPORT_ADDEND:
            val, addend = struct.unpack("<Ii", blob[imports_off + i * 8 : imports_off + (i + 1) * 8])
            lib_ord = val & 0xFF
            weak = (val >> 8) & 1
            name_off = val >> 9
        elif imports_fmt == DYLD_CHAINED_IMPORT_ADDEND64:
            val, addend = struct.unpack("<Qq", blob[imports_off + i * 16 : imports_off + (i + 1) * 16])
            lib_ord = val & 0xFFFF
            weak = (val >> 16) & 1
            name_off = val >> 32
        else:
            raise ValueError(f"Unsupported chained fixups imports_format: {imports_fmt}")

        end = blob.index(b"\x00", syms_off + name_off)
        sym_name = blob[syms_off + name_off : end].decode("utf-8", errors="replace")
        imports.append(ChainedImport(lib_ordinal=lib_ord, weak=weak, name=sym_name, addend=addend))

    return ChainedFixupsData(
        version=version,
        imports_format=imports_fmt,
        symbols_format=syms_fmt,
        seg_starts=seg_starts,
        imports=imports,
    )


def serialize_chained_fixups(cf: ChainedFixupsData) -> bytes:
    starts_off = 32
    seg_count = len(cf.seg_starts)

    # Header of starts_in_image: seg_count + seg_count * uint32
    starts_hdr_size = 4 + seg_count * 4
    # Align first dyld_chained_starts_in_segment to 8 bytes from starts_off
    starts_hdr_padded = align_up(starts_hdr_size, 8)
    seg_offsets: List[int] = []
    seg_blobs = bytearray()

    for ss in cf.seg_starts:
        if ss is None:
            seg_offsets.append(0)
        else:
            seg_offsets.append(starts_hdr_padded + len(seg_blobs))
            seg_blobs.extend(ss.pack())
            pad_bytes(seg_blobs, 4)

    starts_buf = bytearray(struct.pack("<I", seg_count))
    for off in seg_offsets:
        starts_buf.extend(struct.pack("<I", off))
    if len(starts_buf) < starts_hdr_padded:
        starts_buf.extend(b"\x00" * (starts_hdr_padded - len(starts_buf)))
    starts_buf.extend(seg_blobs)
    pad_bytes(starts_buf, 4)

    # Build symbol string pool (starts with leading NUL byte)
    sym_pool = bytearray(b"\x00")
    sym_offsets: Dict[str, int] = {}
    for imp in cf.imports:
        if imp.name not in sym_offsets:
            sym_offsets[imp.name] = len(sym_pool)
            sym_pool.extend(imp.name.encode("utf-8") + b"\x00")

    imports_buf = bytearray()
    for imp in cf.imports:
        name_off = sym_offsets[imp.name]
        if cf.imports_format == DYLD_CHAINED_IMPORT:
            if imp.lib_ordinal > 0xFF or name_off >= (1 << 23):
                raise ValueError(f"Import out of range for DYLD_CHAINED_IMPORT: {imp}")
            word = (imp.lib_ordinal & 0xFF) | ((imp.weak & 1) << 8) | (name_off << 9)
            imports_buf.extend(struct.pack("<I", word))
        elif cf.imports_format == DYLD_CHAINED_IMPORT_ADDEND:
            word = (imp.lib_ordinal & 0xFF) | ((imp.weak & 1) << 8) | (name_off << 9)
            imports_buf.extend(struct.pack("<Ii", word, imp.addend))
        elif cf.imports_format == DYLD_CHAINED_IMPORT_ADDEND64:
            word = (imp.lib_ordinal & 0xFFFF) | ((imp.weak & 1) << 16) | (name_off << 32)
            imports_buf.extend(struct.pack("<Qq", word, imp.addend))
        else:
            raise ValueError(f"Unsupported imports_format: {cf.imports_format}")

    imports_off = starts_off + len(starts_buf)
    syms_off = imports_off + len(imports_buf)

    out = bytearray(
        struct.pack(
            "<IIIIIIII",
            0,  # fixups_version
            starts_off,
            imports_off,
            syms_off,
            len(cf.imports),
            cf.imports_format,
            cf.symbols_format,
            0,  # padding to 32 bytes
        )
    )
    out.extend(starts_buf)
    out.extend(imports_buf)
    out.extend(sym_pool)
    pad_bytes(out, 8)
    return bytes(out)


def rewrite_payload_chains(
    seg: Segment64,
    starts: ChainedStartsInSegment,
    delta_vm: int,
    import_remap: Dict[int, int],
) -> Tuple[int, int]:
    """Walk every fixup chain in a payload segment, rebasing targets by +delta_vm
    and remapping bind ordinals via import_remap."""
    fmt = starts.pointer_format
    pg_sz = starts.page_size
    if fmt in (DYLD_CHAINED_PTR_64_OFFSET, DYLD_CHAINED_PTR_64):
        stride = 4
    elif fmt in (
        DYLD_CHAINED_PTR_ARM64E_USERLAND24,
        DYLD_CHAINED_PTR_ARM64E_USERLAND,
        DYLD_CHAINED_PTR_ARM64E,
    ):
        stride = 8
    else:
        raise ValueError(f"Unsupported chained pointer format {fmt} in payload segment {seg.segname}")

    rebases = 0
    binds = 0
    data = seg.data

    for page_idx, page_start in enumerate(starts.page_starts):
        if page_start == DYLD_CHAINED_PTR_START_NONE:
            continue
        if page_start & 0x8000:
            raise ValueError(f"DYLD_CHAINED_PTR_START_MULTI not supported on 64-bit iOS (page {page_idx})")

        off = page_idx * pg_sz + page_start
        while True:
            if off + 8 > len(data):
                raise ValueError(
                    f"Chained fixup out of bounds in {seg.segname}: off={hex(off)} len={hex(len(data))}"
                )
            val = struct.unpack_from("<Q", data, off)[0]

            if fmt in (DYLD_CHAINED_PTR_64_OFFSET, DYLD_CHAINED_PTR_64):
                bind = (val >> 63) & 1
                nxt = (val >> 51) & 0xFFF
                if bind:
                    old_ord = val & 0xFFFFFF
                    new_ord = import_remap[old_ord]
                    val = (val & ~0xFFFFFF) | (new_ord & 0xFFFFFF)
                    binds += 1
                else:
                    old_tgt = val & 0xFFFFFFFFF
                    new_tgt = old_tgt + delta_vm
                    if new_tgt >= (1 << 36):
                        raise ValueError("Rebase target overflow (36-bit)")
                    val = (val & ~0xFFFFFFFFF) | new_tgt
                    rebases += 1
            elif fmt == DYLD_CHAINED_PTR_ARM64E_USERLAND24:
                auth = (val >> 63) & 1
                bind = (val >> 62) & 1
                nxt = (val >> 51) & 0x7FF
                if bind:
                    old_ord = val & 0xFFFFFF
                    new_ord = import_remap[old_ord]
                    val = (val & ~0xFFFFFF) | (new_ord & 0xFFFFFF)
                    binds += 1
                elif auth:
                    old_tgt = val & 0xFFFFFFFF
                    new_tgt = old_tgt + delta_vm
                    if new_tgt >= (1 << 32):
                        raise ValueError("ARM64E auth_rebase target overflow (32-bit)")
                    val = (val & ~0xFFFFFFFF) | new_tgt
                    rebases += 1
                else:
                    old_tgt = val & 0x7FFFFFFFFFF
                    new_tgt = old_tgt + delta_vm
                    if new_tgt >= (1 << 43):
                        raise ValueError("ARM64E rebase target overflow (43-bit)")
                    val = (val & ~0x7FFFFFFFFFF) | new_tgt
                    rebases += 1
            else:  # ARM64E / ARM64E_USERLAND (16-bit bind ordinal)
                auth = (val >> 63) & 1
                bind = (val >> 62) & 1
                nxt = (val >> 51) & 0x7FF
                if bind:
                    old_ord = val & 0xFFFF
                    new_ord = import_remap[old_ord]
                    if new_ord > 0xFFFF:
                        raise ValueError("ARM64E 16-bit bind ordinal overflow")
                    val = (val & ~0xFFFF) | new_ord
                    binds += 1
                elif auth:
                    old_tgt = val & 0xFFFFFFFF
                    new_tgt = old_tgt + delta_vm
                    val = (val & ~0xFFFFFFFF) | new_tgt
                    rebases += 1
                else:
                    old_tgt = val & 0x7FFFFFFFFFF
                    new_tgt = old_tgt + delta_vm
                    val = (val & ~0x7FFFFFFFFFF) | new_tgt
                    rebases += 1

            struct.pack_into("<Q", data, off, val)
            if nxt == 0:
                break
            off += nxt * stride

    return rebases, binds


# =========================================================================
# LC_SEGMENT_SPLIT_INFO V2 Verification / Relocation (from Dopamine)
# =========================================================================

def read_uleb128(buf: bytes, pos: int) -> Tuple[int, int]:
    result = 0
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            break
        shift += 7
    return result, pos


def verify_and_apply_split_info(payload: MachOSlice, delta_vm: int) -> Dict[int, int]:
    """Validate payload LC_SEGMENT_SPLIT_INFO (DYLD_CACHE_ADJ_V2_FORMAT = 0x7F).
    Because every payload segment shifts by the exact same 16KB-aligned `delta_vm`,
    PC-relative kinds (5=ADRP, 6=OFF12, 7=BR26) require zero modification, kind 13
    (chained pointers) is handled by chained fixup walking, and any image-offset
    32-bit kind (2 or 12) is adjusted by +delta_vm."""
    counts: Dict[int, int] = {}
    if not payload.split_info or payload.split_info[1] == 0:
        return counts

    blob = payload.slice_bytes(*payload.split_info)
    if not blob:
        return counts

    pos = 0
    version, pos = read_uleb128(blob, pos)
    if version != 0x7F:
        raise ValueError(f"Expected DYLD_CACHE_ADJ_V2_FORMAT (0x7F) in payload split info, got {hex(version)}")

    # Build 1-based section lookup matching Mach-O section numbering
    sect_map: List[Tuple[Segment64, Section64]] = []
    for seg in payload.segments:
        for sect in seg.sections:
            sect_map.append((seg, sect))

    section_count, pos = read_uleb128(blob, pos)
    for _ in range(section_count):
        from_sect_idx, pos = read_uleb128(blob, pos)
        to_sect_idx, pos = read_uleb128(blob, pos)
        to_off_cnt, pos = read_uleb128(blob, pos)

        if from_sect_idx == 0 or from_sect_idx > len(sect_map):
            raise ValueError(f"Invalid from_sect_idx={from_sect_idx} in split info")
        from_seg, from_sect = sect_map[from_sect_idx - 1]
        from_sect_base_in_seg = from_sect.addr - from_seg.vmaddr

        to_sect_off = 0
        for _ in range(to_off_cnt):
            to_delta, pos = read_uleb128(blob, pos)
            from_off_cnt, pos = read_uleb128(blob, pos)
            to_sect_off += to_delta

            for _ in range(from_off_cnt):
                kind, pos = read_uleb128(blob, pos)
                from_delta_cnt, pos = read_uleb128(blob, pos)
                from_sect_off = 0
                for _ in range(from_delta_cnt):
                    fdelta, pos = read_uleb128(blob, pos)
                    from_sect_off += fdelta
                    counts[kind] = counts.get(kind, 0) + 1

                    if kind in (3, 4, 5, 6, 7):
                        # DELTA_32 (3), DELTA_64 (4), ADRP (5), OFF12 (6), BR26 (7):
                        # all relative offsets are invariant under uniform 16KB delta_vm shift
                        if to_sect_idx == 0:
                            raise ValueError(
                                f"Payload references Mach-O header (to_sect_idx=0) via kind={kind}; unsupported"
                            )
                    elif kind == 13:
                        # DYLD_CACHE_ADJ_V2_THREADED_POINTER_64: handled by rewrite_payload_chains()
                        pass
                    elif kind == 12:
                        # DYLD_CACHE_ADJ_V2_IMAGE_OFF_32: 32-bit offset from image base
                        seg_off = from_sect_base_in_seg + from_sect_off
                        old_v = struct.unpack_from("<I", from_seg.data, seg_off)[0]
                        struct.pack_into("<I", from_seg.data, seg_off, (old_v + delta_vm) & 0xFFFFFFFF)
                    elif kind == 2:
                        # DYLD_CACHE_ADJ_V2_POINTER_64: non-chained 64-bit pointer
                        seg_off = from_sect_base_in_seg + from_sect_off
                        old_v = struct.unpack_from("<Q", from_seg.data, seg_off)[0]
                        struct.pack_into("<Q", from_seg.data, seg_off, old_v + delta_vm)
                    else:
                        raise ValueError(f"Unhandled LC_SEGMENT_SPLIT_INFO kind={kind} in payload")
    return counts


# =========================================================================
# Symbol Lookup & SYMTAB/DYSYMTAB Helpers
# =========================================================================

def find_symbol_vmaddr(sl: MachOSlice, sym_name: str) -> int:
    if not sl.symtab:
        raise ValueError("Payload missing LC_SYMTAB")
    symoff, nsyms, stroff, strsize = sl.symtab
    syms_raw = sl.slice_bytes(symoff, nsyms * 16)
    strs_raw = sl.slice_bytes(stroff, strsize)

    for i in range(nsyms):
        n_strx, n_type, n_sect, n_desc, n_value = struct.unpack_from("<IBBHQ", syms_raw, i * 16)
        if n_strx >= len(strs_raw):
            continue
        end = strs_raw.index(b"\x00", n_strx)
        name = strs_raw[n_strx:end].decode("utf-8", errors="replace")
        if name == sym_name and (n_type & 0x0E) == 0x0E:  # N_SECT (defined symbol)
            return n_value
    raise ValueError(f"Defined symbol '{sym_name}' not found in payload LC_SYMTAB")


def rename_payload_segment(name: str) -> str:
    mapping = {
        "__TEXT": "__LG_TEXT",
        "__DATA_CONST": "__LG_DATA_CONST",
        "__DATA": "__LG_DATA",
    }
    if name in mapping:
        return mapping[name]
    clean = name.lstrip("_")
    return f"__LG_{clean[:11]}"


# =========================================================================
# Core Single-Slice Merge
# =========================================================================

def merge_slice(host_bytes: bytes, payload_bytes: bytes, entry_symbol: str = "_LGEntryConstructor") -> bytes:
    host = parse_macho_slice(host_bytes)
    payload = parse_macho_slice(payload_bytes)

    if host.cputype != payload.cputype or (host.cpusubtype & 0xFF) != (payload.cpusubtype & 0xFF):
        raise ValueError(
            f"Architecture mismatch: host=({hex(host.cputype)},{hex(host.cpusubtype)}) "
            f"vs payload=({hex(payload.cputype)},{hex(payload.cpusubtype)})"
        )
    if host.filetype != MH_DYLIB:
        raise ValueError(f"Expected host MH_DYLIB (6), got filetype={host.filetype}")
    if host.cryptid != 0:
        raise ValueError(f"Host slice is encrypted (cryptid={host.cryptid})")
    if not host.linkedit_seg:
        raise ValueError("Host slice missing __LINKEDIT segment")
    if not host.chained_fixups or not payload.chained_fixups:
        raise ValueError("Both host and payload must use LC_DYLD_CHAINED_FIXUPS")

    # 1. Verify payload has ZERO Objective-C metadata sections & ZERO constructor sections
    for seg in payload.segments:
        for sect in seg.sections:
            if sect.sectname in FORBIDDEN_PAYLOAD_SECTIONS:
                raise ValueError(
                    f"Payload contains Objective-C metadata section {seg.segname},{sect.sectname}. "
                    f"Compile LicenseGate as pure C (-x c) so libobjc metadata is not split."
                )
            stype = sect.flags & 0xFF
            if stype in (S_MOD_INIT_FUNC_POINTERS, S_INIT_FUNC_OFFSETS):
                raise ValueError(
                    f"Payload contains initializer section {seg.segname},{sect.sectname}; "
                    f"export {entry_symbol} without __attribute__((constructor)) instead."
                )

    entry_orig_vmaddr = find_symbol_vmaddr(payload, entry_symbol)
    payload_text = next((s for s in payload.segments if s.segname == "__TEXT"), None)
    if not payload_text or not (payload_text.vmaddr <= entry_orig_vmaddr < payload_text.vmaddr + payload_text.vmsize):
        raise ValueError(f"Entry symbol {entry_symbol} ({hex(entry_orig_vmaddr)}) is not in payload __TEXT")

    # 2. Strip LicenseGate / RuntimeAuditProbe LC_LOAD_DYLIB from host and map payload dylibs
    kept_host_dylib_paths: List[str] = []
    kept_other_cmds: List[RawLoadCommand] = []
    host_ord_remap: Dict[int, int] = {}
    stripped_ords: set[int] = set()

    cur_old_ord = 0
    for rc in host.other_cmds:
        if rc.cmd in DYLIB_LOAD_CMDS:
            cur_old_ord += 1
            str_off = struct.unpack("<I", rc.data[8:12])[0]
            dpath = rc.data[str_off:].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
            if any(pat in dpath.lower() for pat in STRIP_DYLIB_PATTERNS):
                stripped_ords.add(cur_old_ord)
                print(f"  [merge] Stripped external dylib load command: {dpath} (old ordinal {cur_old_ord})")
                continue
            kept_host_dylib_paths.append(dpath)
            host_ord_remap[cur_old_ord] = len(kept_host_dylib_paths)
            kept_other_cmds.append(rc)
        else:
            kept_other_cmds.append(rc)

    # Map payload dylib ordinals -> host ordinals (append missing Apple system dylibs if needed)
    payload_ord_remap: Dict[int, int] = {}
    extra_dylib_cmds: List[RawLoadCommand] = []
    for p_ord, p_path, p_rc in payload.dylib_cmds:
        if any(pat in p_path.lower() for pat in STRIP_DYLIB_PATTERNS):
            raise ValueError(f"Payload unexpectedly depends on {p_path}")
        if p_path in kept_host_dylib_paths:
            payload_ord_remap[p_ord] = kept_host_dylib_paths.index(p_path) + 1
        else:
            if not (p_path.startswith("/System/Library/") or p_path.startswith("/usr/lib/")):
                raise ValueError(f"Payload depends on non-system dylib: {p_path}")
            kept_host_dylib_paths.append(p_path)
            new_ord = len(kept_host_dylib_paths)
            payload_ord_remap[p_ord] = new_ord
            extra_dylib_cmds.append(p_rc)
            print(f"  [merge] Added missing system dylib from payload: {p_path} (ordinal {new_ord})")

    # 3. Compute 16KB-aligned layout preserving ALL host segments in-place
    host_text = next((s for s in host.segments if s.segname == "__TEXT"), None)
    if not host_text or host_text.vmaddr != 0 or host_text.fileoff != 0:
        raise ValueError("Host __TEXT must start at vmaddr=0, fileoff=0")

    host_vm_end = align_up(max(s.vmaddr + s.vmsize for s in host.segments), PAGE_SIZE)
    host_file_end = align_up(max(s.fileoff + s.filesize for s in host.segments), PAGE_SIZE)
    delta_vm = host_vm_end
    cur_file = host_file_end

    # Verify payload segments are contiguous in VM from 0 so uniform delta_vm holds
    expected_pvm = 0
    for ps in payload.segments:
        if ps.vmaddr != expected_pvm:
            raise ValueError(
                f"Payload segment {ps.segname} vmaddr={hex(ps.vmaddr)} != expected {hex(expected_pvm)}"
            )
        if ps.vmaddr % PAGE_SIZE != 0 or ps.vmsize % PAGE_SIZE != 0 or ps.filesize % PAGE_SIZE != 0:
            raise ValueError(
                f"Payload segment {ps.segname} not 16KB-aligned "
                f"(vm={hex(ps.vmaddr)}+{hex(ps.vmsize)} file={hex(ps.fileoff)}+{hex(ps.filesize)})"
            )
        expected_pvm += ps.vmsize

    # Apply LC_SEGMENT_SPLIT_INFO check/adjust on payload before segment rename
    split_counts = verify_and_apply_split_info(payload, delta_vm)
    if split_counts:
        print(f"  [merge] Verified payload LC_SEGMENT_SPLIT_INFO kinds: {split_counts}")

    # 4. Merge LC_DYLD_CHAINED_FIXUPS
    cf_host = parse_chained_fixups(host.slice_bytes(*host.chained_fixups))
    cf_payload = parse_chained_fixups(payload.slice_bytes(*payload.chained_fixups))

    if cf_host.imports_format != cf_payload.imports_format:
        raise ValueError(
            f"Chained fixup imports_format mismatch: host={cf_host.imports_format} payload={cf_payload.imports_format}"
        )

    # Remap host imports if any non-last dylib had been stripped
    merged_imports: List[ChainedImport] = []
    import_lookup: Dict[Tuple[int, int, str, int], int] = {}
    for imp in cf_host.imports:
        if imp.lib_ordinal in stripped_ords:
            raise ValueError(f"Host still imports symbol '{imp.name}' from stripped dylib ordinal {imp.lib_ordinal}")
        new_lib = host_ord_remap.get(imp.lib_ordinal, imp.lib_ordinal)
        new_imp = ChainedImport(lib_ordinal=new_lib, weak=imp.weak, name=imp.name, addend=imp.addend)
        idx = len(merged_imports)
        merged_imports.append(new_imp)
        import_lookup[(new_lib, imp.weak, imp.name, imp.addend)] = idx

    payload_imp_remap: Dict[int, int] = {}
    reused_count = 0
    added_count = 0
    for old_idx, imp in enumerate(cf_payload.imports):
        if imp.lib_ordinal in payload_ord_remap:
            mapped_lib = payload_ord_remap[imp.lib_ordinal]
        elif imp.lib_ordinal == 0 or imp.lib_ordinal >= 0xFD:
            mapped_lib = imp.lib_ordinal
        else:
            raise ValueError(f"Unmapped payload lib_ordinal={imp.lib_ordinal} for symbol '{imp.name}'")
        key = (mapped_lib, imp.weak, imp.name, imp.addend)
        if key in import_lookup:
            payload_imp_remap[old_idx] = import_lookup[key]
            reused_count += 1
        else:
            new_idx = len(merged_imports)
            merged_imports.append(ChainedImport(lib_ordinal=mapped_lib, weak=imp.weak, name=imp.name, addend=imp.addend))
            import_lookup[key] = new_idx
            payload_imp_remap[old_idx] = new_idx
            added_count += 1

    print(
        f"  [merge] Chained fixups imports: host={len(cf_host.imports)}, "
        f"payload={len(cf_payload.imports)} (reused={reused_count}, added={added_count}), "
        f"merged={len(merged_imports)}"
    )

    # Relocate payload segments & rewrite payload chains
    host_nindirect = host.dysymtab[13] if host.dysymtab else 0
    relocated_payload_segs: List[Segment64] = []
    merged_seg_starts: List[Optional[ChainedStartsInSegment]] = list(cf_host.seg_starts[: len(host.segments)])

    total_rebases = 0
    total_binds = 0
    for s_idx, ps in enumerate(payload.segments):
        orig_seg_vm = ps.vmaddr
        orig_seg_file = ps.fileoff
        new_name = rename_payload_segment(ps.segname)
        new_vm = orig_seg_vm + delta_vm
        new_file = cur_file

        # Pad file data to 16KB if needed
        if len(ps.data) < ps.filesize:
            ps.data.extend(b"\x00" * (ps.filesize - len(ps.data)))
        pad_bytes(ps.data, PAGE_SIZE)
        new_file = 0 if len(ps.data) == 0 else cur_file

        # Patch embedded Mach-O header magic in __LG_TEXT (Dopamine MachOMerger pattern)
        if ps.segname == "__TEXT" and len(ps.data) >= 4:
            struct.pack_into("<I", ps.data, 0, MAGIC_REPLACEMENT)

        # Rewrite chained fixups on this payload segment
        p_starts = cf_payload.seg_starts[s_idx] if s_idx < len(cf_payload.seg_starts) else None
        if p_starts is not None:
            r_cnt, b_cnt = rewrite_payload_chains(ps, p_starts, delta_vm, payload_imp_remap)
            total_rebases += r_cnt
            total_binds += b_cnt
            p_starts = ChainedStartsInSegment(
                size=p_starts.size,
                page_size=p_starts.page_size,
                pointer_format=p_starts.pointer_format,
                segment_offset=new_vm,
                max_valid_pointer=p_starts.max_valid_pointer,
                page_starts=p_starts.page_starts,
                raw_tail=p_starts.raw_tail,
            )
        merged_seg_starts.append(p_starts)

        # Emit compact LC_SEGMENT_64 (nsects=0, 72 bytes per segment) so all merged load
        # commands + future LC_CODE_SIGNATURE fit comfortably before SnapKM's embedded
        # branding/logo data in the Mach-O header padding (0x1800..0x3FFF).
        # iOS dyld & codesign map segments solely via LC_SEGMENT_64 + LC_DYLD_CHAINED_FIXUPS.
        relocated_payload_segs.append(
            Segment64(
                segname=new_name,
                vmaddr=new_vm,
                vmsize=ps.vmsize,
                fileoff=new_file,
                filesize=len(ps.data),
                maxprot=ps.maxprot,
                initprot=ps.initprot,
                flags=ps.flags,
                sections=[],
                data=ps.data,
            )
        )
        cur_file += len(ps.data)

    # Final entry in starts_in_image is for __LINKEDIT (None)
    merged_seg_starts.append(None)
    print(f"  [merge] Rewrote payload chains: rebases={total_rebases}, binds={total_binds}")

    merged_cf = ChainedFixupsData(
        version=0,
        imports_format=cf_host.imports_format,
        symbols_format=cf_host.symbols_format,
        seg_starts=merged_seg_starts,
        imports=merged_imports,
    )
    merged_cf_blob = serialize_chained_fixups(merged_cf)

    # 5. Wire LGEntryConstructor into SnapKM's __TEXT,__init_offsets[0]
    init_sect = next(
        (s for s in host_text.sections if (s.flags & 0xFF) == S_INIT_FUNC_OFFSETS or s.sectname == "__init_offsets"),
        None,
    )
    if not init_sect or init_sect.size < 4:
        raise ValueError("Host __TEXT missing __init_offsets section")
    entry_rva = delta_vm + entry_orig_vmaddr
    if entry_rva >= (1 << 32):
        raise ValueError(f"Entry RVA {hex(entry_rva)} exceeds 32-bit __init_offsets limit")
    init_in_seg = init_sect.offset - host_text.fileoff
    struct.pack_into("<I", host_text.data, init_in_seg, entry_rva)
    print(f"  [merge] Wired __TEXT,__init_offsets[0] -> {hex(entry_rva)} ({entry_symbol})")

    # 5b. Allow any Bundle ID in SnapKM's _SKGuardHostAllowed (so duplicating/changing
    #     Bundle ID in ESign does not call abort(); SnapKM's own CFBundleGetIdentifier
    #     & NSBundle.bundleIdentifier hooks continue reporting com.toyopagroup.picaboo).
    if host.symtab:
        s_off, s_cnt, st_off, st_sz = host.symtab
        s_syms = host.slice_bytes(s_off, s_cnt * 16)
        s_strs = host.slice_bytes(st_off, st_sz)
        guard_vm = None
        for idx in range(s_cnt):
            n_strx, _n_type, _n_sect, _n_desc, n_val = struct.unpack_from("<IBBHQ", s_syms, idx * 16)
            if n_val and n_strx < st_sz:
                end = s_strs.find(b"\x00", n_strx)
                if end != -1 and s_strs[n_strx:end] == b"_SKGuardHostAllowed":
                    guard_vm = n_val
                    break
        if guard_vm is not None:
            fn_in_seg = guard_vm - host_text.vmaddr
            if fn_in_seg < 0x4000 or fn_in_seg + 8 > len(host_text.data):
                raise ValueError(f"_SKGuardHostAllowed RVA {hex(guard_vm)} out of __TEXT bounds")
            # mov w0, #1; ret (valid on both arm64 and arm64e since lr is never spilled)
            struct.pack_into("<II", host_text.data, fn_in_seg, 0x52800020, 0xD65F03C0)
            print(f"  [merge] Patched _SKGuardHostAllowed @ {hex(guard_vm)} -> mov w0, #1; ret (any Bundle ID allowed)")

    # 5c. Seal byte-level SHA-256 integrity digest over immutable RX code & branding
    #     regions: host __TEXT[0x1800:] || __LG_TEXT[0:].
    #     Because ESign only mutates Mach-O header (<0x1800) and __LINKEDIT, every byte
    #     in these regions is 100% bit-exact after re-signing AND in memory at runtime.
    lg_text_seg = next((s for s in relocated_payload_segs if s.segname == "__LG_TEXT"), None)
    lg_data_seg = next((s for s in relocated_payload_segs if s.segname == "__LG_DATA"), None)
    if lg_text_seg is not None and lg_data_seg is not None:
        seal_magic = b"LGSEAL10"
        seal_off = lg_data_seg.data.find(seal_magic)
        if seal_off != -1:
            text_start = 0x1800
            if text_start >= len(host_text.data):
                raise ValueError("Host __TEXT smaller than 0x1800")
            text_len = len(host_text.data) - text_start
            lg_text_rva = lg_text_seg.vmaddr
            lg_text_len = len(lg_text_seg.data)
            digest = hashlib.sha256(
                bytes(host_text.data[text_start:]) + bytes(lg_text_seg.data)
            ).digest()
            xor_mask = os.urandom(32)
            masked = bytes(digest[i] ^ xor_mask[i] for i in range(32))
            seal_blob = (
                seal_magic
                + struct.pack("<IIII", text_start, text_len, lg_text_rva, lg_text_len)
                + xor_mask
                + masked
            )
            if seal_off + len(seal_blob) > len(lg_data_seg.data):
                raise ValueError("LGSEAL10 struct truncated in __LG_DATA")
            lg_data_seg.data[seal_off : seal_off + len(seal_blob)] = seal_blob
            arch_label = "arm64e" if (host.cpusubtype & 0xFF) == 2 else "arm64"
            print(
                f"  [merge] Sealed byte-level SHA-256 ({arch_label}): {digest.hex()} "
                f"(hostText={hex(text_start)}+{hex(text_len)}, lgText={hex(lg_text_rva)}+{hex(lg_text_len)})"
            )

    # 6. Rebuild __LINKEDIT cleanly (ALWAYS the final segment!)
    last_seg = relocated_payload_segs[-1]
    linkedit_vmaddr = align_up(last_seg.vmaddr + last_seg.vmsize, PAGE_SIZE)
    linkedit_fileoff = cur_file  # Already 16KB aligned

    linkedit_buf = bytearray()

    def append_le(blob: bytes, align: int = 8) -> Tuple[int, int]:
        pad_bytes(linkedit_buf, align)
        off = linkedit_fileoff + len(linkedit_buf)
        linkedit_buf.extend(blob)
        return off, len(blob)

    new_cf_off, new_cf_sz = append_le(merged_cf_blob, 8)
    new_exp_off, new_exp_sz = (
        append_le(host.slice_bytes(*host.exports_trie), 8) if host.exports_trie else (0, 0)
    )
    new_fs_off, new_fs_sz = (
        append_le(host.slice_bytes(*host.function_starts), 8) if host.function_starts else (0, 0)
    )
    new_dic_off, new_dic_sz = (
        append_le(host.slice_bytes(*host.data_in_code), 8) if host.data_in_code else (0, 0)
    )
    if host.dylib_code_sign_drs and host.dylib_code_sign_drs[1] > 0:
        new_drs_off, new_drs_sz = append_le(host.slice_bytes(*host.dylib_code_sign_drs), 8)
    else:
        new_drs_off, new_drs_sz = (0, 0)

    # Preserve host SYMTAB & DYSYMTAB verbatim (payload segments have nsects=0, no indirect refs)
    if not host.symtab or not host.dysymtab:
        raise ValueError("Host missing LC_SYMTAB or LC_DYSYMTAB")
    h_symoff, h_nsyms, h_stroff, h_strsize = host.symtab
    h_syms = host.slice_bytes(h_symoff, h_nsyms * 16)
    h_strs = host.slice_bytes(h_stroff, h_strsize)
    h_dysym = list(host.dysymtab)
    h_ind_off, h_nind = h_dysym[12], h_dysym[13]
    h_inds = host.slice_bytes(h_ind_off, h_nind * 4)

    new_sym_off, _ = append_le(h_syms, 8)
    new_ind_off, _ = append_le(h_inds, 4)
    new_str_off, new_str_sz = append_le(h_strs, 8)
    pad_bytes(linkedit_buf, 8)

    h_dysym[12] = new_ind_off

    new_linkedit_seg = Segment64(
        segname="__LINKEDIT",
        vmaddr=linkedit_vmaddr,
        vmsize=align_up(len(linkedit_buf), PAGE_SIZE),
        fileoff=linkedit_fileoff,
        filesize=len(linkedit_buf),
        maxprot=1,
        initprot=1,
        flags=0,
        sections=[],
        data=linkedit_buf,
    )

    # 7. Assemble updated load commands
    all_segs = list(host.segments) + relocated_payload_segs + [new_linkedit_seg]
    lc_buf = bytearray()
    ncmds = 0

    for seg in all_segs:
        lc_buf.extend(seg.pack_load_command())
        ncmds += 1

    for rc in kept_other_cmds:
        if rc.cmd == LC_DYLD_CHAINED_FIXUPS:
            lc_buf.extend(struct.pack("<IIII", LC_DYLD_CHAINED_FIXUPS, 16, new_cf_off, new_cf_sz))
        elif rc.cmd == LC_DYLD_EXPORTS_TRIE:
            lc_buf.extend(struct.pack("<IIII", LC_DYLD_EXPORTS_TRIE, 16, new_exp_off, new_exp_sz))
        elif rc.cmd == LC_FUNCTION_STARTS:
            lc_buf.extend(struct.pack("<IIII", LC_FUNCTION_STARTS, 16, new_fs_off, new_fs_sz))
        elif rc.cmd == LC_DATA_IN_CODE:
            lc_buf.extend(struct.pack("<IIII", LC_DATA_IN_CODE, 16, new_dic_off, new_dic_sz))
        elif rc.cmd == LC_DYLIB_CODE_SIGN_DRS:
            lc_buf.extend(struct.pack("<IIII", LC_DYLIB_CODE_SIGN_DRS, 16, new_drs_off, new_drs_sz))
        elif rc.cmd == LC_SYMTAB:
            lc_buf.extend(struct.pack("<IIIIII", LC_SYMTAB, 24, new_sym_off, h_nsyms, new_str_off, new_str_sz))
        elif rc.cmd == LC_DYSYMTAB:
            lc_buf.extend(struct.pack("<II18I", LC_DYSYMTAB, 80, *h_dysym))
        else:
            lc_buf.extend(rc.data)
        ncmds += 1

    for extra_rc in extra_dylib_cmds:
        lc_buf.extend(extra_rc.data)
        ncmds += 1

    header_end = 32 + len(lc_buf)
    safe_limit = host.header_data_start  # <= host.first_sect_off; protects embedded branding blob
    # Reserve at least 32 bytes for codesign/ESign to append LC_CODE_SIGNATURE (16 bytes)
    if header_end + 32 > safe_limit:
        raise ValueError(
            f"Merged load commands ({hex(header_end)}) + codesig margin exceed safe header limit "
            f"({hex(safe_limit)}; first_sect_off={hex(host.first_sect_off)})"
        )
    print(
        f"  [merge] Header end={hex(header_end)}, preserved embedded data starts at {hex(safe_limit)} "
        f"({safe_limit - header_end} bytes free for LC_CODE_SIGNATURE)"
    )

    new_hdr = struct.pack(
        "<IIIIIIII",
        MH_MAGIC_64,
        host.cputype,
        host.cpusubtype,
        host.filetype,
        ncmds,
        len(lc_buf),
        host.flags,
        host.reserved,
    )
    host_text.data[0:32] = new_hdr
    host_text.data[32:header_end] = lc_buf
    # Zero ONLY the unused gap strictly BEFORE safe_limit — NEVER touch embedded data at [safe_limit, first_sect_off)!
    host_text.data[header_end:safe_limit] = b"\x00" * (safe_limit - header_end)

    # 8. Assemble final binary file
    total_size = new_linkedit_seg.fileoff + new_linkedit_seg.filesize
    out = bytearray(total_size)
    for seg in all_segs:
        if seg.filesize > 0:
            out[seg.fileoff : seg.fileoff + seg.filesize] = seg.data[: seg.filesize]

    # 9. Built-in structural self-verification (including bit-exact preservation of embedded header blob)
    if safe_limit < host.first_sect_off:
        if bytes(out[safe_limit : host.first_sect_off]) != host.raw[safe_limit : host.first_sect_off]:
            raise RuntimeError("Verification failed: embedded header branding/logo blob was modified!")
    verify_merged_slice(bytes(out), entry_rva)
    return bytes(out)


def verify_merged_slice(raw: bytes, expected_init0: int) -> None:
    sl = parse_macho_slice(raw)
    all_segs = list(sl.segments) + ([sl.linkedit_seg] if sl.linkedit_seg else [])
    if not all_segs or all_segs[-1].segname != "__LINKEDIT":
        raise RuntimeError("Verification failed: __LINKEDIT is not the final segment")

    # Verify non-overlapping, monotonically increasing VM & file layout, 16KB aligned
    prev_vm_end = 0
    prev_file_end = 0
    exec_ranges: List[Tuple[int, int]] = []
    for seg in all_segs:
        if seg.vmaddr % PAGE_SIZE != 0 or seg.vmsize % PAGE_SIZE != 0:
            raise RuntimeError(f"Verification failed: {seg.segname} VM not 16KB aligned")
        if seg.fileoff % PAGE_SIZE != 0:
            raise RuntimeError(f"Verification failed: {seg.segname} fileoff not 16KB aligned")
        if seg.vmaddr < prev_vm_end:
            raise RuntimeError(f"Verification failed: {seg.segname} VM overlaps previous segment")
        if seg.filesize > 0 and seg.fileoff < prev_file_end:
            raise RuntimeError(f"Verification failed: {seg.segname} file overlaps previous segment")
        if seg.filesize > seg.vmsize:
            raise RuntimeError(f"Verification failed: {seg.segname} filesize > vmsize")
        if seg.initprot & 1 and seg.initprot & 2 and seg.initprot & 4:
            raise RuntimeError(f"Verification failed: {seg.segname} is RWX")
        if seg.initprot & 4:
            exec_ranges.append((seg.vmaddr, seg.vmaddr + seg.vmsize))
        prev_vm_end = seg.vmaddr + seg.vmsize
        if seg.filesize > 0:
            prev_file_end = seg.fileoff + seg.filesize

    # Verify no external LicenseGate / RuntimeAuditProbe dylib references
    for _ord, dpath, _rc in sl.dylib_cmds:
        if any(pat in dpath.lower() for pat in STRIP_DYLIB_PATTERNS):
            raise RuntimeError(f"Verification failed: external dylib reference remains: {dpath}")

    # Verify __init_offsets[0] points inside an executable segment
    text_seg = sl.segments[0]
    init_sect = next(s for s in text_seg.sections if s.sectname == "__init_offsets")
    init0 = struct.unpack_from("<I", raw, init_sect.offset)[0]
    if init0 != expected_init0:
        raise RuntimeError(f"Verification failed: __init_offsets[0]={hex(init0)} != {hex(expected_init0)}")
    if not any(lo <= init0 < hi for lo, hi in exec_ranges):
        raise RuntimeError(f"Verification failed: __init_offsets[0]={hex(init0)} not in any executable segment")

    # Verify chained fixups parse cleanly and seg_count matches all_segs
    assert sl.chained_fixups is not None
    cf = parse_chained_fixups(sl.slice_bytes(*sl.chained_fixups))
    if len(cf.seg_starts) != len(all_segs):
        raise RuntimeError(
            f"Verification failed: chained fixups seg_count={len(cf.seg_starts)} != segments={len(all_segs)}"
        )
    for idx, seg in enumerate(all_segs):
        ss = cf.seg_starts[idx]
        if ss is not None and ss.segment_offset != seg.vmaddr:
            raise RuntimeError(
                f"Verification failed: chained starts[{idx}].segment_offset={hex(ss.segment_offset)} != {hex(seg.vmaddr)}"
            )


# =========================================================================
# Universal Fat Mach-O & Binary Type Detection
# =========================================================================

def detect_binary_type(path: Path) -> Dict[str, object]:
    data = path.read_bytes()
    if data.startswith(AR_MAGIC):
        return {"kind": "static_ar", "is_static": True, "slices": []}
    if len(data) >= 8:
        magic_be, nfat = struct.unpack(">II", data[:8])
        if magic_be == FAT_MAGIC and 1 <= nfat <= 16:
            slices = []
            all_ar = True
            for i in range(nfat):
                ct, cst, off, sz, al = struct.unpack(">IIIII", data[8 + i * 20 : 8 + (i + 1) * 20])
                sub = data[off : off + sz]
                is_ar = sub.startswith(AR_MAGIC)
                if not is_ar:
                    all_ar = False
                arch = "arm64e" if (cst & 0xFF) == 2 else ("arm64" if ct == 0x0100000C else hex(ct))
                slices.append({"arch": arch, "cputype": ct, "cpusubtype": cst, "offset": off, "size": sz, "align": al, "is_ar": is_ar})
            return {
                "kind": "static_fat_ar" if all_ar else "dynamic_fat_macho",
                "is_static": all_ar,
                "slices": slices,
            }
        magic_le = struct.unpack("<I", data[:4])[0]
        if magic_le == MH_MAGIC_64:
            ct, cst, ft = struct.unpack("<III", data[4:16])
            arch = "arm64e" if (cst & 0xFF) == 2 else "arm64"
            return {
                "kind": "dynamic_thin_macho",
                "is_static": False,
                "filetype": ft,
                "slices": [{"arch": arch, "cputype": ct, "cpusubtype": cst, "offset": 0, "size": len(data), "align": 14}],
            }
    return {"kind": "unknown", "is_static": False, "slices": []}


def pack_fat_macho(slice_entries: List[Tuple[int, int, bytes]]) -> bytes:
    """Pack multiple thin 64-bit Mach-O slices into a 16KB-aligned universal fat binary."""
    align_pow = 14  # 2^14 = 16384 = 16KB
    nfat = len(slice_entries)
    hdr_size = 8 + nfat * 20
    cur_off = align_up(hdr_size, PAGE_SIZE)

    fat_hdr = bytearray(struct.pack(">II", FAT_MAGIC, nfat))
    placed: List[Tuple[int, bytes]] = []
    for ct, cst, sl_bytes in slice_entries:
        fat_hdr.extend(struct.pack(">IIIII", ct, cst, cur_off, len(sl_bytes), align_pow))
        placed.append((cur_off, sl_bytes))
        cur_off = align_up(cur_off + len(sl_bytes), PAGE_SIZE)

    total_len = placed[-1][0] + len(placed[-1][1])
    out = bytearray(total_len)
    out[: len(fat_hdr)] = fat_hdr
    for off, sl_bytes in placed:
        out[off : off + len(sl_bytes)] = sl_bytes
    return bytes(out)


def cmd_detect(path: Path) -> None:
    info = detect_binary_type(path)
    print(json.dumps(info, indent=2))


def cmd_merge_slice(host: Path, payload: Path, out: Path, entry: str) -> None:
    print(f"[MachOMerger] Merging {payload.name} -> {host.name} (entry={entry})")
    merged = merge_slice(host.read_bytes(), payload.read_bytes(), entry_symbol=entry)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(merged)
    os.chmod(out, 0o755)
    print(f"[OK] Wrote merged slice: {out} ({len(merged)} bytes)")


def cmd_merge_universal(
    host_fat: Path,
    payload_arm64: Path,
    payload_arm64e: Optional[Path],
    out_path: Path,
    entry: str,
) -> None:
    info = detect_binary_type(host_fat)
    if info["is_static"]:
        raise RuntimeError("Host binary is a static archive; merge .o via `ar rcs` instead.")

    raw = host_fat.read_bytes()
    payloads: Dict[str, Path] = {"arm64": payload_arm64}
    if payload_arm64e is not None:
        payloads["arm64e"] = payload_arm64e

    if info["kind"] == "dynamic_thin_macho":
        arch = info["slices"][0]["arch"]
        if arch not in payloads:
            raise ValueError(f"Missing payload for thin slice arch={arch}")
        cmd_merge_slice(host_fat, payloads[arch], out_path, entry)
        return

    if info["kind"] != "dynamic_fat_macho":
        raise ValueError(f"Unsupported host binary kind: {info['kind']}")

    merged_slices: List[Tuple[int, int, bytes]] = []
    for sl_meta in info["slices"]:
        arch = sl_meta["arch"]
        if arch not in payloads:
            raise ValueError(f"Missing payload for fat slice arch={arch}")
        print(f"[MachOMerger] Processing universal slice: {arch}")
        host_slice = raw[sl_meta["offset"] : sl_meta["offset"] + sl_meta["size"]]
        merged_bytes = merge_slice(host_slice, payloads[arch].read_bytes(), entry_symbol=entry)
        merged_slices.append((sl_meta["cputype"], sl_meta["cpusubtype"], merged_bytes))

    if len(merged_slices) == 1:
        final_bytes = merged_slices[0][2]
    else:
        final_bytes = pack_fat_macho(merged_slices)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(final_bytes)
    os.chmod(out_path, 0o755)
    print(f"[OK] Wrote merged universal Mach-O: {out_path} ({len(final_bytes)} bytes, {len(merged_slices)} slices)")


def main() -> None:
    p = argparse.ArgumentParser(description="MachOMerger for iOS MH_DYLIB single-binary merging")
    sub = p.add_subparsers(dest="cmd", required=True)

    p_det = sub.add_parser("detect", help="Detect whether binary is static ar archive or dynamic Mach-O")
    p_det.add_argument("binary", type=Path)

    p_sl = sub.add_parser("merge-slice", help="Merge a thin payload dylib into a thin host dylib")
    p_sl.add_argument("host", type=Path)
    p_sl.add_argument("payload", type=Path)
    p_sl.add_argument("output", type=Path)
    p_sl.add_argument("--entry", default="_LGEntryConstructor")

    p_uni = sub.add_parser("merge-universal", help="Merge arm64/arm64e payloads into universal SnapKM")
    p_uni.add_argument("host", type=Path)
    p_uni.add_argument("--arm64", type=Path, required=True)
    p_uni.add_argument("--arm64e", type=Path, default=None)
    p_uni.add_argument("-o", "--output", type=Path, required=True)
    p_uni.add_argument("--entry", default="_LGEntryConstructor")

    args = p.parse_args()
    if args.cmd == "detect":
        cmd_detect(args.binary)
    elif args.cmd == "merge-slice":
        cmd_merge_slice(args.host, args.payload, args.output, args.entry)
    elif args.cmd == "merge-universal":
        cmd_merge_universal(args.host, args.arm64, args.arm64e, args.output, args.entry)


if __name__ == "__main__":
    main()
