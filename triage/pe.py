"""A small, defensive PE (Windows executable) parser written from the format specification.

Every read is bounds-checked, and counts read from the file are capped, because the file
being examined may have been built to crash analysis tools.
"""
from __future__ import annotations

import math
import struct
from collections import Counter
from dataclasses import dataclass, field

MAX_SECTIONS = 96
MAX_IMPORT_DLLS = 512
MAX_IMPORTS_PER_DLL = 4096

SCN_CODE, SCN_EXEC, SCN_READ, SCN_WRITE = 0x20, 0x20000000, 0x40000000, 0x80000000
DLL_ASLR, DLL_DEP, DLL_NO_SEH, DLL_CFG = 0x40, 0x100, 0x400, 0x4000
MACHINES = {0x14C: "x86", 0x8664: "x64", 0xAA64: "ARM64", 0x1C4: "ARMv7"}
SUBSYSTEMS = {1: "native", 2: "Windows GUI", 3: "Windows console", 10: "EFI application"}


class PEError(ValueError):
    pass


def entropy(data: bytes) -> float:
    """Shannon entropy in bits per byte: 0 for constant data, close to 8 for random or compressed data."""
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


@dataclass
class Section:
    name: str
    vaddr: int
    vsize: int
    raw_ptr: int
    raw_size: int
    flags: int
    entropy: float = 0.0

    @property
    def executable(self):
        return bool(self.flags & (SCN_EXEC | SCN_CODE))

    @property
    def writable(self):
        return bool(self.flags & SCN_WRITE)

    def perms(self) -> str:
        return ("R" if self.flags & SCN_READ else "-") + ("W" if self.writable else "-") + ("X" if self.executable else "-")


@dataclass
class PE:
    machine: str
    is64: bool
    timestamp: int
    characteristics: int
    entry_point: int
    image_base: int
    subsystem: str
    dll_flags: int
    sections: list[Section] = field(default_factory=list)
    imports: dict[str, list[str]] = field(default_factory=dict)
    has_signature: bool = False
    has_tls: bool = False
    is_dotnet: bool = False
    overlay_size: int = 0
    warnings: list[str] = field(default_factory=list)

    @property
    def is_dll(self):
        return bool(self.characteristics & 0x2000)

    def entry_section(self) -> Section | None:
        for s in self.sections:
            if s.vaddr <= self.entry_point < s.vaddr + max(s.vsize, s.raw_size):
                return s
        return None


class _Reader:
    def __init__(self, data: bytes):
        self.d = data

    def unpack(self, fmt: str, off: int):
        size = struct.calcsize(fmt)
        if off < 0 or off + size > len(self.d):
            raise PEError(f"read past the end of the file at offset {off:#x}")
        return struct.unpack_from(fmt, self.d, off)

    def cstr(self, off: int, limit: int = 256) -> str:
        if off < 0 or off >= len(self.d):
            raise PEError(f"string offset {off:#x} is outside the file")
        end = self.d.find(b"\0", off, off + limit)
        raw = self.d[off:end if end != -1 else off + limit]
        return raw.decode("ascii", "replace")


def parse(data: bytes) -> PE:
    r = _Reader(data)
    if data[:2] != b"MZ":
        raise PEError("not a Windows executable (no MZ header)")
    (lfanew,) = r.unpack("<I", 0x3C)
    if r.unpack("<4s", lfanew)[0] != b"PE\0\0":
        raise PEError("no PE signature where the DOS header points")
    machine, nsec, ts, _, _, opt_size, chars = r.unpack("<HHIIIHH", lfanew + 4)
    opt = lfanew + 24
    (magic,) = r.unpack("<H", opt)
    if magic not in (0x10B, 0x20B):
        raise PEError(f"unknown optional header magic {magic:#x}")
    is64 = magic == 0x20B
    (entry,) = r.unpack("<I", opt + 16)
    image_base = r.unpack("<Q", opt + 24)[0] if is64 else r.unpack("<I", opt + 28)[0]
    subsystem, dll_flags = r.unpack("<HH", opt + 68)
    ndirs_off = opt + (108 if is64 else 92)
    (ndirs,) = r.unpack("<I", ndirs_off)
    ndirs = min(ndirs, 16)
    dirs = [r.unpack("<II", ndirs_off + 4 + 8 * i) for i in range(ndirs)]
    dirs += [(0, 0)] * (16 - len(dirs))

    pe = PE(MACHINES.get(machine, f"{machine:#x}"), is64, ts, chars, entry, image_base,
            SUBSYSTEMS.get(subsystem, str(subsystem)), dll_flags)
    if nsec > MAX_SECTIONS:
        pe.warnings.append(f"header claims {nsec} sections; only the first {MAX_SECTIONS} were read")
        nsec = MAX_SECTIONS
    sec_off = opt + opt_size
    end_of_raw = 0
    for i in range(nsec):
        name, vsize, va, rsize, rptr = r.unpack("<8sIIII", sec_off + 40 * i)
        (flags,) = r.unpack("<I", sec_off + 40 * i + 36)
        s = Section(name.rstrip(b"\0").decode("ascii", "replace"), va, vsize, rptr, rsize, flags)
        if rptr + rsize > len(data):
            pe.warnings.append(f"section {s.name!r} runs past the end of the file")
        s.entropy = entropy(data[rptr:rptr + rsize])
        end_of_raw = max(end_of_raw, rptr + rsize)
        pe.sections.append(s)

    sig_off, sig_size = dirs[4]   # the certificate table holds a file offset, not an RVA
    pe.has_signature = sig_size > 0
    pe.has_tls = dirs[9][1] > 0
    pe.is_dotnet = dirs[14][1] > 0
    file_end = max(end_of_raw, sig_off + sig_size if sig_size else 0)
    pe.overlay_size = max(0, len(data) - file_end)

    imp_rva, imp_size = dirs[1]
    if imp_rva:
        try:
            pe.imports = _imports(r, pe, imp_rva)
        except PEError as e:
            pe.warnings.append(f"import table damaged: {e}")
    return pe


def rva_to_offset(pe: PE, rva: int) -> int:
    for s in pe.sections:
        if s.vaddr <= rva < s.vaddr + max(s.vsize, s.raw_size):
            return rva - s.vaddr + s.raw_ptr
    raise PEError(f"address {rva:#x} is not inside any section")


def _imports(r: _Reader, pe: PE, rva: int) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    off = rva_to_offset(pe, rva)
    width, ord_flag = (8, 1 << 63) if pe.is64 else (4, 1 << 31)
    fmt = "<Q" if pe.is64 else "<I"
    for n in range(MAX_IMPORT_DLLS):
        oft, _, _, name_rva, ft = r.unpack("<IIIII", off + 20 * n)
        if not (oft or name_rva or ft):
            break
        dll = r.cstr(rva_to_offset(pe, name_rva)).lower()
        thunk = rva_to_offset(pe, oft or ft)
        names = out.setdefault(dll, [])
        for k in range(MAX_IMPORTS_PER_DLL):
            (v,) = r.unpack(fmt, thunk + width * k)
            if v == 0:
                break
            if v & ord_flag:
                names.append(f"ord{v & 0xFFFF}")
            else:
                names.append(r.cstr(rva_to_offset(pe, v & 0x7FFFFFFF) + 2))
    return out


def imphash(pe: PE) -> str:
    """Import hash, as popularised by Mandiant: groups files built from the same source."""
    import hashlib
    parts = []
    for dll, funcs in pe.imports.items():
        base = dll.rsplit(".", 1)[0] if dll.rsplit(".", 1)[-1] in ("dll", "ocx", "sys") else dll
        parts += [f"{base}.{f.lower()}" for f in funcs]
    return hashlib.md5(",".join(parts).encode()).hexdigest() if parts else ""
