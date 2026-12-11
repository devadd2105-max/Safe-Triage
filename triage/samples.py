"""Builds small, harmless Windows executables for testing.

Each file is a valid PE that Windows would load, but its only code is a single `ret`
instruction (0xC3), so it does nothing at all if run. What makes some of them *look*
suspicious is only their import list, strings and section layout, which is exactly
what a static triage tool reads. No real malware is used or needed.
"""
from __future__ import annotations

import random
import struct
from pathlib import Path

FILE_ALIGN, SECT_ALIGN = 0x200, 0x1000
R, W, X, CODE, IDATA = 0x40000000, 0x80000000, 0x20000000, 0x20, 0x40
TIMESTAMP = 1780272000   # 1 Jun 2026 00:00 UTC, fixed so builds are reproducible


def _align(n, a):
    return (n + a - 1) // a * a


def _idata(imports: dict[str, list[str]], base: int) -> bytes:
    dlls = list(imports)
    desc_size = 20 * (len(dlls) + 1)
    thunk_sizes = [8 * (len(imports[d]) + 1) for d in dlls]
    ilt_off = desc_size
    iat_off = ilt_off + sum(thunk_sizes)
    names_off = iat_off + sum(thunk_sizes)
    blob = bytearray()
    hint_rva = {}
    for d in dlls:
        for f in imports[d]:
            if len(blob) % 2:
                blob += b"\0"
            hint_rva[(d, f)] = base + names_off + len(blob)
            blob += struct.pack("<H", 0) + f.encode() + b"\0"
    dll_rva = {}
    for d in dlls:
        dll_rva[d] = base + names_off + len(blob)
        blob += d.encode() + b"\0"
    out = bytearray()
    ilt, iat = bytearray(), bytearray()
    pos_ilt, pos_iat = ilt_off, iat_off
    for d, size in zip(dlls, thunk_sizes):
        out += struct.pack("<IIIII", base + pos_ilt, 0, 0, dll_rva[d], base + pos_iat)
        for f in imports[d]:
            ilt += struct.pack("<Q", hint_rva[(d, f)])
            iat += struct.pack("<Q", hint_rva[(d, f)])
        ilt += b"\0" * 8
        iat += b"\0" * 8
        pos_ilt += size
        pos_iat += size
    out += b"\0" * 20
    return bytes(out + ilt + iat + blob)


def build(imports: dict[str, list[str]], strings: list[str] = (), extra: list[tuple[str, bytes, int]] = (),
          entry_in: str = ".text", dll_flags: int = 0x8160, subsystem: int = 3, wide: list[str] = ()) -> bytes:
    """Return the bytes of a harmless PE32+ file."""
    text = b"\xC3" + b"\xCC" * 15
    data = b"".join(s.encode() + b"\0" for s in strings) + b"".join(s.encode("utf-16-le") + b"\0\0" for s in wide)
    plan = [(".text", text, R | X | CODE)]
    if data:
        plan.append((".data", data, R | W | IDATA))
    plan += list(extra)
    plan.append((".rdata", None, R | IDATA))

    rva = SECT_ALIGN
    layout = []
    idata_len = len(_idata(imports, 0)) if imports else 0
    for name, body, flags in plan:
        size = idata_len if body is None else len(body)
        layout.append([name, body, flags, rva, size])
        rva += _align(max(size, 1), SECT_ALIGN)
    size_of_image = rva
    for row in layout:
        if row[1] is None:
            row[1] = _idata(imports, row[3]) if imports else b""
    imp_rva = next(r[3] for r in layout if r[0] == ".rdata") if imports else 0

    lfanew = 0x80
    headers = _align(lfanew + 4 + 20 + 240 + 40 * len(layout), FILE_ALIGN)
    raw = headers
    sec_table = bytearray()
    bodies = bytearray()
    for name, body, flags, srva, size in layout:
        rsize = _align(len(body), FILE_ALIGN) if body else 0
        sec_table += struct.pack("<8sIIIIIIHHI", name.encode()[:8], max(size, 1), srva, rsize,
                                 raw if rsize else 0, 0, 0, 0, 0, flags)
        bodies += body + b"\0" * (rsize - len(body))
        raw += rsize
    entry = next(r[3] for r in layout if r[0] == entry_in)

    dos = bytearray(lfanew)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, lfanew)
    dos[0x40:0x40 + 39] = b"This program cannot be run in DOS mode."
    coff = struct.pack("<4sHHIIIHH", b"PE\0\0", 0x8664, len(layout), TIMESTAMP, 0, 0, 240, 0x22)
    dirs = [(0, 0)] * 16
    if imports:
        dirs[1] = (imp_rva, idata_len)
    opt = struct.pack("<HBBIIIIIQIIHHHHHHIIIIHHQQQQII", 0x20B, 14, 0, len(text), 0, 0, entry, SECT_ALIGN,
                      0x140000000, SECT_ALIGN, FILE_ALIGN, 6, 0, 0, 0, 6, 0, 0, size_of_image, headers, 0,
                      subsystem, dll_flags, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    opt += b"".join(struct.pack("<II", *d) for d in dirs)
    head = bytes(dos) + coff + opt + bytes(sec_table)
    return head + b"\0" * (headers - len(head)) + bytes(bodies)


def _noise(n: int, seed: int) -> bytes:
    return random.Random(seed).randbytes(n)


K32 = "kernel32.dll"
SAMPLES = {
    "console_hello.exe": dict(
        imports={K32: ["GetStdHandle", "WriteFile", "ExitProcess"]},
        strings=["Hello from a harmless test file"]),
    "injector_lookalike.exe": dict(
        imports={K32: ["OpenProcess", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "CloseHandle"]},
        strings=["notepad.exe"]),
    "packed_lookalike.exe": dict(
        imports={K32: ["LoadLibraryA", "GetProcAddress", "VirtualProtect"]},
        extra=[("UPX0", _noise(0x6000, 1), R | W | X), ("UPX1", _noise(0x4000, 2), R | W | X)],
        entry_in="UPX1"),
    "downloader_lookalike.exe": dict(
        imports={K32: ["ExitProcess"], "urlmon.dll": ["URLDownloadToFileA"], "shell32.dll": ["ShellExecuteA"],
                 "advapi32.dll": ["RegOpenKeyExA", "RegSetValueExA"]},
        strings=["http://update.example.invalid/patch.bin", r"Software\Microsoft\Windows\CurrentVersion\Run",
                 "C:\\Users\\Public\\patch.exe", "cmd.exe /c start patch.exe"]),
    "keylogger_lookalike.exe": dict(
        imports={K32: ["GetModuleHandleW", "CreateFileW", "WriteFile"],
                 "user32.dll": ["SetWindowsHookExW", "GetAsyncKeyState", "GetForegroundWindow", "GetWindowTextW"]},
        wide=["keys.log"]),
    "rwx_no_aslr.exe": dict(
        imports={K32: ["IsDebuggerPresent", "ExitProcess"]},
        extra=[(".boot", b"\x90" * 512, R | W | X)], dll_flags=0),
}


def write_all(folder: str | Path = "samples") -> list[Path]:
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    out = []
    for name, spec in SAMPLES.items():
        p = folder / name
        p.write_bytes(build(**spec))
        out.append(p)
    (folder / "notes.txt").write_text("Plain text, not a program. Safe-Triage should say so.\n")
    return out
