"""Puts the parser, string extraction, built-in checks and rules together into one report."""
from __future__ import annotations

import hashlib
import re
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from .pe import PE, PEError, entropy, imphash, parse, DLL_ASLR, DLL_DEP
from .rules import Rule, evaluate, parse_rules

MAX_BYTES = 64 * 1024 * 1024
RULES_DIR = Path(__file__).resolve().parent.parent / "rules"

_ASCII = re.compile(rb"[\x20-\x7e]{5,}")
_WIDE = re.compile(rb"(?:[\x20-\x7e]\x00){5,}")
IOC = {
    "url": re.compile(r"\bhttps?://[^\s\"'<>]{4,200}", re.I),
    "ipv4": re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"),
    "registry": re.compile(r"\b(?:HKEY_\w+|HKLM|HKCU|Software)\\[\w\\ .-]{4,200}", re.I),
    "path": re.compile(r"\b[A-Z]:\\[^\s\"'<>|*?]{3,200}", re.I),
}


def strings(data: bytes, limit: int = 5000) -> list[str]:
    out = [m.group().decode() for m in _ASCII.finditer(data)]
    out += [m.group().decode("utf-16-le") for m in _WIDE.finditer(data)]
    return out[:limit]


def load_rules(folder: Path = RULES_DIR) -> list[Rule]:
    rules = []
    for p in sorted(Path(folder).glob("*.rules")):
        rules += parse_rules(p.read_text())
    return rules


def _checks(pe: PE, data: bytes) -> list[dict]:
    """Built-in structural checks. Each finding has a weight used in the overall score."""
    f = []

    def add(weight, what, why, technique=None):
        f.append({"weight": weight, "finding": what, "why": why, "technique": technique})

    for s in pe.sections:
        if s.executable and s.writable:
            add(2, f"section {s.name or '(no name)'} is writable and executable",
                "code that can rewrite itself is typical of packers and shellcode loaders")
        if s.raw_size >= 1024 and s.entropy > 7.2:
            add(2, f"section {s.name or '(no name)'} has entropy {s.entropy:.2f}",
                "close to 8 means compressed or encrypted contents", "T1027.002")
        if s.name.upper().startswith("UPX"):
            add(1, f"section named {s.name}", "UPX is a common packer", "T1027.002")
    ent = pe.entry_section()
    if ent is None:
        add(3, "entry point is outside every section", "a normal compiler never does this")
    elif ent is not pe.sections[0] and ent.name not in (".text", "CODE"):
        add(1, f"program starts in section {ent.name}", "most programs start in .text; packers often start elsewhere")
    if not pe.imports:
        add(2, "no imports at all", "packed programs often hide their imports until they run")
    elif sum(len(v) for v in pe.imports.values()) <= 3 and any(
            fn.lower().startswith(("loadlibrary", "getprocaddress")) for v in pe.imports.values() for fn in v):
        add(1, "only a few imports, including LoadLibrary/GetProcAddress", "can look up the functions it really uses at run time")
    if not pe.dll_flags & DLL_ASLR:
        add(1, "built without ASLR", "older or hand-made builds; makes exploitation easier but is not malicious by itself")
    if not pe.dll_flags & DLL_DEP:
        add(1, "built without DEP (NX)", "same as above")
    now = datetime.now(timezone.utc).timestamp()
    if pe.timestamp > now + 86400:
        add(1, "build time is in the future", "the time stamp was probably faked")
    if pe.overlay_size > 0:
        add(1, f"{pe.overlay_size:,} bytes appended after the last section",
            "installers do this, and so do droppers that carry a second file")
    if pe.has_tls:
        add(1, "has TLS callbacks", "code that runs before the entry point, sometimes used to dodge debuggers")
    for w in pe.warnings:
        add(2, w, "the headers do not add up, which can be damage or an attempt to break analysis tools")
    return f


def analyse(path: str | Path, rules: list[Rule] | None = None) -> dict:
    path = Path(path)
    size = path.stat().st_size
    if size > MAX_BYTES:
        raise ValueError(f"{path.name} is larger than {MAX_BYTES // 2**20} MB; Safe-Triage reads files whole")
    data = path.read_bytes()
    rules = load_rules() if rules is None else rules
    rep = {
        "file": path.name, "size": size,
        "md5": hashlib.md5(data).hexdigest(), "sha1": hashlib.sha1(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(), "entropy": round(entropy(data), 3),
    }
    found = strings(data)
    text = "\n".join(found)
    rep["iocs"] = {k: sorted(set(r.findall(text)))[:50] for k, r in IOC.items()}
    rep["iocs"] = {k: v for k, v in rep["iocs"].items() if v}
    rep["string_count"] = len(found)

    try:
        pe = parse(data)
    except PEError as e:
        rep.update(kind="not a Windows executable", note=str(e), findings=[], matches=[], score=0,
                   verdict="not a program Safe-Triage can examine")
        return rep

    facts = {"imports": pe.imports, "filesize": size, "sections": len(pe.sections),
             "imports_count": sum(len(v) for v in pe.imports.values()),
             "max_entropy": max((s.entropy for s in pe.sections if s.raw_size >= 1024), default=0.0),
             "overlay": pe.overlay_size, "signed": pe.has_signature,
             "aslr": bool(pe.dll_flags & DLL_ASLR), "dep": bool(pe.dll_flags & DLL_DEP), "dll": pe.is_dll}
    rep["kind"] = f"{'DLL' if pe.is_dll else 'program'}, {pe.machine}, {pe.subsystem}{', .NET' if pe.is_dotnet else ''}"
    rep["built"] = datetime.fromtimestamp(pe.timestamp, timezone.utc).strftime("%Y-%m-%d %H:%M UTC") if pe.timestamp else "not set"
    rep["imphash"] = imphash(pe)
    rep["signed"] = pe.has_signature
    rep["sections"] = [{**asdict(s), "perms": s.perms(), "entropy": round(s.entropy, 2)} for s in pe.sections]
    rep["imports"] = pe.imports
    rep["findings"] = _checks(pe, data)
    rep["matches"] = []
    for r in rules:
        hit, evidence = evaluate(r, facts, data)
        if hit:
            rep["matches"].append({"rule": r.name, "technique": r.meta.get("technique"),
                                   "description": r.meta.get("description", ""), "evidence": evidence})
    score = sum(x["weight"] for x in rep["findings"]) + 2 * len(rep["matches"])
    rep["score"] = score
    rep["verdict"] = ("looks ordinary" if score <= 2 else
                      "worth a closer look" if score <= 5 else "suspicious: examine in a sandbox before trusting it")
    return rep
