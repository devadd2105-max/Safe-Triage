"""Command line: python -m triage {scan,samples}"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .analyse import analyse, load_rules, RULES_DIR
from .samples import write_all


def to_text(r: dict) -> str:
    out = [f"{r['file']}  ({r['size']:,} bytes)", f"  verdict : {r['verdict']} (score {r['score']})",
           f"  sha256  : {r['sha256']}"]
    if "note" in r:
        out.append(f"  note    : {r['note']}")
    if "kind" in r and "sections" in r:
        out.append(f"  kind    : {r['kind']}; built {r['built']}; {'signed' if r['signed'] else 'not signed'}")
        if r.get("imphash"):
            out.append(f"  imphash : {r['imphash']}")
        out.append("  sections:")
        for s in r["sections"]:
            out.append(f"    {s['name'] or '(none)':10} {s['perms']}  {s['raw_size']:>9,} bytes  entropy {s['entropy']:.2f}")
        n = sum(len(v) for v in r["imports"].values())
        out.append(f"  imports : {n} functions from {len(r['imports'])} DLLs")
    for m in r.get("matches", []):
        out.append(f"  [rule] {m['rule']} ({m['technique']}): {m['description']}")
        out.append(f"         evidence: {', '.join(m['evidence']) or 'file layout'}")
    for f in r.get("findings", []):
        out.append(f"  [check] {f['finding']}: {f['why']}")
    for k, v in r.get("iocs", {}).items():
        out.append(f"  [{k}] " + ", ".join(v[:5]) + (f" and {len(v) - 5} more" if len(v) > 5 else ""))
    return "\n".join(out)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="triage", description="Static first look at Windows executables. Never runs them.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan")
    s.add_argument("files", nargs="+")
    s.add_argument("--rules", default=str(RULES_DIR), help="folder of .rules files")
    s.add_argument("--json", action="store_true")
    g = sub.add_parser("samples", help="build the harmless test files")
    g.add_argument("--out", default="samples")
    a = ap.parse_args(argv)
    if a.cmd == "samples":
        for p in write_all(a.out):
            print("wrote", p)
        return 0
    rules = load_rules(Path(a.rules))
    reports = [analyse(f, rules) for f in a.files]
    if a.json:
        print(json.dumps(reports, indent=1, default=str))
    else:
        print("\n\n".join(to_text(r) for r in reports))
    return 0


if __name__ == "__main__":
    sys.exit(main())
