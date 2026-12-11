"""A small YARA-style rule language, written from scratch.

    rule Name
    {
        meta:
            technique = "T1055"
            description = "What a match means"
        imports:
            kernel32.dll!VirtualAllocEx        # A/W suffixes match too; *!Name means any DLL
        strings:
            $s = "cmd.exe /c" nocase
            $w = "keys.log" wide
            $h = { 4D 5A ?? 00 }
        condition:
            all of imports or (2 of imports and $s) and not signed
    }

Condition words: and, or, not, ( ), any/all/N of imports|strings|them, $name,
true, false, signed, aslr, dep, dll, and comparisons on filesize, sections,
imports_count, max_entropy and overlay.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field


class RuleError(ValueError):
    pass


@dataclass
class StringPat:
    name: str
    regex: re.Pattern
    shown: str


@dataclass
class Rule:
    name: str
    meta: dict[str, str] = field(default_factory=dict)
    imports: list[tuple[str, str]] = field(default_factory=list)
    strings: list[StringPat] = field(default_factory=list)
    condition: str = ""
    _ast: object = None


# ------------------------------------------------------------------ parsing rule files

_RULE = re.compile(r"rule\s+(\w+)\s*\{(.*?)\n\s*\}", re.S)
_SECTION = re.compile(r"^\s*(meta|imports|strings|condition)\s*:\s*$", re.M)


def _unescape(s: str) -> str:
    return re.sub(r"\\(.)", lambda m: {"n": "\n", "t": "\t"}.get(m.group(1), m.group(1)), s)


def _string_pat(line: str) -> StringPat:
    m = re.match(r'^\$(\w+)\s*=\s*(?:"((?:[^"\\]|\\.)*)"((?:\s+(?:nocase|wide|ascii))*)|\{([0-9A-Fa-f?\s]+)\})\s*$', line)
    if not m:
        raise RuleError(f"cannot read string line: {line!r}")
    name, text, mods, hexs = m.group(1), m.group(2), (m.group(3) or "").split(), m.group(4)
    if hexs is not None:
        toks = hexs.split()
        if not toks or any(not re.fullmatch(r"[0-9A-Fa-f]{2}|\?\?", t) for t in toks):
            raise RuleError(f"bad hex string ${name}")
        body = b"".join(b"." if t == "??" else re.escape(bytes([int(t, 16)])) for t in toks)
        return StringPat(name, re.compile(body, re.S), "{ " + hexs.strip() + " }")
    raw = _unescape(text)
    forms = []
    if "wide" in mods:
        forms.append(raw.encode("utf-16-le"))
    if "ascii" in mods or "wide" not in mods:
        forms.append(raw.encode("latin-1", "replace"))
    flags = re.I if "nocase" in mods else 0
    return StringPat(name, re.compile(b"|".join(re.escape(f) for f in forms), flags), f'"{text}" {" ".join(mods)}'.strip())


def parse_rules(text: str) -> list[Rule]:
    text = re.sub(r"(?m)^\s*#.*$", "", text)
    rules = []
    for m in _RULE.finditer(text):
        rule = Rule(m.group(1))
        parts = _SECTION.split(m.group(2))
        for head, body in zip(parts[1::2], parts[2::2]):
            lines = [l.strip() for l in body.strip().splitlines() if l.strip()]
            if head == "meta":
                for l in lines:
                    k, _, v = l.partition("=")
                    rule.meta[k.strip()] = v.strip().strip('"')
            elif head == "imports":
                for l in lines:
                    dll, _, fn = l.partition("!")
                    if not fn:
                        raise RuleError(f"{rule.name}: import must be dll!Function, got {l!r}")
                    rule.imports.append((dll.lower(), fn.strip()))
            elif head == "strings":
                rule.strings += [_string_pat(l) for l in lines]
            else:
                rule.condition = " ".join(lines)
        if not rule.condition:
            raise RuleError(f"{rule.name}: no condition")
        rule._ast = _Parser(rule.condition, rule).parse()
        rules.append(rule)
    return rules


# ------------------------------------------------------------------ conditions

_TOK = re.compile(r"\s*(?:(\d+(?:\.\d+)?)|(\$\w+)|(==|!=|<=|>=|<|>)|([()])|(\w+))")
NUMERIC = {"filesize", "sections", "imports_count", "max_entropy", "overlay"}
FLAGS = {"signed", "aslr", "dep", "dll", "true", "false"}


class _Parser:
    def __init__(self, text: str, rule: Rule):
        self.toks, pos = [], 0
        while pos < len(text.rstrip()):
            m = _TOK.match(text, pos)
            if not m or m.end() == pos:
                raise RuleError(f"{rule.name}: cannot read condition near {text[pos:pos + 15]!r}")
            self.toks.append(next(g for g in m.groups() if g is not None))
            pos = m.end()
        self.i, self.rule = 0, rule

    def peek(self):
        return self.toks[self.i] if self.i < len(self.toks) else None

    def take(self, want=None):
        t = self.peek()
        if t is None or (want and t != want):
            raise RuleError(f"{self.rule.name}: expected {want or 'more'} in condition, got {t!r}")
        self.i += 1
        return t

    def parse(self):
        node = self.expr()
        if self.peek() is not None:
            raise RuleError(f"{self.rule.name}: unexpected {self.peek()!r} in condition")
        return node

    def expr(self):
        node = self.term()
        while self.peek() == "or":
            self.take()
            node = ("or", node, self.term())
        return node

    def term(self):
        node = self.factor()
        while self.peek() == "and":
            self.take()
            node = ("and", node, self.factor())
        return node

    def factor(self):
        t = self.take()
        if t == "not":
            return ("not", self.factor())
        if t == "(":
            node = self.expr()
            self.take(")")
            return node
        if t.startswith("$"):
            if t[1:] not in {s.name for s in self.rule.strings}:
                raise RuleError(f"{self.rule.name}: condition uses undefined {t}")
            return ("str", t[1:])
        if t in ("any", "all") or t.isdigit():
            self.take("of")
            target = self.take()
            if target not in ("imports", "strings", "them"):
                raise RuleError(f"{self.rule.name}: 'of' must be followed by imports, strings or them")
            return ("of", t, target)
        if t in NUMERIC:
            op, num = self.take(), self.take()
            if op not in ("==", "!=", "<", ">", "<=", ">="):
                raise RuleError(f"{self.rule.name}: {t} needs a comparison")
            return ("cmp", t, op, float(num))
        if t in FLAGS:
            return ("flag", t)
        raise RuleError(f"{self.rule.name}: unknown word {t!r} in condition")


def _import_hit(want: tuple[str, str], have: dict[str, list[str]]) -> bool:
    dll, fn = want[0], want[1].lower()
    for d, funcs in have.items():
        if dll != "*" and d != dll:
            continue
        for f in funcs:
            f = f.lower()
            if f == fn or (f[:-1] == fn and f[-1] in "aw"):
                return True
    return False


def evaluate(rule: Rule, facts: dict, data: bytes) -> tuple[bool, list[str]]:
    """Return (matched, evidence) for one rule against one file."""
    imp = {f"{d}!{f}": _import_hit((d, f), facts.get("imports", {})) for d, f in rule.imports}
    strs = {s.name: bool(s.regex.search(data)) for s in rule.strings}

    def ev(n):
        k = n[0]
        if k == "or":
            return ev(n[1]) or ev(n[2])
        if k == "and":
            return ev(n[1]) and ev(n[2])
        if k == "not":
            return not ev(n[1])
        if k == "str":
            return strs[n[1]]
        if k == "of":
            pool = list(imp.values()) if n[2] == "imports" else list(strs.values()) if n[2] == "strings" else list(imp.values()) + list(strs.values())
            need = len(pool) if n[1] == "all" else 1 if n[1] == "any" else int(n[1])
            return bool(pool) and sum(pool) >= need
        if k == "cmp":
            a, op, b = facts.get(n[1], 0), n[2], n[3]
            return {"==": a == b, "!=": a != b, "<": a < b, ">": a > b, "<=": a <= b, ">=": a >= b}[op]
        if k == "flag":
            return {"true": True, "false": False}.get(n[1], bool(facts.get(n[1], False)))
        raise AssertionError(k)

    hit = ev(rule._ast)
    evidence = [k for k, v in imp.items() if v] + [f"${s.name} = {s.shown}" for s in rule.strings if strs[s.name]]
    return hit, evidence
