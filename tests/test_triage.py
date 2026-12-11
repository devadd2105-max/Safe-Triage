import json
import random
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from triage.analyse import analyse, load_rules
from triage.pe import PEError, entropy, imphash, parse
from triage.rules import RuleError, evaluate, parse_rules
from triage.samples import SAMPLES, build

ROOT = Path(__file__).resolve().parents[1]

try:
    import pefile
except ImportError:          # pefile is only used to cross-check the parser
    pefile = None


class Tmp(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.path = Path(self.dir.name)

    def tearDown(self):
        self.dir.cleanup()

    def write(self, name, data):
        p = self.path / name
        p.write_bytes(data)
        return p


class ParserTests(Tmp):
    def test_reads_built_sample(self):
        pe = parse(build(**SAMPLES["injector_lookalike.exe"]))
        self.assertEqual(pe.machine, "x64")
        self.assertIn("WriteProcessMemory", pe.imports["kernel32.dll"])
        self.assertEqual(pe.entry_section().name, ".text")

    @unittest.skipIf(pefile is None, "pefile not installed")
    def test_agrees_with_pefile(self):
        for name, spec in SAMPLES.items():
            data = build(**spec)
            mine, ref = parse(data), pefile.PE(data=data)
            ref_imp = {e.dll.decode().lower(): [i.name.decode() for i in e.imports] for e in ref.DIRECTORY_ENTRY_IMPORT}
            self.assertEqual(mine.imports, ref_imp, name)
            self.assertEqual([s.name for s in mine.sections], [s.Name.rstrip(b"\0").decode() for s in ref.sections], name)
            self.assertEqual(imphash(mine), ref.get_imphash(), name)

    def test_rejects_non_pe(self):
        with self.assertRaises(PEError):
            parse(b"hello world" * 10)

    def test_survives_damaged_files(self):
        good = build(**SAMPLES["downloader_lookalike.exe"])
        rng = random.Random(1)
        for cut in (2, 0x40, 0x90, 0x150, 0x300, len(good) - 100):
            try:
                parse(good[:cut])
            except PEError:
                pass
        for _ in range(300):          # flip random bytes in the headers
            b = bytearray(good)
            for _ in range(8):
                b[rng.randrange(0, 0x400)] = rng.randrange(256)
            try:
                parse(bytes(b))
            except PEError:
                pass

    def test_caps_section_count(self):
        b = bytearray(build(**SAMPLES["console_hello.exe"]))
        struct.pack_into("<H", b, 0x80 + 6, 0xFFFF)
        try:
            pe = parse(bytes(b))
            self.assertTrue(any("sections" in w for w in pe.warnings))
        except PEError:
            pass

    def test_entropy(self):
        self.assertEqual(entropy(b"\0" * 100), 0)
        self.assertGreater(entropy(random.Random(0).randbytes(4096)), 7.9)


class RuleTests(unittest.TestCase):
    SRC = r'''
    # comment
    rule T
    {
        meta:
            technique = "T0000"
        imports:
            kernel32.dll!CreateFile
            *!Beep
        strings:
            $a = "hello" nocase
            $w = "wide one" wide
            $h = { 4D 5A ?? 00 }
            $u = "http://x"
        condition:
            (all of imports or $a) and not signed and filesize < 100
    }
    '''

    def test_parse_and_match(self):
        (r,) = parse_rules(self.SRC)
        self.assertEqual(r.name, "T")
        facts = {"imports": {"kernel32.dll": ["CreateFileW"], "x.dll": ["Beep"]}, "filesize": 50, "signed": False}
        hit, ev = evaluate(r, facts, b"")
        self.assertTrue(hit)
        self.assertIn("kernel32.dll!CreateFile", ev)

    def test_strings_wide_hex_nocase(self):
        (r,) = parse_rules(self.SRC)
        data = b"HeLLo" + "wide one".encode("utf-16-le") + b"MZ\x90\x00" + b"http://x"
        _, ev = evaluate(r, {"imports": {}, "filesize": 10}, data)
        self.assertEqual(len([e for e in ev if e.startswith("$")]), 4)

    def test_signed_blocks(self):
        (r,) = parse_rules(self.SRC)
        self.assertFalse(evaluate(r, {"imports": {}, "filesize": 1, "signed": True}, b"hello")[0])

    def test_errors(self):
        for bad in ['rule X\n{\n condition:\n  $nope\n}', 'rule X\n{\n condition:\n  2 of nothing\n}',
                    'rule X\n{\n imports:\n  noexclaim\n condition:\n  true\n}', 'rule X\n{\n condition:\n  ( true\n}']:
            with self.assertRaises(RuleError):
                parse_rules(bad)

    def test_default_rules_load(self):
        self.assertGreaterEqual(len(load_rules()), 7)


class AnalyseTests(Tmp):
    EXPECT = {
        "console_hello.exe": set(),
        "injector_lookalike.exe": {"ProcessInjection"},
        "packed_lookalike.exe": {"PackerLayout"},
        "downloader_lookalike.exe": {"DownloadAndRun", "RunKeyPersistence", "CommandShell"},
        "keylogger_lookalike.exe": {"Keylogging"},
        "rwx_no_aslr.exe": {"DebuggerCheck"},
    }

    def test_samples(self):
        for name, want in self.EXPECT.items():
            r = analyse(self.write(name, build(**SAMPLES[name])))
            self.assertEqual({m["rule"] for m in r["matches"]}, want, name)
        hello = analyse(self.write("h.exe", build(**SAMPLES["console_hello.exe"])))
        self.assertEqual(hello["verdict"], "looks ordinary")

    def test_text_file(self):
        r = analyse(self.write("a.txt", b"just text"))
        self.assertEqual(r["kind"], "not a Windows executable")

    def test_cli_json(self):
        p = self.write("k.exe", build(**SAMPLES["keylogger_lookalike.exe"]))
        out = subprocess.run([sys.executable, "-m", "triage", "scan", str(p), "--json"], cwd=ROOT,
                             check=True, capture_output=True, text=True).stdout
        self.assertEqual(json.loads(out)[0]["matches"][0]["technique"], "T1056.001")


if __name__ == "__main__":
    unittest.main()
