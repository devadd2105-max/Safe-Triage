<!-- terminal-header:start -->
<p align="center"><img src="assets/banner.svg" alt="Safe-Triage: A first look at a Windows program, without ever running it" width="100%"></p>

<p align="center"><a href="https://devadd2105-max.github.io/Safe-Triage/"><b>Project page</b></a> · <a href="https://devadd2105-max.github.io/Safe-Triage/#run">Run it</a> · <a href="https://devadd2105-max.github.io/">Portfolio</a> · Built by Balamurugan <b>Devadarshan</b></p>
<!-- terminal-header:end -->

# Safe-Triage

Safe-Triage takes a first look at a Windows program without ever running it. It reads the file's structure, imports and text, runs a set of rules written in its own small YARA-style language, and says which MITRE ATT&CK techniques the program *could* carry out. It is the first step an analyst takes before deciding whether a file needs a sandbox.

Pure Python 3.10+, no dependencies. The PE parser is written from Microsoft's file format specification.

## What it reports

- **Identity:** MD5, SHA-1, SHA-256 and the import hash (imphash), which groups files built from the same source.
- **Structure:** CPU, GUI or console, build time, signature present or not, each section's permissions and entropy, data appended after the last section, TLS callbacks.
- **Text:** ASCII and UTF-16 strings, with URLs, IP addresses, registry keys and file paths pulled out.
- **Built-in checks:** writable and executable sections, very high entropy, packer section names, a start address outside `.text`, missing ASLR or DEP, a build time in the future, damaged headers.
- **Rules:** capabilities mapped to ATT&CK, from `rules/default.rules`:

| Rule | Technique | Fires when |
|---|---|---|
| ProcessInjection | [T1055](https://attack.mitre.org/techniques/T1055/) | 3 of OpenProcess, VirtualAllocEx, WriteProcessMemory, CreateRemoteThread, QueueUserAPC, SetThreadContext, NtUnmapViewOfSection |
| Keylogging | [T1056.001](https://attack.mitre.org/techniques/T1056/001/) | 2 of SetWindowsHookEx, GetAsyncKeyState, GetKeyboardState, GetForegroundWindow |
| DownloadAndRun | [T1105](https://attack.mitre.org/techniques/T1105/) | 2 download or launch functions plus a URL in the file |
| RunKeyPersistence | [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | a registry write function plus the text `CurrentVersion\Run` |
| CommandShell | [T1059.003](https://attack.mitre.org/techniques/T1059/003/) | the text `cmd.exe /c` |
| DebuggerCheck | [T1622](https://attack.mitre.org/techniques/T1622/) | IsDebuggerPresent and similar |
| PackerLayout | [T1027.002](https://attack.mitre.org/techniques/T1027/002/) | entropy above 7.2 with 5 imports or fewer, or UPX markers |

## Try it

```bash
python -m triage samples                    # builds 6 harmless test programs and a text file in samples/
python -m triage scan samples/*             # readable report
python -m triage scan some.exe --json       # for scripts
python -m triage scan some.exe --rules my_rules/
python -m unittest discover -s tests
```

## Writing rules

```
rule ProcessInjection
{
    meta:
        technique = "T1055"
        description = "Can write into another process and start a thread there"
    imports:
        kernel32.dll!VirtualAllocEx       # A and W versions match too; *!Name means any DLL
        kernel32.dll!WriteProcessMemory
    strings:
        $a = "cmd.exe /c" nocase
        $w = "keys.log" wide
        $h = { 4D 5A ?? 00 }
    condition:
        all of imports or ($a and not signed and filesize < 2000000)
}
```

Conditions support `and`, `or`, `not`, brackets, `any`/`all`/`N of imports|strings|them`, `$name`, the flags `signed`, `aslr`, `dep`, `dll`, and comparisons on `filesize`, `sections`, `imports_count`, `max_entropy` and `overlay`. A mistake in a rule is reported with the rule's name instead of crashing.

## How it was tested

- **Parser accuracy:** on 24 different real Windows programs and DLLs found inside open-source tools (Python launchers from pip and setuptools, ripgrep, Maven's jansi, Node helpers), the parser's sections, imports and entry point match the established `pefile` library on **24 of 24**. The import hash matches `pefile` on every test sample.
- **Damaged files:** 6,000 copies of the samples with random bytes overwritten or the end cut off ran through the whole analyser with **no crashes**. Counts read from the file are capped and every read is bounds-checked.
- **Real harmless programs:** of the same 24 files, **20 look ordinary, 4 are worth a closer look and none are called suspicious**.
- **Lookalike samples:** the six built programs trigger exactly the rules they were built for (the downloader sample triggers three, the plain console program none). That only proves the rules work as written, since the samples were made to match them.

## Honest limits

- **One rule alone does not change the verdict.** A matched rule adds 2 points and 2 still reads as "looks ordinary", so the injector and keylogger samples match their rules and are called ordinary. Read the rules listed, not only the verdict.
- **DebuggerCheck is noisy.** It fired on 15 of the 24 real harmless files, because Microsoft's C runtime calls IsDebuggerPresent in almost every program. Rules describe what a program can do, not whether it is bad.
- **Imports can be hidden.** Real malware often loads functions by name at run time, so import rules miss it. The packing checks catch some of that, but not all.
- **No real malware was used.** Testing on real samples belongs in an isolated lab with permission, not on a laptop. The next step would be scoring the rules on a public, labelled dataset such as EMBER's feature files, which contain no runnable code.
- Signatures are only noted as present; Safe-Triage does not check whether a signature is valid.

## Safety

Safe-Triage only reads bytes. It never runs, unpacks or loads the file it examines. The test programs it builds return at once (their entry point is a single `ret` instruction), so they do nothing if someone runs them; only their import lists, strings and section layout look like the behaviour being tested.

## Layout

```
triage/pe.py        PE parser, entropy, imphash
triage/rules.py     rule language: parser and evaluator
triage/analyse.py   strings, indicators, built-in checks, scoring
triage/samples.py   harmless test programs
rules/default.rules the default rules
```
