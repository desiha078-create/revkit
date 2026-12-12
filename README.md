# revkit

![revkit](docs/preview.png)

**A reverse-engineering toolkit built for AI agents, not for humans.**

One file. Zero dependencies. Every command returns the same JSON envelope.

Most RE tooling is designed to be read by a person: ANSI colors, tables, wrapped
paragraphs. An agent that consumes that output has to re-invent the parser every
time. revkit does the boring part once, and adds the part that actually matters
for an agent: **it tells you what it did not see.**

```json
{
  "schema": "revkit/1",
  "tool": "revkit triage",
  "artifact": { "path": "...", "size": 360448, "sha256": "...", "kind": "pe" },
  "summary": { "machine": "0x8664", "pe32plus": true, "entry_rva": "0x19c0" },
  "observations": [ { "kind": "pe.import", "value": { "dll": "GDI32.dll", "functions": ["SetMapMode"] } } ],
  "coverage": { "overall": "partial", "missing": ["resources", "digital_signature"] },
  "limitations": [],
  "next_probes": ["revkit strings FILE --max 500", "revkit pe FILE"]
}
```

---

## Why this exists

Wiring `ghidra` / `rizin` / `frida` together is not the hard part. Three other
things are:

| Problem | What revkit does |
|---|---|
| Native output is human-shaped | every command emits one stable schema (`revkit/1`) |
| Tools claim success when they failed | `coverage.overall` is `complete` / `partial` / `unknown`, and `coverage.missing` lists exactly what was skipped |
| One import table can blow up a context window | summary-first output with hard limits, paging via flags |

So the contract is simple: **an agent should be able to run one command and know
what to do next.** That is what `next_probes` is for.

Longer version, with a real bug from this project as the example:
[docs/WHY.md](docs/WHY.md) — *Why every binary parser should tell you what it
failed to parse*.

---

## Install

There is nothing to install.

```bash
git clone https://github.com/desiha078-create/revkit.git
cd revkit
python revkit.py detect
```

Requires Python 3.8+. No `pip install`, no virtualenv, no native toolchain.

---

## Commands

```bash
python revkit.py detect                     # which RE tools exist on this machine
python revkit.py hash     FILE              # sha256 + size + format sniff
python revkit.py triage   FILE              # one-shot profile: format/arch/entry/sections
python revkit.py strings  FILE --max 200    # printable strings with file offsets
python revkit.py pe       FILE              # PE headers, sections, import table
python revkit.py elf      FILE              # ELF headers, sections, symbols
python revkit.py disasm   FILE --count 40   # via rizin/r2/objdump; says "not attempted" if none
```

## What real output looks like

`--md` renders the same envelope as a report you can paste into an issue or a
notes file:

```
$ python revkit.py --md triage app.asar

## revkit triage

| field | value |
| --- | --- |
| file | `app.asar` |
| kind | `asar` |
| size | 340 bytes |
| sha256 | `17d0a868a6ea8c4d...` |
| coverage | **partial** |
| missing | `file_payloads` |

### summary

| key | value |
| --- | --- |
| header_bytes | `307` |
| data_start | `0x143` |
| files | `2` |
| declared_bytes | `17` |
| files_with_integrity | `1` |
| unpacked_entries | `1` |
```

Note the `coverage` and `missing` rows: the report states what was **not** read
before you act on it.

### Backend matrix (M2)

Disassembly is delegated, never faked:

| backend on PATH | behaviour |
|---|---|
| `rizin` or `r2` | `pd N @ entry0` (or `@ 0xADDR`), parsed from rz-asm text |
| `objdump` | `-d --start-address/--stop-address`, parsed from the GNU listing |
| none | `coverage.overall = "unknown"`, `missing = ["disassembly"]`, limitation reads *"disassembly was not attempted"*, `next_probes` tells you what to install |

Passing `--backend ghidra_cli` when it is not installed also returns `unknown` —
an explicit request never silently degrades to a different tool.

`revkit detect` is the way to learn which row of that table you are in.

### Real output (Windows `notepad.exe`, this machine)

```
revkit triage C:\Windows\System32\notepad.exe
  kind=pe  machine=0x8664  pe32plus=true  image_base=0x140000000
  entry_rva=0x19c0  sections=8
  section_names=[.text, fothk, .rdata, .data, .pdata, .didat, .rsrc, .reloc]
  imports: 48 DLLs
    GDI32.dll      25 functions  [SetMapMode, SetViewportExtEx, ...]
    USER32.dll     64 functions  [PostQuitMessage, BeginPaint, ...]
    api-ms-win-crt-string-l1-1-0.dll  3 functions
  coverage=partial  missing=[resources, digital_signature, relocations]
```

```
revkit detect   →  tools 2 / 23   available: [python, node]
```

That second line is the point: on a clean machine there is no `rizin`, no
`ghidra`, no `frida`. revkit still produces a usable baseline, and says so.

---

## Use it as an MCP server

`revkit_mcp.py` speaks MCP over stdio (newline-delimited JSON-RPC 2.0), so any
MCP-capable host can mount revkit as tools. Add to your client config
(Claude Desktop / Cursor / any MCP host):

```
{ "mcpServers": { "revkit": { "command": "python", "args": ["C:/path/to/revkit/revkit_mcp.py"] } } }
```

Seven tools are exposed: `revkit_detect`, `revkit_hash`, `revkit_triage`,
`revkit_strings`, `revkit_pe`, `revkit_elf`, `revkit_disasm`. Every `inputSchema`
mirrors the CLI, and every result keeps `coverage.missing` — so an agent can see
which parts of the artifact are still unknown, and call the next tool with a reason.

Smoke test drives the server exactly like a client:

```bash
python tests/smoke_mcp.py
# initialize ok / tools/list ok: 6 tools / revkit_hash ok
# revkit_triage ok: 48 DLLs, coverage=partial / error path ok: isError=True
# ALL MCP SMOKE TESTS PASSED
```

Errors are returned as `isError: true` with the message in `content[0].text` —
never swallowed, never silently empty.

---

## Output contract (`revkit/1`)

| field | meaning |
|---|---|
| `schema` | always `revkit/1`; fields are additive, never renamed |
| `artifact` | path, size, sha256, detected kind |
| `summary` | the few values an agent needs first |
| `observations[]` | each has `kind`, optional `at` (file offset / VA), `value` |
| `coverage.overall` | `complete` \| `partial` \| `unknown` — never optimism |
| `coverage.missing` | machine-readable list of what was not parsed |
| `limitations[]` | human-readable reasons (truncation, unsupported format, ...) |
| `next_probes[]` | concrete commands to run next |

---

## Coverage today (be honest about it)

| area | state |
|---|---|
| format sniffing (PE / ELF / Mach-O / ZIP / APK / ASAR / WASM) | done |
| PE headers, sections, **import table** | done |
| ELF headers, sections, **symbol table**, **DT_NEEDED**, **notes + build-id**, **relocations** | done — `missing` is empty |
| PE resource tree: type names + leaf count | done (payloads not decoded) |
| PE certificate table presence | done (PKCS#7 blob not validated) |
| PE base relocations: block count + type distribution | done |
| PE exports name table | not yet |
| disassembly via rizin / r2 / objdump | done — or explicitly reported as not attempted |
| APK: entries, dex files **with class/method/string counts**, ABIs, v1 signature presence, **binary AXML manifest (package / version / min-max SDK / permissions)**, **v2/v3 signing block** | done |
| ASAR (Electron): nested Pickle header, file tree, sizes, **integrity block presence** | done |
| Mach-O: header, cputype/filetype, LC_SEGMENT_64 names, **dylib dependencies**, **symbols**, **code-signature entitlements** | done — `missing` is empty |
| WASM: version, section list, custom-section names, **function type signatures**, **import module/field/kind**, **export names**, truncation detection | done |

Anything in the "not yet" column appears in every response that touches it. If a
field is missing, that is a bug — please open an issue.

---

## Roadmap

- **M1** (done) — PE import table, ELF symbol table
- **M2** — optional backend matrix: use `objdump` / `rizin` / `ghidra headless`
  when present, degrade explicitly when absent
- **M2** (done) — backend matrix: rizin/r2/objdump when present, an explicit
  "not attempted" when absent (`tests/smoke_backend.py` proves both branches)
- **M3** (done) — MCP server over stdio (`revkit_mcp.py`): six tools, `isError`
  on failure, smoke test in `tests/smoke_mcp.py`
- **M4** (done) — `revkit/1` frozen; changes after this are additive only
- **M5** (done) — structural parsing for APK / ASAR / Mach-O, with synthetic
  fixtures (`tests/make_samples.py`) whose expected numbers are asserted in
  `tests/smoke_formats.py`
- **M6** (done) — WASM section inventory, including a truncated-module fixture
  that must be reported as `truncated: true` rather than parsed silently
- **M7** (done) — closing gaps instead of adding formats: PE resource tree
  (type names + leaf count), PE certificate table presence, WASM export names.
  `coverage.missing` for a PE shrank from 3 items to 2, and WASM from 4 to 3.
- **M8** (done) — Mach-O dylib dependencies (`LC_LOAD_DYLIB` and friends) and ELF
  `DT_NEEDED`. This also fixed a real bug: section headers live at end-of-file, so
  parsing them out of the 4 KiB sniff buffer silently reported them as stripped.
- **M9** (done) — Mach-O `LC_SYMTAB` symbol names and ELF `SHT_NOTE` entries with
  the GNU build-id surfaced as a first-class field. ELF `coverage.missing` is now
  down to a single item: relocations.
- **M10** (done) — relocation **type distributions** for PE (`IMAGE_BASE_RELOCATION`)
  and ELF (`SHT_RELA`/`SHT_REL`, x86_64 + aarch64 tables). Deliberately a histogram,
  not a per-fixup dump: the useful question is "is this PIE, and what relocation
  shapes does it use", not the address of fixup #4,812.
  **ELF now reports `coverage.missing: []`** — a fully parsed format.
- **M11** (done) — APK binary AXML: the manifest is decoded (string pool + start
  elements + typed attributes), yielding package name, versionName/versionCode,
  minSdk/targetSdk and the permission list. A malformed manifest is reported as
  `manifest_attributes` still missing rather than as an empty success.
- **M12** (done) — WASM import entries (module / field / kind, with per-kind
  descriptor skipping) and APK Signing Block detection (v2/v3 pair ids). The
  absence of a signing block is itself a finding: such an APK cannot install on
  API 30+.
- **M13** (done) — Mach-O `LC_CODE_SIGNATURE`: walks the CS_SuperBlob index for
  `CS_ENTITLEMENTS` and reports the plist keys. Unsigned images report
  `entitlements_present: false` with a reason, not silence.
  **Mach-O now also reports `coverage.missing: []`.**
  Two of six formats (ELF, Mach-O) are fully parsed.
- **M14** (done) — WASM type signatures (`(params)->(results)` with value-type
  names) and ASAR integrity-block presence. ASAR notes when a header carries no
  integrity data at all: such an archive is not tamper-checked, which is a
  security-relevant fact rather than a parsing gap.
- **M15** (done) — APK dex header counts (classes / methods / strings per dex, no
  decompilation), WASM code-body count and bytes, ASAR unpacked-entry count.
  **WASM and APK now also reach `coverage.missing: []`** on well-formed input.
  Four of six formats are fully parsed; PE and ASAR each keep one declared gap
  that is content decoding rather than structure.
- **M16** (done) — usability pass: `--md` renders any envelope as a pasteable
  report, MCP `tools/list` now publishes an `outputSchema` describing the
  envelope (including the `coverage.overall` enum), and this README carries a
  real rendered example instead of invented numbers.

---

## Design rules

1. **Schema stability** — `revkit/1` fields are only ever added.
2. **Declared ignorance** — an unparsed area is listed, not ignored.
3. **Reproducibility** — every observation carries a location someone else can check.

---

## 中文说明

revkit 是给 AI Agent 用的逆向取证工具箱：单文件、纯标准库、零依赖。
它不追求"接入最多工具"，只追求三件事——输出结构固定、**缺什么必须自己说出来**、每次告诉调用方下一步该跑什么。

```bash
python revkit.py triage 目标文件
```

任何一项没解析（例如 PE 资源、数字签名），都会出现在 `coverage.missing` 里，
不会假装成功。

---

## License

MIT — **commercial use is permitted**, including closed-source integration and
resale, provided the copyright notice is retained.

No warranty. Analysis results are advisory: revkit reports what it managed to
parse, and every response declares what it did not parse. Treat it as a starting
point for investigation, not as a compliance or security certification.

If you ship a bundled disassembler backend (rizin / objdump / ghidra) together
with revkit, that component keeps its own license. revkit itself only invokes
whatever is already installed on the machine.
