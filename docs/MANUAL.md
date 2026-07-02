# pwntemplate — Complete Manual

1. [Overview](#1-overview)
2. [Installation](#2-installation)
3. [The workflow & workdir](#3-the-workflow--workdir)
4. [Command-line reference](#4-command-line-reference)
5. [The analysis report](#5-the-analysis-report)
6. [Technique verification (how each is decided)](#6-technique-verification)
7. [Gadget hunting](#7-gadget-hunting)
8. [one_gadget with constraints](#8-one_gadget-with-constraints)
9. [Format-string fuzzing](#9-format-string-fuzzing)
10. [The generated template & helper library](#10-the-generated-template--helper-library)
11. [libc identification (find_libc_rip)](#11-libc-identification)
12. [AI assistant](#12-ai-assistant)
13. [Self-repair loop](#13-self-repair-loop)
14. [Recipes](#14-recipes)
15. [Troubleshooting](#15-troubleshooting)

---

## 1. Overview

`pwntemplate` automates the reconnaissance and scaffolding of a pwn challenge:

```
pwntemplate ./chall
   → pwn_challenge_chall/           (workdir, binary + libc copied in)
        ├─ deep static analysis      (disasm, decompile, gadgets, seccomp, libc)
        ├─ verified technique report  (only what is actually exploitable)
        ├─ xploit.py                  (template with a rich helper library)
        └─ (optional) xploit_ai.py    (AI-written, self-repaired exploit)
```

Design goals: **no false positives**, **cache everything**, and **make the AI
produce exploits that actually run**.

**Scope:** x86 Linux ELF only. **amd64 (x86-64)** is fully supported (all
techniques); **i386 (32-bit x86)** is supported for everything that applies
(ret2csu is x86-64-only by nature). ARM/AArch64/MIPS/RISC-V are **not**
supported — the gadget conventions and templates are x86-specific.

## 2. Installation

```bash
git clone https://github.com/DarkAngel-0x0/pwntemplate
cd pwntemplate

make install                     # pip install -e .  +  ./scripts/install-deps.sh
# or step by step:
pip install -e .                 # the `pwntemplate` command + Python deps
./scripts/install-deps.sh        # external CLI tools (idempotent; skips existing)
pip install -e ".[ai]"           # optional: the anthropic SDK
```

Python ≥ 3.8. Python deps (auto-installed): `pwntools`, `rich`, `requests`,
`ROPgadget`. `scripts/install-deps.sh` installs the CLI tools below via apt/gem
and re-running it is safe — anything already on `PATH` is left alone (`make deps`
runs just this step).

**External tools** (used if on `PATH`, degraded gracefully if absent):

| tool | purpose |
|------|---------|
| `objdump` | disassembly, CSU/fmtstr analysis |
| `ROPgadget` | gadget mining |
| `one_gadget` | one-shot libc gadgets + constraints |
| `radare2` (`r2`) | pseudo-decompilation |
| `seccomp-tools` | syscall filter dump |
| `checksec` | protections summary |
| `ldd` | libc detection |

## 3. The workflow & workdir

For `chall_win`, a directory `pwn_challenge_chall_win/` is created next to the
binary and populated:

| file | contents |
|------|----------|
| `chall_win` | copy of the binary (exploits run relative to here) |
| `libc.so.6` | copy of the detected libc |
| `disassembly.asm` | `objdump -d -M intel` |
| `decompiled.c` | radare2 pseudo-C of user functions |
| `ropgadget.txt` | full ROPgadget dump |
| `one_gadget.txt` | one_gadget output with constraints |
| `strings.txt`, `symbols.txt`, `readelf.txt`, `checksec.txt` | misc |
| `seccomp.txt` | seccomp-tools dump (if a filter exists) |
| `fmtstr_map.txt` | format-string fuzz map (if applicable) |
| `analysis.json` | machine-readable summary (technique verdicts, gadgets…) |
| `xploit.py` | generated template |
| `xploit_ai.py` | AI exploit (with `--ai`) |
| `AI_ANALYSIS.md` | AI write-up (with `--ai`) |

Re-running reuses `analysis.json` (fast). Use `--refresh` to redo everything.

## 4. Command-line reference

```
pwntemplate <binary> [options]
```

| flag | meaning |
|------|---------|
| `--host H` / `--port P` | remote target baked into the template |
| `-o, --output PATH` | template output path (default `<workdir>/xploit.py`) |
| `--no-dir` | don't create a workdir (write next to the binary) |
| `--decompiler {r2,none}` | decompiler backend (default `r2`) |
| `--no-decompile` | skip the slow decompile pass |
| `--refresh` | ignore cached analysis, redo everything |
| `--ai` | run the AI assistant → `xploit_ai.py` |
| `--api-key KEY` | Anthropic key (or `ANTHROPIC_API_KEY`) |
| `--base-url URL` | custom API relay (or `ANTHROPIC_BASE_URL`) |
| `--model ID` | model id (default `claude-opus-4-8`) |
| `--repair` | run the AI exploit locally, feed failures back, fix until shell (implies `--ai`) |
| `--max-repairs N` | max repair attempts (default 2 — keep low to save tokens) |
| `--no-fuzz` | skip the format-string fuzz even if a vuln is detected |
| `--fuzz-num N` | number of `%N$p` indices to probe (default 40) |
| `--fuzz-prompt TEXT` | text to wait for before each probe (menu binaries) |
| `--fuzz-sequence SEQ` | interaction sequence, e.g. `'1,FUZZ'` (`FUZZ` = probe slot) |

### Local vs. remote — `--host/--port` vs `REMOTE host port`

These act at **two different times** and are complementary, not redundant:

| | when | effect |
|-|------|--------|
| `--host H --port P` | **generation** | bakes a *default* target into the script: `host = args.HOST or "H"`. Runs nothing. |
| `REMOTE [host] [port]` | **run** | actually connects. No `REMOTE` → runs locally. `REMOTE` alone → the baked default. `REMOTE host port` → overrides. |

```bash
pwntemplate ./chall --host 1.2.3.4 --port 1337   # default baked in
python3 xploit.py                                 # local process
python3 xploit.py REMOTE                           # -> 1.2.3.4:1337
python3 xploit.py REMOTE other.host 31337          # -> override this run
```
Skip `--host/--port` and the default is `127.0.0.1:1337`; just override at run
time. (You can also use pwntools' `HOST=... PORT=...` env-style args.)

## 5. The analysis report

A rich report prints five panels: **Protections** (NX/PIE/canary/RELRO/seccomp),
**Useful Strings** (with the containing function), **Key Functions**
(sym/plt/got addresses), **ROP Gadgets**, and the **Exploitation Technique
Checklist**. Every technique row shows ✔/✘ and a reason.

## 6. Technique verification

Each technique is only marked **viable** when *all* prerequisites are present.

| technique | requires |
|-----------|----------|
| **ret2libc** | arg-1 control (`POP_RDI`/CSU) + a path to `system` (in-binary, or leak+libc) + `/bin/sh` |
| **ret2plt** | `puts`/`printf`/`write` in PLT + `POP_RDI` + dynamically linked |
| **ret2csu** | both `__libc_csu_init` popper & caller recovered (x86-64) |
| **SROP** | `syscall` gadget + `pop rax` + a way to stage the frame |
| **one_gadget** | libc present with ≥1 satisfiable gadget (constraints shown) |
| **shellcode** | NX off (notes if PIE needs a leak) |
| **mprotect** | control of rdi/rsi/rdx + (in-binary `mprotect`+`read` **or** `syscall`+`pop rax`) |
| **ORW** | syscall+pops (or `open`+`read`+`write`/`puts` in PLT) |
| **GOT overwrite** | RELRO ≠ Full + a write primitive (WWW gadget or fmtstr) |
| **ret2dlresolve** | dynamic + `.rel(a).plt` + lazy binding + pwntools payload builds + input primitive + arg control |
| **format string** | `printf`/`fprintf` called with a **non-literal** format (register-chain verified) |

This is why you won't see the classic `ret2dlresolve`-on-Full-RELRO or
`printf("%s", buf)` false positives.

## 7. Gadget hunting

Beyond pwntools' fixed searches, `pwntemplate` mines ROPgadget for:

- **multi-pop chains** — `POP_R12_R13_R14_R15`, `POP_R14_R15`, …
- **memory write/read** — `WRITE_R13_R12` (`mov [r13], r12`), `READ_*`
- **arithmetic write-what-where** — `XORW_R15_R14B`, `ADDW_*`, `SUBW/ORW/ANDW_*`
- **`__libc_csu_init` layout** — auto-detected register mapping for `ret2csu`,
  emitted as `CSU_POP` / `CSU_CALL` / `CSU_LAYOUT`.

All are emitted as named constants in the template so you can use them directly.

## 8. one_gadget with constraints

`one_gadget.txt` and the report include each candidate **with its constraints**:

```
0xe1e6f  execve("/bin/sh", r9, r10)
    - [r9]  == NULL || r9  == NULL || r9 is a valid argv
    - [r10] == NULL || r10 == NULL || r10 is a valid envp
```

The AI receives these too, so it picks a gadget whose constraints it can satisfy
instead of blindly trying `libc.address + og`.

## 9. Format-string fuzzing

### Integrated (default, quick)
When a format-string vuln is detected, a **single-input** fuzz runs automatically
and reports the input offset:

```
[fmt] CONFIRMED — your input lands at %6$p   notable leaks: {'STACK ADDRESS': 1}
```
If it can't reach the vuln (menu binaries), it prints a **HINT** and the exact
command to drive it manually.

### Standalone (full control)
`pwntemplate/fuzzer.py` is a complete format-string fuzzer/memory-mapper:

```bash
python3 -m pwntemplate.fuzzer ./chall -n 40
python3 -m pwntemplate.fuzzer ./chall --sequence '1,HEL3,FUZZ'   # menu binaries
python3 -m pwntemplate.fuzzer --blind --host 1.2.3.4 --port 1337 # no local binary
```

It classifies each leak: **INPUT OFFSET**, **STACK CANARY**, **STACK / LIBC / PIE
/ HEAP address**, and decodes ASCII. Drive multi-step programs with `--sequence`
(where `FUZZ` marks the probe slot) or `--prompt`.

To pass sequence/prompt through the main tool: `--fuzz-sequence '1,FUZZ'` /
`--fuzz-prompt 'Enter:'`.

**Full fuzzer manual — every flag, `--sequence`/`--blind`/SSH modes, and how to
turn the output into an exploit: [docs/FUZZER.md](FUZZER.md).**

## 10. The generated template & helper library

`xploit.py` embeds every recovered gadget/symbol as constants plus a helper
library you can call directly:

| helper | what it does |
|--------|--------------|
| `start()` | local / `GDB` / `REMOTE` process handling |
| `find_cycle()` | auto cyclic-offset via core dump |
| `get_leak(src)` | pull hex/raw leaks from output |
| `SROP()` / `SROP32()` | build sigreturn frames |
| `Ret2dlresolve_GETS/READ()` | full ret2dlresolve chains |
| `Ret2Csu()` / `Ret2Csu_leak()` | layout-aware CSU calls & GOT leak |
| `mprotect_rop()` | NX bypass — RWX a region, read shellcode in, jump (static **and** syscall paths auto-detected) |
| `one_gadget()` | list libc one-gadgets at runtime |
| `find_libc_rip()` | identify remote libc from a leak (see §11) |

Example — NX bypass:
```python
chain, shell_addr = mprotect_rop()          # region = elf.bss() & ~0xfff
io.sendline(cyclic(OFFSET) + chain)
io.sendline(asm(shellcraft.amd64.sh()))
```

## 11. libc identification

`find_libc_rip(leak, "puts")` queries libc.rip and returns **a list of every
candidate** with resolved addresses, so you can brute the remote:

```python
for c in find_libc_rip(leak, "puts"):
    io = start()
    payload = b'A'*OFFSET + p64(RET) + p64(POP_RDI) + p64(c['binsh']) + p64(c['system'])
    io.sendline(payload)
    if b'$' in io.clean(1):
        log.success(f"remote libc = {c['id']}"); io.interactive(); break
    io.close()
```

Each candidate: `{'id', 'base', 'system', 'binsh', 'symbols', 'sym'}` where
`c['sym']('read')` gives an absolute address. Pass a second leak to narrow:
`find_libc_rip(puts_leak, "puts", extra_symbols={"printf": printf_leak})`.

## 12. AI assistant

`--ai` feeds the **cached** analysis (decompile + verified techniques + gadgets +
one_gadget constraints + fmtstr offset) to Claude and writes `xploit_ai.py`
(the runnable exploit) and `AI_ANALYSIS.md` (the reasoning).

```bash
export ANTHROPIC_API_KEY=sk-ant-...
pwntemplate ./chall --ai
pwntemplate ./chall --ai --model claude-sonnet-4-6     # cheaper/faster
```

### Not locked to Anthropic — using any model

The assistant talks to the **Anthropic Messages API** (`/v1/messages`). You are
not tied to Anthropic's own servers — anything that *speaks that format* works:

- **Official Anthropic:** just set `--api-key` / `ANTHROPIC_API_KEY`.
- **Any other provider via a gateway:** point `--base-url` at an
  Anthropic-compatible endpoint. [LiteLLM](https://github.com/BerriAI/litellm)
  (and similar proxies) expose `/v1/messages` in front of **OpenAI, Gemini,
  Groq, local Ollama, …** — set `--model` to that gateway's model id.
- **Relay that gates on the official client:** if a `--base-url` is set and the
  `claude` CLI is installed, calls are routed through it automatically.

```bash
# official Anthropic
pwntemplate ./chall --ai --api-key sk-ant-...

# custom relay / self-hosted
export ANTHROPIC_API_KEY="<key>"
export ANTHROPIC_BASE_URL="https://your-relay/"
pwntemplate ./chall --ai

# any model behind a LiteLLM-style gateway
pwntemplate ./chall --ai \
    --base-url http://localhost:4000 \
    --api-key  sk-litellm-... \
    --model    gpt-4o            # or gemini-1.5-pro, ollama/llama3, ...
```

Backends tried in order: **claude CLI** (when a relay is set) → **anthropic SDK**
→ **raw HTTP** (`requests` only). The raw-HTTP path needs no extra SDK.

## 13. Self-repair loop

`--repair` makes the AI exploit actually work:

1. Run `xploit_ai.py` locally (a sentinel flag is dropped so both shell-pop and
   ORW exploits validate).
2. If no shell/flag, send the AI **only** the current script + a trimmed
   transcript + compact facts (never the full analysis again → token-frugal).
3. Apply the fix, re-run. Stop on first success or after `--max-repairs`.

```bash
pwntemplate ./chall --repair                 # 2 attempts (default)
pwntemplate ./chall --repair --max-repairs 3
```

Success/failure is decided by **running** the exploit (zero AI tokens to judge).

## 14. Recipes

```bash
# fast recon, no decompile/fuzz
pwntemplate ./chall --no-decompile --no-fuzz

# remote-ready template
pwntemplate ./chall --host ctf.io --port 9001

# full auto: analyze, draft, and self-repair to a shell
pwntemplate ./chall --repair

# menu-driven format string
pwntemplate ./chall --fuzz-sequence '1,FUZZ'
python3 -m pwntemplate.fuzzer ./chall --sequence '1,name,FUZZ'

# identify a remote libc from a leak (inside your exploit)
for c in find_libc_rip(leak, "puts"): ...
```

## 15. Troubleshooting

- **`find_cycle()` returns -1** — core dumps are off. `ulimit -c unlimited` and
  check `/proc/sys/kernel/core_pattern` (Kali/Ubuntu pipe to apport/systemd).
- **AI relay returns "Please use Claude Code CLI"** — that relay only serves the
  official CLI; install `claude` and it's used automatically.
- **`printf`/`puts` leak never arrives** — the binary may be fully buffered (no
  `setvbuf`). A stdout leak won't flush before it blocks on input → prefer
  `ret2dlresolve`.
- **Decompilation says "unavailable"** — cache was built with `--no-decompile`;
  re-run with `--refresh`.
- **one_gadget/ROPgadget missing** — install them; the tool degrades gracefully
  but you lose those sections.
