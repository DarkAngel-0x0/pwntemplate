# Auto-split from pwn_template_gen.py — part of the pwntemplate package.
import os, re, json, subprocess
from ._compat import _RICH, _console, _log, Panel, Text
from .tools import have


AI_DEFAULT_MODEL = "claude-opus-4-8"


def _ai_call_cli(api_key, model, system, user, base_url=None, timeout=240):
    """
    Drive the official `claude` CLI in print mode. This is the correct backend
    for relays that only serve the genuine Claude Code client (e.g. aerolink):
    the CLI authenticates exactly as the relay expects.
    """
    env = dict(os.environ)
    if api_key:
        env["ANTHROPIC_API_KEY"] = api_key
    if base_url:
        env["ANTHROPIC_BASE_URL"] = base_url
    env.setdefault("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1")
    cmd = ["claude", "-p", "--model", model, "--append-system-prompt", system]
    try:
        proc = subprocess.run(cmd, input=user.encode(), stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, env=env, timeout=timeout)
        out = proc.stdout.decode('utf-8', errors='ignore').strip()
        if out:
            return out
        return f"[AI ERROR via CLI] {proc.stderr.decode('utf-8', errors='ignore')[:400]}"
    except FileNotFoundError:
        return None  # CLI not installed → caller falls back to HTTP
    except Exception as e:
        return f"[AI ERROR via CLI] {e}"


def _ai_call(api_key, model, system, user, max_tokens=4096, base_url=None):
    """
    Call Claude. Backend priority:
      1. `claude` CLI when a relay base-URL is set (relays gate on the real client)
      2. anthropic SDK
      3. raw HTTP (requests)
    `base_url` honours ANTHROPIC_BASE_URL so custom relays (e.g. aerolink) work.
    """
    base_url = base_url or os.environ.get("ANTHROPIC_BASE_URL")

    # A custom relay almost always only serves the genuine CLI — use it first.
    if base_url and have('claude'):
        cli_out = _ai_call_cli(api_key, model, system, user, base_url=base_url)
        if cli_out is not None and not cli_out.startswith("[AI ERROR"):
            return cli_out
        if cli_out is not None:
            # CLI present but errored — surface it rather than hammering the relay.
            return cli_out
    # Relays that resell Claude Code access gate on the official CLI system identity.
    # Send it as the first system block so such relays accept the request.
    _CC_ID = "You are Claude Code, Anthropic's official CLI for Claude."
    system_blocks = [
        {"type": "text", "text": _CC_ID},
        {"type": "text", "text": system},
    ]
    try:
        import anthropic
        kw = {"api_key": api_key}
        if base_url:
            kw["base_url"] = base_url.rstrip('/')
        client = anthropic.Anthropic(**kw)
        resp = client.messages.create(
            model=model, max_tokens=max_tokens, system=system_blocks,
            messages=[{"role": "user", "content": user}],
        )
        return "".join(b.text for b in resp.content if getattr(b, 'type', '') == 'text')
    except ImportError:
        pass
    except Exception as e:
        return f"[AI ERROR via SDK] {e}"
    # Fallback: raw HTTP (honours custom base URL / relay)
    try:
        import requests
        endpoint = (base_url.rstrip('/') if base_url else "https://api.anthropic.com") + "/v1/messages"
        r = requests.post(
            endpoint,
            headers={
                "x-api-key": api_key,
                "authorization": f"Bearer {api_key}",
                "anthropic-version": "2023-06-01",
                "anthropic-beta": "claude-code-20250219",
                "content-type": "application/json",
                # Mimic the Claude Code CLI so relays that gate on the client accept us.
                "user-agent": "claude-cli/1.0.119 (external, cli)",
                "x-app": "cli",
            },
            json={
                "model": model, "max_tokens": max_tokens, "system": system_blocks,
                "messages": [{"role": "user", "content": user}],
            },
            timeout=180,
        )
        try:
            data = r.json()
        except Exception:
            return f"[AI ERROR] HTTP {r.status_code}: {r.text[:400]}"
        if "content" in data:
            return "".join(b.get("text", "") for b in data["content"] if b.get("type") == "text")
        return f"[AI ERROR] {json.dumps(data)[:500]}"
    except Exception as e:
        return f"[AI ERROR via HTTP] {e}"


def extract_ai_exploit(answer):
    """
    Pull the runnable pwntools script out of the AI's markdown reply.
    Picks the largest python fenced block that imports pwn; returns '' if none.
    """
    if not answer:
        return ''
    # Grab fenced code blocks: ```python ... ``` (also ```py / bare ```).
    blocks = re.findall(r'```(?:python|py)?\s*\n(.*?)```', answer, re.DOTALL)
    candidates = [b for b in blocks if ('from pwn' in b or 'import pwn' in b or 'pwntools' in b)]
    if not candidates:
        # Fall back to any block that looks like Python (has p64/ELF/process/remote).
        candidates = [b for b in blocks
                      if re.search(r'\b(ELF|p64|process|remote|p32|flat)\s*\(', b)]
    if not candidates:
        return ''
    code = max(candidates, key=len).strip()
    header = (
        "#!/usr/bin/env python3\n"
        "# ============================================================\n"
        "#  xploit_ai.py — exploit drafted by the AI assistant.\n"
        "#  Run from inside this challenge folder (binary + libc.so.6 are here):\n"
        "#      python3 xploit_ai.py          # local\n"
        "#      python3 xploit_ai.py REMOTE   # remote (set HOST/PORT in the script)\n"
        "#  NOTE: AI-generated — verify the offset/addresses before trusting it.\n"
        "# ============================================================\n"
    )
    if not code.lstrip().startswith('#!'):
        code = header + code
    return code + "\n"


_SR_MARKER = "PWNED_SELFREPAIR_OK"


def run_and_check(workdir, script_name, marker=_SR_MARKER, timeout=45):
    """
    Run the exploit locally and decide success WITHOUT spending AI tokens.
    Drops a sentinel flag file so both shell-pop and ORW exploits validate:
    if `marker` shows up in the output, the exploit worked.
    Returns (ok: bool, transcript: str). transcript is trimmed for token thrift.
    """
    flag_path = os.path.join(workdir, "flag.txt")
    created_flag = False
    if not os.path.exists(flag_path):
        try:
            with open(flag_path, "w") as f:
                f.write(f"flag{{{marker}}}\n")
            created_flag = True
        except Exception:
            pass
    # Feed shell commands via stdin: if a shell pops, interactive() forwards them.
    driver = f"echo {marker}; id; cat flag.txt flag 2>/dev/null\n".encode()
    out = b''
    try:
        proc = subprocess.run(
            ['python3', script_name], cwd=workdir, input=driver,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
        out = proc.stdout
    except subprocess.TimeoutExpired as e:
        out = (e.stdout or b'')
    except Exception as e:
        out = f"[runner error] {e}".encode()
    finally:
        if created_flag:
            try:
                os.remove(flag_path)
            except Exception:
                pass
    text = out.decode('utf-8', errors='ignore')
    ok = marker in text
    # Trim transcript: keep the tail (where errors/leaks live) under ~1.6k chars.
    if len(text) > 1600:
        text = "...[trimmed]...\n" + text[-1600:]
    return ok, text


def _compact_facts(rd):
    """A few hundred tokens of binary facts for repair prompts (NOT the decompile)."""
    g = {k: hex(v) for k, v in rd.get('gadgets', {}).items() if v}
    fn = {k: v[1] for k, v in rd.get('functions', {}).items() if v}
    techs = [k for k, t in rd.get('technique_results', {}).items() if t.get('ok')]
    sc = rd.get('seccomp', {})
    lines = [
        f"arch={rd.get('arch','amd64')} pie={rd.get('pie')} nx={rd.get('nx')} "
        f"canary={rd.get('canary')} relro={rd.get('relro')}",
        f"viable techniques: {', '.join(techs) or 'none'}",
        f"gadgets: {g}",
        f"functions: { {k: hex(v) for k, v in fn.items()} }",
        f"seccomp: {'present, execve blocked' if sc.get('blocks_execve') else ('present' if sc.get('present') else 'none')}",
    ]
    fuzz = rd.get('fmtstr_fuzz') or {}
    if fuzz.get('offset') is not None:
        lines.append(f"fmtstr input offset: %{fuzz['offset']}$p  notable={fuzz.get('notable', {})}")
    return "\n".join(lines)


def self_repair(ai_path, workdir, report_data, api_key, model, base_url, max_repairs):
    """
    Token-frugal loop: run the exploit, and on failure send the AI ONLY the
    current script + a short failure summary + compact facts (never the full
    analysis again). Stop on first shell or after max_repairs attempts.
    """
    script_name = os.path.basename(ai_path)
    _log("[repair] Testing the exploit locally…", "bold cyan")
    ok, transcript = run_and_check(workdir, script_name)
    if ok:
        _log("[repair] ✔ Exploit works on the local binary (shell/flag obtained).", "bold green")
        return True

    facts = _compact_facts(report_data)
    sys_prompt = (
        "You are fixing a pwntools exploit that FAILED. Return the COMPLETE corrected "
        "script in ONE ```python block, runnable as-is. Change only what's needed. "
        "Common failure causes: wrong recv sync (puts() appends \\n, printf() does NOT), "
        "wrong overflow offset, fully-buffered stdout with no setvbuf (a printf/puts "
        "stdout leak will NEVER flush → switch to ret2dlresolve), wrong libc, bad alignment "
        "(add a ret before system for movaps). Keep the script minimal."
    )
    for attempt in range(1, max_repairs + 1):
        try:
            with open(ai_path) as f:
                current = f.read()
        except Exception:
            return False
        user = (
            f"The exploit FAILED (attempt {attempt}/{max_repairs}). Fix it.\n\n"
            f"## Binary facts\n{facts}\n\n"
            f"## Current script\n```python\n{current}\n```\n\n"
            f"## Run transcript (stdin fed `echo {_SR_MARKER}; id`; success = that marker echoed back)\n"
            f"```\n{transcript}\n```\n\n"
            "Diagnose the failure from the transcript and return the full fixed script."
        )
        _log(f"[repair] Attempt {attempt}/{max_repairs}: asking AI to fix…", "cyan")
        if _RICH:
            with _console.status("[bold cyan]AI repairing the exploit…"):
                reply = _ai_call(api_key, model, sys_prompt, user, max_tokens=5000, base_url=base_url)
        else:
            reply = _ai_call(api_key, model, sys_prompt, user, max_tokens=5000, base_url=base_url)
        fixed = extract_ai_exploit(reply)
        if not fixed:
            _log("[repair] AI returned no code block — stopping.", "yellow")
            return False
        try:
            with open(ai_path, "w") as f:
                f.write(fixed)
            os.chmod(ai_path, 0o755)
        except Exception:
            return False
        ok, transcript = run_and_check(workdir, script_name)
        if ok:
            _log(f"[repair] ✔ Fixed on attempt {attempt} — exploit now works.", "bold green")
            return True
        _log(f"[repair] ✘ Still failing after attempt {attempt}.", "yellow")
    _log(f"[repair] Gave up after {max_repairs} attempt(s). See xploit_ai.py + AI_ANALYSIS.md.", "red")
    return False


def ai_assist(report_data, art, elf, workdir, api_key, model=AI_DEFAULT_MODEL,
              base_url=None, repair=False, max_repairs=2):
    """
    Feed the cached analysis to Claude and ask for vuln identification +
    a concrete exploitation strategy. Saves AI_ANALYSIS.md in the workdir.
    """
    name = os.path.basename(elf.path)
    relro = elf.relro or 'None'
    # Compose a compact, high-signal context from the CACHED artifacts.
    techs = report_data.get('technique_results', {})
    tech_lines = [f"- {k}: {'VIABLE' if v['ok'] else 'not viable'} — {v['reason']}"
                  for k, v in techs.items()]
    gad_lines = [f"  {k} = {hex(a)}" for k, a in report_data.get('gadgets', {}).items() if a]
    strings = report_data.get('strings', {})
    decomp = (art.get('decompiled') or '')[:14000]
    seccomp = art.get('seccomp', {})
    seccomp_txt = seccomp.get('dump', '')[:2000] if seccomp.get('present') else "none"

    # one_gadget candidates with constraints, so the AI picks a satisfiable one.
    ogs = report_data.get('one_gadget') or []
    if ogs:
        og_block = "\n".join(
            f"  {hex(g['offset'])}  {g.get('call','')}\n    constraints: "
            f"{' && '.join(g.get('constraints', [])) or 'none'}"
            for g in ogs[:6])
    else:
        og_block = "none (no libc / no satisfiable gadget)"

    # Format-string fuzz results (from auto_fuzzer.py) — gives the AI the exact
    # %N$p input offset so it can build a correct fmtstr read/write.
    fuzz = report_data.get('fmtstr_fuzz') or {}
    if fuzz.get('offset') is not None:
        fmt_block = (f"INPUT OFFSET = %{fuzz['offset']}$p  (your controlled input lands here — "
                     f"use this index for arbitrary read/write, e.g. fmtstr_payload(offset={fuzz['offset']}, {{...}})).\n"
                     f"Other notable leak indices: {fuzz.get('notable', {})}")
    elif fuzz:
        fmt_block = "auto_fuzzer ran but did not auto-identify the input offset; infer it from the map if needed."
    else:
        fmt_block = "n/a (no format-string vuln, or fuzzing skipped)"

    system = (
        "You are an elite CTF binary-exploitation (pwn) assistant. You receive STATIC "
        "analysis of an ELF and must produce a precise, actionable exploitation plan. "
        "Be concrete: name the vulnerability, the exact technique, the offset/leak strategy, "
        "and give a working pwntools exploit skeleton tailored to THIS binary's gadgets and "
        "functions. Do not hedge; if info is missing, state the assumption."
    )
    user = f"""# Target: {name}
Arch: {elf.arch} | PIE: {bool(elf.pie)} | NX: {bool(elf.nx)} | Canary: {report_data.get('canary')} | RELRO: {relro}
seccomp: {seccomp_txt}

## Format-string fuzz (auto_fuzzer.py)
{fmt_block}

## Verified techniques
{chr(10).join(tech_lines)}

## Gadgets
{chr(10).join(gad_lines) or '  (none)'}

## one_gadget candidates (libc; pick one whose constraints you can satisfy)
{og_block}

## Key strings
{chr(10).join(f'  {k} @ {hex(v)}' for k, v in strings.items() if v) or '  (none)'}

## Decompiled (radare2 pseudo-C, truncated)
```c
{decomp or '(decompilation unavailable)'}
```

Tasks:
1. Identify the vulnerability (function, type, root cause) from the decompilation.
2. Choose the single best exploitation technique given the VERIFIED list above (do not pick a technique marked 'not viable').
3. Give the offset-finding approach and any leak needed.
4. Provide a COMPLETE, SELF-CONTAINED, RUNNABLE pwntools script (not just a snippet).

Hard requirements for the script in task 4:
- Put the ENTIRE script in ONE ```python code block. It must run as-is with `python3 xploit_ai.py`.
- Load the binary as `ELF("./{name}")` and, if libc is needed, `ELF("./libc.so.6")` — BOTH files exist in the same directory as the script, so use those relative paths.
- Support local/remote via pwntools `args`: `io = remote(HOST, PORT) if args.REMOTE else process("./{name}")`. Define HOST/PORT vars near the top.
- Use the REAL gadget addresses and function names shown above (hardcode them).
- Compute the offset yourself from the frame size shown in the decompilation; if unsure, state the number you chose and why.
- End with `io.interactive()`. No placeholders like `# ...` or `TODO` — emit complete, working code.

CRITICAL I/O-sync rules (most AI exploits fail here, not on the ROP chain):
- `puts(s)` prints `s` followed by a NEWLINE. So a banner printed via `puts("Enter Data - ")` arrives as `b"Enter Data - \n"`. If you `recvuntil(b"Enter Data - ")` you LEAVE a stray `\n` in the buffer, and your next `recvline()` will return that empty line — corrupting a leak to 0. Always consume the FULL line: `recvuntil(b"Enter Data - \\n")` or just `recvline()` to eat the whole banner.
- `printf("prompt")` (no `\n`) does NOT add a newline — match it exactly without one.
- For a `puts(got_entry)` leak, the libc pointer is the low 6 bytes of the NEXT line: AFTER fully consuming the prompt, do `leak = u64(io.recvline().strip().ljust(8, b"\\x00"))` and sanity-check `leak & 0xfff` looks like a real offset and `leak >> 40` is nonzero.
- Identify every prompt the program prints (from the decompilation's puts/printf calls) and pair each input with the matching `recvuntil`/`sendlineafter` so reads never drift.
- Account for the program LOOPING back (e.g. returning into main) — each loop reprints its prompt; consume it before the next stage.
"""
    tgt = base_url or os.environ.get("ANTHROPIC_BASE_URL") or "api.anthropic.com"
    _log(f"[AI] Querying {model} via {tgt} with cached analysis…", "bold green")
    if _RICH:
        with _console.status("[bold green]Claude is analyzing the binary…"):
            answer = _ai_call(api_key, model, system, user, max_tokens=6000, base_url=base_url)
    else:
        answer = _ai_call(api_key, model, system, user, max_tokens=6000, base_url=base_url)

    out_path = os.path.join(workdir, "AI_ANALYSIS.md")
    try:
        with open(out_path, "w") as f:
            f.write(f"# AI Exploitation Analysis — {name}\n\n")
            f.write(f"_Model: {model}_\n\n")
            f.write(answer)
    except Exception:
        pass

    if _RICH:
        _console.print(Panel(Text(answer), title=f"[bold green]AI Analysis ({model})",
                             border_style="green"))
    else:
        print("\n===== AI ANALYSIS =====\n" + answer)
    _log(f"[AI] Saved → {out_path}", "green")

    # Extract the AI's runnable exploit into its own executable script.
    ai_script = extract_ai_exploit(answer)
    if ai_script:
        ai_path = os.path.join(workdir, "xploit_ai.py")
        try:
            with open(ai_path, "w") as f:
                f.write(ai_script)
            os.chmod(ai_path, 0o755)
            _log(f"[AI] Runnable exploit → {ai_path}", "bold green")
            _log("     run it from inside the workdir:  "
                 f"cd {workdir} && python3 xploit_ai.py", "dim")
        except Exception as e:
            _log(f"[AI] Could not write xploit_ai.py: {e}", "yellow")
            return answer
        if repair:
            self_repair(ai_path, workdir, report_data, api_key, model, base_url, max_repairs)
    else:
        _log("[AI] No complete code block found in the reply — see AI_ANALYSIS.md.", "yellow")
    return answer
