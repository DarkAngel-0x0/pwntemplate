# pwntemplate CLI — orchestrates analysis, template generation, and AI assist.
import os, sys, re, json, shutil, subprocess, argparse

from ._compat import ELF, ROP, context, _RICH, _console, _log
from .tools import run_tool, have, find_containing_function
from .gadgets import extract_gadgets
from .techniques import check_fmtstr_vuln, verify_techniques
from .analysis import build_workdir, deep_analyze, _read_artifact
from .report import print_analysis_report
from .libc import get_libc_path, parse_one_gadget
from .fuzz import run_fmtstr_fuzz
from .ai import ai_assist, AI_DEFAULT_MODEL
from .template import build_template
from .banner import print_banner


def main():
    parser = argparse.ArgumentParser(
        description="Powerful pwn analysis + exploit-template generator.")
    parser.add_argument("binary", help="Path to the target binary")
    parser.add_argument("--host", default="127.0.0.1", help="Remote host")
    parser.add_argument("--port", default="1337", type=int, help="Remote port")
    parser.add_argument("-o", "--output", default=None,
                        help="Output template path (default: <workdir>/xploit.py)")
    parser.add_argument("--no-dir", action="store_true",
                        help="Do not create a pwn_challenge_<name>/ workdir")
    parser.add_argument("--decompiler", default="r2", choices=["r2", "none"],
                        help="Decompiler backend for deep analysis (default: r2)")
    parser.add_argument("--no-decompile", action="store_true",
                        help="Skip the (slow) decompilation pass")
    parser.add_argument("--refresh", action="store_true",
                        help="Ignore cached analysis and re-run everything")
    parser.add_argument("--ai", action="store_true", help="Run AI exploitation assistant")
    parser.add_argument("--api-key", default=os.environ.get("ANTHROPIC_API_KEY"),
                        help="Anthropic API key (or set ANTHROPIC_API_KEY)")
    parser.add_argument("--base-url", default=os.environ.get("ANTHROPIC_BASE_URL"),
                        help="Custom API base URL / relay (or set ANTHROPIC_BASE_URL)")
    parser.add_argument("--model", default=AI_DEFAULT_MODEL, help="AI model id")
    parser.add_argument("--repair", action="store_true",
                        help="Self-repair: run the AI exploit locally and feed failures "
                             "back to the AI until it pops a shell (implies --ai)")
    parser.add_argument("--max-repairs", type=int, default=2,
                        help="Max self-repair attempts (default 2; keep low to save tokens)")
    parser.add_argument("--no-fuzz", action="store_true",
                        help="Skip auto_fuzzer.py even if a format-string vuln is found")
    parser.add_argument("--fuzz-num", type=int, default=40,
                        help="How many %%N$p indices auto_fuzzer probes (default 40)")
    parser.add_argument("--fuzz-prompt", default=None,
                        help="Text to wait for before each fuzz probe (menu binaries)")
    parser.add_argument("--fuzz-sequence", default=None,
                        help="auto_fuzzer --sequence, e.g. '1,FUZZ' (FUZZ = probe slot)")
    args = parser.parse_args()
    if args.repair:
        args.ai = True

    print_banner()

    if not os.path.exists(args.binary):
        print(f"[-] Binary '{args.binary}' not found.")
        sys.exit(1)

    context.log_level = 'error'

    # ── workdir + binary copy ────────────────────────────────────────────
    if args.no_dir:
        workdir = os.path.dirname(os.path.abspath(args.binary))
        local_bin = os.path.abspath(args.binary)
    else:
        workdir, local_bin = build_workdir(args.binary)
        _log(f"[+] Workdir: {workdir}", "bold green")
        _log(f"[+] Binary copied → {local_bin}", "green")

    if args.output is None:
        args.output = os.path.join(workdir, "xploit.py")

    cache_path = os.path.join(workdir, "analysis.json")
    art_cache_ok = (not args.refresh and os.path.exists(cache_path))

    _log(f"[*] Analyzing '{os.path.basename(local_bin)}' …", "cyan")

    try:
        elf = ELF(local_bin, checksec=False)
    except Exception as e:
        print(f"[-] Failed to load ELF: {e}")
        sys.exit(1)

    # ── deep analysis (with caching) ─────────────────────────────────────
    if art_cache_ok:
        _log("[+] Reusing cached analysis (analysis.json). Use --refresh to redo.", "yellow")
        try:
            with open(cache_path) as f:
                cached = json.load(f)
        except Exception:
            cached = {}
        art = {
            'objdump': _read_artifact(workdir, 'disassembly.asm'),
            'decompiled': _read_artifact(workdir, 'decompiled.c'),
            'ropgadget': _read_artifact(workdir, 'ropgadget.txt'),
            'seccomp': {'present': cached.get('seccomp', {}).get('present', False),
                        'blocks_execve': cached.get('seccomp', {}).get('blocks_execve', False),
                        'dump': _read_artifact(workdir, 'seccomp.txt')},
        }
    else:
        art = deep_analyze(elf, local_bin, workdir,
                           decompiler=args.decompiler,
                           skip_decompile=args.no_decompile)

    objdump_text = art.get('objdump', '')

    # ── gadgets ──────────────────────────────────────────────────────────
    try:
        unique_gadgets, comments, csu_info = extract_gadgets(elf, local_bin, objdump_text)
    except Exception as e:
        print(f"[-] Gadget extraction error: {e}")
        unique_gadgets, comments, csu_info = {}, ["# gadget extraction failed"], None

    # symbols / strings comments
    for fun in ['system', 'printf', 'puts', 'main']:
        if fun in elf.sym:
            comments.append(f"{fun.upper()}_ADDR = exe.sym.{fun} # {hex(elf.sym[fun])}")
    bin_sh = next(elf.search(b'/bin/sh\x00'), None)
    if bin_sh:
        comments.append(f"BIN_SH = {hex(bin_sh)} # '/bin/sh' string")

    # ── strings / functions for report ───────────────────────────────────
    flag_txt = next(elf.search(b'flag.txt'), None)
    strings_found = {'/bin/sh': bin_sh, 'flag.txt': flag_txt}
    string_func = {}
    for label, addr in strings_found.items():
        fn_name, _ = find_containing_function(addr, objdump_text)
        string_func[label] = fn_name or ''

    def _func_info(name):
        if name in elf.sym and elf.sym[name]:
            return ('sym', elf.sym[name])
        if hasattr(elf, 'plt') and name in elf.plt:
            return ('plt', elf.plt[name])
        if hasattr(elf, 'got') and name in elf.got:
            return ('got', elf.got[name])
        return None

    functions_found = {fn: _func_info(fn) for fn in
                       ['system', 'open', 'read', 'write', 'puts', 'printf',
                        'gets', 'scanf', 'execve', 'mprotect', 'mmap']}

    gadget_report = {}
    for gname in ['POP_RDI', 'POP_RSI', 'POP_RDX', 'POP_RAX', 'SYSCALL',
                  'LEAVE_RET', 'RET', 'CSU_POP', 'CSU_CALL']:
        ai = unique_gadgets.get(gname)
        gadget_report[gname] = ai[0] if ai else None

    # ── libc + one_gadget (with constraints) ─────────────────────────────
    libc_path = get_libc_path(local_bin)
    og_count = None
    og_gadgets = []
    if libc_path and have('one_gadget'):
        og_gadgets, og_raw = parse_one_gadget(libc_path)
        og_count = len(og_gadgets)
        if og_raw and not args.no_dir:
            try:
                with open(os.path.join(workdir, 'one_gadget.txt'), 'w') as f:
                    f.write(og_raw)
            except Exception:
                pass
    elif not have('one_gadget'):
        og_count = -1

    # copy libc into workdir for offline use
    if libc_path and not args.no_dir:
        try:
            shutil.copy2(libc_path, os.path.join(workdir, os.path.basename(libc_path)))
        except Exception:
            pass

    # ── fmtstr + technique verification ──────────────────────────────────
    try:
        fmtstr_sites = check_fmtstr_vuln(objdump_text, elf.arch)
    except Exception:
        fmtstr_sites = []

    seccomp_info = art.get('seccomp', {'present': False, 'blocks_execve': False})
    technique_results = verify_techniques(
        elf, unique_gadgets, fmtstr_sites, og_count, bool(bin_sh), seccomp_info,
        og_gadgets=og_gadgets)

    # ── If a format-string HINT exists, run a DEFAULT single-input fuzz ──────
    #   This is only a quick, best-effort probe (send one input, read %N$p).
    #   It CONFIRMS the vuln only if it actually finds the input offset.
    #   Binaries with custom interaction (menus, e.g. `1`, "HEL3", then the
    #   payload) won't be reachable by this default pass — use the standalone
    #   auto_fuzzer.py with --sequence to drive those, or pass --fuzz-sequence.
    fmtstr_fuzz = None
    if fmtstr_sites and not args.no_fuzz:
        _log("[fmt] Possible format-string vuln — running a DEFAULT (single-input) fuzz probe…", "bold cyan")
        try:
            fmtstr_fuzz = run_fmtstr_fuzz(
                local_bin, workdir, num=args.fuzz_num,
                prompt=args.fuzz_prompt, sequence=args.fuzz_sequence)
            if fmtstr_fuzz.get('offset') is not None:
                _log(f"[fmt] CONFIRMED — your input lands at %{fmtstr_fuzz['offset']}$p"
                     f"   notable leaks: {fmtstr_fuzz.get('notable', {})}", "green")
            else:
                _log("[fmt] HINT ONLY — default fuzz did NOT confirm an input offset.", "yellow")
                _log("      If this binary needs custom inputs first, drive it manually:", "yellow")
                _log(f"      python3 auto_fuzzer.py {os.path.basename(local_bin)} "
                     "--sequence '1,HEL3,FUZZ'   (FUZZ = where the probe goes)", "dim")
                _log("      or re-run with:  --fuzz-sequence '1,HEL3,FUZZ' / --fuzz-prompt '<prompt>'", "dim")
        except Exception as e:
            _log(f"[fmt] Fuzzing failed: {e}", "yellow")

        # Reflect confirmation status in the technique verdict (hint vs proven).
        if 'fmtstr' in technique_results:
            if fmtstr_fuzz and fmtstr_fuzz.get('offset') is not None:
                technique_results['fmtstr']['reason'] += \
                    f"  [CONFIRMED: input @ %{fmtstr_fuzz['offset']}$p]"
            else:
                technique_results['fmtstr']['reason'] += \
                    "  [HINT: unconfirmed — verify with auto_fuzzer.py --sequence]"

    report_data = {
        'arch': elf.arch,
        'nx': bool(elf.nx),
        'canary': bool(elf.canary),
        'pie': bool(elf.pie),
        'relro': elf.relro or 'None',
        'strings': strings_found,
        'string_func': string_func,
        'functions': functions_found,
        'gadgets': gadget_report,
        'seccomp': seccomp_info,
        'technique_results': technique_results,
        'fmtstr_fuzz': fmtstr_fuzz,
        'one_gadget': og_gadgets,
    }

    # ── persist analysis.json ────────────────────────────────────────────
    if not args.no_dir:
        try:
            serializable = {
                'binary': os.path.basename(local_bin),
                'arch': elf.arch, 'nx': bool(elf.nx), 'pie': bool(elf.pie),
                'canary': bool(elf.canary), 'relro': elf.relro or 'None',
                'libc': libc_path,
                'strings': {k: (hex(v) if v else None) for k, v in strings_found.items()},
                'functions': {k: (f"{v[0]}:{hex(v[1])}" if v else None)
                              for k, v in functions_found.items()},
                'gadgets': {k: (hex(v) if v else None) for k, v in
                            {**{gk: ga[0] for gk, ga in unique_gadgets.items()}}.items()},
                'seccomp': {'present': seccomp_info.get('present'),
                            'blocks_execve': seccomp_info.get('blocks_execve')},
                'techniques': {k: {'ok': v['ok'], 'reason': v['reason']}
                               for k, v in technique_results.items()},
                'fmtstr_fuzz': ({'offset': fmtstr_fuzz.get('offset'),
                                 'notable': fmtstr_fuzz.get('notable', {})}
                                if fmtstr_fuzz else None),
            }
            with open(cache_path, 'w') as f:
                json.dump(serializable, f, indent=2)
        except Exception as e:
            _log(f"[!] Could not write analysis.json: {e}", "yellow")

    # ── build + write template ───────────────────────────────────────────
    gadget_str = "# --- Useful Gadgets ---\n" + "\n".join(comments)
    if libc_path:
        _log(f"[+] Detected libc: {libc_path}", "green")
        libc_line = f'libc = ELF("{libc_path}")  # auto-detected via ldd'
    else:
        libc_line = '# libc = ELF("./libc.so.6")  # set manually'

    out_content = build_template(
        os.path.abspath(local_bin), args.host, args.port,
        gadget_str, libc_line, elf.arch == 'amd64')
    try:
        with open(args.output, "w") as f:
            f.write(out_content)
        os.chmod(args.output, 0o755)
        _log(f"[+] Template generated → {args.output}", "bold green")
    except Exception as e:
        print(f"[-] Failed to write {args.output}: {e}")
        sys.exit(1)

    # ── report ───────────────────────────────────────────────────────────
    try:
        print_analysis_report(report_data, elf)
    except Exception as e:
        _log(f"[!] Report render failed: {e}", "yellow")

    # ── AI ───────────────────────────────────────────────────────────────
    if args.ai:
        if not args.api_key:
            _log("[-] --ai requires --api-key or ANTHROPIC_API_KEY env var.", "red")
        else:
            try:
                ai_assist(report_data, art, elf, workdir, args.api_key,
                          args.model, base_url=args.base_url,
                          repair=args.repair, max_repairs=args.max_repairs)
            except Exception as e:
                _log(f"[-] AI assist failed: {e}", "red")

    _log("\n[+] Usage:", "bold cyan")
    print(f"    {args.output}            # Runs locally")
    print(f"    {args.output} GDB        # Local + GDB")
    print(f"    {args.output} REMOTE     # Remote")
    if not args.no_dir:
        print(f"    Artifacts in: {workdir}")
