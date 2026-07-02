# Auto-split from pwn_template_gen.py — part of the pwntemplate package.
import os, re, subprocess, shutil
from ._compat import _RICH, _console, _log
from .tools import run_tool, have


def analyze_seccomp(binary_path, objdump_text=''):
    """Detect a seccomp-bpf filter and (best-effort) whether execve is blocked."""
    info = {'present': False, 'blocks_execve': False, 'dump': ''}
    # Heuristic 1: prctl/seccomp symbols referenced
    txt = objdump_text or ''
    if re.search(r'<(seccomp_load|seccomp_init|prctl)@plt>', txt) or 'BPF' in txt:
        info['present'] = True
    # Heuristic 2: seccomp-tools dump (most accurate)
    if have('seccomp-tools'):
        dump = run_tool(['seccomp-tools', 'dump', '-c', binary_path], timeout=20)
        if dump and ('line' in dump.lower() or 'syscall' in dump.lower() or 'A =' in dump):
            info['present'] = True
            info['dump'] = dump
            low = dump.lower()
            if 'execve' in low and ('kill' in low or 'errno' in low or 'trap' in low):
                info['blocks_execve'] = True
    return info


def decompile_binary(binary_path, outdir, decompiler='r2', max_funcs=40):
    """
    Produce a best-effort decompilation of user functions and save to
    <outdir>/decompiled.c. Returns the decompiled text (may be '').
    """
    if decompiler == 'none':
        return ''
    text = ''
    # Runtime/CRT scaffolding emitted by the compiler — never interesting for pwn.
    _SKIP = {
        'entry0', 'entry.init0', 'entry.fini0', 'sym._init', 'sym._fini',
        'sym.deregister_tm_clones', 'sym.register_tm_clones',
        'sym.__do_global_dtors_aux', 'sym.frame_dummy', 'sym._dl_relocate_static_pie',
        'sym.__libc_csu_init', 'sym.__libc_csu_fini', 'sym.__libc_start_main',
        'sym.__stack_chk_fail_local',
    }
    if decompiler in ('r2', 'auto') and have('r2'):
        # Get the named function list (afl's last column is the symbol name).
        flist = run_tool(['r2', '-e', 'scr.color=0', '-qc', 'aaa; afl', binary_path], timeout=120)
        funcs = []
        for line in flist.splitlines():
            parts = line.split()
            if not parts:
                continue
            name = parts[-1]
            if name in _SKIP or name.startswith('sym.imp.') or name.startswith('loc.'):
                continue
            funcs.append(name)
        # Prioritise main, then named user funcs, then everything else.
        funcs = sorted(set(funcs),
                       key=lambda n: (n != 'main', not n.startswith('sym.'), n))
        funcs = funcs[:max_funcs]
        chunks = []
        for fn in funcs:
            dec = run_tool(['r2', '-e', 'scr.color=0', '-e', 'bin.cache=true',
                            '-qc', f'aaa; s {fn}; pdc', binary_path], timeout=60)
            if dec.strip():
                chunks.append(f"// ===== {fn} =====\n{dec.strip()}\n")
        text = "\n".join(chunks)
    if not text and have('objdump'):
        text = "// (decompiler unavailable — see disassembly.asm)\n"
    if text:
        try:
            with open(os.path.join(outdir, 'decompiled.c'), 'w') as f:
                f.write(text)
        except Exception:
            pass
    return text


def challenge_dirname(binary_path):
    base = os.path.basename(binary_path)
    base = re.sub(r'\.(elf|bin|out)$', '', base)
    return f"pwn_challenge_{base}"


def build_workdir(binary_path):
    """Create pwn_challenge_<name>/ next to the binary and copy the binary in."""
    binary_path = os.path.abspath(binary_path)
    parent = os.path.dirname(binary_path)
    workdir = os.path.join(parent, challenge_dirname(binary_path))
    os.makedirs(workdir, exist_ok=True)
    local_bin = os.path.join(workdir, os.path.basename(binary_path))
    # Copy binary in (preserve perms) unless it's already the same file
    if os.path.abspath(local_bin) != binary_path:
        try:
            shutil.copy2(binary_path, local_bin)
            os.chmod(local_bin, 0o755)
        except Exception:
            local_bin = binary_path
    return workdir, local_bin


def deep_analyze(elf, binary_path, workdir, decompiler='r2', skip_decompile=False):
    """
    Run all static-analysis tools and dump their artifacts into workdir.
    Returns a dict of in-memory results used by the report + AI.
    """
    art = {}

    def save(name, content):
        if content:
            try:
                with open(os.path.join(workdir, name), 'w') as f:
                    f.write(content)
            except Exception:
                pass

    def status(label, fn):
        if _RICH:
            with _console.status(f"[bold green]{label}"):
                return fn()
        _log(f"  · {label}", "dim")
        return fn()

    art['file'] = status("file: identifying binary…",
                          lambda: run_tool(['file', binary_path], timeout=15))
    art['checksec'] = status("checksec…", lambda: run_tool(['checksec', '--file=' + binary_path], timeout=15)) \
        if have('checksec') else ''
    art['objdump'] = status("objdump: disassembling…",
                            lambda: run_tool(['objdump', '-d', '-M', 'intel', binary_path], timeout=60))
    art['strings'] = status("strings…",
                            lambda: run_tool(['strings', '-a', '-t', 'x', binary_path], timeout=30))
    art['symbols'] = status("nm: symbol table…",
                            lambda: run_tool(['nm', '-C', binary_path], timeout=20)) or \
        run_tool(['nm', '-D', '-C', binary_path], timeout=20)
    art['readelf'] = status("readelf: headers/relocs…",
                            lambda: run_tool(['readelf', '-a', '-W', binary_path], timeout=30))

    save('disassembly.asm', art['objdump'])
    save('strings.txt', art['strings'])
    save('symbols.txt', art['symbols'])
    save('readelf.txt', art['readelf'])
    save('checksec.txt', art['checksec'])
    save('file.txt', art['file'])

    art['seccomp'] = status("seccomp-tools: scanning filter…",
                            lambda: analyze_seccomp(binary_path, art['objdump']))
    if art['seccomp'].get('dump'):
        save('seccomp.txt', art['seccomp']['dump'])

    art['ropgadget'] = status("ROPgadget: full dump…",
                              lambda: run_tool(['ROPgadget', '--binary', binary_path], timeout=60))
    save('ropgadget.txt', art['ropgadget'])

    if not skip_decompile:
        art['decompiled'] = status(f"{decompiler}: decompiling functions (slow)…",
                                   lambda: decompile_binary(binary_path, workdir, decompiler))
    else:
        art['decompiled'] = ''

    return art


def _read_artifact(workdir, name):
    p = os.path.join(workdir, name)
    if os.path.exists(p):
        try:
            with open(p) as f:
                return f.read()
        except Exception:
            return ''
    return ''
