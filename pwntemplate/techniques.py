# Auto-split from pwn_template_gen.py — part of the pwntemplate package.
import re
from ._compat import Ret2dlresolvePayload
from .tools import find_containing_function


def _has_section(elf, *names):
    for n in names:
        try:
            if elf.get_section_by_name(n) is not None:
                return True
        except Exception:
            pass
    return False


def _plt_has(elf, *names):
    if not hasattr(elf, 'plt') or elf.plt is None:
        return None
    for n in names:
        if n in elf.plt:
            return n
    return None


def _is_dynamic(elf):
    """True if the binary is dynamically linked (has a PLT / dynamic relocs)."""
    try:
        if elf.statically_linked:
            return False
    except Exception:
        pass
    return _has_section(elf, '.dynamic', '.plt', '.plt.sec')


def _classify_operand(op):
    """Return 'literal', 'buffer', or 'unknown' for one Intel-syntax operand."""
    s = op.lower().strip()
    if 'rip' in s:                                   # lea reg,[rip+..] -> .rodata literal
        return 'literal'
    if re.match(r'\$?0x[0-9a-f]+$', s):              # immediate address
        return 'literal'
    if re.search(r'\[[^]]*\b(e?bx)\b', s):           # [ebx±..] -> GOT/PIC global -> literal-ish
        return 'literal'
    if re.match(r'\[?0x[0-9a-f]+\]?$', s):           # direct absolute [0x...] literal
        return 'literal'
    if re.search(r'\[[^]]*\b(rbp|rsp|ebp|esp)\b', s):  # stack buffer / stack pointer var
        return 'buffer'
    return 'unknown'


def _resolve_fmt_source(reg, instrs):
    """
    Follow what ultimately feeds `reg` (Intel-syntax instruction list, in order).
    Returns 'literal' (constant/.rodata/global), 'buffer' (stack address/var =
    real format-string vuln), or 'unknown'. Follows mov reg,reg copies.
    """
    cur = reg.lower().lstrip('%')
    for _ in range(8):
        setter_src = None
        for ins in instrs:                           # take the LAST writer of cur
            m = re.match(r'(lea|mov|movabs|movzx|movsxd?)\s+%?([a-z0-9]+)\s*,\s*(.+)$',
                         ins, re.I)
            if m and m.group(2).lower() == cur:
                setter_src = m.group(3).strip()
        if setter_src is None:
            return 'unknown'
        kind = _classify_operand(setter_src)
        if kind != 'unknown':
            return kind
        nxt = re.match(r'%?([a-z0-9]+)$', setter_src.lower())   # register copy -> follow
        if nxt and nxt.group(1) != cur:
            cur = nxt.group(1)
            continue
        return 'unknown'


def check_fmtstr_vuln(objdump_text, arch):
    """
    Walk every call to printf/fprintf/dprintf in the disassembly.
    For x64: if the instruction that last sets RDI before the call is
    NOT a `lea rdi,[rip+...]` (i.e. not a string literal), flag it.
    Returns a list of (call_addr, containing_func) tuples.
    """
    if not objdump_text:
        return []
    lines = objdump_text.splitlines()
    vuln = []
    fmt_fns = re.compile(r'<(printf|fprintf|dprintf|sprintf|vprintf)@plt>')
    for i, line in enumerate(lines):
        if not fmt_fns.search(line):
            continue
        am = re.match(r'\s*([0-9a-f]+):', line)
        if not am:
            continue
        call_addr = int(am.group(1), 16)
        instrs_before = []
        for j in range(max(0, i - 8), i):
            line_txt = lines[j]
            if '\t' in line_txt:
                instrs_before.append(line_txt.split('\t')[-1].strip())
            elif ':' in line_txt:
                instrs_before.append(line_txt.split(':', 1)[-1].strip())
        if arch == 'amd64':
            # Format string is arg1 = RDI. Resolve where RDI ultimately comes from.
            if _resolve_fmt_source('rdi', instrs_before) == 'buffer':
                fn, _ = find_containing_function(call_addr, objdump_text)
                vuln.append((call_addr, fn or '?'))
        else:
            # i386 cdecl: args pushed right-to-left, so the format string is the
            # LAST push before the call.
            fmt_push = fmt_push_pos = None
            for pos in range(len(instrs_before) - 1, -1, -1):
                if instrs_before[pos].startswith('push') or 'pushl' in instrs_before[pos]:
                    fmt_push, fmt_push_pos = instrs_before[pos], pos
                    break
            if fmt_push is None:
                continue
            operand = re.sub(r'^push[l]?\s+', '', fmt_push, flags=re.I).strip()
            kind = _classify_operand(operand)
            if kind == 'unknown':
                # push REG -> resolve the register through the preceding instrs
                mreg = re.match(r'%?([a-z0-9]+)$', operand.lower())
                if mreg:
                    kind = _resolve_fmt_source(mreg.group(1), instrs_before[:fmt_push_pos])
            if kind == 'buffer':
                fn, _ = find_containing_function(call_addr, objdump_text)
                vuln.append((call_addr, fn or '?'))
    return vuln


def verify_techniques(elf, gadgets, fmtstr_sites, og_count, has_binsh, seccomp_info,
                      og_gadgets=None):
    """
    Verify each exploitation technique against its real prerequisites.
    `gadgets` is the unique_gadgets dict {VARNAME: (addr, instr)}.
    """
    arch = elf.arch
    relro = elf.relro or 'None'
    nx = bool(elf.nx)
    pie = bool(elf.pie)

    def g(name):
        return name in gadgets

    # input primitive — needed to stage data on the stack/.bss for dlresolve, etc.
    input_fn = _plt_has(elf, 'gets', 'read', 'fgets', 'scanf', '__isoc99_scanf', 'fread')
    leak_fn = _plt_has(elf, 'puts', 'printf', 'write', 'fwrite', 'send')
    system_loc = ('sym' if ('system' in elf.sym and elf.sym['system']) else
                  ('plt' if _plt_has(elf, 'system') else None))

    # arch-specific arg-setup gadget availability
    if arch == 'amd64':
        arg1 = g('POP_RDI') or g('CSU_POP')        # rdi
        arg_chain = g('POP_RDI') and (g('POP_RSI') or g('POP_RSI_R15')) and (g('POP_RDX') or g('POP_RDX_RBX'))
    else:
        arg1 = g('RET')                            # i386 args go on the stack
        arg_chain = True
    arg_chain = arg_chain or g('CSU_POP')

    R = {}

    # ── ret2libc ─────────────────────────────────────────────────────────
    miss = []
    if not arg1:
        miss.append("no POP_RDI / CSU to control 1st arg" if arch == 'amd64' else "no RET gadget")
    if system_loc and has_binsh:
        note = f"system@{system_loc} + '/bin/sh' in binary — no libc leak needed"
    elif system_loc and not has_binsh:
        note = f"system@{system_loc} present but no '/bin/sh' string (write one via {input_fn or 'input fn'})"
        if not input_fn:
            miss.append("no '/bin/sh' and no input fn to plant it")
    elif leak_fn and arg1:
        note = f"needs libc leak via {leak_fn}() then system from libc"
    else:
        miss.append("no system in binary and no leak primitive (puts/printf/write)")
        note = ""
    R['ret2libc'] = {'ok': not miss, 'reason': note if not miss else "; ".join(miss)}

    # ── ret2plt leak (leak a GOT entry to defeat ASLR) ─────────────────────
    miss = []
    if not leak_fn:
        miss.append("no puts/printf/write in PLT to leak GOT")
    if arch == 'amd64' and not g('POP_RDI'):
        miss.append("no POP_RDI to pass GOT addr to leak fn")
    if not _is_dynamic(elf):
        miss.append("statically linked (no GOT to leak)")
    R['ret2plt'] = {'ok': not miss,
                    'reason': f"leak {leak_fn}(got) → libc base" if not miss else "; ".join(miss)}

    # ── ret2csu ────────────────────────────────────────────────────────────
    miss = []
    if arch != 'amd64':
        miss.append("ret2csu is x86-64 specific")
    if not (g('CSU_POP') and g('CSU_CALL')):
        miss.append("__libc_csu_init popper/caller not both found")
    R['ret2csu'] = {'ok': not miss,
                    'reason': "CSU_POP + CSU_CALL recovered with layout" if not miss else "; ".join(miss)}

    # ── SROP ────────────────────────────────────────────────────────────────
    miss = []
    syscall_g = g('SYSCALL') or g('SYSCALL_RET') or (arch == 'i386' and g('INT_0X80'))
    setrax = g('POP_RAX') or (arch == 'i386' and g('POP_EAX'))
    if not syscall_g:
        miss.append("no syscall/int 0x80 gadget")
    if not setrax:
        miss.append("no pop rax/eax to set sigreturn # and execve #")
    if not input_fn and not has_binsh:
        miss.append("no '/bin/sh' and no input fn to stage frame+string")
    R['srop'] = {'ok': not miss,
                 'reason': "syscall + pop rax → SigreturnFrame(execve)" if not miss else "; ".join(miss)}

    # ── one_gadget ────────────────────────────────────────────────────────
    if og_count is None or og_count < 0:
        R['one_gadget'] = {'ok': False, 'reason': "one_gadget tool missing or no libc"}
    elif og_count > 0:
        offs = ", ".join(hex(g['offset']) for g in (og_gadgets or [])[:3])
        # summarise the constraints of the easiest-looking gadget
        first_cons = (og_gadgets[0]['constraints'] if og_gadgets else [])
        cons = ("  constraints[0]: " + " & ".join(first_cons)) if first_cons else ""
        R['one_gadget'] = {'ok': True,
                           'reason': f"{og_count} candidate(s): {offs} — needs libc leak + RIP control.{cons}"}
    else:
        R['one_gadget'] = {'ok': False, 'reason': "no satisfiable one-shot gadget in libc"}

    # ── shellcode (NX off) ───────────────────────────────────────────────
    miss = []
    if nx:
        miss.append("NX enabled — stack/heap not executable")
    note = "NX off — inject shellcode directly"
    if not nx and pie:
        note += " (PIE on: need an address leak to jump to it)"
    R['shellcode'] = {'ok': not miss, 'reason': note if not miss else "; ".join(miss)}

    # ── mprotect (make a region RWX, read shellcode in, run it — NX bypass) ─
    miss = []
    # need to control rdi/rsi/rdx (mprotect's 3 args), via pops or CSU
    rsi_g = g('POP_RSI') or g('POP_RSI_R15')
    rdx_g = g('POP_RDX') or g('POP_RDX_RBX')
    mp_argctl = (g('POP_RDI') and rsi_g and rdx_g) or g('CSU_POP')
    # static path: mprotect + read live in the binary itself
    mprotect_fn = (('mprotect' in elf.sym and elf.sym['mprotect']) or _plt_has(elf, 'mprotect'))
    read_fn = _plt_has(elf, 'read') or ('read' in elf.sym and elf.sym['read'])
    static_mp = bool(mprotect_fn) and bool(read_fn)
    # dynamic path: mprotect(10)/read(0) via syscall + pop rax
    syscall_mp = bool(syscall_g) and bool(setrax)
    if arch != 'amd64':
        miss.append("helper targets x86-64 (adjust syscall #s for i386)")
    if not mp_argctl:
        miss.append("can't set rdi/rsi/rdx (need POP_RDI+POP_RSI+POP_RDX or CSU)")
    if not (static_mp or syscall_mp):
        miss.append("no in-binary mprotect+read and no syscall+POP_RAX for the syscall path")
    note = ("static: call mprotect()+read() by address" if static_mp
            else "syscall: mprotect(#10)+read(#0)")
    if pie:
        note += " [PIE: need a leak for the RWX region address]"
    if not nx:
        note += " [NX already off — plain shellcode is simpler]"
    R['mprotect'] = {'ok': not miss, 'reason': note if not miss else "; ".join(miss)}

    # ── ORW chain (open-read-write the flag) ─────────────────────────────
    miss = []
    syscall_orw = syscall_g and setrax and arg_chain
    plt_orw = bool(_plt_has(elf, 'open', 'openat')) and bool(_plt_has(elf, 'read')) and bool(leak_fn)
    if not (syscall_orw or plt_orw):
        if not syscall_g:
            miss.append("no syscall gadget for raw open/read/write")
        elif not arg_chain:
            miss.append("syscall present but can't control rdi/rsi/rdx (need pop gadgets or CSU)")
        if not plt_orw:
            miss.append("no open+read+write available via PLT either")
    note = ("syscall ORW: open/read/write via syscall gadget" if syscall_orw
            else "PLT ORW: open()/read()/puts() chain")
    R['orw'] = {'ok': not miss, 'reason': note if not miss else "; ".join(miss)}

    # ── GOT overwrite ───────────────────────────────────────────────────
    miss = []
    has_write_prim = any(k.startswith('WRITE_') for k in gadgets) or bool(fmtstr_sites)
    if relro == 'Full':
        miss.append("Full RELRO — GOT is read-only")
    if not _is_dynamic(elf):
        miss.append("statically linked — no GOT")
    if not has_write_prim:
        miss.append("no write-what-where gadget and no format string to write GOT")
    note = ("RELRO " + relro + " + " +
            ("fmtstr write" if fmtstr_sites else "WWW gadget") + " → overwrite GOT entry")
    R['got_overwrite'] = {'ok': not miss, 'reason': note if not miss else "; ".join(miss)}

    # ── ret2dlresolve  (the big false-positive fix) ───────────────────────
    miss = []
    if not _is_dynamic(elf):
        miss.append("statically linked — no dynamic resolver")
    if not _has_section(elf, '.rela.plt', '.rel.plt'):
        miss.append("no .rel(a).plt — nothing to forge a relocation against")
    if relro == 'Full':
        miss.append("Full RELRO / BIND_NOW — lazy resolver disabled")
    # Confirm pwntools can actually build the payload for THIS binary
    dl_data_addr = None
    try:
        _dl = Ret2dlresolvePayload(elf, symbol="system", args=["/bin/sh"])
        dl_data_addr = _dl.data_addr
    except Exception as ex:
        miss.append(f"pwntools Ret2dlresolvePayload build failed ({type(ex).__name__})")
    # Need a way to stage the fake structures in writable memory
    if not input_fn:
        miss.append("no read/gets/scanf in PLT to write fake Elf structs to .bss")
    # x64 needs to control rdi (the resolved system's arg); x86 uses the stack
    if arch == 'amd64' and not (g('POP_RDI') or g('CSU_POP')):
        miss.append("no POP_RDI/CSU to pass '/bin/sh' to resolved system()")
    note = (f"forge reloc → _dl_runtime_resolve(system); stage @ {hex(dl_data_addr)}"
            if dl_data_addr else "ret2dlresolve")
    R['ret2dlresolve'] = {'ok': not miss, 'reason': note if not miss else "; ".join(miss)}

    # ── Format string ───────────────────────────────────────────────────
    if fmtstr_sites:
        sites = ", ".join(f"{fn}@{hex(ca)}" for ca, fn in fmtstr_sites[:3])
        R['fmtstr'] = {'ok': True, 'reason': f"printf(var) at {sites}"}
    else:
        R['fmtstr'] = {'ok': False, 'reason': "no printf(non-literal) call site found"}

    # ── seccomp note (affects ORW vs execve choice) ──────────────────────
    if seccomp_info and seccomp_info.get('present'):
        blocked = seccomp_info.get('blocks_execve')
        R['orw']['reason'] += "  [seccomp active" + (": execve blocked → ORW only]" if blocked else "]")
        if blocked and R['ret2libc']['ok']:
            R['ret2libc']['reason'] += "  [WARN: seccomp blocks execve — system()/shell won't work]"

    return R
