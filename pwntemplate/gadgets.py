# Auto-split from pwn_template_gen.py — part of the pwntemplate package.
import re, subprocess
from ._compat import ROP
from .tools import run_tool


def extract_gadgets(elf, binary_path, objdump_text=''):
    """
    Returns (unique_gadgets, comment_lines, csu_info).
    unique_gadgets: { VARNAME: (addr, instr_str) }
    """
    rop = ROP(elf)
    comments = []
    unique_gadgets = {}

    if elf.arch == 'amd64':
        gadgets_to_find = [
            ['pop rdi', 'ret'],
            ['pop rsi', 'pop r15', 'ret'],
            ['pop rsi', 'ret'],
            ['pop rdx', 'pop rbx', 'ret'],
            ['pop rdx', 'ret'],
            ['pop rax', 'ret'],
            ['pop rbp', 'ret'],
            ['syscall', 'ret'],
            ['syscall'],
            ['leave', 'ret'],
            ['ret'],
            ['mov [rdi], rsi', 'ret'],
            ['mov qword ptr [rdi], rsi', 'ret'],
            ['mov [rax], rdx', 'ret'],
            ['mov qword ptr [rax], rdx', 'ret'],
            ['mov rdi, [rax]', 'ret'],
            ['mov rdi, qword ptr [rax]', 'ret'],
            ['mov rax, [rbx]', 'ret'],
            ['mov rax, qword ptr [rbx]', 'ret'],
        ]
    elif elf.arch == 'i386':
        gadgets_to_find = [
            ['pop ebx', 'ret'],
            ['pop ecx', 'pop ebx', 'ret'],
            ['pop edx', 'ret'],
            ['pop eax', 'ret'],
            ['pop ebp', 'ret'],
            ['int 0x80'],
            ['leave', 'ret'],
            ['ret'],
            ['mov [edi], esi', 'ret'],
            ['mov dword ptr [edi], esi', 'ret'],
            ['mov [eax], edx', 'ret'],
            ['mov dword ptr [eax], edx', 'ret'],
            ['mov eax, [ebx]', 'ret'],
            ['mov eax, dword ptr [ebx]', 'ret'],
        ]
    else:
        gadgets_to_find = []
        comments.append(f"Architecture: {elf.arch} (No pre-defined ROP list)")

    for g in gadgets_to_find:
        try:
            res = rop.find_gadget(g)
            if res:
                addr = res.address
                instr = " ; ".join(g)
                if g[0].startswith('pop'):
                    regs = [i.split()[1].upper() for i in g if i.startswith('pop')]
                    varname = "POP_" + "_".join(regs)
                else:
                    varname = g[0].replace(' ', '_').upper()
                if varname not in unique_gadgets:
                    unique_gadgets[varname] = (addr, instr)
        except Exception:
            pass

    # ── Broad ROPgadget mining: pop-chains, mem R/W, and arithmetic writes ──
    # Catches gadgets pwntools' fixed list misses (e.g. `pop r12;r13;r14;r15;ret`,
    # `xor byte [r15], r14b ; ret`, `mov [r13], r12 ; ret`) — the building blocks
    # for write-what-where / custom-CSU exploits.
    try:
        out = run_tool(['ROPgadget', '--binary', binary_path], timeout=25)
        _reg = r'[re]?[a-d]x|[re]?[sd]i|[re]?[bs]p|r\d+[bwd]?|[a-d][lh]'
        pop_re = re.compile(r'^(pop \w+ ; )+ret$')
        arith_re = re.compile(
            r'^(?P<op>mov|xor|add|sub|or|and)\s+(?P<dst>\[?[\w+\-* ]+\]?)\s*,\s*(?P<src>\[?[\w+\-* ]+\]?)\s*;\s*ret$')
        n_extra = 0
        for line in out.splitlines():
            if ' : ' not in line:
                continue
            addr_str, instr = line.split(' : ', 1)
            try:
                addr = int(addr_str, 16)
            except ValueError:
                continue
            instr = instr.strip()
            if not instr.endswith('ret'):
                continue
            clean = re.sub(r'(qword|dword|word|byte) ptr ', '', instr)

            # 1) pure pop-chains of any length: pop A ; pop B ; ... ; ret
            if pop_re.match(clean):
                regs = re.findall(r'pop (\w+)', clean)
                if 2 <= len(regs) <= 6:          # 1-reg pops already covered above
                    varname = "POP_" + "_".join(r.upper() for r in regs)
                    if varname not in unique_gadgets:
                        unique_gadgets[varname] = (addr, instr)
                        n_extra += 1
                continue

            # 2) single memory write/read/arith gadget: OP dst, src ; ret
            if clean.count(';') == 1:
                m = arith_re.match(clean)
                if m:
                    op, dst, src = m.group('op'), m.group('dst').strip(), m.group('src').strip()
                    dst_mem, src_mem = '[' in dst, '[' in src
                    d = dst.strip('[]').upper().replace(' ', '')
                    s = src.strip('[]').upper().replace(' ', '')
                    if not re.fullmatch(_reg, dst.strip('[]'), re.I) and dst_mem:
                        # complex dst like [rax+0x10] — keep but sanitise name
                        d = re.sub(r'[^A-Z0-9]', '', d)
                    if op == 'mov' and dst_mem and not src_mem:
                        varname = f"WRITE_{d}_{s}"
                    elif op == 'mov' and src_mem and not dst_mem:
                        varname = f"READ_{d}_{s}"
                    elif op in ('xor', 'add', 'sub', 'or', 'and') and dst_mem:
                        varname = f"{op.upper()}W_{d}_{s}"   # arithmetic write-what-where
                    else:
                        continue
                    if varname not in unique_gadgets and n_extra < 60:
                        unique_gadgets[varname] = (addr, instr)
                        n_extra += 1
    except Exception:
        pass

    csu_info = detect_csu(elf, binary_path, objdump_text, unique_gadgets)

    # Build comment groups. CSU_POP/CSU_CALL live in unique_gadgets only so the
    # report table can show them; the detailed template lines come from csu_info
    # below — skip them here to avoid emitting each twice.
    general, reads, writes = [], [], []
    for varname, (addr, instr) in unique_gadgets.items():
        if varname in ('CSU_POP', 'CSU_CALL'):
            continue
        line = f"{varname} = {hex(addr)} # {instr}"
        if varname.startswith("READ_"):
            reads.append(line)
        elif varname.startswith("WRITE_") or re.match(r'(XORW|ADDW|SUBW|ORW|ANDW)_', varname):
            writes.append(line)
        else:
            general.append(line)

    if csu_info:
        general.append(f"CSU_POP  = {hex(csu_info['popper'])} # pop rbx ; pop rbp ; pop r12 ; pop r13 ; pop r14 ; pop r15 ; ret")
        general.append(f"CSU_CALL = {hex(csu_info['caller'])} # mov rdx,{csu_info['rdx_reg']} ; mov rsi,{csu_info['rsi_reg']} ; mov edi,{csu_info['rdi_reg']}d ; call [{csu_info['call_reg']}+rbx*8]")
        general.append(f"CSU_LAYOUT = ('{csu_info['rdx_reg']}', '{csu_info['rsi_reg']}', '{csu_info['rdi_reg']}', '{csu_info['call_reg']}')")

    if general:
        comments.append("# --- General Gadgets ---")
        comments.extend(general)
        comments.append("")
    if reads:
        comments.append("# --- Read Gadgets ---")
        comments.extend(reads)
        comments.append("")
    if writes:
        comments.append("# --- Write Gadgets ---")
        comments.extend(writes)
        comments.append("")
    if not comments:
        comments.append("No standard ROP gadgets found.")

    return unique_gadgets, comments, csu_info


def detect_csu(elf, binary_path, objdump_text, unique_gadgets):
    """Parse __libc_csu_init to recover the Ret2csu register layout."""
    if elf.arch != 'amd64':
        return None
    try:
        csu_asm = objdump_text or run_tool(['objdump', '-d', binary_path], timeout=20)
        if not csu_asm:
            return None
        in_csu, csu_lines = False, []
        for raw_line in csu_asm.splitlines():
            if '<__libc_csu_init>:' in raw_line:
                in_csu = True
                continue
            if in_csu:
                stripped = raw_line.strip()
                if stripped == '' or (stripped.startswith('0') and stripped.endswith('>:')):
                    break
                if '\t' in raw_line and ':' in raw_line:
                    instr_part = raw_line.split('\t')[-1].strip()
                    if instr_part:
                        csu_lines.append(instr_part)

        rdx_src = rsi_src = rdi_src = call_reg = None
        call_pattern = re.compile(
            r'call\s+(?:\*\(%?|QWORD PTR \[%?)(r1[2-9]\w*)(?:,|\+)%?rbx', re.IGNORECASE)
        for line in csu_lines:
            m_rdx = re.search(r'mov\s+%?(r1[2-9]\w*),\s*%?rdx|mov\s+%?rdx,\s*%?(r1[2-9]\w*)', line, re.I)
            m_rsi = re.search(r'mov\s+%?(r1[2-9]\w*),\s*%?rsi|mov\s+%?rsi,\s*%?(r1[2-9]\w*)', line, re.I)
            m_rdi = re.search(r'mov\s+%?(r1[2-9]\w*d),\s*%?edi|mov\s+%?edi,\s*%?(r1[2-9]\w*d)', line, re.I)
            m_call = call_pattern.search(line)
            if m_rdx:  rdx_src = (m_rdx.group(1) or m_rdx.group(2)).lower().rstrip('d')
            if m_rsi:  rsi_src = (m_rsi.group(1) or m_rsi.group(2)).lower().rstrip('d')
            if m_rdi:  rdi_src = (m_rdi.group(1) or m_rdi.group(2)).lower().rstrip('d')
            if m_call: call_reg = m_call.group(1).lower()

        popper_bytes = b'\x5b\x5d\x41\x5c\x41\x5d\x41\x5e\x41\x5f\xc3'
        popper_addr = next(elf.search(popper_bytes), None)

        # Find the caller block's entry = address of the `rdx = rdx_src` mov.
        # Only scan WITHIN __libc_csu_init, and disambiguate move direction:
        #   AT&T form `mov %r14,%rdx`  (src,dst — always has % sigils)
        #   Intel form `mov rdx,r14`   (dst,src — never has % sigils)
        # so we never match the opposite-direction `mov r14,rdx` / `mov %rdx,%r14`.
        caller_addr = None
        if popper_addr and rdx_src and rsi_src:
            in_csu2 = False
            for raw_line in csu_asm.splitlines():
                if '<__libc_csu_init>:' in raw_line:
                    in_csu2 = True
                    continue
                if not in_csu2:
                    continue
                stripped = raw_line.strip()
                if stripped == '' or (stripped.startswith('0') and stripped.endswith('>:')):
                    break
                if '\t' not in raw_line:
                    continue
                parts = raw_line.split('\t')
                if len(parts) < 3:
                    continue
                instr = parts[-1].strip()
                if re.search(rf'mov\s+%{rdx_src},\s*%rdx\b', instr) or \
                   re.search(rf'mov\s+rdx,\s*{rdx_src}\b', instr):
                    try:
                        caller_addr = int(parts[0].strip().rstrip(':'), 16)
                    except ValueError:
                        pass
                    break

        if popper_addr and caller_addr and rdx_src and rsi_src and rdi_src and call_reg:
            POP_ORDER = ['rbx', 'rbp', 'r12', 'r13', 'r14', 'r15']
            info = {
                'popper': popper_addr, 'caller': caller_addr,
                'rdx_reg': rdx_src, 'rsi_reg': rsi_src, 'rdi_reg': rdi_src,
                'call_reg': call_reg, 'pop_order': POP_ORDER,
                'slot': dict(zip(POP_ORDER, range(6))),
            }
            unique_gadgets['CSU_POP'] = (popper_addr, "pop rbx;rbp;r12;r13;r14;r15;ret")
            unique_gadgets['CSU_CALL'] = (caller_addr, "csu call block")
            return info
    except Exception:
        pass
    return None
