# Auto-split from pwn_template_gen.py — part of the pwntemplate package.
import os
from ._compat import _RICH, _console, Table, Panel, Text, box


def print_analysis_report(rd, elf):
    c = _console
    name = os.path.basename(elf.path)
    relro = elf.relro or 'None'
    arch_str = f"{elf.arch} / {'PIE' if elf.pie else 'No-PIE'} / RELRO:{relro}"
    techs = rd.get('technique_results', {})

    if not _RICH:
        print(f"\n=== PWN REPORT: {name} ===")
        print(f"Arch: {arch_str}")
        for k, v in rd.get('strings', {}).items():
            print(f"  {k}: {hex(v) if v else 'NOT FOUND'}")
        for k, info in rd.get('functions', {}).items():
            print(f"  {k}: {hex(info[1]) if info else 'NOT FOUND'}")
        print("  -- Techniques --")
        for k, res in techs.items():
            mark = '[+]' if res['ok'] else '[-]'
            print(f"  {mark} {k}: {res['reason']}")
        return

    c.print()
    c.rule(f"[bold magenta] PWN ANALYSIS REPORT  »  {name} [/]", style="magenta")
    c.print(f"  [cyan]Arch:[/] {arch_str}\n")

    def _row_prot(label, good, good_txt, bad_txt, warn=False):
        if good:
            return label, Text(f"✔  {good_txt}", style="green")
        style = "yellow" if warn else "red"
        icon = "⚠" if warn else "✘"
        return label, Text(f"{icon}  {bad_txt}", style=style)

    t = Table(title="Protections", box=box.SIMPLE_HEAD, show_header=False, pad_edge=False, min_width=58)
    t.add_column("name", style="dim", width=30)
    t.add_column("value", width=44)
    t.add_row(*_row_prot("NX (No eXecute)", rd.get('nx'), "Enabled", "Disabled — shellcode injectable", warn=True))
    t.add_row(*_row_prot("PIE", elf.pie, "Enabled", "Disabled — fixed addresses", warn=True))
    t.add_row(*_row_prot("Stack Canary", rd.get('canary'), "Present", "Absent — no canary to bypass", warn=True))
    if relro == 'Full':
        t.add_row("RELRO", Text("✔  Full — GOT read-only", style="green"))
    elif relro == 'Partial':
        t.add_row("RELRO", Text("⚠  Partial — GOT writable", style="yellow"))
    else:
        t.add_row("RELRO", Text("✘  None — GOT fully writable", style="red"))
    sc = rd.get('seccomp', {})
    if sc.get('present'):
        msg = "⚠  Present" + (" — execve BLOCKED (ORW only)" if sc.get('blocks_execve') else " — filter active")
        t.add_row("seccomp", Text(msg, style="yellow"))
    c.print(Panel(t, border_style="magenta"))

    # Strings
    ts = Table(title="Useful Strings", box=box.SIMPLE_HEAD, show_header=True, pad_edge=False, min_width=58)
    ts.add_column("String", style="cyan", width=18)
    ts.add_column("Address", style="yellow", width=18)
    ts.add_column("Inside Function", width=26)
    for label, addr in rd.get('strings', {}).items():
        fn_name = rd.get('string_func', {}).get(label, '')
        if addr:
            ts.add_row(label, hex(addr), Text(fn_name or '?', style="green" if fn_name else "dim"))
        else:
            ts.add_row(label, Text("not found", style="red"), "—")
    c.print(Panel(ts, border_style="cyan"))

    # Functions
    tf = Table(title="Key Functions", box=box.SIMPLE_HEAD, show_header=True, pad_edge=False, min_width=58)
    tf.add_column("Function", style="cyan", width=14)
    tf.add_column("Source", style="dim", width=6)
    tf.add_column("Address", style="yellow", width=18)
    for fname, info in rd.get('functions', {}).items():
        if info:
            src, addr = info
            tf.add_row(fname, src, Text(hex(addr), style="green"))
        else:
            tf.add_row(fname, "—", Text("not found", style="red"))
    c.print(Panel(tf, border_style="cyan"))

    # Gadgets
    tg = Table(title="ROP Gadgets", box=box.SIMPLE_HEAD, show_header=True, pad_edge=False, min_width=58)
    tg.add_column("Gadget", style="cyan", width=22)
    tg.add_column("Address", style="yellow", width=18)
    for gname, gaddr in rd.get('gadgets', {}).items():
        if gaddr is not None:
            tg.add_row(gname, Text(hex(gaddr), style="green"))
        else:
            tg.add_row(gname, Text("not found", style="red"))
    c.print(Panel(tg, border_style="blue"))

    # Techniques — now with verified prerequisites + reasons
    tt = Table(title="Exploitation Technique Checklist (verified)", box=box.SIMPLE_HEAD,
               show_header=True, pad_edge=False, min_width=58)
    tt.add_column("Technique", style="cyan", width=18)
    tt.add_column("Status", width=8)
    tt.add_column("Why / what's missing", style="dim", width=54)
    label_map = [
        ('ret2libc', 'ret2libc'), ('ret2plt', 'ret2plt leak'), ('ret2csu', 'ret2csu'),
        ('srop', 'SROP'), ('one_gadget', 'one_gadget'), ('shellcode', 'Shellcode (NX off)'),
        ('mprotect', 'mprotect RWX'),
        ('orw', 'ORW chain'), ('got_overwrite', 'GOT overwrite'),
        ('ret2dlresolve', 'ret2dlresolve'), ('fmtstr', 'Format String'),
    ]
    for key, label in label_map:
        res = techs.get(key)
        if not res:
            continue
        if res['ok']:
            tt.add_row(label, Text("✔ YES", style="bold green"), res['reason'])
        else:
            tt.add_row(label, Text("✘ NO", style="red"), res['reason'])
    c.print(Panel(tt, border_style="magenta"))
    c.rule(style="magenta")
    c.print()
