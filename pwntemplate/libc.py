# Auto-split from pwn_template_gen.py — part of the pwntemplate package.
import re
from .tools import run_tool


def get_libc_path(binary_path):
    """Run ldd on the binary and extract the real libc.so.6 path."""
    out = run_tool(['ldd', binary_path], timeout=15)
    match = re.search(r'libc\.so\.\d+\s*=>\s*(\S+)', out)
    return match.group(1) if match else None


def parse_one_gadget(libc_path):
    """
    Run one_gadget (full mode) and parse each candidate WITH its constraints,
    so we can tell the user/AI exactly which registers/memory must be NULL.
    Returns (list_of_gadgets, raw_text). Each gadget:
        {'offset': int, 'call': 'execve("/bin/sh", r15, r12)', 'constraints': [...]}
    """
    raw = run_tool(['one_gadget', libc_path], timeout=25)
    if not raw:
        return [], ''
    raw = re.sub(r'\x1b\[[0-9;]*m', '', raw)          # strip ANSI colour
    gadgets, cur = [], None
    for line in raw.splitlines():
        s = line.rstrip()
        m = re.match(r'^(0x[0-9a-f]+)\s+(.*execve.*|.*)$', s.strip())
        if re.match(r'^0x[0-9a-f]+\s', s.strip()):
            if cur:
                gadgets.append(cur)
            cur = {'offset': int(s.strip().split()[0], 16),
                   'call': s.strip().split(None, 1)[1] if len(s.strip().split(None, 1)) > 1 else '',
                   'constraints': []}
        elif cur is not None:
            t = s.strip()
            if not t or t.lower().startswith('constraints'):
                continue
            cur['constraints'].append(t)
    if cur:
        gadgets.append(cur)
    return gadgets, raw
