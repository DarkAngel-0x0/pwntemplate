# Auto-split from pwn_template_gen.py — part of the pwntemplate package.
import os, re, subprocess, shutil


def run_tool(cmd, timeout=30):
    """Run a command, return decoded stdout (empty string on any failure)."""
    try:
        out = subprocess.check_output(cmd, stderr=subprocess.DEVNULL, timeout=timeout)
        return out.decode('utf-8', errors='ignore')
    except Exception:
        return ''


def have(tool):
    return shutil.which(tool) is not None


def find_containing_function(addr, objdump_text):
    """Return (func_name, func_start) of the function that contains `addr`."""
    if addr is None or not objdump_text:
        return None, None
    current, start = None, 0
    for line in objdump_text.splitlines():
        m = re.match(r'^([0-9a-f]+)\s+<([^>]+)>:', line.strip())
        if m:
            fa = int(m.group(1), 16)
            if current and start <= addr < fa:
                return current, start
            current, start = m.group(2), fa
    if current and addr >= start:
        return current, start
    return None, None
