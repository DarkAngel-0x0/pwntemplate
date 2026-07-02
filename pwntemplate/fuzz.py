# Auto-split from pwn_template_gen.py — part of the pwntemplate package.
import os, re, subprocess, sys


def run_fmtstr_fuzz(binary_path, workdir, num=40, prompt=None, sequence=None):
    """
    Drive auto_fuzzer.py against the LOCAL binary to map the format-string
    leak layout and, crucially, find the INPUT OFFSET (the %N$p index where
    our own input lands — the number you need for arbitrary read/write).

    Returns a dict: {'offset': int|None, 'map': str, 'notable': {..}}.
    Uses NO AI tokens — pure runtime probing. Saves fmtstr_map.txt in workdir.
    """
    fuzzer = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fuzzer.py")
    if not os.path.exists(fuzzer):
        return {'offset': None, 'map': '', 'notable': {}}
    cmd = [sys.executable, fuzzer, os.path.abspath(binary_path), '-n', str(num)]
    if prompt:
        cmd += ['--prompt', prompt]
    if sequence:
        cmd += ['--sequence', sequence]
    try:
        proc = subprocess.run(cmd, cwd=workdir, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, timeout=max(60, num * 3))
        out = proc.stdout.decode('utf-8', errors='ignore')
    except Exception as e:
        return {'offset': None, 'map': f'[fuzzer error] {e}', 'notable': {}}

    # Strip ANSI colour codes the fuzzer emits so parsing/saving is clean.
    clean = re.sub(r'\x1b\[[0-9;]*m', '', out)
    try:
        with open(os.path.join(workdir, 'fmtstr_map.txt'), 'w') as f:
            f.write(clean)
    except Exception:
        pass

    offset = None
    notable = {}
    for line in clean.splitlines():
        m = re.search(r'Index %(\d+)\$p', line)
        if not m:
            continue
        idx = int(m.group(1))
        if 'INPUT OFFSET' in line and offset is None:
            offset = idx
        for tag in ('STACK CANARY', 'LIBC', 'PIE', 'HEAP', 'STACK ADDRESS'):
            if tag in line and tag not in notable:
                notable[tag] = idx
    return {'offset': offset, 'map': clean, 'notable': notable}
