"""Optional-dependency shims: pwntools (required) and rich (optional)."""
import sys

# ── pwntools (required) ───────────────────────────────────────────────────
try:
    from pwn import ELF, ROP, context, Ret2dlresolvePayload
except ImportError:  # pragma: no cover
    print("[-] pwntools is not installed. Install it with: pip install pwntools")
    sys.exit(1)

# ── rich (optional pretty output) ─────────────────────────────────────────
try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.text import Text
    from rich import box
    _RICH = True
except ImportError:  # pragma: no cover
    Console = Table = Panel = Text = box = None
    _RICH = False

_console = Console() if _RICH else None


def _log(msg, style="cyan"):
    """Print a status line; literal brackets ([AI], [repair]) render verbatim."""
    if _RICH:
        _console.print(msg, style=style, markup=False, highlight=False)
    else:
        print(msg)
