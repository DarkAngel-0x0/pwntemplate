"""ASCII banner shown on startup (rich-styled when available)."""
from ._compat import _RICH, _console, Panel, Text, box
from . import __version__

_ART = r"""
                       __                       __      __
   ______      ______ / /____  ____ ___  ____  / /___ _/ /____
  / __ \ | /| / / __ \/ __/ _ \/ __ `__ \/ __ \/ / __ `/ __/ _ \
 / /_/ / |/ |/ / / / / /_/  __/ / / / / / /_/ / / /_/ / /_/  __/
 / .___/|__/|__/_/ /_/\__/\___/_/ /_/ /_/ .___/_/\__,_/\__/\___/
/_/                                    /_/
"""

_TAG = "pwn analysis  •  verified techniques  •  AI-built exploits"


def print_banner():
    """Print the startup banner. No-op-safe if rich is missing."""
    if _RICH:
        art = Text(_ART, style="bold cyan")
        art.append(f"\n  v{__version__}   ", style="bold white")
        art.append(_TAG, style="dim")
        _console.print(Panel(art, box=box.HEAVY, border_style="cyan",
                             padding=(0, 2)))
    else:
        print(_ART)
        print(f"  v{__version__}   {_TAG}\n")
