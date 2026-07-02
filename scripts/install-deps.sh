#!/usr/bin/env bash
# Install the external tools pwntemplate uses. Idempotent: anything already on
# PATH is skipped. Safe to re-run. Needs sudo for apt/gem system installs.
set -u

green() { printf '\033[32m%s\033[0m\n' "$*"; }
yellow(){ printf '\033[33m%s\033[0m\n' "$*"; }
red()   { printf '\033[31m%s\033[0m\n' "$*"; }
have()  { command -v "$1" >/dev/null 2>&1; }

SUDO=""
[ "$(id -u)" -ne 0 ] && have sudo && SUDO="sudo"

APT=""; GEM=""; PIP=""
have apt-get && APT="$SUDO apt-get"
have gem     && GEM="$SUDO gem"
have pip3 && PIP="pip3" || { have pip && PIP="pip"; }

green "== pwntemplate dependency installer =="
[ -z "$APT" ] && yellow "!! no apt-get found — install radare2/seccomp-tools/gdb manually for your distro"

apt_pkg() {  # apt_pkg <cmd-to-check> <apt-package>
    have "$1" && { green "  ok   $1"; return; }
    [ -z "$APT" ] && { yellow "  skip $1 (no apt)"; return; }
    yellow "  apt  installing $2 ..."; $APT update -qq >/dev/null 2>&1; $APT install -y "$2" >/dev/null 2>&1 \
        && green "  ok   $1" || red "  FAIL $1 ($2)"
}

gem_pkg() {  # gem_pkg <cmd-to-check> <gem-name>
    have "$1" && { green "  ok   $1"; return; }
    [ -z "$GEM" ] && { yellow "  skip $1 (no ruby/gem — run: $APT install -y ruby ruby-dev)"; return; }
    yellow "  gem  installing $2 ..."; $GEM install "$2" >/dev/null 2>&1 \
        && green "  ok   $1" || red "  FAIL $1 ($2) — need ruby-dev + build tools"
}

pip_pkg() {  # pip_pkg <cmd-to-check> <pip-name>
    have "$1" && { green "  ok   $1"; return; }
    [ -z "$PIP" ] && { yellow "  skip $1 (no pip)"; return; }
    yellow "  pip  installing $2 ..."; $PIP install -q "$2" >/dev/null 2>&1 \
        && green "  ok   $1" || red "  FAIL $1 ($2)"
}

# ── system tools (apt) ──────────────────────────────────────────────
apt_pkg objdump  binutils
apt_pkg gdb      gdb
apt_pkg radare2  radare2
apt_pkg checksec checksec

# ── ruby gems ───────────────────────────────────────────────────────
if ! have gem; then
    [ -n "$APT" ] && { yellow "  apt  installing ruby (for gems) ..."; $APT install -y ruby ruby-dev build-essential >/dev/null 2>&1; have gem && GEM="$SUDO gem"; }
fi
gem_pkg one_gadget    one_gadget
gem_pkg seccomp-tools seccomp-tools

# ── python tools ────────────────────────────────────────────────────
pip_pkg ROPgadget ROPgadget

echo
green "Done. Verifying:"
for t in objdump gdb radare2 checksec one_gadget seccomp-tools ROPgadget; do
    if have "$t"; then green "  ✔ $t"; else red "  ✘ $t (optional — related features degrade gracefully)"; fi
done
