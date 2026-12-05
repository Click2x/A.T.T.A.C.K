#!/usr/bin/env bash
# A.T.T.A.C.K. bootstrap for Linux/macOS. Re-run any time: it self-updates via git pull.
set -euo pipefail
REPO="${ATTACK_REPO:-https://github.com/Click2x/a.t.t.a.c.k.git}"
DEST="${ATTACK_HOME:-$HOME/.attack}"

command -v git >/dev/null || { echo "git is required (install it, then re-run)"; exit 1; }
PY=$(command -v python3.13 || command -v python3.12 || command -v python3.11 || command -v python3 || true)
[ -n "$PY" ] || { echo "Python 3.11+ is required"; exit 1; }
"$PY" -c 'import sys; sys.exit(sys.version_info < (3,11))' || { echo "Python 3.11+ required"; exit 1; }

if [ -d "$DEST/.git" ]; then git -C "$DEST" pull --ff-only; else git clone "$REPO" "$DEST"; fi
[ -d "$DEST/.venv" ] || "$PY" -m venv "$DEST/.venv"
"$DEST/.venv/bin/pip" install -q -e "$DEST"
mkdir -p "$HOME/.local/bin"
ln -sf "$DEST/.venv/bin/attack" "$HOME/.local/bin/attack"
echo "Installed. Ensure ~/.local/bin is on PATH, then run: attack doctor --install"
