#!/bin/sh
# Rhyax one-command installer: fetch the wheel, install it, activate enforcement.
# Usage:
#   curl -fsSL <install-url>/install.sh | sh          (with RHYAX_BASE_URL baked or set)
#   RHYAX_WHEEL=./rhyax-0.1.0-py3-none-any.whl sh install.sh
set -eu

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

if [ -n "${RHYAX_WHEEL:-}" ]; then
    cp "$RHYAX_WHEEL" "$TMP/rhyax.whl"
elif [ -n "${RHYAX_BASE_URL:-}" ]; then
    VERSION="${RHYAX_VERSION:-0.1.0}"
    echo "fetching rhyax $VERSION from $RHYAX_BASE_URL"
    curl -fsSL "$RHYAX_BASE_URL/rhyax-$VERSION-py3-none-any.whl" -o "$TMP/rhyax.whl"
else
    echo "set RHYAX_WHEEL (local wheel) or RHYAX_BASE_URL (distribution base)" >&2
    exit 2
fi

if command -v uv >/dev/null 2>&1; then
    uv tool install --force "$TMP/rhyax.whl"
elif command -v pipx >/dev/null 2>&1; then
    pipx install --force "$TMP/rhyax.whl"
else
    python3 -m pip install --user --force-reinstall "$TMP/rhyax.whl"
    if [ -d "$HOME/.local/bin" ]; then
        case ":$PATH:" in
            *":$HOME/.local/bin:"*) ;;
            *) export PATH="$HOME/.local/bin:$PATH" ;;
        esac
    fi
fi

rhyax block --client claude-code
echo
echo "Rhyax is active. Open a new shell and code in Claude as usual —"
echo "telemetry is neutralized, unknowns are dropped and reported."
echo "Check anytime with:  rhyax status"
echo "Revert anytime with:  rhyax unblock --client claude-code"
