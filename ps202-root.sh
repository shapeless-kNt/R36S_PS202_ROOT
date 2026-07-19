set -Eeuo pipefail
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CORE="$ROOT_DIR/tools/ps202_toolkit.py"
if command -v python3 >/dev/null 2>&1; then
    PYTHON="$(command -v python3)"
elif command -v python >/dev/null 2>&1; then
    PYTHON="$(command -v python)"
else
    printf 'Python 3.9 or newer is required.\n' >&2
    exit 1
fi
"$PYTHON" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3,9) else 1)'
if [[ ! -f "$CORE" ]]; then
    printf 'Toolkit core not found: %s\n' "$CORE" >&2
    exit 1
fi
exec "$PYTHON" "$CORE" "$@"
