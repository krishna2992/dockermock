#!/bin/sh
# Generate app2/lib/sysconst.py from the FreeBSD system headers.
#
# Usage: misc/gen_headers.sh [output.py]
#
# The output defines the same names as app2/lib/headers.py (plus SIZEOF_* /
# OFFSETOF_* values for checking the ctypes structs), with every value taken
# from the headers of the system this runs on. Re-run after a FreeBSD upgrade.
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
REPO_ROOT="$(dirname -- "$SCRIPT_DIR")"
OUT="${1:-$REPO_ROOT/app2/lib/sysconst.py}"
CC="${CC:-cc}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

"$CC" -Wall -o "$TMP_DIR/gen_headers" "$SCRIPT_DIR/gen_headers.c"
"$TMP_DIR/gen_headers" > "$TMP_DIR/sysconst.py"
mv "$TMP_DIR/sysconst.py" "$OUT"

echo "Wrote $OUT"
