#!/bin/sh
# Rebuild the end-to-end fixture in tests/fixtures/patchdemo.
#
# Needs clang, python3, IDA with Hex-Rays, and a Diaphora checkout:
#   IDAT=/path/to/idat DIAPHORA=/path/to/diaphora examples/patchdemo/build.sh
set -eu

: "${IDAT:?set IDAT to the idat binary}"
: "${DIAPHORA:?set DIAPHORA to a Diaphora checkout}"
PYTHON="${PYTHON:-python3}"
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
WORK="$(mktemp -d)"
OUT="${OUT:-$REPO/tests/fixtures/patchdemo}"

for version in 1.0 1.1; do
	patched=0
	[ "$version" = 1.1 ] && patched=1
	mkdir -p "$WORK/$version"
	clang -O1 -g0 -DPATCHED="$patched" -o "$WORK/$version/patchdemo" "$HERE/patchdemo.c"
	(
		cd "$WORK/$version"
		DIAPHORA_AUTO=1 DIAPHORA_EXPORT_FILE="$WORK/$version/patchdemo.sqlite" \
			DIAPHORA_USE_DECOMPILER=1 \
			"$IDAT" -A -S"$DIAPHORA/diaphora.py" -L"$WORK/$version/ida.log" patchdemo
	)
done

(cd "$WORK" && "$PYTHON" "$DIAPHORA/diaphora.py" \
	1.0/patchdemo.sqlite 1.1/patchdemo.sqlite -o results.diaphora)

rm -rf "$OUT"
mkdir -p "$OUT/1.0" "$OUT/1.1"
cp "$WORK/results.diaphora" "$OUT/"
for version in 1.0 1.1; do
	"$PYTHON" "$HERE/shrink_export.py" "$WORK/$version/patchdemo.sqlite" "$OUT/$version/patchdemo.sqlite"
done
echo "fixture written to $OUT (work files in $WORK)"
