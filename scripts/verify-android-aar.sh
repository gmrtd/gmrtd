#!/usr/bin/env bash
#
# Verifies the native libraries packaged in the Android AAR:
#   - exactly the expected ABIs are present under jni/
#   - each library is an ELF file of the right class and machine
#   - 64-bit ABIs: every PT_LOAD segment is aligned to >= 16 KB (0x4000)
#   - 32-bit ABIs: every PT_LOAD segment is aligned to 4 KB (0x1000)
#
# Usage: scripts/verify-android-aar.sh <file.aar> <abi>...
# Set READELF to choose the readelf binary (readelf or llvm-readelf).

set -euo pipefail

if [ $# -lt 2 ]; then
	echo "usage: $0 <file.aar> <abi>..." >&2
	exit 2
fi

aar=$1
shift
expected_abis=$(printf '%s\n' "$@" | sort)

readelf=${READELF:-}
if [ -z "$readelf" ]; then
	readelf=$(command -v readelf || command -v llvm-readelf || true)
fi
if [ -z "$readelf" ]; then
	echo "error: readelf or llvm-readelf is required (or set READELF)" >&2
	exit 2
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
unzip -q "$aar" -d "$tmp"

failed=0
fail() {
	echo "FAIL: $*" >&2
	failed=1
}

actual_abis=$(find "$tmp/jni" -mindepth 1 -maxdepth 1 -type d -exec basename {} \; 2>/dev/null | sort)
if [ "$actual_abis" != "$expected_abis" ]; then
	fail "ABIs are [$(echo $actual_abis)], expected [$(echo $expected_abis)]"
fi

for abi in $actual_abis; do
	case $abi in
	arm64-v8a)   class=ELF64 machine=AArch64 ;;
	x86_64)      class=ELF64 machine=X86-64 ;;
	armeabi-v7a) class=ELF32 machine=ARM ;;
	x86)         class=ELF32 machine=80386 ;;
	*)           fail "$abi: unknown ABI"; continue ;;
	esac

	if [ ! -f "$tmp/jni/$abi/libgojni.so" ]; then
		fail "$abi: libgojni.so is missing"
	fi

	for so in "$tmp/jni/$abi"/*.so; do
		[ -f "$so" ] || continue
		name="jni/$abi/$(basename "$so")"

		if ! header=$("$readelf" -hW "$so" 2>&1) || ! segments=$("$readelf" -lW "$so" 2>&1); then
			fail "$name: not a readable ELF file"
			continue
		fi
		echo "== $name ($class expected)"
		echo "$segments" | grep -E '^ *(Type|LOAD) ' || true

		grep -Eq "Class: +$class\$" <<<"$header" || fail "$name: not $class"
		grep -Eq "Machine: .*$machine" <<<"$header" || fail "$name: machine is not $machine"

		# The alignment is the last column of each LOAD row.
		aligns=$(awk '$1 == "LOAD" { print $NF }' <<<"$segments")
		if [ -z "$aligns" ]; then
			fail "$name: no LOAD segments"
		fi
		for align in $aligns; do
			if [ $class = ELF64 ] && ((align < 0x4000)); then
				fail "$name: LOAD alignment $align is below 0x4000 (build with Android NDK r28 or later)"
			elif [ $class = ELF32 ] && ((align != 0x1000)); then
				fail "$name: LOAD alignment $align is not 0x1000"
			fi
		done
	done
done

if [ $failed -ne 0 ]; then
	echo ">> $aar failed verification" >&2
	exit 1
fi
echo ">> $aar verified"
