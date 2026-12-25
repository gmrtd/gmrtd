#!/usr/bin/env bash
#
# Verifies the native libraries packaged in the Android AAR:
#   - exactly the expected ABIs are present under jni/
#   - each library is an ELF file of the right class and machine
#   - 64-bit ABIs: every PT_LOAD segment is aligned to >= 16 KB (0x4000)
#   - 32-bit ABIs: every PT_LOAD segment is aligned to 4 KB (0x1000)
#
# Usage: scripts/verify-android-aar.sh <file.aar> <abi>...
#
# Set READELF to choose the readelf binary. Otherwise the script uses readelf or
# llvm-readelf from PATH, and failing that the llvm-readelf in the Android NDK,
# since macOS has neither of its own.

set -euo pipefail

if [ $# -lt 2 ]; then
	echo "usage: $0 <file.aar> <abi>..." >&2
	exit 2
fi

aar=$1
shift
expected_abis=$(printf '%s\n' "$@" | sort)

# Prints the llvm-readelf of the NDK that gomobile builds with: ANDROID_NDK_HOME,
# or else the newest NDK in the Android SDK, which is ANDROID_HOME or its default
# location. Prints nothing if there is none.
ndk_readelf() {
	local ndk=${ANDROID_NDK_HOME:-}
	if [ -z "$ndk" ]; then
		local sdk=${ANDROID_HOME:-} dir newest
		if [ -z "$sdk" ]; then
			case $(uname -s) in
			Darwin) sdk=${HOME:-}/Library/Android/sdk ;;
			*)      sdk=${HOME:-}/Android/Sdk ;;
			esac
		fi
		# The NDK directories are named by version, such as 29.0.14033849.
		newest=$(for dir in "$sdk"/ndk/*/; do
			if [ -d "$dir" ]; then basename "$dir"; fi
		done | sort -t. -k1,1n -k2,2n -k3,3n | tail -1)
		[ -n "$newest" ] || return 0
		ndk=$sdk/ndk/$newest
	fi

	local candidate
	for candidate in "$ndk"/toolchains/llvm/prebuilt/*/bin/llvm-readelf; do
		if [ -x "$candidate" ]; then
			echo "$candidate"
			return 0
		fi
	done
}

readelf=${READELF:-}
if [ -z "$readelf" ]; then
	readelf=$(command -v readelf || command -v llvm-readelf || ndk_readelf)
fi
if [ -z "$readelf" ]; then
	echo "error: no readelf found: put readelf or llvm-readelf on PATH, set READELF, or set ANDROID_NDK_HOME to an NDK" >&2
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

# An AAR without jni/ has no ABIs, which the comparison below reports.
actual_abis=
if [ -d "$tmp/jni" ]; then
	actual_abis=$(find "$tmp/jni" -mindepth 1 -maxdepth 1 -type d -exec basename {} \; | sort)
fi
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
