#!/bin/sh
# The node for Android on Linux (F-Droid's build server, or a container):
# built with the NDK for each ABI into net/src/main/jniLibs, as
# build-apk.ps1 does on Windows. Gradle then makes the APK:
#
#     clients/android/build-native.sh [arm64-v8a armeabi-v7a x86_64]
#     cd clients/android && ./gradlew assembleRelease [-Pfdroid]
#
# Needs the NDK ($ANDROID_NDK_HOME, or the newest in $ANDROID_HOME/ndk) and
# rustup with the targets aarch64-linux-android, armv7-linux-androideabi and
# x86_64-linux-android.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
VORK=$(cd "$HERE/../.." && pwd)
NDK=${ANDROID_NDK_HOME:-${ANDROID_NDK:-$(ls -d "${ANDROID_HOME:-$HOME/Android/Sdk}"/ndk/* 2>/dev/null | sort -V | tail -1)}}
[ -d "$NDK" ] || { echo "no NDK: set ANDROID_NDK_HOME" >&2; exit 1; }
BIN=$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin
API=26
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$VORK/target/android}
[ $# -gt 0 ] || set -- arm64-v8a armeabi-v7a x86_64

# Only the ABIs asked for go into the APK.
JNI=$HERE/net/src/main/jniLibs
rm -rf "$JNI"
for abi in "$@"; do
	case $abi in
		arm64-v8a) triple=aarch64-linux-android clang=aarch64-linux-android ;;
		armeabi-v7a) triple=armv7-linux-androideabi clang=armv7a-linux-androideabi ;;
		x86_64) triple=x86_64-linux-android clang=x86_64-linux-android ;;
		*) echo "unknown ABI $abi" >&2; exit 1 ;;
	esac
	var=$(echo "$triple" | tr 'a-z-' 'A-Z_')
	under=$(echo "$triple" | tr '-' '_')
	export "CARGO_TARGET_${var}_LINKER=$BIN/$clang$API-clang"
	export "CC_$under=$BIN/$clang$API-clang"
	export "CXX_$under=$BIN/$clang$API-clang++"
	export "AR_$under=$BIN/llvm-ar"
	echo "== $abi ($triple)"
	cargo build --release --locked --target "$triple" --manifest-path "$VORK/Cargo.toml" -p vork
	# A program, named as a library so Android extracts it where it may run.
	mkdir -p "$JNI/$abi"
	cp "$CARGO_TARGET_DIR/$triple/release/vork" "$JNI/$abi/libvork.so"
	"$BIN/llvm-strip" "$JNI/$abi/libvork.so"
done
