#!/bin/sh
# Build ipin-opt.apk only; never overwrites ipin.apk or build/.
# Same manifest/java/keystore as build-apk.sh; native = android opt
# binary, d8 --release, zip deflate level 9 (extractNativeLibs=true
# in manifest, so compressed .so is extracted at install).
set -e
cd "$(dirname "$0")"
TOOLS=${TOOLS:-$HOME/workspace/tools}
export JAVA_HOME=$TOOLS/jdk-17.0.21.1+2
export PATH=$JAVA_HOME/bin:$PATH
BT=$TOOLS/android-sdk/build-tools/34.0.0
AJAR=$TOOLS/android-sdk/platforms/android-34/android.jar
rm -rf build-opt && mkdir -p build-opt/classes build-opt/lib/arm64-v8a
cp ../android/ipin-android-opt build-opt/lib/arm64-v8a/libipin.so
javac -encoding UTF-8 -source 17 -target 17 -cp "$AJAR" \
  -d build-opt/classes src/org/ipin/node/*.java
"$BT/d8" --release --lib "$AJAR" --output build-opt \
  build-opt/classes/org/ipin/node/*.class
"$BT/aapt2" link -o build-opt/ipin-unsigned.apk -I "$AJAR" \
  --manifest AndroidManifest.xml --min-sdk-version 26 \
  --target-sdk-version 34
cd build-opt && zip -9 -q ipin-unsigned.apk classes.dex \
  lib/arm64-v8a/libipin.so && cd ..
"$BT/zipalign" -f 4 build-opt/ipin-unsigned.apk build-opt/ipin-aligned.apk
"$BT/apksigner" sign --ks ipin-debug.keystore --ks-pass pass:android \
  --key-pass pass:android --out ipin-opt.apk build-opt/ipin-aligned.apk
"$BT/apksigner" verify ipin-opt.apk && echo "apksigner verify OK"
ls -l ipin-opt.apk
sha256sum ipin-opt.apk build-opt/lib/arm64-v8a/libipin.so
