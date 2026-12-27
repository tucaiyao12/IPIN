#!/bin/sh
# IPIN radio probe APK build (manual javac -> d8 -> aapt2 -> sign).
set -e
cd "$(dirname "$0")"
TOOLS=${TOOLS:-$HOME/workspace/tools}
export JAVA_HOME=$TOOLS/jdk-17.0.21.1+2
export PATH=$JAVA_HOME/bin:$PATH
BT=$TOOLS/android-sdk/build-tools/34.0.0
AJAR=$TOOLS/android-sdk/platforms/android-34/android.jar
rm -rf build && mkdir -p build/classes
javac -encoding UTF-8 -source 17 -target 17 -cp "$AJAR" \
  -d build/classes src/org/ipin/probe/*.java
"$BT/d8" --lib "$AJAR" --output build build/classes/org/ipin/probe/*.class
"$BT/aapt2" link -o build/probe-unsigned.apk -I "$AJAR" \
  --manifest AndroidManifest.xml --min-sdk-version 26 \
  --target-sdk-version 34
cd build && zip -q probe-unsigned.apk classes.dex && cd ..
"$BT/zipalign" -f 4 build/probe-unsigned.apk build/probe-aligned.apk
"$BT/apksigner" sign --ks ../../apk/ipin-debug.keystore \
  --ks-pass pass:android --key-pass pass:android \
  --out ipin-probe.apk build/probe-aligned.apk
"$BT/apksigner" verify ipin-probe.apk && echo "apksigner verify OK"
ls -l ipin-probe.apk
