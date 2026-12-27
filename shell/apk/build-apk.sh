#!/bin/sh
# Manual APK build (no Gradle: javac -> d8 -> aapt2 -> zipalign -> apksigner).
# Lightweight, single compile at a time. Native core = ../android/ipin-android-s
# packaged as lib/arm64-v8a/libipin.so so Android allows executing it.
set -e
cd "$(dirname "$0")"
TOOLS=${TOOLS:-$HOME/workspace/tools}
export JAVA_HOME=$TOOLS/jdk-17.0.21.1+2
export PATH=$JAVA_HOME/bin:$PATH
BT=$TOOLS/android-sdk/build-tools/34.0.0
AJAR=$TOOLS/android-sdk/platforms/android-34/android.jar
rm -rf build && mkdir -p build/classes build/lib/arm64-v8a
cp ../android/ipin-android-s build/lib/arm64-v8a/libipin.so
javac -encoding UTF-8 -source 17 -target 17 -cp "$AJAR" -d build/classes src/org/ipin/node/*.java
"$BT/d8" --lib "$AJAR" --output build build/classes/org/ipin/node/*.class
"$BT/aapt2" link -o build/ipin-unsigned.apk -I "$AJAR" \
  --manifest AndroidManifest.xml --min-sdk-version 26 --target-sdk-version 34
cd build && zip -q ipin-unsigned.apk classes.dex lib/arm64-v8a/libipin.so && cd ..
"$BT/zipalign" -f 4 build/ipin-unsigned.apk build/ipin-aligned.apk
if [ ! -f ipin-debug.keystore ]; then
  keytool -genkeypair -keystore ipin-debug.keystore -alias ipin \
    -keyalg RSA -keysize 2048 -validity 3650 \
    -storepass android -keypass android -dname "CN=IPIN Node,O=IPIN,C=CN"
fi
"$BT/apksigner" sign --ks ipin-debug.keystore --ks-pass pass:android \
  --key-pass pass:android --out ipin.apk build/ipin-aligned.apk
"$BT/apksigner" verify ipin.apk && echo "apksigner verify OK"
ls -l ipin.apk
sha256sum ipin.apk build/lib/arm64-v8a/libipin.so
