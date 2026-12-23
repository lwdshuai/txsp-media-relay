#!/usr/bin/env bash
set -e
ZIPALIGN=~/Library/Android/sdk/build-tools/36.1.0/zipalign
APKSIGNER=~/Library/Android/sdk/build-tools/36.1.0/apksigner
KEYSTORE=~/.android/debug.keystore
BASE="$(cd "$(dirname "$0")/.." && pwd)"

for name in "$@"; do
  echo "=== Building $name ==="
  apktool b "$BASE/patch_work/$name" -o "$BASE/dist/${name}.unsigned.apk"
  $ZIPALIGN -f -p 4 "$BASE/dist/${name}.unsigned.apk" "$BASE/dist/${name}.aligned.apk"
  $APKSIGNER sign --ks "$KEYSTORE" --ks-pass pass:android --key-pass pass:android \
    --out "$BASE/dist/${name}_patched.apk" "$BASE/dist/${name}.aligned.apk"
  rm -f "$BASE/dist/${name}.unsigned.apk" "$BASE/dist/${name}.aligned.apk"
  ls -lh "$BASE/dist/${name}_patched.apk"
done
