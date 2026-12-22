#!/usr/bin/env bash
set -euo pipefail

# Clean up removed legacy files and unused drawables from earlier versions
rm -rf app/src/main/java/com/nullshield/dns/shizuku \
       app/src/main/aidl \
       app/src/main/res/layout/sheet_routing_mode.xml \
       app/src/main/res/drawable/ic_shizuku.xml \
       app/src/main/res/drawable/bg_icon_badge_blue.xml \
       app/src/main/res/drawable/bg_pill_mode.xml \
       app/src/main/res/drawable/bg_sheet_handle.xml \
       app/src/main/res/drawable/ic_chevron_down.xml

if [ ! -f "signing/nullshield.jks" ]; then
  echo "ERROR: Missing signing/nullshield.jks in repository!"
  exit 1
fi

export SIGNING_KEYSTORE_PATH="$PWD/signing/nullshield.jks"
echo "=== FIXED SIGNING KEYSTORE VERIFICATION ==="
keytool -list -v -keystore "$SIGNING_KEYSTORE_PATH" -storepass "NullShield2026!" -alias "nullshield" | grep -iE "alias name|owner|valid from|sha256"

VERSION_NAME=$(grep -oP 'versionName\s*=\s*"\K[^"]+' app/build.gradle.kts || echo "3.10.0")
VERSION_CODE=$(grep -oP 'versionCode\s*=\s*\K[0-9]+' app/build.gradle.kts || echo "48")
APK_NAME="NullShield-v${VERSION_NAME}-b${VERSION_CODE}"

echo "Building ${APK_NAME} with fixed NullShield release key..."
gradle assembleRelease --stacktrace --no-daemon

APK_SRC=$(find app/build/outputs/apk/release -name "*.apk" | head -n 1)
if [ -z "$APK_SRC" ]; then
  echo "ERROR: No release APK found!"
  exit 1
fi

mkdir -p dist
cp "$APK_SRC" "dist/${APK_NAME}.apk"
ls -lh dist/

if [ -n "${GITHUB_OUTPUT:-}" ]; then
  echo "apk_name=${APK_NAME}" >> "$GITHUB_OUTPUT"
fi
