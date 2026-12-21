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
       app/src/main/res/drawable/ic_chevron_down.xml \
       signing/nullshield.jks \
       signing/hudbrowser-release.jks

if [ -z "${KEYSTORE_BASE64:-}" ]; then
  echo "ERROR: Missing KEYSTORE_BASE64 secret! Configure KEYSTORE_BASE64 in GitHub Actions Secrets."
  exit 1
fi

echo "Decoding keystore from GitHub Secrets..."
mkdir -p signing
trap 'rm -f signing/secret.jks' EXIT
printf "%s" "$KEYSTORE_BASE64" | tr -d '[:space:]' | base64 --decode > signing/secret.jks
export SIGNING_KEYSTORE_PATH="$PWD/signing/secret.jks"

KS_PASS="${KEYSTORE_PASSWORD:-HudBrowser2026}"
KS_ALIAS="${KEY_ALIAS:-hudbrowser}"
echo "=== SIGNING KEYSTORE VERIFICATION ==="
keytool -list -v -keystore "$SIGNING_KEYSTORE_PATH" -storepass "$KS_PASS" -alias "$KS_ALIAS" | grep -iE "alias name|owner|valid from|sha256"

VERSION_NAME=$(grep -oP 'versionName\s*=\s*"\K[^"]+' app/build.gradle.kts || echo "3.2.0")
VERSION_CODE=$(grep -oP 'versionCode\s*=\s*\K[0-9]+' app/build.gradle.kts || echo "21")
APK_NAME="NullShield-v${VERSION_NAME}-b${VERSION_CODE}"

echo "Building ${APK_NAME}..."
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
