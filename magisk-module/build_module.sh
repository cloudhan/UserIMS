#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
OUT_ZIP="$SCRIPT_DIR/userims-magisk.zip"

cd "$ROOT_DIR"
bazel build //magisk-module:userims_magisk

rm -f "$ROOT_DIR/android-ims/UserIms.apk" "$OUT_ZIP"
cp -f bazel-bin/android-ims/UserIms.apk "$ROOT_DIR/android-ims/UserIms.apk"
cp -f bazel-bin/magisk-module/userims-magisk.zip "$OUT_ZIP"
chmod 644 "$ROOT_DIR/android-ims/UserIms.apk" "$OUT_ZIP"

zipalign -c -p 4 "$ROOT_DIR/android-ims/UserIms.apk"
apksigner verify --verbose "$ROOT_DIR/android-ims/UserIms.apk"
unzip -l "$OUT_ZIP"
ls -lh "$OUT_ZIP"
