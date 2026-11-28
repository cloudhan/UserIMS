#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"

cd "$ROOT_DIR"
bazel build //android-ims:UserIms

rm -f "$SCRIPT_DIR/UserIms.apk"
cp -f bazel-bin/android-ims/UserIms.apk "$SCRIPT_DIR/UserIms.apk"
chmod 644 "$SCRIPT_DIR/UserIms.apk"

zipalign -c -p 4 "$SCRIPT_DIR/UserIms.apk"
apksigner verify --verbose "$SCRIPT_DIR/UserIms.apk"
ls -lh "$SCRIPT_DIR/UserIms.apk"
