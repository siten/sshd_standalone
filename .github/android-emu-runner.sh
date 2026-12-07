#!/bin/sh
# Cargo runner for Android emulator tests via adb.
set -eu
bin="$1"
shift
adb push "$bin" /data/local/tmp/sshd_mesh_test
adb shell chmod +x /data/local/tmp/sshd_mesh_test
exec adb shell /data/local/tmp/sshd_mesh_test "$@"
