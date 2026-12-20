#!/bin/sh
# Full check.  ZYM_ROOT must point at zymatik-master for the Python-side tests.
set -e
cd "$(dirname "$0")/.."
zig build test --summary all
zig build -Doptimize=ReleaseFast
python3 tests/test_prog.py
python3 tests/test_gps_prog.py
