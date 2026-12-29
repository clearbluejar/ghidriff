#!/bin/sh
# Rebuild the control-flow-only fixture (macOS with Xcode). The binaries are committed so CI needs no toolchain.
set -e
cd "$(dirname "$0")"
mkdir -p bin
CC="xcrun clang -arch arm64 -O0"
$CC -o bin/ctrlflow.base ctrlflow.c
$CC -o bin/ctrlflow.same ctrlflow.c
$CC -DWRITE_FIRST -o bin/ctrlflow.order ctrlflow.c
$CC -DUSER_FIRST -o bin/ctrlflow.calls ctrlflow.c
# stripped copies: the static callees lose their names
for v in base calls; do
    cp bin/ctrlflow.$v bin/ctrlflow.$v.strip
    xcrun strip -x bin/ctrlflow.$v.strip
done
python3 patch.py bin/ctrlflow.base bin/ctrlflow.jump jump
python3 patch.py bin/ctrlflow.base bin/ctrlflow.callswap callswap
python3 patch.py bin/ctrlflow.base.strip bin/ctrlflow.callswap.strip callswap
xcrun clang --version | head -1 > bin/TOOLCHAIN
