#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
command -v swift >/dev/null || { echo 'Install Swift 6.4 and add it to PATH.' >&2; exit 1; }
command -v xtool >/dev/null || { echo 'Install xtool from https://github.com/xtool-org/xtool/releases' >&2; exit 1; }
if [[ ${1-} == --sdk ]]; then
    [[ $# -ge 2 ]] || { echo 'Usage: ./build-ios.sh --sdk /path/to/Xcode.xip [--sign]' >&2; exit 1; }
    xtool sdk install "$2"
    shift 2
fi
swift test
xtool dev build --configuration release --ipa "$@"
