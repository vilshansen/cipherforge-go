#!/usr/bin/env bash
# Cipherforge build entry point.
#
# The implementation lives in tools/build (a Go program) so Windows and Unix
# builds share one code path and cannot drift apart. This script only locates the
# repository and forwards every argument.
#
#   ./build-all.sh                        # all targets, tests, packaging
#   ./build-all.sh --platforms linux/amd64
#   ./build-all.sh --race --vendor
#   ./build-all.sh --help
set -euo pipefail
cd "$(dirname "$0")"
exec go run ./tools/build "$@"
