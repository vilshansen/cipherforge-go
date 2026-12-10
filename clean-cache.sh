#!/usr/bin/env bash
# Clean the Go build and test caches.
#
# Delegates to the build tool so there is one implementation on every platform.
set -euo pipefail
cd "$(dirname "$0")"
exec go run ./tools/build -clean-cache