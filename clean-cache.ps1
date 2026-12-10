#!/usr/bin/env pwsh
# Clean the Go build and test caches.
#
# Delegates to the build tool so there is one implementation on every platform.
$ErrorActionPreference = 'Stop'
Push-Location (Split-Path -Parent $MyInvocation.MyCommand.Path)
try {
    & go run ./tools/build -clean-cache
    exit $LASTEXITCODE
}
finally {
    Pop-Location
}