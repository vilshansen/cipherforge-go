#!/usr/bin/env pwsh
<#
.SYNOPSIS
    Cipherforge build entry point (Windows).

.DESCRIPTION
    Thin wrapper around tools/build, a Go program that is the single build
    implementation on every platform. The old PowerShell script duplicated the
    shell one and had already fallen behind it (no checksums, no source archive,
    no compression), so the logic now lives in one place.

.EXAMPLE
    ./build-all.ps1

.EXAMPLE
    ./build-all.ps1 -Platforms linux/amd64,darwin/arm64 -Race

.EXAMPLE
    ./build-all.ps1 -Help
#>
[CmdletBinding()]
param(
    [string]$Platforms = 'all',
    [string]$Version = $env:VERSION,
    [switch]$Vendor,
    [switch]$Race,
    [switch]$NoCompress,
    [switch]$SkipTests,
    [switch]$SkipIntegration,
    [int]$Jobs = 0,
    [switch]$Help
)

$ErrorActionPreference = 'Stop'

Push-Location (Split-Path -Parent $MyInvocation.MyCommand.Path)
try {
    $buildArgs = @()
    if ($Platforms) { $buildArgs += @('-platforms', $Platforms) }
    if ($Version) { $buildArgs += @('-version', $Version) }
    if ($Vendor) { $buildArgs += '-vendor' }
    if ($Race) { $buildArgs += '-race' }
    if ($NoCompress) { $buildArgs += '-no-compress' }
    if ($SkipTests) { $buildArgs += '-skip-tests' }
    if ($SkipIntegration) { $buildArgs += '-skip-integration' }
    if ($Jobs -gt 0) { $buildArgs += @('-jobs', "$Jobs") }
    if ($Help) { $buildArgs += '-help' }

    & go run ./tools/build @buildArgs
    exit $LASTEXITCODE
}
finally {
    Pop-Location
}
