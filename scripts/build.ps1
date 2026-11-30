param(
    [ValidateSet('amd64','arm64','all')][string]$Architecture = 'all'
)
$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path $PSScriptRoot -Parent
$version = (Get-Content (Join-Path $projectRoot 'assets/version.json') -Raw | ConvertFrom-Json).strings.ProductVersion
if ($version -notmatch '^[0-9A-Za-z][0-9A-Za-z.-]*$') { throw 'Invalid ProductVersion in assets/version.json.' }
$oldLocation = Get-Location
$oldGOOS = $env:GOOS
$oldGOARCH = $env:GOARCH
$oldCGO = $env:CGO_ENABLED
$work = Join-Path ([System.IO.Path]::GetTempPath()) ('mtr4win-build-' + [guid]::NewGuid().ToString('N'))
function Invoke-Go {
    param([string[]]$GoArgs)
    & go @GoArgs
    if ($LASTEXITCODE -ne 0) { throw "Go failed with exit code $LASTEXITCODE" }
}
try {
    Set-Location $projectRoot
    $dist = Join-Path $projectRoot 'dist'
    New-Item -ItemType Directory -Force $dist, $work | Out-Null
    $targets = @('amd64', 'arm64')
    if ($Architecture -ne 'all') { $targets = @($Architecture) }
    $env:GOOS = 'windows'
    $env:CGO_ENABLED = '0'
    foreach ($arch in $targets) {
        $env:GOARCH = $arch
        # Package from a fresh directory so earlier build files cannot enter the ZIP.
        $stage = Join-Path $work "windows-$arch"
        New-Item -ItemType Directory $stage | Out-Null
        Invoke-Go -GoArgs @('build', '-buildvcs=false', '-trimpath', '-ldflags=-H=windowsgui -s -w', '-o', (Join-Path $stage 'mtr4win.exe'), './cmd/mtr4win')
        Invoke-Go -GoArgs @('build', '-buildvcs=false', '-trimpath', '-ldflags=-s -w', '-o', (Join-Path $stage 'mtr4win-cli.exe'), './cmd/mtr4win-cli')
        foreach ($name in @('LICENSE', 'README.md', 'PRIVACY.md', 'THIRD_PARTY_NOTICES.md')) {
            Copy-Item (Join-Path $projectRoot $name) (Join-Path $stage $name)
        }
        $docOut = Join-Path $stage 'docs'
        New-Item -ItemType Directory $docOut | Out-Null
        foreach ($name in @('GO-LICENSE.txt', 'ANALYSIS.md')) {
            Copy-Item (Join-Path $projectRoot "docs/$name") (Join-Path $docOut $name)
        }
        $probeDocOut = Join-Path $stage 'internal/probe'
        New-Item -ItemType Directory -Force $probeDocOut | Out-Null
        Copy-Item (Join-Path $projectRoot 'internal/probe/README.md') (Join-Path $probeDocOut 'README.md')
        $scriptOut = Join-Path $stage 'scripts'
        New-Item -ItemType Directory $scriptOut | Out-Null
        foreach ($script in @('smoke-windows.ps1', 'tcp-firewall.ps1')) {
            Copy-Item (Join-Path $PSScriptRoot $script) (Join-Path $scriptOut $script)
        }
        $checksums = foreach ($name in @('mtr4win.exe', 'mtr4win-cli.exe')) {
            $hash = (Get-FileHash (Join-Path $stage $name) -Algorithm SHA256).Hash.ToLowerInvariant()
            "$hash  $name"
        }
        $checksums | Set-Content (Join-Path $stage 'SHA256SUMS.txt') -Encoding Ascii
        $zipName = "mtr4win-$version-windows-$arch.zip"
        $temporaryZip = Join-Path $work $zipName
        $packageFiles = @('mtr4win.exe','mtr4win-cli.exe','LICENSE','README.md','PRIVACY.md','THIRD_PARTY_NOTICES.md','SHA256SUMS.txt','docs','scripts','internal') | ForEach-Object { Join-Path $stage $_ }
        Compress-Archive -Path $packageFiles -DestinationPath $temporaryZip
        $out = Join-Path $dist "windows-$arch"
        New-Item -ItemType Directory -Force $out | Out-Null
        Copy-Item -Path $packageFiles -Destination $out -Recurse -Force
        $zip = Join-Path $dist $zipName
        Move-Item $temporaryZip $zip -Force
        $zipHash = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLowerInvariant()
        "$zipHash  $zipName" | Set-Content "$zip.sha256" -Encoding Ascii
        Write-Host "Built $zip"
    }
} finally {
    $env:GOOS = $oldGOOS
    $env:GOARCH = $oldGOARCH
    $env:CGO_ENABLED = $oldCGO
    Set-Location $oldLocation
    if (Test-Path $work) { Remove-Item $work -Recurse -Force }
}
