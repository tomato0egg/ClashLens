$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$archiveParent = Split-Path -Parent $root
$archive = Join-Path $archiveParent 'ClashLens-Windows-x64.zip'
$publish = Join-Path $root 'build\windows-x64'
$thirdParty = Join-Path $root 'third_party'
$notice = Join-Path $root 'ClashLens-ThirdParty-Notices.txt'
$officialSource = Join-Path $thirdParty 'WinDivert-2.2.2-source.zip'
$sourceName = 'ClashLens-1.3.1-Source.zip'

$go = (Get-Command go -ErrorAction Stop).Source
$dotnet = (Get-Command dotnet -ErrorAction Stop).Source
$windivertDll = Join-Path $root 'ClashLens.Desktop\Assets\WinDivert.dll'
$windivertDriver = Join-Path $root 'ClashLens.Desktop\Assets\WinDivert64.sys'
$expectedDllHash = 'c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2'
$expectedDriverHash = '8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2'
$expectedSourceHash = '65ec79c9e6afa99f648a3f4d1f6db794640b40d0b65bd438770ea503ee14ecb7'
$guid = [Guid]::NewGuid().ToString('N')
$stage = Join-Path $root "build\.clashlens-stage-$guid"
$stagedPublish = Join-Path $stage 'publish'
$archiveStage = Join-Path $archiveParent ".ClashLens-Windows-x64-$guid.zip"
$publishBackup = Join-Path $root "build\.clashlens-publish-backup-$guid"
$archiveBackup = Join-Path $archiveParent ".ClashLens-Windows-x64-$guid.bak"
$environmentNames = @('GOOS', 'GOARCH', 'CGO_ENABLED')
$environmentSnapshot = @{}
foreach ($name in $environmentNames) {
    $item = Get-Item -Path ("Env:" + $name) -ErrorAction SilentlyContinue
    $environmentSnapshot[$name] = if ($null -eq $item) { @{ Exists = $false; Value = $null } } else { @{ Exists = $true; Value = $item.Value } }
}
$locationPushed = $false
$publishBackedUp = $false
$publishInstalled = $false
$archiveBackedUp = $false
$archiveInstalled = $false

function Invoke-NativeChecked {
    param([string]$FilePath, [string[]]$Arguments, [string]$Label)
    & $FilePath @Arguments
    $exitCode = $LASTEXITCODE
    if ($exitCode -ne 0) { throw "$Label failed with exit code $exitCode." }
}

function Copy-ProjectTree {
    param([string]$Source, [string]$Destination)
    New-Item -ItemType Directory -Path $Destination -Force | Out-Null
    foreach ($entry in Get-ChildItem -LiteralPath $Source -Force) {
        if ($entry.PSIsContainer -and $entry.Name -in @('bin', 'obj')) { continue }
        if (($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Refusing to stage a reparse point: $($entry.FullName)"
        }
        $target = Join-Path $Destination $entry.Name
        if ($entry.PSIsContainer) {
            Copy-ProjectTree -Source $entry.FullName -Destination $target
        } else {
            Copy-Item -LiteralPath $entry.FullName -Destination $target
        }
    }
}

function Copy-SourceSnapshot {
    param([string]$Source, [string]$Destination, [string]$RelativePath)
    New-Item -ItemType Directory -Path $Destination -Force | Out-Null
    foreach ($entry in Get-ChildItem -LiteralPath $Source -Force) {
        if (($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Refusing a source snapshot reparse point: $($entry.FullName)"
        }
        $relative = if ([string]::IsNullOrEmpty($RelativePath)) { $entry.Name } else { Join-Path $RelativePath $entry.Name }
        if ($entry.PSIsContainer) {
            if ($entry.Name -in @('build', 'bin', 'obj', '.git')) { continue }
            Copy-SourceSnapshot -Source $entry.FullName -Destination (Join-Path $Destination $entry.Name) -RelativePath $relative
            continue
        }
        if ([IO.Path]::GetExtension($entry.Name) -ieq '.zip' -and $relative -ine 'third_party\WinDivert-2.2.2-source.zip') { continue }
        Copy-Item -LiteralPath $entry.FullName -Destination (Join-Path $Destination $entry.Name)
    }
}

function Get-PeMachine {
    param([string]$Path)
    $stream = [IO.File]::OpenRead($Path)
    $reader = New-Object IO.BinaryReader($stream)
    try {
        if ($reader.ReadUInt16() -ne 0x5A4D) { throw "Missing DOS signature: $Path" }
        $stream.Position = 0x3c
        $peOffset = $reader.ReadInt32()
        if ($peOffset -lt 0 -or $peOffset -gt ($stream.Length - 6)) { throw "Invalid PE header offset: $Path" }
        $stream.Position = $peOffset
        $signature = $reader.ReadBytes(4)
        if ([BitConverter]::ToUInt32($signature, 0) -ne 0x00004550) { throw "Missing PE signature: $Path" }
        return $reader.ReadUInt16()
    } finally {
        $reader.Dispose()
        $stream.Dispose()
    }
}

function Test-ZipArchive {
    param([string]$Path, [string[]]$RequiredEntries)
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $zip = [IO.Compression.ZipFile]::OpenRead($Path)
    try {
        $names = @($zip.Entries | ForEach-Object { $_.FullName.Replace('\', '/') })
        foreach ($required in $RequiredEntries) {
            if ($names -notcontains $required) { throw "Archive is missing ${required}: $Path" }
        }
        foreach ($entry in $zip.Entries) {
            if ($entry.FullName.EndsWith('/')) { continue }
            $input = $entry.Open()
            try { $input.CopyTo([IO.Stream]::Null) } finally { $input.Dispose() }
        }
    } finally {
        $zip.Dispose()
    }
}

try {
    Push-Location $root
    $locationPushed = $true
    Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED -ErrorAction SilentlyContinue

    foreach ($asset in @(@{ Path = $windivertDll; Hash = $expectedDllHash }, @{ Path = $windivertDriver; Hash = $expectedDriverHash }, @{ Path = $officialSource; Hash = $expectedSourceHash })) {
        if (-not (Test-Path -LiteralPath $asset.Path -PathType Leaf)) { throw "Required pinned release asset is missing: $($asset.Path)" }
        $actualHash = (Get-FileHash -LiteralPath $asset.Path -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualHash -ne $asset.Hash) { throw "SHA-256 mismatch for $($asset.Path): $actualHash" }
    }
    if (-not (Test-Path -LiteralPath $notice -PathType Leaf)) { throw "Third-party notice is missing: $notice" }

    Invoke-NativeChecked $go @('test', './...') 'Go tests'
    Invoke-NativeChecked $go @('vet', './...') 'Go vet'
    Invoke-NativeChecked $dotnet @('run', '--configuration', 'Release', '--project', 'ClashLens.Desktop.Runtime.Tests\ClashLens.Desktop.Runtime.Tests.csproj') 'Protected runtime tests'
    Invoke-NativeChecked $dotnet @('run', '--configuration', 'Release', '--project', 'ClashLens.Desktop.Tests\ClashLens.Desktop.Tests.csproj') 'Desktop logic tests'

    New-Item -ItemType Directory -Path $stage -Force | Out-Null
    $stagedDesktop = Join-Path $stage 'source\ClashLens.Desktop'
    $stagedCoreProject = Join-Path $stage 'source\ClashLens.Desktop.Core'
    Copy-ProjectTree (Join-Path $root 'ClashLens.Desktop') $stagedDesktop
    Copy-ProjectTree (Join-Path $root 'ClashLens.Desktop.Core') $stagedCoreProject

    $stagedCore = Join-Path $stagedDesktop 'Assets\ClashLensCore.exe'
    Set-Item Env:GOOS -Value 'windows'
    Set-Item Env:GOARCH -Value 'amd64'
    Set-Item Env:CGO_ENABLED -Value '0'
    Invoke-NativeChecked $go @('build', '-trimpath', '-ldflags=-s -w', '-o', $stagedCore, '.') 'Windows x64 Go build'
    if ((Get-PeMachine $stagedCore) -ne 0x8664) { throw 'Staged Go core is not AMD64.' }
    Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED -ErrorAction SilentlyContinue

    Invoke-NativeChecked $dotnet @('publish', (Join-Path $stagedDesktop 'ClashLens.Desktop.csproj'), '--configuration', 'Release', '--runtime', 'win-x64', '--self-contained', 'true', '--output', $stagedPublish, '-p:PublishSingleFile=true', '-p:IncludeNativeLibrariesForSelfExtract=true', '-p:EnableCompressionInSingleFile=true', '-p:DebugType=None', '-p:DebugSymbols=false', '-p:EnableWindowsTargeting=true') 'Windows x64 desktop publish'

    $stagedExecutable = Join-Path $stagedPublish 'ClashLens.exe'
    if ((Get-PeMachine $stagedExecutable) -ne 0x8664) { throw 'Published desktop executable is not AMD64.' }
    Copy-Item -LiteralPath (Join-Path $root 'README.md') -Destination (Join-Path $stagedPublish 'README.txt')
    Copy-Item -LiteralPath (Join-Path $root 'ClashLens.Desktop\Assets\WinDivert-LICENSE.txt') -Destination (Join-Path $stagedPublish 'WinDivert-LICENSE.txt')
    Copy-Item -LiteralPath (Join-Path $root 'ClashLens.Desktop\Assets\WinDivert-README.txt') -Destination (Join-Path $stagedPublish 'WinDivert-README.txt')
    Copy-Item -LiteralPath $notice -Destination (Join-Path $stagedPublish 'ClashLens-ThirdParty-Notices.txt')
    $stagedThirdParty = Join-Path $stagedPublish 'third_party'
    New-Item -ItemType Directory -Path $stagedThirdParty -Force | Out-Null
    foreach ($entry in Get-ChildItem -LiteralPath $thirdParty -Force) {
        if (($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Refusing a third-party reparse point: $($entry.FullName)" }
        Copy-Item -LiteralPath $entry.FullName -Destination $stagedThirdParty -Recurse
    }

    $sourceSnapshotDirectory = Join-Path $stage 'source-snapshot'
    Copy-SourceSnapshot -Source $root -Destination $sourceSnapshotDirectory -RelativePath ''
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $sourceSnapshot = Join-Path $stage $sourceName
    [IO.Compression.ZipFile]::CreateFromDirectory($sourceSnapshotDirectory, $sourceSnapshot, [IO.Compression.CompressionLevel]::Optimal, $false)
    Test-ZipArchive $sourceSnapshot @('build-windows.ps1', 'ClashLens.Desktop/ProtectedRuntime.cs', 'third_party/WinDivert-2.2.2-source.zip')

    $sourceDirectory = Join-Path $stagedPublish 'Source'
    New-Item -ItemType Directory -Path $sourceDirectory -Force | Out-Null
    Copy-Item -LiteralPath $sourceSnapshot -Destination (Join-Path $sourceDirectory $sourceName)

    if (Test-Path -LiteralPath $archiveStage) { Remove-Item -LiteralPath $archiveStage -Force }
    Compress-Archive -Path (Join-Path $stagedPublish '*') -DestinationPath $archiveStage -CompressionLevel Optimal
    Test-ZipArchive $archiveStage @(
        'ClashLens.exe',
        'README.txt',
        'ClashLens-ThirdParty-Notices.txt',
        'WinDivert-LICENSE.txt',
        'WinDivert-README.txt',
        'third_party/WinDivert-2.2.2-source.zip',
        'Source/ClashLens-1.3.1-Source.zip'
    )

    if (Test-Path -LiteralPath $publish) {
        $existingPublish = Get-Item -LiteralPath $publish -Force
        if (-not $existingPublish.PSIsContainer -or ($existingPublish.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Refusing to replace a non-directory or reparse publish target: $publish" }
        [IO.Directory]::Move($publish, $publishBackup)
        $publishBackedUp = $true
    }
    try {
        [IO.Directory]::Move($stagedPublish, $publish)
        $publishInstalled = $true
        if (Test-Path -LiteralPath $archive) {
            $existingArchive = Get-Item -LiteralPath $archive -Force
            if ($existingArchive.PSIsContainer -or ($existingArchive.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Refusing to replace a non-file or reparse ZIP target: $archive" }
            [IO.File]::Move($archive, $archiveBackup)
            $archiveBackedUp = $true
        }
        [IO.File]::Move($archiveStage, $archive)
        $archiveInstalled = $true
    } catch {
        if ($archiveInstalled -and (Test-Path -LiteralPath $archive)) { Remove-Item -LiteralPath $archive -Force }
        if ($archiveBackedUp -and (Test-Path -LiteralPath $archiveBackup)) { [IO.File]::Move($archiveBackup, $archive) }
        if ($publishInstalled -and (Test-Path -LiteralPath $publish)) { Remove-Item -LiteralPath $publish -Recurse -Force }
        if ($publishBackedUp -and (Test-Path -LiteralPath $publishBackup)) { [IO.Directory]::Move($publishBackup, $publish) }
        throw
    }

    try {
        if ($publishBackedUp -and (Test-Path -LiteralPath $publishBackup)) { Remove-Item -LiteralPath $publishBackup -Recurse -Force }
        if ($archiveBackedUp -and (Test-Path -LiteralPath $archiveBackup)) { Remove-Item -LiteralPath $archiveBackup -Force }
    } catch {
        Write-Warning "Release is installed; a backup could not be removed: $($_.Exception.Message)"
    }
    Write-Host "Built $publish\ClashLens.exe and $archive"
} finally {
    foreach ($name in $environmentNames) {
        $original = $environmentSnapshot[$name]
        if ($original.Exists) { Set-Item -Path ("Env:" + $name) -Value $original.Value }
        else { Remove-Item -Path ("Env:" + $name) -ErrorAction SilentlyContinue }
    }
    if ($locationPushed) { Pop-Location }
    if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue }
    if (Test-Path -LiteralPath $archiveStage) { Remove-Item -LiteralPath $archiveStage -Force -ErrorAction SilentlyContinue }
}
