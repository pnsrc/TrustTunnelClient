[CmdletBinding()]
param(
    [ValidatePattern('^[0-9][0-9A-Za-z._-]{0,39}$')]
    [string] $Version = '0.13b-openflux',
    [string] $Build = 'build-firetunnel-windows',
    [string] $Output = 'dist-firetunnel-windows'
)
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)
$Build = [IO.Path]::GetFullPath($Build)
$Output = [IO.Path]::GetFullPath($Output)

function Invoke-Checked([string] $Tool, [string[]] $ToolArgs) {
    & $Tool @ToolArgs
    if ($LASTEXITCODE -ne 0) { throw "$Tool failed (exit $LASTEXITCODE)" }
}

foreach ($file in @('trusttunnel-qt/CMakeLists.txt', 'trusttunnel-core/CMakeLists.txt')) {
    if (!(Test-Path $file -PathType Leaf)) { throw "Missing $file. Run git submodule update --init first." }
}
foreach ($tool in @('cl.exe', 'cmake', 'ninja', 'python', 'conan', 'cargo', 'nasm')) {
    $null = Get-Command $tool
}
$deployqt = Get-Command windeployqt, windeployqt6 -ErrorAction SilentlyContinue | Select-Object -First 1
if (!$deployqt) { throw 'windeployqt not found; put Qt MSVC x64 bin on PATH.' }
$nsis = Get-Command makensis.exe -ErrorAction SilentlyContinue | Select-Object -First 1
$nsisPath = if ($nsis) { $nsis.Source } else { Join-Path ${env:ProgramFiles(x86)} 'NSIS/makensis.exe' }
if (!(Test-Path $nsisPath -PathType Leaf)) { throw 'NSIS not found.' }

Invoke-Checked python @('scripts/bootstrap_conan_deps.py')
Invoke-Checked cmake @('--preset', 'msvc-relwithdebinfo', '-B', $Build,
    '-DBUILD_TRUSTTUNNEL_QT=ON', '-DDISABLE_HTTP3:BOOL=ON')
Invoke-Checked cmake @('--build', $Build, '--target', 'trusttunnel-qt', '--parallel', '4')

$release = Join-Path $Output "FireTunnel-$Version-Windows-x64"
# Don't reuse a staging directory with stale plugins from a previous build.
if (Test-Path $release) { throw "Staging directory already exists: $release. Choose a fresh -Output." }
New-Item -ItemType Directory -Force $release | Out-Null
$exe = Join-Path $release 'trusttunnel-qt.exe'
Copy-Item (Join-Path $Build 'trusttunnel-qt/trusttunnel-qt.exe') $exe
Copy-Item (Join-Path $Build 'trusttunnel-qt/assets') $release -Recurse
Copy-Item LICENSE $release
Invoke-Checked $deployqt.Source @('--release', '--compiler-runtime', '--no-translations',
    '--no-opengl-sw', '--dir', $release, $exe)
$source = Join-Path $Output 'OpenFlux-v0.18.0-source.tar.gz'
Invoke-Checked python @('scripts/stage_windows_runtime.py', $release, '--source-out', $source)
Copy-Item 'integrations/openflux/WINDOWS.ru.md' (Join-Path $release 'README.ru.md')
foreach ($file in @('Qt6Core.dll', 'Qt6Gui.dll', 'Qt6Widgets.dll', 'Qt6Network.dll',
        'Qt6Svg.dll', 'platforms/qwindows.dll', 'openflux/openflux.exe', 'wintun.dll')) {
    if (!(Test-Path (Join-Path $release $file) -PathType Leaf)) { throw "Missing runtime file: $file" }
}

# Launch the exact staged app without access to the build machine's Qt PATH.
$oldPath = $env:PATH
$oldPluginPath = $env:QT_PLUGIN_PATH
$oldQpa = $env:QT_QPA_PLATFORM
try {
    $env:PATH = "$env:SystemRoot\System32;$env:SystemRoot"
    Remove-Item Env:QT_PLUGIN_PATH -ErrorAction SilentlyContinue
    $env:QT_QPA_PLATFORM = 'windows'
    $proc = Start-Process -FilePath $exe -ArgumentList '--smoke-test' -WorkingDirectory $release -PassThru
    if (!$proc.WaitForExit(30000)) {
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
        throw 'Packaged Qt application did not exit after startup check.'
    }
    if ($proc.ExitCode -ne 0) { throw "Packaged Qt startup failed ($($proc.ExitCode))." }
} finally {
    $env:PATH = $oldPath
    $env:QT_PLUGIN_PATH = $oldPluginPath
    $env:QT_QPA_PLATFORM = $oldQpa
}
Invoke-Checked python @('integrations/openflux/tests/direct_smoke.py', (Join-Path $release 'openflux/openflux.exe'))

$zip = "$release.zip"
Compress-Archive -Path "$release/*" -DestinationPath $zip
$installer = "$release-Setup.exe"
Push-Location 'trusttunnel-qt/win'
try {
    Invoke-Checked $nsisPath @("/DPRODUCT_VERSION=$Version", "/DBUILD_DIR=$release", 'installer.nsi')
    Move-Item "TrustTunnel-$Version-Setup.exe" $installer
} finally {
    Pop-Location
}
foreach ($path in @($zip, $installer, $source)) {
    $digest = (Get-FileHash $path -Algorithm SHA256).Hash.ToLowerInvariant()
    "$digest  $([IO.Path]::GetFileName($path))" | Set-Content -Encoding ascii "$path.sha256"
}
