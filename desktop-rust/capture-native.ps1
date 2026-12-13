param([Parameter(Mandatory=$true)][string]$Executable, [string]$Out = "screens")
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class Capture {
    [StructLayout(LayoutKind.Sequential)] public struct Rect { public int Left, Top, Right, Bottom; }
    [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out Rect r);
    [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr dc, uint flags);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
    [DllImport("user32.dll")] public static extern IntPtr GetDlgItem(IntPtr h,int id);
    [DllImport("user32.dll")] public static extern IntPtr SendMessageW(IntPtr h,uint msg,IntPtr wp,IntPtr lp);
}
'@
function Save-Window([IntPtr]$H, [string]$Path) {
    $rect = [Capture+Rect]::new()
    if (![Capture]::GetWindowRect($H, [ref]$rect)) { throw "GetWindowRect failed" }
    $width = $rect.Right - $rect.Left
    $height = $rect.Bottom - $rect.Top
    if ($width -lt 400 -or $height -lt 400) { throw "Unexpected window extent: ${width}x${height}" }
    $bitmap = [Drawing.Bitmap]::new($width, $height)
    $graphics = [Drawing.Graphics]::FromImage($bitmap)
    try {
        $dc = $graphics.GetHdc()
        try {
            if (![Capture]::PrintWindow($H, $dc, 2)) {
                if (![Capture]::PrintWindow($H, $dc, 0)) { throw "PrintWindow failed" }
            }
        } finally { $graphics.ReleaseHdc($dc) }
        $palette = [System.Collections.Generic.HashSet[int]]::new()
        for ($y=0; $y -lt $height; $y+=3) {
            for ($x=0; $x -lt $width; $x+=3) {
                [void]$palette.Add($bitmap.GetPixel($x,$y).ToArgb())
            }
        }
        if ($palette.Count -lt 10) { throw "Native window capture seems blank; sampled only $($palette.Count) colors" }
        $bitmap.Save($Path, [Drawing.Imaging.ImageFormat]::Png)
        Write-Host "Native FireTunnel window saved: $([IO.Path]::GetFileName($Path)) (${width}x${height})"
    } finally { $graphics.Dispose(); $bitmap.Dispose() }
}
$folder = [IO.Path]::GetFullPath($Out)
[void][IO.Directory]::CreateDirectory($folder)
$p = Start-Process -FilePath (Resolve-Path $Executable) -PassThru
try {
    for ($i=0; $i -lt 60; $i++) {
        $p.Refresh()
        if ($p.HasExited) { throw "FireTunnel exited: $($p.ExitCode)" }
        $h = $p.MainWindowHandle
        if ($h -ne [IntPtr]::Zero -and [Capture]::IsWindowVisible($h)) { break }
        Start-Sleep -Milliseconds 250
    }
    if ($h -eq [IntPtr]::Zero -or ![Capture]::IsWindowVisible($h)) { throw "No visible FireTunnel window" }
    Start-Sleep -Milliseconds 350
    Save-Window $h (Join-Path $folder 'FireTunnel-Rust-TrustTunnel.png')
    $mode = [Capture]::GetDlgItem($h, 10)
    if ($mode -eq [IntPtr]::Zero) { throw "Mode dropdown was not present" }
    [void][Capture]::SendMessageW($mode, 0x14e, [IntPtr]1, [IntPtr]::Zero)
    [void][Capture]::SendMessageW($h, 0x111, [IntPtr]0x1000a, $mode)
    Start-Sleep -Milliseconds 350
    Save-Window $h (Join-Path $folder 'FireTunnel-Rust-OpenFlux.png')
} finally {
    if (!$p.HasExited) {
        [void]$p.CloseMainWindow()
        if (!$p.WaitForExit(3000)) { $p.Kill() }
    }
}
