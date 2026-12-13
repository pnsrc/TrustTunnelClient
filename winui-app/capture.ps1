param([Parameter(Mandatory=$true)][string]$Executable, [string]$Output = "screens/FireTunnel-WinUI3.png")
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class CaptureWindow {
 public struct Rect { public int Left,Top,Right,Bottom; }
 [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
 [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h,int x);
 [DllImport("user32.dll")] public static extern bool SetProcessDpiAwarenessContext(IntPtr x);
 [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h,out Rect r);
 [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h,IntPtr dc, uint flags);
 [DllImport("user32.dll")] public static extern bool SetWindowPos(IntPtr h, IntPtr prev,int x,int y,int cx,int cy,uint flags);
 [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
}
'@
[void][CaptureWindow]::SetProcessDpiAwarenessContext([IntPtr](-4))
$p = Start-Process -FilePath (Resolve-Path $Executable) -ArgumentList --trusttunnel -PassThru
try {
    for ($i=0; $i -lt 100; $i++) {
        $p.Refresh()
        if ($p.HasExited) { throw "FireTunnel exited before capture: $($p.ExitCode)" }
        $h = $p.MainWindowHandle
        if ($h -ne [IntPtr]::Zero) { break }
        Start-Sleep -Milliseconds 200
    }
    if ($h -eq [IntPtr]::Zero) { throw "No app window available" }
    [void][CaptureWindow]::ShowWindow($h,9)
    [void][CaptureWindow]::SetWindowPos($h, [IntPtr](-1), 0, 0, 0, 0, 0x41)
    [void][CaptureWindow]::SetForegroundWindow($h)
    Start-Sleep -Milliseconds 1250
    $rect = [CaptureWindow+Rect]::new()
    if (![CaptureWindow]::GetWindowRect($h,[ref]$rect)) { throw "Unable to get WinUI window dimensions" }
    $width = $rect.Right-$rect.Left
    $height = $rect.Bottom-$rect.Top
    if ($width -lt 600 -or $height -lt 500) { throw "Unexpected screenshot geometry: $width x $height" }
    $bmp = [Drawing.Bitmap]::new($width,$height)
    $g = [Drawing.Graphics]::FromImage($bmp)
    function Colors {
        $palette = [System.Collections.Generic.HashSet[int]]::new()
        for ($y=65;$y -lt ($height-25);$y+=3) {
            for ($x=23;$x -lt ($width-23);$x+=3) { [void]$palette.Add($bmp.GetPixel($x,$y).ToArgb()) }
        }
        return $palette.Count
    }
    try {
        $covered = [CaptureWindow]::GetForegroundWindow() -ne $h
        try { $g.CopyFromScreen($rect.Left,$rect.Top,0,0,$bmp.Size) } catch { $covered = $true }
        if ($covered -or (Colors) -lt 100) {
            $dc = $g.GetHdc()
            try { [void][CaptureWindow]::PrintWindow($h,$dc,2) }
            finally { $g.ReleaseHdc($dc) }
        }
        if ((Colors) -lt 100) { throw "Capture is blank or not fully composited" }
        $outputPath = [IO.Path]::GetFullPath($Output)
        [void][IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($outputPath))
        $bmp.Save($outputPath, [Drawing.Imaging.ImageFormat]::Png)
        Write-Host "WinUI 3 screenshot saved from FireTunnel HWND: $width x $height"
    } finally { $g.Dispose(); $bmp.Dispose() }
} finally {
    if (!$p.HasExited) {
        [void]$p.CloseMainWindow()
        if (!$p.WaitForExit(3000)) { $p.Kill() }
    }
}
