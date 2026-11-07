$ErrorActionPreference = "Stop"
Add-Type -ReferencedAssemblies System.Drawing,System.Windows.Forms @"
using System;
using System.Runtime.InteropServices;
using System.Drawing;
using System.Drawing.Imaging;
public class Cap {
  [DllImport("user32.dll")] public static extern IntPtr GetDC(IntPtr h);
  [DllImport("user32.dll")] public static extern int ReleaseDC(IntPtr h, IntPtr dc);
  [DllImport("user32.dll")] public static extern bool PrintWindow(IntPtr h, IntPtr hdc, uint flags);
  [DllImport("user32.dll")] public static extern bool GetClientRect(IntPtr h, out RECT r);
  [DllImport("user32.dll")] public static extern bool GetWindowRect(IntPtr h, out RECT r);
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
  [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr h, int c);
  [DllImport("user32.dll")] public static extern IntPtr FindWindowW(string cls, string title);
  [StructLayout(LayoutKind.Sequential)] public struct RECT { public int Left, Top, Right, Bottom; }
  public static void Shot(IntPtr h, string path) {
    RECT r; GetWindowRect(h, out r);
    int w = r.Right - r.Left, hh = r.Bottom - r.Top;
    if (w < 1 || hh < 1) { w = 800; hh = 600; }
    var bmp = new Bitmap(w, hh);
    var g = Graphics.FromImage(bmp);
    IntPtr hdc = g.GetHdc();
    PrintWindow(h, hdc, 0); // full window incl client
    g.ReleaseHdc(hdc); g.Dispose();
    bmp.Save(path, ImageFormat.Png);
  }
}
"@
$p = Start-Process -FilePath (Resolve-Path .\CaptainHook.exe) -PassThru
Start-Sleep -Seconds 5
$h = [IntPtr]::Zero
for ($i=0; $i -lt 30 -and $h -eq [IntPtr]::Zero; $i++) {
  $p.Refresh(); $h = $p.MainWindowHandle
  if ($h -eq [IntPtr]::Zero) { $h = [Cap]::FindWindowW($null, "CaptainHook") }
  Start-Sleep -Milliseconds 500
}
Write-Host "hwnd = $h  title = $($p.MainWindowTitle)"
[Cap]::ShowWindow($h, 5) | Out-Null   # SW_SHOW
[Cap]::SetForegroundWindow($h) | Out-Null
Start-Sleep -Seconds 2
[Cap]::Shot($h, "$PWD\window.png")
# also a full-screen capture as backup
$bounds = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
$sb = New-Object System.Drawing.Bitmap $bounds.Width, $bounds.Height
$gg = [System.Drawing.Graphics]::FromImage($sb)
$gg.CopyFromScreen($bounds.Location, [System.Drawing.Point]::Empty, $bounds.Size)
$sb.Save("$PWD\screen.png")
Write-Host "saved window.png and screen.png"
