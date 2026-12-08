# USB Guard - Copyright (c) 2026 mohammadhaqqi - MIT License
param([string]$Out)
# Draws a green shield with a white check mark and saves it as a multi-size .ico (PNG entries).
Add-Type -AssemblyName System.Drawing

function New-ShieldPng([int]$size) {
    $bmp = New-Object System.Drawing.Bitmap $size, $size
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = 'AntiAlias'
    $g.Clear([System.Drawing.Color]::Transparent)
    $s = $size / 256.0
    $pts = @(
        (New-Object System.Drawing.PointF (128*$s), (14*$s)),
        (New-Object System.Drawing.PointF (230*$s), (52*$s)),
        (New-Object System.Drawing.PointF (222*$s), (150*$s)),
        (New-Object System.Drawing.PointF (128*$s), (244*$s)),
        (New-Object System.Drawing.PointF (34*$s), (150*$s)),
        (New-Object System.Drawing.PointF (26*$s), (52*$s))
    )
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $path.AddCurve($pts, 0.25)
    $path.CloseFigure()
    $rect = New-Object System.Drawing.RectangleF 0, 0, $size, $size
    $brush = New-Object System.Drawing.Drawing2D.LinearGradientBrush $rect, ([System.Drawing.Color]::FromArgb(46,170,90)), ([System.Drawing.Color]::FromArgb(18,100,52)), 90
    $g.FillPath($brush, $path)
    $pen = New-Object System.Drawing.Pen ([System.Drawing.Color]::FromArgb(255,255,255)), ([Math]::Max(1.5, 22*$s))
    $pen.StartCap = 'Round'; $pen.EndCap = 'Round'; $pen.LineJoin = 'Round'
    $check = @(
        (New-Object System.Drawing.PointF (80*$s), (128*$s)),
        (New-Object System.Drawing.PointF (114*$s), (164*$s)),
        (New-Object System.Drawing.PointF (178*$s), (92*$s))
    )
    $g.DrawLines($pen, $check)
    $g.Dispose()
    $ms = New-Object System.IO.MemoryStream
    $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    $bmp.Dispose()
    return ,$ms.ToArray()
}

$sizes = 16, 24, 32, 48, 64, 128, 256
$images = foreach ($sz in $sizes) { ,(New-ShieldPng $sz) }
$fs = [System.IO.File]::Create($Out)
$w = New-Object System.IO.BinaryWriter $fs
$w.Write([UInt16]0); $w.Write([UInt16]1); $w.Write([UInt16]$sizes.Count)
$offset = 6 + 16 * $sizes.Count
for ($i = 0; $i -lt $sizes.Count; $i++) {
    $dim = if ($sizes[$i] -ge 256) { 0 } else { $sizes[$i] }
    $w.Write([byte]$dim); $w.Write([byte]$dim); $w.Write([byte]0); $w.Write([byte]0)
    $w.Write([UInt16]1); $w.Write([UInt16]32)
    $w.Write([UInt32]$images[$i].Length); $w.Write([UInt32]$offset)
    $offset += $images[$i].Length
}
foreach ($img in $images) { $w.Write($img) }
$w.Close()
