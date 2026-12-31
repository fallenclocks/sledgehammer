# Synthetic benchmark only. The observer never receives this script's input.
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
$job = ConvertFrom-Json -InputObject ([Console]::In.ReadToEnd())
$font = [System.Drawing.Font]::new($job.font, 28)
$count = ($job.frames | ForEach-Object { $_.lines.Count } | Measure-Object -Maximum).Maximum
$image = [System.Drawing.Bitmap]::new(540, [Math]::Max(270, [int]($count * 79 + 33)))
$graphics = [System.Drawing.Graphics]::FromImage($image)
try {
    foreach ($frame in $job.frames) {
        $graphics.Clear([System.Drawing.Color]::FromArgb(18, 32, 48))
        $y = 14
        foreach ($line in $frame.lines) {
            $graphics.DrawString($line, $font, [System.Drawing.Brushes]::White, $job.x, $y)
            $y += 79
        }
        $image.Save($frame.path, [System.Drawing.Imaging.ImageFormat]::Jpeg)
    }
} finally {
    $graphics.Dispose()
    $image.Dispose()
    $font.Dispose()
}
