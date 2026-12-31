# Local observer. Input is one JSON array of base64 images. Preserve frame order.
param([switch]$Story, [switch]$StreamInput, [switch]$Timeline, [switch]$Identify)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Runtime.WindowsRuntime
$null = [Windows.Media.Ocr.OcrEngine, Windows.Foundation, ContentType=WindowsRuntime]
$null = [Windows.Graphics.Imaging.BitmapDecoder, Windows.Graphics.Imaging, ContentType=WindowsRuntime]
$null = [Windows.Storage.Streams.InMemoryRandomAccessStream, Windows.Storage.Streams, ContentType=WindowsRuntime]
$engine = [Windows.Media.Ocr.OcrEngine]::TryCreateFromUserProfileLanguages()
if (!$engine) { throw 'Install an OCR language in Windows Settings.' }
$asTask = [System.WindowsRuntimeSystemExtensions].GetMethods() | Where-Object {
    $_.Name -eq 'AsTask' -and $_.IsGenericMethod -and $_.GetParameters().Count -eq 1 -and
    $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation' + [char]96 + '1'
} | Select-Object -First 1
function Read-Operation($operation, $type) {
    $task = $asTask.MakeGenericMethod($type).Invoke($null, @($operation))
    $task.GetAwaiter().GetResult()
}
function Read-Images($images) {
foreach ($image in $images) {
    $stream = [Windows.Storage.Streams.InMemoryRandomAccessStream]::new()
    $bitmap = $null
    try {
        $bytes = [Convert]::FromBase64String($image)
        $target = [System.IO.WindowsRuntimeStreamExtensions]::AsStreamForWrite($stream)
        $target.Write($bytes, 0, $bytes.Length)
        $target.Flush()
        $stream.Seek(0)
        $decoder = Read-Operation ([Windows.Graphics.Imaging.BitmapDecoder]::CreateAsync($stream)) ([Windows.Graphics.Imaging.BitmapDecoder])
        if ([long]$decoder.PixelWidth * $decoder.PixelHeight -gt 16777216) { throw 'Image too large' }
        $readings = @{}
        $phrases = @()
        $passes = @()
        $duplicates = @{}
        # A change of scale can separate digits that the first pass joined to a label.
        $limit = [Windows.Media.Ocr.OcrEngine]::MaxImageDimension
        $long = [Math]::Max($decoder.PixelWidth, $decoder.PixelHeight)
        $scale = [Math]::Min(1.0, $limit / $long)
        foreach ($factor in @($scale, ($scale * 0.75))) {
            $transform = [Windows.Graphics.Imaging.BitmapTransform]::new()
            $transform.ScaledWidth = [Math]::Max(1.0, $decoder.PixelWidth * $factor)
            $transform.ScaledHeight = [Math]::Max(1.0, $decoder.PixelHeight * $factor)
            $operation = $decoder.GetSoftwareBitmapAsync(
                [Windows.Graphics.Imaging.BitmapPixelFormat]::Bgra8,
                [Windows.Graphics.Imaging.BitmapAlphaMode]::Ignore, $transform,
                [Windows.Graphics.Imaging.ExifOrientationMode]::IgnoreExifOrientation,
                [Windows.Graphics.Imaging.ColorManagementMode]::DoNotColorManage)
            $bitmap = Read-Operation $operation ([Windows.Graphics.Imaging.SoftwareBitmap])
            $result = Read-Operation ($engine.RecognizeAsync($bitmap)) ([Windows.Media.Ocr.OcrResult])
            $bitmap.Dispose()
            $bitmap = $null
            $seen = @{}
            $rows = @()
            foreach ($line in $result.Lines) {
                if ($Timeline) {
                    if ($rows.Count -ge 100) { break }
                    foreach ($word in $line.Words) {
                        $first = $word.BoundingRect
                        # WinRT exposes Count as an enumerable on some PowerShell 5.1 hosts.
                        $last = @($line.Words)[-1].BoundingRect
                        $rows += @{
                            text = $line.Text
                            x = [int](1000 * $first.X / $transform.ScaledWidth)
                            y = [int](1000 * $first.Y / $transform.ScaledHeight)
                            right = [int][Math]::Min(1000.0, 1000 * ($last.X + $last.Width) / $transform.ScaledWidth)
                            bottom = [int][Math]::Min(1000.0, 1000 * ($first.Y + $first.Height) / $transform.ScaledHeight)
                        }
                        break
                    }
                    continue
                }
                if ($Story) {
                    # Ignore the coach strip. Keep both corners for game headings and counters.
                    $words = foreach ($word in $line.Words) {
                        $rect = $word.BoundingRect
                        if ($rect.Y -lt $transform.ScaledHeight * 0.17 -and
                            $rect.X -lt $transform.ScaledWidth * 0.83 -and
                            $rect.X + $rect.Width -gt $transform.ScaledWidth * 0.17) { continue }
                        $word.Text
                    }
                    if ($words) { $phrases += ($words -join ' ') }
                    continue
                }
                if ($line.Text -match '^([a-zA-Z]{2,24})\s*:?\s+([0-9]{1,9}(?:\.[0-9]{1,2})?)$') {
                    $id = 'hud.' + $Matches[1].ToLowerInvariant()
                    if ($seen[$id] -or ($readings.ContainsKey($id) -and $readings[$id] -ne $Matches[2])) {
                        $duplicates[$id] = $true
                    }
                    $seen[$id] = $true
                    $readings[$id] = $Matches[2]
                }
            }
            if ($Timeline) { $passes += ,$rows }
        }
        if ($Timeline) {
            # The Windows PowerShell console encoding may lose non-ASCII text.
            $json = ConvertTo-Json -InputObject $passes -Depth 5 -Compress
            [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json))
            continue
        }
        if ($Story) {
            $ascii = ($phrases -join ' ') -replace '[^\x20-\x7e]', ' '
            ConvertTo-Json -InputObject $ascii -Compress
            continue
        }
        foreach ($id in $duplicates.Keys) { $readings.Remove($id) }
        ConvertTo-Json -InputObject $readings -Compress
    } finally {
        if ($bitmap) { $bitmap.Dispose() }
        $stream.Dispose()
    }
}
}
if ($StreamInput) {
    if ($Identify) {
        # A language or OS update must invalidate the cached recognition results.
        [Console]::Out.WriteLine("ocr/1 $($engine.RecognizerLanguage.LanguageTag) $([Environment]::OSVersion.Version)")
    }
    while ($null -ne ($encoded = [Console]::In.ReadLine())) {
        Read-Images @($encoded) | ForEach-Object { [Console]::Out.WriteLine($_) }
        [Console]::Out.Flush()
    }
} else {
    Read-Images (ConvertFrom-Json -InputObject ([Console]::In.ReadToEnd()))
}
