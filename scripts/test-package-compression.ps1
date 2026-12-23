$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem
. (Join-Path $PSScriptRoot 'package-compression.ps1')
$root = Split-Path $PSScriptRoot -Parent
$source = Join-Path $root 'src/plugin/includes/Admin/AdminPage.php'
$level = Get-PackageCompressionLevel -Path $source
$original = [IO.File]::ReadAllBytes($source)
$buffer = New-Object IO.MemoryStream
$deflater = [IO.Compression.DeflateStream]::new($buffer, $level, $true)
try { $deflater.Write($original, 0, $original.Length) } finally { $deflater.Dispose() }
try {
    $compressed = [Text.Encoding]::GetEncoding(28591).GetString($buffer.ToArray())
    if ($compressed.Contains('../') -or $compressed.Contains('..\')) { throw 'Selected compression contains a false-positive pattern.' }
    $buffer.Position = 0
    $inflater = [IO.Compression.DeflateStream]::new($buffer, [IO.Compression.CompressionMode]::Decompress, $true)
    $restored = New-Object IO.MemoryStream
    try {
        $inflater.CopyTo($restored)
        if ([Convert]::ToBase64String($original) -ne [Convert]::ToBase64String($restored.ToArray())) { throw 'Compression changed file contents.' }
    } finally { $inflater.Dispose(); $restored.Dispose() }
} finally { $buffer.Dispose() }

$temp = [IO.Path]::GetTempFileName()
try {
    $bytes = New-Object byte[] 10000
    ([Random]::new(195)).NextBytes($bytes)
    # The seeded input yields a stored block on .NET Framework and a fixed
    # Huffman block with Fastest on newer .NET. Encode '../' in both forms.
    $bytes[200] = 46; $bytes[201] = 46; $bytes[202] = 47
    $bytes[209] = 68; $bytes[210] = 68; $bytes[211] = 232
    [IO.File]::WriteAllBytes($temp, $bytes)
    $rejected = $false
    try { $null = Get-PackageCompressionLevel -Path $temp } catch { $rejected = $_.Exception.Message -like 'Both ZIP compression modes*' }
    if (!$rejected) { throw 'An unresolvable compressed-byte pattern must stop packaging.' }
} finally { Remove-Item -LiteralPath $temp }
Write-Output 'Package compression checks passed: safe bytes, identical extraction, and bounded failure.'
