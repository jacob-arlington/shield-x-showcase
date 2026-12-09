function Get-PackageCompressionLevel {
    param([Parameter(Mandatory = $true)][string] $Path)

    # Some WAFs inspect compressed ZIP bytes as text during plugin uploads.
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    foreach ($level in @(
        [System.IO.Compression.CompressionLevel]::Optimal,
        [System.IO.Compression.CompressionLevel]::Fastest
    )) {
        $buffer = New-Object System.IO.MemoryStream
        $deflater = [System.IO.Compression.DeflateStream]::new($buffer, $level, $true)
        try {
            $deflater.Write($bytes, 0, $bytes.Length)
        } finally {
            $deflater.Dispose()
        }
        try {
            $compressed = [System.Text.Encoding]::GetEncoding(28591).GetString($buffer.ToArray())
            if (!$compressed.Contains('../') -and !$compressed.Contains('..\')) {
                return $level
            }
        } finally {
            $buffer.Dispose()
        }
    }

    throw "Both ZIP compression modes contain a traversal-like byte sequence: $Path"
}
