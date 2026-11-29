$ErrorActionPreference='Stop'
$hashes=@{'plain.bin'='bba79e02d5f9eef2680fc257140be4f4d07d36fed4e5e361bcb66a43472f4ec7';'packed.bin'='83658f44ded08e7e1cf08224346ec9dc8ece020e1039f0ea603c7b2d21234f42'}
foreach ($name in $hashes.Keys) {
    $dest=Join-Path $PSScriptRoot $name
    if (!(Test-Path -LiteralPath $dest)) {
        $source=[IO.File]::OpenRead($dest+'.gz')
        try {
            $reader=[IO.Compression.GZipStream]::new($source,[IO.Compression.CompressionMode]::Decompress)
            $output=[IO.File]::Open($dest,[IO.FileMode]::CreateNew)
            try {$reader.CopyTo($output)} finally {$output.Dispose();$reader.Dispose()}
        } finally {$source.Dispose()}
    }
    if ((Get-FileHash -LiteralPath $dest).Hash -ne $hashes[$name]) {throw "Fixture hash mismatch: $name"}
}
