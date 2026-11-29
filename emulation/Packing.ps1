param([Parameter(Mandatory)][string]$OutputDir)
$ErrorActionPreference='Stop'
$fixture=Join-Path $PSScriptRoot '..\fixtures\packed.bin'
$expected='83658f44ded08e7e1cf08224346ec9dc8ece020e1039f0ea603c7b2d21234f42'
if ((Get-FileHash $fixture).Hash -ne $expected) {throw 'Fixture integrity check failed.'}
$temp=Join-Path $env:TEMP ('VNVP-Team03-'+[guid]::NewGuid().ToString('N')+'.exe')
$out=Join-Path $OutputDir 'packed-copy.bin'
if (Test-Path $out) {throw 'A new run directory is required.'}
try {
    Copy-Item -LiteralPath $fixture -Destination $temp
    Copy-Item -LiteralPath $temp -Destination $out
} finally {
    if (Test-Path $temp) {Remove-Item -LiteralPath $temp -Force -ErrorAction Stop}
}
if (Test-Path $temp) {throw 'Cleanup failed.'}
