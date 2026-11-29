param([Parameter(Mandatory)][string]$OutputDir)
$ErrorActionPreference='Stop'
$reg='HKCU\Software\Microsoft\Windows\CurrentVersion\Run'
$key='HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$name='VNVP-Team03-'+[guid]::NewGuid().ToString('N')
$target=Join-Path $env:WINDIR 'System32\notepad.exe'
$out=Join-Path $OutputDir 'single-value.reg'
if (Test-Path $out) {throw 'A new run directory is required.'}
try {
    & reg.exe add $reg /v $name /t REG_SZ /d $target
    if ($LASTEXITCODE -ne 0) {throw 'Registry write failed.'}
    $observed=Get-ItemPropertyValue -LiteralPath $key -Name $name
    if ($observed -ne $target) {throw 'Read-back failed.'}
    $escaped=$observed.Replace('\','\\')
    $lines=@('Windows Registry Editor Version 5.00','','[HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run]', ('"{0}"="{1}"' -f $name,$escaped))
    $lines | Out-File $out -Encoding Unicode
} finally {
    if ((Get-Item -LiteralPath $key -ErrorAction SilentlyContinue).GetValueNames() -contains $name) {
        Remove-ItemProperty -LiteralPath $key -Name $name -ErrorAction Stop
    }
}
if ((Get-Item -LiteralPath $key).GetValueNames() -contains $name) {throw 'Cleanup failed.'}
