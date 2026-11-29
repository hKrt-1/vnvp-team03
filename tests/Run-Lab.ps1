param([string]$Yara='C:\VNVP-Tools\yara64.exe',[string]$EvidenceRoot='C:\VNVP-Evidence',[int]$BaselineSeconds=300)
$ErrorActionPreference='Stop'
$root=Split-Path $PSScriptRoot -Parent
$run=Join-Path $EvidenceRoot ((Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmss')+'-'+[guid]::NewGuid().ToString('N').Substring(0,6))
$control=Join-Path $run 'control'
$positive=Join-Path $run 'positive'
$null=New-Item -ItemType Directory -Path $control,$positive -Force
$log='Microsoft-Windows-Sysmon/Operational'
$yam=Join-Path $root 'rules\yara\endpoint.yar'
function Stamp { [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffZ') }
function Scan-Files($dir) {
    foreach ($f in Get-ChildItem -LiteralPath $dir -File) {
        $lines=@(& $Yara $yam $f.FullName)
        if ($LASTEXITCODE -ne 0) {throw "YARA failed on $($f.Name)"}
        [pscustomobject]@{File=$f.Name;SHA256=(Get-FileHash $f.FullName).Hash;Size=$f.Length;Matches=@($lines | ForEach-Object {($_ -split ' ')[0]})}
    }
}
function Capture-Window($stage,$start,$stop) {
    $filter="*[System[(EventID=1 or EventID=11 or EventID=13) and TimeCreated[@SystemTime >= '$start' and @SystemTime <= '$stop']]]"
    $evtx=Join-Path $run "$stage.evtx"
    $session=[System.Diagnostics.Eventing.Reader.EventLogSession]::GlobalSession
    $session.ExportLog($log,[System.Diagnostics.Eventing.Reader.PathType]::LogName,$filter,$evtx)
    $records=@(Get-WinEvent -Path $evtx -Oldest -ErrorAction SilentlyContinue)
    $events=@(foreach ($e in $records) {
        $xml=[xml]$e.ToXml()
        $fields=@{EventID=$e.Id;RecordId=$e.RecordId}
        foreach ($item in $xml.Event.EventData.Data) {$fields[$item.Name]=$item.'#text'}
        $fields
    })
    $hits=@(& (Join-Path $PSScriptRoot 'Match-Sigma.ps1') -RulesDir (Join-Path $root 'rules\sigma') -Events $events)
    [pscustomobject]@{StartUTC=$start;EndUTC=$stop;SysmonRows=$events.Count;Matches=$hits}
}
if (-not (Test-Path $Yara)) {throw "Missing YARA: $Yara"}
if ((Get-Service Sysmon64).Status -ne 'Running') {throw 'Sysmon64 is unavailable'}
if (@(Get-NetRoute -DestinationPrefix '0.0.0.0/0','::/0' -ErrorAction SilentlyContinue).Count) {throw 'Default route present. Stop and correct isolation.'}
$os=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$environment=[pscustomobject]@{Computer=$env:COMPUTERNAME;OS=$os.ProductName;Build=$os.CurrentBuild;UBR=$os.UBR;User=$env:USERNAME;Adapters=@(Get-NetAdapter | Select-Object Name,Status,InterfaceDescription);IPv4=@(Get-NetIPAddress -AddressFamily IPv4 | Select-Object IPAddress,PrefixLength);DefaultRoutes=0;Sysmon=(Get-Item 'C:\Windows\Sysmon64.exe').VersionInfo.FileVersion;Yara=(& $Yara --version);SysmonConfigSHA256=(Get-FileHash (Join-Path $root 'lab\sysmon.xml')).Hash}
Copy-Item (Join-Path $root 'fixtures\plain.bin') $control
@('Windows Registry Editor Version 5.00','','[HKEY_CURRENT_USER\Software\VNVP-Clean]','"Reader"="notepad.exe"') | Out-File (Join-Path $control 'ordinary.reg') -Encoding Unicode
foreach ($name in 'notepad.exe','reg.exe','whoami.exe') {Copy-Item (Join-Path "$env:WINDIR\System32" $name) $control}
$start=Stamp
$np=Start-Process notepad.exe -PassThru
Start-Sleep 2
if (-not $np.HasExited) { $null=$np.CloseMainWindow() }
Start-Sleep -Seconds $BaselineSeconds
$end=Stamp
$quiet=Capture-Window 'baseline' $start $end
$cleanScan=@(Scan-Files $control)
$start=Stamp
& (Join-Path $root 'emulation\RunKey.ps1') -OutputDir $positive
& (Join-Path $root 'emulation\Packing.ps1') -OutputDir $positive
Start-Sleep 4
$end=Stamp
$active=Capture-Window 'exercise' $start $end
$activeScan=@(Scan-Files $positive)
$wanted=@('Y1_Run_Key_Export','Y2_UPX_PE_Sections','Y3_Empty_Executable_PE_Section')
$rows=@(foreach ($name in $wanted) {
    [pscustomobject]@{Rule=$name;Baseline=@($cleanScan|Where-Object {$_.Matches -contains $name}).Count;Positive=@($activeScan|Where-Object {$_.Matches -contains $name}).Count}
}
foreach ($name in 'S1','S2','S3') {
    [pscustomobject]@{Rule=$name;Baseline=@($quiet.Matches|Where-Object Rule -eq $name).Count;Positive=@($active.Matches|Where-Object Rule -eq $name).Count}
})
$result=[pscustomobject]@{Environment=$environment;BaselineLog=$quiet;ExerciseLog=$active;ControlFiles=$cleanScan;PositiveFiles=$activeScan;Rules=$rows;Passed=(@($rows|Where-Object {$_.Baseline -ne 0 -or $_.Positive -lt 1}).Count -eq 0);Cleanup='Test-created Run value and temporary EXE removed and verified by each fixture.'}
$result|ConvertTo-Json -Depth 9|Out-File (Join-Path $run 'results.json') -Encoding utf8
$rows|Format-Table -AutoSize|Out-Host
Write-Host "Evidence: $run"
# Keep hashes and the two harmless positive artifacts. The original system files stay in the guest.
Get-ChildItem $control -Filter '*.exe' | Remove-Item -Force
if (-not $result.Passed) {throw "Unexpected counts. Inspect $run\results.json."}
