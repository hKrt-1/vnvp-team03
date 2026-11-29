# Emotet on Windows · VNVP Team 03

Safe defensive course lab for CYB3003-ENG-1. Omirzak Adilet (malware analyst), Nursalbek Fariza (detection engineer), Nurlan Nurislam (defense lead).

## Reproduce all six rules

1. Use a disposable x64 Windows 10/11 VirtualBox guest, Windows PowerShell 5.1, a single disconnected host-only virtual adapter, no default routes, no shared folders, clipboard or drag-and-drop. Transfer this checkout via read-only media to `C:\vnvp-team03`. Use official x64 Sysmon and YARA in `C:\VNVP-Tools`. Supply the official Microsoft VC++ x64 runtime if needed. The measured run used Sysmon 15.22 and YARA 4.5.4. Work at the guest console in elevated Windows PowerShell.
2. In a fresh guest initialize the binaries, logging and firewall. For a previously installed Sysmon use `-c` with the config path. The service must be running, YARA must print a version and the default-route query should return nothing. Shut down and take a clean snapshot before the emulations.

```powershell
Set-Location C:\vnvp-team03
Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Block
powershell -NoProfile -ExecutionPolicy RemoteSigned -File .\fixtures\Expand-Fixtures.ps1
C:\VNVP-Tools\Sysmon64.exe -accepteula -i C:\vnvp-team03\lab\sysmon.xml
Get-Service Sysmon64
Get-NetRoute -DestinationPrefix '0.0.0.0/0','::/0' -ErrorAction SilentlyContinue
C:\VNVP-Tools\yara64.exe --version
```

3. Boot from the prepared snapshot. In elevated Windows PowerShell:

```powershell
Set-Location C:\vnvp-team03
powershell -NoProfile -ExecutionPolicy RemoteSigned -File .\tests\Run-Lab.ps1
```

The collector starts Notepad, waits five minutes, exports Sysmon events 1/11/13 and scans five clean files. Then it runs both benign emulations, records an exercise window and scans the two positive artifacts. The registry fixture writes only a unique HKCU Run value targeting system Notepad, saves its read-back and removes it before logoff. The compression fixture copies a hash-verified harmless PE to a unique temporary path and deletes it without execution. The `.bin.gz` files expand to fixed test objects. `hello.s` documents the only executable behavior, ExitProcess(0).

4. Inspect the new directory in `C:\VNVP-Evidence`. `results.json` has UTC windows, per-file SHA-256, matches and record IDs. In Event Viewer use Open Saved Log for `baseline.evtx` and `exercise.evtx`, then inspect record numbers in Details → XML. The `positive` folder retains only the two benign artifacts for rescanning. Preserve evidence outside the disposable snapshot before restoring it.

```powershell
$run = Get-ChildItem C:\VNVP-Evidence -Directory | Sort-Object LastWriteTime -Descending | Select-Object -First 1
(Get-Content (Join-Path $run.FullName 'results.json') -Raw | ConvertFrom-Json).Rules | Format-Table
Get-WinEvent -Path (Join-Path $run.FullName 'exercise.evtx') -Oldest | Select-Object RecordId,Id,TimeCreated
```

## Measured results and limitations

`evidence/results.json` records one match for each of Y1, Y2, Y3, S1, S2 and S3 during exercise, zero on all clean controls. The idle event window contained 24 selected records and the exercise contained three. Records 3832 and 3834 share a ProcessGuid; 3837 records the temporary EXE creation. Original EVTX files are included in the team's offline lab ZIP. Their SHA-256 digests are `f9b34a647607db9e5bf2ec8d06888cb78208666a77294ac5bd459916643d5527` (baseline) and `737a630067ce07d2cacb5fa332744c9e3ade46a4356e5c17ddee2eb4e105687d` (exercise).

| Rule | Meaning | Likely benign explanation |
| --- | --- | --- |
| Y1 | HKCU Run and EXE in a registry export | Authorized startup agent |
| Y2 | UPX section labels in a PE | A compressed utility |
| Y3 | Empty executable section with ≥4 KiB virtual size | A packer or unusual linker |
| S1 | Sysmon 13, Run value written | Updater |
| S2 | Sysmon 1, reg.exe adding a named Run value | Administrator script |
| S3 | Sysmon 11, PowerShell writes an EXE in user Temp | Software deployment |

The `.yml` files use JSON syntax accepted by YAML 1.2. `Match-Sigma.ps1` evaluates the modifiers and selection used by these rules. Check field mappings and compiled syntax separately before using a SIEM. S3 establishes a local file write; determining network origin requires further evidence. A single quiet lab window cannot estimate a fleet false-positive rate.

## Seven-minute Stage 2 defense

Run the five-minute baseline before presenting. Omirzak explains the two source observations (0:00–1:15). Nursalbek runs both scripts in a fresh demo directory and scans it with YARA (1:15–4:30). Nurlan opens the saved Sysmon exercise and compares record IDs with the quiet period (4:30–6:20). Each student explains one limitation or cleanup check (6:20–7:00). Allow five minutes for individual questions. For the final use the timings in the slide notes and allow ten minutes for questions.

```powershell
Set-Location C:\vnvp-team03
$demo = New-Item -ItemType Directory -Path (Join-Path $env:TEMP ([guid]::NewGuid()))
.\emulation\RunKey.ps1 -OutputDir $demo.FullName
.\emulation\Packing.ps1 -OutputDir $demo.FullName
C:\VNVP-Tools\yara64.exe .\rules\yara\endpoint.yar $demo.FullName
```

Sources: [MITRE Emotet](https://attack.mitre.org/software/S0367/), [Sysmon](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon), [YARA](https://github.com/VirusTotal/yara/releases), [Sigma specification](https://sigmahq.io/sigma-specification/specification/sigma-rules-specification.html). AI disclosure: OpenAI Codex assisted with source research, scripts, lab operation, verification and writing.
