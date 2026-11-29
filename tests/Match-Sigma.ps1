param([Parameter(Mandatory)][string]$RulesDir,[object[]]$Events=@())
$ErrorActionPreference='Stop'
# Implements the single selection and modifiers used in these three checked-in rules.
foreach ($file in Get-ChildItem $RulesDir -Filter '*.yml' | Sort-Object Name) {
    $rule=Get-Content $file.FullName -Raw | ConvertFrom-Json
    if ($rule.detection.condition -ne 'selection') {throw 'Unsupported condition'}
    foreach ($event in $Events) {
        $ok=$true
        foreach ($field in $rule.detection.selection.PSObject.Properties) {
            $parts=$field.Name.Split('|')
            $actual=[string]$event[$parts[0]]
            $modifier=($parts | Select-Object -Skip 1) -join '|'
            foreach ($wanted in @($field.Value)) {
                switch ($modifier) {
                    '' { $match=($actual -ieq [string]$wanted) }
                    'endswith' { $match=$actual.EndsWith($wanted,[StringComparison]::OrdinalIgnoreCase) }
                    { $_ -in @('contains','contains|all') } { $match=$actual.IndexOf($wanted,[StringComparison]::OrdinalIgnoreCase) -ge 0 }
                    default { throw "Unsupported rule modifier $modifier" }
                }
                if (-not $match) {$ok=$false; break}
            }
            if (-not $ok) {break}
        }
        if ($ok) {
            [PSCustomObject]@{Rule=$file.BaseName;RecordId=$event.RecordId;EventID=$event.EventID;UtcTime=$event.UtcTime;ProcessGuid=$event.ProcessGuid}
        }
    }
}
