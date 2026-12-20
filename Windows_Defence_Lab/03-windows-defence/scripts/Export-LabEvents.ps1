$ErrorActionPreference = 'Stop'
$outDir = Join-Path $PSScriptRoot '..\private'
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
$events = Get-WinEvent -FilterHashtable @{
    LogName = 'Microsoft-Windows-Sysmon/Operational'
    Id = 1
    StartTime = (Get-Date).AddMinutes(-15)
}
$xml = '<Events>' + (($events | ForEach-Object { $_.ToXml() }) -join "`n") + '</Events>'
[System.IO.File]::WriteAllText((Join-Path $outDir 'sysmon-lab-events.xml'), $xml)
