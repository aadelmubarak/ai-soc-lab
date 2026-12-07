<# Copies security-related events from this PC into private\windows.json, which Git ignores.
   Read-only. Run as administrator to include the Security log. #>
param([int]$Days = 1, [string]$Out = (Join-Path (Split-Path $PSScriptRoot) 'private\windows.json'))
$sources = @(
    @{ LogName = 'Security'; Id = 1102, 4624, 4625, 4732 },
    @{ LogName = 'System'; Id = 104, 7045 },
    @{ LogName = 'Microsoft-Windows-Sysmon/Operational'; Id = 1 }
)
$lines = New-Object Collections.Generic.List[string]
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
foreach ($s in $sources) {
    # Without this check, Windows reports "no events" instead of "access denied"
    if ($s.LogName -eq 'Security' -and -not $admin) { Write-Host 'Security: SKIPPED, run as administrator to read it'; continue }
    $s.StartTime = (Get-Date).AddDays(-$Days)
    try { $events = @(Get-WinEvent -FilterHashtable $s -ErrorAction Stop) }
    catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { $why = 'no matching events' }
        else { $why = "SKIPPED, $($_.Exception.Message)" }
        Write-Host "$($s.LogName): $why"
        continue
    }
    foreach ($e in $events) {
        $x = ([xml]$e.ToXml()).Event
        $data = @{}
        $nodes = @()
        if ($x.EventData) { $nodes = @($x.EventData.ChildNodes) }
        elseif ($x.UserData) { $nodes = @($x.UserData.FirstChild.ChildNodes) }
        foreach ($n in $nodes) {
            $name = $n.LocalName
            if ($name -eq 'Data') { $name = $n.GetAttribute('Name') }
            if ($name) { $data[$name.Substring(0, 1).ToLower() + $name.Substring(1)] = $n.InnerText }
        }
        # Same shape as Wazuh's archives.json, so either source works
        $lines.Add((@{
            id = "$($e.LogName)-$($e.RecordId)"
            timestamp = $e.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fff', [Globalization.CultureInfo]::InvariantCulture) + '+00:00'
            agent = @{ name = $e.MachineName }
            data = @{ win = @{ system = @{ eventID = "$($e.Id)"; channel = $e.LogName }; eventdata = $data } }
        } | ConvertTo-Json -Depth 6 -Compress))
    }
    Write-Host "$($s.LogName): $($events.Count) events"
}
New-Item -ItemType Directory -Force (Split-Path $Out) | Out-Null
[IO.File]::WriteAllLines($Out, $lines)
Write-Host "Saved $($lines.Count) events. Next: python -m soclab analyze `"$Out`""
