"""Fixed read-only Windows PowerShell 5.1 projections. Inputs are never script text."""
from irsnapshot.collectors.contracts import WindowsQuery

_PREFIX = r'''
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
[Console]::InputEncoding = New-Object System.Text.UTF8Encoding($false)
$items = New-Object 'System.Collections.Generic.List[object]'
$issues = New-Object 'System.Collections.Generic.List[object]'
function Issue($err, [string]$target, [string]$field) {
    $category = 'unavailable'
    if ($err.Exception -is [System.UnauthorizedAccessException] -or $err.CategoryInfo.Category -eq 'PermissionDenied') { $category = 'access_denied' }
    $issues.Add(@{category=$category; message='Windows source could not be read'; target=$target; field=$field; exception_type=$err.Exception.GetType().FullName})
}
function S($value) { if ($null -eq $value) { return $null }; return [string]$value }
'''
_USERS = r'''
try {
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $qualified = $identity.Name -split '\\', 2
        $name = $qualified[-1]; $domain = $null
        if ($qualified.Count -eq 2) { $domain = $qualified[0] }
        $items.Add(@{name=$name; domain=$domain; sid=$identity.User.Value; source='current_token'})
    } finally { $identity.Dispose() }
} catch { Issue $_ 'current_token' '' }
try {
    # The bundled module may store its manifest in a version subdirectory.
    # Resolve it under this trusted absolute directory, never a user module path.
    Import-Module ($PSHOME + '\Modules\Microsoft.PowerShell.LocalAccounts') -ErrorAction Stop
    Get-LocalUser -ErrorAction Stop | ForEach-Object {
        try { $items.Add(@{name=$_.Name; sid=$_.SID.Value; source='local_account'; enabled=$_.Enabled}) }
        catch { Issue $_ 'local_accounts' '' }
    }
} catch { Issue $_ 'local_accounts' '' }
try {
    Import-Module ($PSHOME + '\Modules\Microsoft.PowerShell.LocalAccounts') -ErrorAction Stop
    Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | ForEach-Object {
        try {
            $qualified = $_.Name -split '\\', 2
            $name = $qualified[-1]; $domain = $null
            if ($qualified.Count -eq 2) { $domain = $qualified[0] }
            $items.Add(@{name=$name; domain=$domain; sid=$_.SID.Value; source='local_admin_member'; member_of_sid='S-1-5-32-544'})
        } catch { Issue $_ 'local_admin_members' '' }
    }
} catch { Issue $_ 'local_admin_members' '' }
@{kind='users'; items=@($items.ToArray()); issues=@($issues.ToArray())} | ConvertTo-Json -Depth 12 -Compress
'''
_TASKS = r'''
try {
    Import-Module ($PSHOME + '\Modules\ScheduledTasks\ScheduledTasks.psd1') -ErrorAction Stop
    Get-ScheduledTask -ErrorAction Stop | ForEach-Object {
        $task = $_
        $target = $task.TaskPath + $task.TaskName
        $actions = New-Object 'System.Collections.Generic.List[object]'
        $triggers = New-Object 'System.Collections.Generic.List[object]'
        foreach ($action in $task.Actions) {
            try {
                $class = $action.CimClass.CimClassName
                $kind = 'other'
                if ($class -eq 'MSFT_TaskExecAction') { $kind = 'exec' }
                if ($class -eq 'MSFT_TaskComHandlerAction') { $kind = 'com_handler' }
                $actions.Add(@{kind=$kind; executable=(S $action.Execute); arguments=(S $action.Arguments); working_directory=(S $action.WorkingDirectory); class_id=(S $action.ClassId)})
            } catch {
                $actions.Add(@{kind='other'})
                Issue $_ $target 'actions'
            }
        }
        foreach ($trigger in $task.Triggers) {
            try {
                $triggers.Add(@{kind=[string]$trigger.CimClass.CimClassName; enabled=$trigger.Enabled;
                    start_boundary_raw=(S $trigger.StartBoundary); end_boundary_raw=(S $trigger.EndBoundary);
                    user_id=(S $trigger.UserId); repetition_interval=(S $trigger.Repetition.Interval)})
            } catch { Issue $_ $target 'triggers' }
        }
        try {
            $principal = S $task.Principal.UserId
            if (-not $principal) { $principal = S $task.Principal.GroupId }
            $items.Add(@{name=$task.TaskName; task_path=$target; state=[string]$task.State;
                enabled=$task.Settings.Enabled; principal=$principal; actions=@($actions.ToArray()); triggers=@($triggers.ToArray())})
        } catch { Issue $_ $target '' }
    }
} catch { Issue $_ 'scheduled_tasks' '' }
@{kind='tasks'; items=@($items.ToArray()); issues=@($issues.ToArray())} | ConvertTo-Json -Depth 12 -Compress
'''
_SHORTCUTS = r'''
$inputData = [Console]::In.ReadToEnd() | ConvertFrom-Json
$shell = $null
try { $shell = New-Object -ComObject WScript.Shell }
catch { Issue $_ 'shortcuts' '' }
foreach ($path in $inputData.paths) {
    $record = @{path=[string]$path; target_path=$null; arguments=$null}
    $link = $null
    if ($null -ne $shell) {
        try {
            if (-not [System.IO.File]::Exists($path)) { throw 'Shortcut file is unavailable' }
            $link = $shell.CreateShortcut($path)
            $record.target_path = S $link.TargetPath
            $record.arguments = S $link.Arguments
            if (-not $record.target_path) { throw 'Shortcut target is unresolved' }
        } catch { Issue $_ ([string]$path) 'target_path' }
        finally { if ($null -ne $link) { [void][System.Runtime.InteropServices.Marshal]::FinalReleaseComObject($link) } }
    }
    $items.Add($record)
}
if ($null -ne $shell) { [void][System.Runtime.InteropServices.Marshal]::FinalReleaseComObject($shell) }
@{kind='shortcuts'; items=@($items.ToArray()); issues=@($issues.ToArray())} | ConvertTo-Json -Depth 12 -Compress
'''

# Tests replace this one line with stand-in commands.
DEFENDER_IMPORT = "Import-Module ($PSHOME + '\\Modules\\Defender') -ErrorAction Stop"
_DEFENDER = r'''
# Windows PowerShell writes warnings to standard output, which would break the response.
$WarningPreference = 'SilentlyContinue'
function Utc($value) {
    if ($null -eq $value) { return $null }
    return ([datetime]$value).ToUniversalTime().ToString('o', [Globalization.CultureInfo]::InvariantCulture)
}
'''
_DEFENDER_STATUS = _DEFENDER + r'''
try {
    IMPORT
    $status = Defender\Get-MpComputerStatus -ErrorAction Stop
    $items.Add(@{running_mode=(S $status.AMRunningMode); service_enabled=$status.AMServiceEnabled;
        antivirus_enabled=$status.AntivirusEnabled; real_time_enabled=$status.RealTimeProtectionEnabled;
        definitions_updated_at=(Utc $status.AntivirusSignatureLastUpdated)})
} catch { Issue $_ 'defender_status' '' }
@{kind='defender_status'; items=@($items.ToArray()); issues=@($issues.ToArray())} | ConvertTo-Json -Depth 12 -Compress
'''.replace('IMPORT', DEFENDER_IMPORT)
_DEFENDER_DETECTIONS = _DEFENDER + r'''
$clock = [Diagnostics.Stopwatch]::StartNew()
$count = @{times=0; records=0; names=0}
$cut = @{any=$false}
function Say([string]$message, [string]$category = 'unavailable') { $issues.Add(@{category=$category; message=$message; target='defender_records'}) }
function Time($value) { try { return Utc $value } catch { $count.times++; return $null } }
function Short($value) {
    if ($null -eq $value) { return $null }
    $text = [string]$value
    if ($text.Length -le 1024) { return $text }
    $cut.any = $true
    return $text.Substring(0, 1024)
}
function Number($value) { if ($null -eq $value) { return $null }; return [long]$value }
$threats = @{}
$rows = New-Object 'System.Collections.Generic.List[object]'
$threatsRead = $true
try {
    IMPORT
    try {
        Defender\Get-MpThreat -ErrorAction Stop | ForEach-Object {
            if ($clock.Elapsed.TotalSeconds -gt 30) { throw (New-Object TimeoutException) }
            $threats[[string]$_.ThreatID] = $_
        }
    } catch {
        $threatsRead = $false
        if ($_.Exception -is [TimeoutException]) { Say 'Reading the malware names took too long.' 'timeout' }
        else { Issue $_ 'defender_threats' '' }
    }
    try {
        Defender\Get-MpThreatDetection -ErrorAction Stop | ForEach-Object {
            if ($clock.Elapsed.TotalSeconds -gt 75) { throw (New-Object TimeoutException) }
            $rows.Add($_)
        }
    } catch {
        if ($rows.Count -eq 0 -or $_.Exception -isnot [TimeoutException]) { throw }
        Say 'Reading all detections took too long, so some are missing.' 'timeout'
    }
} catch { Issue $_ 'defender_detections' '' }
# The newest record of each threat that was not removed comes first, then the other records.
# The report decides again from the saved values; this only chooses what is kept.
$ranked = @(foreach ($row in $rows) {
    $threat = $threats[[string]$row.ThreatID]
    $time = [long]::MaxValue
    try { if ($null -ne $row.LastThreatStatusChangeTime) { $time = ([datetime]$row.LastThreatStatusChangeTime).ToUniversalTime().Ticks } } catch { }
    [pscustomobject]@{row=$row; threat=$threat; time=$time; removed=(
        2, 3, 4 -contains $row.ThreatStatusID -and $row.ActionSuccess -eq $true -and
        $null -ne $row.AdditionalActionsBitMask -and $row.AdditionalActionsBitMask -eq 0 -and
        $null -ne $threat -and $null -ne $threat.IsActive -and $threat.IsActive -eq $false)}
}) | Sort-Object -Property removed, @{Expression='time'; Descending=$true}
$seen = @{}
$first = New-Object 'System.Collections.Generic.List[object]'
$other = New-Object 'System.Collections.Generic.List[object]'
foreach ($entry in $ranked) {
    $ident = [string]$entry.row.ThreatID
    if ($entry.removed -or $seen.ContainsKey($ident)) { $other.Add($entry) } else { $seen[$ident] = $true; $first.Add($entry) }
}
$first.AddRange($other)
$recorded = @{}
foreach ($row in $rows) { $recorded[[string]$row.ThreatID] = $true }
$unrecorded = 0
foreach ($ident in $threats.Keys) { if ($threats[$ident].IsActive -eq $true -and -not $recorded.ContainsKey($ident)) { $unrecorded++ } }
if ($unrecorded) { Say "Active threats without a detection that could be read: $unrecorded." }
$left = 0; $leftOpen = 0
foreach ($entry in $first) {
    if ($items.Count -ge 200) { $left++; if (-not $entry.removed) { $leftOpen++ }; continue }
    try {
        $row = $entry.row; $threat = $entry.threat; $cut.any = $false; $more = 0
        if ($null -eq $threat) { $count.names++ }
        $names = New-Object 'System.Collections.Generic.List[object]'
        foreach ($name in $row.Resources) {
            if ([string]::IsNullOrEmpty([string]$name)) { $more++; continue }
            if ($names.Count -lt 10) { $names.Add((Short $name)) } else { $more++ }
        }
        $record = @{detection_id=(Short $row.DetectionID); threat_id=(Number $row.ThreatID); threat_name=(Short $threat.ThreatName);
            status_id=(Number $row.ThreatStatusID); action_succeeded=$row.ActionSuccess;
            additional_actions=(Number $row.AdditionalActionsBitMask); is_active=$threat.IsActive;
            did_execute=$threat.DidThreatExecute; process_name=(Short $row.ProcessName); resources=@($names.ToArray());
            resources_left_out=$more; detected_at=(Time $row.InitialDetectionTime); changed_at=(Time $row.LastThreatStatusChangeTime)}
        $record.text_shortened = $cut.any
        $items.Add($record)
    } catch { $count.records++ }
}
if ($left) { Say "$left more detections left out: the limit is 200. Not confirmed as removed among them: $leftOpen." }
if ($count.records) { Say "Detections that could not be read: $($count.records)." 'invalid_data' }
if ($count.times) { Say "Detection times that could not be read: $($count.times)." 'invalid_data' }
if ($count.names -and $threatsRead) { Say "Detections without a name and state in the list of threats: $($count.names)." }
@{kind='defender_detections'; items=@($items.ToArray()); issues=@($issues.ToArray())} | ConvertTo-Json -Depth 12 -Compress
'''.replace('IMPORT', DEFENDER_IMPORT)
_DEFENDER_ALLOWED = _DEFENDER + r'''
function Say([string]$message, [string]$category = 'unavailable') { $issues.Add(@{category=$category; message=$message; target='defender_settings'}) }
$count = @{unclear=0; left=0}
function Check($action, $id, $level) {
    try {
        if ($null -eq $action) { throw 'No action was returned' }
        $code = [long]$action
        if ($null -ne $id) { $id = [long]$id }
    } catch { $count.unclear++; return }
    # Microsoft documents 6, 9 and 11 as actions that do not remove a threat. The default (0) and the ones that
    # stop it (1, 2, 3 and 10) are not kept.
    if (0, 1, 2, 3, 10 -contains $code) { return }
    if (6, 9, 11 -notcontains $code) { $count.unclear++; return }
    if ($items.Count -ge 5000) { $count.left++; return }
    $items.Add(@{threat_id=$id; threat_level=$level; action_id=$code})
}
try {
    IMPORT
    $settings = Defender\Get-MpPreference -ErrorAction Stop
    $levels = 'severe', 'high', 'moderate', 'low', 'unknown'
    $ids = @($settings.ThreatIDDefaultAction_Ids | Where-Object { $null -ne $_ })
    # Without any value these are not settings, for example when Defender is off.
    if (-not $ids.Count -and -not @($levels | Where-Object { $null -ne $settings.($_ + 'ThreatDefaultAction') }).Count) {
        throw 'No settings were returned'
    }
    foreach ($level in $levels) { Check $settings.($level + 'ThreatDefaultAction') $null $level }
    $actions = @($settings.ThreatIDDefaultAction_Actions | Where-Object { $null -ne $_ })
    if ($ids.Count -ne $actions.Count) { Say 'The allowed threats could not be read: there is not one action for each threat.' 'invalid_data' }
    else { for ($index = 0; $index -lt $ids.Count; $index++) { Check $actions[$index] $ids[$index] $null } }
} catch { Issue $_ 'defender_allowed' '' }
if ($count.left) { Say "$($count.left) more allowed threats left out: the limit is 5000." }
if ($count.unclear) { Say "Actions for threats that could not be understood: $($count.unclear)." 'invalid_data' }
@{kind='defender_allowed'; items=@($items.ToArray()); issues=@($issues.ToArray())} | ConvertTo-Json -Depth 12 -Compress
'''.replace('IMPORT', DEFENDER_IMPORT)

SCRIPTS = {WindowsQuery.USERS: _PREFIX + _USERS, WindowsQuery.TASKS: _PREFIX + _TASKS,
           WindowsQuery.SHORTCUTS: _PREFIX + _SHORTCUTS,
           WindowsQuery.DEFENDER_STATUS: _PREFIX + _DEFENDER_STATUS,
           WindowsQuery.DEFENDER_DETECTIONS: _PREFIX + _DEFENDER_DETECTIONS,
           WindowsQuery.DEFENDER_ALLOWED: _PREFIX + _DEFENDER_ALLOWED}
