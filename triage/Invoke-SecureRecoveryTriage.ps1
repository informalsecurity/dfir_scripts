#Requires -Version 5.1
<#
.SYNOPSIS
    Secure Recovery Triage - vets restored Windows hosts for evidence of threat-actor (HOK) activity.

.DESCRIPTION
    Reads an incident IOC/TTP config (JSON) and sweeps the local host for matches:
      - Logons / RDP / lateral movement from compromised users, IPs and hosts
      - Services, scheduled tasks, WMI, registry autoruns, IFEO, security-config tampering
      - Defender detections / tampering, PowerShell logging, PSReadLine history
      - User profiles created/used during the window
      - New folders/files in attacker staging paths + SHA256 hashing vs known-bad hashes
      - Execution artifacts (Prefetch, BAM), live network, DNS cache, processes
    Produces a uniquely-named results folder (CSV / JSON / HTML) and appends a one-line
    rollup to Results\_ScanSummary.csv so many hosts can be scanned from one thumb drive.

    The script is read-only against the host, except (optionally) temporarily loading
    offline user registry hives (reg load / reg unload). Disable with -NoHiveLoad.

.PARAMETER ConfigPath
    Path to the incident JSON config.
.PARAMETER OutputRoot
    Where results are written. Default: <script folder>\Results
.PARAMETER SkipChecks
    Check modules to skip: Logons, RDP, LateralMovement, Sysmon, ScheduledTasks, Defender,
    PowerShell, Profiles, FileSystem, Persistence, ExecutionArtifacts, Network, Processes
.PARAMETER NoHiveLoad
    Do not load offline user NTUSER.DAT hives.
.PARAMETER SkipHashing
    Enumerate files but do not hash them (fast mode).

.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File E:\SRT\Invoke-SecureRecoveryTriage.ps1 -ConfigPath E:\SRT\config.json

.NOTES
    Exit codes: 0 = No indicators found, 1 = Review, 2 = INVESTIGATE, 3 = Inconclusive, 10 = Fatal error
    Requires: Windows PowerShell 5.1, run as Administrator.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$ConfigPath,
    [string]$OutputRoot,
    [string[]]$SkipChecks = @(),
    [switch]$NoHiveLoad,
    [switch]$SkipHashing
)

$ErrorActionPreference = 'Continue'
$ProgressPreference    = 'SilentlyContinue'
$script:ScriptVersion  = '1.3.1'
$script:ScanStart      = Get-Date

#region ---------------------------------------------------------------- State
$script:Findings         = New-Object System.Collections.Generic.List[object]
$script:FindingIndex     = @{}
$script:FileInventory    = New-Object System.Collections.Generic.List[object]
$script:NewFolders       = New-Object System.Collections.Generic.List[object]
$script:Autoruns         = New-Object System.Collections.Generic.List[object]
$script:ExecArtifacts    = New-Object System.Collections.Generic.List[object]
$script:LogonInventory   = @{}
$script:LogInfo          = @{}
$script:QueryStats       = New-Object System.Collections.Generic.List[object]
$script:Telemetry        = New-Object System.Collections.Generic.List[object]
$script:CoverageWarnings = New-Object System.Collections.Generic.List[string]
$script:ScanErrors       = New-Object System.Collections.Generic.List[object]
$script:FailedChecks     = New-Object System.Collections.Generic.List[string]
$script:CheckTimings     = New-Object System.Collections.Generic.List[object]
$script:UserHives        = New-Object System.Collections.Generic.List[object]
$script:HashCache        = @{}
$script:SidNameCache     = @{}
$script:Stats            = @{ FilesEnumerated = 0; FilesInWindow = 0; FilesHashed = 0; HashErrors = 0; DirErrors = 0; EventParseErrors = 0 }
$script:SevRank          = @{ 'High' = 3; 'Medium' = 2; 'Low' = 1; 'Info' = 0 }
$script:Sha256           = [System.Security.Cryptography.SHA256]::Create()
$script:SkipHashing      = [bool]$SkipHashing
$script:NoHiveLoad       = [bool]$NoHiveLoad
$script:LogFile          = $null
$script:OutDir           = $null
$script:FatalError       = $null
$script:ExitCode         = 10
$script:MaxHashBytes     = 200MB
$script:MaxEvents        = 250000
$script:EventBudgetSec   = 240
$script:EventQueryMaxSec = 90
$script:EventSecondsUsed = 0.0
$script:FsBudgetSec      = 150
$script:MaxFilesPerWalk  = 30000
$script:FsBudgetHit      = $false
$script:SidTimeoutSec    = 15
$script:MaxHivesToLoad   = 40
$script:HashNoExt        = $true
$script:AccountEvents    = New-Object System.Collections.Generic.List[object]
$script:AccountProfiles  = @{}
$script:BizDays          = $null
$script:BizStartMin      = 480
$script:BizEndMin        = 1020
$script:SelfSkips        = 0
#endregion

#region ---------------------------------------------------------------- Utility
function Write-Log {
    param([string]$Message, [ValidateSet('INFO', 'WARN', 'ERROR', 'HIT', 'OK')][string]$Level = 'INFO')
    $line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    $color = switch ($Level) { 'WARN' { 'Yellow' } 'ERROR' { 'Red' } 'HIT' { 'Magenta' } 'OK' { 'Green' } default { 'Gray' } }
    Write-Host $line -ForegroundColor $color
    if ($script:LogFile) { try { Add-Content -LiteralPath $script:LogFile -Value $line -Encoding UTF8 } catch { } }
}

function Add-ScanError {
    param([string]$Check, [string]$Message)
    $script:ScanErrors.Add([pscustomobject]@{ Time = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'); Check = $Check; Message = $Message })
    Write-Log "$Check - $Message" 'WARN'
}

function New-StringSet {
    param([string[]]$Items = @())
    $s = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($i in $Items) { if (-not [string]::IsNullOrWhiteSpace($i)) { [void]$s.Add($i.Trim()) } }
    return , $s
}

function ConvertTo-PlainArray {
    # PS 5.1 throws 'Argument types do not match' on @($x) when $x is a generic List/HashSet: copy element-wise instead
    param($Collection)
    $a = New-Object System.Collections.ArrayList
    if ($null -ne $Collection) { foreach ($x in $Collection) { [void]$a.Add($x) } }
    return , $a.ToArray()
}

function Get-MaxSeverity {
    param([string[]]$Severities)
    $best = 'Info'
    foreach ($s in $Severities) { if ($s -and $script:SevRank.ContainsKey($s) -and $script:SevRank[$s] -gt $script:SevRank[$best]) { $best = $s } }
    return $best
}

function Format-Time {
    param($T)
    if ($null -eq $T) { return '' }
    try { return ([datetime]$T).ToString('yyyy-MM-dd HH:mm:ss') } catch { return [string]$T }
}

function Limit-Text {
    param([string]$Text, [int]$Max = 400)
    if (-not $Text) { return '' }
    $t = ($Text -replace '\s+', ' ').Trim()
    if ($t.Length -gt $Max) { return $t.Substring(0, $Max) + '...' }
    return $t
}

function Test-InWindow {
    param($T)
    if ($null -eq $T) { return $false }
    try { $d = [datetime]$T } catch { return $false }
    return ($d -ge $script:WinStart -and $d -le $script:WinEnd)
}

function ConvertFrom-CimDate {
    param($Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetime]) { return $Value }
    try { return [System.Management.ManagementDateTimeConverter]::ToDateTime([string]$Value) } catch { return $null }
}

function Get-CimSafe {
    param([string]$ClassName, [string]$Namespace = 'root\cimv2', [string]$Filter)
    $p = @{ ClassName = $ClassName; Namespace = $Namespace; ErrorAction = 'Stop' }
    if ($Filter) { $p['Filter'] = $Filter }
    try { return @(Get-CimInstance @p) }
    catch {
        try {
            $w = @{ Class = $ClassName; Namespace = $Namespace; ErrorAction = 'Stop' }
            if ($Filter) { $w['Filter'] = $Filter }
            return @(Get-WmiObject @w)
        } catch {
            Add-ScanError "WMI $ClassName" $_.Exception.Message
            return @()
        }
    }
}

function Get-SeverityFromScore {
    param([int]$Score, [string]$Class)
    if ($Class -eq 'IOC') { return 'High' }
    if ($Score -ge 70) { return 'High' }
    if ($Score -ge 40) { return 'Medium' }
    if ($Score -ge 10) { return 'Low' }
    return 'Info'
}

function Add-Finding {
    # Every finding carries a Score (0-100+), a Class and the Reasons behind the score.
    #   Class IOC       = definitive indicator (hash / exact path / unique tool / C2 / log cleared...) -> INVESTIGATE on its own
    #   Class Account   = compromised-account activity, scored with context (baseline, hours, source)
    #   Class Heuristic = TTP-shaped behaviour, adds to the host score (capped per category)
    #   Class Context / Coverage = shown for the analyst, never drive the verdict
    # -Severity is still accepted from older call sites and only used to derive a default score.
    param(
        [ValidateSet('High', 'Medium', 'Low', 'Info')][string]$Severity = 'Info',
        [string]$Category, [string]$Check, [string]$Indicator, [string]$Detail,
        $Time = $null, [string]$Source = '', [string]$Mitre = '', [string]$Key = '',
        [int]$Score = -1, [ValidateSet('IOC', 'Account', 'Heuristic', 'Context', 'Coverage')][string]$Class = 'Heuristic', [string]$Reasons = ''
    )
    if ($Score -lt 0) { $Score = switch ($Severity) { 'High' { 50 } 'Medium' { 25 } 'Low' { 8 } default { 0 } } }
    if ($Category -eq 'Coverage') { $Class = 'Coverage' }
    if ($Class -eq 'Coverage' -or $Class -eq 'Context') { $Score = [math]::Min($Score, 9) }
    if (-not $Key) { $Key = "$Category|$Check|$Indicator|$Detail" }
    $dt = $null
    if ($null -ne $Time) { try { $dt = [datetime]$Time } catch { $dt = $null } }
    $existing = $script:FindingIndex[$Key]
    if ($existing) {
        $existing.Hits = $existing.Hits + 1
        if ($dt) {
            if (-not $existing.FirstSeen -or $dt -lt $existing.FirstSeen) { $existing.FirstSeen = $dt }
            if (-not $existing.LastSeen -or $dt -gt $existing.LastSeen) { $existing.LastSeen = $dt }
        }
        if ($Score -gt $existing.Score) { $existing.Score = $Score; if ($Reasons) { $existing.Reasons = $Reasons } }
        if ($Class -eq 'IOC') { $existing.Class = 'IOC' }
        $existing.Severity = Get-SeverityFromScore $existing.Score $existing.Class
        return
    }
    $sev = Get-SeverityFromScore $Score $Class
    $f = [pscustomobject][ordered]@{
        Severity  = $sev
        Score     = $Score
        Class     = $Class
        Category  = $Category
        Check     = $Check
        Indicator = (Limit-Text $Indicator 600)
        Reasons   = (Limit-Text $Reasons 600)
        Detail    = (Limit-Text $Detail 1500)
        FirstSeen = $dt
        LastSeen  = $dt
        Hits      = 1
        Source    = $Source
        Mitre     = $Mitre
    }
    $script:Findings.Add($f)
    $script:FindingIndex[$Key] = $f
    if ($Class -eq 'IOC' -or $Score -ge 40) { Write-Log ("[{0} {1}] {2} / {3} : {4}" -f $sev, $Score, $Category, $Check, (Limit-Text $Indicator 160)) 'HIT' }
}

function ConvertTo-TypeClassName {
    # Normalises logon-type names / numbers from config or events into one vocabulary
    param([string]$Value)
    switch -Regex (([string]$Value).Trim()) {
        '^(10|12|rdp|remoteinteractive|cachedremoteinteractive|remote ?desktop)$' { return 'RDP' }
        '^(2|interactive|console)$' { return 'Interactive' }
        '^(3|network)$' { return 'Network' }
        '^(4|batch|scheduledtask|task)$' { return 'Batch' }
        '^(5|service)$' { return 'Service' }
        '^(7|13|unlock|cachedunlock)$' { return 'Unlock' }
        '^(8|networkcleartext)$' { return 'NetworkCleartext' }
        '^(9|newcredentials|runas)$' { return 'NewCredentials' }
        '^(11|cachedinteractive|cached)$' { return 'CachedInteractive' }
        default { return ([string]$Value).Trim() }
    }
}

function Get-AccountProfile {
    param([string]$User, [string]$Sid)
    if ($Sid -and $script:AccountProfiles.ContainsKey($Sid)) { return $script:AccountProfiles[$Sid] }
    $s = Get-ShortUser $User
    if ($s -and $script:AccountProfiles.ContainsKey($s)) { return $script:AccountProfiles[$s] }
    return $null
}

function Test-AfterHours {
    # Outside configured business hours (default 08:00-17:00 Mon-Fri, host local time). Weekends are after hours.
    param($T)
    if ($null -eq $T) { return $false }
    $d = [datetime]$T
    if (-not $script:BizDays.Contains($d.DayOfWeek.ToString().Substring(0, 3))) { return $true }
    $m = $d.Hour * 60 + $d.Minute
    return ($m -lt $script:BizStartMin -or $m -ge $script:BizEndMin)
}

function Test-AllowedTask {
    # Returns the matching AllowedScheduledTasks pattern for a task (full path like \Folder\Name, or leaf name), else $null
    param([string]$FullName, [string]$Leaf)
    if (-not $script:AllowedTaskNames -or $script:AllowedTaskNames.Count -eq 0) { return $null }
    $m = Test-WildcardList $FullName $script:AllowedTaskNames
    if (-not $m -and $Leaf) { $m = Test-WildcardList $Leaf $script:AllowedTaskNames }
    if (-not $m -and $FullName -and -not $FullName.StartsWith('\')) { $m = Test-WildcardList ('\' + $FullName) $script:AllowedTaskNames }
    return $m
}

function Register-AllowedTaskBinaries {
    # Remembers files an allow-listed task executes so file/BAM/process heuristics skip them (hash/name IOCs still apply)
    param([string]$CommandText)
    if (-not $CommandText) { return }
    $x = [Environment]::ExpandEnvironmentVariables($CommandText)
    $found = @()
    foreach ($m in [regex]::Matches($x, '[A-Za-z]:\\[^"\r\n,|<>]+?\.[A-Za-z0-9]{1,5}(?=["\s,]|$)')) { $found += $m.Value.Trim() }
    $p = Get-ExecutablePath $CommandText; if ($p) { $found += $p }
    foreach ($f in $found) {
        [void]$script:AllowedTaskBinaries.Add($f)
        # Optionally trust the folder the task runs from (not Windows/System32 itself)
        $dir = Split-Path $f -Parent
        if ($script:AllowTaskFolders -and $dir -and $dir -notmatch '^[A-Za-z]:\\?$|^[A-Za-z]:\\(Windows(\\System32|\\SysWOW64|\\Temp)?|ProgramData|PerfLogs|Users\\Public)$|\\AppData\\(Local\\Temp|Roaming|Local)$') { [void]$script:AllowedTaskDirs.Add($dir) }
    }
}

function Test-ScannerArtifact {
    # True when text/path refers to this scanner (its folder, script name, or the hives it mounts)
    param([string]$Text)
    if (-not $Text) { return $false }
    if ($Text.IndexOf('Invoke-SecureRecoveryTriage', [System.StringComparison]::OrdinalIgnoreCase) -ge 0) { return $true }
    if ($script:ScriptDir -and $Text.IndexOf($script:ScriptDir, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) { return $true }
    if ($Text -match 'HKU\\SRT_|_hivetmp') { return $true }
    return $false
}

function Get-ShortUser {
    param([string]$User)
    if (-not $User) { return '' }
    $u = $User.Trim()
    $i = $u.LastIndexOf('\'); if ($i -ge 0) { $u = $u.Substring($i + 1) }
    $j = $u.IndexOf('@'); if ($j -gt 0) { $u = $u.Substring(0, $j) }
    return $u.ToLowerInvariant()
}

function Get-ShortHost {
    param([string]$Name)
    if (-not $Name) { return '' }
    $h = $Name.Trim().TrimStart('\').TrimEnd('$')
    if ($h -match '^\d{1,3}(\.\d{1,3}){3}$') { return $h }
    $i = $h.IndexOf('.'); if ($i -gt 0) { $h = $h.Substring(0, $i) }
    return $h.ToUpperInvariant()
}

function ConvertTo-IPv4UInt {
    param([string]$Ip)
    try {
        $a = [System.Net.IPAddress]::Parse($Ip)
        if ($a.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) { return $null }
        $b = $a.GetAddressBytes(); [Array]::Reverse($b)
        return [uint64][BitConverter]::ToUInt32($b, 0)
    } catch { return $null }
}

function New-IpMatcher {
    param([string[]]$Entries = @())
    $m = @{ Exact = (New-StringSet @()); Cidrs = (New-Object System.Collections.Generic.List[object]); ExactList = (New-Object System.Collections.Generic.List[string]) }
    foreach ($e in $Entries) {
        if (-not $e) { continue }
        $e = $e.Trim()
        if ($e -match '^(\d{1,3}(\.\d{1,3}){3})/(\d{1,2})$') {
            $net = ConvertTo-IPv4UInt $Matches[1]; $bits = [int]$Matches[3]
            if ($null -ne $net -and $bits -le 32) {
                if ($bits -eq 0) { $mask = [uint64]0 } else { $mask = ([uint64]4294967295 -shl (32 - $bits)) -band [uint64]4294967295 }
                $m.Cidrs.Add(@{ Net = ($net -band $mask); Mask = $mask; Text = $e })
            }
        } else { [void]$m.Exact.Add($e); $m.ExactList.Add($e) }
    }
    return $m
}

function Test-IpMatcher {
    param($Matcher, [string]$Ip)
    if ($null -eq $Matcher -or [string]::IsNullOrWhiteSpace($Ip)) { return $false }
    $Ip = $Ip.Trim()
    if ($Ip.StartsWith('::ffff:')) { $Ip = $Ip.Substring(7) }
    if ($Ip -eq '-' -or $Ip -eq '::1' -or $Ip -eq '127.0.0.1' -or $Ip -eq '0.0.0.0' -or $Ip -eq '::') { return $false }
    if ($Matcher.Exact.Contains($Ip)) { return $true }
    if ($Matcher.Cidrs.Count -gt 0) {
        $n = ConvertTo-IPv4UInt $Ip
        if ($null -ne $n) { foreach ($c in $Matcher.Cidrs) { if (($n -band $c.Mask) -eq $c.Net) { return $true } } }
    }
    return $false
}

function Test-HostIpMatch { param([string]$Ip) return (Test-IpMatcher $script:CompHostIps $Ip) }
function Test-C2IpMatch   { param([string]$Ip) return (Test-IpMatcher $script:C2Ips $Ip) }

function Test-HostNameMatch {
    param([string]$Name)
    $s = Get-ShortHost $Name
    if (-not $s -or $s -eq '-') { return $false }
    if ($s -match '^\d{1,3}(\.\d{1,3}){3}$') { return (Test-HostIpMatch $s) }
    return $script:CompHostNames.Contains($s)
}

function Test-UserMatch {
    param([string]$User, [string]$Sid = '')
    if ($Sid -and $script:CompSids.Contains($Sid)) { return $true }
    if (-not $User -or $User -eq '-') { return $false }
    return $script:CompUsers.Contains((Get-ShortUser $User))
}

function Test-LeafUserMatch {
    param([string]$Leaf)
    if (-not $Leaf) { return $false }
    if ($script:CompUsers.Contains($Leaf)) { return $true }
    foreach ($u in $script:CompUsers) { if ($Leaf.StartsWith($u + '.', [System.StringComparison]::OrdinalIgnoreCase)) { return $true } }
    return $false
}

function Test-DomainMatch {
    param([string]$Name)
    if (-not $Name) { return $null }
    $n = $Name.Trim().TrimEnd('.')
    foreach ($d in $script:C2Domains) { if ($n -eq $d -or $n -like ('*.' + $d)) { return $d } }
    return $null
}

function Test-WildcardList {
    param([string]$Value, [string[]]$Patterns)
    if (-not $Value -or -not $Patterns) { return $null }
    foreach ($p in $Patterns) { if ($Value -like $p) { return $p } }
    return $null
}

function Invoke-WithTimeout {
    # Runs a self-contained scriptblock in a separate runspace; returns $true if it finished in time.
    # Used for calls that can hang on isolated hosts (SID translation, domain group member lookups).
    param([scriptblock]$Script, [object[]]$ArgumentList = @(), [int]$Seconds = 15)
    $ps = [powershell]::Create()
    [void]$ps.AddScript($Script.ToString())
    foreach ($a in $ArgumentList) { [void]$ps.AddArgument($a) }
    $h = $ps.BeginInvoke()
    $done = $h.AsyncWaitHandle.WaitOne([int]($Seconds * 1000))
    if ($done) { try { [void]$ps.EndInvoke($h) } catch { }; $ps.Dispose() }
    else { try { [void]$ps.BeginStop($null, $null) } catch { } }
    return $done
}

function Resolve-SidBatch {
    # Translates SIDs to names once, with a timeout (isolated hosts cannot reach a DC and Translate() can hang)
    param([string[]]$Sids)
    $todo = @($Sids | Where-Object { $_ -and -not $script:SidNameCache.ContainsKey($_) } | Select-Object -Unique)
    if ($todo.Count -eq 0) { return }
    $shared = [hashtable]::Synchronized(@{})
    $sb = {
        param($list, $out)
        foreach ($s in $list) {
            try { $out[$s] = (New-Object System.Security.Principal.SecurityIdentifier($s)).Translate([System.Security.Principal.NTAccount]).Value } catch { $out[$s] = '' }
        }
    }
    $argv = New-Object object[] 2; $argv[0] = $todo; $argv[1] = $shared
    $ok = Invoke-WithTimeout -Script $sb -ArgumentList $argv -Seconds $script:SidTimeoutSec
    foreach ($k in @($shared.Keys)) { $script:SidNameCache[$k] = [string]$shared[$k] }
    if (-not $ok) { Write-Log "SID translation timed out after $($script:SidTimeoutSec)s (DC unreachable?) - $($shared.Count)/$($todo.Count) resolved; falling back to profile folder names" 'WARN' }
}

function Resolve-SidName {
    # Cache-only lookup (populated by Resolve-SidBatch); falls back to the profile folder name
    param([string]$Sid)
    if (-not $Sid) { return '' }
    $n = ''
    if ($script:SidNameCache.ContainsKey($Sid)) { $n = [string]$script:SidNameCache[$Sid] }
    if (-not $n -and $script:Profiles) {
        foreach ($p in $script:Profiles) { if ($p.Sid -eq $Sid) { $n = '?\' + (Split-Path $p.Path -Leaf) } }
    }
    return $n
}

function Test-SidOrNameMatch {
    # Matches a SID (from registry/BAM etc.) to compromised users even when offline (no DC to translate)
    param([string]$Sid)
    if ($script:CompSids.Contains($Sid)) { return $true }
    $n = Resolve-SidName $Sid
    if (-not $n) { return $false }
    if (Test-UserMatch $n) { return $true }
    if ($n.StartsWith('?\')) { return (Test-LeafUserMatch $n.Substring(2)) }
    return $false
}
#endregion

#region ---------------------------------------------------------------- Config
function Get-CfgValue {
    param($Object, [string]$Name, $Default = $null)
    if ($null -eq $Object) { return $Default }
    $p = $Object.PSObject.Properties[$Name]
    if ($null -eq $p -or $null -eq $p.Value) { return $Default }
    return $p.Value
}

function Get-CfgList {
    param($Object, [string]$Name)
    $out = @()
    foreach ($i in @(Get-CfgValue $Object $Name $null)) {
        if ($null -ne $i) { $s = ([string]$i).Trim(); if ($s -and -not $s.StartsWith('#')) { $out += $s } }
    }
    return $out   # unrolled on purpose: callers wrap in @() when they need an array
}

function Get-CfgPathEntries {
    param($Object, [string]$Name, [int]$DefaultDepth)
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($i in @(Get-CfgValue $Object $Name $null)) {
        if ($null -eq $i) { continue }
        if ($i -is [string]) {
            if ($i.Trim() -and -not $i.Trim().StartsWith('#')) { $out.Add([pscustomobject]@{ Path = $i.Trim(); MaxDepth = $DefaultDepth; Severity = 'Medium' }) }
        } else {
            $p = [string](Get-CfgValue $i 'Path' '')
            $d = [int](Get-CfgValue $i 'MaxDepth' $DefaultDepth)
            $sv = [string](Get-CfgValue $i 'Severity' 'Medium'); if ($sv -notin 'High', 'Medium', 'Low') { $sv = 'Medium' }
            if ($p) { $out.Add([pscustomobject]@{ Path = $p.Trim(); MaxDepth = $d; Severity = $sv }) }
        }
    }
    return , $out
}

function ConvertTo-LocalTime {
    param($Value, [string]$FieldName)
    if ($null -eq $Value -or [string]::IsNullOrWhiteSpace([string]$Value)) { throw "Config value $FieldName is required" }
    if ($Value -is [datetime]) { return $Value }
    try { return ([DateTimeOffset]::Parse([string]$Value, [System.Globalization.CultureInfo]::InvariantCulture)).LocalDateTime }
    catch { throw "Config value $FieldName ('$Value') is not a valid date/time. Use ISO 8601, e.g. 2026-11-01T00:00:00-05:00" }
}

function ConvertTo-WildcardRegex {
    # Converts a wildcard (* ?) pattern into a regex fragment; * never crosses a path separator or quote
    param([string]$Pattern)
    $e = [regex]::Escape($Pattern)
    return $e.Replace('\*', '[^\\/"]*').Replace('\?', '[^\\/"]')
}

function New-Rx {
    param([string]$Pattern)
    return New-Object System.Text.RegularExpressions.Regex($Pattern, ([System.Text.RegularExpressions.RegexOptions]'IgnoreCase, Compiled'))
}

function Add-TextRule {
    param([string]$Label, [string]$Regex, [string]$Severity, [int]$Points = -1, [string]$Class = 'Heuristic')
    if ($Points -lt 0) { $Points = switch ($Severity) { 'High' { 50 } 'Medium' { 25 } 'Low' { 8 } default { 0 } } }
    try {
        $null = New-Object System.Text.RegularExpressions.Regex($Regex)   # validate before it joins a combined group
        $script:TextRules.Add([pscustomobject]@{ Label = $Label; Pattern = $Regex; Rx = $null; Severity = $Severity; Points = $Points; Class = $Class })
    } catch { Write-Log "Invalid pattern ignored ($Label): $Regex" 'WARN' }
}

function Complete-TextRules {
    # Rules are evaluated as combined alternation groups (one regex pass per ~40 rules); individual
    # regexes only run when a group hits, which keeps large event volumes fast.
    $script:TextRuleGroups = New-Object System.Collections.Generic.List[object]
    $chunk = 40
    for ($i = 0; $i -lt $script:TextRules.Count; $i += $chunk) {
        $members = New-Object System.Collections.Generic.List[object]
        $alts = @()
        for ($j = $i; $j -lt [math]::Min($i + $chunk, $script:TextRules.Count); $j++) {
            $r = $script:TextRules[$j]
            $r.Rx = New-Object System.Text.RegularExpressions.Regex($r.Pattern, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
            $members.Add($r); $alts += ('(?:' + $r.Pattern + ')')
        }
        $combined = New-Rx ($alts -join '|')
        $script:TextRuleGroups.Add([pscustomobject]@{ Rx = $combined; Rules = $members })
    }
}

function Initialize-Configuration {
    param($Cfg)

    $script:IncidentName = [string](Get-CfgValue $Cfg 'IncidentName' 'Unnamed Incident')

    # ---- Search window
    $sw = Get-CfgValue $Cfg 'SearchWindow' $null
    if ($null -eq $sw) { throw 'Config is missing SearchWindow { Start, End }' }
    $script:WinStart = ConvertTo-LocalTime (Get-CfgValue $sw 'Start' $null) 'SearchWindow.Start'
    $script:WinEnd   = ConvertTo-LocalTime (Get-CfgValue $sw 'End' $null) 'SearchWindow.End'
    $pad = [double](Get-CfgValue $sw 'PaddingHours' 0)
    if ($pad -gt 0) { $script:WinStart = $script:WinStart.AddHours(-$pad); $script:WinEnd = $script:WinEnd.AddHours($pad) }
    if ($script:WinEnd -le $script:WinStart) { throw 'SearchWindow.End must be after SearchWindow.Start' }

    # ---- Options
    $o = Get-CfgValue $Cfg 'Options' $null
    $script:MaxDepth            = [int](Get-CfgValue $o 'MaxDepth' 8)
    $script:MaxHashBytes        = [int64](Get-CfgValue $o 'MaxHashFileSizeMB' 100) * 1MB
    $script:MaxEvents           = [int](Get-CfgValue $o 'MaxEventsPerQuery' 250000)
    $script:EventBudgetSec      = [int](Get-CfgValue $o 'EventLogBudgetSeconds' 240)
    $script:EventQueryMaxSec    = [int](Get-CfgValue $o 'EventQueryMaxSeconds' 90)
    $script:FsBudgetSec         = [int](Get-CfgValue $o 'FileSystemBudgetSeconds' 150)
    $script:MaxFilesPerWalk     = [int](Get-CfgValue $o 'MaxFilesPerWalk' 30000)
    $script:SidTimeoutSec       = [int](Get-CfgValue $o 'SidResolveTimeoutSeconds' 15)
    $script:MaxHivesToLoad      = [int](Get-CfgValue $o 'MaxHivesToLoad' 40)
    $script:HashNoExt           = [bool](Get-CfgValue $o 'HashExtensionlessFiles' $true)
    $script:RequireIdentityIocs = [bool](Get-CfgValue $o 'RequireIdentityIOCs' $true)
    $script:HashAllInToolPaths  = [bool](Get-CfgValue $o 'HashAllFilesInToolPaths' $true)
    $script:HashExecOutsideWindow = [bool](Get-CfgValue $o 'HashExecutablesOutsideWindowInToolPaths' $true)
    $script:FullDriveNameSearch = [bool](Get-CfgValue $o 'FullDriveToolNameSearch' $false)
    $script:ScanAllFixedDrives  = [bool](Get-CfgValue $o 'ScanAllFixedDrives' $true)
    if (-not [bool](Get-CfgValue $o 'LoadOfflineUserHives' $true)) { $script:NoHiveLoad = $true }
    $skip = @($SkipChecks) + @(Get-CfgList $o 'SkipChecks')
    $script:SkipSet = New-StringSet $skip

    $hx = @(Get-CfgList $o 'HashExtensions')
    if ($hx.Count -eq 0) {
        $hx = @('.exe', '.dll', '.sys', '.scr', '.com', '.cpl', '.ocx', '.msi', '.msp', '.bat', '.cmd', '.ps1', '.psm1', '.psd1',
            '.vbs', '.vbe', '.js', '.jse', '.wsf', '.wsh', '.hta', '.lnk', '.jar', '.py', '.dat', '.bin', '.iso', '.img',
            '.vhd', '.vhdx', '.zip', '.7z', '.rar', '.gz', '.tar')
    }
    $script:HashExt    = New-StringSet ($hx | ForEach-Object { if ($_.StartsWith('.')) { $_ } else { '.' + $_ } })
    $script:ExecExt    = New-StringSet @('.exe', '.dll', '.sys', '.scr', '.com', '.cpl', '.ocx', '.msi', '.msp')
    $script:ScriptExt  = New-StringSet @('.bat', '.cmd', '.ps1', '.psm1', '.vbs', '.vbe', '.js', '.jse', '.wsf', '.wsh', '.hta', '.py', '.jar')
    $script:ArchiveExt = New-StringSet @('.zip', '.7z', '.rar', '.gz', '.tar', '.iso', '.img', '.vhd', '.vhdx')

    # ---- Business hours (weekends = after hours by default)
    $bh = Get-CfgValue $Cfg 'BusinessHours' $null
    $toMin = { param($v, $def) try { $p = ([string]$v).Split(':'); return [int]$p[0] * 60 + $(if ($p.Count -gt 1) { [int]$p[1] } else { 0 }) } catch { return $def } }
    $script:BizStartMin = & $toMin (Get-CfgValue $bh 'Start' '08:00') 480
    $script:BizEndMin   = & $toMin (Get-CfgValue $bh 'End' '17:00') 1020
    $days = @(Get-CfgList $bh 'Days'); if ($days.Count -eq 0) { $days = @('Mon', 'Tue', 'Wed', 'Thu', 'Fri') }
    $script:BizDays = New-StringSet @($days | ForEach-Object { $_.Substring(0, [math]::Min(3, $_.Length)) })

    # ---- Scoring thresholds
    $sc = Get-CfgValue $Cfg 'Scoring' $null
    $script:InvEventScore = [int](Get-CfgValue $sc 'InvestigateEventScore' 70)
    $script:InvHostScore  = [int](Get-CfgValue $sc 'InvestigateHostScore' 150)
    $script:RevEventScore = [int](Get-CfgValue $sc 'ReviewEventScore' 40)
    $script:RevHostScore  = [int](Get-CfgValue $sc 'ReviewHostScore' 40)
    $script:CategoryCap   = [int](Get-CfgValue $sc 'CategoryCap' 60)
    $script:AccountCap    = [int](Get-CfgValue $sc 'AccountCategoryCap' 100)
    $script:BaselineDays  = [int](Get-CfgValue $sc 'BaselineDays' 30)

    # ---- Users
    $script:CompUsers = New-StringSet @()
    $script:CompSids  = New-StringSet @()
    $script:CompUserRaw = @()
    foreach ($u in (Get-CfgList $Cfg 'CompromisedUsers')) {
        if ($u -match '^S-1-\d+(-\d+)+$') { [void]$script:CompSids.Add($u) }
        else {
            $s = Get-ShortUser $u
            if ($s) { [void]$script:CompUsers.Add($s) }
            $raw = $u.Trim(); $bi = $raw.LastIndexOf('\'); if ($bi -ge 0) { $raw = $raw.Substring($bi + 1) }
            $ai = $raw.IndexOf('@'); if ($ai -gt 0) { $raw = $raw.Substring(0, $ai) }
            if ($raw) { $script:CompUserRaw += $raw }
        }
    }

    # ---- Account profiles: expected behaviour of compromised accounts (also added to CompromisedUsers)
    $script:AccountProfiles = @{}
    foreach ($ap in @(Get-CfgValue $Cfg 'AccountProfiles' $null)) {
        if ($null -eq $ap) { continue }
        $nm = [string](Get-CfgValue $ap 'Name' ''); $sid = [string](Get-CfgValue $ap 'Sid' '')
        if (-not $nm -and -not $sid) { continue }
        $types = New-StringSet @(Get-CfgList $ap 'ExpectedLogonTypes' | ForEach-Object { ConvertTo-TypeClassName $_ })
        $prof = [pscustomobject]@{
            Name = $nm; Sid = $sid; Types = $types
            Sources = @(Get-CfgList $ap 'ExpectedSources')
            TaskAccount = [bool](Get-CfgValue $ap 'ScheduledTaskAccount' $false)
            ServiceAccount = [bool](Get-CfgValue $ap 'ServiceAccount' $false)
            AfterHoursOk = [bool](Get-CfgValue $ap 'AfterHoursExpected' $false)
            Notes = [string](Get-CfgValue $ap 'Notes' '')
        }
        if ($nm) {
            $short = Get-ShortUser $nm; $script:AccountProfiles[$short] = $prof
            if (-not $script:CompUsers.Contains($short)) {
                [void]$script:CompUsers.Add($short)
                $raw = $nm.Trim(); $bi = $raw.LastIndexOf('\'); if ($bi -ge 0) { $raw = $raw.Substring($bi + 1) }
                $ai = $raw.IndexOf('@'); if ($ai -gt 0) { $raw = $raw.Substring(0, $ai) }
                $script:CompUserRaw += $raw
            }
        }
        if ($sid) { $script:AccountProfiles[$sid] = $prof; [void]$script:CompSids.Add($sid) }
    }

    # ---- Compromised hosts (self excluded so local events do not self-match)
    $ch = Get-CfgValue $Cfg 'CompromisedHosts' $null
    $script:CompHostNames = New-StringSet @()
    $script:CompHostRaw = @()
    $selfShort = Get-ShortHost $env:COMPUTERNAME
    foreach ($h in (Get-CfgList $ch 'Hostnames')) {
        $s = Get-ShortHost $h
        if (-not $s) { continue }
        if ($s -eq $selfShort) {
            $script:SelfListedAsCompromised = $true
            continue
        }
        [void]$script:CompHostNames.Add($s)
        $script:CompHostRaw += $s
        if ($h.Trim() -ne $s) { $script:CompHostRaw += $h.Trim() }
    }
    $hostIps = @()
    foreach ($ip in (Get-CfgList $ch 'IPs')) {
        if ($script:OwnIPs -contains $ip) { $script:SelfListedAsCompromised = $true; continue }
        $hostIps += $ip
    }
    $script:CompHostIps = New-IpMatcher $hostIps
    # IP values usable in event-log XPath filters (exact IPs + CIDRs expanded when /24 or smaller, plus ::ffff: forms)
    $script:XPathIps = @()
    foreach ($ip in $script:CompHostIps.ExactList) { $script:XPathIps += $ip }
    foreach ($c in $script:CompHostIps.Cidrs) {
        $bits = [int](($c.Text -split '/')[1])
        if ($bits -lt 24) { $script:CoverageWarnings.Add("CIDR $($c.Text) is larger than /24 - used for live/text matching but NOT for event-log filtering; list key IPs explicitly"); continue }
        $count = [int][math]::Pow(2, 32 - $bits)
        for ($k = 0; $k -lt $count; $k++) {
            $b = [BitConverter]::GetBytes([uint32]($c.Net + $k)); [Array]::Reverse($b)
            $script:XPathIps += (New-Object System.Net.IPAddress(, $b)).ToString()
        }
    }
    $script:XPathIps = @($script:XPathIps | Select-Object -Unique)
    $script:XPathIps = @($script:XPathIps) + @($script:XPathIps | ForEach-Object { '::ffff:' + $_ })

    if ($script:RequireIdentityIocs) {
        if ($script:CompUsers.Count -eq 0 -and $script:CompSids.Count -eq 0) { $script:CoverageWarnings.Add('No CompromisedUsers configured - compromised-account checks did not run (add accounts + SIDs to config)') }
        if ($script:CompHostNames.Count -eq 0 -and $script:CompHostIps.ExactList.Count -eq 0 -and $script:CompHostIps.Cidrs.Count -eq 0) { $script:CoverageWarnings.Add('No CompromisedHosts configured - lateral-movement-from-known-host checks did not run (add hostnames + IPs to config)') }
    }

    # ---- Network IOCs
    $ni = Get-CfgValue $Cfg 'NetworkIOCs' $null
    $script:C2Ips     = New-IpMatcher (Get-CfgList $ni 'IPs')
    $script:C2Domains = @(Get-CfgList $ni 'Domains' | ForEach-Object { $_.Trim().TrimEnd('.').ToLowerInvariant() })

    # ---- Tools
    $script:ToolLeafNames = @(); $script:ToolFullPaths = @()
    foreach ($t in (Get-CfgList $Cfg 'ToolNames')) {
        $x = [Environment]::ExpandEnvironmentVariables($t)
        if ($x.Contains('\') -or $x.Contains('/')) { $script:ToolFullPaths += $x } else { $script:ToolLeafNames += $x }
    }
    $script:AllowedTools = @(Get-CfgList $Cfg 'AllowedTools')
    $script:WatchNames = @(Get-CfgList $Cfg 'WatchlistToolNames' | Where-Object { -not (Test-WildcardList $_ $script:AllowedTools) })
    $script:ToolPathEntries  = Get-CfgPathEntries $Cfg 'ToolPaths' $script:MaxDepth
    $script:ExtraScanEntries = Get-CfgPathEntries $Cfg 'AdditionalScanPaths' $script:MaxDepth
    $script:ExcludePaths = @(Get-CfgList $Cfg 'ExcludePaths' | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_) })

    $script:ToolLeafRx = New-Object System.Collections.Generic.List[object]
    foreach ($n in $script:ToolLeafNames) { $script:ToolLeafRx.Add([pscustomobject]@{ Pattern = $n; Rx = (New-Rx ('^' + (ConvertTo-WildcardRegex $n) + '$')) }) }
    $script:ToolFullRx = New-Object System.Collections.Generic.List[object]
    foreach ($n in $script:ToolFullPaths) { $script:ToolFullRx.Add([pscustomobject]@{ Pattern = $n; Rx = (New-Rx ('^' + (ConvertTo-WildcardRegex $n) + '$')) }) }
    $script:WatchLeafRx = New-Object System.Collections.Generic.List[object]
    foreach ($n in $script:WatchNames) { $script:WatchLeafRx.Add([pscustomobject]@{ Pattern = $n; Rx = (New-Rx ('^' + (ConvertTo-WildcardRegex $n) + '$')) }) }

    # ---- Hashes
    $script:BadHashes = New-StringSet @()
    foreach ($h in (Get-CfgList $Cfg 'BadHashes')) {
        $hh = ($h -replace '\s', '').ToUpperInvariant()
        if ($hh -match '^[0-9A-F]{64}$') { [void]$script:BadHashes.Add($hh) } else { Write-Log "Ignoring invalid SHA256 in config: $h" 'WARN' }
    }

    $script:BadTaskNames    = @(Get-CfgList $Cfg 'ScheduledTaskNames')
    $script:AllowedTaskNames = @(Get-CfgList $Cfg 'AllowedScheduledTasks')
    $script:AllowedTaskBinaries = New-StringSet @()
    $script:AllowedTaskDirs = New-StringSet @()
    $script:AllowTaskFolders = [bool](Get-CfgValue (Get-CfgValue $Cfg 'Options' $null) 'AllowListTaskFolders' $true)
    $script:BadServiceNames = @(Get-CfgList $Cfg 'ServiceNames')
    $script:Keywords        = @(Get-CfgList $Cfg 'Keywords')
    $script:SuspiciousPatterns = @(Get-CfgList $Cfg 'SuspiciousCommandPatterns')

    # ---- Built-in heuristics (ToolPaths are folded in so every check treats them as staging locations)
    $tpFrag = @()
    foreach ($e in $script:ToolPathEntries) {
        $b = [Environment]::ExpandEnvironmentVariables($e.Path).TrimEnd('*').TrimEnd('\')
        if ($b) { $tpFrag += ((ConvertTo-WildcardRegex $b) + '\\') }
    }
    $tpAlt = ''; if ($tpFrag.Count) { $tpAlt = '|' + ($tpFrag -join '|') }
    $script:RiskyPathRx     = New-Rx ('\\Users\\Public\\|\\AppData\\Local\\Temp\\|\\Windows\\Temp\\|\\PerfLogs\\|\\Downloads\\|\\Desktop\\|^[A-Za-z]:\\ProgramData\\[^\\]+$|\\\$Recycle\.Bin\\|^[A-Za-z]:\\[^\\]+$' + $tpAlt)
    $script:RiskyLocationRx = New-Rx ('\\Users\\Public\\|\\AppData\\Local\\Temp\\|\\Windows\\Temp\\|\\PerfLogs\\|\\Downloads\\|\\Desktop\\|[A-Za-z]:\\ProgramData\\[^\\"]+\.(exe|dll|bat|cmd|ps1|vbs|js|hta)|%TEMP%|%TMP%|%PUBLIC%|\\\$Recycle\.Bin\\|^"?[A-Za-z]:\\[^\\"]+\.(exe|dll|bat|cmd|ps1)' + $tpAlt)
    $script:ServiceAbuseRx  = New-Rx '(cmd(\.exe)?"?\s+/[ck]\s|%comspec%|powershell|pwsh|mshta|rundll32|regsvr32|wscript|cscript|\\\\127\.0\.0\.1\\|\\\\localhost\\|ADMIN\$\\|\\\\\.\\pipe\\)'
    $script:LolbinRx        = New-Rx '\b(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin|msiexec|wmic|forfiles|curl|bash)(\.exe)?\b'

    # ---- Text rules (applied to command lines, script blocks, task actions, services, history...)
    $script:TextRules = New-Object System.Collections.Generic.List[object]
    foreach ($n in $script:ToolLeafNames) { Add-TextRule "ToolName: $n" ('(?<![\w-])' + (ConvertTo-WildcardRegex $n) + '(?![\w-])') 'High' 80 'IOC' }
    foreach ($p in $script:ToolFullPaths) { Add-TextRule "ToolPath: $p" (ConvertTo-WildcardRegex $p) 'High' 90 'IOC' }
    foreach ($e in $script:ToolPathEntries) {
        if ($e.Severity -eq 'Low') { continue }   # generic staging dirs (Temp) are too common in command lines
        $b = [Environment]::ExpandEnvironmentVariables($e.Path).TrimEnd('*').TrimEnd('\')
        if ($b) { Add-TextRule "AttackerPath: $($e.Path)" ((ConvertTo-WildcardRegex $b) + '(?=[\\"\s]|$)') $e.Severity 30 }
    }
    foreach ($n in $script:WatchNames) { Add-TextRule "Watchlist: $n" ('(?<![\w-])' + (ConvertTo-WildcardRegex $n) + '(?![\w-])') 'Medium' 20 }
    foreach ($k in $script:Keywords) { Add-TextRule "Keyword: $k" ([regex]::Escape($k)) 'High' 80 'IOC' }
    foreach ($ip in $script:C2Ips.ExactList) { Add-TextRule "C2-IP: $ip" ('(?<![\d.])' + [regex]::Escape($ip) + '(?![\d])') 'High' 80 'IOC' }
    foreach ($d in $script:C2Domains) { Add-TextRule "C2-Domain: $d" ('(?<![\w-])' + [regex]::Escape($d) + '(?![\w-])') 'High' 80 'IOC' }
    foreach ($ip in $script:CompHostIps.ExactList) { Add-TextRule "CompromisedHostIP: $ip" ('(?<![\d.])' + [regex]::Escape($ip) + '(?![\d])') 'Medium' 30 }
    foreach ($h in $script:CompHostNames) { Add-TextRule "CompromisedHost: $h" ('(?<![\w-])' + [regex]::Escape($h) + '(?![\w-])') 'Medium' 30 }
    foreach ($p in $script:SuspiciousPatterns) { Add-TextRule "TTP: $p" $p 'Medium' 25 }
    Complete-TextRules

    Write-Log ("Window: {0} -> {1} (host local time)" -f (Format-Time $script:WinStart), (Format-Time $script:WinEnd))
    Write-Log ("IOCs loaded: users={0} sids={1} hosts={2} hostIPs={3} toolNames={4} toolPaths={5} hashes={6} tasks={7} services={8} keywords={9} c2IPs={10} c2Domains={11} textRules={12}" -f `
            $script:CompUsers.Count, $script:CompSids.Count, $script:CompHostNames.Count, ($script:CompHostIps.ExactList.Count + $script:CompHostIps.Cidrs.Count),
        ($script:ToolLeafNames.Count + $script:ToolFullPaths.Count), $script:ToolPathEntries.Count, $script:BadHashes.Count,
        $script:BadTaskNames.Count, $script:BadServiceNames.Count, $script:Keywords.Count,
        ($script:C2Ips.ExactList.Count + $script:C2Ips.Cidrs.Count), $script:C2Domains.Count, $script:TextRules.Count)
}
#endregion

#region ---------------------------------------------------------------- Matching helpers
function Get-TextMatches {
    param([string]$Text)
    $out = New-Object System.Collections.Generic.List[object]
    if ([string]::IsNullOrEmpty($Text)) { return , $out }
    foreach ($g in $script:TextRuleGroups) {
        if ($g.Rx.IsMatch($Text)) { foreach ($r in $g.Rules) { if ($r.Rx.IsMatch($Text)) { $out.Add($r) } } }
    }
    return , $out
}

function Resolve-RuleHits {
    param($RuleHits)
    $sev = 'Info'; $labels = New-Object System.Collections.Generic.List[string]; $pts = 0; $ioc = $false; $n = 0
    foreach ($r in $RuleHits) {
        $labels.Add($r.Label); $n++
        if ($script:SevRank[$r.Severity] -gt $script:SevRank[$sev]) { $sev = $r.Severity }
        if ($r.Points -gt $pts) { $pts = $r.Points }
        if ($r.Class -eq 'IOC') { $ioc = $true }
    }
    if ($n -gt 1) { $pts += [math]::Min(20, 5 * ($n - 1)) }   # several distinct rules on the same text add a little
    return [pscustomobject]@{ Severity = $sev; Labels = ($labels -join '; '); Count = $labels.Count; Points = $pts; IsIOC = $ioc }
}

function Add-TextFinding {
    # Evaluates text against all text rules and merges with caller-supplied context (BaseScore / ExtraIndicators)
    param(
        [string]$Text, [string]$Category, [string]$Check, [string]$Detail, $Time = $null,
        [string]$Source = '', [string]$Mitre = '', [string]$Key = '',
        [string]$BaseSeverity = 'Info', [string[]]$ExtraIndicators = @(), [int]$BaseScore = -1,
        [string]$BaseClass = 'Heuristic', [string]$Reasons = '', [switch]$IocOnly
    )
    if (Test-ScannerArtifact $Text) { $script:SelfSkips++; return }
    $rh = Get-TextMatches $Text
    if ($IocOnly) { $rh = @($rh | Where-Object { $_.Class -eq 'IOC' }) }   # allow-listed items: only definitive IOCs still count
    $h = Resolve-RuleHits $rh
    if ($BaseScore -lt 0) { $BaseScore = switch ($BaseSeverity) { 'High' { 50 } 'Medium' { 25 } 'Low' { 8 } default { 0 } } }
    $ind = @()
    if ($ExtraIndicators) { $ind += $ExtraIndicators }
    if ($h.Count -gt 0) { $ind += $h.Labels }
    if ($ind.Count -eq 0) { return }
    $score = [math]::Max($BaseScore, $h.Points)
    if ($BaseScore -gt 0 -and $h.Points -gt 0) { $score += 10 }
    $class = $BaseClass; if ($h.IsIOC) { $class = 'IOC' }
    if (-not $Key) { $Key = "$Category|$Check|" + (Limit-Text $Detail 300) }
    $rs = $Reasons; if ($h.Count -gt 0) { $rs = (@($Reasons, "matched: $($h.Labels)") | Where-Object { $_ }) -join '; ' }
    Add-Finding -Category $Category -Check $Check -Indicator ($ind -join '; ') -Detail $Detail -Time $Time -Source $Source -Mitre $Mitre -Key $Key -Score $score -Class $class -Reasons $rs
}
#endregion

#region ---------------------------------------------------------------- File helpers
function Get-Sha256 {
    param([string]$Path)
    if ($script:SkipHashing) { return '' }
    if ($script:HashCache.ContainsKey($Path)) { return $script:HashCache[$Path] }
    $h = ''; $fs = $null
    try {
        $share = [System.IO.FileShare]([System.IO.FileShare]::ReadWrite -bor [System.IO.FileShare]::Delete)
        $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, $share)
        if ($fs.Length -le $script:MaxHashBytes) {
            $h = [BitConverter]::ToString($script:Sha256.ComputeHash($fs)).Replace('-', '')
            $script:Stats['FilesHashed'] += 1
        } else { $h = 'SKIPPED_TOO_LARGE' }
    } catch { $script:Stats['HashErrors'] += 1; $h = '' }
    finally { if ($fs) { $fs.Dispose() } }
    $script:HashCache[$Path] = $h
    return $h
}

function Get-SignatureInfo {
    param([string]$Path)
    try {
        $s = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
        $signer = ''
        if ($s.SignerCertificate) { $signer = $s.SignerCertificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false) }
        return [pscustomobject]@{ Status = [string]$s.Status; Signer = $signer }
    } catch { return [pscustomobject]@{ Status = 'Error'; Signer = '' } }
}

function Get-ZoneInfo {
    param([string]$Path)
    try {
        $z = @(Get-Content -LiteralPath $Path -Stream 'Zone.Identifier' -ErrorAction Stop)
        $zid = ($z | Where-Object { $_ -like 'ZoneId=*' } | Select-Object -First 1) -replace '^ZoneId=', ''
        $url = ($z | Where-Object { $_ -like 'HostUrl=*' } | Select-Object -First 1) -replace '^HostUrl=', ''
        $ref = ($z | Where-Object { $_ -like 'ReferrerUrl=*' } | Select-Object -First 1) -replace '^ReferrerUrl=', ''
        return ("Zone={0}; HostUrl={1}; Referrer={2}" -f $zid, $url, $ref)
    } catch { return '' }
}

function Get-ExecutablePath {
    param([string]$CommandLine)
    if ([string]::IsNullOrWhiteSpace($CommandLine)) { return $null }
    try {
        $c = [Environment]::ExpandEnvironmentVariables($CommandLine.Trim())
        if ($c.StartsWith('\??\')) { $c = $c.Substring(4) }
        if ($c -match '^\\SystemRoot\\') { $c = $env:SystemRoot + $c.Substring(11) }
        if ($c -match '^system32\\') { $c = Join-Path $env:SystemRoot $c }
        $p = $null
        if ($c.StartsWith('"')) { $end = $c.IndexOf('"', 1); if ($end -gt 1) { $p = $c.Substring(1, $end - 1) } }
        elseif ($c -match '^(.+?\.(exe|dll|sys|com|bat|cmd|ps1|vbs|js|scr))(\s|,|$)') { $p = $Matches[1] }
        else { $p = ($c -split '\s+')[0] }
        if (-not $p) { return $null }
        if (Test-Path -LiteralPath $p -PathType Leaf) { return $p }
        if (-not [System.IO.Path]::IsPathRooted($p)) {
            foreach ($cand in @((Join-Path $env:SystemRoot "System32\$p"), (Join-Path $env:SystemRoot "System32\$p.exe"))) {
                if (Test-Path -LiteralPath $cand -PathType Leaf) { return $cand }
            }
        }
    } catch { }
    return $null
}

function Test-BinaryHash {
    param([string]$CommandLine, [string]$Category, [string]$Check, [string]$Context)
    if ($script:BadHashes.Count -eq 0) { return }
    $p = Get-ExecutablePath $CommandLine
    if (-not $p) { return }
    $h = Get-Sha256 $p
    if ($h.Length -eq 64 -and $script:BadHashes.Contains($h)) {
        Add-Finding -Score 100 -Class 'IOC' -Category $Category -Check $Check -Indicator "Known bad SHA256: $h" -Detail "$Context; Binary=$p" -Source 'SHA256' -Mitre 'T1588'
    }
}

function Test-Excluded {
    param([string]$Path)
    foreach ($p in $script:ExcludePaths) { if ($Path -like $p) { return $true } }
    return $false
}

function Test-UnderReparsePoint {
    param([string]$Path)
    try {
        $d = New-Object System.IO.DirectoryInfo($Path)
        while ($d) {
            if ($d.Exists -and (($d.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)) { return $true }
            $d = $d.Parent
        }
    } catch { }
    return $false
}
#endregion

#region ---------------------------------------------------------------- Registry helpers
function Open-RegKey {
    param([Microsoft.Win32.RegistryKey]$Base, [string]$Path)
    if ($null -eq $Base) { return $null }
    try { return $Base.OpenSubKey($Path, $false) } catch { return $null }
}

function Get-RegValueMap {
    param([Microsoft.Win32.RegistryKey]$Base, [string]$Path)
    $map = @{}
    $k = Open-RegKey $Base $Path
    if ($null -eq $k) { return $map }
    try {
        foreach ($n in $k.GetValueNames()) {
            try { $map[$n] = $k.GetValue($n, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) } catch { }
        }
    } finally { $k.Close() }
    return $map
}

function Get-RegSubKeys {
    param([Microsoft.Win32.RegistryKey]$Base, [string]$Path)
    $k = Open-RegKey $Base $Path
    if ($null -eq $k) { return , @() }
    try { return , @($k.GetSubKeyNames()) } catch { return , @() } finally { $k.Close() }
}

function Get-RegValue {
    param([Microsoft.Win32.RegistryKey]$Base, [string]$Path, [string]$Name)
    $k = Open-RegKey $Base $Path
    if ($null -eq $k) { return $null }
    try { return $k.GetValue($Name, $null) } catch { return $null } finally { $k.Close() }
}

function Format-RegData {
    param($Data)
    if ($null -eq $Data) { return '' }
    if ($Data -is [byte[]]) { return '(binary ' + $Data.Length + ' bytes)' }
    if ($Data -is [array]) { return ($Data -join ' | ') }
    return [string]$Data
}
#endregion

#region ---------------------------------------------------------------- Event log helpers
function Get-LogStatus {
    param([string]$LogName)
    if ($script:LogInfo.ContainsKey($LogName)) { return $script:LogInfo[$LogName] }
    $o = [ordered]@{ Log = $LogName; Exists = $false; Enabled = $false; Records = 0; MaxSizeMB = 0; Oldest = $null; Newest = $null; Status = 'MISSING'; Note = '' }
    try {
        $li = Get-WinEvent -ListLog $LogName -ErrorAction Stop
        $o.Exists = $true; $o.Enabled = $li.IsEnabled; $o.Records = $li.RecordCount
        $o.MaxSizeMB = [math]::Round($li.MaximumSizeInBytes / 1MB, 1)
        try { $o.Oldest = (Get-WinEvent -LogName $LogName -MaxEvents 1 -Oldest -ErrorAction Stop).TimeCreated } catch { }
        try { $o.Newest = (Get-WinEvent -LogName $LogName -MaxEvents 1 -ErrorAction Stop).TimeCreated } catch { }
        if (-not $o.Oldest) { if ($li.IsEnabled) { $o.Status = 'EMPTY' } else { $o.Status = 'DISABLED' } }
        elseif ($o.Oldest -le $script:WinStart) { $o.Status = 'FULL' }
        elseif ($o.Oldest -le $script:WinEnd) { $o.Status = 'PARTIAL'; $o.Note = 'Log starts ' + (Format-Time $o.Oldest) + ' - earlier window activity not visible (rolled over or cleared)' }
        else { $o.Status = 'NONE'; $o.Note = 'Log starts after the search window ends' }
        if ($o.Newest -and $o.Newest -lt $script:WinStart) { $o.Note = ($o.Note + ' No events after window start - restore point may predate the incident.').Trim() }
    } catch {
        if ($_.Exception.Message -match 'denied|unauthorized') { $o.Status = 'ACCESS DENIED'; $o.Exists = $true }
        else { $o.Status = 'MISSING' }
    }
    $obj = [pscustomobject]$o
    $script:LogInfo[$LogName] = $obj
    return $obj
}

function Get-CaseVariants {
    # Event-log XPath string comparison can be case-sensitive: emit common casings of each value
    param([string[]]$Values)
    $o = @()
    foreach ($v in $Values) {
        if (-not $v) { continue }
        $o += $v; $o += $v.ToLowerInvariant(); $o += $v.ToUpperInvariant()
        if ($v.Length -gt 1) { $o += ($v.Substring(0, 1).ToUpperInvariant() + $v.Substring(1).ToLowerInvariant()) }
    }
    return @($o | Select-Object -Unique)
}

function New-DataConditions {
    # Returns XPath EventData conditions (chunked) matching Field against any of Values
    param([string]$Field, [string[]]$Values, [int]$Chunk = 20)
    $out = @()
    $vals = @($Values | Where-Object { $_ -and $_ -notmatch "['<>&]" } | Select-Object -Unique)
    for ($i = 0; $i -lt $vals.Count; $i += $Chunk) {
        $last = [math]::Min($i + $Chunk, $vals.Count) - 1
        $part = @($vals[$i..$last])
        $out += ('EventData[' + (($part | ForEach-Object { "Data[@Name='$Field']='$_'" }) -join ' or ') + ']')
    }
    return $out
}

function Get-UserConditions {
    # Conditions matching compromised users by name (case variants) and SID for the given field names
    param([string]$NameField, [string]$SidField)
    $c = @()
    if ($NameField -and $script:CompUserRaw.Count) { $c += @(New-DataConditions $NameField (Get-CaseVariants $script:CompUserRaw)) }
    if ($SidField -and $script:CompSids.Count) { $c += @(New-DataConditions $SidField (ConvertTo-PlainArray $script:CompSids)) }
    return $c
}

function Get-HostConditions {
    param([string]$IpField, [string]$HostField)
    $c = @()
    if ($IpField -and $script:XPathIps.Count) { $c += @(New-DataConditions $IpField $script:XPathIps) }
    if ($HostField -and $script:CompHostRaw.Count) { $c += @(New-DataConditions $HostField (Get-CaseVariants $script:CompHostRaw)) }
    return $c
}

function Invoke-EventQuery {
    # Reads events in the search window with EventLogReader (much faster than Get-WinEvent in a pipeline).
    #  -Conditions   : XPath EventData filters, OR-ed (each becomes its own <Select>) - filtering happens in the
    #                  event log service so huge DC / file server Security logs are not pulled into PowerShell.
    #  -FilteredOnly : skip entirely when no conditions exist (e.g. no compromised users configured)
    #  -Critical     : a time-budget truncation blocks a clean verdict
    param([string]$LogName, [int[]]$Id, [scriptblock]$Process, [string[]]$Conditions = @(), [switch]$FilteredOnly, [switch]$Critical, $From = $null, $To = $null)
    $label = "$LogName [$($Id -join ',')]"
    $st = Get-LogStatus $LogName
    if (-not $st.Exists -or $st.Status -eq 'ACCESS DENIED') {
        $script:QueryStats.Add([pscustomobject]@{ Log = $LogName; Ids = ($Id -join ','); Selects = 0; Events = 0; Seconds = 0; Note = $st.Status })
        return 0
    }
    $Conditions = @($Conditions | Where-Object { $_ })
    if ($FilteredOnly -and $Conditions.Count -eq 0) {
        $script:QueryStats.Add([pscustomobject]@{ Log = $LogName; Ids = ($Id -join ','); Selects = 0; Events = 0; Seconds = 0; Note = 'Skipped - no matching IOCs configured' })
        return 0
    }
    $remaining = $script:EventBudgetSec - $script:EventSecondsUsed
    if ($remaining -le 2) {
        $script:QueryStats.Add([pscustomobject]@{ Log = $LogName; Ids = ($Id -join ','); Selects = 0; Events = 0; Seconds = 0; Note = 'SKIPPED - event log time budget exhausted' })
        if ($Critical) { $script:CoverageWarnings.Add("$label not queried - event log time budget exhausted (raise Options.EventLogBudgetSeconds)") }
        return 0
    }
    $limit = [math]::Min([double]$script:EventQueryMaxSec, $remaining)

    $fmt = "yyyy-MM-dd'T'HH:mm:ss.fff'Z'"
    $qs = $script:WinStart; $qe = $script:WinEnd
    if ($null -ne $From) { $qs = [datetime]$From }; if ($null -ne $To) { $qe = [datetime]$To }
    $t1 = $qs.ToUniversalTime().ToString($fmt); $t2 = $qe.ToUniversalTime().ToString($fmt)
    $sys = "TimeCreated[@SystemTime>='$t1' and @SystemTime<='$t2']"
    if ($Id) { $sys = '(' + (($Id | ForEach-Object { "EventID=$_" }) -join ' or ') + ") and $sys" }
    $sel = @()
    if ($Conditions.Count) { foreach ($c in $Conditions) { $sel += "*[System[$sys] and $c]" } } else { $sel += "*[System[$sys]]" }
    $pathEsc = [System.Security.SecurityElement]::Escape($LogName)
    $inner = ($sel | ForEach-Object { '<Select Path="' + $pathEsc + '">' + [System.Security.SecurityElement]::Escape($_) + '</Select>' }) -join ''
    $xml = '<QueryList><Query Id="0" Path="' + $pathEsc + '">' + $inner + '</Query></QueryList>'

    $evCount = 0; $note = ''; $truncated = $false
    $seen = $null; if ($sel.Count -gt 1) { $seen = New-Object 'System.Collections.Generic.HashSet[long]' }
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $reader = $null
    try {
        $argv = New-Object object[] 3
        $argv[0] = $null; $argv[1] = [System.Diagnostics.Eventing.Reader.PathType]::LogName; $argv[2] = $xml
        $q = New-Object System.Diagnostics.Eventing.Reader.EventLogQuery -ArgumentList $argv
        $reader = New-Object System.Diagnostics.Eventing.Reader.EventLogReader -ArgumentList $q
        while ($true) {
            $left = $limit - $sw.Elapsed.TotalSeconds
            if ($left -le 0) { $truncated = $true; break }
            $rec = $reader.ReadEvent([TimeSpan]::FromSeconds([math]::Min($left, 30)))
            if ($null -eq $rec) { if ($sw.Elapsed.TotalSeconds -ge ($limit - 0.5)) { $truncated = $true }; break }
            try {
                $dup = $false
                if ($seen -and $null -ne $rec.RecordId) { $dup = -not $seen.Add([long]$rec.RecordId) }
                if (-not $dup) {
                    $evCount++
                    try { & $Process $rec } catch { $script:Stats['EventParseErrors'] += 1 }
                }
            } finally { $rec.Dispose() }
            if ($evCount -ge $script:MaxEvents) { $note = "CAPPED at $($script:MaxEvents) events"; $truncated = $true; break }
        }
    } catch {
        $note = 'Query error: ' + $_.Exception.Message
        Add-ScanError "EventLog $label" $_.Exception.Message
        if ($Critical) { $script:CoverageWarnings.Add("$label query failed: $($_.Exception.Message)") }
    } finally { if ($reader) { $reader.Dispose() } }
    $sw.Stop()
    $script:EventSecondsUsed += $sw.Elapsed.TotalSeconds
    if ($truncated) {
        if (-not $note) { $note = "TRUNCATED after $([math]::Round($sw.Elapsed.TotalSeconds))s time budget" }
        if ($Critical) { $script:CoverageWarnings.Add("$label incomplete: $note") }
        else { Add-Finding -Severity 'Low' -Category 'Coverage' -Check 'Event query incomplete (time/event budget)' -Indicator $label -Detail $note -Source 'Scanner' -Key "trunc|$label" }
        Write-Log "$label : $note" 'WARN'
    }
    $script:QueryStats.Add([pscustomobject]@{ Log = $LogName; Ids = ($Id -join ','); Selects = $sel.Count; Events = $evCount; Seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1); Note = $note })
    return $evCount
}

function Get-EventFields {
    param($Rec)
    $h = @{}
    try {
        $x = [xml]$Rec.ToXml()
        $ed = $x.DocumentElement.SelectSingleNode("*[local-name()='EventData']")
        if ($ed) {
            $i = 0
            foreach ($n in $ed.ChildNodes) {
                if ($n.NodeType -ne [System.Xml.XmlNodeType]::Element) { continue }
                $name = $n.GetAttribute('Name'); if (-not $name) { $name = "Data$i" }
                $h[$name] = $n.InnerText; $i++
            }
        }
        $ud = $x.DocumentElement.SelectSingleNode("*[local-name()='UserData']")
        if ($ud) {
            foreach ($c in $ud.ChildNodes) {
                foreach ($n in $c.ChildNodes) { if ($n.NodeType -eq [System.Xml.XmlNodeType]::Element) { $h[$n.LocalName] = $n.InnerText } }
            }
        }
    } catch { }
    return $h
}

function Format-Fields {
    param([hashtable]$Fields, [string[]]$Names)
    $parts = @()
    foreach ($n in $Names) { $v = [string]$Fields[$n]; if ($v -and $v -ne '-') { $parts += ('{0}={1}' -f $n, (Limit-Text $v 300)) } }
    return ($parts -join '; ')
}

function Get-AllFieldText {
    param([hashtable]$Fields)
    return (($Fields.Values | ForEach-Object { [string]$_ }) -join ' ')
}

function Add-LogonInventory {
    param([string]$User, [string]$Type, [string]$Ip, [string]$Ws, [string]$Auth, $Time)
    $k = "$User|$Type|$Ip|$Ws"
    $e = $script:LogonInventory[$k]
    if ($e) {
        $e['Seen'] += 1
        if ($Time -lt $e['First']) { $e['First'] = $Time }
        if ($Time -gt $e['Last']) { $e['Last'] = $Time }
        return
    }
    $script:LogonInventory[$k] = @{ User = $User; Type = $Type; SourceIP = $Ip; SourceHost = $Ws; Auth = $Auth; Seen = 1; First = $Time; Last = $Time }
}
#endregion

#region ---------------------------------------------------------------- Host info / profiles / hives
function Get-HostInfo {
    $cs = @(Get-CimSafe -ClassName Win32_ComputerSystem) | Select-Object -First 1
    $os = @(Get-CimSafe -ClassName Win32_OperatingSystem) | Select-Object -First 1
    $ips = @(); $macs = @()
    foreach ($n in @(Get-CimSafe -ClassName Win32_NetworkAdapterConfiguration -Filter 'IPEnabled = TRUE')) {
        foreach ($a in @($n.IPAddress)) { if ($a) { $ips += [string]$a } }
        if ($n.MACAddress) { $macs += [string]$n.MACAddress }
    }
    $script:OwnIPs = $ips
    $script:OwnIPv4 = @($ips | Where-Object { $_ -match '^\d{1,3}(\.\d{1,3}){3}$' -and $_ -notlike '169.254.*' })
    $fqdn = $env:COMPUTERNAME
    if ($cs -and $cs.DNSHostName) { $fqdn = [string]$cs.DNSHostName; if ($cs.PartOfDomain -and $cs.Domain) { $fqdn = "$fqdn.$($cs.Domain)" } }
    $role = 0; if ($cs) { $role = [int]$cs.DomainRole }
    $script:IsDC = ($role -ge 4)
    return [pscustomobject][ordered]@{
        Hostname       = $env:COMPUTERNAME
        FQDN           = $fqdn
        Domain         = $(if ($cs) { [string]$cs.Domain } else { '' })
        PartOfDomain   = $(if ($cs) { [bool]$cs.PartOfDomain } else { $false })
        DomainRole     = $role
        IsDC           = $script:IsDC
        OS             = $(if ($os) { [string]$os.Caption } else { '' })
        OSVersion      = $(if ($os) { [string]$os.Version } else { '' })
        OSInstallDate  = $(if ($os) { Format-Time (ConvertFrom-CimDate $os.InstallDate) } else { '' })
        LastBoot       = $(if ($os) { Format-Time (ConvertFrom-CimDate $os.LastBootUpTime) } else { '' })
        Manufacturer   = $(if ($cs) { [string]$cs.Manufacturer } else { '' })
        Model          = $(if ($cs) { [string]$cs.Model } else { '' })
        IPv4           = ($script:OwnIPv4 -join ', ')
        AllIPs         = ($ips -join ', ')
        MACs           = ($macs -join ', ')
        TimeZone       = [TimeZoneInfo]::Local.Id
        UtcOffset      = [TimeZoneInfo]::Local.GetUtcOffset((Get-Date)).ToString()
        RunAs          = [Security.Principal.WindowsIdentity]::GetCurrent().Name
        IsAdmin        = $script:IsAdmin
        PSVersion      = $PSVersionTable.PSVersion.ToString()
        ScanStart      = Format-Time $script:ScanStart
        OSInstallRaw   = $(if ($os) { ConvertFrom-CimDate $os.InstallDate } else { $null })
    }
}

function Open-RegistryBases {
    $view = [Microsoft.Win32.RegistryView]::Default
    if ([Environment]::Is64BitOperatingSystem) { $view = [Microsoft.Win32.RegistryView]::Registry64 }
    $script:HKLM = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $view)
    $script:HKU  = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::Users, $view)
}

function Initialize-Profiles {
    $script:Profiles = @()
    foreach ($p in @(Get-CimSafe -ClassName Win32_UserProfile)) {
        if (-not $p.LocalPath) { continue }
        $ntw = $null; try { $ntw = (Get-Item -LiteralPath (Join-Path $p.LocalPath 'NTUSER.DAT') -Force -ErrorAction Stop).LastWriteTime } catch { }
        $script:Profiles += [pscustomobject]@{
            Sid = [string]$p.SID; Path = [string]$p.LocalPath; Special = [bool]$p.Special; Loaded = [bool]$p.Loaded
            LastUse = (ConvertFrom-CimDate $p.LastUseTime); NtuserWrite = $ntw; User = ''
        }
    }
    # One time-boxed translation pass for profile + BAM SIDs (avoids per-call DC timeouts on isolated hosts)
    $sids = @($script:Profiles | Where-Object { -not $_.Special } | ForEach-Object { $_.Sid })
    foreach ($r in 'SYSTEM\CurrentControlSet\Services\bam\State\UserSettings', 'SYSTEM\CurrentControlSet\Services\bam\UserSettings') { $sids += @(Get-RegSubKeys $script:HKLM $r) }
    Resolve-SidBatch @($sids | Where-Object { $_ -like 'S-1-5-21-*' })
    foreach ($p in $script:Profiles) { $p.User = Resolve-SidName $p.Sid }
    Write-Log "User profiles: $(@($script:Profiles | Where-Object { -not $_.Special }).Count)"
}

function Initialize-AppHiveLoader {
    # RegLoadAppKey mounts a hive privately inside this process: nothing appears under HKU, nothing can
    # grab a handle to it, and it unloads automatically when the key is closed or the process exits.
    if ($null -ne $script:AppHiveReady) { return $script:AppHiveReady }
    try {
        if (-not ('SrtNative' -as [type])) {
            Add-Type -ErrorAction Stop -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class SrtNative {
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    public static extern int RegLoadAppKey(string lpFile, out IntPtr phkResult, int samDesired, int dwOptions, int reserved);
}
'@
        }
        $script:AppHiveReady = $true
    } catch {
        Write-Log "Private hive loader unavailable ($($_.Exception.Message)) - falling back to reg load of hive COPIES" 'WARN'
        $script:AppHiveReady = $false
    }
    return $script:AppHiveReady
}

function Remove-StaleScanHives {
    # Cleans up HKU\SRT_* hives left mounted by v1.1.0 runs
    foreach ($k in (Get-RegSubKeys $script:HKU '')) {
        if ($k -notlike 'SRT_*') { continue }
        $null = & reg.exe unload "HKU\$k" 2>&1
        if ($LASTEXITCODE -eq 0) { Write-Log "Unloaded stale hive HKU\$k left by a previous scan" 'OK' }
        else { Write-Log "Stale hive HKU\$k is still mounted and could not be unloaded (reboot clears it)" 'WARN' }
    }
}

function Mount-UserHives {
    # Per-user registry for profiles not currently logged on. The ORIGINAL NTUSER.DAT is never mounted:
    # it is copied (with its .LOG1/.LOG2) to the results folder on the scan drive, the copy is mounted
    # privately, then the copy is deleted. Only profiles used since the window start (or compromised
    # users) are loaded, capped by Options.MaxHivesToLoad.
    Remove-StaleScanHives
    $loaded = Get-RegSubKeys $script:HKU ''
    $mountedCount = 0; $skipped = 0
    $script:HiveTmp = Join-Path $script:OutDir '_hivetmp'
    $ordered = @($script:Profiles | Sort-Object { if ($_.NtuserWrite) { $_.NtuserWrite } else { [datetime]::MinValue } } -Descending)
    foreach ($p in $ordered) {
        if ($p.Special -or $p.Sid -notlike 'S-1-5-21-*') { continue }
        if ($loaded -contains $p.Sid) {
            $script:UserHives.Add([pscustomobject]@{ Sid = $p.Sid; User = $p.User; Path = $p.Path; Root = $script:HKU; Prefix = "$($p.Sid)\"; Kind = 'Live'; KeyName = ''; File = '' }); continue
        }
        if ($script:NoHiveLoad) { continue }
        $comp = $script:CompSids.Contains($p.Sid) -or (Test-UserMatch $p.User) -or (Test-LeafUserMatch (Split-Path $p.Path -Leaf))
        $recent = ($p.NtuserWrite -and $p.NtuserWrite -ge $script:WinStart) -or ($p.LastUse -and $p.LastUse -ge $script:WinStart)
        if (-not ($comp -or $recent)) { $skipped++; continue }
        if ($mountedCount -ge $script:MaxHivesToLoad -and -not $comp) { $skipped++; continue }
        $src = Join-Path $p.Path 'NTUSER.DAT'
        if (-not (Test-Path -LiteralPath $src)) { continue }
        try {
            if (-not (Test-Path -LiteralPath $script:HiveTmp)) { New-Item -ItemType Directory -Path $script:HiveTmp -Force | Out-Null }
            $dst = Join-Path $script:HiveTmp ($p.Sid + '.dat')
            [System.IO.File]::Copy($src, $dst, $true); [System.IO.File]::SetAttributes($dst, [System.IO.FileAttributes]::Normal)
            foreach ($lx in '.LOG1', '.LOG2') {
                if (Test-Path -LiteralPath ($src + $lx)) { [System.IO.File]::Copy($src + $lx, $dst + $lx, $true); [System.IO.File]::SetAttributes($dst + $lx, [System.IO.FileAttributes]::Normal) }
            }
        } catch { Write-Log "Could not copy hive $src ($($_.Exception.Message))" 'WARN'; continue }

        $ok = $false
        if (Initialize-AppHiveLoader) {
            $hk = [IntPtr]::Zero
            $rc = [SrtNative]::RegLoadAppKey($dst, [ref]$hk, 0x20019, 0, 0)
            if ($rc -eq 0) {
                $safe = New-Object Microsoft.Win32.SafeHandles.SafeRegistryHandle($hk, $true)
                $root = [Microsoft.Win32.RegistryKey]::FromHandle($safe)
                $script:UserHives.Add([pscustomobject]@{ Sid = $p.Sid; User = $p.User; Path = $p.Path; Root = $root; Prefix = ''; Kind = 'App'; KeyName = ''; File = $dst })
                $ok = $true
            } else { Write-Log "RegLoadAppKey failed for $($p.Path) (code $rc) - trying reg load of the copy" 'WARN' }
        }
        if (-not $ok) {
            $kn = 'SRT_' + ($p.Sid -replace '[^A-Za-z0-9-]', '')
            $null = & reg.exe load "HKU\$kn" "$dst" 2>&1
            if ($LASTEXITCODE -eq 0) {
                $script:UserHives.Add([pscustomobject]@{ Sid = $p.Sid; User = $p.User; Path = $p.Path; Root = $script:HKU; Prefix = "$kn\"; Kind = 'RegLoad'; KeyName = $kn; File = $dst })
                $ok = $true
            } else { Write-Log "Could not load hive copy for $($p.Path)" 'WARN' }
        }
        if ($ok) { $mountedCount++ }
    }
    Write-Log ("User hives available: {0} ({1} loaded from private copies, {2} older/unused profiles skipped)" -f $script:UserHives.Count, $mountedCount, $skipped)
}

function Dismount-UserHives {
    foreach ($h in $script:UserHives) {
        if ($h.Kind -eq 'App') { try { $h.Root.Close() } catch { } }
    }
    [gc]::Collect(); [gc]::WaitForPendingFinalizers()
    foreach ($h in $script:UserHives) {
        if ($h.Kind -ne 'RegLoad') { continue }
        $done = $false
        for ($i = 0; $i -lt 6 -and -not $done; $i++) {
            $null = & reg.exe unload "HKU\$($h.KeyName)" 2>&1
            if ($LASTEXITCODE -eq 0) { $done = $true } else { Start-Sleep -Seconds 2; [gc]::Collect() }
        }
        if (-not $done) { Write-Log "Could not unload HKU\$($h.KeyName) (a COPY of the hive, the user's real profile is unaffected; clears at reboot)" 'WARN' }
    }
    if ($script:HiveTmp -and (Test-Path -LiteralPath $script:HiveTmp)) {
        for ($i = 0; $i -lt 3; $i++) {
            try { Remove-Item -LiteralPath $script:HiveTmp -Recurse -Force -ErrorAction Stop; break } catch { Start-Sleep -Seconds 1 }
        }
        if (Test-Path -LiteralPath $script:HiveTmp) { Write-Log "Temporary hive copies remain in $($script:HiveTmp) - delete them after the scan (they contain user registry data)" 'WARN' }
    }
}
#endregion

#region ---------------------------------------------------------------- Check: coverage & telemetry
function Invoke-CoverageCheck {
    $logs = @('Security', 'System', 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational',
        'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational', 'Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational',
        'Microsoft-Windows-Windows Defender/Operational', 'Microsoft-Windows-TaskScheduler/Operational', 'Microsoft-Windows-PowerShell/Operational',
        'Windows PowerShell', 'Microsoft-Windows-WMI-Activity/Operational', 'Microsoft-Windows-WinRM/Operational',
        'Microsoft-Windows-Bits-Client/Operational', 'Microsoft-Windows-Sysmon/Operational', 'Microsoft-Windows-DNS-Client/Operational',
        'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall', 'Application')
    foreach ($l in $logs) {
        $s = Get-LogStatus $l
        $lvl = 'INFO'; if ($l -in 'Security', 'System' -and $s.Status -ne 'FULL') { $lvl = 'WARN' }
        Write-Log ("Log {0}: {1} (oldest {2}) {3}" -f $l, $s.Status, (Format-Time $s.Oldest), $s.Note) $lvl
    }
    $sec = $script:LogInfo['Security']
    if ($sec.Status -ne 'FULL') {
        Add-Finding -Severity 'Low' -Category 'Coverage' -Check 'Security log does not cover the full window' -Indicator $sec.Status -Detail $sec.Note -Source 'Get-WinEvent'
    }

    $cmdline = Get-RegValue $script:HKLM 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' 'ProcessCreationIncludeCmdLine_Enabled'
    $sbl     = Get-RegValue $script:HKLM 'SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging'
    $pf      = Get-RegValue $script:HKLM 'SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters' 'EnablePrefetcher'
    $script:Telemetry.Add([pscustomobject]@{ Item = '4688 command-line auditing (policy)'; Value = $(if ($cmdline -eq 1) { 'Enabled' } else { 'Not set' }); Impact = 'Without it 4688 events have no command line' })
    $script:Telemetry.Add([pscustomobject]@{ Item = 'PowerShell Script Block Logging (policy)'; Value = $(if ($sbl -eq 1) { 'Enabled' } else { 'Not set (only auto-flagged blocks logged)' }); Impact = '4104 coverage' })
    $script:Telemetry.Add([pscustomobject]@{ Item = 'Prefetch (EnablePrefetcher)'; Value = $(if ($null -eq $pf) { 'Unknown' } elseif ($pf -eq 0) { 'Disabled' } else { "Enabled ($pf)" }); Impact = 'Prefetch execution evidence (often disabled on servers)' })
    $script:Telemetry.Add([pscustomobject]@{ Item = 'Sysmon'; Value = $(if ((Get-LogStatus 'Microsoft-Windows-Sysmon/Operational').Exists) { 'Installed' } else { 'Not installed' }); Impact = 'Process/network/DNS telemetry' })

    $inst = $script:HostInfo.OSInstallRaw
    if ($inst -and $inst -ge $script:WinStart) {
        $script:CoverageWarnings.Add('OS install date (' + (Format-Time $inst) + ') is at/after window start - host may have been rebuilt; window-based timestamps are unreliable')
    }
    if ($script:SelfListedAsCompromised) {
        Add-Finding -Score 100 -Class 'IOC' -Category 'Context' -Check 'This host is listed as a KNOWN COMPROMISED system in the config' -Indicator $env:COMPUTERNAME -Detail 'Host name or IP appears in CompromisedHosts. Self-matching is suppressed for lateral-movement checks.' -Source 'Config'
    }
}
#endregion

#region ---------------------------------------------------------------- Check: logons
function Add-AccountEvent {
    # Collects compromised-account / compromised-source logons into buckets; scored later with context
    param([string]$User, [string]$Sid, [string]$Type, [string]$Ip, [string]$Ws, $Time, [string]$Source, [string]$Extra,
          [bool]$CompUser, [bool]$FromComp, [bool]$IsMachine)
    $after = Test-AfterHours $Time
    $src = $Ip; if (-not $src -or $src -eq '-' -or $src -eq '::1' -or $src -eq '127.0.0.1') { $src = $Ws }
    if (-not $src -or $src -eq '-') { $src = 'local' }
    $k = "$User|$Type|$src|$after|$FromComp"
    $b = $script:AcctBuckets[$k]
    if (-not $b) {
        $b = @{ User = $User; Sid = $Sid; Type = $Type; Ip = $Ip; Ws = $Ws; Src = $src; After = $after; FromComp = $FromComp; CompUser = $CompUser
                IsMachine = $IsMachine; Count = 0; First = $Time; Last = $Time; Days = (New-StringSet @()); Sources = (New-StringSet @()); Extra = $Extra }
        $script:AcctBuckets[$k] = $b
    }
    $b['Count'] += 1
    if ($Time -lt $b['First']) { $b['First'] = $Time }
    if ($Time -gt $b['Last']) { $b['Last'] = $Time }
    [void]$b['Days'].Add(([datetime]$Time).ToString('yyyy-MM-dd'))
    [void]$b['Sources'].Add($Source)
}

function Invoke-LogonChecks {
    $script:LogonTypeNames = @{ '2' = 'Interactive'; '3' = 'Network'; '4' = 'Batch'; '5' = 'Service'; '7' = 'Unlock'; '8' = 'NetworkCleartext'; '9' = 'NewCredentials'; '10' = 'RemoteInteractive(RDP)'; '11' = 'CachedInteractive'; '12' = 'CachedRemoteInteractive'; '13' = 'CachedUnlock' }
    $script:SkipAccounts = New-StringSet @('SYSTEM', 'LOCAL SERVICE', 'NETWORK SERVICE', 'ANONYMOUS LOGON', '-', '')
    $script:InvTypes = New-StringSet @('2', '3', '7', '8', '9', '10', '11', '12')
    if ($null -eq $script:AcctBuckets) { $script:AcctBuckets = @{} }

    # 4624: filtered in the event log service to compromised users/SIDs, source IPs/hosts, type 9 and RDP (10/12)
    $c4624 = @(Get-UserConditions 'TargetUserName' 'TargetUserSid') + @(Get-HostConditions 'IpAddress' 'WorkstationName') +
        @("EventData[Data[@Name='LogonType']='9']", "EventData[Data[@Name='LogonType']='10' or Data[@Name='LogonType']='12']")
    $null = Invoke-EventQuery -LogName 'Security' -Id 4624 -Conditions $c4624 -Critical -Process {
        param($Rec)
        $v = $Rec.Properties
        if ($v.Count -lt 19) { return }
        $tSid = [string]$v[4].Value; $tUser = [string]$v[5].Value; $tDom = [string]$v[6].Value
        $lt = [string]$v[8].Value; $lproc = ([string]$v[9].Value).Trim(); $auth = [string]$v[10].Value
        $ws = [string]$v[11].Value; $pname = [string]$v[17].Value; $ip = [string]$v[18].Value
        $t = $Rec.TimeCreated
        $isMachine = $tUser.EndsWith('$')
        if ($script:InvTypes.Contains($lt) -and -not $isMachine -and -not $script:SkipAccounts.Contains($tUser) -and $tUser -notlike 'DWM-*' -and $tUser -notlike 'UMFD-*') {
            Add-LogonInventory -User "$tDom\$tUser" -Type $lt -Ip $ip -Ws $ws -Auth $auth -Time $t
        }
        $comp = Test-UserMatch $tUser $tSid
        $fromComp = (Test-HostIpMatch $ip) -or (Test-HostNameMatch $ws)
        $t9 = ($lt -eq '9' -and $lproc -eq 'seclogo')
        if (-not ($comp -or $fromComp -or $t9)) { return }
        Add-AccountEvent -User "$tDom\$tUser" -Sid $tSid -Type (ConvertTo-TypeClassName $lt) -Ip $ip -Ws $ws -Time $t -Source 'Security 4624' -Extra "LogonProcess=$lproc; Auth=$auth; Process=$pname" -CompUser $comp -FromComp $fromComp -IsMachine $isMachine
    }

    # 4625 failed logon
    $c4625 = @(Get-UserConditions 'TargetUserName' 'TargetUserSid') + @(Get-HostConditions 'IpAddress' 'WorkstationName')
    $null = Invoke-EventQuery -LogName 'Security' -Id 4625 -Conditions $c4625 -FilteredOnly -Process {
        param($Rec)
        $v = $Rec.Properties
        if ($v.Count -lt 20) { return }
        $tSid = [string]$v[4].Value; $tUser = [string]$v[5].Value; $tDom = [string]$v[6].Value
        $lt = [string]$v[10].Value; $ws = [string]$v[13].Value; $ip = [string]$v[19].Value
        $score = 0; $rs = @()
        if (Test-UserMatch $tUser $tSid) { $score += 15; $rs += 'failed logon, compromised account' }
        if ((Test-HostIpMatch $ip) -or (Test-HostNameMatch $ws)) { $score += 40; $rs += 'from compromised host' }
        if ($score -eq 0) { return }
        if (Test-AfterHours $Rec.TimeCreated) { $score += 10; $rs += 'after hours' }
        $d = 'Account={0}\{1}; LogonType={2}; SourceIP={3}; SourceHost={4}' -f $tDom, $tUser, $lt, $ip, $ws
        Add-Finding -Score $score -Class 'Account' -Reasons ($rs -join '; ') -Category 'Account Activity' -Check 'Failed logon (4625)' -Indicator ($rs -join ', ') -Detail $d -Time $Rec.TimeCreated -Source 'Security 4625' -Mitre 'T1110 / T1021' -Key ("4625|$tDom\$tUser|$lt|$ip|$ws")
    }

    # 4648 explicit credentials (outbound use of creds from this host)
    $c4648 = @(Get-UserConditions 'TargetUserName' '') + @(Get-UserConditions 'SubjectUserName' 'SubjectUserSid') + @(Get-HostConditions 'IpAddress' 'TargetServerName')
    $null = Invoke-EventQuery -LogName 'Security' -Id 4648 -Conditions $c4648 -FilteredOnly -Process {
        param($Rec)
        $f = Get-EventFields $Rec
        if (Test-ScannerArtifact ([string]$f['ProcessName'])) { return }
        $score = 0; $rs = @()
        if (Test-UserMatch $f['TargetUserName']) { $score += 25; $rs += 'compromised credentials used explicitly' }
        elseif (Test-UserMatch $f['SubjectUserName'] $f['SubjectUserSid']) { $score += 15; $rs += 'compromised account used explicit credentials' }
        if ($f['TargetServerName'] -and $f['TargetServerName'] -ne 'localhost' -and (Test-HostNameMatch $f['TargetServerName'])) { $score += 30; $rs += 'target is compromised host' }
        if (Test-HostIpMatch $f['IpAddress']) { $score += 30; $rs += 'compromised host IP' }
        if ($score -eq 0) { return }
        if (Test-AfterHours $Rec.TimeCreated) { $score += 15; $rs += 'after hours' }
        $d = Format-Fields $f @('SubjectDomainName', 'SubjectUserName', 'TargetDomainName', 'TargetUserName', 'TargetServerName', 'IpAddress', 'ProcessName')
        Add-Finding -Score $score -Class 'Account' -Reasons ($rs -join '; ') -Category 'Account Activity' -Check 'Explicit credential logon (4648)' -Indicator ($rs -join ', ') -Detail $d -Time $Rec.TimeCreated -Source 'Security 4648' -Mitre 'T1078 / T1550' -Key ("4648|" + $d)
    }

    # 4778 session reconnect -> RDP account activity
    $null = Invoke-EventQuery -LogName 'Security' -Id 4778 -Process {
        param($Rec)
        $f = Get-EventFields $Rec
        $comp = Test-UserMatch $f['AccountName']
        $fromComp = (Test-HostIpMatch $f['ClientAddress']) -or (Test-HostNameMatch $f['ClientName'])
        if (-not ($comp -or $fromComp)) { return }
        Add-AccountEvent -User "$($f['AccountDomain'])\$($f['AccountName'])" -Sid '' -Type 'RDP' -Ip ([string]$f['ClientAddress']) -Ws ([string]$f['ClientName']) -Time $Rec.TimeCreated -Source 'Security 4778' -Extra 'Session reconnect' -CompUser $comp -FromComp $fromComp -IsMachine $false
    }

    # Account management
    $null = Invoke-EventQuery -LogName 'Security' -Id @(4720, 4722, 4724, 4728, 4732, 4756) -Process {
        param($Rec)
        $f = Get-EventFields $Rec
        $names = @{ 4720 = 'User account created'; 4722 = 'User account enabled'; 4724 = 'Password reset'; 4728 = 'Member added to global group'; 4732 = 'Member added to local group'; 4756 = 'Member added to universal group' }
        $score = $(if ($script:IsDC) { 8 } else { 25 })
        $rs = @($names[$Rec.Id])
        if ($Rec.Id -in 4728, 4732, 4756 -and $f['TargetUserName'] -match 'Admin|Remote Desktop|Backup Operators|Remote Management|Enterprise|Schema') { $score += 20; $rs += 'privileged group' }
        $member = [string]$f['MemberName']
        if ((Test-UserMatch $f['SubjectUserName'] $f['SubjectUserSid']) -or (Test-UserMatch $f['TargetUserName'] $f['TargetSid']) -or ($f['MemberSid'] -and $script:CompSids.Contains([string]$f['MemberSid'])) -or ($member -and (Test-UserMatch (($member -split ',')[0] -replace '^CN=', '')))) {
            $score += 30; $rs += 'compromised account involved'
        }
        if (Test-AfterHours $Rec.TimeCreated) { $score += 10; $rs += 'after hours' }
        $d = Format-Fields $f @('SubjectDomainName', 'SubjectUserName', 'TargetDomainName', 'TargetUserName', 'MemberName', 'MemberSid')
        Add-Finding -Score $score -Class 'Account' -Reasons ($rs -join '; ') -Category 'Accounts' -Check "Account change ($($Rec.Id))" -Indicator ($rs -join ', ') -Detail $d -Time $Rec.TimeCreated -Source "Security $($Rec.Id)" -Mitre 'T1136 / T1098' -Key ("acct|$($Rec.Id)|" + $d)
    }

    # Log clearing (definitive)
    $null = Invoke-EventQuery -LogName 'Security' -Id 1102 -Critical -Process {
        param($Rec)
        $f = Get-EventFields $Rec
        Add-Finding -Score 90 -Class 'IOC' -Category 'DefenseEvasion' -Check 'Security log cleared (1102)' -Indicator 'Log cleared during window' -Detail (Format-Fields $f @('SubjectDomainName', 'SubjectUserName')) -Time $Rec.TimeCreated -Source 'Security 1102' -Mitre 'T1070.001'
    }
    $null = Invoke-EventQuery -LogName 'System' -Id 104 -Critical -Process {
        param($Rec)
        $f = Get-EventFields $Rec
        Add-Finding -Score 90 -Class 'IOC' -Category 'DefenseEvasion' -Check 'Event log cleared (System 104)' -Indicator 'Log cleared during window' -Detail (Format-Fields $f @('SubjectDomainName', 'SubjectUserName', 'Channel', 'BackupPath')) -Time $Rec.TimeCreated -Source 'System 104' -Mitre 'T1070.001'
    }

    if ($script:IsDC) { Invoke-DomainControllerChecks }
}

function Invoke-DomainControllerChecks {
    $null = Invoke-EventQuery -LogName 'Security' -Id 4662 -Conditions (Get-UserConditions 'SubjectUserName' 'SubjectUserSid') -FilteredOnly -Process {
        param($Rec)
        $f = Get-EventFields $Rec
        $props = [string]$f['Properties']
        if ($props -notmatch '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2|1131f6ad-9c07-11d1-f79f-00c04fc2dcd2|89e95b76-444d-4c62-991a-0facbeda640c') { return }
        Add-Finding -Score 90 -Class 'IOC' -Category 'CredentialAccess' -Check 'DCSync replication rights used by compromised account (4662)' -Indicator 'Directory replication by non-DC account' -Detail (Format-Fields $f @('SubjectDomainName', 'SubjectUserName', 'ObjectName')) -Time $Rec.TimeCreated -Source 'Security 4662' -Mitre 'T1003.006' -Key "dcsync|$($f['SubjectUserName'])"
    }
    $null = Invoke-EventQuery -LogName 'Application' -Id @(216, 325, 326, 327) -Process {
        param($Rec)
        if ($Rec.ProviderName -ne 'ESENT') { return }
        $txt = (($Rec.Properties | ForEach-Object { [string]$_.Value }) -join ' ')
        if ($txt -notmatch 'ntds\.dit' -or $txt -match '\\Windows\\NTDS\\ntds\.dit') { return }
        Add-Finding -Score 90 -Class 'IOC' -Category 'CredentialAccess' -Check 'NTDS.dit database opened at non-standard path (ESENT)' -Indicator 'Possible ntdsutil IFM / shadow-copy theft of NTDS.dit' -Detail (Limit-Text $txt 600) -Time $Rec.TimeCreated -Source "Application ESENT $($Rec.Id)" -Mitre 'T1003.003' -Key ("esent|" + (Limit-Text $txt 200))
    }
}
#endregion

#region ---------------------------------------------------------------- Check: RDP
function Get-IpFromEndpoint {
    param([string]$Endpoint)
    if (-not $Endpoint) { return '' }
    if ($Endpoint -match '^\[?([0-9a-fA-F:.]+?)\]?:\d+$') { return $Matches[1] }
    return $Endpoint
}

function Invoke-RdpChecks {
    if ($null -eq $script:AcctBuckets) { $script:AcctBuckets = @{} }
    $null = Invoke-EventQuery -LogName 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational' -Id @(21, 25) -Critical -Process {
        param($Rec)
        $f = Get-EventFields $Rec
        $user = [string]$f['User']; $addr = [string]$f['Address']
        $remote = ($addr -and $addr -ne 'LOCAL' -and $addr -ne '-')
        if ($remote) { Add-LogonInventory -User $user -Type 'RDP (LSM 21/25)' -Ip $addr -Ws '' -Auth '' -Time $Rec.TimeCreated }
        $comp = Test-UserMatch $user
        $fromComp = $remote -and ((Test-HostIpMatch $addr) -or (Test-HostNameMatch $addr))
        if (-not ($comp -or $fromComp)) { return }
        $type = $(if ($remote) { 'RDP' } else { 'Interactive' })
        Add-AccountEvent -User $user -Sid '' -Type $type -Ip $(if ($remote) { $addr } else { '' }) -Ws '' -Time $Rec.TimeCreated -Source "LocalSessionManager $($Rec.Id)" -Extra "Session=$($f['SessionID'])" -CompUser $comp -FromComp $fromComp -IsMachine $false
    }
    $null = Invoke-EventQuery -LogName 'Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational' -Id 1149 -Process {
        param($Rec)
        $f = Get-EventFields $Rec
        $user = [string]$f['Param1']; $dom = [string]$f['Param2']; $ip = [string]$f['Param3']
        Add-LogonInventory -User "$dom\$user" -Type 'RDP auth (1149)' -Ip $ip -Ws '' -Auth '' -Time $Rec.TimeCreated
        $comp = Test-UserMatch $user
        $fromComp = (Test-HostIpMatch $ip) -or (Test-HostNameMatch $ip)
        if (-not ($comp -or $fromComp)) { return }
        Add-AccountEvent -User "$dom\$user" -Sid '' -Type 'RDP' -Ip $ip -Ws '' -Time $Rec.TimeCreated -Source 'RemoteConnectionManager 1149' -Extra 'RDP network auth' -CompUser $comp -FromComp $fromComp -IsMachine $false
    }
    $null = Invoke-EventQuery -LogName 'Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational' -Id 131 -Process {
        param($Rec)
        $f = Get-EventFields $Rec
        $ip = Get-IpFromEndpoint ([string]$f['ClientIP'])
        if (-not (Test-HostIpMatch $ip)) { return }
        Add-Finding -Score 40 -Class 'Account' -Reasons 'RDP connection from compromised host (no logon proof)' -Category 'Account Activity' -Check 'RDP connection accepted from compromised host (RdpCoreTS 131)' -Indicator 'CompromisedSourceIP' -Detail "ClientIP=$ip" -Time $Rec.TimeCreated -Source 'RdpCoreTS 131' -Mitre 'T1021.001' -Key "131|$ip"
    }
}
#endregion

#region ---------------------------------------------------------------- Account context scoring
function Get-AccountBaseline {
    # Behaviour of compromised accounts on this host BEFORE the window (types, sources, active days)
    $script:Baseline = @{}
    $script:BaselineCoverage = $false
    $sec = $script:LogInfo['Security']
    if ($sec -and $sec.Oldest -and $sec.Oldest -lt $script:WinStart.AddDays(-1)) { $script:BaselineCoverage = $true }
    $from = $script:WinStart.AddDays(-$script:BaselineDays)
    $add = {
        param($u, $type, $src, $t)
        $k = Get-ShortUser $u
        if (-not $script:Baseline.ContainsKey($k)) { $script:Baseline[$k] = @{ Types = (New-StringSet @()); Sources = (New-StringSet @()); Days = (New-StringSet @()) } }
        [void]$script:Baseline[$k]['Types'].Add($type)
        if ($src -and $src -ne '-') { [void]$script:Baseline[$k]['Sources'].Add($src) }
        [void]$script:Baseline[$k]['Days'].Add(([datetime]$t).ToString('yyyy-MM-dd'))
    }
    $script:BaselineAdd = $add
    $null = Invoke-EventQuery -LogName 'Security' -Id 4624 -From $from -To $script:WinStart -Conditions (Get-UserConditions 'TargetUserName' 'TargetUserSid') -FilteredOnly -Process {
        param($Rec)
        $v = $Rec.Properties
        if ($v.Count -lt 19) { return }
        $u = [string]$v[5].Value
        if (-not (Test-UserMatch $u ([string]$v[4].Value))) { return }
        $ip = [string]$v[18].Value; $ws = [string]$v[11].Value
        $src = $ip; if (-not $src -or $src -eq '-' -or $src -eq '::1' -or $src -eq '127.0.0.1') { $src = $ws }
        & $script:BaselineAdd $u (ConvertTo-TypeClassName ([string]$v[8].Value)) $src $Rec.TimeCreated
    }
    $null = Invoke-EventQuery -LogName 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational' -Id @(21, 25) -From $from -To $script:WinStart -Process {
        param($Rec)
        $f = Get-EventFields $Rec
        if (-not (Test-UserMatch ([string]$f['User']))) { return }
        $addr = [string]$f['Address']
        if ($addr -and $addr -ne 'LOCAL') { & $script:BaselineAdd ([string]$f['User']) 'RDP' $addr $Rec.TimeCreated }
        else { & $script:BaselineAdd ([string]$f['User']) 'Interactive' '' $Rec.TimeCreated }
    }
    $lsm = $script:LogInfo['Microsoft-Windows-TerminalServices-LocalSessionManager/Operational']
    if ($lsm -and $lsm.Oldest -and $lsm.Oldest -lt $script:WinStart.AddDays(-1)) { $script:BaselineCoverage = $true }

    # Accounts that run scheduled tasks / services on this host
    $script:TaskAccounts = New-StringSet @()
    $root = Join-Path $env:SystemRoot 'System32\Tasks'
    foreach ($tf in @(Get-ChildItem -LiteralPath $root -Recurse -Force -File -ErrorAction SilentlyContinue)) {
        try {
            $txt = [System.IO.File]::ReadAllText($tf.FullName)
            foreach ($m in [regex]::Matches($txt, '<(UserId|Author)>([^<]+)</')) { [void]$script:TaskAccounts.Add((Get-ShortUser $m.Groups[2].Value)) }
        } catch { }
    }
    foreach ($s in @(Get-CimSafe -ClassName Win32_Service)) { if ($s.StartName) { [void]$script:TaskAccounts.Add((Get-ShortUser ([string]$s.StartName))) } }
}

function Test-SourceInList {
    param([string]$Ip, [string]$Ws, [string[]]$List)
    foreach ($e in $List) {
        if (-not $e) { continue }
        if ($Ip -and ($Ip -eq $e -or $Ip -like $e -or (Test-IpMatcher (New-IpMatcher @($e)) $Ip))) { return $true }
        if ($Ws -and ((Get-ShortHost $Ws) -eq (Get-ShortHost $e) -or $Ws -like $e)) { return $true }
    }
    return $false
}

function Invoke-AccountScoring {
    if ($null -eq $script:AcctBuckets -or $script:AcctBuckets.Count -eq 0) { Write-Log 'No compromised-account or compromised-source logons in the window'; return }
    Get-AccountBaseline
    $baseScore = @{ 'Network' = 10; 'Batch' = 10; 'Service' = 10; 'Unlock' = 10; 'RDP' = 25; 'Interactive' = 25; 'CachedInteractive' = 20; 'NetworkCleartext' = 25; 'NewCredentials' = 40 }
    foreach ($b in @($script:AcctBuckets.Values)) {
        $type = [string]$b['Type']; $rs = New-Object System.Collections.Generic.List[string]
        $short = Get-ShortUser $b['User']
        $prof = Get-AccountProfile $b['User'] $b['Sid']
        $bl = $null; if ($script:Baseline.ContainsKey($short)) { $bl = $script:Baseline[$short] }
        $score = 0
        if (-not $b['CompUser']) {
            if ($b['FromComp']) { $score = $(if ($b['IsMachine']) { 30 } else { 60 }); $rs.Add('logon FROM a known-compromised host') }
            elseif ($type -eq 'NewCredentials') { $score = 30; $rs.Add('type 9 / seclogo (pass-the-hash or runas /netonly)') }
            if ($b['After'] -and $score -gt 0) { $score += 20; $rs.Add('after hours') }
        } else {
            $score = 15; if ($baseScore.ContainsKey($type)) { $score = $baseScore[$type] }
            $rs.Add("compromised account, $type logon (base $score)")
            if ($b['FromComp']) { $score += 60; $rs.Add('+60 source is a known-compromised host') }
            if ($b['After']) { if ($prof -and $prof.AfterHoursOk) { $rs.Add('after hours (expected per profile)') } else { $score += 20; $rs.Add('+20 after hours') } }
            # Logon type expectation: profile wins, then pre-window baseline, then in-window routine
            if ($prof -and $prof.Types.Count -gt 0) {
                if ($prof.Types.Contains($type)) { $score -= 15; $rs.Add('-15 expected logon type per profile') } else { $score += 25; $rs.Add('+25 logon type NOT expected per profile') }
            } elseif ($bl) {
                if ($bl['Types'].Contains($type)) { $score -= 10; $rs.Add('-10 logon type seen before window') } else { $score += 20; $rs.Add('+20 new logon type vs pre-window baseline') }
            } elseif ($b['Days'].Count -ge 3) { $score -= 10; $rs.Add("-10 routine: seen on $($b['Days'].Count) days in window") }
            if (($type -eq 'Batch' -or $type -eq 'Service') -and (($prof -and ($prof.TaskAccount -or $prof.ServiceAccount)) -or $script:TaskAccounts.Contains($short))) { $score -= 10; $rs.Add('-10 known task/service account on this host') }
            # Source expectation
            if ($b['Src'] -ne 'local') {
                if ($prof -and $prof.Sources.Count -gt 0) {
                    if (Test-SourceInList $b['Ip'] $b['Ws'] $prof.Sources) { $score -= 10; $rs.Add('-10 expected source per profile') } else { $score += 20; $rs.Add('+20 source NOT expected per profile') }
                } elseif ($bl) {
                    if ($bl['Sources'].Contains([string]$b['Ip']) -or $bl['Sources'].Contains([string]$b['Ws'])) { $score -= 10; $rs.Add('-10 source seen before window') } else { $score += 20; $rs.Add('+20 new source vs pre-window baseline') }
                }
            }
            if ($script:BaselineCoverage -and -not $bl -and -not $prof) { $score += 25; $rs.Add('+25 no logons by this account to this host before the window') }
            if ($script:IsDC -and $type -eq 'Network') { $score -= 5; $rs.Add('-5 network logon to DC is routine') }
        }
        if ($score -lt 0) { $score = 0 }
        if ($score -eq 0 -and -not $b['CompUser'] -and -not $b['FromComp'] -and $type -ne 'NewCredentials') { continue }
        $key = "acctev|$($b['User'])|$type|$($b['Src'])|$($b['After'])|$($b['FromComp'])"
        $d = "Account=$($b['User']); Type=$type; Source=$($b['Src']) (IP=$($b['Ip']) Host=$($b['Ws'])); Events=$($b['Count']) on $($b['Days'].Count) day(s); AfterHours=$($b['After']); Logs=$((ConvertTo-PlainArray $b['Sources']) -join ','); $($b['Extra'])"
        if ($prof -and $prof.Notes) { $d += "; ProfileNotes=$($prof.Notes)" }
        $ind = $(if ($b['FromComp']) { 'Logon from compromised host' } elseif ($b['CompUser']) { "Compromised account $type logon" } else { 'Type 9 logon' })
        Add-Finding -Score $score -Class 'Account' -Reasons ($rs -join '; ') -Category 'Account Activity' -Check "Logon activity ($type)" -Indicator $ind -Detail $d -Time $b['First'] -Source 'Security / RDP logs' -Mitre 'T1078 / T1021' -Key $key
        $fo = $script:FindingIndex[$key]; if ($fo) { $fo.Hits = [int]$b['Count']; $fo.LastSeen = [datetime]$b['Last'] }
    }
    Write-Log ("Account activity scored: {0} bucket(s); baseline coverage before window: {1}" -f $script:AcctBuckets.Count, $script:BaselineCoverage)
}
#endregion

#region ---------------------------------------------------------------- Check: lateral movement
function Test-ServiceInstall {
    param([string]$Name, [string]$Image, [string]$Account, $Time, [string]$Source)
    if (Test-ScannerArtifact "$Name $Image") { return }
    $extra = @('New service installed during window'); $score = 8; $class = 'Heuristic'; $rs = @('service installed in window (8)')
    $bad = Test-WildcardList $Name $script:BadServiceNames
    if ($bad) { $extra += "Known bad service name ($bad)"; $score = 90; $class = 'IOC'; $rs += 'known bad service name' }
    if ($script:RiskyLocationRx.IsMatch($Image) -or $script:ServiceAbuseRx.IsMatch($Image)) { $extra += 'Suspicious service command (staging path / cmd / powershell / admin share / pipe)'; $score = [math]::Max($score, 40); $rs += 'suspicious image path/command (40)' }
    if ($Account -and (Test-UserMatch $Account)) {
        $prof = Get-AccountProfile $Account ''
        if ($prof -and ($prof.ServiceAccount -or $prof.TaskAccount)) { $rs += 'runs as compromised account (expected per profile)' }
        else { $extra += 'Runs as compromised user'; $score += 30; $rs += '+30 runs as compromised account' }
    }
    if (Test-AfterHours $Time) { $score += 10; $rs += '+10 after hours' }
    $d = "Service=$Name; Image=$Image; Account=$Account"
    Add-TextFinding -Text "$Name $Image" -Category 'LateralMovement' -Check 'Service installed' -Detail $d -Time $Time -Source $Source -Mitre 'T1543.003 / T1569.002' -BaseScore $score -BaseClass $class -Reasons ($rs -join '; ') -ExtraIndicators $extra -Key "svcinst|$Name|$Image"
    Test-BinaryHash -CommandLine $Image -Category 'LateralMovement' -Check 'Installed service binary' -Context $d
}

function Invoke-LateralMovementChecks {
    $null = Invoke-EventQuery -LogName 'System' -Id 7045 -Process {
        param($Rec)
        $f = Get-EventFields $Rec
        Test-ServiceInstall -Name ([string]$f['ServiceName']) -Image ([string]$f['ImagePath']) -Account ([string]$f['AccountName']) -Time $Rec.TimeCreated -Source 'System 7045'
    }
    $null = Invoke-EventQuery -LogName 'Security' -Id 4697 -Process {
        param($Rec)
        $f = Get-EventFields $Rec
        Test-ServiceInstall -Name ([string]$f['ServiceName']) -Image ([string]$f['ServiceFileName']) -Account ([string]$f['ServiceAccount']) -Time $Rec.TimeCreated -Source 'Security 4697'
    }

    # Critical service start-type changes (e.g. Defender / VSS / backup disabled)
    $null = Invoke-EventQuery -LogName 'System' -Id 7040 -Process {
        param($Rec)
        $f = Get-EventFields $Rec
        $svc = "$($f['param1']) $($f['param4'])"
        if ($svc -notmatch 'WinDefend|Defender|Sense|WdNisSvc|MpsSvc|Firewall|EventLog|Volume Shadow|VSS|swprv|wbengine|SDRSVC|Backup|Veeam|SQL') { return }
        Add-Finding -Severity 'Medium' -Category 'DefenseEvasion' -Check 'Security/backup service start type changed (7040)' -Indicator 'Critical service modified' -Detail ("Service={0}; From={1}; To={2}" -f $svc.Trim(), $f['param2'], $f['param3']) -Time $Rec.TimeCreated -Source 'System 7040' -Mitre 'T1489 / T1562.001' -Key "7040|$svc|$($f['param3'])"
    }

    # 5140 network share access (requires File Share auditing)
    $c5140 = @(Get-UserConditions 'SubjectUserName' 'SubjectUserSid') + @(Get-HostConditions 'IpAddress' '') +
        @("EventData[Data[@Name='ShareName']='\\*\ADMIN`$' or Data[@Name='ShareName']='\\*\C`$']")
    $null = Invoke-EventQuery -LogName 'Security' -Id 5140 -Conditions $c5140 -Process {
        param($Rec)
        $v = $Rec.Properties
        if ($v.Count -lt 8) { return }
        $u = [string]$v[1].Value; $dom = [string]$v[2].Value; $ip = [string]$v[5].Value; $share = [string]$v[7].Value
        $why = @(); $score = 0
        if (Test-UserMatch $u ([string]$v[0].Value)) { $why += 'compromised account'; $score += 15 }
        if (Test-HostIpMatch $ip) { $why += 'from compromised host'; $score += 60 }
        if ($share -match '\\(ADMIN|[A-Z])\$$' -and -not $u.EndsWith('$')) { $why += 'admin share access'; $score += 8 }
        if ($why.Count -eq 0) { return }
        if (Test-AfterHours $Rec.TimeCreated) { $score += 10; $why += 'after hours' }
        Add-Finding -Score $score -Class 'Account' -Reasons ($why -join '; ') -Category 'LateralMovement' -Check 'Network share accessed (5140)' -Indicator ($why -join ', ') -Detail "Account=$dom\$u; SourceIP=$ip; Share=$share" -Time $Rec.TimeCreated -Source 'Security 5140' -Mitre 'T1021.002' -Key "5140|$dom\$u|$ip|$share"
    }

    # 4688 process creation (only useful if process auditing enabled)
    $null = Invoke-EventQuery -LogName 'Security' -Id 4688 -Process {
        param($Rec)
        $v = $Rec.Properties
        if ($v.Count -lt 6) { return }
        $u = [string]$v[1].Value; $proc = [string]$v[5].Value
        $cmd = ''; if ($v.Count -gt 8) { $cmd = [string]$v[8].Value }
        $parent = ''; if ($v.Count -gt 13) { $parent = [string]$v[13].Value }
        if (Test-ScannerArtifact "$proc $cmd $parent") { return }
        $extra = @(); $bs = 0; $rs = ''
        if (Test-UserMatch $u ([string]$v[0].Value)) {
            $extra += 'Process started by compromised user'; $bs = 10; $rs = 'process by compromised account (10)'
            if (Test-AfterHours $Rec.TimeCreated) { $bs += 15; $rs += '; +15 after hours' }
        }
        $d = "User=$u; Process=$proc; CommandLine=$(Limit-Text $cmd 500); Parent=$parent"
        Add-TextFinding -Text "$proc $cmd" -Category 'Execution' -Check 'Process creation (4688)' -Detail $d -Time $Rec.TimeCreated -Source 'Security 4688' -Mitre 'T1059' -BaseScore $bs -BaseClass 'Account' -Reasons $rs -ExtraIndicators $extra -Key ("4688|$proc|" + (Resolve-RuleHits (Get-TextMatches "$proc $cmd")).Labels + '|' + ($extra -join ',') + '|' + $bs)
    }

    # WinRM inbound shells
    $null = Invoke-EventQuery -LogName 'Microsoft-Windows-WinRM/Operational' -Id 91 -Process {
        param($Rec)
        Add-Finding -Severity 'Low' -Category 'LateralMovement' -Check 'WinRM remote shell created (WinRM 91)' -Indicator 'Inbound PowerShell remoting / WinRM during window' -Detail 'Correlate with 4624 type 3 logons at the same times' -Time $Rec.TimeCreated -Source 'WinRM 91' -Mitre 'T1021.006' -Key 'winrm91'
    }

    # WMI event subscriptions
    $null = Invoke-EventQuery -LogName 'Microsoft-Windows-WMI-Activity/Operational' -Id @(5860, 5861) -Process {
        param($Rec)
        $f = Get-EventFields $Rec
        $txt = Get-AllFieldText $f
        $base = $(if ($Rec.Id -eq 5861) { 'Medium' } else { 'Low' })
        Add-TextFinding -Text $txt -Category 'Persistence' -Check "WMI event subscription registered ($($Rec.Id))" -Detail (Limit-Text $txt 800) -Time $Rec.TimeCreated -Source "WMI-Activity $($Rec.Id)" -Mitre 'T1546.003' -BaseSeverity $base -ExtraIndicators @('WMI subscription created during window') -Key ("wmi|" + (Limit-Text $txt 200))
    }

    # Firewall rule changes
    $null = Invoke-EventQuery -LogName 'Microsoft-Windows-Windows Firewall With Advanced Security/Firewall' -Id @(2004, 2005, 2006, 2033, 2052, 2097, 2099) -Process {
        param($Rec)
        $f = Get-EventFields $Rec
        $rule = [string]$f['RuleName']
        $base = 'Low'; $extra = @('Firewall rule changed during window')
        if ($rule -match 'Remote Desktop|RDP|3389|SMB|445|File and Printer|WinRM|Remote Management|5985|Remote Service|RPC') { $base = 'Medium'; $extra += 'Remote-access related rule' }
        if ($Rec.Id -eq 2033) { $base = 'Medium'; $extra += 'All rules deleted' }
        if ($f['ModifyingUser'] -and (Test-SidOrNameMatch ([string]$f['ModifyingUser']))) { $base = 'Medium'; $extra += 'Modified by compromised user' }
        if (Test-ScannerArtifact ([string]$f['ModifyingApplication'])) { return }
        $d = Format-Fields $f @('RuleName', 'ApplicationPath', 'LocalPorts', 'Direction', 'Action', 'ModifyingApplication', 'ModifyingUser')
        Add-TextFinding -Text $d -Category 'DefenseEvasion' -Check "Firewall rule change ($($Rec.Id))" -Detail $d -Time $Rec.TimeCreated -Source "Firewall $($Rec.Id)" -Mitre 'T1562.004' -BaseSeverity $base -ExtraIndicators $extra -Key "fw|$($Rec.Id)|$rule"
    }

    # BITS jobs
    $null = Invoke-EventQuery -LogName 'Microsoft-Windows-Bits-Client/Operational' -Id @(3, 59, 60) -Process {
        param($Rec)
        $f = Get-EventFields $Rec
        $txt = Get-AllFieldText $f
        Add-TextFinding -Text $txt -Category 'Execution' -Check "BITS job ($($Rec.Id))" -Detail (Limit-Text $txt 600) -Time $Rec.TimeCreated -Source "BITS $($Rec.Id)" -Mitre 'T1197' -Key ("bits|" + (Limit-Text $txt 200))
    }

    # DNS client log (usually disabled)
    if ($script:C2Domains.Count -gt 0) {
        $null = Invoke-EventQuery -LogName 'Microsoft-Windows-DNS-Client/Operational' -Id 3008 -Process {
            param($Rec)
            $f = Get-EventFields $Rec
            $d = Test-DomainMatch ([string]$f['QueryName'])
            if (-not $d) { return }
            Add-Finding -Score 80 -Class 'IOC' -Category 'C2' -Check 'DNS query for C2 domain (DNS-Client 3008)' -Indicator "C2-Domain: $d" -Detail "Query=$($f['QueryName'])" -Time $Rec.TimeCreated -Source 'DNS-Client 3008' -Mitre 'T1071.004' -Key "dns3008|$($f['QueryName'])"
        }
    }
}
#endregion

#region ---------------------------------------------------------------- Check: Sysmon
function Invoke-SysmonChecks {
    $null = Invoke-EventQuery -LogName 'Microsoft-Windows-Sysmon/Operational' -Id @(1, 3, 11, 22) -Process {
        param($Rec)
        $f = Get-EventFields $Rec
        $t = $Rec.TimeCreated
        switch ($Rec.Id) {
            1 {
                $extra = @(); $bs = 0; $bc = 'Account'
                if ([string]$f['Hashes'] -match 'SHA256=([0-9A-Fa-f]{64})') { $h = $Matches[1].ToUpperInvariant(); if ($script:BadHashes.Contains($h)) { $extra += "Known bad SHA256: $h"; $bs = 100; $bc = 'IOC' } }
                if ($bs -lt 100 -and (Test-UserMatch ([string]$f['User']))) { $extra += 'Process started by compromised user'; $bs = 10; if (Test-AfterHours $t) { $bs += 15 } }
                $d = Format-Fields $f @('User', 'Image', 'CommandLine', 'ParentImage', 'Hashes')
                Add-TextFinding -Text "$($f['Image']) $($f['CommandLine']) $($f['ParentImage'])" -Category 'Execution' -Check 'Process creation (Sysmon 1)' -Detail $d -Time $t -Source 'Sysmon 1' -Mitre 'T1059' -BaseScore $bs -BaseClass $bc -ExtraIndicators $extra -Key ("sm1|$($f['Image'])|" + (Limit-Text ([string]$f['CommandLine']) 250))
            }
            3 {
                $src = [string]$f['SourceIp']; $dst = [string]$f['DestinationIp']; $why = @(); $sev = 'Info'
                $sc3 = 0; $cl3 = 'Account'
                if (Test-C2IpMatch $dst) { $why += "C2-IP: $dst"; $sc3 = 80; $cl3 = 'IOC' }
                if ((Test-DomainMatch ([string]$f['DestinationHostname']))) { $why += "C2-Domain: $($f['DestinationHostname'])"; $sc3 = 80; $cl3 = 'IOC' }
                if (Test-HostIpMatch $src) { $why += 'Inbound from compromised host'; $sc3 = [math]::Max($sc3, 60) }
                if (Test-HostIpMatch $dst) { $why += 'Outbound to compromised host'; $sc3 = [math]::Max($sc3, 30) }
                if ($why.Count -eq 0) { return }
                $d = Format-Fields $f @('Image', 'User', 'SourceIp', 'SourcePort', 'DestinationIp', 'DestinationHostname', 'DestinationPort')
                Add-Finding -Score $sc3 -Class $cl3 -Reasons ($why -join '; ') -Category 'Network' -Check 'Network connection (Sysmon 3)' -Indicator ($why -join ', ') -Detail $d -Time $t -Source 'Sysmon 3' -Mitre 'T1071 / T1021' -Key "sm3|$($f['Image'])|$src|$dst|$($f['DestinationPort'])"
            }
            11 {
                $tf = [string]$f['TargetFilename']
                Add-TextFinding -Text $tf -Category 'FileSystem' -Check 'File created (Sysmon 11)' -Detail (Format-Fields $f @('Image', 'TargetFilename')) -Time $t -Source 'Sysmon 11' -Mitre 'T1105' -Key "sm11|$tf"
            }
            22 {
                $q = [string]$f['QueryName']; $d = Test-DomainMatch $q
                if (-not $d) { return }
                Add-Finding -Score 80 -Class 'IOC' -Category 'C2' -Check 'DNS query for C2 domain (Sysmon 22)' -Indicator "C2-Domain: $d" -Detail (Format-Fields $f @('Image', 'QueryName', 'QueryResults')) -Time $t -Source 'Sysmon 22' -Mitre 'T1071.004' -Key "sm22|$($f['Image'])|$q"
            }
        }
    }
}
#endregion

#region ---------------------------------------------------------------- Check: scheduled tasks
function Invoke-ScheduledTaskChecks {
    $root = Join-Path $env:SystemRoot 'System32\Tasks'
    $files = @(Get-ChildItem -LiteralPath $root -Recurse -Force -File -ErrorAction SilentlyContinue)
    Write-Log "Scheduled task definitions found: $($files.Count)"
    foreach ($tf in $files) {
        $rel = $tf.FullName.Substring($root.Length)
        $cmds = @(); $author = ''; $regDate = ''; $runAs = ''
        try {
            [xml]$x = Get-Content -LiteralPath $tf.FullName -Raw -ErrorAction Stop
            $author = [string]$x.Task.RegistrationInfo.Author
            $regDate = [string]$x.Task.RegistrationInfo.Date
            $runAs = [string]$x.Task.Principals.Principal.UserId
            foreach ($ex in @($x.Task.Actions.Exec)) { if ($ex) { $cmds += (([string]$ex.Command + ' ' + [string]$ex.Arguments).Trim()) } }
            foreach ($ch in @($x.Task.Actions.ComHandler)) { if ($ch) { $cmds += ('COM:' + [string]$ch.ClassId) } }
        } catch { $cmds += '(unparseable task XML)' }
        $cmdText = $cmds -join ' | '
        $created = $tf.CreationTime; $modified = $tf.LastWriteTime
        $inWin = (Test-InWindow $created) -or (Test-InWindow $modified)
        $script:Autoruns.Add([pscustomobject]@{ Type = 'ScheduledTask'; Location = $rel; Name = $tf.Name; Command = $cmdText; User = $runAs; Author = $author; Created = (Format-Time $created); Modified = (Format-Time $modified); InWindow = $inWin })

        $extra = @(); $bs = 0; $bc = 'Heuristic'; $rs = @()
        $bad = (Test-WildcardList $rel $script:BadTaskNames); if (-not $bad) { $bad = Test-WildcardList $tf.Name $script:BadTaskNames }
        if ($bad) { $extra += "Known bad task name ($bad)"; $bs = 90; $bc = 'IOC'; $rs += 'known bad task name' }
        if ((Test-UserMatch $author) -or (Test-UserMatch $runAs)) {
            $prof = Get-AccountProfile $(if (Test-UserMatch $runAs) { $runAs } else { $author }) ''
            if ($prof -and $prof.TaskAccount) { $rs += 'compromised account is author/run-as (expected task account per profile)' }
            else { $extra += 'Author/RunAs is compromised user'; $bs += 25; $rs += '+25 author/run-as is compromised account' }
        }
        if ($inWin) {
            if ($script:LolbinRx.IsMatch($cmdText) -or $script:RiskyLocationRx.IsMatch($cmdText)) { $extra += 'Task created/modified in window with LOLBin or staging-path action'; $bs += 30; $rs += '+30 created in window with LOLBin/staging-path action' }
            else { $extra += 'Task created/modified in window'; $bs += 8; $rs += '+8 created/modified in window' }
            if (Test-AfterHours $created) { $bs += 10; $rs += '+10 created after hours' }
        }
        $allowed = Test-AllowedTask $rel $tf.Name
        if ($allowed) {
            if ($bad) { $rs += "ALSO allow-listed ($allowed) - known-bad name wins" }
            else { $bs = 0; $bc = 'Heuristic'; $extra = @(); $rs = @("allow-listed task ($allowed): heuristics suppressed, IOC checks still applied") }
            foreach ($c in $cmds) { if ($c -notlike 'COM:*') { Register-AllowedTaskBinaries $c } }
        }
        $d = "Task=$rel; Action=$cmdText; RunAs=$runAs; Author=$author; RegDate=$regDate; FileCreated=$(Format-Time $created); FileModified=$(Format-Time $modified)"
        if ($allowed) { $d += "; AllowListed=$allowed" }
        Add-TextFinding -IocOnly:([bool]$allowed -and -not $bad) -Text "$rel $cmdText" -Category 'Persistence' -Check 'Scheduled task' -Detail $d -Time $(if ($inWin) { $created } else { $null }) -Source 'System32\Tasks' -Mitre 'T1053.005' -BaseScore $bs -BaseClass $bc -Reasons ($rs -join '; ') -ExtraIndicators $extra -Key "taskfile|$rel"
        foreach ($c in $cmds) { if ($c -notlike 'COM:*') { Test-BinaryHash -CommandLine $c -Category 'Persistence' -Check 'Scheduled task binary' -Context "Task=$rel" } }
    }

    $null = Invoke-EventQuery -LogName 'Security' -Id @(4698, 4699, 4702) -Process {
        param($Rec)
        $f = Get-EventFields $Rec
        $name = [string]$f['TaskName']
        $act = switch ($Rec.Id) { 4698 { 'created' } 4699 { 'deleted' } 4702 { 'updated' } }
        $extra = @("Task $act during window"); $bs = 8; $bc = 'Heuristic'; $rs = @("task $act in window (8)")
        $leaf = ($name -split '\\')[-1]
        $bad = (Test-WildcardList $name $script:BadTaskNames); if (-not $bad) { $bad = Test-WildcardList $leaf $script:BadTaskNames }
        if ($bad) { $extra += "Known bad task name ($bad)"; $bs = 90; $bc = 'IOC'; $rs += 'known bad task name' }
        if (Test-UserMatch $f['SubjectUserName'] $f['SubjectUserSid']) {
            $prof = Get-AccountProfile $f['SubjectUserName'] $f['SubjectUserSid']
            if ($prof -and $prof.TaskAccount) { $rs += 'by compromised account (expected task account per profile)' }
            else { $extra += 'By compromised user'; $bs += 25; $rs += '+25 by compromised account' }
        }
        if (Test-AfterHours $Rec.TimeCreated) { $bs += 10; $rs += '+10 after hours' }
        $content = [string]$f['TaskContent']
        $cmd = ''
        if ($content -match '<Command>([^<]*)</Command>') { $cmd = $Matches[1] }
        if ($content -match '<Arguments>([^<]*)</Arguments>') { $cmd = "$cmd $($Matches[1])" }
        if ($cmd -and ($script:LolbinRx.IsMatch($cmd) -or $script:RiskyLocationRx.IsMatch($cmd))) { $bs += 25; $extra += 'LOLBin/staging-path action'; $rs += '+25 LOLBin/staging-path action' }
        if ($cmd) { Test-BinaryHash -CommandLine $cmd -Category 'Persistence' -Check 'Scheduled task binary (event)' -Context "Task=$name" }
        $allowed = Test-AllowedTask $name $leaf
        if ($allowed -and -not $bad) { $bs = 0; $extra = @(); $rs = @("allow-listed task ($allowed): heuristics suppressed, IOC checks still applied") }
        $d = "Task=$name; By=$($f['SubjectDomainName'])\$($f['SubjectUserName']); Action=$(Limit-Text $cmd 400)"
        Add-TextFinding -IocOnly:([bool]$allowed -and -not $bad) -Text "$name $cmd" -Category 'Persistence' -Check "Scheduled task $act ($($Rec.Id))" -Detail $d -Time $Rec.TimeCreated -Source "Security $($Rec.Id)" -Mitre 'T1053.005' -BaseScore $bs -BaseClass $bc -Reasons ($rs -join '; ') -ExtraIndicators $extra -Key "taskev|$($Rec.Id)|$name"
    }

    $null = Invoke-EventQuery -LogName 'Microsoft-Windows-TaskScheduler/Operational' -Id @(106, 140, 141, 200, 201) -Process {
        param($Rec)
        $f = Get-EventFields $Rec
        $name = [string]$f['TaskName']; $leaf = ($name -split '\\')[-1]
        $bad = (Test-WildcardList $name $script:BadTaskNames); if (-not $bad) { $bad = Test-WildcardList $leaf $script:BadTaskNames }
        $extra = @(); $bs = 0; $bc = 'Heuristic'
        if ($bad) { $extra += "Known bad task name ($bad)"; $bs = 90; $bc = 'IOC' }
        if ($Rec.Id -eq 141) { $extra += 'Task deleted during window'; $bs = [math]::Max($bs, 8) }
        if (Test-UserMatch ([string]$f['UserContext'])) {
            $prof = Get-AccountProfile ([string]$f['UserContext']) ''
            if (-not ($prof -and $prof.TaskAccount)) { $extra += 'Registered by compromised user'; $bs = [math]::Max($bs, 25) }
        }
        $txt = "$name $($f['ActionName'])"
        $allowed = Test-AllowedTask $name $leaf
        if ($allowed -and -not $bad) { $bs = 0; $extra = @() }
        Add-TextFinding -IocOnly:([bool]$allowed -and -not $bad) -Text $txt -Category 'Persistence' -Check "Task Scheduler event ($($Rec.Id))" -Detail (Format-Fields $f @('TaskName', 'UserContext', 'UserName', 'ActionName')) -Time $Rec.TimeCreated -Source "TaskScheduler $($Rec.Id)" -Mitre 'T1053.005' -BaseScore $bs -BaseClass $bc -ExtraIndicators $extra -Key "tsop|$($Rec.Id)|$name"
    }
}
#endregion

#region ---------------------------------------------------------------- Check: Defender
function Invoke-DefenderChecks {
    $null = Invoke-EventQuery -LogName 'Microsoft-Windows-Windows Defender/Operational' -Id @(1006, 1015, 1116, 1117, 1118, 1119, 5001, 5007, 5010, 5012, 5013) -Process {
        param($Rec)
        $f = Get-EventFields $Rec
        $id = $Rec.Id; $t = $Rec.TimeCreated
        $det = Format-Fields $f @('Threat Name', 'Severity Name', 'Path', 'Detection User', 'Process Name', 'Action Name', 'Error Description')
        if (Test-ScannerArtifact "$($f['Path']) $($f['Process Name'])") { $script:SelfSkips++; return }   # Defender flagging this scanner
        if ($id -in 1006, 1015, 1116, 1117) {
            Add-Finding -Score 50 -Category 'Defender' -Check "Defender detection ($id)" -Indicator ([string]$f['Threat Name']) -Detail $det -Time $t -Source "Defender $id" -Mitre '' -Key "def|$id|$($f['Threat Name'])|$($f['Path'])"
        } elseif ($id -in 1118, 1119) {
            Add-Finding -Score 60 -Category 'Defender' -Check "Defender remediation FAILED ($id)" -Indicator ([string]$f['Threat Name']) -Detail $det -Time $t -Source "Defender $id" -Key "def|$id|$($f['Threat Name'])|$($f['Path'])"
        } elseif ($id -in 5001, 5010, 5012) {
            Add-Finding -Score 50 -Category 'DefenseEvasion' -Check "Defender protection disabled ($id)" -Indicator 'Real-time/AV/AS protection turned off during window' -Detail '' -Time $t -Source "Defender $id" -Mitre 'T1562.001' -Key "def|$id"
        } elseif ($id -eq 5013) {
            Add-Finding -Severity 'Medium' -Category 'DefenseEvasion' -Check 'Tamper Protection blocked a change (5013)' -Indicator 'Attempted Defender tampering' -Detail (Get-AllFieldText $f) -Time $t -Source 'Defender 5013' -Mitre 'T1562.001' -Key "def|5013|$(Get-AllFieldText $f)"
        } elseif ($id -eq 5007) {
            $new = [string]$f['New Value']; $old = [string]$f['Old Value']
            if ("$new $old" -match 'Exclusions') {
                if (Test-ScannerArtifact $new) { return }
                Add-Finding -Score 50 -Category 'DefenseEvasion' -Check 'Defender exclusion added/changed (5007)' -Indicator 'Exclusion change during window' -Detail "Old=$old; New=$new" -Time $t -Source 'Defender 5007' -Mitre 'T1562.001' -Key "def|5007|$new"
            } elseif ($new -match 'DisableRealtimeMonitoring|DisableBehaviorMonitoring|DisableIOAVProtection|DisableAntiSpyware|DisableAntiVirus|DisableScriptScanning|TamperProtection') {
                Add-Finding -Score 50 -Category 'DefenseEvasion' -Check 'Defender protection setting changed (5007)' -Indicator 'Protection setting change during window' -Detail "Old=$old; New=$new" -Time $t -Source 'Defender 5007' -Mitre 'T1562.001' -Key "def|5007|$new"
            } else {
                Add-Finding -Severity 'Low' -Category 'Defender' -Check 'Defender configuration changed (5007)' -Indicator 'Config change during window (review)' -Detail 'Multiple - see event log' -Time $t -Source 'Defender 5007' -Key 'def|5007|other'
            }
        }
    }

    if (Get-Command Get-MpThreatDetection -ErrorAction SilentlyContinue) {
        $names = @{}
        try { foreach ($th in @(Get-MpThreat -ErrorAction Stop)) { $names[[string]$th.ThreatID] = [string]$th.ThreatName } } catch { }
        try {
            foreach ($d in @(Get-MpThreatDetection -ErrorAction Stop)) {
                $t = $d.InitialDetectionTime
                $nm = $names[[string]$d.ThreatID]; if (-not $nm) { $nm = "ThreatID $($d.ThreatID)" }
                $sev = $(if (Test-InWindow $t) { 'Medium' } else { 'Info' })
                $det = "Threat=$nm; Resources=$((@($d.Resources) -join '; ')); Process=$($d.ProcessName); User=$($d.DomainUser); ActionSuccess=$($d.ActionSuccess)"
                if (Test-ScannerArtifact $det) { $script:SelfSkips++; continue }
                Add-Finding -Score $(if ($sev -eq 'Medium') { 50 } else { 5 }) -Class $(if ($sev -eq 'Medium') { 'Heuristic' } else { 'Context' }) -Category 'Defender' -Check $(if ($sev -eq 'Medium') { 'Defender detection history (in window)' } else { 'Defender detection history (outside window)' }) -Indicator $nm -Detail $det -Time $t -Source 'Get-MpThreatDetection' -Key "mpdet|$($d.DetectionID)"
            }
        } catch { Add-ScanError 'Defender' "Get-MpThreatDetection: $($_.Exception.Message)" }
        try {
            $pref = Get-MpPreference -ErrorAction Stop
            foreach ($prop in 'ExclusionPath', 'ExclusionProcess', 'ExclusionExtension', 'ExclusionIpAddress') {
                foreach ($val in @($pref.$prop)) {
                    if (-not $val -or [string]$val -like 'N/A*') { continue }
                    $base = 'Low'; $extra = @("Defender $prop present")
                    if ($script:RiskyLocationRx.IsMatch([string]$val) -or [string]$val -match '^[A-Za-z]:\\?$|^\*|\\Users\\?$|\\ProgramData\\?$') { $base = 'Medium'; $extra += 'Broad or staging-path exclusion' }
                    Add-TextFinding -Text ([string]$val) -Category 'DefenseEvasion' -Check 'Defender exclusion configured' -Detail "$prop=$val" -Source 'Get-MpPreference' -Mitre 'T1562.001' -BaseSeverity $base -ExtraIndicators $extra -Key "mpexcl|$prop|$val"
                }
            }
        } catch { }
        try {
            $st = Get-MpComputerStatus -ErrorAction Stop
            if (-not $st.RealTimeProtectionEnabled) { Add-Finding -Severity 'Medium' -Category 'DefenseEvasion' -Check 'Defender real-time protection is currently OFF' -Indicator 'RealTimeProtectionEnabled=False' -Detail '' -Source 'Get-MpComputerStatus' -Mitre 'T1562.001' }
            if (-not $st.AntivirusEnabled) { Add-Finding -Severity 'Medium' -Category 'DefenseEvasion' -Check 'Defender antivirus is currently disabled' -Indicator 'AntivirusEnabled=False' -Detail 'May be expected if third-party AV is installed' -Source 'Get-MpComputerStatus' }
            $script:Telemetry.Add([pscustomobject]@{ Item = 'Defender signatures'; Value = "$($st.AntivirusSignatureVersion) ($(Format-Time $st.AntivirusSignatureLastUpdated))"; Impact = 'Stale signatures miss newer tooling' })
        } catch { }
    } else {
        $script:Telemetry.Add([pscustomobject]@{ Item = 'Defender module'; Value = 'Not available'; Impact = 'Defender history/exclusions not checked' })
    }

    # Policy-based Defender disablement
    $pol = 'SOFTWARE\Policies\Microsoft\Windows Defender'
    foreach ($pair in @(@($pol, 'DisableAntiSpyware'), @($pol, 'DisableAntiVirus'), @("$pol\Real-Time Protection", 'DisableRealtimeMonitoring'), @("$pol\Real-Time Protection", 'DisableBehaviorMonitoring'), @("$pol\Real-Time Protection", 'DisableIOAVProtection'))) {
        $val = Get-RegValue $script:HKLM $pair[0] $pair[1]
        if ($val -eq 1) { Add-Finding -Severity 'High' -Category 'DefenseEvasion' -Check 'Defender disabled via policy registry' -Indicator "$($pair[1])=1" -Detail "HKLM\$($pair[0])" -Source 'Registry' -Mitre 'T1562.001' }
    }
    foreach ($sub in 'Paths', 'Processes', 'Extensions') {
        foreach ($kv in (Get-RegValueMap $script:HKLM "$pol\Exclusions\$sub").GetEnumerator()) {
            $base = 'Low'; if ($script:RiskyLocationRx.IsMatch([string]$kv.Key)) { $base = 'Medium' }
            Add-TextFinding -Text ([string]$kv.Key) -Category 'DefenseEvasion' -Check 'Defender policy exclusion' -Detail "$sub=$($kv.Key)" -Source 'Registry' -Mitre 'T1562.001' -BaseSeverity $base -ExtraIndicators @("Policy exclusion ($sub)") -Key "polexcl|$sub|$($kv.Key)"
        }
    }
}
#endregion

#region ---------------------------------------------------------------- Check: PowerShell
function Invoke-PowerShellChecks {
    $null = Invoke-EventQuery -LogName 'Microsoft-Windows-PowerShell/Operational' -Id 4104 -Process {
        param($Rec)
        $v = $Rec.Properties
        if ($v.Count -lt 3) { return }
        $text = [string]$v[2].Value
        $sbid = ''; if ($v.Count -gt 3) { $sbid = [string]$v[3].Value }
        $path = ''; if ($v.Count -gt 4) { $path = [string]$v[4].Value }
        if ((Test-ScannerArtifact $path) -or (Test-ScannerArtifact $text)) { $script:SelfSkips++; return }   # this scanner's own code
        $hits = Resolve-RuleHits (Get-TextMatches $text)
        $d = "ScriptBlockId=$sbid; Path=$path; Text=$(Limit-Text $text 400)"
        if ($hits.Count -gt 0) {
            $extra = @(); if ($Rec.Level -eq 3) { $extra += 'auto-flagged by PowerShell' }
            Add-TextFinding -Text $text -Category 'Execution' -Check 'PowerShell script block (4104)' -Detail $d -Time $Rec.TimeCreated -Source 'PowerShell/Operational 4104' -Mitre 'T1059.001' -ExtraIndicators $extra -Key ("4104|$path|" + $hits.Labels)
        } elseif ($Rec.Level -eq 3) {
            # PowerShell's own heuristics fire on many admin/vendor scripts: Low, one finding per script path
            Add-Finding -Score 8 -Category 'Execution' -Check 'PowerShell auto-flagged script block (4104 Warning)' -Indicator 'Suspicious-keyword heuristic in PowerShell engine' -Detail $d -Time $Rec.TimeCreated -Source 'PowerShell/Operational 4104' -Mitre 'T1059.001' -Key "4104auto|$path"
        }
    }

    $null = Invoke-EventQuery -LogName 'Windows PowerShell' -Id 400 -Process {
        param($Rec)
        $all = (($Rec.Properties | ForEach-Object { [string]$_.Value }) -join "`n")
        $hostApp = ''
        if ($all -match 'HostApplication=([^\r\n]*)') { $hostApp = $Matches[1].Trim() }
        if (-not $hostApp) { return }
        Add-TextFinding -Text $hostApp -Category 'Execution' -Check 'PowerShell engine start (400)' -Detail "HostApplication=$(Limit-Text $hostApp 600)" -Time $Rec.TimeCreated -Source 'Windows PowerShell 400' -Mitre 'T1059.001' -Key ("400|" + (Limit-Text $hostApp 250))
    }

    # PSReadLine console history (survives log clearing)
    foreach ($p in $script:Profiles) {
        if ($p.Special) { continue }
        $hist = Join-Path $p.Path 'AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine'
        foreach ($hf in @(Get-ChildItem -LiteralPath $hist -Filter '*history*.txt' -Force -File -ErrorAction SilentlyContinue)) {
            $leaf = Split-Path $p.Path -Leaf
            $isComp = (Test-UserMatch $p.User $p.Sid) -or (Test-LeafUserMatch $leaf)
            if ($isComp) {
                Add-Finding -Score 5 -Class 'Context' -Category 'Execution' -Check 'PowerShell history exists for compromised user' -Indicator 'CompromisedUser' -Detail "File=$($hf.FullName); Modified=$(Format-Time $hf.LastWriteTime)" -Time $hf.LastWriteTime -Source 'PSReadLine' -Mitre 'T1059.001'
            }
            $lines = @(); try { $lines = @(Get-Content -LiteralPath $hf.FullName -ErrorAction Stop) } catch { continue }
            for ($i = 0; $i -lt $lines.Count; $i++) {
                $ln = [string]$lines[$i]
                if (-not $ln) { continue }
                $d = "File=$($hf.FullName); Line=$($i + 1); Command=$(Limit-Text $ln 500)"
                $hh = Resolve-RuleHits (Get-TextMatches $ln)
                if ($hh.Count -eq 0) { continue }
                Add-TextFinding -Text $ln -Category 'Execution' -Check 'PowerShell console history (PSReadLine)' -Detail "$d (first matching line; Hits = matching lines)" -Source 'PSReadLine' -Mitre 'T1059.001' -Key "psrl|$($hf.FullName)|$($hh.Labels)"
            }
        }
    }
}
#endregion

#region ---------------------------------------------------------------- Check: profiles
function Invoke-ProfileChecks {
    $seen = New-StringSet @()
    foreach ($p in $script:Profiles) {
        if ($p.Special) { continue }
        [void]$seen.Add($p.Path)
        $created = $null; $ntw = $null
        try { $created = (Get-Item -LiteralPath $p.Path -Force -ErrorAction Stop).CreationTime } catch { }
        try { $ntw = (Get-Item -LiteralPath (Join-Path $p.Path 'NTUSER.DAT') -Force -ErrorAction Stop).LastWriteTime } catch { }
        $leaf = Split-Path $p.Path -Leaf
        $isComp = $script:CompSids.Contains($p.Sid) -or (Test-UserMatch $p.User) -or (Test-LeafUserMatch $leaf)
        $createdIn = Test-InWindow $created
        $usedIn = (Test-InWindow $p.LastUse) -or (Test-InWindow $ntw)
        $d = "Profile=$($p.Path); User=$($p.User); SID=$($p.Sid); FolderCreated=$(Format-Time $created); LastUse=$(Format-Time $p.LastUse); NTUSER.DAT modified=$(Format-Time $ntw)"
        if ($isComp) {
            $prof = Get-AccountProfile $p.User $p.Sid; if (-not $prof) { $prof = Get-AccountProfile $leaf '' }
            $interactiveOk = $prof -and ($prof.Types.Contains('RDP') -or $prof.Types.Contains('Interactive'))
            $ind = 'Compromised user has a profile here (interactive/RDP logon occurred at some point)'
            if ($createdIn) { $ind += '; profile CREATED in window' } elseif ($usedIn) { $ind += '; profile USED in window' }
            if ($createdIn) { $sc = $(if ($interactiveOk) { 10 } else { 35 }); $cl = 'Account' }
            elseif ($usedIn) { $sc = $(if ($interactiveOk) { 5 } else { 20 }); $cl = 'Account' }
            else { $sc = 5; $cl = 'Context' }
            $rs = $(if ($interactiveOk) { 'interactive/RDP use expected per profile' } else { 'no profile says interactive use is expected' })
            Add-Finding -Score $sc -Class $cl -Reasons $rs -Category 'Profiles' -Check 'Compromised user profile' -Indicator $ind -Detail $d -Time $created -Source 'Win32_UserProfile' -Mitre 'T1078'
        } elseif ($createdIn) {
            Add-Finding -Score 20 -Category 'Profiles' -Check 'User profile created during window' -Indicator 'New interactive/RDP logon by this account during the incident' -Detail $d -Time $created -Source 'Win32_UserProfile' -Mitre 'T1078'
        } elseif ($usedIn) {
            Add-Finding -Score 5 -Class 'Context' -Category 'Profiles' -Check 'User profile used during window' -Indicator 'Account was logged on during the incident window' -Detail $d -Time $p.LastUse -Source 'Win32_UserProfile' -Mitre 'T1078'
        }
    }
    $usersRoot = Join-Path $env:SystemDrive 'Users'
    foreach ($dir in @(Get-ChildItem -LiteralPath $usersRoot -Directory -Force -ErrorAction SilentlyContinue)) {
        if ($seen.Contains($dir.FullName)) { continue }
        if (($dir.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
        if ($dir.Name -in 'Public', 'Default', 'All Users', 'Default User') { continue }
        $comp = Test-LeafUserMatch $dir.Name
        if ($comp -or (Test-InWindow $dir.CreationTime)) {
            Add-Finding -Score $(if ($comp) { 30 } else { 15 }) -Category 'Profiles' -Check 'Unregistered folder in Users' -Indicator $(if ($comp) { 'Folder name matches compromised user' } else { 'Created during window, not a registered profile' }) -Detail "Path=$($dir.FullName); Created=$(Format-Time $dir.CreationTime)" -Time $dir.CreationTime -Source 'FileSystem'
        }
    }
}
#endregion

#region ---------------------------------------------------------------- Check: file system
function Register-NewFolder {
    param([System.IO.DirectoryInfo]$Dir, [string]$Origin)
    $parentNew = $false
    try { $parentNew = Test-InWindow $Dir.Parent.CreationTime } catch { }
    $script:NewFolders.Add([pscustomobject]@{ Path = $Dir.FullName; Created = (Format-Time $Dir.CreationTime); Modified = (Format-Time $Dir.LastWriteTime); Origin = $Origin; TopLevelNew = (-not $parentNew) })
    if ($parentNew) { return }
    $hit = $null
    foreach ($r in $script:ToolFullRx) { if ($r.Rx.IsMatch($Dir.FullName)) { $hit = $r.Pattern } }
    if ($hit) {
        Add-Finding -Score 90 -Class 'IOC' -Category 'FileSystem' -Check 'Known attacker folder created in window' -Indicator "ToolPath: $hit" -Detail "Path=$($Dir.FullName)" -Time $Dir.CreationTime -Source 'FileSystem' -Mitre 'T1105'
    } elseif ($script:AllowedTaskDirs.Contains([string](Split-Path $Dir.FullName -Parent)) -or $script:AllowedTaskDirs.Contains($Dir.FullName)) {
        return   # folder used by an allow-listed scheduled task
    } elseif ($Origin -eq 'ToolPath') {
        $sv = $script:CurToolSev; if (-not $sv) { $sv = 'Medium' }
        $parent = Split-Path $Dir.FullName -Parent
        # Aggregated per parent folder: one finding with a hit count instead of one line per installer temp dir
        Add-Finding -Score $(switch ($sv) { 'High' { 50 } 'Medium' { 25 } default { 5 } }) -Category 'FileSystem' -Check 'New folder(s) in attacker staging path' -Indicator 'Folder created during window' -Detail "Parent=$parent; First=$($Dir.Name) (all folders: NewFolders.csv)" -Time $Dir.CreationTime -Source 'FileSystem' -Mitre 'T1074.001' -Key "newdir|$parent"
    } elseif ($script:RiskyPathRx.IsMatch($Dir.FullName + '\x')) {
        $parent = Split-Path $Dir.FullName -Parent
        Add-Finding -Score 5 -Category 'FileSystem' -Check 'New folder(s) in user-writable path' -Indicator 'Folder created during window' -Detail "Parent=$parent; First=$($Dir.Name) (all folders: NewFolders.csv)" -Time $Dir.CreationTime -Source 'FileSystem' -Mitre 'T1074.001' -Key "newdir|$parent"
    }
}

function Invoke-FileEvaluation {
    param([System.IO.FileInfo]$File, [string]$Origin)
    $full = $File.FullName
    if (-not $script:SeenFiles.Add($full)) { return }
    $script:Stats['FilesEnumerated'] += 1
    $name = $File.Name
    $nameHits = @()
    foreach ($r in $script:ToolLeafRx) { if ($r.Rx.IsMatch($name)) { $nameHits += ('ToolName: ' + $r.Pattern) } }
    foreach ($r in $script:ToolFullRx) { if ($r.Rx.IsMatch($full)) { $nameHits += ('ToolPath: ' + $r.Pattern) } }
    $watchHits = @()
    if (-not (Test-WildcardList $name $script:AllowedTools)) { foreach ($r in $script:WatchLeafRx) { if ($r.Rx.IsMatch($name)) { $watchHits += ('Watchlist: ' + $r.Pattern) } } }
    $hasHit = ($nameHits.Count -gt 0) -or ($watchHits.Count -gt 0)
    if ($Origin -eq 'NameOnly' -and -not $hasHit) { return }

    $ct = $File.CreationTime; $wt = $File.LastWriteTime
    $inWin = (($ct -ge $script:WinStart) -and ($ct -le $script:WinEnd)) -or (($wt -ge $script:WinStart) -and ($wt -le $script:WinEnd))
    $ext = $File.Extension.ToLowerInvariant()
    $isExec = $script:ExecExt.Contains($ext); $isScript = $script:ScriptExt.Contains($ext); $isArchive = $script:ArchiveExt.Contains($ext)
    $hashable = $script:HashExt.Contains($ext) -or (($Origin -eq 'ToolPath') -and $script:HashAllInToolPaths) -or ($script:HashNoExt -and -not $File.Extension)
    $outsideExec = (-not $inWin) -and ($Origin -eq 'ToolPath') -and $isExec -and $script:HashExecOutsideWindow
    if (-not ($hasHit -or $inWin -or $outsideExec)) { return }
    if ($inWin) { $script:Stats['FilesInWindow'] += 1 }

    $doHash = $hasHit -or ($inWin -and $hashable) -or $outsideExec
    $sha = ''; if ($doHash) { $sha = Get-Sha256 $full }
    $hashHit = ($sha.Length -eq 64) -and $script:BadHashes.Contains($sha)
    $risky = $script:RiskyPathRx.IsMatch($full)
    $hot = ($Origin -eq 'ToolPath') -or ($Origin -eq 'RootFolder') -or $risky
    # Signature / Zone.Identifier only where they can change the verdict (keeps ProgramData update churn fast)
    $sig = $null
    if ($isExec -and ($hasHit -or $hashHit -or ($inWin -and $hot))) { $sig = Get-SignatureInfo $full }
    $zone = ''; if ($hasHit -or $hashHit -or ($inWin -and $hot)) { $zone = Get-ZoneInfo $full }

    $sev = 'Info'; $ind = @(); $fs = 0; $fc = 'Heuristic'
    if ($hashHit) { $sev = 'High'; $ind += "Known bad SHA256: $sha"; $fs = 100; $fc = 'IOC' }
    if ($nameHits.Count) {
        $sev = 'High'; $ind += $nameHits; $fc = 'IOC'
        $fs = [math]::Max($fs, $(if (@($nameHits | Where-Object { $_ -like 'ToolPath:*' }).Count) { 90 } else { 80 }))
        if ($hashHit) { $fs = 100 }
    }
    if ($watchHits.Count) { $sev = Get-MaxSeverity @($sev, 'Medium'); $ind += $watchHits; $fs = [math]::Max($fs, 20) }
    $allowedBin = $script:AllowedTaskBinaries.Contains($full) -or $script:AllowedTaskDirs.Contains([string]$File.DirectoryName)
    if ($inWin -and $sev -ne 'High' -and -not $allowedBin) {
        if ($isExec) {
            $unsigned = ($null -ne $sig) -and ($sig.Status -ne 'Valid')
            if ($unsigned -and $hot) { $ind += "Unsigned executable created/modified in window ($($sig.Status))"; $fs = [math]::Max($fs, 30) }
            elseif (-not $unsigned -and $Origin -eq 'ToolPath') { $ind += 'Signed executable created/modified in window in attacker path'; $fs = [math]::Max($fs, 8) }
        } elseif ($isScript -and $hot) { $ind += 'Script created/modified in window'; $fs = [math]::Max($fs, 20) }
        elseif ($isArchive -and $hot) { $ind += 'Archive/disk image created in window (possible staging/exfil)'; $fs = [math]::Max($fs, 10) }
    }

    $script:FileInventory.Add([pscustomobject][ordered]@{
            Path = $full; Name = $name; Extension = $ext; SizeBytes = $File.Length
            Created = (Format-Time $ct); Modified = (Format-Time $wt); InWindow = $inWin; Origin = $Origin
            SHA256 = $sha; Signature = $(if ($sig) { $sig.Status } else { '' }); Signer = $(if ($sig) { $sig.Signer } else { '' })
            ZoneIdentifier = $zone; Flags = ((@($ind) + @($(if ($allowedBin) { 'run by allow-listed scheduled task' }))) | Where-Object { $_ }) -join '; '
        })
    if ($ind.Count -gt 0) {
        $ft = $ct; if (-not (Test-InWindow $ct)) { $ft = $wt }
        if ($hashHit -or $nameHits.Count -or $watchHits.Count) {
            # IOC match: always its own finding
            $d = "Path=$full; Size=$($File.Length); Created=$(Format-Time $ct); Modified=$(Format-Time $wt); SHA256=$sha"
            if ($sig) { $d += "; Signature=$($sig.Status) $($sig.Signer)" }
            if ($zone) { $d += "; $zone" }
            Add-Finding -Score $fs -Class $fc -Reasons ($ind -join '; ') -Category 'FileSystem' -Check "File ($Origin)" -Indicator ($ind -join '; ') -Detail $d -Time $ft -Source 'FileSystem' -Mitre 'T1105 / T1074' -Key "file|$full"
        } else {
            # Heuristic only: aggregate per folder + reason (Hits = number of files; full list in FileInventory.csv Flags column)
            $dir = $File.DirectoryName
            $d = "Folder=$dir; Example=$name; SHA256=$sha"
            if ($sig) { $d += "; Signature=$($sig.Status) $($sig.Signer)" }
            if ($zone) { $d += "; $zone" }
            Add-Finding -Score $fs -Category 'FileSystem' -Check "Files in window ($Origin)" -Indicator ($ind -join '; ') -Detail "$d (all files: FileInventory.csv)" -Time $ft -Source 'FileSystem' -Mitre 'T1105 / T1074' -Key ("fileagg|$dir|" + ($ind -join ';'))
        }
    }
}

function Invoke-DirectoryWalk {
    param([string]$Root, [int]$MaxDepth, [string]$Origin)
    $stack = New-Object System.Collections.Stack
    $stack.Push(@($Root, 0))
    $walkFiles = 0
    while ($stack.Count -gt 0) {
        if ($script:FsSw -and $script:FsSw.Elapsed.TotalSeconds -gt $script:FsBudgetSec) {
            if (-not $script:FsBudgetHit) {
                $script:FsBudgetHit = $true
                $script:CoverageWarnings.Add("File-system time budget ($($script:FsBudgetSec)s) reached while walking $Root - remaining locations not fully scanned (raise Options.FileSystemBudgetSeconds or rerun with targeted paths)")
                Write-Log "File-system budget reached at $Root" 'WARN'
            }
            return
        }
        if ($walkFiles -gt $script:MaxFilesPerWalk -and $Origin -ne 'NameOnly') {
            $script:CoverageWarnings.Add("Stopped walking $Root after $($script:MaxFilesPerWalk) files (Options.MaxFilesPerWalk) - folder only partially scanned")
            Write-Log "MaxFilesPerWalk reached at $Root" 'WARN'
            return
        }
        $item = $stack.Pop()
        $dir = [string]$item[0]; $depth = [int]$item[1]
        if (-not $script:VisitedDirs.Add($dir)) { continue }
        if ($Origin -ne 'NameOnly' -and (Test-Excluded $dir)) { continue }
        if ($Origin -eq 'NameOnly' -and $dir -match '\\Windows\\(WinSxS|servicing|SoftwareDistribution|assembly|Installer)$') { continue }
        $entries = $null
        try { $entries = (New-Object System.IO.DirectoryInfo($dir)).GetFileSystemInfos() } catch { $script:Stats['DirErrors'] += 1; continue }
        foreach ($en in $entries) {
            if (($en.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
            if ($en -is [System.IO.DirectoryInfo]) {
                if ($Origin -ne 'NameOnly') {
                    $c = $en.CreationTime
                    if ($c -ge $script:WinStart -and $c -le $script:WinEnd) { Register-NewFolder -Dir $en -Origin $Origin }
                }
                if ($depth -lt $MaxDepth) { $stack.Push(@($en.FullName, ($depth + 1))) }
            } else {
                $walkFiles++
                Invoke-FileEvaluation -File $en -Origin $Origin
            }
        }
    }
}

function Resolve-ScanPath {
    # Expands env vars + wildcards; a trailing \* means "walk the base folder(s)"
    param([string]$Pattern)
    $p = [Environment]::ExpandEnvironmentVariables($Pattern).Trim()
    if ($p.EndsWith('\*')) { $p = $p.Substring(0, $p.Length - 2) }
    $p = $p.TrimEnd('\')
    if ($p -match '^[A-Za-z]:$') { $p += '\' }
    $items = @()
    try {
        if ($p -match '[\*\?]') { $items = @(Get-Item -Path $p -Force -ErrorAction SilentlyContinue) }
        elseif (Test-Path -LiteralPath $p) { $items = @(Get-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue) }
    } catch { }
    $out = @()
    foreach ($i in $items) {
        if ($null -eq $i) { continue }
        $chk = $i.FullName; if ($i -is [System.IO.FileInfo]) { $chk = $i.DirectoryName }
        if (Test-UnderReparsePoint $chk) { continue }
        $out += $i
    }
    return $out
}

function Invoke-FileSystemChecks {
    $script:VisitedDirs = New-StringSet @()
    if ($script:ScriptDir) { [void]$script:VisitedDirs.Add($script:ScriptDir) }   # never scan the scanner's own folder / results
    if ($script:OutRoot) { [void]$script:VisitedDirs.Add($script:OutRoot) }
    $script:SeenFiles = New-StringSet @()
    $script:FsSw = [System.Diagnostics.Stopwatch]::StartNew()
    $deferredRoots = @()

    # 1. Known tool full paths
    foreach ($tp in $script:ToolFullPaths) {
        foreach ($i in @(Resolve-ScanPath $tp)) {
            if ($i -is [System.IO.FileInfo]) { Invoke-FileEvaluation -File $i -Origin 'ToolPath' }
            else { Add-Finding -Score 90 -Class 'IOC' -Category 'FileSystem' -Check 'Known attacker folder present' -Indicator "ToolPath: $tp" -Detail "Path=$($i.FullName); Created=$(Format-Time $i.CreationTime)" -Time $i.CreationTime -Source 'FileSystem' -Mitre 'T1105' }
        }
    }

    # 2. Attacker staging paths
    foreach ($e in $script:ToolPathEntries) {
        $res = @(Resolve-ScanPath $e.Path)
        Write-Log "ToolPath '$($e.Path)' -> $($res.Count) location(s)"
        $script:CurToolSev = $e.Severity
        foreach ($i in $res) {
            if ($i -is [System.IO.FileInfo]) { Invoke-FileEvaluation -File $i -Origin 'ToolPath'; continue }
            if (Test-InWindow $i.CreationTime) { Register-NewFolder -Dir $i -Origin 'ToolPath' }
            Invoke-DirectoryWalk -Root $i.FullName -MaxDepth $e.MaxDepth -Origin 'ToolPath'
        }
    }

    $script:CurToolSev = $null
    # 3. Drive roots: new top-level folders and files
    $thumb = ''; if ($script:ScriptDir) { $thumb = (Split-Path $script:ScriptDir -Qualifier) }
    $drives = @()
    try { $drives = @([System.IO.DriveInfo]::GetDrives() | Where-Object { $_.DriveType -eq [System.IO.DriveType]::Fixed -and $_.IsReady }) } catch { }
    if (-not $script:ScanAllFixedDrives) { $drives = @($drives | Where-Object { $_.Name -like "$($env:SystemDrive)*" }) }
    $noise = New-StringSet @('$Recycle.Bin', '$WINDOWS.~BT', '$Windows.~WS', '$SysReset', '$GetCurrent', '$WinREAgent', 'Config.Msi', 'Recovery', 'System Volume Information', 'Windows.old', 'OneDriveTemp', 'MSOCache')
    foreach ($dr in $drives) {
        if ($thumb -and $dr.Name -like "$thumb*") { continue }
        $rootDi = $dr.RootDirectory
        $entries = @(); try { $entries = $rootDi.GetFileSystemInfos() } catch { continue }
        foreach ($en in $entries) {
            if (($en.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
            if ($en -is [System.IO.DirectoryInfo]) {
                if (-not (Test-InWindow $en.CreationTime)) { continue }
                $script:NewFolders.Add([pscustomobject]@{ Path = $en.FullName; Created = (Format-Time $en.CreationTime); Modified = (Format-Time $en.LastWriteTime); Origin = 'RootFolder'; TopLevelNew = $true })
                Add-Finding -Score $(if ($noise.Contains($en.Name)) { 5 } else { 25 }) -Category 'FileSystem' -Check 'New folder in drive root' -Indicator 'Top-level folder created during window' -Detail "Path=$($en.FullName); Created=$(Format-Time $en.CreationTime)" -Time $en.CreationTime -Source 'FileSystem' -Mitre 'T1074.001'
                if ($en.Name -ne 'System Volume Information') { $deferredRoots += $en.FullName }   # walked after the always-scanned paths
            } else {
                Invoke-FileEvaluation -File $en -Origin 'RootFolder'
            }
        }
    }

    # 4. Always-scanned locations + additional
    $sd = $env:SystemDrive
    $defaults = @("$sd\Users\*\Downloads", "$sd\Users\*\Desktop", "$sd\Users\Public", "$sd\ProgramData")
    $entriesToScan = @()
    foreach ($d in $defaults) { $entriesToScan += [pscustomobject]@{ Path = $d; MaxDepth = $script:MaxDepth } }
    foreach ($e in $script:ExtraScanEntries) { $entriesToScan += $e }
    foreach ($e in $entriesToScan) {
        $res = @(Resolve-ScanPath $e.Path)
        Write-Log "Scan path '$($e.Path)' -> $($res.Count) location(s)"
        foreach ($i in $res) {
            if ($i -is [System.IO.FileInfo]) { Invoke-FileEvaluation -File $i -Origin 'Default' } else { Invoke-DirectoryWalk -Root $i.FullName -MaxDepth $e.MaxDepth -Origin 'Default' }
        }
    }

    # 4b. New root folders last - on file servers these can be large data folders
    foreach ($r in $deferredRoots) { Invoke-DirectoryWalk -Root $r -MaxDepth $script:MaxDepth -Origin 'RootFolder' }

    # 5. Optional full-drive tool-name sweep
    if ($script:FullDriveNameSearch -and ($script:ToolLeafRx.Count -or $script:ToolFullRx.Count -or $script:WatchLeafRx.Count)) {
        foreach ($dr in $drives) {
            if ($thumb -and $dr.Name -like "$thumb*") { continue }
            Write-Log "Full-drive tool-name sweep of $($dr.Name) (this can take a while)"
            Invoke-DirectoryWalk -Root $dr.Name -MaxDepth 40 -Origin 'NameOnly'
        }
    }

    $script:FsSw.Stop()
    Write-Log ("FileSystem phase {5:N0}s. Files evaluated={0}; in window={1}; hashed={2}; hash errors={3}; unreadable dirs={4}" -f $script:Stats['FilesEnumerated'], $script:Stats['FilesInWindow'], $script:Stats['FilesHashed'], $script:Stats['HashErrors'], $script:Stats['DirErrors'], $script:FsSw.Elapsed.TotalSeconds)
    if ($script:Stats['FilesEnumerated'] -gt 2000 -and ($script:Stats['FilesInWindow'] / [double]$script:Stats['FilesEnumerated']) -gt 0.5) {
        $script:CoverageWarnings.Add('Over 50% of evaluated files have timestamps inside the window - a file-level restore may have reset timestamps; window-based file results are unreliable (hash/name matches still valid)')
    }
}
#endregion

#region ---------------------------------------------------------------- Check: persistence & security config
function Test-AutorunEntry {
    param([string]$Location, [string]$Name, [string]$Value, [string]$User)
    $script:Autoruns.Add([pscustomobject]@{ Type = 'Registry'; Location = $Location; Name = $Name; Command = $Value; User = $User; Author = ''; Created = ''; Modified = ''; InWindow = '' })
    $base = 'Info'; $extra = @()
    if ($script:RiskyLocationRx.IsMatch($Value)) { $base = 'Medium'; $extra += 'Autorun points to user-writable/staging location' }
    if ($script:ServiceAbuseRx.IsMatch($Value) -and $Value -match 'powershell|mshta|rundll32|regsvr32|wscript|cscript') { $base = 'Medium'; $extra += 'Autorun uses script host/LOLBin' }
    Add-TextFinding -Text "$Name $Value" -Category 'Persistence' -Check 'Registry autorun' -Detail "Location=$Location; Name=$Name; Value=$Value; User=$User" -Source 'Registry' -Mitre 'T1547.001' -BaseSeverity $base -ExtraIndicators $extra -Key "run|$Location|$Name"
    Test-BinaryHash -CommandLine $Value -Category 'Persistence' -Check 'Autorun binary' -Context "Location=$Location; Name=$Name"
}

function Invoke-PersistenceChecks {
    # ---- Services
    foreach ($s in @(Get-CimSafe -ClassName Win32_Service)) {
        $name = [string]$s.Name; $path = [string]$s.PathName; $acct = [string]$s.StartName
        $script:Autoruns.Add([pscustomobject]@{ Type = 'Service'; Location = 'Services'; Name = $name; Command = $path; User = $acct; Author = ''; Created = ''; Modified = ''; InWindow = '' })
        $extra = @(); $base = 'Info'
        $bad = Test-WildcardList $name $script:BadServiceNames
        if (-not $bad) { $bad = Test-WildcardList ([string]$s.DisplayName) $script:BadServiceNames }
        $bs = 0; $bc = 'Heuristic'; $rs = @()
        if ($bad) { $extra += "Known bad service name ($bad)"; $bs = 90; $bc = 'IOC'; $rs += 'known bad service name' }
        if ($script:RiskyLocationRx.IsMatch($path) -or $script:ServiceAbuseRx.IsMatch($path)) { $extra += 'Service binary in staging path or uses cmd/powershell/admin share'; $bs = [math]::Max($bs, 30); $rs += 'staging path / shell in image path (30)' }
        if ($acct -and (Test-UserMatch $acct)) {
            $prof = Get-AccountProfile $acct ''
            if ($prof -and ($prof.ServiceAccount -or $prof.TaskAccount)) { $rs += 'runs as compromised account (expected per profile)' }
            else { $extra += 'Service runs as compromised account'; $bs += 30; $rs += '+30 runs as compromised account' }
        }
        Add-TextFinding -Text "$name $($s.DisplayName) $path" -Category 'Persistence' -Check 'Service' -Detail "Name=$name; Display=$($s.DisplayName); Path=$path; StartMode=$($s.StartMode); State=$($s.State); Account=$acct" -Source 'Win32_Service' -Mitre 'T1543.003' -BaseScore $bs -BaseClass $bc -Reasons ($rs -join '; ') -ExtraIndicators $extra -Key "svc|$name"
        Test-BinaryHash -CommandLine $path -Category 'Persistence' -Check 'Service binary' -Context "Service=$name"
    }

    # ---- Kernel drivers (BYOVD: e.g. vulnerable driver dropped next to an EDR killer)
    foreach ($dv in @(Get-CimSafe -ClassName Win32_SystemDriver)) {
        $path = [string]$dv.PathName
        $extra = @(); $base = 'Info'
        if ($path -and $path -notmatch '\\Windows\\System32\\(drivers|DriverStore)\\' -and $path -notmatch '\\Program Files') { $extra += 'Driver outside System32\drivers / DriverStore'; $base = 'Low' }
        if ($script:RiskyLocationRx.IsMatch($path)) { $extra += 'Driver in user-writable/staging path'; $base = 'High' }
        Add-TextFinding -Text "$($dv.Name) $path" -Category 'Persistence' -Check 'Kernel driver' -Detail "Name=$($dv.Name); Path=$path; State=$($dv.State); StartMode=$($dv.StartMode)" -Source 'Win32_SystemDriver' -Mitre 'T1543.003 / T1068' -BaseSeverity $base -ExtraIndicators $extra -Key "drv|$($dv.Name)"
        Test-BinaryHash -CommandLine $path -Category 'Persistence' -Check 'Kernel driver binary' -Context "Driver=$($dv.Name)"
    }

    # ---- Registry Run keys (machine + every available user hive)
    $mk = @('SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
        'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run', 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
        'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce')
    foreach ($k in $mk) { foreach ($kv in (Get-RegValueMap $script:HKLM $k).GetEnumerator()) { Test-AutorunEntry -Location "HKLM\$k" -Name $kv.Key -Value (Format-RegData $kv.Value) -User 'MACHINE' } }
    $uk = @('Software\Microsoft\Windows\CurrentVersion\Run', 'Software\Microsoft\Windows\CurrentVersion\RunOnce', 'Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run')
    foreach ($h in $script:UserHives) {
        foreach ($k in $uk) { foreach ($kv in (Get-RegValueMap $h.Root "$($h.Prefix)$k").GetEnumerator()) { Test-AutorunEntry -Location "HKU\$($h.Sid)\$k" -Name $kv.Key -Value (Format-RegData $kv.Value) -User $h.User } }
        $ush = Get-RegValue $h.Root "$($h.Prefix)Software\Microsoft\Windows NT\CurrentVersion\Winlogon" 'Shell'
        if ($ush) { Add-Finding -Severity 'Medium' -Category 'Persistence' -Check 'Per-user Winlogon Shell override' -Indicator 'HKCU Winlogon\Shell set' -Detail "User=$($h.User); Shell=$ush" -Source 'Registry' -Mitre 'T1547.004' }
        # UAC-bypass hijacks (fodhelper/computerdefaults via ms-settings, eventvwr via mscfile)
        foreach ($cls in 'ms-settings', 'mscfile', 'exefile', 'Folder') {
            $cmdv = Get-RegValue $h.Root "$($h.Prefix)Software\Classes\$cls\shell\open\command" ''
            $de = Get-RegValue $h.Root "$($h.Prefix)Software\Classes\$cls\shell\open\command" 'DelegateExecute'
            if ($cmdv -or ($null -ne $de -and $cls -ne 'Folder')) {
                Add-Finding -Score 85 -Class 'IOC' -Category 'PrivilegeEscalation' -Check "UAC bypass hijack key present (HKCU\Software\Classes\$cls)" -Indicator 'Per-user shell\open\command override (fodhelper/eventvwr technique)' -Detail "User=$($h.User); Command=$cmdv" -Source 'Registry' -Mitre 'T1548.002' -Key "uac|$($h.Sid)|$cls"
            }
        }
        # Run-dialog history (ClickFix lures make the victim paste a command into Win+R)
        foreach ($kv in (Get-RegValueMap $h.Root "$($h.Prefix)Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU").GetEnumerator()) {
            if ($kv.Key -eq 'MRUList') { continue }
            $v = [string]$kv.Value
            $script:ExecArtifacts.Add([pscustomobject]@{ Source = 'RunMRU'; Executable = $v; User = $h.User; FirstRunApprox = ''; LastRun = ''; InWindow = ''; Flags = '' })
            $base = 'Info'; $extra = @()
            if ($v -match 'curl|powershell|pwsh|mshta|cmd(\.exe)?\s*/c|bitsadmin|certutil|rundll32|regsvr32|wscript|https?://') { $base = 'Medium'; $extra += 'Run-dialog command with downloader/LOLBin (ClickFix pattern)' }
            Add-TextFinding -Text $v -Category 'InitialAccess' -Check 'Run dialog history (RunMRU)' -Detail "User=$($h.User); Command=$v" -Source 'RunMRU' -Mitre 'T1204.004' -BaseSeverity $base -ExtraIndicators $extra -Key "runmru|$($h.Sid)|$v"
        }
        $userComp = $script:CompSids.Contains($h.Sid) -or (Test-UserMatch $h.User) -or (Test-LeafUserMatch (Split-Path $h.Path -Leaf))
        if ($userComp) { Add-Finding -Score 5 -Class 'Context' -Category 'Profiles' -Check 'Compromised user registry hive present' -Indicator 'CompromisedUser' -Detail "User=$($h.User); SID=$($h.Sid); Profile=$($h.Path)" -Source 'Registry' }
    }

    # ---- Winlogon
    $wl = Get-RegValueMap $script:HKLM 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    $ui = [string]$wl['Userinit']; $sh = [string]$wl['Shell']
    if ($ui -and $ui -notmatch '^\s*(C:\\Windows\\system32\\|%SystemRoot%\\system32\\)?userinit\.exe,?\s*$') { Add-Finding -Severity 'Medium' -Category 'Persistence' -Check 'Winlogon Userinit modified' -Indicator 'Non-default Userinit' -Detail "Userinit=$ui" -Source 'Registry' -Mitre 'T1547.004' }
    if ($sh -and $sh -notmatch '^\s*explorer\.exe\s*$') { Add-Finding -Severity 'Medium' -Category 'Persistence' -Check 'Winlogon Shell modified' -Indicator 'Non-default Shell' -Detail "Shell=$sh" -Source 'Registry' -Mitre 'T1547.004' }

    # ---- IFEO debuggers / SilentProcessExit (accessibility backdoors)
    $ifeo = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
    $access = New-StringSet @('sethc.exe', 'utilman.exe', 'osk.exe', 'magnify.exe', 'narrator.exe', 'displayswitch.exe', 'atbroker.exe')
    foreach ($sk in (Get-RegSubKeys $script:HKLM $ifeo)) {
        $dbg = Get-RegValue $script:HKLM "$ifeo\$sk" 'Debugger'
        if ($dbg) {
            $sev = $(if ($access.Contains($sk)) { 'High' } else { 'Medium' })
            Add-Finding -Score $(if ($sev -eq 'High') { 90 } else { 25 }) -Class $(if ($sev -eq 'High') { 'IOC' } else { 'Heuristic' }) -Category 'Persistence' -Check 'IFEO Debugger set' -Indicator $(if ($sev -eq 'High') { 'Accessibility binary hijack (sticky keys backdoor)' } else { 'Image hijack - verify' }) -Detail "Image=$sk; Debugger=$dbg" -Source 'Registry' -Mitre 'T1546.012 / T1546.008'
        }
    }
    foreach ($sk in (Get-RegSubKeys $script:HKLM 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit')) {
        $mp = Get-RegValue $script:HKLM "SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\$sk" 'MonitorProcess'
        if ($mp) { Add-Finding -Severity 'Medium' -Category 'Persistence' -Check 'SilentProcessExit MonitorProcess' -Indicator 'Process-exit hijack' -Detail "Image=$sk; MonitorProcess=$mp" -Source 'Registry' -Mitre 'T1546.012' }
    }

    # ---- Accessibility binaries replaced by cmd/powershell/explorer copies
    $sys32 = Join-Path $env:SystemRoot 'System32'
    $shellHashes = @{}
    foreach ($b in 'cmd.exe', 'explorer.exe', 'taskmgr.exe', 'WindowsPowerShell\v1.0\powershell.exe') {
        $bp = Join-Path $sys32 $b; if (-not (Test-Path -LiteralPath $bp)) { $bp = Join-Path $env:SystemRoot $b }
        if (Test-Path -LiteralPath $bp) { $hh = Get-Sha256 $bp; if ($hh.Length -eq 64) { $shellHashes[$hh] = $b } }
    }
    foreach ($a in $access) {
        $ap = Join-Path $sys32 $a
        if (-not (Test-Path -LiteralPath $ap)) { continue }
        $hh = Get-Sha256 $ap
        if ($hh -and $shellHashes.ContainsKey($hh)) { Add-Finding -Score 90 -Class 'IOC' -Category 'Persistence' -Check 'Accessibility binary replaced' -Indicator "$a is a copy of $($shellHashes[$hh])" -Detail "Path=$ap; SHA256=$hh" -Source 'FileSystem' -Mitre 'T1546.008' }
    }

    # ---- AppInit / BootExecute / LSA packages
    foreach ($wk in 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows', 'SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows') {
        $ad = [string](Get-RegValue $script:HKLM $wk 'AppInit_DLLs'); $la = Get-RegValue $script:HKLM $wk 'LoadAppInit_DLLs'
        if ($ad.Trim() -and $la -eq 1) { Add-Finding -Severity 'Medium' -Category 'Persistence' -Check 'AppInit_DLLs enabled' -Indicator 'AppInit DLL injection configured' -Detail "Key=HKLM\$wk; AppInit_DLLs=$ad" -Source 'Registry' -Mitre 'T1546.010' }
    }
    $be = Format-RegData (Get-RegValue $script:HKLM 'SYSTEM\CurrentControlSet\Control\Session Manager' 'BootExecute')
    if ($be -and $be -notmatch '^\s*autocheck autochk \*\s*$') { Add-Finding -Severity 'Medium' -Category 'Persistence' -Check 'BootExecute modified' -Indicator 'Non-default BootExecute' -Detail "BootExecute=$be" -Source 'Registry' -Mitre 'T1547.001' }
    $lsa = 'SYSTEM\CurrentControlSet\Control\Lsa'
    $known = New-StringSet @('msv1_0', 'kerberos', 'schannel', 'wdigest', 'tspkg', 'pku2u', 'cloudap', 'livessp', 'negoexts', 'scecli', 'rassfm', '""', '')
    foreach ($vn in 'Authentication Packages', 'Notification Packages', 'Security Packages') {
        $vals = @(Get-RegValue $script:HKLM $lsa $vn)
        foreach ($pk in $vals) { if ($pk -and -not $known.Contains([string]$pk)) { Add-Finding -Severity 'Medium' -Category 'Persistence' -Check "Non-default LSA $vn" -Indicator 'Possible password filter / SSP credential theft - verify vendor' -Detail "$vn contains: $pk" -Source 'Registry' -Mitre 'T1547.005 / T1556.002' } }
    }

    # ---- Credential / remote-access hardening tampering
    if ((Get-RegValue $script:HKLM 'SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential') -eq 1) { Add-Finding -Severity 'High' -Category 'CredentialAccess' -Check 'WDigest UseLogonCredential=1' -Indicator 'Cleartext credential caching enabled' -Detail 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' -Source 'Registry' -Mitre 'T1112 / T1003.001' }
    if ((Get-RegValue $script:HKLM $lsa 'DisableRestrictedAdmin') -eq 0) { Add-Finding -Severity 'Medium' -Category 'LateralMovement' -Check 'RDP Restricted Admin enabled' -Indicator 'DisableRestrictedAdmin=0 (allows pass-the-hash over RDP)' -Detail "HKLM\$lsa" -Source 'Registry' -Mitre 'T1550.002' }
    if ((Get-RegValue $script:HKLM 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'LocalAccountTokenFilterPolicy') -eq 1) { Add-Finding -Severity 'Medium' -Category 'LateralMovement' -Check 'LocalAccountTokenFilterPolicy=1' -Indicator 'Remote admin with local accounts enabled' -Detail '' -Source 'Registry' -Mitre 'T1021.002' }
    if ((Get-RegValue $script:HKLM 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA') -eq 0) { Add-Finding -Severity 'Medium' -Category 'DefenseEvasion' -Check 'UAC disabled (EnableLUA=0)' -Indicator 'UAC off' -Detail '' -Source 'Registry' -Mitre 'T1548.002' }
    $ts = 'SYSTEM\CurrentControlSet\Control\Terminal Server'
    $deny = Get-RegValue $script:HKLM $ts 'fDenyTSConnections'
    $port = Get-RegValue $script:HKLM "$ts\WinStations\RDP-Tcp" 'PortNumber'
    $nla = Get-RegValue $script:HKLM "$ts\WinStations\RDP-Tcp" 'UserAuthentication'
    $script:Telemetry.Add([pscustomobject]@{ Item = 'RDP'; Value = $(if ($deny -eq 0) { "Enabled (port $port, NLA=$nla)" } else { 'Disabled' }); Impact = 'Context for RDP findings' })
    if ($port -and $port -ne 3389) { Add-Finding -Severity 'Medium' -Category 'LateralMovement' -Check 'RDP listening on non-standard port' -Indicator "PortNumber=$port" -Detail '' -Source 'Registry' -Mitre 'T1021.001' }
    if ($deny -eq 0 -and $nla -eq 0) { Add-Finding -Severity 'Low' -Category 'LateralMovement' -Check 'RDP enabled without NLA' -Indicator 'UserAuthentication=0' -Detail '' -Source 'Registry' }

    # ---- WMI permanent subscriptions
    foreach ($cls in 'CommandLineEventConsumer', 'ActiveScriptEventConsumer') {
        foreach ($c in @(Get-CimSafe -ClassName $cls -Namespace 'root\subscription')) {
            $txt = "$($c.Name) $($c.CommandLineTemplate) $($c.ExecutablePath) $($c.ScriptFileName) $(Limit-Text ([string]$c.ScriptText) 500)"
            $base = $(if ($c.Name -eq 'BVTConsumer') { 'Low' } else { 'Medium' })
            Add-TextFinding -Text $txt -Category 'Persistence' -Check "WMI $cls" -Detail (Limit-Text $txt 800) -Source 'root\subscription' -Mitre 'T1546.003' -BaseSeverity $base -ExtraIndicators @('WMI permanent event consumer present') -Key "wmicons|$cls|$($c.Name)"
        }
    }

    # ---- Local accounts and privileged groups (not on DCs)
    if (-not $script:IsDC) {
        try {
            $comp = [ADSI]"WinNT://$env:COMPUTERNAME,computer"
            foreach ($child in $comp.psbase.Children) {
                if ($child.psbase.SchemaClassName -ne 'User') { continue }
                $un = [string]$child.psbase.Name
                $pwAge = 0; try { $pwAge = [int64]$child.psbase.Properties['PasswordAge'].Value } catch { }
                $pwSet = (Get-Date).AddSeconds(-$pwAge)
                $flags = 0; try { $flags = [int]$child.psbase.Properties['UserFlags'].Value } catch { }
                $disabled = (($flags -band 2) -ne 0)
                $d = "Account=$un; PasswordSet~$(Format-Time $pwSet); Disabled=$disabled"
                if (Test-UserMatch $un) { Add-Finding -Score 40 -Class 'Account' -Category 'Accounts' -Check 'Local account matches compromised user' -Indicator 'CompromisedUser' -Detail $d -Source 'Local SAM' -Mitre 'T1136.001' }
                elseif (Test-InWindow $pwSet) { Add-Finding -Severity 'Medium' -Category 'Accounts' -Check 'Local account created or password set during window' -Indicator 'Password last set inside window' -Detail $d -Time $pwSet -Source 'Local SAM' -Mitre 'T1136.001 / T1098' }
            }
        } catch { Add-ScanError 'Persistence' "Local accounts: $($_.Exception.Message)" }
        # Group membership lookups can hang resolving domain members on isolated hosts -> time-boxed runspace
        $shared = [hashtable]::Synchronized(@{})
        $sb = {
            param($computer, $out)
            foreach ($gsid in 'S-1-5-32-544', 'S-1-5-32-555', 'S-1-5-32-580') {
                try {
                    $gname = ((New-Object System.Security.Principal.SecurityIdentifier($gsid)).Translate([System.Security.Principal.NTAccount]).Value -split '\\')[-1]
                    $grp = [ADSI]"WinNT://$computer/$gname,group"
                    $members = @()
                    foreach ($m in @($grp.psbase.Invoke('Members'))) { $members += [string]$m.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $m, $null) }
                    $out[$gname] = @($members | ForEach-Object { $_ -replace '^WinNT://', '' -replace '/', '\' })
                } catch { }
            }
        }
        $argv = New-Object object[] 2; $argv[0] = $env:COMPUTERNAME; $argv[1] = $shared
        if (-not (Invoke-WithTimeout -Script $sb -ArgumentList $argv -Seconds 20)) { Write-Log 'Local group membership lookup timed out (domain members unresolvable?) - partial results' 'WARN' }
        foreach ($gname in @($shared.Keys)) {
            $clean = @($shared[$gname])
            Add-Finding -Severity 'Info' -Category 'Accounts' -Check "Members of $gname" -Indicator "$($clean.Count) member(s)" -Detail ($clean -join '; ') -Source 'Local group'
            foreach ($mm in $clean) { if (Test-UserMatch $mm) { Add-Finding -Score 5 -Class 'Context' -Category 'Accounts' -Check "Compromised user is member of $gname" -Indicator 'CompromisedUser' -Detail "Member=$mm" -Source 'Local group' -Mitre 'T1098' } }
        }
    }
}
#endregion

#region ---------------------------------------------------------------- Check: execution artifacts
function Invoke-ExecutionArtifactChecks {
    # ---- Prefetch
    $pfDir = Join-Path $env:SystemRoot 'Prefetch'
    foreach ($pf in @(Get-ChildItem -LiteralPath $pfDir -Filter '*.pf' -Force -File -ErrorAction SilentlyContinue)) {
        $exe = $pf.Name -replace '-[0-9A-Fa-f]{8}\.pf$', ''
        $inWin = (Test-InWindow $pf.CreationTime) -or (Test-InWindow $pf.LastWriteTime)
        $hits = @(); $sev = 'Info'
        $psc = 0; $pcl = 'Heuristic'
        foreach ($r in $script:ToolLeafRx) { if ($r.Rx.IsMatch($exe)) { $hits += "ToolName: $($r.Pattern)"; $psc = 80; $pcl = 'IOC' } }
        if (-not (Test-WildcardList $exe $script:AllowedTools)) { foreach ($r in $script:WatchLeafRx) { if ($r.Rx.IsMatch($exe)) { $hits += "Watchlist: $($r.Pattern)"; $psc = [math]::Max($psc, $(if ($inWin) { 20 } else { 8 })) } } }
        if ($inWin -or $hits.Count) {
            $script:ExecArtifacts.Add([pscustomobject]@{ Source = 'Prefetch'; Executable = $exe; User = ''; FirstRunApprox = (Format-Time $pf.CreationTime); LastRun = (Format-Time $pf.LastWriteTime); InWindow = $inWin; Flags = ($hits -join '; ') })
        }
        if ($hits.Count) {
            Add-Finding -Score $psc -Class $pcl -Category 'Execution' -Check 'Prefetch shows tool executed' -Indicator ($hits -join '; ') -Detail "Prefetch=$($pf.Name); FirstRun~$(Format-Time $pf.CreationTime); LastRun~$(Format-Time $pf.LastWriteTime); InWindow=$inWin" -Time $pf.LastWriteTime -Source 'Prefetch' -Mitre 'T1204'
        }
    }

    # ---- BAM (Win10 1709+/Server 2019+): last execution time per user
    foreach ($bamRoot in 'SYSTEM\CurrentControlSet\Services\bam\State\UserSettings', 'SYSTEM\CurrentControlSet\Services\bam\UserSettings') {
        foreach ($sid in (Get-RegSubKeys $script:HKLM $bamRoot)) {
            $user = Resolve-SidName $sid
            $userComp = Test-SidOrNameMatch $sid
            $k = Open-RegKey $script:HKLM "$bamRoot\$sid"
            if ($null -eq $k) { continue }
            try {
                foreach ($vn in $k.GetValueNames()) {
                    if ($vn -in 'Version', 'SequenceNumber') { continue }
                    $data = $k.GetValue($vn)
                    if (-not ($data -is [byte[]]) -or $data.Length -lt 8) { continue }
                    $t = $null; try { $t = [DateTime]::FromFileTime([BitConverter]::ToInt64($data, 0)) } catch { continue }
                    $path = $vn -replace '^\\Device\\HarddiskVolume\d+', $env:SystemDrive
                    $inWin = Test-InWindow $t
                    $leaf = Split-Path $path -Leaf
                    if (Test-ScannerArtifact $path) { continue }
                    $extra = @(); $bs = 0; $bc = 'Heuristic'; $rs = @()
                    foreach ($r in $script:ToolLeafRx) { if ($r.Rx.IsMatch($leaf)) { $extra += "ToolName: $($r.Pattern)"; $bs = 80; $bc = 'IOC' } }
                    if (-not (Test-WildcardList $leaf $script:AllowedTools)) { foreach ($r in $script:WatchLeafRx) { if ($r.Rx.IsMatch($leaf)) { $extra += "Watchlist: $($r.Pattern)"; $bs = [math]::Max($bs, 20) } } }
                    if ($inWin -and -not $script:AllowedTaskBinaries.Contains($path)) {
                        if ($script:RiskyPathRx.IsMatch($path)) { $extra += 'Executed from staging path in window'; $bs = [math]::Max($bs, 25); $rs += 'staging path (25)' }
                        if ($userComp) {
                            $extra += 'Executed by compromised user in window'; $bs += 10; $rs += '+10 compromised account'
                            if (Test-AfterHours $t) { $bs += 15; $rs += '+15 after hours' }
                            if ($bc -ne 'IOC') { $bc = 'Account' }
                        }
                    }
                    $base = $(if ($bs -gt 0) { 'Low' } else { 'Info' })
                    if ($inWin -or $extra.Count) {
                        $script:ExecArtifacts.Add([pscustomobject]@{ Source = 'BAM'; Executable = $path; User = $user; FirstRunApprox = ''; LastRun = (Format-Time $t); InWindow = $inWin; Flags = ($extra -join '; ') })
                    }
                    if ($inWin -or $base -ne 'Info') {
                        Add-TextFinding -Text $path -Category 'Execution' -Check 'BAM execution record' -Detail "User=$user; SID=$sid; Path=$path; LastRun=$(Format-Time $t)" -Time $t -Source 'BAM' -Mitre 'T1204' -BaseScore $bs -BaseClass $bc -Reasons ($rs -join '; ') -ExtraIndicators $extra -Key "bam|$sid|$vn"
                    }
                }
            } finally { $k.Close() }
        }
    }
}
#endregion

#region ---------------------------------------------------------------- Check: network
function Invoke-NetworkChecks {
    $procNames = @{}
    foreach ($pr in @(Get-Process -ErrorAction SilentlyContinue)) { $procNames[[int]$pr.Id] = $pr.ProcessName }
    $conns = @()
    if (Get-Command Get-NetTCPConnection -ErrorAction SilentlyContinue) {
        try { $conns = @(Get-NetTCPConnection -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ Local = "$($_.LocalAddress):$($_.LocalPort)"; RemoteIp = [string]$_.RemoteAddress; RemotePort = $_.RemotePort; State = [string]$_.State; ProcId = [int]$_.OwningProcess } }) } catch { }
    }
    if ($conns.Count -eq 0) {
        foreach ($line in @(& netstat.exe -ano 2>$null)) {
            if ($line -match '^\s*TCP\s+(\S+)\s+(\S+)\s+(\S+)\s+(\d+)\s*$') {
                $ep = $Matches[2]; $ri = $ep.Substring(0, $ep.LastIndexOf(':')).Trim('[', ']')
                $conns += [pscustomobject]@{ Local = $Matches[1]; RemoteIp = $ri; RemotePort = $ep.Substring($ep.LastIndexOf(':') + 1); State = $Matches[3]; ProcId = [int]$Matches[4] }
            }
        }
    }
    foreach ($c in $conns) {
        $why = @(); $nsc = 0; $ncl = 'Heuristic'
        if (Test-C2IpMatch $c.RemoteIp) { $why += 'C2-IP'; $nsc = 80; $ncl = 'IOC' }
        if (Test-HostIpMatch $c.RemoteIp) { $why += 'Compromised host'; $nsc = [math]::Max($nsc, 30) }
        if ($why.Count -eq 0) { continue }
        Add-Finding -Score $nsc -Class $ncl -Category 'Network' -Check 'Live TCP connection to IOC address' -Indicator ($why -join ', ') -Detail "Local=$($c.Local); Remote=$($c.RemoteIp):$($c.RemotePort); State=$($c.State); PID=$($c.ProcId) ($($procNames[$c.ProcId]))" -Source 'TCP table' -Mitre 'T1071'
    }

    # DNS cache
    $dnsEntries = @()
    if (Get-Command Get-DnsClientCache -ErrorAction SilentlyContinue) {
        try { $dnsEntries = @(Get-DnsClientCache -ErrorAction Stop | ForEach-Object { [pscustomobject]@{ Name = [string]$_.Entry; Data = [string]$_.Data } }) } catch { }
    } else {
        foreach ($line in @(& ipconfig.exe /displaydns 2>$null)) { if ($line -match 'Record Name[ .]*:\s*(\S+)') { $dnsEntries += [pscustomobject]@{ Name = $Matches[1]; Data = '' } } }
    }
    foreach ($e in $dnsEntries) {
        $dm = Test-DomainMatch $e.Name
        if ($dm -or (Test-C2IpMatch $e.Data)) { Add-Finding -Score 80 -Class 'IOC' -Category 'C2' -Check 'DNS cache contains C2 indicator' -Indicator $(if ($dm) { "C2-Domain: $dm" } else { "C2-IP: $($e.Data)" }) -Detail "Entry=$($e.Name); Data=$($e.Data)" -Source 'DNS cache' -Mitre 'T1071.004' -Key "dnsc|$($e.Name)|$($e.Data)" }
    }

    # hosts file
    $hostsFile = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
    foreach ($line in @(Get-Content -LiteralPath $hostsFile -ErrorAction SilentlyContinue)) {
        $l = ([string]$line).Trim()
        if (-not $l -or $l.StartsWith('#')) { continue }
        Add-TextFinding -Text $l -Category 'Network' -Check 'hosts file entry' -Detail "Entry=$l" -Source 'hosts' -Mitre 'T1565.001' -BaseSeverity 'Low' -ExtraIndicators @('Active hosts file entry') -Key "hosts|$l"
    }

    # Shares
    foreach ($s in @(Get-CimSafe -ClassName Win32_Share -Filter 'Type = 0')) {
        if ($s.Name -in 'NETLOGON', 'SYSVOL', 'print$') { continue }
        Add-TextFinding -Text "$($s.Name) $($s.Path)" -Category 'Network' -Check 'Non-default file share' -Detail "Share=$($s.Name); Path=$($s.Path)" -Source 'Win32_Share' -Mitre 'T1074.002' -BaseSeverity 'Info' -ExtraIndicators @('User-created share (verify)') -Key "share|$($s.Name)"
    }

    # Outbound RDP history (pivot from this host)
    foreach ($h in $script:UserHives) {
        $targets = @()
        foreach ($kv in (Get-RegValueMap $h.Root "$($h.Prefix)Software\Microsoft\Terminal Server Client\Default").GetEnumerator()) { $targets += [string]$kv.Value }
        $targets += @(Get-RegSubKeys $h.Root "$($h.Prefix)Software\Microsoft\Terminal Server Client\Servers")
        $targets = @($targets | Where-Object { $_ } | Select-Object -Unique)
        if ($targets.Count -eq 0) { continue }
        foreach ($tg in $targets) {
            $hn = ($tg -split ':')[0]
            if ((Test-HostNameMatch $hn) -or (Test-HostIpMatch $hn)) {
                Add-Finding -Score 25 -Class 'Account' -Category 'LateralMovement' -Check 'Outbound RDP from this host to compromised host' -Indicator "Target=$tg" -Detail "User=$($h.User)" -Source 'Terminal Server Client MRU' -Mitre 'T1021.001'
            }
        }
        Add-Finding -Severity 'Info' -Category 'LateralMovement' -Check 'Outbound RDP history (MRU)' -Indicator "$($targets.Count) target(s)" -Detail "User=$($h.User); Targets=$($targets -join ', ')" -Source 'Terminal Server Client MRU' -Key "rdpmru|$($h.Sid)"
    }
}
#endregion

#region ---------------------------------------------------------------- Check: processes
function Invoke-ProcessChecks {
    $hashedPaths = New-StringSet @()
    foreach ($p in @(Get-CimSafe -ClassName Win32_Process)) {
        if ([int]$p.ProcessId -eq $PID -or [int]$p.ProcessId -eq $script:ParentPid) { continue }   # skip the scanner itself
        $exe = [string]$p.ExecutablePath; $cmd = [string]$p.CommandLine
        if (Test-ScannerArtifact "$exe $cmd") { continue }
        $extra = @(); $base = 'Info'; $bs = 0; $bc = 'Heuristic'
        foreach ($r in $script:ToolLeafRx) { if ($r.Rx.IsMatch([string]$p.Name)) { $extra += "ToolName: $($r.Pattern)"; $bs = 80; $bc = 'IOC' } }
        if ($exe -and $script:RiskyPathRx.IsMatch($exe) -and -not $script:AllowedTaskBinaries.Contains($exe)) {
            $sig = Get-SignatureInfo $exe
            if ($sig.Status -ne 'Valid') { $extra += "Running unsigned binary from staging path ($($sig.Status))"; $bs = [math]::Max($bs, 30) }
        }
        if ($exe -and $script:BadHashes.Count -and $hashedPaths.Add($exe)) {
            $h = Get-Sha256 $exe
            if ($h.Length -eq 64 -and $script:BadHashes.Contains($h)) { $extra += "Known bad SHA256: $h"; $bs = 100; $bc = 'IOC' }
        }
        $d = "PID=$($p.ProcessId); PPID=$($p.ParentProcessId); Name=$($p.Name); Path=$exe; Started=$(Format-Time (ConvertFrom-CimDate $p.CreationDate)); CommandLine=$(Limit-Text $cmd 500)"
        Add-TextFinding -Text "$($p.Name) $exe $cmd" -Category 'Process' -Check 'Running process' -Detail $d -Source 'Win32_Process' -Mitre 'T1059' -BaseScore $bs -BaseClass $bc -ExtraIndicators $extra -Key "proc|$($p.Name)|$exe"
    }
}
#endregion

#region ---------------------------------------------------------------- Reporting
function ConvertTo-HtmlSafe { param($s) if ($null -eq $s) { return '' }; return [System.Net.WebUtility]::HtmlEncode([string]$s) }

function Export-CsvIfAny {
    param($Data, [string]$Path)
    $arr = ConvertTo-PlainArray $Data
    if ($arr.Count -gt 0) { $arr | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding UTF8 }
}

function Invoke-ReportStep {
    # Each output is produced independently so one failure cannot cost the whole report
    param([string]$Name, [scriptblock]$Body)
    try { & $Body }
    catch {
        $msg = "Report step '$Name' failed at line $($_.InvocationInfo.ScriptLineNumber): $($_.Exception.Message)"
        Write-Log $msg 'ERROR'
        $script:ScanErrors.Add([pscustomobject]@{ Time = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'); Check = "Report:$Name"; Message = $msg })
    }
}

function Write-Reports {
    # Flatten to plain strings/ints first (sorting/serialising mixed DateTime/null values is where PS 5.1 gets fragile)
    $flat = foreach ($f in $script:Findings) {
        [pscustomobject][ordered]@{
            SortKey = (1000 - [int]$f.Score - $(if ($f.Class -eq 'IOC') { 500 } else { 0 })); Severity = [string]$f.Severity; Score = [int]$f.Score; Class = [string]$f.Class
            Category = [string]$f.Category; Check = [string]$f.Check; Reasons = [string]$f.Reasons
            Indicator = [string]$f.Indicator; Detail = [string]$f.Detail; FirstSeen = (Format-Time $f.FirstSeen); LastSeen = (Format-Time $f.LastSeen)
            Hits = [int]$f.Hits; Source = [string]$f.Source; Mitre = [string]$f.Mitre
        }
    }
    $out = @(@($flat) | Where-Object { $_ } | Sort-Object SortKey, Category, FirstSeen | Select-Object Severity, Score, Class, Category, Check, Indicator, Reasons, Detail, FirstSeen, LastSeen, Hits, Source, Mitre)
    $cnt = [ordered]@{}
    foreach ($s in 'High', 'Medium', 'Low', 'Info') { $cnt[$s] = @($script:Findings | Where-Object { $_.Severity -eq $s }).Count }

    $gaps = New-Object System.Collections.Generic.List[string]
    if (-not $script:IsAdmin) { $gaps.Add('Not run as Administrator - Security log and many artifacts were unreadable') }
    foreach ($ln in 'Security', 'System') {
        $s = $script:LogInfo[$ln]
        if ($null -eq $s) { $gaps.Add("$ln log coverage: NOT CHECKED") }
        elseif ($s.Status -ne 'FULL') { $gaps.Add("$ln log coverage: $($s.Status) $($s.Note)") }
    }
    foreach ($w in $script:CoverageWarnings) { $gaps.Add($w) }
    foreach ($fc in $script:FailedChecks) { $gaps.Add("Check failed: $fc (see Errors)") }
    if ($script:FatalError) { $gaps.Add("Scan aborted: $($script:FatalError)") }

    # ---- Score-based verdict
    $iocs = @($out | Where-Object { $_.Class -eq 'IOC' })
    $acct = @($out | Where-Object { $_.Class -eq 'Account' })
    $acctMax = 0; if ($acct.Count) { $acctMax = [int](($acct | Measure-Object -Property Score -Maximum).Maximum) }
    $hostScore = 0; $catScores = [ordered]@{}
    foreach ($g in @($out | Where-Object { $_.Class -eq 'Heuristic' -or $_.Class -eq 'Account' -or $_.Class -eq 'IOC' } | Group-Object Category)) {
        $sum = [int](($g.Group | Measure-Object -Property Score -Sum).Sum)
        $cap = $script:CategoryCap
        if (@($g.Group | Where-Object { $_.Class -eq 'Account' }).Count) { $cap = $script:AccountCap }
        if (@($g.Group | Where-Object { $_.Class -eq 'IOC' }).Count) { $cap = [math]::Max($cap, 100) }
        $v = [math]::Min($sum, $cap); $hostScore += $v; $catScores[[string]$g.Name] = $v
    }
    $drivers = @($out | Where-Object { $_.Class -ne 'Context' -and $_.Class -ne 'Coverage' -and $_.Score -gt 0 } | Select-Object -First 5)
    $why = @($drivers | ForEach-Object { "[{0}] {1}: {2}" -f $_.Score, $_.Check, (Limit-Text $_.Indicator 120) })
    $script:HostScore = $hostScore; $script:AcctMax = $acctMax
    if ($iocs.Count -gt 0) {
        $verdict = 'INVESTIGATE'; $script:ExitCode = 2
        $vtext = "Definitive IOC match ($($iocs.Count)): $(Limit-Text $iocs[0].Check 120) - $(Limit-Text $iocs[0].Indicator 160). Do NOT return to production; escalate for forensic review."
    } elseif ($acctMax -ge $script:InvEventScore) {
        $top = $acct | Sort-Object Score -Descending | Select-Object -First 1
        $verdict = 'INVESTIGATE'; $script:ExitCode = 2
        $vtext = "Compromised-account activity scored $acctMax (threshold $($script:InvEventScore)): $($top.Indicator). Reasons: $(Limit-Text $top.Reasons 300)"
    } elseif ($hostScore -ge $script:InvHostScore) {
        $verdict = 'INVESTIGATE'; $script:ExitCode = 2
        $vtext = "Combined host score $hostScore reached the investigate threshold ($($script:InvHostScore)) from multiple suspicious behaviours."
    } elseif ($hostScore -ge $script:RevHostScore -or $acctMax -ge $script:RevEventScore) {
        $verdict = 'REVIEW'; $script:ExitCode = 1
        $vtext = "Host score $hostScore / top account-activity score $acctMax - suspicious items need analyst review before this host can be cleared."
    } elseif ($gaps.Count -gt 0) {
        $verdict = 'INCONCLUSIVE'; $script:ExitCode = 3
        $vtext = "Score $hostScore is below review level, but coverage gaps prevent clearing this host. Resolve the gaps or use additional evidence."
    } else {
        $verdict = 'NO INDICATORS FOUND'; $script:ExitCode = 0
        $vtext = "Score $hostScore (below review threshold $($script:RevHostScore)), no IOC matches, and log coverage spans the window. Candidate for clearance per your recovery process."
    }
    $script:Verdict = $verdict

    $b = $script:BaseName; $d = $script:OutDir
    Invoke-ReportStep 'Findings.csv' { Export-CsvIfAny $out (Join-Path $d "${b}_Findings.csv") }
    Invoke-ReportStep 'FileInventory.csv' { Export-CsvIfAny $script:FileInventory (Join-Path $d "${b}_FileInventory.csv") }
    Invoke-ReportStep 'NewFolders.csv' { Export-CsvIfAny $script:NewFolders (Join-Path $d "${b}_NewFolders.csv") }
    Invoke-ReportStep 'Autoruns.csv' { Export-CsvIfAny $script:Autoruns (Join-Path $d "${b}_Autoruns.csv") }
    Invoke-ReportStep 'ExecutionArtifacts.csv' { Export-CsvIfAny $script:ExecArtifacts (Join-Path $d "${b}_ExecutionArtifacts.csv") }
    $logonInv = @()
    try {
        $logonInv = @(foreach ($v in @($script:LogonInventory.Values)) { [pscustomobject][ordered]@{ User = [string]$v['User']; LogonType = [string]$v['Type']; SourceIP = [string]$v['SourceIP']; SourceHost = [string]$v['SourceHost']; Auth = [string]$v['Auth']; Count = [int]$v['Seen']; First = (Format-Time $v['First']); Last = (Format-Time $v['Last']) } })
        $logonInv = @($logonInv | Sort-Object User, LogonType)
    } catch { Write-Log "Logon inventory build failed: $($_.Exception.Message)" 'WARN' }
    Invoke-ReportStep 'LogonInventory.csv' { Export-CsvIfAny $logonInv (Join-Path $d "${b}_LogonInventory.csv") }
    $cov = @(foreach ($v in @($script:LogInfo.Values)) { [pscustomobject][ordered]@{ Log = [string]$v.Log; Exists = [string]$v.Exists; Enabled = [string]$v.Enabled; Status = [string]$v.Status; Records = [string]$v.Records; MaxSizeMB = [string]$v.MaxSizeMB; Oldest = (Format-Time $v.Oldest); Newest = (Format-Time $v.Newest); Note = [string]$v.Note } })
    $cov = @($cov | Sort-Object Log)
    Invoke-ReportStep 'LogCoverage.csv' { Export-CsvIfAny $cov (Join-Path $d "${b}_LogCoverage.csv") }

    $hi = [pscustomobject][ordered]@{}
    foreach ($pp in $script:HostInfo.PSObject.Properties) { if ($pp.Name -ne 'OSInstallRaw') { $hi | Add-Member -NotePropertyName $pp.Name -NotePropertyValue ([string]$pp.Value) } }
    $statsFlat = [ordered]@{}; foreach ($k in @($script:Stats.Keys)) { $statsFlat[[string]$k] = [string]$script:Stats[$k] }
    $json = [ordered]@{
        Tool = 'Invoke-SecureRecoveryTriage'; Version = $script:ScriptVersion; Incident = $script:IncidentName
        ConfigFile = $script:ConfigFullPath; ConfigSHA256 = $script:ConfigHash; ScriptSHA256 = $script:ScriptHash
        SearchWindow = @{ Start = (Format-Time $script:WinStart); End = (Format-Time $script:WinEnd) }
        Host = $hi; Verdict = $verdict; VerdictText = $vtext; HostScore = $hostScore; MaxAccountScore = $acctMax; IOCMatches = $iocs.Count; ScoreByCategory = $catScores; TopDrivers = $why; Counts = $cnt; CoverageGaps = (ConvertTo-PlainArray $gaps)
        LogCoverage = $cov; Telemetry = (ConvertTo-PlainArray $script:Telemetry); EventQueries = (ConvertTo-PlainArray $script:QueryStats)
        Stats = $statsFlat; CheckTimings = (ConvertTo-PlainArray $script:CheckTimings); Errors = (ConvertTo-PlainArray $script:ScanErrors)
        ScanEnd = (Format-Time (Get-Date)); Findings = $out
    }

    Invoke-ReportStep 'Report.html' {
    # ---- HTML
    $vColor = switch ($verdict) { 'INVESTIGATE' { '#b00020' } 'REVIEW' { '#c77700' } 'INCONCLUSIVE' { '#555f6d' } default { '#1b7f3b' } }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine('<!DOCTYPE html><html><head><meta charset="utf-8"><title>' + (ConvertTo-HtmlSafe "Secure Recovery Triage - $($env:COMPUTERNAME)") + '</title>')
    [void]$sb.AppendLine('<style>body{font-family:Segoe UI,Arial,sans-serif;margin:24px;color:#1d2330;font-size:13px}h1{font-size:20px;margin:0 0 4px}h2{font-size:15px;margin:28px 0 8px;border-bottom:1px solid #d8dde6;padding-bottom:4px}table{border-collapse:collapse;width:100%;margin-bottom:8px}th,td{border:1px solid #d8dde6;padding:4px 6px;text-align:left;vertical-align:top}th{background:#f1f3f7}.verdict{color:#fff;padding:12px 16px;border-radius:6px;font-size:18px;font-weight:600;margin:12px 0}.High{background:#fde7ea}.Medium{background:#fff1dc}.Low{background:#f4f6f9}.sev{font-weight:600}.kv td:first-child{width:220px;font-weight:600;background:#f8f9fb}td.detail{word-break:break-all;max-width:700px}.muted{color:#5b6475}</style></head><body>')
    [void]$sb.AppendLine('<h1>Secure Recovery Triage &mdash; ' + (ConvertTo-HtmlSafe $env:COMPUTERNAME) + '</h1>')
    [void]$sb.AppendLine('<div class="muted">' + (ConvertTo-HtmlSafe "$($script:IncidentName) | Window $(Format-Time $script:WinStart) to $(Format-Time $script:WinEnd) (host local time) | Scan $(Format-Time $script:ScanStart) | v$($script:ScriptVersion)") + '</div>')
    [void]$sb.AppendLine('<div class="verdict" style="background:' + $vColor + '">' + (ConvertTo-HtmlSafe $verdict) + ' &mdash; High: ' + $cnt['High'] + ' | Medium: ' + $cnt['Medium'] + ' | Low: ' + $cnt['Low'] + ' | Info: ' + $cnt['Info'] + '</div>')
    [void]$sb.AppendLine('<p>' + (ConvertTo-HtmlSafe $vtext) + '</p>')
    [void]$sb.AppendLine('<table class="kv"><tr><td>Host score</td><td>' + $hostScore + ' (review &ge; ' + $script:RevHostScore + ', investigate &ge; ' + $script:InvHostScore + ')</td></tr><tr><td>Top account-activity score</td><td>' + $acctMax + ' (review &ge; ' + $script:RevEventScore + ', investigate &ge; ' + $script:InvEventScore + ')</td></tr><tr><td>Definitive IOC matches</td><td>' + $iocs.Count + ' (any = investigate)</td></tr><tr><td>Score by category (capped)</td><td>' + (ConvertTo-HtmlSafe ((@($catScores.Keys) | ForEach-Object { "$_=$($catScores[$_])" }) -join ', ')) + '</td></tr></table>')
    if ($why.Count) { [void]$sb.AppendLine('<h2>What drove the score</h2><ol>'); foreach ($w in $why) { [void]$sb.AppendLine('<li>' + (ConvertTo-HtmlSafe $w) + '</li>') }; [void]$sb.AppendLine('</ol>') }
    if ($gaps.Count) {
        [void]$sb.AppendLine('<h2>Coverage gaps / caveats</h2><ul>')
        foreach ($g in $gaps) { [void]$sb.AppendLine('<li>' + (ConvertTo-HtmlSafe $g) + '</li>') }
        [void]$sb.AppendLine('</ul>')
    }
    [void]$sb.AppendLine('<h2>Host</h2><table class="kv">')
    foreach ($pp in $hi.PSObject.Properties) { [void]$sb.AppendLine('<tr><td>' + (ConvertTo-HtmlSafe $pp.Name) + '</td><td>' + (ConvertTo-HtmlSafe $pp.Value) + '</td></tr>') }
    [void]$sb.AppendLine('<tr><td>Config</td><td>' + (ConvertTo-HtmlSafe "$($script:ConfigFullPath) (SHA256 $($script:ConfigHash))") + '</td></tr></table>')

    [void]$sb.AppendLine('<h2>Findings (' + $out.Count + ')</h2>')
    if ($out.Count -eq 0) { [void]$sb.AppendLine('<p>No findings.</p>') }
    else {
        [void]$sb.AppendLine('<table><tr><th>Severity</th><th>Score</th><th>Class</th><th>Reasons</th><th>Category</th><th>Check</th><th>Indicator</th><th>Detail</th><th>First</th><th>Last</th><th>Hits</th><th>Source</th><th>MITRE</th></tr>')
        foreach ($f in $out) {
            [void]$sb.AppendLine('<tr class="' + $f.Severity + '"><td class="sev">' + $f.Severity + '</td><td>' + $f.Score + '</td><td>' + $f.Class + '</td><td>' + (ConvertTo-HtmlSafe $f.Reasons) + '</td><td>' + (ConvertTo-HtmlSafe $f.Category) + '</td><td>' + (ConvertTo-HtmlSafe $f.Check) + '</td><td>' + (ConvertTo-HtmlSafe $f.Indicator) + '</td><td class="detail">' + (ConvertTo-HtmlSafe $f.Detail) + '</td><td>' + $f.FirstSeen + '</td><td>' + $f.LastSeen + '</td><td>' + $f.Hits + '</td><td>' + (ConvertTo-HtmlSafe $f.Source) + '</td><td>' + (ConvertTo-HtmlSafe $f.Mitre) + '</td></tr>')
        }
        [void]$sb.AppendLine('</table>')
    }
    [void]$sb.AppendLine('<h2>Log coverage</h2><table><tr><th>Log</th><th>Status</th><th>Enabled</th><th>Records</th><th>Max MB</th><th>Oldest</th><th>Newest</th><th>Note</th></tr>')
    foreach ($c in $cov) { [void]$sb.AppendLine('<tr><td>' + (ConvertTo-HtmlSafe $c.Log) + '</td><td>' + (ConvertTo-HtmlSafe $c.Status) + '</td><td>' + $c.Enabled + '</td><td>' + $c.Records + '</td><td>' + $c.MaxSizeMB + '</td><td>' + $c.Oldest + '</td><td>' + $c.Newest + '</td><td>' + (ConvertTo-HtmlSafe $c.Note) + '</td></tr>') }
    [void]$sb.AppendLine('</table><h2>Telemetry</h2><table><tr><th>Item</th><th>Value</th><th>Impact</th></tr>')
    foreach ($t in $script:Telemetry) { [void]$sb.AppendLine('<tr><td>' + (ConvertTo-HtmlSafe $t.Item) + '</td><td>' + (ConvertTo-HtmlSafe $t.Value) + '</td><td>' + (ConvertTo-HtmlSafe $t.Impact) + '</td></tr>') }
    [void]$sb.AppendLine('</table><h2>Event queries</h2><p class="muted">Selects = filtered sub-queries evaluated by the event log service. Events = matching events processed.</p><table><tr><th>Log</th><th>Event IDs</th><th>Selects</th><th>Events</th><th>Seconds</th><th>Note</th></tr>')
    foreach ($q in $script:QueryStats) { [void]$sb.AppendLine('<tr><td>' + (ConvertTo-HtmlSafe $q.Log) + '</td><td>' + (ConvertTo-HtmlSafe $q.Ids) + '</td><td>' + $q.Selects + '</td><td>' + $q.Events + '</td><td>' + $q.Seconds + '</td><td>' + (ConvertTo-HtmlSafe $q.Note) + '</td></tr>') }
    [void]$sb.AppendLine('</table><h2>Scan statistics</h2><table class="kv">')
    foreach ($k in $script:Stats.Keys) { [void]$sb.AppendLine('<tr><td>' + $k + '</td><td>' + $script:Stats[$k] + '</td></tr>') }
    [void]$sb.AppendLine('<tr><td>Event log time used</td><td>' + [math]::Round($script:EventSecondsUsed) + ' s of ' + $script:EventBudgetSec + ' s budget</td></tr>')
    [void]$sb.AppendLine('<tr><td>Total scan time</td><td>' + [math]::Round(((Get-Date) - $script:ScanStart).TotalSeconds) + ' s</td></tr>')
    foreach ($t in $script:CheckTimings) { [void]$sb.AppendLine('<tr><td>' + (ConvertTo-HtmlSafe "Check: $($t.Check)") + '</td><td>' + $t.Seconds + ' s</td></tr>') }
    [void]$sb.AppendLine('</table>')
    if ($script:ScanErrors.Count) {
        [void]$sb.AppendLine('<h2>Errors</h2><table><tr><th>Time</th><th>Check</th><th>Message</th></tr>')
        foreach ($e in $script:ScanErrors) { [void]$sb.AppendLine('<tr><td>' + $e.Time + '</td><td>' + (ConvertTo-HtmlSafe $e.Check) + '</td><td>' + (ConvertTo-HtmlSafe $e.Message) + '</td></tr>') }
        [void]$sb.AppendLine('</table>')
    }
    [void]$sb.AppendLine('<p class="muted">Supporting CSVs in this folder: Findings, FileInventory (all hashed/in-window files - use for retro-hunting new hashes), NewFolders, Autoruns, ExecutionArtifacts, LogonInventory, LogCoverage.</p></body></html>')
    Set-Content -LiteralPath (Join-Path $d "${b}_Report.html") -Value $sb.ToString() -Encoding UTF8

    }
    Invoke-ReportStep 'Report.json' { $json | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $d "${b}_Report.json") -Encoding UTF8 }

    # ---- Rollup across hosts (one line per scan)
    $roll = [pscustomobject][ordered]@{
        ScanTime = (Format-Time $script:ScanStart); Incident = $script:IncidentName; Hostname = $env:COMPUTERNAME; Domain = $script:HostInfo.Domain
        IPv4 = $script:HostInfo.IPv4; OS = $script:HostInfo.OS; Verdict = $verdict; HostScore = $hostScore; MaxAccountScore = $acctMax; IOCMatches = $iocs.Count; High = $cnt['High']; Medium = $cnt['Medium']; Low = $cnt['Low']
        CoverageGaps = ($gaps -join ' | '); ResultFolder = $b; RunAs = $script:HostInfo.RunAs
    }
    try { $roll | Export-Csv -LiteralPath (Join-Path $script:OutRoot '_ScanSummary.csv') -NoTypeInformation -Append -Encoding UTF8 } catch { Write-Log "Could not append rollup: $($_.Exception.Message)" 'WARN' }

    Write-Log ("Total scan time: {0:N0}s (event logs {1:N0}s)" -f ((Get-Date) - $script:ScanStart).TotalSeconds, $script:EventSecondsUsed)
    $lvl = switch ($verdict) { 'INVESTIGATE' { 'ERROR' } 'REVIEW' { 'WARN' } 'INCONCLUSIVE' { 'WARN' } default { 'OK' } }
    Write-Log '=================================================================' $lvl
    Write-Log ("VERDICT: {0}  (host score {1}, top account score {2}, IOC matches {3})" -f $verdict, $hostScore, $acctMax, $iocs.Count) $lvl
    foreach ($w in $why) { Write-Log "  Driver: $w" $lvl }
    if ($script:SelfSkips) { Write-Log "  ($($script:SelfSkips) events/items caused by this scanner itself were ignored)" 'INFO' }
    foreach ($g in $gaps) { Write-Log "  Gap: $g" 'WARN' }
    Write-Log "Results: $d" $lvl
    Write-Log '=================================================================' $lvl
}
#endregion

#region ---------------------------------------------------------------- Main
function Invoke-Check {
    param([string]$Name, [scriptblock]$Body)
    if ($script:SkipSet -and $script:SkipSet.Contains($Name)) { Write-Log "Skipping check: $Name"; return }
    Write-Log "----- $Name -----"
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    try { & $Body }
    catch {
        $script:FailedChecks.Add($Name)
        Add-ScanError $Name ("{0} (line {1})" -f $_.Exception.Message, $_.InvocationInfo.ScriptLineNumber)
    }
    $sw.Stop()
    $script:CheckTimings.Add([pscustomobject]@{ Check = $Name; Seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1) })
}

$script:ScriptDir = $PSScriptRoot
if (-not $script:ScriptDir) { $script:ScriptDir = (Get-Location).Path }
try { $script:ParentPid = [int](Get-CimInstance Win32_Process -Filter "ProcessId = $PID" -ErrorAction Stop).ParentProcessId } catch { $script:ParentPid = -1 }

try {
    # ---- Config + output location
    if (-not (Test-Path -LiteralPath $ConfigPath)) {
        $alt = Join-Path $script:ScriptDir $ConfigPath
        if (Test-Path -LiteralPath $alt) { $ConfigPath = $alt } else { throw "Config file not found: $ConfigPath" }
    }
    $script:ConfigFullPath = (Resolve-Path -LiteralPath $ConfigPath).Path
    $raw = Get-Content -LiteralPath $script:ConfigFullPath -Raw -Encoding UTF8
    try { $cfg = $raw | ConvertFrom-Json -ErrorAction Stop } catch { throw "Config is not valid JSON: $($_.Exception.Message)" }
    $script:ConfigHash = Get-Sha256 $script:ConfigFullPath
    if ($PSCommandPath) { $script:ScriptHash = Get-Sha256 $PSCommandPath }

    $script:IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    $script:HostInfo = Get-HostInfo

    if (-not $OutputRoot) { $OutputRoot = Join-Path $script:ScriptDir 'Results' }
    $script:OutRoot = $OutputRoot
    $dom = 'WORKGROUP'; if ($script:HostInfo.PartOfDomain -and $script:HostInfo.Domain) { $dom = ($script:HostInfo.Domain -split '\.')[0] }
    $ipPart = 'noip'; if ($script:OwnIPv4.Count) { $ipPart = $script:OwnIPv4[0] }
    $script:BaseName = ('{0}_{1}_{2}_{3}' -f $env:COMPUTERNAME, $dom, $ipPart, (Get-Date -Format 'yyyyMMdd_HHmmss')) -replace '[^A-Za-z0-9_.-]', '-'
    $script:OutDir = Join-Path $OutputRoot $script:BaseName
    New-Item -ItemType Directory -Path $script:OutDir -Force | Out-Null
    $script:LogFile = Join-Path $script:OutDir "$($script:BaseName)_ScanLog.txt"

    Write-Log "Secure Recovery Triage v$($script:ScriptVersion) on $($env:COMPUTERNAME) ($($script:HostInfo.OS)) as $($script:HostInfo.RunAs)"
    Write-Log "Config: $($script:ConfigFullPath) (SHA256 $($script:ConfigHash))"
    if (-not $script:IsAdmin) { Write-Log 'NOT running as Administrator - results will be incomplete and verdict cannot be NO INDICATORS FOUND' 'WARN' }

    Initialize-Configuration $cfg
    Open-RegistryBases
    Initialize-Profiles
    Mount-UserHives

    Invoke-Check 'Coverage'           { Invoke-CoverageCheck }
    Invoke-Check 'Logons'             { Invoke-LogonChecks }
    Invoke-Check 'RDP'                { Invoke-RdpChecks }
    Invoke-Check 'AccountActivity'    { Invoke-AccountScoring }
    Invoke-Check 'LateralMovement'    { Invoke-LateralMovementChecks }
    Invoke-Check 'Sysmon'             { Invoke-SysmonChecks }
    Invoke-Check 'ScheduledTasks'     { Invoke-ScheduledTaskChecks }
    Invoke-Check 'Defender'           { Invoke-DefenderChecks }
    Invoke-Check 'PowerShell'         { Invoke-PowerShellChecks }
    Invoke-Check 'Profiles'           { Invoke-ProfileChecks }
    Invoke-Check 'Persistence'        { Invoke-PersistenceChecks }
    Invoke-Check 'ExecutionArtifacts' { Invoke-ExecutionArtifactChecks }
    Invoke-Check 'Network'            { Invoke-NetworkChecks }
    Invoke-Check 'Processes'          { Invoke-ProcessChecks }
    Invoke-Check 'FileSystem'         { Invoke-FileSystemChecks }
} catch {
    $script:FatalError = $_.Exception.Message
    Write-Log "FATAL: $($script:FatalError)" 'ERROR'
} finally {
    try { if ($script:HKLM) { $script:HKLM.Close() }; if ($script:HKU) { $script:HKU.Close() } } catch { }
    try { Dismount-UserHives } catch { }
}

if ($script:OutDir -and $null -ne $script:WinStart) {
    try { Write-Reports } catch { Write-Log "Report generation failed at line $($_.InvocationInfo.ScriptLineNumber): $($_.Exception.Message)" 'ERROR'; Write-Log $_.ScriptStackTrace 'ERROR'; $script:ExitCode = 10 }
} else {
    $script:ExitCode = 10
}
exit $script:ExitCode
#endregion
