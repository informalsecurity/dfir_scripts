<#
.SYNOPSIS
    Reviews exported DC event logs (EVTX) for an attack window and reports what
    changed in Active Directory: accounts created or changed, privileged group
    changes, password resets, persistence, DCSync and log tampering.

.DESCRIPTION
    Point it at one or more folders of EVTX files (one folder per DC is fine;
    subfolders are searched). Pass 1 pulls account, group, directory, policy,
    persistence and log-clearing events inside the window, classifies each one
    and rates its severity. From those results it builds a list of accounts to
    look at ("flagged"):
      * objects ad_triage.py rated at or above -TriageMinSeverity
      * privileged-group members with in-window activity (ad_triage.py)
      * new objects, new group members and sensitive changes from ad_triage.py's baseline diff
      * accounts from your own intel files (-FlaggedAccountsFile)
      * accounts created in the window
      * accounts added to privileged groups
      * accounts renamed, given SID history, or changed in a dangerous way
      * whoever made Critical or High changes, including changes the triage found
      * replication (DCSync) users that aren't DCs
    Pass 2 pulls logon and Kerberos activity for the flagged accounts only.

    TRIAGE INTEL (-TriageOutput = the folder ad_triage.py wrote):
      * priv_group_members.csv  TIER0/HIGH groups (including org-specific ones the
                                triage found) count as privileged; their members
                                count as privileged accounts.
      * findings.csv            Objects at or above -TriageMinSeverity are flagged;
                                flagged groups are tagged in the timeline.
      * attr_changes.csv        Every sensitive per-attribute change time (from
                                replication metadata) is matched to event-log entries
                                on the same object within +/- -CorrelationToleranceMinutes.
                                That shows WHO made the change and on which DC, or that
                                no log entry exists for it (and why).
      * baseline_diff.csv       New objects, new or removed group members, and changed
                                attributes are matched to events anywhere in the window.
      * originating_dsas.csv    Each originating DSA invocationId is mapped to a DC by
                                way of the matched events. An invocationId that matches
                                no DC is a rogue-DC/DCShadow lead, or a DC whose logs
                                you haven't supplied.

    Outputs (in -OutputPath):
      Report.html                 Readable summary for the IR team
      Timeline.csv                Every classified event in the window
      Findings-CriticalHigh.csv   Critical and High events only
      FlaggedAccounts.csv         Each flagged account and why
      TriageCorrelation.csv       Each triage change, matched to event-log evidence (or not)
      DsaMapping.csv              Originating DSA invocationId -> DC
      LogonActivity.csv           Logon/Kerberos events for flagged accounts
      LogonSummary.csv            The same, summarised per account
      LogCoverage.csv             How much of the window each log file covers

.PARAMETER EvtxPath
    One or more folders (searched recursively) or .evtx files.

.PARAMETER StartTime
    Start of the attack window, in this machine's local time unless you add a
    UTC offset (e.g. '2026-12-01T00:00:00Z').

.PARAMETER EndTime
    End of the attack window.

.PARAMETER TriageOutput
    Output folder from ad_triage.py. Any of its CSVs that are missing are skipped.

.PARAMETER TriageMinSeverity
    Lowest ad_triage.py severity whose objects get flagged: CRITICAL, HIGH (default) or MEDIUM.

.PARAMETER CorrelationToleranceMinutes
    How far apart (in minutes) a triage change time and an event time can be
    and still count as the same change. Default 10. The triage time is the
    originating write time, so it normally lands within seconds of the event;
    raise this only if DC clocks were skewed.

.PARAMETER FlaggedAccountsFile
    .txt (one sAMAccountName per line, # for comments) or .csv with a
    SamAccountName column (an optional Reason column is carried into the report).

.PARAMETER PrivilegedAccounts
    Extra accounts to treat as privileged (raises the severity of changes to them).

.PARAMETER PrivilegedGroups
    Extra group names to treat as privileged, on top of the built-in list.

.PARAMETER IgnoreActors
    Known-good admin accounts (e.g. your IR account). Their changes are still
    listed in the timeline but drop to Info and aren't flagged.

.PARAMETER DomainControllers
    Extra DC computer names. DCs whose logs you supplied are detected
    automatically. Used to tell legitimate replication apart from DCSync.

.PARAMETER QueryAD
    Also treat every adminCount=1 user in the live AD as privileged. Needs the
    ActiveDirectory module (e.g. run on the DC).

.PARAMETER SkipLogonActivity
    Skip pass 2 (logon/Kerberos events), which is the slowest part on large logs.

.PARAMETER SkipDCSyncCheck
    Skip reading 4662 events.

.EXAMPLE
    .\Invoke-ADEventReview.ps1 -EvtxPath D:\IR\DC01, D:\IR\DC02 `
        -StartTime '2026-11-20 00:00' -EndTime '2026-12-10 23:59' `
        -TriageOutput D:\IR\ad_triage_20261215_101500 `
        -FlaggedAccountsFile D:\IR\suspect-accounts.txt `
        -IgnoreActors ir-admin

.NOTES
    Work on COPIES of the EVTX files. A live, in-use Security.evtx can't be read by path.
    Uses event XML only, so it runs on any Windows box without the DC's message DLLs.
    Only finds what was audited: 5136/5137/5141 need "Audit Directory Service
    Changes", and 4662 needs "Audit Directory Service Access".
#>
#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string[]]$EvtxPath,
    [Parameter(Mandatory = $true)][datetime]$StartTime,
    [Parameter(Mandatory = $true)][datetime]$EndTime,
    [string]$TriageOutput,
    [ValidateSet('CRITICAL', 'HIGH', 'MEDIUM')][string]$TriageMinSeverity = 'HIGH',
    [ValidateRange(1, 1440)][int]$CorrelationToleranceMinutes = 10,
    [string[]]$FlaggedAccountsFile = @(),
    [string[]]$PrivilegedAccounts = @(),
    [string[]]$PrivilegedGroups = @(),
    [string[]]$IgnoreActors = @(),
    [string[]]$DomainControllers = @(),
    [string]$OutputPath = (Join-Path (Get-Location) ('ADEventReview-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))),
    [switch]$QueryAD,
    [switch]$SkipLogonActivity,
    [switch]$SkipDCSyncCheck,
    [int]$MaxReportRows = 500
)

$ErrorActionPreference = 'Stop'
if ($EndTime -le $StartTime) { throw 'EndTime must be after StartTime.' }

#region Reference data --------------------------------------------------------

$SevRank = @{ Critical = 0; High = 1; Medium = 2; Low = 3; Info = 4 }

# SAM account-control bits, as used by the %%2048-%%2111 codes in 4738/4742
$SamFlags = @('ACCOUNT_DISABLED', 'HOME_DIR_REQUIRED', 'PASSWORD_NOT_REQUIRED', 'TEMP_DUPLICATE_ACCOUNT',
    'NORMAL_ACCOUNT', 'MNS_LOGON_ACCOUNT', 'INTERDOMAIN_TRUST_ACCOUNT', 'WORKSTATION_TRUST_ACCOUNT',
    'SERVER_TRUST_ACCOUNT', 'DONT_EXPIRE_PASSWORD', 'ACCOUNT_LOCKED', 'REVERSIBLE_ENCRYPTION',
    'SMARTCARD_REQUIRED', 'TRUSTED_FOR_DELEGATION', 'NOT_DELEGATED', 'USE_DES_KEY_ONLY',
    'DONT_REQUIRE_PREAUTH', 'PASSWORD_EXPIRED', 'TRUSTED_TO_AUTH_FOR_DELEGATION',
    'NO_AUTH_DATA_REQUIRED', 'PARTIAL_SECRETS_ACCOUNT', 'USE_AES_KEYS')
$DangerousUacAdded = @('+PASSWORD_NOT_REQUIRED', '+REVERSIBLE_ENCRYPTION', '+TRUSTED_FOR_DELEGATION',
    '+USE_DES_KEY_ONLY', '+DONT_REQUIRE_PREAUTH', '+TRUSTED_TO_AUTH_FOR_DELEGATION', '+PARTIAL_SECRETS_ACCOUNT')
$DangerousUacRemoved = @('-SMARTCARD_REQUIRED', '-NOT_DELEGATED')

$PrivRids        = @('512', '516', '518', '519', '520', '526', '527', '517')
$PrivBuiltinSids = @('S-1-5-32-544', 'S-1-5-32-548', 'S-1-5-32-549', 'S-1-5-32-550', 'S-1-5-32-551')
$PrivGroupNames  = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
@('Domain Admins', 'Enterprise Admins', 'Schema Admins', 'Administrators', 'Account Operators',
  'Backup Operators', 'Server Operators', 'Print Operators', 'Domain Controllers',
  'Group Policy Creator Owners', 'Key Admins', 'Enterprise Key Admins', 'DnsAdmins', 'Cert Publishers',
  'Exchange Windows Permissions', 'Exchange Trusted Subsystem', 'Organization Management') + $PrivilegedGroups |
    ForEach-Object { if ($_) { [void]$PrivGroupNames.Add($_.Trim()) } }

$GrpAdd    = 4728, 4732, 4756, 4746, 4751, 4761
$GrpRemove = 4729, 4733, 4757, 4747, 4752, 4762
$GrpCreate = 4727, 4731, 4754, 4744, 4749, 4759
$GrpDelete = 4730, 4734, 4758, 4748, 4753, 4763
$GrpChange = 4735, 4737, 4755, 4745, 4750, 4760, 4764
$SecurityGroupIds = 4727, 4728, 4729, 4730, 4731, 4732, 4733, 4734, 4735, 4737, 4754, 4755, 4756, 4757, 4758, 4764

$DCSyncGuids = @{
    '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2' = 'DS-Replication-Get-Changes'
    '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2' = 'DS-Replication-Get-Changes-All'
    '89e95b76-444d-4c62-991a-0facbeda640c' = 'DS-Replication-Get-Changes-In-Filtered-Set'
}

$SuspiciousImage = '(?i)(cmd(\.exe)?\s*/[ck]|powershell|pwsh|%comspec%|\\\\[^\\]+\\(admin|c|ipc)\$|\\temp\\|\\users\\public|\\programdata\\[^\\]+\.exe|rundll32|regsvr32|mshta|wmic|-enc(odedcommand)?\s|frombase64|psexesvc|\\appdata\\)'

$LogonTypeNames = @{ '2' = 'Interactive'; '3' = 'Network'; '4' = 'Batch'; '5' = 'Service'; '7' = 'Unlock';
    '8' = 'NetworkCleartext'; '9' = 'NewCredentials'; '10' = 'RemoteInteractive(RDP)'; '11' = 'CachedInteractive' }

$SystemActors = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
@('system', 'local service', 'network service', 'anonymous logon', 'localsystem', 'local system', '-', '') | ForEach-Object { [void]$SystemActors.Add($_) }

#endregion

#region Helpers ---------------------------------------------------------------

function Get-NormName([string]$Name) {
    if ([string]::IsNullOrWhiteSpace($Name) -or $Name -eq '-') { return $null }
    $n = $Name.Trim()
    if ($n.Contains('\')) { $n = $n.Split('\')[-1] }
    if ($n.Contains('@')) { $n = $n.Split('@')[0] }
    if (-not $n) { return $null }
    return $n.ToLowerInvariant()
}

function Test-Set($v) { return ($null -ne $v -and "$v" -ne '' -and "$v" -ne '-' -and "$v" -ne '%%1793') }

function Get-Trunc([string]$s, [int]$n = 300) {
    if ($null -eq $s) { return '' }
    $s = ($s -replace '\s+', ' ').Trim()
    if ($s.Length -gt $n) { return $s.Substring(0, $n) + '...' }
    return $s
}

function Format-Acct([string]$Domain, [string]$Name) {
    if (-not (Test-Set $Name)) { return '' }
    if (Test-Set $Domain) { return "$Domain\$Name" }
    return $Name
}

function Get-MaxSev([string]$a, [string]$b) { if ($SevRank[$a] -le $SevRank[$b]) { $a } else { $b } }

function ConvertFrom-UacCodes([string]$s) {
    if (-not $s) { return @() }
    foreach ($m in [regex]::Matches($s, '%%(\d+)')) {
        $c = [int]$m.Groups[1].Value
        if ($c -ge 2048 -and $c -lt 2080) {
            $b = $c - 2048; if ($b -lt $SamFlags.Count) { '-' + $SamFlags[$b] } else { "-BIT$b" }
        } elseif ($c -ge 2080 -and $c -lt 2112) {
            $b = $c - 2080; if ($b -lt $SamFlags.Count) { '+' + $SamFlags[$b] } else { "+BIT$b" }
        }
    }
}

function Format-Details($d, [string[]]$Keys) {
    $parts = foreach ($k in $Keys) { if (Test-Set $d[$k]) { "$k=$(Get-Trunc $d[$k] 200)" } }
    return ($parts -join '; ')
}

function Format-AllDetails($d) {
    $parts = foreach ($k in ($d.Keys | Sort-Object)) {
        if ($k -notlike 'Subject*' -and (Test-Set $d[$k])) { "$k=$(Get-Trunc $d[$k] 150)" }
    }
    return ($parts -join '; ')
}

function Invoke-EvtxQuery([string]$File, [string]$XPath) {
    try {
        Get-WinEvent -Path $File -FilterXPath $XPath -ErrorAction Stop
    } catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') {
            Write-Warning "Query failed on '$File': $($_.Exception.Message)"
        }
    }
}

function ConvertFrom-EventRecord($Record, [string]$File) {
    $xml  = [xml]$Record.ToXml()
    $data = @{}
    foreach ($section in $xml.DocumentElement.ChildNodes) {
        if ($section.LocalName -eq 'EventData') {
            foreach ($n in $section.ChildNodes) {
                if ($n.LocalName -eq 'Data') {
                    $name = $n.GetAttribute('Name')
                    if ($name) { $data[$name] = $n.InnerText }
                }
            }
        } elseif ($section.LocalName -eq 'UserData') {
            foreach ($c in $section.ChildNodes) {
                foreach ($n in $c.ChildNodes) { if ($n.NodeType -eq 'Element') { $data[$n.LocalName] = $n.InnerText } }
            }
        }
    }
    $isFailure = ((([long]$Record.Keywords) -band 0x10000000000000) -ne 0)
    [pscustomobject]@{
        Id       = $Record.Id
        Time     = $Record.TimeCreated
        DC       = $Record.MachineName
        RecordId = $Record.RecordId
        Provider = $Record.ProviderName
        Outcome  = $(if ($isFailure) { 'Failure' } else { 'Success' })
        Data     = $data
        File     = $File
    }
}

function New-Finding($Ev, [string]$Category, [string]$Severity, [string]$Actor, [string]$Target, [string]$Summary, [string]$Details) {
    [pscustomobject][ordered]@{
        Severity   = $Severity
        TimeLocal  = $Ev.Time.ToString('yyyy-MM-dd HH:mm:ss')
        TimeUtc    = $Ev.Time.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')
        DC         = $Ev.DC
        EventId    = $Ev.Id
        Outcome    = $Ev.Outcome
        Category   = $Category
        Actor      = $Actor
        Target     = $Target
        Object     = $Target     # the AD object that changed (the group, for membership events)
        Summary    = $Summary
        Details    = $Details
        FlagHit    = ''
        Notes      = ''
        RecordId   = $Ev.RecordId
        SourceFile = $Ev.File
        SortTime   = $Ev.Time
    }
}

function Add-Note($Finding, [string]$Note) {
    if (-not $Finding.Notes) { $Finding.Notes = $Note }
    elseif ($Finding.Notes -notlike "*$Note*") { $Finding.Notes += "; $Note" }
}

function ConvertFrom-TriageTime([string]$s) {
    # ad_triage.py writes 'YYYY-MM-DD HH:MM:SSZ' (UTC). Returns a UTC DateTime or $null.
    if ([string]::IsNullOrWhiteSpace($s)) { return $null }
    try {
        return [datetime]::ParseExact($s.Trim().TrimEnd('Z'), 'yyyy-MM-dd HH:mm:ss', [System.Globalization.CultureInfo]::InvariantCulture,
            ([System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal))
    } catch { return $null }
}

function Test-PrivGroup([string]$Name, [string]$Sid) {
    if ($Name -and $PrivGroupNames.Contains($Name)) { return $true }
    if ($Sid) {
        if ($PrivBuiltinSids -contains $Sid) { return $true }
        if ($Sid -match '^S-1-5-21-.+-(\d+)$' -and $PrivRids -contains $Matches[1]) { return $true }
    }
    return $false
}

#endregion

#region Inputs ----------------------------------------------------------------

New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
$utcFmt   = "yyyy-MM-dd'T'HH:mm:ss.fff'Z'"
$inv      = [System.Globalization.CultureInfo]::InvariantCulture
$startUtc = $StartTime.ToUniversalTime().ToString($utcFmt, $inv)
$endUtc   = $EndTime.ToUniversalTime().ToString($utcFmt, $inv)

# EVTX files
$files = New-Object System.Collections.Generic.List[System.IO.FileInfo]
foreach ($p in $EvtxPath) {
    if (Test-Path -LiteralPath $p -PathType Container) {
        Get-ChildItem -LiteralPath $p -Filter '*.evtx' -Recurse -File | ForEach-Object { $files.Add($_) }
    } elseif (Test-Path -LiteralPath $p -PathType Leaf) {
        $files.Add((Get-Item -LiteralPath $p))
    } else { Write-Warning "Path not found: $p" }
}
if ($files.Count -eq 0) { throw 'No .evtx files found.' }
Write-Host "Found $($files.Count) EVTX file(s)."

$dnToName = @{}   # DN -> normalized name (filled from triage data; used to resolve group members)

# Intel / flagged accounts
$flags = @{}   # normName -> List[string] reasons
function Add-Flag([string]$Name, [string]$Reason, [switch]$Force) {
    $n = Get-NormName $Name
    if (-not $n) { return }
    if (-not $Force) {
        if ($n.EndsWith('$') -or $SystemActors.Contains($n) -or $ignoreSet.Contains($n)) { return }
    }
    if (-not $flags.ContainsKey($n)) { $flags[$n] = New-Object System.Collections.Generic.List[string] }
    if (-not $flags[$n].Contains($Reason)) { $flags[$n].Add($Reason) }
}

$ignoreSet = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
foreach ($a in $IgnoreActors) { $n = Get-NormName $a; if ($n) { [void]$ignoreSet.Add($n) } }

foreach ($f in $FlaggedAccountsFile) {
    if (-not (Test-Path -LiteralPath $f -PathType Leaf)) { throw "Flagged accounts file not found: $f" }
    if ([System.IO.Path]::GetExtension($f) -ieq '.csv') {
        foreach ($r in Import-Csv -LiteralPath $f) {
            $reason = 'Intel file'
            if ($r.PSObject.Properties['Reason'] -and $r.Reason) { $reason = "Intel: $($r.Reason)" }
            Add-Flag $r.SamAccountName $reason -Force
        }
    } else {
        foreach ($line in Get-Content -LiteralPath $f) {
            $t = $line.Trim(); if ($t -and -not $t.StartsWith('#')) { Add-Flag $t 'Intel file' -Force }
        }
    }
}

# Privileged accounts
$privAccounts = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
[void]$privAccounts.Add('administrator')
foreach ($a in $PrivilegedAccounts) { $n = Get-NormName $a; if ($n) { [void]$privAccounts.Add($n) } }
if ($QueryAD) {
    try {
        Import-Module ActiveDirectory
        Get-ADUser -LDAPFilter '(adminCount=1)' | ForEach-Object { [void]$privAccounts.Add((Get-NormName $_.SamAccountName)) }
        Write-Host "AD query: $($privAccounts.Count) privileged (adminCount=1) account(s)."
    } catch { Write-Warning "QueryAD failed: $($_.Exception.Message)" }
}

#endregion

#region Triage intel (ad_triage.py output) --------------------------------------

$haveTriage      = $false
$triageFindings  = @(); $triagePriv = @(); $triageAttr = @(); $triageDiff = @(); $triageDsas = @()
$triageTier      = @{}   # normName -> best tier (TIER0/HIGH/ELEVATED)
$triageEvidence  = @{}   # normName -> List[string]
$triageGroups    = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
$triageNewDsas   = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
$TierRank        = @{ TIER0 = 0; HIGH = 1; ELEVATED = 2 }
$TriageSevRank   = @{ CRITICAL = 0; HIGH = 1; MEDIUM = 2; LOW = 3; INFO = 4 }

function Import-TriageCsv([string]$Name) {
    $p = Join-Path $TriageOutput $Name
    if (Test-Path -LiteralPath $p -PathType Leaf) { return @(Import-Csv -LiteralPath $p) }
    Write-Host "  (triage: $Name not present, skipped)"
    return @()
}
function Add-TriageEvidence([string]$Name, [string]$Text) {
    $n = Get-NormName $Name
    if (-not $n) { return }
    if (-not $triageEvidence.ContainsKey($n)) { $triageEvidence[$n] = New-Object System.Collections.Generic.List[string] }
    if ($triageEvidence[$n].Count -lt 20 -and -not $triageEvidence[$n].Contains($Text)) { $triageEvidence[$n].Add($Text) }
}
function Set-TriageTier([string]$Name, [string]$Tier) {
    $n = Get-NormName $Name
    if (-not $n -or -not $TierRank.ContainsKey($Tier)) { return }
    if (-not $triageTier.ContainsKey($n) -or $TierRank[$Tier] -lt $TierRank[$triageTier[$n]]) { $triageTier[$n] = $Tier }
}

if ($TriageOutput) {
    if (-not (Test-Path -LiteralPath $TriageOutput -PathType Container)) { throw "TriageOutput folder not found: $TriageOutput" }
    Write-Host "Loading triage intel from $TriageOutput"
    $triageFindings = @(Import-TriageCsv 'findings.csv')
    $triagePriv     = @(Import-TriageCsv 'priv_group_members.csv')
    $triageAttr     = @(Import-TriageCsv 'attr_changes.csv')
    $triageDiff     = @(Import-TriageCsv 'baseline_diff.csv')
    $triageDsas     = @(Import-TriageCsv 'originating_dsas.csv')
    $haveTriage     = ($triageFindings.Count + $triagePriv.Count + $triageAttr.Count + $triageDiff.Count) -gt 0

    # Privileged groups and members (effective membership, including nesting and primaryGroupID)
    foreach ($r in $triagePriv) {
        if ($r.member_dn -and $r.member) { $dnToName[$r.member_dn] = Get-NormName $r.member }
        if ($r.tier -in 'TIER0', 'HIGH') {
            if ($r.group) { [void]$PrivGroupNames.Add($r.group.Trim()) }
            if ($r.member_kind -in 'user', 'computer') { [void]$privAccounts.Add((Get-NormName $r.member)) }
        }
        if ($r.member_kind -in 'user', 'computer') {
            Set-TriageTier $r.member $r.tier
            if ($r.in_window -and $r.tier -in 'TIER0', 'HIGH') {
                Add-Flag $r.member "Triage: $($r.tier) member of '$($r.group)' with in-window activity [$($r.in_window)]" -Force
            }
        }
    }

    # Findings
    $minRank = $TriageSevRank[$TriageMinSeverity]
    foreach ($f in $triageFindings) {
        if ($f.category -eq 'new-originating-dsa' -and $f.object) { [void]$triageNewDsas.Add($f.object.Trim()); continue }
        if ($f.kind -notin 'user', 'computer', 'group' -or -not $f.object -or $f.object -eq '-') { continue }
        $rank = $TriageSevRank[[string]$f.severity]
        if ($null -eq $rank -or $rank -gt $minRank) { continue }
        Add-TriageEvidence $f.object "$($f.severity) $($f.category): $(Get-Trunc $f.detail 160)"
        if ($f.kind -eq 'group') { [void]$triageGroups.Add($f.object.Trim()) }
        else { Add-Flag $f.object "Triage $($f.severity): $($f.category)" -Force }
    }

    # Baseline diff
    $noisyDiffAttrs = @('pwdLastSet', 'description', 'accountExpires', 'profilePath', 'homeDirectory', 'msDS-SupportedEncryptionTypes')
    foreach ($d in $triageDiff) {
        switch ($d.change) {
            'ADDED' {
                if ($d.kind -eq 'group') { [void]$triageGroups.Add($d.object) } else { Add-Flag $d.object 'Triage diff: new object since baseline' -Force }
            }
            'MEMBER_ADDED' {
                $isPrivGroup = $PrivGroupNames.Contains([string]$d.object)
                if ($isPrivGroup -or $triageGroups.Contains([string]$d.object)) { Add-Flag $d.new "Triage diff: added to group '$($d.object)'" -Force }
            }
            'MODIFIED' {
                if ($d.attribute -notin $noisyDiffAttrs -and $d.kind -ne 'group') { Add-Flag $d.object "Triage diff: $($d.attribute) changed" -Force }
            }
            'ACE_ADDED' { Add-TriageEvidence $d.object "Diff: new ACE $(Get-Trunc $d.new 120)" }
        }
    }
    Write-Host ("Triage: {0} finding(s), {1} privileged-membership row(s), {2} attribute change(s), {3} diff row(s); {4} privileged group name(s) known." -f `
        $triageFindings.Count, $triagePriv.Count, $triageAttr.Count, $triageDiff.Count, $PrivGroupNames.Count)
}

#endregion

#region Log coverage ----------------------------------------------------------

Write-Host 'Checking which part of the window each log file covers...'
$coverage = foreach ($f in $files) {
    try {
        $old = Get-WinEvent -Path $f.FullName -MaxEvents 1 -Oldest -ErrorAction Stop
        $new = Get-WinEvent -Path $f.FullName -MaxEvents 1 -ErrorAction Stop
        $status = if ($new.TimeCreated -lt $StartTime -or $old.TimeCreated -gt $EndTime) { 'None' }
                  elseif ($old.TimeCreated -le $StartTime -and $new.TimeCreated -ge $EndTime) { 'Full' }
                  else { 'Partial' }
        [pscustomobject]@{ DC = $old.MachineName; Log = $old.LogName; Oldest = $old.TimeCreated; Newest = $new.TimeCreated; Coverage = $status; File = $f.FullName }
    } catch {
        Write-Warning "Could not read '$($f.FullName)': $($_.Exception.Message)"
        [pscustomobject]@{ DC = ''; Log = ''; Oldest = $null; Newest = $null; Coverage = 'Unreadable/empty'; File = $f.FullName }
    }
}
$coverage = @($coverage)

$coverageByLog = @($coverage | Where-Object { $_.Oldest } | Group-Object DC, Log | ForEach-Object {
    $oldest = ($_.Group | Sort-Object Oldest | Select-Object -First 1).Oldest
    $newest = ($_.Group | Sort-Object Newest | Select-Object -Last 1).Newest
    $status = if ($newest -lt $StartTime -or $oldest -gt $EndTime) { 'NONE - window not covered' }
              elseif ($oldest -le $StartTime -and $newest -ge $EndTime) { 'Full' }
              else { 'PARTIAL - gaps at window edges' }
    [pscustomobject]@{ DC = $_.Group[0].DC; Log = $_.Group[0].Log; Files = $_.Count; Oldest = $oldest; Newest = $newest; Coverage = $status }
})
foreach ($c in $coverageByLog | Where-Object { $_.Coverage -ne 'Full' -and $_.Log -in 'Security', 'System' }) {
    Write-Warning "$($c.DC) $($c.Log) log: $($c.Coverage) (logs run $($c.Oldest) to $($c.Newest))."
}

# DC machine accounts (to tell real replication apart from DCSync)
$dcAccounts = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
foreach ($n in (@($coverage.DC) + $DomainControllers)) {
    if ($n) { [void]$dcAccounts.Add(($n.Split('.')[0].TrimEnd('$') + '$').ToLowerInvariant()) }
}

#endregion

#region Pass 1: change events --------------------------------------------------

$timeFilter = "TimeCreated[@SystemTime>='$startUtc' and @SystemTime<='$endUtc']"
$secAudit   = "Provider[@Name='Microsoft-Windows-Security-Auditing']"
# Kept as several small queries: the event log XPath engine rejects queries with too many terms
$acctIds   = '(EventID>=4720 and EventID<=4767) or EventID=4780 or EventID=4781 or EventID=4794'
$policyIds = 'EventID=4697 or (EventID>=4698 and EventID<=4702) or EventID=4706 or EventID=4707 or EventID=4713 or EventID=4716 or EventID=4719 or EventID=4739'
$dsIds     = '(EventID>=5136 and EventID<=5139) or EventID=5141'
$secLogs   = @('Security', 'ForwardedEvents')
$sysLogs   = @('System', 'ForwardedEvents')

$queries = @(
    @{ Logs = $secLogs; XPath = "*[System[$secAudit and ($acctIds) and $timeFilter]]" }
    @{ Logs = $secLogs; XPath = "*[System[$secAudit and ($policyIds) and $timeFilter]]" }
    @{ Logs = $secLogs; XPath = "*[System[$secAudit and ($dsIds) and $timeFilter]]" }
    @{ Logs = $secLogs; XPath = "*[System[Provider[@Name='Microsoft-Windows-Eventlog'] and EventID=1102 and $timeFilter]]" }
    @{ Logs = $sysLogs; XPath = "*[System[Provider[@Name='Microsoft-Windows-Eventlog'] and EventID=104 and $timeFilter]]" }
    @{ Logs = $sysLogs; XPath = "*[System[Provider[@Name='Service Control Manager'] and EventID=7045 and $timeFilter]]" }
)

$raw  = New-Object System.Collections.Generic.List[object]
$seen = New-Object 'System.Collections.Generic.HashSet[string]'
$toQuery = @($coverage | Where-Object { $_.Coverage -ne 'None' })

$fi = 0
foreach ($c in $toQuery) {
    $fi++
    Write-Progress -Activity 'Pass 1: change events' -Status "$fi / $($toQuery.Count): $($c.File)" -PercentComplete (($fi / [math]::Max(1, $toQuery.Count)) * 100)
    foreach ($q in $queries) {
        if ($c.Log -and $q.Logs -notcontains $c.Log) { continue }
        foreach ($e in Invoke-EvtxQuery $c.File $q.XPath) {
            $key = "$($e.MachineName)|$($e.LogName)|$($e.RecordId)|$($e.TimeCreated.Ticks)"
            if ($seen.Add($key)) { $raw.Add((ConvertFrom-EventRecord $e $c.File)) }
        }
    }
    if (-not $SkipDCSyncCheck -and (-not $c.Log -or $secLogs -contains $c.Log)) {
        # Streamed (4662 can be very high volume); 'return' skips to the next event
        Invoke-EvtxQuery $c.File "*[System[$secAudit and EventID=4662 and $timeFilter]]" | ForEach-Object {
            $e = $_
            # Cheap pre-filter: Properties (index 11) must contain a replication GUID
            if ($e.Properties.Count -lt 12) { return }
            $props = [string]$e.Properties[11].Value
            if ($props -notmatch '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2|1131f6ad-9c07-11d1-f79f-00c04fc2dcd2|89e95b76-444d-4c62-991a-0facbeda640c') { return }
            $subj = ([string]$e.Properties[1].Value).ToLowerInvariant()
            if ($dcAccounts.Contains($subj)) { return }
            $key = "$($e.MachineName)|$($e.LogName)|$($e.RecordId)|$($e.TimeCreated.Ticks)"
            if ($seen.Add($key)) { $raw.Add((ConvertFrom-EventRecord $e $c.File)) }
        }
    }
}
Write-Progress -Activity 'Pass 1: change events' -Completed
Write-Host "Pass 1: $($raw.Count) event(s) in the window."

# Pre-pass: SID -> name map and privileged-group additions
$sidToName = @{}
foreach ($ev in $raw) {
    $d = $ev.Data
    if ($ev.Id -in 4720, 4722, 4723, 4724, 4725, 4726, 4738, 4740, 4767, 4781 -and (Test-Set $d['TargetSid']) -and (Test-Set $d['TargetUserName'])) {
        $name = if ($ev.Id -eq 4781 -and (Test-Set $d['NewTargetUserName'])) { $d['NewTargetUserName'] } else { $d['TargetUserName'] }
        $sidToName[$d['TargetSid']] = Get-NormName $name
    }
}

function Resolve-Member($d) {
    $sid = $d['MemberSid']; $dn = $d['MemberName']
    if ((Test-Set $sid) -and $sidToName.ContainsKey($sid)) { return $sidToName[$sid] }
    if ((Test-Set $dn) -and $dnToName.ContainsKey($dn)) { return $dnToName[$dn] }
    if ((Test-Set $dn) -and $dn -match '^CN=((?:[^,\\]|\\.)+)') { return ($Matches[1] -replace '\\(.)', '$1') }
    if (Test-Set $sid) { return $sid }
    return '(unknown)'
}

foreach ($ev in $raw) {
    if ($ev.Id -in $GrpAdd -and $ev.Outcome -eq 'Success' -and (Test-PrivGroup $ev.Data['TargetUserName'] $ev.Data['TargetSid'])) {
        $m = Get-NormName (Resolve-Member $ev.Data)
        if ($m) { [void]$privAccounts.Add($m) }
    }
}

#endregion

#region Classification --------------------------------------------------------

function Get-Finding($ev) {
    $d      = $ev.Data
    $id     = $ev.Id
    $actor  = Format-Acct $d['SubjectDomainName'] $d['SubjectUserName']
    $target = Format-Acct $d['TargetDomainName'] $d['TargetUserName']
    $tNorm  = Get-NormName $d['TargetUserName']
    $isPriv = ($tNorm -and $privAccounts.Contains($tNorm))
    $privTag = if ($isPriv) { ' [PRIVILEGED]' } else { '' }

    switch ($id) {
        4720 {
            $sev = 'High'; $sum = "$actor created user account $target"
            if ($tNorm -and $triageTier.ContainsKey($tNorm) -and $triageTier[$tNorm] -in 'TIER0', 'HIGH') {
                $sev = 'Critical'; $sum += " - now $($triageTier[$tNorm]) per triage"
            }
            return New-Finding $ev 'Account created' $sev $actor $target $sum (Format-Details $d 'TargetSid', 'SamAccountName', 'UserPrincipalName', 'DisplayName', 'UserAccountControl', 'PrimaryGroupId')
        }
        4722 { return New-Finding $ev 'Account enabled'  $(if ($isPriv) { 'High' } else { 'Medium' }) $actor $target "$actor enabled $target$privTag" '' }
        4725 { return New-Finding $ev 'Account disabled' $(if ($isPriv) { 'Medium' } else { 'Low' }) $actor $target "$actor disabled $target$privTag" '' }
        4726 { return New-Finding $ev 'Account deleted'  $(if ($isPriv) { 'High' } else { 'Medium' }) $actor $target "$actor deleted $target$privTag" (Format-Details $d 'TargetSid') }
        4723 { return New-Finding $ev 'Password change'  $(if ($isPriv) { 'Medium' } else { 'Low' }) $actor $target "$actor changed the password of $target$privTag ($($ev.Outcome))" '' }
        4724 {
            $self = (Get-NormName $d['SubjectUserName']) -eq $tNorm
            $sev  = if ($isPriv) { 'High' } elseif ($tNorm -and $flags.ContainsKey($tNorm)) { 'High' } else { 'Medium' }
            return New-Finding $ev 'Password reset' $sev $actor $target "$actor reset the password of $target$privTag ($($ev.Outcome))$(if ($self) { ' [self]' })" ''
        }
        4738 {
            $changes = New-Object System.Collections.Generic.List[string]
            foreach ($k in 'SamAccountName', 'DisplayName', 'UserPrincipalName', 'HomeDirectory', 'HomePath', 'ScriptPath', 'ProfilePath',
                           'UserWorkstations', 'PasswordLastSet', 'AccountExpires', 'PrimaryGroupId', 'AllowedToDelegateTo',
                           'UserParameters', 'SidHistory', 'LogonHours') {
                if (Test-Set $d[$k]) { $changes.Add("$k=$(Get-Trunc $d[$k] 120)") }
            }
            $uac = @(ConvertFrom-UacCodes $d['UserAccountControl'])
            if ($uac.Count) { $changes.Add('UAC: ' + ($uac -join ',')) }

            $sev = 'Low'; $why = @()
            if (Test-Set $d['SidHistory']) { $sev = 'Critical'; $why += 'SID history set' }
            if (Test-Set $d['PrimaryGroupId']) {
                if ($d['PrimaryGroupId'] -in '512', '518', '519', '516') { $sev = Get-MaxSev $sev 'Critical'; $why += "primaryGroupID=$($d['PrimaryGroupId'])" }
                elseif ($d['PrimaryGroupId'] -ne '513') { $sev = Get-MaxSev $sev 'High'; $why += 'primaryGroupID changed' }
            }
            if (Test-Set $d['AllowedToDelegateTo']) { $sev = Get-MaxSev $sev 'High'; $why += 'constrained delegation set' }
            if (Test-Set $d['ScriptPath'])          { $sev = Get-MaxSev $sev 'High'; $why += 'logon script set' }
            $bad = @($uac | Where-Object { $DangerousUacAdded -contains $_ -or $DangerousUacRemoved -contains $_ })
            if ($bad.Count) { $sev = Get-MaxSev $sev 'High'; $why += ($bad -join ',') }
            if ($isPriv) {
                $sev = Get-MaxSev $sev 'High'
                if ($bad.Count -or ($uac -contains '-ACCOUNT_DISABLED')) { $sev = 'Critical' }
            }
            $sum = "$actor modified $target$privTag"
            if ($why.Count) { $sum += ' - ' + ($why -join '; ') }
            return New-Finding $ev 'Account changed' $sev $actor $target $sum ($changes -join '; ')
        }
        4740 { return New-Finding $ev 'Account locked out' 'Low' '' $target "$target locked out (caller: $($d['TargetDomainName']))" '' }
        4767 { return New-Finding $ev 'Account unlocked' 'Low' $actor $target "$actor unlocked $target" '' }
        4780 { return New-Finding $ev 'AdminSDHolder ACL applied' 'Info' $actor $target "SDProp applied AdminSDHolder ACL to $target" '' }
        4781 {
            $old = $d['OldTargetUserName']; $new = $d['NewTargetUserName']
            $f = New-Finding $ev 'Account renamed' $(if ($isPriv -or $privAccounts.Contains((Get-NormName $old)) -or $privAccounts.Contains((Get-NormName $new))) { 'Critical' } else { 'High' }) $actor "$old -> $new" "$actor renamed account $old to $new" ''
            $f.Object = $new
            return $f
        }
        4765 { return New-Finding $ev 'SID history added' 'Critical' $actor $target "SID history added to $target (source: $($d['SourceUserName']))" (Format-Details $d 'SourceSid', 'SidList') }
        4766 { return New-Finding $ev 'SID history add failed' 'High' $actor $target "Attempt to add SID history to $target FAILED" (Format-Details $d 'SourceUserName', 'SourceSid', 'SidList') }
        4794 { return New-Finding $ev 'DSRM password set' 'Critical' $actor $ev.DC "$actor attempted to set the DSRM administrator password ($($ev.Outcome))" (Format-Details $d 'Workstation', 'Status') }
        4741 { return New-Finding $ev 'Computer created' 'Medium' $actor $target "$actor created computer account $target" (Format-Details $d 'DnsHostName', 'ServicePrincipalNames', 'UserAccountControl') }
        4743 { return New-Finding $ev 'Computer deleted' 'Low' $actor $target "$actor deleted computer account $target" '' }
        4742 {
            $uac = @(ConvertFrom-UacCodes $d['UserAccountControl'])
            $interesting = (Test-Set $d['AllowedToDelegateTo']) -or (Test-Set $d['ServicePrincipalNames']) -or (Test-Set $d['SidHistory']) -or
                           (Test-Set $d['PrimaryGroupId']) -or $uac.Count -gt 0
            if (-not $interesting) { return $null }   # routine machine password changes
            $sev = 'Medium'
            if (@($uac | Where-Object { $DangerousUacAdded -contains $_ }).Count -or (Test-Set $d['AllowedToDelegateTo']) -or (Test-Set $d['SidHistory'])) { $sev = 'High' }
            $det = Format-Details $d 'AllowedToDelegateTo', 'ServicePrincipalNames', 'SidHistory', 'PrimaryGroupId', 'DnsHostName'
            if ($uac.Count) { $det += "; UAC: $($uac -join ',')" }
            return New-Finding $ev 'Computer changed' $sev $actor $target "$actor modified computer $target" $det
        }
        4706 { return New-Finding $ev 'Trust created'  'Critical' $actor $d['TargetDomainName'] "$actor created a trust to $($d['TargetDomainName'])" (Format-AllDetails $d) }
        4707 { return New-Finding $ev 'Trust removed'  'High' $actor $d['TargetDomainName'] "$actor removed the trust to $($d['TargetDomainName'])" '' }
        4716 { return New-Finding $ev 'Trust modified' 'High' $actor $d['DomainName'] "$actor modified trust $($d['DomainName'])" (Format-AllDetails $d) }
        4713 { return New-Finding $ev 'Kerberos policy changed' 'High' $actor '' "$actor changed Kerberos policy" (Format-AllDetails $d) }
        4739 { return New-Finding $ev 'Domain policy changed' 'High' $actor $d['DomainName'] "$actor changed domain policy" (Format-AllDetails $d) }
        4719 { return New-Finding $ev 'Audit policy changed' 'High' $actor '' "Audit policy changed by $actor (possible audit tampering)" (Format-Details $d 'CategoryId', 'SubcategoryId', 'SubcategoryGuid', 'AuditPolicyChanges') }
        4697 {
            $img = $d['ServiceFileName']
            $sev = if ($img -match $SuspiciousImage) { 'Critical' } else { 'High' }
            return New-Finding $ev 'Service installed' $sev $actor $d['ServiceName'] "$actor installed service '$($d['ServiceName'])'" ("Image=" + (Get-Trunc $img 300) + "; Account=$($d['ServiceAccount'])")
        }
        7045 {
            $img = $d['ImagePath']
            $sev = if ($img -match $SuspiciousImage) { 'Critical' } else { 'High' }
            return New-Finding $ev 'Service installed' $sev $d['AccountName'] $d['ServiceName'] "Service '$($d['ServiceName'])' installed on $($ev.DC)" ("Image=" + (Get-Trunc $img 300) + "; RunAs=$($d['AccountName']); Start=$($d['StartType'])")
        }
        { $_ -in 4698, 4699, 4700, 4701, 4702 } {
            $verb = @{ 4698 = 'created'; 4699 = 'deleted'; 4700 = 'enabled'; 4701 = 'disabled'; 4702 = 'updated' }[$id]
            $cmd = ''
            if ($d['TaskContent'] -match '<Command>(.*?)</Command>') { $cmd = $Matches[1] }
            if ($d['TaskContent'] -match '<Arguments>(.*?)</Arguments>') { $cmd += ' ' + $Matches[1] }
            if (-not $cmd -and $d['TaskContentNew'] -match '<Command>(.*?)</Command>') { $cmd = $Matches[1] }
            $sev = if ($id -eq 4698) { 'High' } else { 'Medium' }
            if ($cmd -match $SuspiciousImage) { $sev = 'Critical' }
            return New-Finding $ev "Scheduled task $verb" $sev $actor $d['TaskName'] "$actor $verb scheduled task '$($d['TaskName'])' on $($ev.DC)" ("Command=" + (Get-Trunc ([System.Net.WebUtility]::HtmlDecode($cmd)) 300))
        }
        1102 { return New-Finding $ev 'Security log cleared' 'Critical' (Format-Acct $d['SubjectDomainName'] $d['SubjectUserName']) 'Security' "Security log CLEARED on $($ev.DC) by $($d['SubjectUserName'])" '' }
        104  { return New-Finding $ev 'Event log cleared' 'Critical' (Format-Acct $d['SubjectDomainName'] $d['SubjectUserName']) $d['Channel'] "'$($d['Channel'])' log CLEARED on $($ev.DC) by $($d['SubjectUserName'])" '' }
        4662 {
            $rights = foreach ($g in $DCSyncGuids.Keys) { if ($d['Properties'] -match $g) { $DCSyncGuids[$g] } }
            return New-Finding $ev 'Possible DCSync' 'Critical' $actor $d['ObjectName'] "Replication rights used by NON-DC account $actor ($($rights -join ', '))" (Format-Details $d 'ObjectName', 'AccessMask')
        }
        5136 {
            $attr = $d['AttributeLDAPDisplayName']; $dn = $d['ObjectDN']; $cls = $d['ObjectClass']
            $op = switch ($d['OperationType']) { '%%14674' { 'added' } '%%14675' { 'removed' } default { 'changed' } }
            $sev = 'Info'; $why = ''
            $cn = if ($dn -match '^CN=((?:[^,\\]|\\.)+)') { $Matches[1] -replace '\\(.)', '$1' } else { '' }
            if     ($dn -like 'CN=AdminSDHolder,CN=System,*')                    { $sev = 'Critical'; $why = 'AdminSDHolder modified (persistence on all protected accounts)' }
            elseif ($attr -eq 'msDS-KeyCredentialLink')                          { $sev = 'Critical'; $why = 'Key credential written (shadow credentials)' }
            elseif ($attr -eq 'msDS-AllowedToActOnBehalfOfOtherIdentity')        { $sev = 'Critical'; $why = 'Resource-based constrained delegation set' }
            elseif ($attr -eq 'sIDHistory')                                      { $sev = 'Critical'; $why = 'SID history written' }
            elseif ($attr -eq 'dSHeuristics')                                    { $sev = 'Critical'; $why = 'dSHeuristics changed (AdminSDHolder exclusions/anonymous access)' }
            elseif ($attr -eq 'nTSecurityDescriptor' -and $dn -match '^DC=')     { $sev = 'Critical'; $why = 'Domain root ACL changed (check for DCSync rights grant)' }
            elseif ($attr -eq 'member') {
                if (Test-PrivGroup $cn $null) { $sev = $(if ($op -eq 'removed') { 'High' } else { 'Critical' }); $why = "Privileged group '$cn' membership $op" }
                else { $sev = 'Medium'; $why = "Group '$cn' membership $op" }
            }
            elseif ($attr -eq 'primaryGroupID')                                  { $sev = 'High'; $why = 'primaryGroupID changed (hidden group membership)' }
            elseif ($attr -eq 'msDS-AllowedToDelegateTo')                        { $sev = 'High'; $why = 'Constrained delegation changed' }
            elseif ($attr -eq 'servicePrincipalName' -and $cls -in 'user', 'inetOrgPerson') { $sev = 'High'; $why = 'SPN on a user account (targeted Kerberoasting)' }
            elseif ($attr -eq 'nTSecurityDescriptor')                            { $sev = 'High'; $why = 'Object ACL changed' }
            elseif ($attr -eq 'userAccountControl')                              { $sev = 'High'; $why = 'userAccountControl changed' }
            elseif ($attr -eq 'scriptPath')                                      { $sev = 'High'; $why = 'Logon script changed' }
            elseif ($attr -eq 'gPLink')                                          { $sev = 'High'; $why = 'GPO link changed' }
            elseif ($dn -like '*CN=Policies,CN=System,*')                        { $sev = 'High'; $why = 'Group Policy object modified' }
            elseif ($cls -eq 'pKICertificateTemplate' -or $dn -like '*CN=Certificate Templates,*') { $sev = 'High'; $why = 'Certificate template modified' }
            elseif ($attr -eq 'adminCount')                                      { $sev = 'Medium'; $why = 'adminCount changed' }
            elseif ($attr -eq 'msDS-SupportedEncryptionTypes')                   { $sev = 'Medium'; $why = 'Kerberos encryption types changed' }
            $sum = "$actor $op $attr on $dn"
            if ($why) { $sum = "$why - $sum" }
            return New-Finding $ev 'Directory change' $sev $actor $dn $sum ("Value=" + (Get-Trunc $d['AttributeValue'] 300) + "; Class=$cls")
        }
        5137 {
            $cls = $d['ObjectClass']
            $sev = if ($cls -eq 'groupPolicyContainer') { 'High' } elseif ($cls -in 'user', 'computer', 'group', 'inetOrgPerson') { 'Low' } else { 'Medium' }
            return New-Finding $ev 'Directory object created' $sev $actor $d['ObjectDN'] "$actor created $cls $($d['ObjectDN'])" ''
        }
        5138 { return New-Finding $ev 'Directory object undeleted' 'Medium' $actor $d['ObjectDN'] "$actor restored $($d['ObjectClass']) $($d['ObjectDN'])" (Format-Details $d 'OldObjectDN', 'NewObjectDN') }
        5139 { return New-Finding $ev 'Directory object moved' 'Low' $actor $d['NewObjectDN'] "$actor moved $($d['OldObjectDN']) -> $($d['NewObjectDN'])" '' }
        5141 {
            $cls = $d['ObjectClass']
            $sev = if ($cls -eq 'groupPolicyContainer') { 'High' } else { 'Medium' }
            return New-Finding $ev 'Directory object deleted' $sev $actor $d['ObjectDN'] "$actor deleted $cls $($d['ObjectDN'])" ''
        }
        { $_ -in $GrpAdd -or $_ -in $GrpRemove } {
            $grp    = $d['TargetUserName']
            $member = Resolve-Member $d
            $isAdd  = $_ -in $GrpAdd
            $priv   = Test-PrivGroup $grp $d['TargetSid']
            $isSec  = $_ -in $SecurityGroupIds
            $sev = if ($priv) { if ($isAdd) { 'Critical' } else { 'High' } } elseif ($isSec) { 'Medium' } else { 'Info' }
            $verb = if ($isAdd) { 'added' } else { 'removed' }
            $prep = if ($isAdd) { 'to' } else { 'from' }
            $cat  = if ($priv) { 'Privileged group change' } else { 'Group membership change' }
            $f = New-Finding $ev $cat $sev $actor $member "$actor $verb $member $prep $(if ($priv) { 'PRIVILEGED ' })group '$grp'" (Format-Details $d 'MemberName', 'MemberSid', 'TargetSid')
            $f.Object = $grp
            return $f
        }
        { $_ -in $GrpCreate } { return New-Finding $ev 'Group created' $(if ($_ -in $SecurityGroupIds) { 'Medium' } else { 'Low' }) $actor $d['TargetUserName'] "$actor created group '$($d['TargetUserName'])'" (Format-Details $d 'TargetSid', 'SamAccountName') }
        { $_ -in $GrpDelete } {
            $priv = Test-PrivGroup $d['TargetUserName'] $d['TargetSid']
            return New-Finding $ev 'Group deleted' $(if ($priv) { 'Critical' } elseif ($_ -in $SecurityGroupIds) { 'Medium' } else { 'Low' }) $actor $d['TargetUserName'] "$actor deleted group '$($d['TargetUserName'])'" ''
        }
        { $_ -in $GrpChange } {
            $priv = Test-PrivGroup $d['TargetUserName'] $d['TargetSid']
            $sev  = if ($_ -eq 4764) { 'Medium' } elseif ($priv) { 'High' } else { 'Low' }
            return New-Finding $ev 'Group changed' $sev $actor $d['TargetUserName'] "$actor changed group '$($d['TargetUserName'])'" (Format-AllDetails $d)
        }
        default {
            return New-Finding $ev "Event $id" 'Info' $actor $target "Event $id (actor: $actor, target: $target)" (Format-AllDetails $d)
        }
    }
}

$findings = New-Object System.Collections.Generic.List[object]
foreach ($ev in $raw) {
    try {
        $f = Get-Finding $ev
        if ($null -eq $f) { continue }
        $aNorm = Get-NormName $ev.Data['SubjectUserName']
        if ($aNorm -and $ignoreSet.Contains($aNorm)) { $f.Severity = 'Info'; $f.Notes = 'Actor on ignore list' }
        $findings.Add($f)
    } catch {
        Write-Warning "Could not classify event $($ev.Id) (record $($ev.RecordId) on $($ev.DC)): $($_.Exception.Message)"
    }
}

#endregion

#region Flag derivation --------------------------------------------------------

foreach ($ev in $raw) {
    $d = $ev.Data
    switch ($ev.Id) {
        4720 { Add-Flag $d['TargetUserName'] 'Created during window' }
        4781 { Add-Flag $d['OldTargetUserName'] 'Renamed during window'; Add-Flag $d['NewTargetUserName'] 'Renamed during window' }
        4765 { Add-Flag $d['TargetUserName'] 'SID history added' }
        4662 { Add-Flag $d['SubjectUserName'] 'Used replication rights (possible DCSync)' }
    }
    if ($ev.Id -in $GrpAdd -and (Test-PrivGroup $d['TargetUserName'] $d['TargetSid'])) {
        Add-Flag (Resolve-Member $d) "Added to privileged group '$($d['TargetUserName'])'"
    }
}
foreach ($f in $findings) {
    if ($f.Severity -in 'Critical', 'High' -and $f.Actor) { Add-Flag $f.Actor 'Made Critical/High change(s)' }
    if ($f.EventId -eq 4738 -and $f.Severity -in 'Critical', 'High') { Add-Flag $f.Target 'Sensitive account change' }
}
#endregion

#region Correlate triage changes with event logs --------------------------------

$corr       = New-Object System.Collections.Generic.List[object]
$dsaRows    = @()
if ($haveTriage) {
    Write-Host 'Matching triage changes to event-log entries...'

    # Attribute (from replication metadata) -> event IDs that record that kind of change
    $AttrEventMap = @{}
    $pwdIds   = @(4723, 4724)
    $acctIds2 = @(4738, 4742, 5136)
    $createIds = @(4720, 4741) + $GrpCreate + @(5137)
    $deleteIds = @(4726, 4743) + $GrpDelete + @(5141)
    foreach ($a in 'unicodePwd', 'ntPwdHistory', 'lmPwdHistory', 'supplementalCredentials', 'dBCSPwd') { $AttrEventMap[$a] = $pwdIds }
    $AttrEventMap['pwdLastSet']         = $pwdIds + @(4738, 4742)
    $AttrEventMap['userAccountControl'] = @(4738, 4742, 4722, 4725, 4740, 4767, 5136)
    $AttrEventMap['lockoutTime']        = @(4740, 4767)
    $AttrEventMap['sAMAccountName']     = @(4781, 4738, 4742, 5136)
    $AttrEventMap['sIDHistory']         = @(4765, 4738, 4742, 5136)
    $AttrEventMap['member']             = $GrpAdd + $GrpRemove + @(5136)
    $AttrEventMap['groupType']          = $GrpChange + @(5136)
    $AttrEventMap['distinguishedName']  = @(5139, 4781)
    $AttrEventMap['adminCount']         = @(4780, 5136)
    foreach ($a in 'whenCreated', 'objectSid', 'objectClass', 'instanceType', 'objectCategory', 'sAMAccountType', 'mS-DS-CreatorSID') { $AttrEventMap[$a] = $createIds }
    $AttrEventMap['isDeleted'] = $deleteIds
    foreach ($a in 'primaryGroupID', 'msDS-AllowedToDelegateTo', 'scriptPath', 'profilePath', 'homeDirectory', 'homeDrive', 'userWorkstations',
                   'accountExpires', 'userPrincipalName', 'displayName', 'logonHours', 'userParameters') { $AttrEventMap[$a] = $acctIds2 }
    foreach ($a in 'servicePrincipalName', 'dNSHostName') { $AttrEventMap[$a] = @(4742, 5136) }
    $DsOnlyIds = @(5136, 5137, 5138, 5139, 5141)
    $haveDsEvents = @($raw | Where-Object { $DsOnlyIds -contains $_.Id }).Count -gt 0
    $KeyAttrs = @('sIDHistory', 'msDS-KeyCredentialLink', 'msDS-AllowedToActOnBehalfOfOtherIdentity', 'msDS-AllowedToDelegateTo',
                  'altSecurityIdentities', 'primaryGroupID', 'objectSid', 'scriptPath', 'servicePrincipalName', 'nTSecurityDescriptor',
                  'userAccountControl', 'msDS-GroupMSAMembership', 'member', 'gPLink')

    function Get-AttrEventIds([string]$Attr) { if ($AttrEventMap.ContainsKey($Attr)) { return $AttrEventMap[$Attr] } else { return @(5136) } }

    # Index findings by the object they changed (by name, by DN and by DN's CN)
    $objIndex = @{}
    function Add-ObjIndex([string]$Key, $F) {
        if (-not $Key) { return }
        if (-not $objIndex.ContainsKey($Key)) { $objIndex[$Key] = New-Object System.Collections.Generic.List[object] }
        if (-not $objIndex[$Key].Contains($F)) { $objIndex[$Key].Add($F) }
    }
    foreach ($f in $findings) {
        $o = [string]$f.Object
        if ($o -match '^(CN|OU|DC)=') {
            Add-ObjIndex $o.ToLowerInvariant() $f
            if ($o -match '^CN=((?:[^,\\]|\\.)+)') { Add-ObjIndex (Get-NormName ($Matches[1] -replace '\\(.)', '$1')) $f }
        } else {
            Add-ObjIndex (Get-NormName $o) $f
        }
    }
    function Get-Candidates([string]$Name, [string]$Dn) {
        $out = New-Object System.Collections.Generic.List[object]
        $keys = @((Get-NormName $Name))
        if ($Dn) { $keys += $Dn.ToLowerInvariant() }
        foreach ($k in $keys) {
            if ($k -and $objIndex.ContainsKey($k)) { foreach ($f in $objIndex[$k]) { if (-not $out.Contains($f)) { $out.Add($f) } } }
        }
        return , $out
    }
    function Test-Covered([string]$Dc, [datetime]$TUtc) {
        foreach ($c in $coverage) {
            if (-not $c.Oldest -or $secLogs -notcontains $c.Log) { continue }
            if ($Dc -and $c.DC -ne $Dc) { continue }
            if ($c.Oldest.ToUniversalTime() -le $TUtc -and $c.Newest.ToUniversalTime() -ge $TUtc) { return $true }
        }
        return $false
    }
    function New-CorrRow([string]$Source, $TUtc, $Row, [string]$Change, [string]$Dsa, $Hits) {
        $Hits = @($Hits)
        foreach ($h in $Hits) { Add-Note $h "Matches triage change ($Source)" }
        [pscustomobject][ordered]@{
            Source         = $Source
            TriageTimeUtc  = $(if ($TUtc) { $TUtc.ToString('yyyy-MM-dd HH:mm:ss') } else { '' })
            Object         = $Row.object
            Kind           = $Row.kind
            Tier           = $(if ($Row.PSObject.Properties['tier']) { $Row.tier } else { '' })
            Change         = $Change
            OriginatingDSA = $Dsa
            Status         = $(if ($Hits.Count) { 'Corroborated' } else { '' })
            Actors         = (@($Hits | ForEach-Object { $_.Actor } | Where-Object { $_ } | Sort-Object -Unique) -join ', ')
            EventIds       = (@($Hits | ForEach-Object { $_.EventId } | Sort-Object -Unique) -join ', ')
            DCs            = (@($Hits | ForEach-Object { $_.DC } | Sort-Object -Unique) -join ', ')
            EventTimes     = (@($Hits | ForEach-Object { $_.TimeLocal } | Sort-Object -Unique | Select-Object -First 5) -join ', ')
            Matches        = $Hits.Count
            Dn             = $Row.dn
            _T             = $TUtc
            _Ids           = $null
            _Hits          = $Hits
        }
    }

    # 1) Per-attribute change times. Rows sharing object + time (e.g. a whole object
    #    created at once) are grouped into one change.
    $attrRows = @($triageAttr | Where-Object { $_.sensitive -eq 'yes' -or $_.tier })
    foreach ($g in ($attrRows | Group-Object { "$($_.dn)|$($_.object)|$($_.time)" })) {
        $r0 = $g.Group[0]
        $t  = ConvertFrom-TriageTime $r0.time
        if (-not $t) { continue }
        $attrs = @($g.Group | ForEach-Object { $_.attribute } | Sort-Object -Unique)
        $ids = New-Object 'System.Collections.Generic.HashSet[int]'
        foreach ($a in $attrs) { foreach ($i in (Get-AttrEventIds $a)) { [void]$ids.Add([int]$i) } }
        $hits = @((Get-Candidates $r0.object $r0.dn) | Where-Object {
            $ids.Contains([int]$_.EventId) -and [math]::Abs(($_.SortTime.ToUniversalTime() - $t).TotalMinutes) -le $CorrelationToleranceMinutes })
        $dsa = (@($g.Group | ForEach-Object { $_.originating_dsa } | Where-Object { $_ } | Sort-Object -Unique) -join ', ')
        $row = New-CorrRow 'attr_changes' $t $r0 ($attrs -join ', ') $dsa $hits
        $row._Ids = $ids
        $corr.Add($row)
        if ($hits.Count -and ($r0.tier -in 'TIER0', 'HIGH' -or @($attrs | Where-Object { $KeyAttrs -contains $_ }).Count)) {
            foreach ($h in $hits) { if ($h.Actor) { Add-Flag $h.Actor "Made change found by triage ($($attrs -join ', ') on $($r0.object))" } }
        }
    }

    # 2) Baseline diff (no timestamps: match anywhere in the window)
    foreach ($d in $triageDiff) {
        $hits = @(); $change = ''; $skip = $false
        switch ($d.change) {
            'MEMBER_ADDED' {
                $change = "member added: $($d.new)"; $m = Get-NormName $d.new
                $hits = @((Get-Candidates $d.object $d.dn) | Where-Object {
                    ($GrpAdd -contains $_.EventId -and (Get-NormName $_.Target) -eq $m) -or
                    ($_.EventId -eq 5136 -and $_.Summary -like '*membership added*' -and $_.Details -like "*CN=$($d.new),*") })
                if ($hits.Count -and $PrivGroupNames.Contains([string]$d.object)) {
                    foreach ($h in $hits) { if ($h.Actor) { Add-Flag $h.Actor "Added $($d.new) to '$($d.object)' (triage diff)" } }
                }
            }
            'MEMBER_REMOVED' {
                $change = "member removed: $($d.old)"; $m = Get-NormName $d.old
                $hits = @((Get-Candidates $d.object $d.dn) | Where-Object { ($GrpRemove -contains $_.EventId -and (Get-NormName $_.Target) -eq $m) -or
                    ($_.EventId -eq 5136 -and $_.Summary -like '*membership removed*') })
            }
            'ADDED'   { $change = 'object created'; $hits = @((Get-Candidates $d.object $d.dn) | Where-Object { $createIds -contains $_.EventId }) }
            'REMOVED' { $change = 'object removed'; $hits = @((Get-Candidates $d.object $d.dn) | Where-Object { $deleteIds -contains $_.EventId }) }
            'ACE_ADDED' {
                $change = "ACE added: $(Get-Trunc $d.new 120)"
                $hits = @((Get-Candidates $d.object $d.dn) | Where-Object { $_.EventId -eq 5136 -and $_.Summary -like '*nTSecurityDescriptor*' })
            }
            'MODIFIED' {
                if ($d.attribute -eq 'pwdLastSet' -and -not $privAccounts.Contains((Get-NormName $d.object))) { $skip = $true }
                else {
                    $change = "$($d.attribute): $(Get-Trunc $d.old 80) -> $(Get-Trunc $d.new 80)"
                    $attr = if ($d.attribute -eq 'owner') { 'nTSecurityDescriptor' } else { $d.attribute }
                    $ids = @(Get-AttrEventIds $attr)
                    $hits = @((Get-Candidates $d.object $d.dn) | Where-Object { $ids -contains $_.EventId })
                }
            }
            default { $skip = $true }
        }
        if ($skip) { continue }
        $row = New-CorrRow 'baseline_diff' $null $d $change '' $hits
        if (-not $row.Status) { $row.Status = 'NOT FOUND in window (may predate the window, or was not audited)' }
        $corr.Add($row)
    }

    # 3) Map originating DSA invocationIds to DCs from the corroborated changes
    $dsaMap = @{}   # dsa -> @{ dc -> count }
    foreach ($row in $corr) {
        if ($row.Source -ne 'attr_changes' -or -not $row.Matches -or -not $row.OriginatingDSA) { continue }
        foreach ($dsa in ($row.OriginatingDSA -split ',\s*')) {
            if (-not $dsaMap.ContainsKey($dsa)) { $dsaMap[$dsa] = @{} }
            foreach ($dc in @($row._Hits | ForEach-Object { $_.DC } | Sort-Object -Unique)) {
                $dsaMap[$dsa][$dc] = 1 + [int]$dsaMap[$dsa][$dc]
            }
        }
    }

    # 4) Explain each uncorroborated attribute change
    foreach ($row in $corr) {
        if ($row.Source -ne 'attr_changes' -or $row.Status) { continue }
        $t = $row._T
        $dsa = ($row.OriginatingDSA -split ',\s*')[0]
        $mapped = @(if ($dsa -and $dsaMap.ContainsKey($dsa)) { $dsaMap[$dsa].Keys })
        $onlyDs = @($row._Ids | Where-Object { $DsOnlyIds -notcontains $_ }).Count -eq 0
        if ($mapped.Count) {
            $covered = @($mapped | Where-Object { Test-Covered $_ $t }).Count -gt 0
            $row.Status = if (-not $covered) { "No log coverage: logs from originating DC ($($mapped -join ', ')) don't cover this time" }
                          elseif ($onlyDs -and -not $haveDsEvents) { 'Not audited: no directory-change (5136) events in any log' }
                          else { "NOT FOUND: logs from originating DC ($($mapped -join ', ')) cover this time - not audited, or auditing was bypassed" }
        } elseif (-not (Test-Covered $null $t)) {
            $row.Status = 'No log coverage at this time (no Security log covers it)'
        } elseif ($onlyDs -and -not $haveDsEvents) {
            $row.Status = 'Not audited: no directory-change (5136) events in any log'
        } else {
            $row.Status = 'NOT FOUND: originating DC unknown - its logs may not be included; check DSA against nTDSDSA invocationIds'
        }
    }

    # 5) DSA mapping table
    $allDsas = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($r in $triageDsas) { if ($r.invocation_id) { [void]$allDsas.Add($r.invocation_id) } }
    foreach ($row in $corr) { foreach ($x in ($row.OriginatingDSA -split ',\s*')) { if ($x) { [void]$allDsas.Add($x) } } }
    $dsaRows = @(@(foreach ($id in $allDsas) {
        $info = $triageDsas | Where-Object { $_.invocation_id -eq $id } | Select-Object -First 1
        $rows = @($corr | Where-Object { $_.Source -eq 'attr_changes' -and ($_.OriginatingDSA -split ',\s*') -contains $id })
        $ok   = @($rows | Where-Object { $_.Status -eq 'Corroborated' }).Count
        $nok  = $rows.Count - $ok
        $map  = if ($dsaMap.ContainsKey($id)) { (@($dsaMap[$id].GetEnumerator() | Sort-Object Value -Descending | ForEach-Object { "$($_.Key) ($($_.Value))" }) -join ', ') } else { '' }
        $inWin = if ($info) { [int]$info.changes_in_window } else { $rows.Count }
        $note = if ($map -and $dsaMap[$id].Count -gt 1) { 'Maps to more than one DC: check' }
                elseif ($map) { '' }
                elseif ($inWin -gt 0 -or $nok -gt 0) { 'UNMAPPED: no matching events. Check against nTDSDSA invocationIds (rogue DC/DCShadow, a restored DC, or a DC whose logs you have not supplied)' }
                else { 'No in-window changes' }
        [pscustomobject][ordered]@{
            Severity          = $(if ($note -like 'UNMAPPED*' -and $triageNewDsas.Contains($id)) { 'Critical' } elseif ($note -like 'UNMAPPED*') { 'High' } else { '' })
            InvocationId      = $id
            MappedDCs         = $map
            FirstSeenInWindow = $(if ($triageNewDsas.Contains($id)) { 'YES (triage)' } else { '' })
            TotalChanges      = $(if ($info) { $info.changes } else { '' })
            ChangesInWindow   = $inWin
            FirstSeen         = $(if ($info) { $info.first_seen } else { '' })
            LastSeen          = $(if ($info) { $info.last_seen } else { '' })
            Corroborated      = $ok
            NotCorroborated   = $nok
            Note              = $note
        }
    }) | Sort-Object @{ e = { if ($_.Severity) { $SevRank[$_.Severity] } else { 9 } } }, @{ e = { [int]$_.ChangesInWindow }; Descending = $true })

    $okCount = @($corr | Where-Object Status -eq 'Corroborated').Count
    Write-Host "Triage correlation: $okCount of $($corr.Count) change(s) matched to event-log entries."
}

#endregion

#region Tag findings -------------------------------------------------------------

foreach ($f in $findings) {
    $hits = @()
    $a = Get-NormName $f.Actor;  if ($a -and $flags.ContainsKey($a)) { $hits += 'Actor' }
    $t = Get-NormName $f.Target; if ($t -and $flags.ContainsKey($t)) { $hits += 'Target' }
    if ($f.Object -and $triageGroups.Contains([string]$f.Object)) { $hits += 'TriageGroup' }
    $f.FlagHit = $hits -join ','
}
Write-Host "Flagged accounts: $($flags.Count)"

#endregion

#region Pass 2: logon activity for flagged accounts ----------------------------

$logons = New-Object System.Collections.Generic.List[object]
if (-not $SkipLogonActivity -and $flags.Count -gt 0) {
    $logonXPath = "*[System[$secAudit and (EventID=4624 or EventID=4625 or EventID=4648 or EventID=4672 or EventID=4768 or EventID=4769 or EventID=4771 or EventID=4776) and $timeFilter]]"
    # Property index of the account name(s) for each event ID (cheap pre-filter before parsing the XML)
    $nameIdx = @{ 4624 = @(5); 4625 = @(5); 4648 = @(1, 5); 4672 = @(1); 4768 = @(0); 4769 = @(0); 4771 = @(0); 4776 = @(1) }
    $desc    = @{ 4624 = 'Logon'; 4625 = 'Logon failed'; 4648 = 'Explicit credential logon'; 4672 = 'Admin privileges assigned';
                  4768 = 'Kerberos TGT request'; 4769 = 'Kerberos service ticket'; 4771 = 'Kerberos pre-auth failed'; 4776 = 'NTLM validation' }
    $secFiles = @($toQuery | Where-Object { -not $_.Log -or $secLogs -contains $_.Log })
    Write-Host "Pass 2: logon activity for $($flags.Count) flagged account(s) across $($secFiles.Count) Security log file(s). This can take a while on large logs..."

    $fi = 0
    foreach ($c in $secFiles) {
        $fi++
        Write-Progress -Activity 'Pass 2: logon activity' -Status "$fi / $($secFiles.Count): $($c.File)" -PercentComplete (($fi / [math]::Max(1, $secFiles.Count)) * 100)
        # Streamed so millions of logon events never sit in memory; 'return' skips to the next event
        Invoke-EvtxQuery $c.File $logonXPath | ForEach-Object {
            $e = $_
            $hit = $null
            foreach ($i in $nameIdx[$e.Id]) {
                if ($e.Properties.Count -le $i) { continue }
                $v = [string]$e.Properties[$i].Value
                if ($v.Contains('@')) { $v = $v.Split('@')[0] }
                if ($v.Contains('\')) { $v = $v.Split('\')[-1] }
                $v = $v.ToLowerInvariant()
                if ($flags.ContainsKey($v)) { $hit = $v; break }
            }
            if (-not $hit) { return }

            $ev = ConvertFrom-EventRecord $e $c.File
            $d  = $ev.Data
            $lt = $d['LogonType']
            $sev = 'Info'
            if ($e.Id -eq 4624 -and $lt -eq '10') { $sev = 'High' }
            elseif ($e.Id -in 4648, 4672) { $sev = 'Medium' }
            elseif ($e.Id -eq 4769 -and $d['TicketEncryptionType'] -eq '0x17') { $sev = 'Medium' }
            elseif ($e.Id -in 4625, 4771 -or ($e.Id -eq 4776 -and $d['Status'] -and $d['Status'] -ne '0x0')) { $sev = 'Low' }

            $status = @($d['Status'], $d['SubStatus'], $d['FailureReason']) | Where-Object { Test-Set $_ }
            $logons.Add([pscustomobject][ordered]@{
                Severity      = $sev
                TimeLocal     = $ev.Time.ToString('yyyy-MM-dd HH:mm:ss')
                TimeUtc       = $ev.Time.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss')
                DC            = $ev.DC
                EventId       = $e.Id
                Event         = $desc[$e.Id]
                Account       = $hit
                LogonType     = $(if ($lt) { "$lt $($LogonTypeNames[$lt])" } else { '' })
                SourceIp      = $d['IpAddress']
                Workstation   = $(if (Test-Set $d['WorkstationName']) { $d['WorkstationName'] } else { $d['Workstation'] })
                Status        = ($status -join ' / ')
                Service       = $d['ServiceName']
                TicketEncType = $d['TicketEncryptionType']
                TargetAccount = $(if ($e.Id -eq 4648) { Format-Acct $d['TargetDomainName'] $d['TargetUserName'] } else { '' })
                TargetServer  = $d['TargetServerName']
                Process       = $d['ProcessName']
                AuthPackage   = $d['AuthenticationPackageName']
                SourceFile    = $c.File
                SortTime      = $ev.Time
            })
        }
    }
    Write-Progress -Activity 'Pass 2: logon activity' -Completed
    Write-Host "Pass 2: $($logons.Count) logon/Kerberos event(s) for flagged accounts."
}

$logonSummary = @($logons | Group-Object Account | ForEach-Object {
    $g = $_.Group
    $ips = @($g | Where-Object { (Test-Set $_.SourceIp) -and $_.SourceIp -notin '::1', '127.0.0.1' } | Group-Object SourceIp | Sort-Object Count -Descending | Select-Object -First 15 | ForEach-Object { "$($_.Name) ($($_.Count))" })
    $wks = @($g | Where-Object { Test-Set $_.Workstation } | Group-Object Workstation | Sort-Object Count -Descending | Select-Object -First 10 | ForEach-Object { $_.Name })
    [pscustomobject][ordered]@{
        Account          = $_.Name
        Logons           = @($g | Where-Object { $_.EventId -eq 4624 }).Count
        RDPLogons        = @($g | Where-Object { $_.EventId -eq 4624 -and $_.LogonType -like '10 *' }).Count
        Failures         = @($g | Where-Object { $_.Severity -eq 'Low' }).Count
        ExplicitCreds    = @($g | Where-Object { $_.EventId -eq 4648 }).Count
        AdminLogons      = @($g | Where-Object { $_.EventId -eq 4672 }).Count
        TGTs             = @($g | Where-Object { $_.EventId -eq 4768 }).Count
        ServiceTickets   = @($g | Where-Object { $_.EventId -eq 4769 }).Count
        RC4Tickets       = @($g | Where-Object { $_.TicketEncType -eq '0x17' }).Count
        FirstSeen        = ($g | Sort-Object SortTime | Select-Object -First 1).TimeLocal
        LastSeen         = ($g | Sort-Object SortTime | Select-Object -Last 1).TimeLocal
        SourceIPs        = $ips -join ', '
        Workstations     = $wks -join ', '
        DCs              = (@($g.DC | Sort-Object -Unique) -join ', ')
    }
})

#endregion

#region Flagged account table ---------------------------------------------------

$byActor = @{}; $byTarget = @{}
foreach ($f in $findings) {
    $a = Get-NormName $f.Actor;  if ($a) { if (-not $byActor.ContainsKey($a))  { $byActor[$a]  = New-Object System.Collections.Generic.List[object] }; $byActor[$a].Add($f) }
    $t = Get-NormName $f.Target; if ($t) { if (-not $byTarget.ContainsKey($t)) { $byTarget[$t] = New-Object System.Collections.Generic.List[object] }; $byTarget[$t].Add($f) }
}
$flagTable = @(foreach ($n in ($flags.Keys | Sort-Object)) {
    $asActor  = @(if ($byActor.ContainsKey($n))  { $byActor[$n] })
    $asTarget = @(if ($byTarget.ContainsKey($n)) { $byTarget[$n] })
    $all = @($asActor + $asTarget | Sort-Object SortTime)
    [pscustomobject][ordered]@{
        Account         = $n
        Privileged      = $(if ($privAccounts.Contains($n)) { 'Yes' } else { '' })
        TriageTier      = $(if ($triageTier.ContainsKey($n)) { $triageTier[$n] } else { '' })
        Reasons         = ($flags[$n] -join '; ')
        TriageEvidence  = $(if ($triageEvidence.ContainsKey($n)) { (@($triageEvidence[$n]) | Select-Object -First 4) -join ' | ' } else { '' })
        EventsAsActor   = $asActor.Count
        EventsAsTarget  = $asTarget.Count
        FirstChange     = $(if ($all.Count) { $all[0].TimeLocal } else { '' })
        LastChange      = $(if ($all.Count) { $all[-1].TimeLocal } else { '' })
    }
})

#endregion

#region Output -----------------------------------------------------------------

$sorted   = @($findings | Sort-Object SortTime)
$critHigh = @($sorted | Where-Object { $_.Severity -in 'Critical', 'High' })

$sorted   | Select-Object * -ExcludeProperty SortTime | Export-Csv (Join-Path $OutputPath 'Timeline.csv') -NoTypeInformation -Encoding UTF8
$critHigh | Select-Object * -ExcludeProperty SortTime | Export-Csv (Join-Path $OutputPath 'Findings-CriticalHigh.csv') -NoTypeInformation -Encoding UTF8
$flagTable | Export-Csv (Join-Path $OutputPath 'FlaggedAccounts.csv') -NoTypeInformation -Encoding UTF8
$coverage  | Export-Csv (Join-Path $OutputPath 'LogCoverage.csv') -NoTypeInformation -Encoding UTF8
$corrOut = @($corr | Sort-Object @{ e = { if ($_.Tier -and $TierRank.ContainsKey($_.Tier)) { $TierRank[$_.Tier] } else { 9 } } }, TriageTimeUtc |
    Select-Object * -ExcludeProperty _T, _Ids, _Hits)
if ($haveTriage) {
    $corrOut | Export-Csv (Join-Path $OutputPath 'TriageCorrelation.csv') -NoTypeInformation -Encoding UTF8
    $dsaRows | Export-Csv (Join-Path $OutputPath 'DsaMapping.csv') -NoTypeInformation -Encoding UTF8
}
if ($logons.Count) {
    $logons | Sort-Object SortTime | Select-Object * -ExcludeProperty SortTime | Export-Csv (Join-Path $OutputPath 'LogonActivity.csv') -NoTypeInformation -Encoding UTF8
    $logonSummary | Export-Csv (Join-Path $OutputPath 'LogonSummary.csv') -NoTypeInformation -Encoding UTF8
}

# ---- HTML report
function ConvertTo-Section([string]$Title, $Rows, [string[]]$Props, [string]$Note = '') {
    $Rows = @($Rows)
    $h = "<h2>$([System.Net.WebUtility]::HtmlEncode($Title)) <span class='count'>($($Rows.Count))</span></h2>"
    if ($Note) { $h += "<p class='note'>$([System.Net.WebUtility]::HtmlEncode($Note))</p>" }
    if ($Rows.Count -eq 0) { return $h + '<p>None found.</p>' }
    $frag = ($Rows | Select-Object -First $MaxReportRows | ConvertTo-Html -Fragment -Property $Props) -join "`n"
    $frag = [regex]::Replace($frag, '<tr><td>(Critical|High|Medium)</td>', '<tr class="$1"><td>$1</td>')
    $frag = $frag -replace '<td>(NONE - window not covered|PARTIAL - gaps at window edges|NOT FOUND[^<]*|UNMAPPED[^<]*|No log coverage[^<]*|Not audited[^<]*)</td>', '<td class="bad">$1</td>'
    $frag = $frag -replace '<td>Corroborated</td>', '<td class="good">Corroborated</td>'
    if ($Rows.Count -gt $MaxReportRows) { $frag += "<p class='note'>Showing first $MaxReportRows of $($Rows.Count). See the CSV files for the rest.</p>" }
    return $h + $frag
}

$fp = 'Severity', 'TimeLocal', 'DC', 'EventId', 'Category', 'Summary', 'Details', 'FlagHit'
$sevCounts = foreach ($s in 'Critical', 'High', 'Medium', 'Low', 'Info') { [pscustomobject]@{ Severity = $s; Events = @($sorted | Where-Object Severity -eq $s).Count } }
$catCounts = @($sorted | Where-Object { $_.Severity -ne 'Info' } | Group-Object Category | Sort-Object Count -Descending | ForEach-Object { [pscustomobject]@{ Category = $_.Name; Events = $_.Count } })

$key = [ordered]@{
    'Accounts created'                    = @($sorted | Where-Object EventId -eq 4720).Count
    'Privileged group additions'          = @($sorted | Where-Object { $_.Category -eq 'Privileged group change' -and $_.EventId -in $GrpAdd }).Count
    'Privileged account password resets'  = @($sorted | Where-Object { $_.EventId -eq 4724 -and $_.Summary -like '*PRIVILEGED*' }).Count
    'Possible DCSync events'              = @($sorted | Where-Object EventId -eq 4662).Count
    'Log clearing events'                 = @($sorted | Where-Object { $_.EventId -in 1102, 104 }).Count
    'Services / scheduled tasks created'  = @($sorted | Where-Object { $_.EventId -in 7045, 4697, 4698 }).Count
    'Flagged accounts'                    = $flagTable.Count
}
if ($haveTriage) {
    $key['Triage changes matched to event logs']     = @($corr | Where-Object Status -eq 'Corroborated').Count
    $key['Triage changes with NO event-log evidence'] = @($corr | Where-Object Status -ne 'Corroborated').Count
    $key['Unmapped originating DSAs (DCShadow leads)'] = @($dsaRows | Where-Object { $_.Note -like 'UNMAPPED*' }).Count
}
$keyRows = foreach ($k in $key.Keys) { [pscustomobject]@{ Indicator = $k; Count = $key[$k] } }

$html = New-Object System.Text.StringBuilder
[void]$html.Append(@"
<!DOCTYPE html><html><head><meta charset="utf-8"><title>AD Event Review</title>
<style>
body{font-family:Segoe UI,Arial,sans-serif;font-size:13px;margin:24px;color:#222}
h1{margin-bottom:4px} h2{border-bottom:2px solid #444;padding-bottom:3px;margin-top:28px}
.count{color:#777;font-weight:normal;font-size:14px}
table{border-collapse:collapse;margin-bottom:12px;max-width:100%}
th,td{border:1px solid #ccc;padding:4px 6px;vertical-align:top;text-align:left}
th{background:#eee} td{word-break:break-word}
tr.Critical td{background:#f8d0d0} tr.High td{background:#fde3c8} tr.Medium td{background:#fff6cc}
td.bad{background:#f8d0d0;font-weight:bold} td.good{background:#d6f0d6} .note{color:#555;font-style:italic}
</style></head><body>
<h1>AD Event Review</h1>
<p>Window: <b>$($StartTime.ToString('yyyy-MM-dd HH:mm:ss'))</b> to <b>$($EndTime.ToString('yyyy-MM-dd HH:mm:ss'))</b> (local time on $env:COMPUTERNAME; UTC $startUtc to $endUtc)<br>
EVTX files: $($files.Count) &middot; DCs: $([System.Net.WebUtility]::HtmlEncode((@($coverage.DC | Where-Object { $_ } | Sort-Object -Unique) -join ', ')))
&middot; Triage intel: $(if ($haveTriage) { [System.Net.WebUtility]::HtmlEncode($TriageOutput) } else { 'none' }) &middot; Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')</p>
"@)

[void]$html.Append((ConvertTo-Section 'Key indicators' $keyRows 'Indicator', 'Count'))
[void]$html.Append((ConvertTo-Section 'Log coverage of the window' $coverageByLog 'DC', 'Log', 'Files', 'Oldest', 'Newest', 'Coverage' 'Anything other than Full means some of the window is missing from the logs you supplied. Gaps between files are not detected.'))
[void]$html.Append((ConvertTo-Section 'Events by severity' $sevCounts 'Severity', 'Events'))
[void]$html.Append((ConvertTo-Section 'Critical and High findings' $critHigh $fp))
if ($haveTriage) {
    $cp = 'Source', 'TriageTimeUtc', 'Object', 'Kind', 'Tier', 'Change', 'Status', 'Actors', 'DCs', 'EventIds', 'EventTimes', 'OriginatingDSA'
    [void]$html.Append((ConvertTo-Section 'Triage changes with NO event-log evidence' ($corrOut | Where-Object Status -ne 'Corroborated') $cp `
        'Changes ad_triage.py found in AD with no matching log entry. The Status column says why: no log coverage, not audited, or not found even though logs cover that time (worst case: the change went around auditing, e.g. DCShadow).'))
    [void]$html.Append((ConvertTo-Section 'Triage changes matched to event logs (who made each change)' ($corrOut | Where-Object Status -eq 'Corroborated') $cp))
    [void]$html.Append((ConvertTo-Section 'Originating DSA invocationId to DC mapping' $dsaRows 'Severity', 'InvocationId', 'MappedDCs', 'FirstSeenInWindow', 'ChangesInWindow', 'Corroborated', 'NotCorroborated', 'FirstSeen', 'LastSeen', 'Note' `
        'Mapped from matched events. Confirm each one against the nTDSDSA invocationIds of your real DCs (Get-ADDomainController / repadmin /showrepl). A restored DC gets a new invocationId, so expect one new ID for it.'))
}
[void]$html.Append((ConvertTo-Section 'Privileged group changes' ($sorted | Where-Object { $_.Category -eq 'Privileged group change' -or ($_.EventId -eq 5136 -and $_.Summary -like 'Privileged group*') -or ($_.Category -in 'Group deleted', 'Group changed' -and $_.Severity -in 'Critical', 'High') }) $fp))
[void]$html.Append((ConvertTo-Section 'Accounts created, deleted, renamed or given SID history' ($sorted | Where-Object { $_.EventId -in 4720, 4726, 4781, 4765, 4766, 4741 }) $fp))
[void]$html.Append((ConvertTo-Section 'Changes to privileged or flagged accounts' ($sorted | Where-Object { $_.EventId -in 4722, 4723, 4724, 4725, 4738, 4767 -and ($_.Summary -like '*PRIVILEGED*' -or $_.FlagHit -like '*Target*') }) $fp))
[void]$html.Append((ConvertTo-Section 'Possible DCSync (replication by non-DC accounts)' ($sorted | Where-Object EventId -eq 4662) $fp))
[void]$html.Append((ConvertTo-Section 'Directory changes (Medium and above)' ($sorted | Where-Object { $_.EventId -in 5136, 5137, 5138, 5141 -and $_.Severity -in 'Critical', 'High', 'Medium' }) $fp))
[void]$html.Append((ConvertTo-Section 'Persistence and defence evasion (services, tasks, log clearing, audit/domain/trust policy, DSRM)' ($sorted | Where-Object { $_.EventId -in 7045, 4697, 4698, 4699, 4702, 1102, 104, 4719, 4739, 4713, 4706, 4707, 4716, 4794 }) $fp))
[void]$html.Append((ConvertTo-Section 'Flagged accounts' $flagTable 'Account', 'Privileged', 'TriageTier', 'Reasons', 'TriageEvidence', 'EventsAsActor', 'EventsAsTarget', 'FirstChange', 'LastChange'))
if (-not $SkipLogonActivity) {
    [void]$html.Append((ConvertTo-Section 'Logon activity of flagged accounts (summary)' $logonSummary 'Account', 'Logons', 'RDPLogons', 'Failures', 'ExplicitCreds', 'AdminLogons', 'TGTs', 'ServiceTickets', 'RC4Tickets', 'FirstSeen', 'LastSeen', 'SourceIPs', 'Workstations', 'DCs'))
    [void]$html.Append((ConvertTo-Section 'Notable logons (RDP, explicit credentials, RC4 tickets)' ($logons | Where-Object { $_.Severity -in 'High', 'Medium' -and $_.EventId -ne 4672 } | Sort-Object SortTime) 'Severity', 'TimeLocal', 'DC', 'Event', 'Account', 'LogonType', 'SourceIp', 'Workstation', 'TargetAccount', 'TargetServer', 'Service', 'TicketEncType', 'Process'))
}
[void]$html.Append((ConvertTo-Section 'Categories (excluding Info)' $catCounts 'Category', 'Events'))
[void]$html.Append('</body></html>')

$reportPath = Join-Path $OutputPath 'Report.html'
[System.IO.File]::WriteAllText($reportPath, $html.ToString(), (New-Object System.Text.UTF8Encoding($true)))

#endregion

Write-Host ''
Write-Host 'Done.' -ForegroundColor Green
$keyRows | Format-Table -AutoSize | Out-Host
Write-Host "Report : $reportPath"
Write-Host "CSVs   : $OutputPath"
