#Requires -Version 7.2
<#
.SYNOPSIS
    Cloud account compromise triage for Microsoft 365 / Entra ID exports.

.DESCRIPTION
    Point at a directory of CSV exports. Files are identified by their header row (file names don't matter,
    except where Microsoft uses identical headers - see NOTES). Every file is parsed in parallel, merged,
    de-duplicated, attributed to the threat actor (TA) by IP / CIDR and by session + token pivot, then summarised.

    Supported exports (any number of files of each, overlapping chunks are fine):
      Entra sign-ins       : Interactive, NonInteractive, Application, MSI  (+ AuthDetails for Interactive/NonInteractive)
      Entra audit logs     : flattened CSV (Target1..3 / ModifiedProperty / AdditionalDetail columns)
      Purview / UAL        : "Audit log export by user" (AuditData JSON column) and the flattened Purview export
      Defender XDR         : Identity timeline export, Device timeline export

    Source-of-truth order:
      Sign-ins            -> Entra sign-in logs
      Directory changes   -> Entra audit logs
      File / mail / Teams -> Purview UAL
      Identity timeline   -> SUPPLEMENTAL ONLY. An identity event is used only if no primary record matches it
                             on IP within +/- CorrelationSeconds. Alerts are always kept.
      Device timeline     -> endpoint context (TA IP and IOC domain hits)

    Outputs (in -OutputPath):
      Dashboard.html                 Self-contained offline dashboard (SVG charts, no internet needed)
      Summary.txt                    Critical findings + headline numbers
      KeyEvents_Timeline.csv         DateTime,EventHeader,EventDescription,Tags  (dfir_timeline_generator format)
      Entities.csv                   Entity,RealEmail,SpoofedEmails              (dfir_timeline_generator format)
      00_Coverage*.csv               Time range covered per log type / per file, gaps, dedupe stats, parse issues
      01..20_*.csv                   The reports (sign-ins, IPs, data accessed, downloads, exfil, changes, MFA, devices, apps ...)
      Triage.xlsx                    Every report as a tab (only if the ImportExcel module is installed)

.PARAMETER EvidencePath
    Folder containing the CSV exports. Searched recursively.

.PARAMETER ThreatIPs
    TA IPs / CIDRs (IPv4 or IPv6). Either values (-ThreatIPs 1.2.3.4,5.6.7.0/24) or a path to a text file
    (one per line, commas also OK, '#' comments allowed).

.PARAMETER TargetUser
    Optional. Compromised UPN(s). If omitted, compromised accounts are derived from TA-attributed activity.

.PARAMETER IncidentStart / IncidentEnd
    Optional. Incident window, interpreted in -TimeZone. e.g. '2026-11-30 08:00'. Default = full data range.

.PARAMETER TimeZone
    Display time zone for reports and the timeline, and the zone the incident window is given in. All analysis is UTC internally.

.PARAMETER DefenderTimeZone
    Time zone the Defender portal was set to when the Identity / Device timelines were exported.
    (Values that carry an explicit offset or 'Z' are honoured as-is.)

.PARAMETER IocDomains
    Optional phishing domains / URLs fragments to hunt for in the device timeline and UAL.

.PARAMETER TimelineGeneratorPath
    Optional. Folder containing Generate-Timeline.ps1 from informalsecurity/dfir_timeline_generator.
    If given, the HTML timeline is generated automatically.

.EXAMPLE
    .\Invoke-CloudCompromiseTriage.ps1 -EvidencePath D:\Case123 -ThreatIPs D:\Case123\ta_ips.txt `
        -TargetUser jdoe@contoso.com -IncidentStart '2026-11-30 00:00' -IncidentEnd '2026-12-05 23:59'

.NOTES
    * Interactive vs NonInteractive sign-ins (and Application vs MSI) have identical headers. They are told apart by
      file or parent-folder name (Microsoft default names: InteractiveSignIns_*, NonInteractiveSignIns_*,
      ApplicationSignIns_*, MSISignIns_*). AuthDetails rows are joined to sign-ins by Request ID.
    * Files re-saved from Excel: encoding is auto-detected (UTF-8/UTF-16 BOM, else strict UTF-8, else -LegacyCodePage,
      437 = "CSV (MS-DOS)"). Excel-reformatted dates are parsed (US M/d/yyyy). Rows that lost their seconds are counted
      as LowPrecision in the coverage report. AuditData JSON that Excel truncated at 32,767 chars is salvaged field-by-field.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$EvidencePath,
    [Parameter(Mandatory)][string[]]$ThreatIPs,
    [string[]]$TargetUser,
    [string]$IncidentStart,
    [string]$IncidentEnd,
    [string]$TimeZone = 'Eastern Standard Time',
    [string]$DefenderTimeZone = 'Eastern Standard Time',
    [string]$OutputPath,
    [int]$ThrottleLimit = [Environment]::ProcessorCount,
    [int]$BurstGapMinutes = 30,
    [int]$CorrelationSeconds = 120,
    [int]$GapThresholdHours = 24,
    [int]$LegacyCodePage = 437,
    [string[]]$IocDomains,
    [switch]$NoSessionPivot,
    [switch]$ExportAllEvents,
    [switch]$LlmKeepFileNames,
    [switch]$LlmKeepSubjects,
    [string]$TimelineGeneratorPath
)

$ErrorActionPreference = 'Stop'
$ScriptStart = [Diagnostics.Stopwatch]::StartNew()

#region ---------------------------------------------------------------- Worker library (loaded in every parallel runspace)
$WorkerLib = @'
Add-Type -AssemblyName Microsoft.VisualBasic -ErrorAction SilentlyContinue
$script:Inv   = [Globalization.CultureInfo]::InvariantCulture
$script:EnUs  = [Globalization.CultureInfo]::GetCultureInfo('en-US')
$script:UtcTz = [TimeZoneInfo]::Utc
$script:DtStyle = [Globalization.DateTimeStyles]::AllowWhiteSpaces
$script:DtFormats = [string[]]@(
    'yyyy-MM-ddTHH:mm:ss.FFFFFFF','yyyy-MM-ddTHH:mm:ss','yyyy-MM-dd HH:mm:ss.FFFFFFF','yyyy-MM-dd HH:mm:ss','yyyy-MM-dd HH:mm','yyyy-MM-ddTHH:mm',
    'M/d/yyyy h:mm:ss tt','M/d/yyyy h:mm:ss.FFF tt','M/d/yyyy H:mm:ss','M/d/yyyy H:mm:ss.FFF','M/d/yyyy H:mm','M/d/yyyy h:mm tt',
    'MMM d, yyyy h:mm:ss tt','MMM d, yyyy h:mm:ss.FFF tt','MMM d, yyyy H:mm:ss','MMM d, yyyy h:mm tt','MMM d, yyyy HH:mm',
    'MMM d yyyy h:mm:ss tt','d MMM yyyy HH:mm:ss','dddd, MMMM d, yyyy h:mm:ss tt','yyyy/MM/dd HH:mm:ss')

class CctEv {
    [datetime]$TimeUtc; [string]$Source; [string]$Kind; [string]$Category; [string]$Operation; [string]$User; [string]$IP = ''; [string]$Location
    [string]$Application; [string]$Resource; [string]$Status; [string]$Workload; [string]$Object; [string]$Path; [string]$Detail
    [string]$SessionId; [string]$TokenId; [string]$CorrelationId; [string]$RequestId; [string]$UserAgent; [string]$DeviceId
    [int]$ItemCount = 1; [string]$Key; [string]$SourceFile; [bool]$LowPrecision
    [string]$Attribution = ''; [bool]$InWindow; [bool]$InScope; [string]$Supplemental = ''; [hashtable]$X; [datetime]$LocalTime; [string]$Exposure
}
function New-EvObject { [CctEv]::new() }

function ConvertTo-UtcTime {
    param($Value, [TimeZoneInfo]$AssumeTz)
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetime]) {
        if ($Value.Kind -eq 'Utc') { return $Value }
        if ($Value.Kind -eq 'Local') { return $Value.ToUniversalTime() }
        return [datetime]::SpecifyKind($Value, 'Utc')
    }
    $s = ([string]$Value).Trim()
    if ($s.Length -lt 6) { return $null }
    if ($s -match '(Z|[+-]\d\d:?\d\d)$' -and $s -match '\d:\d\d') {
        $dto = [DateTimeOffset]::MinValue
        if ([DateTimeOffset]::TryParse($s, $script:Inv, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$dto)) { return $dto.UtcDateTime }
    }
    $dt = [datetime]::MinValue
    if ([datetime]::TryParseExact($s, $script:DtFormats, $script:Inv, $script:DtStyle, [ref]$dt) -or
        [datetime]::TryParse($s, $script:EnUs, $script:DtStyle, [ref]$dt)) {
        $dt = [datetime]::SpecifyKind($dt, 'Unspecified')
        if ($AssumeTz.Id -eq 'UTC' -or $AssumeTz.BaseUtcOffset -eq [TimeSpan]::Zero -and -not $AssumeTz.SupportsDaylightSavingTime) {
            return [datetime]::SpecifyKind($dt, 'Utc')
        }
        try { return [TimeZoneInfo]::ConvertTimeToUtc($dt, $AssumeTz) }
        catch { return [datetime]::SpecifyKind($dt.Subtract($AssumeTz.BaseUtcOffset), 'Utc') }   # invalid local time at DST jump
    }
    return $null
}

function Test-HasSeconds([string]$s) { return ($s -match '\d:\d\d:\d\d') }

function ConvertTo-NormIp {
    param([string]$s)
    if ([string]::IsNullOrWhiteSpace($s)) { return '' }
    $s = $s.Trim().Trim('"')
    if ($s.StartsWith('[')) { $e = $s.IndexOf(']'); if ($e -gt 0) { $s = $s.Substring(1, $e - 1) } }
    elseif ($s -match '^\d{1,3}(\.\d{1,3}){3}:\d+$') { $s = $s.Substring(0, $s.LastIndexOf(':')) }
    $ip = $null
    if ([System.Net.IPAddress]::TryParse($s, [ref]$ip)) {
        if ($ip.IsIPv4MappedToIPv6) { $ip = $ip.MapToIPv4() }
        return $ip.ToString()
    }
    return $s
}

function Get-RowHash([string[]]$Fields) {
    return [Convert]::ToHexString([Security.Cryptography.SHA1]::HashData([Text.Encoding]::UTF8.GetBytes(($Fields -join [char]31))))
}

function Get-FileEncodingGuess {
    param([string]$Path, [int]$CodePage)
    $fs = [IO.File]::OpenRead($Path)
    try {
        $buf = [byte[]]::new([Math]::Min(1048576, [int][Math]::Max(1, $fs.Length)))
        $n = $fs.Read($buf, 0, $buf.Length)
    } finally { $fs.Dispose() }
    if ($n -ge 3 -and $buf[0] -eq 0xEF -and $buf[1] -eq 0xBB -and $buf[2] -eq 0xBF) { return [Text.UTF8Encoding]::new($false) }
    if ($n -ge 2 -and $buf[0] -eq 0xFF -and $buf[1] -eq 0xFE) { return [Text.Encoding]::Unicode }
    if ($n -ge 2 -and $buf[0] -eq 0xFE -and $buf[1] -eq 0xFF) { return [Text.Encoding]::BigEndianUnicode }
    $strict = [Text.UTF8Encoding]::new($false, $true)
    try {
        # trim a possibly split multi-byte char at the end of the sample
        $len = $n; while ($len -gt 0 -and $n -eq $buf.Length -and ($buf[$len - 1] -band 0xC0) -eq 0x80) { $len-- }
        if ($len -gt 0 -and $n -eq $buf.Length -and $buf[$len - 1] -ge 0xC0) { $len-- }
        [void]$strict.GetString($buf, 0, $len)
        return [Text.UTF8Encoding]::new($false)
    } catch { return [Text.Encoding]::GetEncoding($CodePage) }
}

function Get-NormalizedHeader([string[]]$Raw) {
    $seen = @{}; $out = [string[]]::new($Raw.Count)
    for ($i = 0; $i -lt $Raw.Count; $i++) {
        $h = ($Raw[$i] -replace '^\uFEFF', '' -replace '\s+', ' ').Trim()
        if ($h -eq '') { $h = "Column_$i" }
        if ($seen.ContainsKey($h)) { $seen[$h]++; $h = "$($h)_$($seen[$h])" } else { $seen[$h] = 1 }
        $out[$i] = $h
    }
    return $out
}

function Get-EvidenceType {
    param([string[]]$Header, [string]$Path)
    $hs = [Collections.Generic.HashSet[string]]::new([string[]]$Header, [StringComparer]::OrdinalIgnoreCase)
    $hint = (Split-Path (Split-Path $Path -Parent) -Leaf) + '/' + [IO.Path]::GetFileName($Path)
    $nonInt = $hint -match 'non[-_ ]?interactive'
    if ($hs.Contains('Authentication method') -and $hs.Contains('Request ID') -and $hs.Contains('Succeeded')) {
        if ($nonInt) { return 'AuthDetails-NonInteractive' } else { return 'AuthDetails-Interactive' } }
    if ($hs.Contains('Date (UTC)') -and $hs.Contains('Session ID') -and $hs.Contains('User agent')) {
        if ($nonInt) { return 'SignIn-NonInteractive' } else { return 'SignIn-Interactive' } }
    if ($hs.Contains('Service principal ID') -and $hs.Contains('Credential key ID')) {
        if ($hint -match 'msi|managed[-_ ]?identit') { return 'SignIn-MSI' } else { return 'SignIn-Application' } }
    if ($hs.Contains('ActorUserPrincipalName') -and $hs.Contains('Activity')) { return 'EntraAudit' }
    if ($hs.Contains('AuditData') -and $hs.Contains('RecordId')) { return 'UAL-AuditData' }
    if ($hs.Contains('RecordId') -and $hs.Contains('Operation') -and ($hs.Contains('Workload') -or $hs.Contains('CreationTime'))) { return 'UAL-Flat' }
    if ($hs.Contains('Source table') -and $hs.Contains('Title')) { return 'IdentityTimeline' }
    if ($hs.Contains('Machine Id') -and $hs.Contains('Action Type')) { return 'DeviceTimeline' }
    return 'Unknown'
}

function Get-HV {
    param($h, [string[]]$Names)
    if ($null -eq $h -or $h -isnot [Collections.IDictionary]) { return $null }
    foreach ($n in $Names) {
        if ($h.Contains($n)) { $v = $h[$n]; if ($null -ne $v -and "$v" -ne '') { return $v } }
    }
    return $null
}

function ConvertFrom-SalvagedJson([string]$Json) {
    # Excel truncates cells at 32,767 chars - pull every "key":"value" / "key":number pair we can still read
    $h = [hashtable]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($m in [regex]::Matches($Json, '"(\w+)"\s*:\s*(?:"((?:[^"\\]|\\.)*)"|(-?\d+(?:\.\d+)?|true|false))')) {
        $k = $m.Groups[1].Value
        if (-not $h.ContainsKey($k)) { $h[$k] = if ($m.Groups[2].Success) { [regex]::Unescape($m.Groups[2].Value) } else { $m.Groups[3].Value } }
    }
    # session ids live inside AppAccessContext - expose them at the top level
    if ($h.ContainsKey('AADSessionId') -or $h.ContainsKey('UniqueTokenId')) {
        $h['AppAccessContext'] = @{ AADSessionId = $h['AADSessionId']; UniqueTokenId = $h['UniqueTokenId'] }
    }
    return $h
}

function Format-NameValues($arr, [int]$Max = 400) {
    if ($null -eq $arr) { return '' }
    $parts = foreach ($p in @($arr)) {
        if ($p -is [Collections.IDictionary]) {
            $n = $p['Name']; $v = $p['Value']
            if ($null -eq $v -and $p.Contains('NewValue')) { $v = "$($p['OldValue']) -> $($p['NewValue'])" }
            $vs = "$v"; if ($vs.Length -gt $Max) { $vs = $vs.Substring(0, $Max) + '...' }
            "$n=$vs"
        } else { "$p" }
    }
    return ($parts -join '; ')
}

$script:BulkOps = [Collections.Generic.HashSet[string]]::new([string[]]@(
    'FileAccessed','FileAccessedExtended','FilePreviewed','PageViewed','PageViewedExtended','FileDownloaded','FileSyncDownloadedFull',
    'FileSyncDownloadedPartial','MailItemsAccessed','ListViewed','ListItemViewed','MessageRead','MessagesListed','ChatRetrieved',
    'FileModified','FileModifiedExtended','FileUploaded','SearchQueryInitiatedExchange','SearchQueryInitiatedSharePoint','UserLoggedIn','MailboxLogin'),
    [StringComparer]::OrdinalIgnoreCase)

function ConvertFrom-UalHashtable {
    # hot path: avoid helper calls (PowerShell function calls cost ~30us each)
    param($h, $FallbackTime, [string]$FallbackOp, [string]$FallbackUser, [string]$RecordId, [string]$SourceName, [string]$RawJson, [hashtable]$IpCache)
    if ($null -eq $h) { $h = @{} }
    $e = [CctEv]::new()
    $tRaw = $h['CreationTime']
    $t = $null
    if ($tRaw -is [datetime]) { $t = if ($tRaw.Kind -eq 'Local') { $tRaw.ToUniversalTime() } else { [datetime]::SpecifyKind($tRaw, 'Utc') } }
    elseif ($tRaw) { $t = ConvertTo-UtcTime $tRaw $script:UtcTz; if ($t -and "$tRaw" -notmatch '\d:\d\d:\d\d') { $e.LowPrecision = $true } }
    if ($null -eq $t -and $FallbackTime) { $t = ConvertTo-UtcTime $FallbackTime $script:UtcTz; $e.LowPrecision = "$FallbackTime" -notmatch '\d:\d\d:\d\d' }
    if ($null -eq $t) { return $null }
    $e.TimeUtc = $t; $e.Kind = 'UAL'; $e.Source = $SourceName
    $op = [string]$h['Operation']; if (-not $op) { $op = $FallbackOp }
    $e.Operation = $op
    $u = [string]$h['UserId']; if (-not $u) { $u = $FallbackUser }
    $e.User = $u
    $e.Workload = [string]$h['Workload']
    $rawIp = [string]($h['ClientIP'] ?? $h['ClientIPAddress'] ?? $h['ActorIpAddress'] ?? $h['ClientIp'] ?? $h['SenderIp'])
    if ($rawIp) { $ip = $IpCache[$rawIp]; if ($null -eq $ip) { $ip = ConvertTo-NormIp $rawIp; $IpCache[$rawIp] = $ip }; $e.IP = $ip }
    $e.UserAgent = [string]($h['UserAgent'] ?? $h['ClientInfoString'])
    $aac = $h['AppAccessContext']
    if ($aac -is [Collections.IDictionary]) {
        $e.SessionId = [string]$aac['AADSessionId']; $e.TokenId = [string]$aac['UniqueTokenId']
        $e.Application = [string]($aac['ClientAppName'] ?? $aac['ClientAppId'])
    }
    if (-not $e.SessionId) { $e.SessionId = [string]$h['AADSessionId'] }
    if (-not $e.Application) { $e.Application = [string]($h['ApplicationDisplayName'] ?? $h['ClientAppName'] ?? $h['AppId'] ?? $h['ClientAppId'] ?? $h['ApplicationId']) }
    $e.CorrelationId = [string]$h['CorrelationId']
    $e.DeviceId = [string]($h['DeviceDisplayName'] ?? $h['DeviceId'])
    $x = [hashtable]::new([StringComparer]::OrdinalIgnoreCase)
    $x['RecordType'] = [string]$h['RecordType']; $x['RecordId'] = $RecordId
    if ($e.Workload -eq 'Exchange') {
        $mo = [string]($h['MailboxOwnerUPN']); if ($mo) { $x['MailboxOwner'] = $mo }
        $lt = [string]$h['LogonType']; if ($lt) { $x['LogonType'] = switch ($lt) { '0' { 'Owner' } '1' { 'Admin' } '2' { 'Delegate' } '3' { 'Transport' } '4' { 'SystemService' } '6' { 'DelegatedAdmin' } default { $lt } } }
    }
    $detail = ''

    $fileName = [string]$h['SourceFileName']; $objId = [string]$h['ObjectId']
    if ($fileName) {
        $site = [string]$h['SiteUrl']; $rel = [string]$h['SourceRelativeUrl']
        $e.Object = $fileName
        $e.Path = if ($objId) { $objId } elseif ($site) { $site.TrimEnd('/') + '/' + $rel.Trim('/') + '/' + $fileName } else { $rel }
        $x['SiteUrl'] = $site; $x['Folder'] = $rel; $x['FileExt'] = [string]$h['SourceFileExtension']
    } elseif ($objId) { $e.Object = $objId; $e.Path = $objId }

    if (-not $script:BulkOps.Contains($op) -or $op -eq 'MailItemsAccessed') {
        # richer (slower) extraction only for the low-volume operations
        if ($op -eq 'MailItemsAccessed') {
            $mat = ''
            foreach ($p in @($h['OperationProperties'])) {
                if ($p -isnot [Collections.IDictionary]) { continue }
                if ($p['Name'] -eq 'MailAccessType') { $mat = [string]$p['Value'] }
                elseif ($p['Name'] -eq 'IsThrottled' -and "$($p['Value'])" -match '(?i)true') { $x['Throttled'] = $true }
            }
            if (-not $mat) { $mat = [string]$h['MailAccessType'] }
            $x['MailAccessType'] = $mat
            $paths = [Collections.Generic.HashSet[string]]::new(); $items = 0; $bytes = 0L; $msgs = [Collections.Generic.List[string]]::new()
            foreach ($fo in @($h['Folders'])) {
                if ($fo -isnot [Collections.IDictionary]) { continue }
                $fp = [string]$fo['Path']; [void]$paths.Add($fp)
                foreach ($it in @($fo['FolderItems'])) {
                    if ($null -eq $it) { continue }
                    $items++
                    if ($it -is [Collections.IDictionary]) {
                        $sz = if ($it['SizeInBytes']) { [long]$it['SizeInBytes'] } else { 0L }; $bytes += $sz
                        $mid = [string]$it['InternetMessageId']; if ($mid) { $msgs.Add("$fp`t$mid`t$sz") }
                    }
                }
            }
            if ($msgs.Count) { $x['Msgs'] = $msgs.ToArray() }
            if ($items -eq 0 -and $h['OperationCount']) { $items = [int]$h['OperationCount'] }
            if ($items -eq 0) { $items = 1 }
            $e.ItemCount = $items
            $x['Folders'] = $paths -join '; '; $x['Bytes'] = $bytes
            $e.Object = $x['Folders']
            $detail = "MailAccessType=$mat; Items=$items; Folders=$($x['Folders'])"
        } else {
            $parts = [Collections.Generic.List[string]]::new()
            $item = $h['Item']
            if ($item -is [Collections.IDictionary]) {
                $x['Subject'] = [string]$item['Subject']
                $pf = $item['ParentFolder']; if ($pf -is [Collections.IDictionary]) { $x['Folder'] = [string]$pf['Path'] }
                if ($x['Subject']) { $e.Object = $x['Subject']; $parts.Add("Subject=$($x['Subject'])") }
                $imid = [string]$item['InternetMessageId']; if ($imid -and $op -match '^(MessageBind|MailItemsAccessed)$') { $x['Msgs'] = @("$($x['Folder'])`t$imid`t$([long]$item['SizeInBytes'])") }
            }
            $aff = $h['AffectedItems']
            if ($null -ne $aff) {
                $subs = foreach ($a in @($aff)) { if ($a -is [Collections.IDictionary]) { [string]$a['Subject'] } }
                $e.ItemCount = [Math]::Max(1, @($aff).Count)
                $x['Subject'] = (@($subs) | Select-Object -First 10) -join ' | '
                $e.Object = $x['Subject']
                $parts.Add("Items=$($e.ItemCount); Subjects=$($x['Subject'])")
            }
            $fld = $h['Folder']; if ($fld -is [Collections.IDictionary] -and -not $x['Folder']) { $x['Folder'] = [string]$fld['Path'] }
            if ($h['Parameters']) { $x['Params'] = Format-NameValues $h['Parameters']; $parts.Add("Parameters: $($x['Params'])") }
            if ($h['OperationProperties']) { $x['OpProps'] = Format-NameValues $h['OperationProperties']; $parts.Add("Properties: $($x['OpProps'])") }
            if ($h['ModifiedProperties']) { $x['ModProps'] = Format-NameValues $h['ModifiedProperties']; $parts.Add("Modified: $($x['ModProps'])") }
            $tgt = [string]$h['TargetUserOrGroupName']; if ($tgt) { $x['ShareTarget'] = $tgt; $parts.Add("SharedWith=$tgt ($([string]$h['TargetUserOrGroupType']))") }
            if ($h['Target'] -and $e.Workload -eq 'AzureActiveDirectory') {
                $x['Targets'] = (@($h['Target']) | ForEach-Object { if ($_ -is [Collections.IDictionary]) { [string]$_['ID'] } }) -join '; '
            }
            if ($op -eq 'CopilotInteraction') {
                $ced = $h['CopilotEventData']
                if ($ced -is [Collections.IDictionary]) { $res = @($ced['AccessedResources']); $e.ItemCount = [Math]::Max(1, $res.Count); $parts.Add("CopilotResources=$($res.Count)") }
            }
            if ($RawJson) { $x['AuditData'] = if ($RawJson.Length -gt 8000) { $RawJson.Substring(0, 8000) } else { $RawJson } }
            $detail = $parts -join ' | '
        }
    }
    $q = [string]($h['QueryText'] ?? $h['SearchQueryText']); if ($q) { $x['Query'] = $q; $e.Object = $q; $detail = "Query=$q" }
    $e.Detail = $detail
    $e.X = $x
    return $e
}

function Invoke-ParseEvidenceFile {
    param([string]$Path, [int]$CodePage, [string]$DefenderTzId)
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $r = [pscustomobject]@{
        Path = $Path; File = [IO.Path]::GetFileName($Path); Type = 'Unknown'; Rows = 0
        Events = [Collections.Generic.List[object]]::new(); AuthDetails = [Collections.Generic.List[object]]::new()
        Issues = [Collections.Generic.List[string]]::new(); BadTime = 0; LowPrecision = 0; BadJson = 0; Salvaged = 0
        Encoding = ''; Delimiter = ''; Seconds = 0; MinUtc = $null; MaxUtc = $null
    }
    $p = $null
    try {
        $enc = Get-FileEncodingGuess -Path $Path -CodePage $CodePage
        $r.Encoding = $enc.WebName
        $sr = [IO.StreamReader]::new($Path, $enc, $true); $first = $sr.ReadLine(); $sr.Dispose()
        if ($null -eq $first) { $r.Issues.Add('Empty file'); return $r }
        $delim = if ($first.Split("`t").Count -gt $first.Split(',').Count) { "`t" } else { ',' }
        $r.Delimiter = if ($delim -eq "`t") { 'TAB' } else { 'COMMA' }
        $p = [Microsoft.VisualBasic.FileIO.TextFieldParser]::new($Path, $enc, $true)
        $p.TextFieldType = [Microsoft.VisualBasic.FileIO.FieldType]::Delimited
        $p.SetDelimiters($delim); $p.HasFieldsEnclosedInQuotes = $true; $p.TrimWhiteSpace = $false
        $hdr = Get-NormalizedHeader ($p.ReadFields())
        $type = Get-EvidenceType -Header $hdr -Path $Path
        $r.Type = $type
        if ($type -eq 'Unknown') { $r.Issues.Add('Unrecognized header: ' + (($hdr | Select-Object -First 8) -join ' | ')); return $r }
        $ix = @{}; for ($i = 0; $i -lt $hdr.Count; $i++) { if (-not $ix.ContainsKey($hdr[$i])) { $ix[$hdr[$i]] = $i } }
        function I([string]$n) { if ($ix.ContainsKey($n)) { return $ix[$n] } else { return 99999 } }
        $defTz = [TimeZoneInfo]::FindSystemTimeZoneById($DefenderTzId)
        $utc = $script:UtcTz
        $ipc = @{}
        $src = $type

        # ---- column indexes per type
        switch -Wildcard ($type) {
            'SignIn-Interactive*' { $isUser = $true } 'SignIn-NonInteractive' { $isUser = $true }
            'SignIn-Application'  { $isUser = $false } 'SignIn-MSI' { $isUser = $false }
        }
        if ($type -like 'SignIn-*') {
            $c = @{}
            foreach ($n in 'Date (UTC)','Request ID','User agent','Correlation ID','User ID','User','Username','User type','Cross tenant access type',
                         'Incoming token type','Authentication Protocol','Unique token identifier','Original transfer method','Client credential type',
                         'Application','Application ID','Resource','Resource ID','Home tenant name','IP address','Location','Status','Sign-in error code',
                         'Failure reason','Client app','Device ID','Browser','Operating System','Compliant','Managed','Join Type',
                         'Multifactor authentication result','Multifactor authentication auth method','Multifactor authentication auth detail',
                         'Authentication requirement','Session ID','IP address (seen by resource)','Autonomous system number','Token issuer type',
                         'Conditional Access','Flagged for review','Service principal ID','Service principal name','Credential key ID','Credential thumbprint') { $c[$n] = I $n }
        } elseif ($type -like 'AuthDetails-*') {
            $c = @{}; foreach ($n in 'Request ID','Date','Authentication method','Authentication method detail','Succeeded','Result detail','Requirement') { $c[$n] = I $n }
        } elseif ($type -eq 'EntraAudit') {
            $c = @{}; foreach ($n in 'Date (UTC)','CorrelationId','Service','Category','Activity','Result','ResultReason','User Agent','ActorType','ActorDisplayName',
                                   'ActorObjectId','ActorUserPrincipalName','IPAddress','ActorServicePrincipalName') { $c[$n] = I $n }
            $tcols = foreach ($t in 1..9) { if ($ix.ContainsKey("Target$($t)Type") -or $ix.ContainsKey("Target$($t)DisplayName")) {
                        [pscustomobject]@{ T = $t; Type = I "Target$($t)Type"; Dn = I "Target$($t)DisplayName"; Oid = I "Target$($t)ObjectId"; Upn = I "Target$($t)UserPrincipalName"
                            Mods = @(foreach ($m in 1..20) { if ($ix.ContainsKey("Target$($t)ModifiedProperty$($m)Name")) { ,@((I "Target$($t)ModifiedProperty$($m)Name"), (I "Target$($t)ModifiedProperty$($m)OldValue"), (I "Target$($t)ModifiedProperty$($m)NewValue")) } }) } } }
            $acols = @(foreach ($a in 1..20) { if ($ix.ContainsKey("AdditionalDetail$($a)Key")) { ,@((I "AdditionalDetail$($a)Key"), (I "AdditionalDetail$($a)Value")) } })
        } elseif ($type -eq 'UAL-AuditData') {
            $c = @{}; foreach ($n in 'RecordId','CreationDate','RecordType','Operation','UserId','AuditData') { $c[$n] = I $n }
        } elseif ($type -eq 'UAL-Flat') {
            $c = @{}; foreach ($n in 'RecordId','CreationDate','Operation','UserId','Id') { $c[$n] = I $n }
            $flatCols = @(for ($i = 0; $i -lt $hdr.Count; $i++) { if ($hdr[$i] -notmatch '(\.\d+|_\d+)$' -and $hdr[$i] -notmatch '^Column_\d+$') { ,@($hdr[$i], $i) } })
        } elseif ($type -eq 'IdentityTimeline') {
            $c = @{}; foreach ($n in 'Time','Type','Title','Source provider account ID','Account display name','Source provider','IP address','Device','Risk/Severity','Location','Tags','Source table') { $c[$n] = I $n }
        } elseif ($type -eq 'DeviceTimeline') {
            $c = @{}; foreach ($n in 'Event Time','Machine Id','Computer Name','Action Type','File Name','Folder Path','Sha256','Process Command Line','Account Name',
                                   'Remote Url','Remote IP','Remote Port','Local IP','File Origin Url','File Origin IP','File Origin Referrer Url',
                                   'Initiating Process File Name','Initiating Process Command Line','Initiating Process Account Name','Report Id','Additional Fields',
                                   'Alert Ids','Categories','Severities','Protocol','Logon Type') { $c[$n] = I $n }
        }

        while (-not $p.EndOfData) {
            try { $f = $p.ReadFields() }
            catch [Microsoft.VisualBasic.FileIO.MalformedLineException] { $r.Issues.Add("Malformed CSV line $($p.ErrorLineNumber)"); continue }
            if ($null -eq $f -or $f.Count -eq 0 -or ($f.Count -eq 1 -and $f[0] -eq '')) { continue }
            $r.Rows++

            if ($type -like 'SignIn-*') {
                $ts = [string]$f[$c['Date (UTC)']]
                $t = ConvertTo-UtcTime $ts $utc
                if ($null -eq $t) { $r.BadTime++; continue }
                $e = New-EvObject
                $e.TimeUtc = $t; $e.LowPrecision = -not (Test-HasSeconds $ts); $e.Source = $src; $e.Kind = if ($isUser) { 'SignIn' } else { 'SPSignIn' }
                $e.Operation = 'Sign-in'; $e.Category = 'SignIn'
                $rawIp = [string]$f[$c['IP address']]; $ip = $ipc[$rawIp]; if ($null -eq $ip) { $ip = ConvertTo-NormIp $rawIp; $ipc[$rawIp] = $ip }
                $e.IP = $ip
                $e.User = if ($isUser) { [string]$f[$c['Username']] } else { [string]$f[$c['Service principal name']] }
                $e.Location = [string]$f[$c['Location']]; $e.Application = [string]$f[$c['Application']]; $e.Resource = [string]$f[$c['Resource']]
                $e.Status = [string]$f[$c['Status']]; $e.RequestId = [string]$f[$c['Request ID']]; $e.CorrelationId = [string]$f[$c['Correlation ID']]
                $e.SessionId = [string]$f[$c['Session ID']]; $e.TokenId = [string]$f[$c['Unique token identifier']]
                $e.UserAgent = [string]$f[$c['User agent']]; $e.DeviceId = [string]$f[$c['Device ID']]
                $x = [hashtable]::new([StringComparer]::OrdinalIgnoreCase)
                foreach ($n in 'User','User ID','Application ID','Resource ID','Sign-in error code','Failure reason','Client app','Browser','Operating System','Compliant',
                               'Managed','Join Type','Multifactor authentication result','Multifactor authentication auth method','Multifactor authentication auth detail',
                               'Authentication requirement','Authentication Protocol','Original transfer method','Incoming token type','Token issuer type',
                               'Autonomous system number','Conditional Access','Cross tenant access type','User type','Flagged for review',
                               'IP address (seen by resource)','Client credential type','Service principal ID','Credential key ID','Home tenant name') {
                    $v = $f[$c[$n]]; if ($v) { $x[$n] = [string]$v }
                }
                $e.X = $x
                $e.Detail = "Status=$($e.Status); Error=$($x['Sign-in error code']) $($x['Failure reason']); ClientApp=$($x['Client app']); MFA=$($x['Multifactor authentication result']); Protocol=$($x['Authentication Protocol']); Transfer=$($x['Original transfer method'])"
                $e.Key = "SI|$($e.RequestId)|$ts|$($e.Status)|$($e.Resource)|$rawIp"
                $r.Events.Add($e)
            }
            elseif ($type -like 'AuthDetails-*') {
                $ts = [string]$f[$c['Date']]
                $r.AuthDetails.Add([pscustomobject]@{
                    RequestId = [string]$f[$c['Request ID']]; TimeUtc = (ConvertTo-UtcTime $ts $utc); Method = [string]$f[$c['Authentication method']]
                    MethodDetail = [string]$f[$c['Authentication method detail']]; Succeeded = [string]$f[$c['Succeeded']]
                    ResultDetail = [string]$f[$c['Result detail']]; Requirement = [string]$f[$c['Requirement']]; Kind = $type
                    Key = Get-RowHash $f })
            }
            elseif ($type -eq 'EntraAudit') {
                $ts = [string]$f[$c['Date (UTC)']]
                $t = ConvertTo-UtcTime $ts $utc
                if ($null -eq $t) { $r.BadTime++; continue }
                $e = New-EvObject
                $e.TimeUtc = $t; $e.LowPrecision = -not (Test-HasSeconds $ts); $e.Source = 'EntraAudit'; $e.Kind = 'Audit'
                $e.Operation = [string]$f[$c['Activity']]; $e.Status = [string]$f[$c['Result']]; $e.Workload = [string]$f[$c['Service']]
                $actor = [string]$f[$c['ActorUserPrincipalName']]; if (-not $actor) { $actor = [string]$f[$c['ActorServicePrincipalName']] }; if (-not $actor) { $actor = [string]$f[$c['ActorDisplayName']] }
                $e.User = $actor
                $rawIp = [string]$f[$c['IPAddress']]; $e.IP = ConvertTo-NormIp $rawIp
                $e.CorrelationId = [string]$f[$c['CorrelationId']]; $e.UserAgent = [string]$f[$c['User Agent']]
                $tnames = [Collections.Generic.List[string]]::new(); $tupns = [Collections.Generic.List[string]]::new(); $mods = [Collections.Generic.List[string]]::new()
                foreach ($tc in $tcols) {
                    $dn = [string]$f[$tc.Dn]; $upn = [string]$f[$tc.Upn]; $tt = [string]$f[$tc.Type]
                    if ($dn -or $upn) { $tnames.Add(("{0}{1}{2}" -f $tt, $(if ($tt) { ':' } else { '' }), $(if ($upn) { $upn } else { $dn }))) }
                    if ($upn) { $tupns.Add($upn.ToLowerInvariant()) }
                    foreach ($m in $tc.Mods) {
                        $mn = [string]$f[$m[0]]
                        if ($mn) {
                            $ov = [string]$f[$m[1]]; $nv = [string]$f[$m[2]]
                            if ($ov.Length -gt 300) { $ov = $ov.Substring(0, 300) + '...' }; if ($nv.Length -gt 600) { $nv = $nv.Substring(0, 600) + '...' }
                            $mods.Add("$($mn): $ov -> $nv")
                        }
                    }
                }
                $adds = foreach ($a in $acols) { $k = [string]$f[$a[0]]; if ($k) { "$k=$([string]$f[$a[1]])" } }
                $x = [hashtable]::new([StringComparer]::OrdinalIgnoreCase)
                $x.Category = [string]$f[$c['Category']]; $x.ResultReason = [string]$f[$c['ResultReason']]; $x.ActorType = [string]$f[$c['ActorType']]
                $x.ActorDisplayName = [string]$f[$c['ActorDisplayName']]; $x.Targets = $tnames -join '; '; $x.TargetUpns = $tupns.ToArray()
                $x.ModProps = $mods -join ' | '; $x.Additional = @($adds) -join '; '
                $e.X = $x
                $e.Object = $x.Targets
                $e.Detail = (@("Targets: $($x.Targets)", $(if ($x.ResultReason) { "Reason: $($x.ResultReason)" }), $(if ($x.ModProps) { "Modified: $($x.ModProps)" }), $(if ($x.Additional) { "Additional: $($x.Additional)" })) | Where-Object { $_ }) -join ' | '
                $e.Key = 'AU|' + (Get-RowHash $f)
                $r.Events.Add($e)
            }
            elseif ($type -eq 'UAL-AuditData') {
                $json = [string]$f[$c['AuditData']]
                $h = $null
                if ($json) {
                    try { $h = ConvertFrom-Json -InputObject $json -AsHashtable -Depth 64 }
                    catch { $r.BadJson++; $h = ConvertFrom-SalvagedJson $json; $r.Salvaged++ }
                }
                $recId = [string]$f[$c['RecordId']]; if (-not $recId) { $recId = [string](Get-HV $h 'Id') }
                $e = ConvertFrom-UalHashtable -h $h -FallbackTime ([string]$f[$c['CreationDate']]) -FallbackOp ([string]$f[$c['Operation']]) `
                        -FallbackUser ([string]$f[$c['UserId']]) -RecordId $recId -SourceName 'UAL' -RawJson $json -IpCache $ipc
                if ($null -eq $e) { $r.BadTime++; continue }
                if (-not $e.X.RecordType) { $e.X.RecordType = [string]$f[$c['RecordType']] }
                $e.Key = 'UAL|' + $(if ($recId) { $recId } else { Get-RowHash $f })
                $e.SourceFile = 'AuditData'
                $r.Events.Add($e)
            }
            elseif ($type -eq 'UAL-Flat') {
                $h = [hashtable]::new([StringComparer]::OrdinalIgnoreCase)
                foreach ($fc in $flatCols) {
                    $v = [string]$f[$fc[1]]
                    if ($v -eq '') { continue }
                    if (($v.StartsWith('{') -or $v.StartsWith('[')) -and $v.Length -gt 1) {
                        try { $h[$fc[0]] = ConvertFrom-Json -InputObject $v -AsHashtable -Depth 32; continue } catch { $r.BadJson++ }
                    }
                    $h[$fc[0]] = $v
                }
                $recId = [string]$f[$c['RecordId']]; if (-not $recId) { $recId = [string]$f[$c['Id']] }
                $e = ConvertFrom-UalHashtable -h $h -FallbackTime ([string]$f[$c['CreationDate']]) -FallbackOp ([string]$f[$c['Operation']]) `
                        -FallbackUser ([string]$f[$c['UserId']]) -RecordId $recId -SourceName 'UAL' -RawJson $null -IpCache $ipc
                if ($null -eq $e) { $r.BadTime++; continue }
                $e.Key = 'UAL|' + $(if ($recId) { $recId } else { Get-RowHash $f })
                $e.SourceFile = 'Flat'
                $r.Events.Add($e)
            }
            elseif ($type -eq 'IdentityTimeline') {
                $ts = [string]$f[$c['Time']]
                $t = ConvertTo-UtcTime $ts $defTz
                if ($null -eq $t) { $r.BadTime++; continue }
                $e = New-EvObject
                $e.TimeUtc = $t; $e.LowPrecision = -not (Test-HasSeconds $ts); $e.Source = 'IdentityTimeline'; $e.Kind = 'Identity'
                $e.Operation = [string]$f[$c['Type']]; $e.Detail = [string]$f[$c['Title']]
                $e.User = [string]$f[$c['Account display name']]; $e.IP = ConvertTo-NormIp ([string]$f[$c['IP address']])
                $e.Location = [string]$f[$c['Location']]; $e.DeviceId = [string]$f[$c['Device']]; $e.Workload = [string]$f[$c['Source provider']]
                $x = [hashtable]::new([StringComparer]::OrdinalIgnoreCase)
                $x.Severity = [string]$f[$c['Risk/Severity']]; $x.Tags = [string]$f[$c['Tags']]; $x.SourceTable = [string]$f[$c['Source table']]
                $x.AccountId = [string]$f[$c['Source provider account ID']]
                $e.X = $x; $e.Object = $e.Detail
                $e.Key = 'ID|' + (Get-RowHash $f)
                $r.Events.Add($e)
            }
            elseif ($type -eq 'DeviceTimeline') {
                $ts = [string]$f[$c['Event Time']]
                $t = ConvertTo-UtcTime $ts $defTz
                if ($null -eq $t) { $r.BadTime++; continue }
                $e = New-EvObject
                $e.TimeUtc = $t; $e.LowPrecision = -not (Test-HasSeconds $ts); $e.Source = 'DeviceTimeline'; $e.Kind = 'Device'; $e.Category = 'Endpoint'
                $e.Operation = [string]$f[$c['Action Type']]; $e.DeviceId = [string]$f[$c['Computer Name']]
                $e.User = [string]$f[$c['Account Name']]; if (-not $e.User) { $e.User = [string]$f[$c['Initiating Process Account Name']] }
                $rip = ConvertTo-NormIp ([string]$f[$c['Remote IP']]); $oip = ConvertTo-NormIp ([string]$f[$c['File Origin IP']])
                $e.IP = if ($rip) { $rip } else { $oip }
                $e.Object = [string]$f[$c['File Name']]; $e.Path = [string]$f[$c['Folder Path']]
                $x = [hashtable]::new([StringComparer]::OrdinalIgnoreCase)
                foreach ($n in 'Remote Url','Remote Port','Local IP','File Origin Url','File Origin Referrer Url','Process Command Line','Initiating Process File Name',
                               'Initiating Process Command Line','Sha256','Alert Ids','Categories','Severities','Machine Id','Report Id','Protocol','Logon Type','Additional Fields') {
                    $v = [string]$f[$c[$n]]; if ($v) { $x[$n] = $v }
                }
                $x.OriginIP = $oip
                $e.X = $x
                $e.Detail = (@($(if ($x['Remote Url']) { "RemoteUrl=$($x['Remote Url'])" }), $(if ($x['File Origin Url']) { "OriginUrl=$($x['File Origin Url'])" }),
                               $(if ($x['Initiating Process File Name']) { "Process=$($x['Initiating Process File Name'])" }), $(if ($x['Process Command Line']) { "Cmd=$($x['Process Command Line'])" })) | Where-Object { $_ }) -join ' | '
                $e.Key = "DV|$($x['Machine Id'])|$($x['Report Id'])|$ts|$($e.Operation)"
                $r.Events.Add($e)
            }
        }
        $mn = [datetime]::MaxValue; $mx = [datetime]::MinValue
        foreach ($ev in $r.Events) {
            $ev.SourceFile = if ($ev.SourceFile) { "$($r.File) [$($ev.SourceFile)]" } else { $r.File }
            if ($ev.LowPrecision) { $r.LowPrecision++ }
            if ($ev.TimeUtc -lt $mn) { $mn = $ev.TimeUtc }; if ($ev.TimeUtc -gt $mx) { $mx = $ev.TimeUtc }
        }
        foreach ($ad in $r.AuthDetails) { if ($ad.TimeUtc) { if ($ad.TimeUtc -lt $mn) { $mn = $ad.TimeUtc }; if ($ad.TimeUtc -gt $mx) { $mx = $ad.TimeUtc } } }
        if ($mx -ge $mn) { $r.MinUtc = $mn; $r.MaxUtc = $mx }
    }
    catch { $r.Issues.Add("FATAL: $($_.Exception.Message) @ line $($_.InvocationInfo.ScriptLineNumber)") }
    finally { if ($p) { $p.Dispose() }; $r.Seconds = [Math]::Round($sw.Elapsed.TotalSeconds, 2) }
    return $r
}
'@
. ([scriptblock]::Create($WorkerLib))
#endregion

#region ---------------------------------------------------------------- Exposure aggregate (one per unique file / email / folder / other object)
class ExpObj {
    [string]$Kind; [string]$Key; [string]$Name; [string]$Path; [string]$Site; [string]$Folder; [string]$Ext; [long]$Size
    [datetime]$First; [datetime]$Last; [int]$Events; [long]$Items; [int]$BestRank = 99; [string]$Best
    [hashtable]$Classes = @{}; [string]$IPs = ';'; [string]$UAs = ';'; [string]$Users = ';'; [int]$UaCount; [string]$Logon = ';'
}
#endregion

#region ---------------------------------------------------------------- Setup
function Write-Step([string]$m) { Write-Host ("[{0,7:N1}s] {1}" -f $ScriptStart.Elapsed.TotalSeconds, $m) -ForegroundColor Cyan }

$EvidencePath = (Resolve-Path $EvidencePath).Path
$Tz    = [TimeZoneInfo]::FindSystemTimeZoneById($TimeZone)
$DefTz = [TimeZoneInfo]::FindSystemTimeZoneById($DefenderTimeZone)   # validates the id up front
$TzLabel = if ($Tz.Id -match 'Eastern') { 'ET' } elseif ($Tz.Id -eq 'UTC') { 'UTC' } else { $Tz.Id }
if (-not $OutputPath) { $OutputPath = Join-Path $EvidencePath ("_Triage_{0}" -f (Get-Date -Format 'yyyyMMdd_HHmmss')) }
New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
$OutputPath = (Resolve-Path $OutputPath).Path

function ConvertTo-Local([datetime]$utc) { if ($null -eq $utc) { return $null }; [TimeZoneInfo]::ConvertTimeFromUtc($utc, $Tz) }
$Fmt = 'yyyy-MM-dd HH:mm:ss'
function Format-Utc($utc) { if ($null -eq $utc) { '' } else { ([datetime]$utc).ToString('yyyy-MM-dd HH:mm:ss') } }
function Format-Local($utc) { if ($null -eq $utc) { '' } else { (ConvertTo-Local $utc).ToString('yyyy-MM-dd HH:mm:ss') } }

# ---- threat actor indicators
$taRaw = if ($ThreatIPs.Count -eq 1 -and (Test-Path -LiteralPath $ThreatIPs[0] -PathType Leaf)) { Get-Content -LiteralPath $ThreatIPs[0] } else { $ThreatIPs }
$TaExact = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$TaCidr  = [Collections.Generic.List[object]]::new()
foreach ($line in $taRaw) {
    foreach ($tok in (($line -replace '#.*$', '') -split '[,;\s]+')) {
        if (-not $tok) { continue }
        if ($tok -match '^(.+)/(\d{1,3})$') {
            $net = $null
            if ([System.Net.IPAddress]::TryParse($Matches[1], [ref]$net)) { $TaCidr.Add([pscustomobject]@{ Text = $tok; Bytes = $net.GetAddressBytes(); Prefix = [int]$Matches[2] }) }
            else { Write-Warning "Ignoring bad CIDR: $tok" }
        } else {
            $n = ConvertTo-NormIp $tok
            if ($n) { [void]$TaExact.Add($n) }
        }
    }
}
if ($TaExact.Count + $TaCidr.Count -eq 0) { throw 'No valid threat actor IPs/CIDRs supplied.' }
$TaCache = @{}
function Test-TAIp([string]$ip) {
    if (-not $ip) { return $false }
    $hit = $TaCache[$ip]; if ($null -ne $hit) { return $hit }
    $res = $TaExact.Contains($ip)
    if (-not $res -and $TaCidr.Count) {
        $a = $null
        if ([System.Net.IPAddress]::TryParse($ip, [ref]$a)) {
            $b = $a.GetAddressBytes()
            foreach ($cid in $TaCidr) {
                if ($b.Length -ne $cid.Bytes.Length) { continue }
                $full = [Math]::Floor($cid.Prefix / 8); $ok = $true
                for ($i = 0; $i -lt $full; $i++) { if ($b[$i] -ne $cid.Bytes[$i]) { $ok = $false; break } }
                if ($ok -and ($cid.Prefix % 8) -ne 0) { $mask = [byte]((0xFF -shl (8 - ($cid.Prefix % 8))) -band 0xFF); $ok = (($b[$full] -band $mask) -eq ($cid.Bytes[$full] -band $mask)) }
                if ($ok) { $res = $true; break }
            }
        }
    }
    $TaCache[$ip] = $res
    return $res
}
$TargetSet = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($u in $TargetUser) { if ($u) { [void]$TargetSet.Add($u.Trim()) } }
#endregion

#region ---------------------------------------------------------------- Parse (parallel)
$files = Get-ChildItem -LiteralPath $EvidencePath -Recurse -File -Include *.csv, *.tsv, *.txt |
         Where-Object { -not $_.FullName.StartsWith($OutputPath, [StringComparison]::OrdinalIgnoreCase) -and $_.FullName -ne (Resolve-Path -LiteralPath $ThreatIPs[0] -ErrorAction SilentlyContinue).Path } |
         Sort-Object Length -Descending
if (-not $files) { throw "No CSV files found under $EvidencePath" }
$totalMB = [Math]::Round((($files | Measure-Object Length -Sum).Sum) / 1MB, 1)
Write-Step "Parsing $($files.Count) files ($totalMB MB) with $ThrottleLimit parallel workers..."

$done = 0
$parsed = $files | ForEach-Object -ThrottleLimit $ThrottleLimit -Parallel {
    . ([scriptblock]::Create($using:WorkerLib))
    Invoke-ParseEvidenceFile -Path $_.FullName -CodePage $using:LegacyCodePage -DefenderTzId $using:DefenderTimeZone
} | ForEach-Object {
    $done++
    Write-Progress -Activity 'Parsing evidence' -Status "$done / $($files.Count)  $($_.File) [$($_.Type)]" -PercentComplete ($done * 100 / $files.Count)
    $_
}
Write-Progress -Activity 'Parsing evidence' -Completed
foreach ($pf in $parsed) { foreach ($iss in $pf.Issues) { Write-Warning "$($pf.File): $iss" } }
#endregion

#region ---------------------------------------------------------------- Merge + dedupe
Write-Step 'Merging and de-duplicating...'
$typeOrder = @{ 'UAL-AuditData' = 0; 'UAL-Flat' = 1 }   # AuditData wins over flat when both have the same RecordId
$All = [Collections.Generic.List[object]]::new()
$AuthDetails = [Collections.Generic.List[object]]::new()
$keys = [Collections.Generic.HashSet[string]]::new()
$typeStats = @{}
foreach ($pf in ($parsed | Sort-Object { if ($typeOrder.ContainsKey($_.Type)) { $typeOrder[$_.Type] } else { 5 } })) {
    $ts = $typeStats[$pf.Type]
    if (-not $ts) { $ts = [pscustomobject]@{ Type = $pf.Type; Files = 0; Rows = 0; Unique = 0; Duplicates = 0; BadTime = 0; LowPrecision = 0; JsonSalvaged = 0; Times = [Collections.Generic.List[long]]::new() }; $typeStats[$pf.Type] = $ts }
    $ts.Files++; $ts.Rows += $pf.Rows; $ts.BadTime += $pf.BadTime; $ts.LowPrecision += $pf.LowPrecision; $ts.JsonSalvaged += $pf.Salvaged
    foreach ($e in $pf.Events) {
        if ($keys.Add($e.Key)) { $All.Add($e); $ts.Unique++; $ts.Times.Add($e.TimeUtc.Ticks) } else { $ts.Duplicates++ }
    }
    foreach ($a in $pf.AuthDetails) {
        if ($keys.Add('AD|' + $a.Key)) { $AuthDetails.Add($a); $ts.Unique++; if ($a.TimeUtc) { $ts.Times.Add($a.TimeUtc.Ticks) } } else { $ts.Duplicates++ }
    }
}
$keys = $null
foreach ($pf in $parsed) { $pf.Events = $null; $pf.AuthDetails = $null }   # free per-file copies (duplicates)
[GC]::Collect()
# sort everything by time (native array sort - fast)
$tk = [long[]]::new($All.Count); $arr = $All.ToArray()
for ($i = 0; $i -lt $arr.Length; $i++) { $tk[$i] = $arr[$i].TimeUtc.Ticks }
[Array]::Sort([Array]$tk, [Array]$arr)   # cast forces the non-generic overload (generic one sorts a temp copy)
$All = [Collections.Generic.List[object]]::new([object[]]$arr); $arr = $null; $tk = $null
foreach ($e in $All) { $e.LocalTime = [TimeZoneInfo]::ConvertTimeFromUtc($e.TimeUtc, $Tz) }
Write-Step ("{0:N0} unique events, {1:N0} auth-detail rows" -f $All.Count, $AuthDetails.Count)
if ($All.Count -eq 0) { throw 'No events parsed. Check Coverage_ByFile issues.' }

$DataStartUtc = $All[0].TimeUtc; $DataEndUtc = $All[$All.Count - 1].TimeUtc
$WinStartUtc = if ($IncidentStart) { ConvertTo-UtcTime $IncidentStart $Tz } else { $DataStartUtc }
$WinEndUtc   = if ($IncidentEnd)   { ConvertTo-UtcTime $IncidentEnd $Tz }   else { $DataEndUtc }
if ($null -eq $WinStartUtc -or $null -eq $WinEndUtc) { throw 'Could not parse IncidentStart / IncidentEnd. Use yyyy-MM-dd HH:mm.' }
$HasEntraSignIns = $typeStats.Keys -match '^SignIn-(Interactive|NonInteractive)$'
$HasEntraAudit = $typeStats.ContainsKey('EntraAudit')
#endregion

#region ---------------------------------------------------------------- Categorise
Write-Step 'Categorising events...'
function New-Set([string[]]$v) { [Collections.Generic.HashSet[string]]::new($v, [StringComparer]::OrdinalIgnoreCase) }
$OpDownload = New-Set @('FileDownloaded','FileSyncDownloadedFull','FileSyncDownloadedPartial','SearchExportDownloaded','RecordingExported','FileDownloadedFromBrowser')
$OpAccess   = New-Set @('FileAccessed','FileAccessedExtended','FilePreviewed','PageViewed','PageViewedExtended','ListViewed','ListItemViewed','MessageRead',
                        'MessagesListed','ChatRetrieved','MessageHostedContentsListed','CopilotInteraction','FolderBind','MessageBind','ClientViewSignaled','MeetingDetail')
$OpSearch   = New-Set @('SearchQueryInitiatedExchange','SearchQueryInitiatedSharePoint','SearchQueryPerformed','SearchCreated','SearchStarted','SearchViewed','SearchPreviewed')
$OpSent     = New-Set @('Send','SendAs','SendOnBehalf','MessageSent','ChatCreated','MessageCreatedHasLink','MessageEditedHasLink','MemberAdded')
$OpDelete   = New-Set @('MoveToDeletedItems','SoftDelete','HardDelete','FileDeleted','FileRecycled','FileDeletedFirstStageRecycleBin','FileDeletedSecondStageRecycleBin','FolderDeleted','FolderRecycled','MessageDeleted')
$OpModify   = New-Set @('FileUploaded','FileModified','FileModifiedExtended','FileRenamed','FileMoved','FileCopied','FolderCreated','Create','Update','FileCheckedIn','FileCheckedOut','Move','Copy')
$OpUalLogin = New-Set @('UserLoggedIn','UserLoginFailed','MailboxLogin','SignInEvent')
$ReMailRule = '(?i)InboxRule|UpdateInboxRules|TransportRule|Set-Mailbox$|Set-MailboxJunkEmailConfiguration|ForwardingSmtp'
$ReMbxPerm  = '(?i)MailboxPermission|RecipientPermission|FolderPermission|Set-CASMailbox|Add-MailboxFolder|SendAs|Set-OwaMailboxPolicy'
$ReSharing  = '(?i)Sharing|LinkCreated|LinkUpdated|LinkUsed|SecureLink|AccessRequest|AddedToGroup'
$ReMfa      = '(?i)security info|authentication method|StrongAuthentication|passkey|fido|authenticator|windows hello|software oath|hardware oath|temporary access pass|phone|per-user multifactor|mfa'
$ReMfaProps = '(?i)StrongAuthentication|SearchableDeviceKey|AuthenticationMethod|Fido|Passkey|AlternativeSecurityId'
$ReDevice   = '(?i)device|bitlocker'
$ReApp      = '(?i)application|service principal|consent|permission grant|app role|oauth|delegated permission'
$ReRemed    = '(?i)Disable account|Revoke|StsRefreshTokenValidFrom|Reset user password|Reset password|Delete.*security info|Admin deleted|Block|Confirm user compromised|Dismiss'
$ReRole     = '(?i)role'
$ReMajor    = '(?i)password|role|disable|enable account|StsRefreshToken|Revoke|inbox ?rule|forward|MailboxPermission|RecipientPermission|FolderPermission|CASMailbox|transport rule|conditional access|federat|domain|Add member to group|Add user|Delete user|security info|consent|device|application|service principal|compromised'

foreach ($e in $All) {
    if ($e.Kind -eq 'UAL') {
        $op = $e.Operation
        if     ($OpUalLogin.Contains($op)) { $e.Category = 'SignIn-UAL' }
        elseif ($OpDownload.Contains($op)) { $e.Category = 'Download' }
        elseif ($op -eq 'MailItemsAccessed') { $e.Category = if ($e.X.MailAccessType -eq 'Sync') { 'MailSync' } else { 'Access' } }
        elseif ($OpAccess.Contains($op))   { $e.Category = 'Access' }
        elseif ($OpSearch.Contains($op))   { $e.Category = 'Search' }
        elseif ($OpSent.Contains($op))     { $e.Category = 'MailSent' }
        elseif ($OpDelete.Contains($op))   { $e.Category = 'Deletion' }
        elseif ($op -match $ReMailRule)    { $e.Category = 'MailRule' }
        elseif ($op -match $ReMbxPerm)     { $e.Category = 'MailboxPerm' }
        elseif ($op -match $ReSharing)     { $e.Category = 'Sharing' }
        elseif ($e.Workload -eq 'AzureActiveDirectory' -or $e.X.RecordType -match '^(8|AzureActiveDirectory)$') {
            $a = $op.TrimEnd('.')
            $e.Category = if ($a -match $ReMfa -or $e.X.ModProps -match $ReMfaProps) { 'MFA' } elseif ($a -match $ReDevice) { 'Device' } elseif ($a -match $ReApp) { 'App' } elseif ($a -match $ReRemed) { 'Remediation' } elseif ($a -match $ReRole) { 'Role' } else { 'AccountChange' }
            $e.X.AadActivity = $a
        }
        elseif ($OpModify.Contains($op))   { $e.Category = 'Modify' }
        else                               { $e.Category = 'OtherUAL' }
    }
    elseif ($e.Kind -eq 'Audit') {
        $a = $e.Operation; $cat = $e.X.Category; $svc = $e.Workload
        $actorIsTarget = $e.X.TargetUpns -contains ([string]$e.User).ToLowerInvariant()
        if ($svc -match 'Authentication Methods' -or $a -match $ReMfa -or ($a -match '^Update user' -and $e.X.ModProps -match $ReMfaProps)) { $e.Category = 'MFA' }
        elseif ($cat -eq 'Device' -or $svc -match 'Device Registration' -or $a -match $ReDevice) { $e.Category = 'Device' }
        elseif ($cat -eq 'ApplicationManagement' -or $a -match $ReApp) { $e.Category = 'App' }
        elseif ($a -match $ReRemed -and -not $actorIsTarget) { $e.Category = 'Remediation' }
        elseif ($cat -eq 'RoleManagement' -or $a -match $ReRole) { $e.Category = 'Role' }
        else { $e.Category = 'AccountChange' }
        # remediation-flavoured MFA removal by an admin
        if ($e.Category -eq 'MFA' -and $a -match '(?i)delete|remove' -and -not $actorIsTarget -and $e.User) { $e.X.AdminRemoval = $true }
    }
    elseif ($e.Kind -eq 'Identity') {
        $e.Category = if ($e.X.SourceTable -match '(?i)Alert' -or $e.Operation -match '(?i)alert') { 'Alert' } elseif ($e.Operation -match '(?i)logon|sign') { 'SignIn' } else { 'IdentityActivity' }
    }
}
#endregion

#region ---------------------------------------------------------------- Supplemental handling (Identity timeline, UAL AAD duplicates)
Write-Step 'Reconciling supplemental sources (Identity timeline, UAL directory events)...'
# index primary events by IP -> sorted ticks
$ipIndex = @{}
foreach ($e in $All) {
    if ($e.Kind -in 'Identity', 'Device' -or -not $e.IP) { continue }
    $l = $ipIndex[$e.IP]; if (-not $l) { $l = [Collections.Generic.List[long]]::new(); $ipIndex[$e.IP] = $l }
    $l.Add($e.TimeUtc.Ticks)
}
$ipIdx = @{}; foreach ($k in $ipIndex.Keys) { $ipIdx[$k] = $ipIndex[$k].ToArray() }   # already time-sorted (All is sorted)
$ipIndex = $null
$corrTicks = [TimeSpan]::FromSeconds($CorrelationSeconds).Ticks
function Test-NearTick([long[]]$sorted, [long]$t, [long]$win) {
    if (-not $sorted) { return $false }
    $i = [Array]::BinarySearch($sorted, $t); if ($i -ge 0) { return $true }
    $i = -bnot $i
    if ($i -lt $sorted.Length -and ($sorted[$i] - $t) -le $win) { return $true }
    if ($i -gt 0 -and ($t - $sorted[$i - 1]) -le $win) { return $true }
    return $false
}
$idStats = @{ Duplicate = 0; Unique = 0; NoIP = 0; Alert = 0 }
foreach ($e in $All) {
    if ($e.Kind -ne 'Identity') { continue }
    if ($e.Category -eq 'Alert') { $e.Supplemental = 'Alert'; $idStats.Alert++ }
    elseif (-not $e.IP) { $e.Supplemental = 'NoIP'; $idStats.NoIP++ }
    elseif (Test-NearTick $ipIdx[$e.IP] $e.TimeUtc.Ticks $corrTicks) { $e.Supplemental = 'Duplicate'; $idStats.Duplicate++ }
    else { $e.Supplemental = 'Unique'; $idStats.Unique++ }
}
# UAL copies of Entra audit / Entra sign-ins
if ($HasEntraAudit) {
    $auIdx = @{}
    foreach ($e in $All) { if ($e.Kind -eq 'Audit') { $k = $e.Operation.ToLowerInvariant(); $l = $auIdx[$k]; if (-not $l) { $l = [Collections.Generic.List[long]]::new(); $auIdx[$k] = $l }; $l.Add($e.TimeUtc.Ticks) } }
    $auArr = @{}; foreach ($k in $auIdx.Keys) { $auArr[$k] = $auIdx[$k].ToArray() }
    $w5 = [TimeSpan]::FromMinutes(5).Ticks
    foreach ($e in $All) {
        if ($e.Kind -eq 'UAL' -and $e.X.AadActivity) {
            if (Test-NearTick $auArr[$e.X.AadActivity.ToLowerInvariant()] $e.TimeUtc.Ticks $w5) { $e.Supplemental = 'Duplicate' }
        }
    }
}
if ($HasEntraSignIns) { foreach ($e in $All) { if ($e.Category -eq 'SignIn-UAL') { $e.Supplemental = 'Duplicate' } } }
# Primary stream = everything except identity duplicates / no-IP identity rows / UAL duplicates
function Test-Primary($e) { return ($e.Supplemental -eq '' -or $e.Supplemental -eq 'Unique' -or $e.Supplemental -eq 'Alert') }
#endregion

#region ---------------------------------------------------------------- Attribution + session pivot
Write-Step 'Attributing activity to the threat actor (IP + session/token pivot)...'
$TaSessions = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$TaTokens   = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$TaCorr     = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$IocHits = [Collections.Generic.List[object]]::new()
$reIoc = if ($IocDomains) { '(?i)(' + (($IocDomains | ForEach-Object { [regex]::Escape($_.Trim()) }) -join '|') + ')' } else { $null }

foreach ($e in $All) {
    $hit = if ($e.IP) { $TaCache[$e.IP] } else { $false }
    if ($null -eq $hit) { $hit = Test-TAIp $e.IP }
    if ($hit) { $e.Attribution = 'TA-IP' }
    elseif ($e.Kind -eq 'Device' -and (Test-TAIp $e.X.OriginIP)) { $e.Attribution = 'TA-IP' }
    if ($e.Attribution -and $e.Kind -in 'SignIn', 'SPSignIn') {
        if ($e.SessionId) { [void]$TaSessions.Add($e.SessionId) }
        if ($e.TokenId) { [void]$TaTokens.Add($e.TokenId) }
        if ($e.CorrelationId) { [void]$TaCorr.Add($e.CorrelationId) }
    }
    if ($reIoc -and ($e.Kind -eq 'Device' -or $e.Kind -eq 'UAL')) {
        $hay = "$($e.Path) $($e.Detail) $($e.X['Remote Url']) $($e.X['File Origin Url']) $($e.X['File Origin Referrer Url'])"
        if ($hay -match $reIoc) { $IocHits.Add($e); if (-not $e.Attribution) { $e.Attribution = 'IOC' } }
    }
}
if (-not $NoSessionPivot) {
    foreach ($e in $All) {
        if ($e.Attribution) { continue }
        if ($e.SessionId -and $TaSessions.Contains($e.SessionId)) { $e.Attribution = 'TA-Session' }
        elseif ($e.TokenId -and $TaTokens.Contains($e.TokenId)) { $e.Attribution = 'TA-Token' }
        elseif ($e.Kind -eq 'Audit' -and $e.CorrelationId -and $TaCorr.Contains($e.CorrelationId)) { $e.Attribution = 'TA-Correlation' }
    }
}
# compromised accounts
$Compromised = [Collections.Generic.HashSet[string]]::new($TargetSet, [StringComparer]::OrdinalIgnoreCase)
foreach ($e in $All) { if ($e.Attribution -like 'TA-*' -and $e.Kind -in 'SignIn', 'UAL' -and $e.User -match '@') { [void]$Compromised.Add($e.User) } }
$ScopeSet = if ($TargetSet.Count) { $TargetSet } else { $Compromised }
$DisplayNames = @{}
foreach ($e in $All) { if ($e.Kind -eq 'SignIn' -and $e.User -and $e.X['User'] -and -not $DisplayNames.ContainsKey($e.User)) { $DisplayNames[$e.User] = $e.X['User'] } }

foreach ($e in $All) {
    $e.InWindow = ($e.TimeUtc -ge $WinStartUtc -and $e.TimeUtc -le $WinEndUtc)
    $e.InScope = switch ($e.Kind) {
        'Audit'    { $ScopeSet.Contains([string]$e.User) -or @($e.X.TargetUpns | Where-Object { $ScopeSet.Contains($_) }).Count -gt 0 }
        'Identity' { $true }
        'Device'   { $true }
        'SPSignIn' { [bool]$e.Attribution }
        default    { $ScopeSet.Count -eq 0 -or $ScopeSet.Contains([string]$e.User) }
    }
}
# auth details join
$AuthByReq = @{}
foreach ($a in $AuthDetails) {
    if (-not $a.RequestId) { continue }
    $l = $AuthByReq[$a.RequestId]; if (-not $l) { $l = [Collections.Generic.List[object]]::new(); $AuthByReq[$a.RequestId] = $l }
    $l.Add($a)
}
function Get-AuthText([string]$req) {
    $l = $AuthByReq[$req]; if (-not $l) { return '' }
    (($l | ForEach-Object { "$($_.Method)$(if ($_.MethodDetail) { " ($($_.MethodDetail))" })[$(if ($_.Succeeded -match '(?i)true|yes') { 'OK' } else { 'FAIL' })]" }) | Select-Object -Unique) -join '; '
}
$TA = [Collections.Generic.List[object]]::new()
foreach ($e in $All) { if ($e.Attribution -like 'TA-*' -and (Test-Primary $e)) { $TA.Add($e) } }
Write-Step ("{0:N0} TA-attributed events | {1} TA sessions | {2} TA tokens | compromised: {3}" -f $TA.Count, $TaSessions.Count, $TaTokens.Count, (($Compromised | Sort-Object) -join ', '))
#endregion

#region ---------------------------------------------------------------- Report helpers
$Reports = [ordered]@{}
function Add-Report([string]$Name, $Rows) {
    $rows = @($Rows | Where-Object { $null -ne $_ })
    $Reports[$Name] = $rows
    $file = Join-Path $OutputPath "$Name.csv"
    if ($rows.Count) { $rows | Export-Csv -LiteralPath $file -NoTypeInformation -Encoding utf8BOM }
    else { '"No matching events"' | Set-Content -LiteralPath $file -Encoding utf8BOM }
}
function Out-Report {
    # streams rows straight to CSV (no big arrays in memory); keeps the first $KeepRows for the workbook / dashboard
    param([Parameter(Mandatory, Position = 0)][string]$Name, [Parameter(ValueFromPipeline)]$InputObject)
    begin {
        $file = Join-Path $OutputPath "$Name.csv"
        $sp = { Export-Csv -LiteralPath $file -NoTypeInformation -Encoding utf8BOM }.GetSteppablePipeline(); $sp.Begin($true)
        $n = 0; $keep = [Collections.Generic.List[object]]::new()
    }
    process { if ($null -ne $InputObject) { $sp.Process($InputObject); $n++; if ($keep.Count -lt $KeepRows) { $keep.Add($InputObject) } } }
    end {
        $sp.End()
        if ($n -eq 0) { '"No matching events"' | Set-Content -LiteralPath $file -Encoding utf8BOM }
        $Reports[$Name] = $keep.ToArray()
        if ($n -gt $KeepRows) { $Truncated[$Name] = $n }
    }
}
$KeepRows = 50000; $Truncated = @{}
$HasImportExcel = [bool](Get-Module -ListAvailable -Name ImportExcel)
$EvCols = [string[]]@('Time_UTC', "Time_$TzLabel", 'Category', 'Operation', 'User', 'IP', 'TA_Attribution', 'Location', 'Application', 'Object', 'Path', 'ItemCount', 'Detail', 'UserAgent', 'SessionId', 'Source', 'InWindow', 'SourceFile')
function Write-EventReport([string]$Name, $Events) {
    # fast writer for event-level reports (hundreds of thousands of rows): no per-row objects, quotes escaped in one pass
    $file = Join-Path $OutputPath "$Name.csv"
    $w = [IO.StreamWriter]::new($file, $false, [Text.UTF8Encoding]::new($true))
    $sep = [string][char]1
    try {
        $w.WriteLine('"' + ($EvCols -join '","') + '"')
        $n = 0; $keep = [Collections.Generic.List[object]]::new()
        foreach ($e in $Events) {
            if ($null -eq $e) { continue }
            $line = [string]::Join($sep, [string[]]@($e.TimeUtc.ToString($Fmt), $e.LocalTime.ToString($Fmt), $e.Category, $e.Operation, $e.User, $e.IP, $e.Attribution, $e.Location,
                        $e.Application, $e.Object, $e.Path, $e.ItemCount, $e.Detail, $e.UserAgent, $e.SessionId, $e.Source, $e.InWindow, $e.SourceFile))
            $w.WriteLine('"' + $line.Replace('"', '""').Replace($sep, '","') + '"')
            $n++
            if ($HasImportExcel -and $keep.Count -lt $KeepRows) { $keep.Add((ConvertTo-Row $e)) }
        }
    } finally { $w.Dispose() }
    if ($n -eq 0) { '"No matching events"' | Set-Content -LiteralPath $file -Encoding utf8BOM }
    $Reports[$Name] = $keep.ToArray()
    if ($n -gt $KeepRows) { $Truncated[$Name] = $n }
}
function ConvertTo-Row($e) {
    [pscustomobject]@{
        Time_UTC = $e.TimeUtc.ToString($Fmt); "Time_$TzLabel" = $e.LocalTime.ToString($Fmt); Category = $e.Category; Operation = $e.Operation; User = $e.User
        IP = $e.IP; TA_Attribution = $e.Attribution; Location = $e.Location; Application = $e.Application; Object = $e.Object; Path = $e.Path
        ItemCount = $e.ItemCount; Detail = $e.Detail; UserAgent = $e.UserAgent; SessionId = $e.SessionId; Source = $e.Source; InWindow = $e.InWindow
        SourceFile = $e.SourceFile
    }
}
function ConvertTo-SignInRow($e) {
    $x = $e.X
    [pscustomobject]@{
        Time_UTC = $e.TimeUtc.ToString($Fmt); "Time_$TzLabel" = $e.LocalTime.ToString($Fmt); Type = $e.Source -replace '^SignIn-', ''; User = $e.User; IP = $e.IP
        TA_Attribution = $e.Attribution; Location = $e.Location; ASN = $x['Autonomous system number']; Status = $e.Status; ErrorCode = $x['Sign-in error code']
        FailureReason = $x['Failure reason']; Application = $e.Application; AppId = $x['Application ID']; Resource = $e.Resource; ClientApp = $x['Client app']
        UserAgent = $e.UserAgent; Browser = $x['Browser']; OS = $x['Operating System']; DeviceId = $e.DeviceId; JoinType = $x['Join Type']; Compliant = $x['Compliant']
        AuthProtocol = $x['Authentication Protocol']; OriginalTransferMethod = $x['Original transfer method']; IncomingTokenType = $x['Incoming token type']
        AuthRequirement = $x['Authentication requirement']; MfaResult = $x['Multifactor authentication result']; MfaMethod = $x['Multifactor authentication auth method']
        MfaDetail = $x['Multifactor authentication auth detail']; AuthMethodsUsed = (Get-AuthText $e.RequestId); ConditionalAccess = $x['Conditional Access']
        SessionId = $e.SessionId; UniqueTokenId = $e.TokenId; CorrelationId = $e.CorrelationId; RequestId = $e.RequestId; SourceFile = $e.SourceFile
    }
}
function Get-Bursts($events, [int]$GapMin) {
    $out = [Collections.Generic.List[object]]::new(); $cur = $null; $gap = [TimeSpan]::FromMinutes($GapMin)
    foreach ($e in $events) {
        if ($null -eq $cur -or ($e.TimeUtc - $cur.End) -gt $gap) {
            $cur = [pscustomobject]@{ Start = $e.TimeUtc; End = $e.TimeUtc; Count = 0; Items = 0; Events = [Collections.Generic.List[object]]::new() }
            $out.Add($cur)
        }
        $cur.End = $e.TimeUtc; $cur.Count++; $cur.Items += [int]$e.ItemCount; $cur.Events.Add($e)
    }
    foreach ($b in $out) { $b.Events = $b.Events.ToArray() }
    return $out
}
function Get-Top($values, [int]$n = 5) {
    $c = [Collections.Generic.Dictionary[string, int]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($v in $values) { if ($v) { $k = [string]$v; $cur = 0; if ($c.TryGetValue($k, [ref]$cur)) { $c[$k] = $cur + 1 } else { $c[$k] = 1 } } }
    if ($c.Count -eq 0) { return '' }
    ($c.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First $n | ForEach-Object { "$($_.Key) ($($_.Value))" }) -join '; '
}
function Group-Fast($items, [scriptblock]$KeyOf) {
    # ordered grouping without Group-Object (much faster on 100k+ items); preserves time order inside each group
    $d = [Collections.Specialized.OrderedDictionary]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($i in $items) { $k = [string](& $KeyOf $i); $l = $d[$k]; if ($null -eq $l) { $l = [Collections.Generic.List[object]]::new(); $d[$k] = $l }; $l.Add($i) }
    foreach ($k in $d.Keys) { [pscustomobject]@{ Name = $k; Count = $d[$k].Count; Group = $d[$k].ToArray() } }   # arrays, so .ForEach()/.Where() are PowerShell's (List has its own ForEach)
}
function Get-UniqueCount($values) { $h = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase); foreach ($v in $values) { if ($v) { [void]$h.Add([string]$v) } }; $h.Count }
function Get-UniqueFirst($values, [int]$n) { $h = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase); $o = [Collections.Generic.List[string]]::new(); foreach ($v in $values) { if ($v -and $h.Add([string]$v)) { $o.Add([string]$v); if ($o.Count -ge $n) { break } } }; ,$o.ToArray() }
function Get-Sum($items) { $t = 0L; foreach ($i in $items) { $t += $i.ItemCount }; $t }
$SiteCache = @{}
function Get-SiteFromUrl([string]$u) { if (-not $u) { return '' }; $c = $SiteCache[$u]; if ($null -ne $c) { return $c }; $c = Get-SiteFromUrlCore $u; $SiteCache[$u] = $c; $c }
function Get-SiteFromUrlCore([string]$u) { if ($u -match '^(https?://[^/]+/(sites|personal|teams)/[^/]+)') { $Matches[1] } elseif ($u -match '^(https?://[^/]+)') { $Matches[1] } else { $u } }
$ReSuspUA  = '(?i)python|httpx|aiohttp|requests/|curl|wget|okhttp|go-http-client|axios|node-fetch|powershell|postman|rclone|libwww|java/|scrapy'
$ReSuspApp = '(?i)eM Client|PERFECTDATA|Supermailer|SigParser|rclone|ZoomInfo|Mail_?Backup|CloudSponge|Spike|BlueMail|Thunderbird|Graph (Explorer|Command Line)|Azure (CLI|PowerShell)|Microsoft Authentication Broker'
$AppIdsOfInterest = @{
    '29d9ed98-a469-4536-ade2-f981bc1d605e' = 'Microsoft Authentication Broker (PRT / device registration abuse)'
    '01cb2876-7ebd-4aa4-9cc9-d28bd4d359a9' = 'Device Registration Service'
    '14d82eec-204b-4c2f-b7e8-296a70dab67e' = 'Microsoft Graph Command Line Tools'
    '04b07795-8ddb-461a-bbee-02f9e1bf7b46' = 'Microsoft Azure CLI'
    '1950a258-227b-4e31-a9cf-717495945fc2' = 'Microsoft Azure PowerShell'
    'd3590ed6-52b3-4102-aeff-aad2292ab01c' = 'Microsoft Office (common device-code target)'
    '1b730954-1685-4b74-9bfd-dac224a7b894' = 'Azure Active Directory PowerShell'
    'de8bc8b5-d9f9-48b1-a8ad-b748da725064' = 'Graph Explorer'
}
#endregion

#region ---------------------------------------------------------------- Coverage
Write-Step 'Building coverage report...'
$gapTicks = [TimeSpan]::FromHours($GapThresholdHours).Ticks
$covRows = [Collections.Generic.List[object]]::new(); $gapRows = [Collections.Generic.List[object]]::new()
$role = @{ 'SignIn-Interactive' = 'Primary (sign-ins)'; 'SignIn-NonInteractive' = 'Primary (sign-ins)'; 'SignIn-Application' = 'Primary (SP sign-ins)'; 'SignIn-MSI' = 'Primary (SP sign-ins)'
           'AuthDetails-Interactive' = 'Enrichment'; 'AuthDetails-NonInteractive' = 'Enrichment'; 'EntraAudit' = 'Primary (directory changes)'
           'UAL-AuditData' = 'Primary (workload activity)'; 'UAL-Flat' = 'Primary (workload activity)'; 'IdentityTimeline' = 'Supplemental'; 'DeviceTimeline' = 'Endpoint context'; 'Unknown' = 'Not parsed' }
foreach ($ts in ($typeStats.Values | Sort-Object Type)) {
    $t = $ts.Times.ToArray(); [Array]::Sort([Array]$t)
    $min = if ($t.Length) { [datetime]::new($t[0], 'Utc') } else { $null }; $max = if ($t.Length) { [datetime]::new($t[-1], 'Utc') } else { $null }
    $nGaps = 0; $largest = 0.0
    for ($i = 1; $i -lt $t.Length; $i++) {
        $d = $t[$i] - $t[$i - 1]
        if ($d -gt $gapTicks) {
            $nGaps++
            $gapRows.Add([pscustomobject]@{ LogType = $ts.Type; GapStart_UTC = Format-Utc ([datetime]::new($t[$i - 1], 'Utc')); GapEnd_UTC = Format-Utc ([datetime]::new($t[$i], 'Utc'))
                                            "GapStart_$TzLabel" = Format-Local ([datetime]::new($t[$i - 1], 'Utc')); "GapEnd_$TzLabel" = Format-Local ([datetime]::new($t[$i], 'Utc'))
                                            Hours = [Math]::Round($d / 36000000000.0, 1); Note = 'No records in this span - missing export chunk or quiet period' })
        }
        if ($d -gt $largest) { $largest = $d }
    }
    $covRows.Add([pscustomobject]@{
        LogType = $ts.Type; Role = $role[$ts.Type]; Files = $ts.Files; RowsRead = $ts.Rows; UniqueRecords = $ts.Unique; DuplicatesRemoved = $ts.Duplicates
        Earliest_UTC = Format-Utc $min; Latest_UTC = Format-Utc $max; "Earliest_$TzLabel" = Format-Local $min; "Latest_$TzLabel" = Format-Local $max
        CoversIncidentStart = [bool]($min -and $min -le $WinStartUtc); CoversIncidentEnd = [bool]($max -and $max -ge $WinEndUtc)
        GapsOverThreshold = $nGaps; LargestGapHours = [Math]::Round($largest / 36000000000.0, 1)
        BadTimestampRows = $ts.BadTime; LowPrecisionRows = $ts.LowPrecision; JsonSalvagedRows = $ts.JsonSalvaged
    })
}
$fileRows = foreach ($pf in $parsed) {
    [pscustomobject]@{ File = $pf.Path.Substring($EvidencePath.Length).TrimStart('\', '/'); LogType = $pf.Type; Rows = $pf.Rows
        Earliest_UTC = Format-Utc $pf.MinUtc; Latest_UTC = Format-Utc $pf.MaxUtc; Encoding = $pf.Encoding; Delimiter = $pf.Delimiter; LowPrecision = $pf.LowPrecision
        BadTime = $pf.BadTime; BadJson = $pf.BadJson; Seconds = $pf.Seconds; Issues = ($pf.Issues -join ' | ') }
}
Add-Report '00_Coverage_ByLogType' $covRows
Add-Report '00_Coverage_ByFile' ($fileRows | Sort-Object LogType, Earliest_UTC)
Add-Report '00_Coverage_Gaps' $gapRows
#endregion

#region ---------------------------------------------------------------- Reports
Write-Step 'Building reports...'
$sign = @($All.Where({ $_.Kind -in 'SignIn', 'SPSignIn' }))
$taSign = @($sign.Where({ $_.Attribution -like 'TA-*' }))
$taSign | ForEach-Object { ConvertTo-SignInRow $_ } | Out-Report '01_TA_SignIns'
$sign.Where({ $_.InScope -and $_.InWindow }) | ForEach-Object { ConvertTo-SignInRow $_ } | Out-Report '02_Scope_SignIns_InWindow'

# IP summary (all IPs used by in-scope accounts in window, plus anything TA-attributed)
$ipRows = $All.Where({ $_.IP -and ($_.Supplemental -in '', 'Unique', 'Alert') -and (($_.InScope -and $_.InWindow) -or $_.Attribution) }) | ForEach-Object -Begin { $tmp = [Collections.Generic.List[object]]::new() } -Process { $tmp.Add($_) } -End { Group-Fast $tmp { $args[0].IP } } | ForEach-Object {
    $g = $_.Group; $s = $g.Where({ $_.Kind -in 'SignIn', 'SPSignIn' })
    [pscustomobject]@{
        IP = $_.Name; IsThreatActorIP = (Test-TAIp $_.Name); Attribution = (Get-Top $g.ForEach('Attribution') 3); Events = $g.Count
        FirstSeen_UTC = Format-Utc $g[0].TimeUtc; LastSeen_UTC = Format-Utc $g[-1].TimeUtc; "FirstSeen_$TzLabel" = Format-Local $g[0].TimeUtc; "LastSeen_$TzLabel" = Format-Local $g[-1].TimeUtc
        SignInSuccess = $s.Where({ $_.Status -match '(?i)success' }).Count; SignInFailure = $s.Where({ $_.Status -notmatch '(?i)success' }).Count
        Locations = Get-Top ($g.Location) 3; ASN = Get-Top ($s.ForEach({ $_.X['Autonomous system number'] })) 2
        Users = Get-Top ($g.User) 5; Categories = Get-Top ($g.Category) 8; UserAgents = Get-Top ($g.UserAgent) 3; Applications = Get-Top ($g.Application) 5
    }
} | Sort-Object @{ e = 'IsThreatActorIP'; Descending = $true }, @{ e = 'Events'; Descending = $true }
Add-Report '03_IP_Summary' $ipRows

# session pivot: TA session/token used from a non-TA IP
$pivot = @($All.Where({ $_.Attribution -in 'TA-Session', 'TA-Token' -and $_.IP -and -not (Test-TAIp $_.IP) }))
$pivotIps = Group-Fast $pivot { $args[0].IP } | ForEach-Object {
    [pscustomobject]@{ IP = $_.Name; Events = $_.Count; FirstSeen_UTC = Format-Utc $_.Group[0].TimeUtc; LastSeen_UTC = Format-Utc $_.Group[-1].TimeUtc
        "FirstSeen_$TzLabel" = Format-Local $_.Group[0].TimeUtc; Locations = Get-Top ($_.Group.Location) 3; Users = Get-Top ($_.Group.User) 3
        Categories = Get-Top ($_.Group.Category) 6; UserAgents = Get-Top ($_.Group.UserAgent) 3
        Recommendation = 'Same session/token as a TA sign-in from a non-listed IP - review and add to TA IP list if not the user' }
} | Sort-Object Events -Descending
Add-Report '04_SessionPivot_NewIPs' $pivotIps
Write-EventReport '04_SessionPivot_Events' ($pivot)

# data accessed
$acc = @($TA.Where({ $_.Category -in 'Access', 'Search' }))
Write-EventReport '05_Data_Accessed' ($acc)
$accSum = Group-Fast ($acc.Where({ $_.Category -eq 'Access' })) { $_ = $args[0]; if ($_.Operation -eq 'MailItemsAccessed') { "Mailbox: $($_.User)" } else { [string]$_.Path } } | ForEach-Object {
    $g = $_.Group
    [pscustomobject]@{ Object = $_.Name; Workload = Get-Top ($g.Workload) 2; Operations = Get-Top ($g.Operation) 4; Events = $g.Count; Items = (Get-Sum $g)
        FirstAccess_UTC = Format-Utc $g[0].TimeUtc; LastAccess_UTC = Format-Utc $g[-1].TimeUtc; "FirstAccess_$TzLabel" = Format-Local $g[0].TimeUtc
        IPs = Get-Top ($g.IP) 3; Users = Get-Top ($g.User) 3; MailFolders = Get-Top ($g.ForEach({ $_.X.Folders -split '; ' })) 10 }
} | Sort-Object Events -Descending
Add-Report '05_Data_Accessed_Summary' $accSum
$searches = @($acc.Where({ $_.Category -eq 'Search' -and $_.X.Query }))
Add-Report '05_Search_Queries' ($searches | ForEach-Object { [pscustomobject]@{ Time_UTC = Format-Utc $_.TimeUtc; "Time_$TzLabel" = Format-Local $_.TimeUtc; User = $_.User; IP = $_.IP; Operation = $_.Operation; Query = $_.X.Query } })

# downloads
$dl = @($TA.Where({ $_.Category -eq 'Download' }))
Write-EventReport '06_Data_Downloaded' ($dl)
$dlDay = Group-Fast $dl { $args[0].LocalTime.ToString('yyyy-MM-dd') } | ForEach-Object {
    $hc = [int[]]::new(24); foreach ($e in $_.Group) { $hc[$e.LocalTime.Hour]++ }
    $ph = 0; for ($hh = 1; $hh -lt 24; $hh++) { if ($hc[$hh] -gt $hc[$ph]) { $ph = $hh } }; $byHour = [pscustomobject]@{ Name = $ph; Count = $hc[$ph] }
    [pscustomobject]@{ "Date_$TzLabel" = $_.Name; Downloads = $_.Count; UniqueFiles = (Get-UniqueCount $_.Group.Path)
        PeakHour = "$($byHour.Name):00 ($($byHour.Count))"; Sites = Get-Top ($_.Group.ForEach({ Get-SiteFromUrl $_.Path })) 5; IPs = Get-Top ($_.Group.IP) 3
        UserAgents = Get-Top ($_.Group.UserAgent) 2 }
}
Add-Report '06_Downloads_ByDay' $dlDay
$dlBursts = Get-Bursts $dl $BurstGapMinutes
Add-Report '06_Download_Bursts' ($dlBursts | ForEach-Object {
    $mins = [Math]::Max(1, ($_.End - $_.Start).TotalMinutes)
    [pscustomobject]@{ Start_UTC = Format-Utc $_.Start; End_UTC = Format-Utc $_.End; "Start_$TzLabel" = Format-Local $_.Start; "End_$TzLabel" = Format-Local $_.End
        Minutes = [Math]::Round($mins, 1); Downloads = $_.Count; UniqueFiles = (Get-UniqueCount $_.Events.Path); PerHour = [Math]::Round($_.Count / $mins * 60, 0)
        Sites = Get-Top ($_.Events.ForEach({ Get-SiteFromUrl $_.Path })) 5; Extensions = Get-Top ($_.Events.ForEach({ $_.X.FileExt })) 6
        IPs = Get-Top ($_.Events.IP) 3; UserAgents = Get-Top ($_.Events.UserAgent) 2 } })
Add-Report '06_Downloaded_Files_Unique' (Group-Fast $dl { $args[0].Path } | ForEach-Object {
    [pscustomobject]@{ File = $_.Group[0].Object; Path = $_.Name; Times = $_.Count; FirstDownload_UTC = Format-Utc $_.Group[0].TimeUtc; "FirstDownload_$TzLabel" = Format-Local $_.Group[0].TimeUtc
                       Site = Get-SiteFromUrl $_.Name; IPs = Get-Top ($_.Group.IP) 3 } } | Sort-Object FirstDownload_UTC)

# other exfil channels
$exfil = @($TA.Where({ $_.Category -in 'MailSync', 'Sharing' -or ($_.Category -eq 'MailRule' -and "$($_.X.Params) $($_.X.OpProps)" -match '(?i)forward|redirect') }))
Write-EventReport '07_Exfil_Other_Channels' ($exfil)
Write-EventReport '08_Messages_Sent' ($TA.Where({ $_.Category -eq 'MailSent' }))
Write-EventReport '09_Deletions' ($TA.Where({ $_.Category -eq 'Deletion' }))
Write-EventReport '09_Files_Uploaded_Modified' ($TA.Where({ $_.Category -eq 'Modify' }))

# changes (all in-scope changes in the window + anything TA-attributed, any time)
$ChangeCats = 'MFA', 'Device', 'App', 'Role', 'AccountChange', 'Remediation', 'MailRule', 'MailboxPerm'
$changes = @($All.Where({ $_.Category -in $ChangeCats -and ($_.Supplemental -in '', 'Unique', 'Alert') -and (($_.InScope -and $_.InWindow) -or $_.Attribution -like 'TA-*') }))
function ConvertTo-ChangeRow($e) {
    [pscustomobject]@{ Time_UTC = $e.TimeUtc.ToString($Fmt); "Time_$TzLabel" = $e.LocalTime.ToString($Fmt); Category = $e.Category; Activity = $e.Operation; Result = $e.Status
        Actor = $e.User; IP = $e.IP; TA_Attribution = $(if ($e.Attribution) { $e.Attribution } else { 'Unattributed' }); Targets = $(if ($e.X.Targets) { $e.X.Targets } else { $e.Object })
        Reason = $e.X.ResultReason; Details = $e.Detail; UserAgent = $e.UserAgent; CorrelationId = $e.CorrelationId; Source = $e.Source }
}
$changes | ForEach-Object { ConvertTo-ChangeRow $_ } | Out-Report '10_Account_Changes_All'
$changes.Where({ $_.Category -eq 'MFA' }) | ForEach-Object { ConvertTo-ChangeRow $_ } | Out-Report '11_MFA_Changes'
$changes.Where({ $_.Category -in 'MailRule', 'MailboxPerm' }) | ForEach-Object { ConvertTo-ChangeRow $_ } | Out-Report '12_Mailbox_Rules_Permissions'
$changes.Where({ $_.Category -eq 'Remediation' }) | ForEach-Object { ConvertTo-ChangeRow $_ } | Out-Report '15_Remediation_Actions'

# auth methods first seen (from AuthDetails joined to sign-ins)
$reqInfo = @{}; foreach ($s in $sign) { if ($s.RequestId -and -not $reqInfo.ContainsKey($s.RequestId)) { $reqInfo[$s.RequestId] = $s } }
$amRows = $AuthDetails | Where-Object { $_.Method -and $_.TimeUtc -and $_.Method -notmatch '(?i)^Previously satisfied$' } | Group-Object { "$($_.Method)|$($_.MethodDetail)" } | ForEach-Object {
    $g = @($_.Group | Sort-Object TimeUtc); $first = $g[0]; $si = $reqInfo[$first.RequestId]
    $taUse = @($g | Where-Object { $reqInfo[$_.RequestId] -and $reqInfo[$_.RequestId].Attribution -like 'TA-*' })
    [pscustomobject]@{ Method = $first.Method; MethodDetail = $first.MethodDetail; Uses = $g.Count; FirstUsed_UTC = Format-Utc $first.TimeUtc; "FirstUsed_$TzLabel" = Format-Local $first.TimeUtc
        FirstUsedIP = $si.IP; FirstUsedByTA = [bool]($si -and $si.Attribution -like 'TA-*'); UsedByTA_Count = $taUse.Count
        FirstSeenInsideWindow = ($first.TimeUtc -ge $WinStartUtc -and $first.TimeUtc -le $WinEndUtc); BaselineAvailable = ($DataStartUtc -lt $WinStartUtc)
        Users = Get-Top ($g.ForEach({ $reqInfo[$_.RequestId].User })) 3 }
} | Sort-Object FirstUsed_UTC
Add-Report '11_Auth_Methods_FirstSeen' $amRows

# devices
$devAudit = @($changes.Where({ $_.Category -eq 'Device' }))
$scopeSign = @($sign.Where({ $_.Kind -eq 'SignIn' -and ($_.InScope -or $_.Attribution) }))
$devFirst = $scopeSign.Where({ $_.DeviceId -or $_.X['Operating System'] }) | Group-Object { if ($_.DeviceId) { $_.DeviceId } else { "NoDeviceId|$($_.X['Operating System'])|$($_.X['Browser'])" } } | ForEach-Object {
    $g = $_.Group; $f = $g[0]
    [pscustomobject]@{ DeviceKey = $_.Name; DeviceId = $f.DeviceId; OS = $f.X['Operating System']; Browser = $f.X['Browser']; JoinType = $f.X['Join Type']; Compliant = $f.X['Compliant']; Managed = $f.X['Managed']
        FirstSeen_UTC = Format-Utc $f.TimeUtc; "FirstSeen_$TzLabel" = Format-Local $f.TimeUtc; LastSeen_UTC = Format-Utc $g[-1].TimeUtc; SignIns = $g.Count
        UsedByTA = @($g | Where-Object { $_.Attribution -like 'TA-*' }).Count; FirstSeenInsideWindow = ($f.TimeUtc -ge $WinStartUtc -and $f.TimeUtc -le $WinEndUtc)
        IPs = Get-Top ($g.IP) 3; Users = Get-Top ($g.User) 3 }
} | Sort-Object FirstSeen_UTC
$devAudit | ForEach-Object { ConvertTo-ChangeRow $_ } | Out-Report '13_Devices_Registered_Audit'
Add-Report '13_Devices_SeenInSignIns' $devFirst
$drs = @($taSign.Where({ $_.Resource -match '(?i)Device Registration' -or $_.X['Application ID'] -in '29d9ed98-a469-4536-ade2-f981bc1d605e', '01cb2876-7ebd-4aa4-9cc9-d28bd4d359a9' -or $_.X['Resource ID'] -eq '01cb2876-7ebd-4aa4-9cc9-d28bd4d359a9' }))
$drs | ForEach-Object { ConvertTo-SignInRow $_ } | Out-Report '13_TA_DeviceRegistration_SignIns'

# apps
$appAudit = @($changes.Where({ $_.Category -eq 'App' }))
$appUse = $scopeSign.Where({ $_.Application }) | Group-Object Application | ForEach-Object {
    $g = $_.Group; $f = $g[0]; $aid = $f.X['Application ID']
    $taHits = @($g | Where-Object { $_.Attribution -like "TA-*" })
    [pscustomobject]@{ Application = $_.Name; AppId = $aid; Note = $(if ($AppIdsOfInterest.ContainsKey([string]$aid)) { $AppIdsOfInterest[$aid] } elseif ($_.Name -match $ReSuspApp) { 'Known abused / bulk-mail / sync client' } else { '' })
        SignIns = $g.Count; TA_SignIns = $taHits.Count; FirstSeen_UTC = Format-Utc $f.TimeUtc; "FirstSeen_$TzLabel" = Format-Local $f.TimeUtc
        FirstSeenInsideWindow = ($f.TimeUtc -ge $WinStartUtc -and $f.TimeUtc -le $WinEndUtc); BaselineAvailable = ($DataStartUtc -lt $WinStartUtc)
        Resources = Get-Top ($g.Resource) 4; TA_UserAgents = Get-Top ($taHits.UserAgent) 3 }
} | Sort-Object @{ e = 'TA_SignIns'; Descending = $true }, FirstSeen_UTC
$appAudit | ForEach-Object { ConvertTo-ChangeRow $_ } | Out-Report '14_Apps_Consented_Added_Audit'
Add-Report '14_Apps_Used_In_SignIns' $appUse

# supplemental / endpoint
Add-Report '16_Identity_Alerts' ($All.Where({ $_.Kind -eq 'Identity' -and $_.Category -eq 'Alert' }) | ForEach-Object { $r = ConvertTo-Row $_; $r | Add-Member Severity $_.X.Severity -PassThru })
Write-EventReport '17_Identity_Supplemental_Unique' ($All.Where({ $_.Kind -eq 'Identity' -and $_.Supplemental -eq 'Unique' -and ($_.InWindow -or $_.Attribution) }))
Write-EventReport '18_DeviceTimeline_TA_IOC_Hits' ($All.Where({ $_.Kind -eq 'Device' -and $_.Attribution }))
Write-EventReport '19_TA_Activity_All' ($TA)
Add-Report '20_TA_Activity_ByDay_Category' (Group-Fast $TA { $args[0].LocalTime.ToString('yyyy-MM-dd') } | ForEach-Object {
    $o = [ordered]@{ "Date_$TzLabel" = $_.Name; Total = $_.Count }
    foreach ($cg in ($_.Group | Group-Object Category | Sort-Object Name)) { $o[$cg.Name] = $cg.Count }
    [pscustomobject]$o })
if ($ExportAllEvents) { $All | ForEach-Object { $r = ConvertTo-Row $_; $r | Add-Member Supplemental $_.Supplemental -PassThru } | Out-Report '99_All_Events_Normalized' }
#endregion

#region ---------------------------------------------------------------- DATA EXPOSURE - the bottom line
# Every TA-attributed touch of content (files, mail, Teams, Copilot) becomes an exposure, deduplicated per object across all
# sources and operations. Each object keeps its STRONGEST exposure class. Confidence tiers:
#   Likely taken (High)  : FileDownloaded/Sync, content read by script/API (FileAccessed from non-browser agents - Graph /content
#                          pulls only log FileAccessed), opened in a desktop/sync client (local copy), shared by link/invite,
#                          mail read by script/API or mail client, whole mail folder synced
#   Viewed (Medium)      : opened in a browser, mail read in OWA, Teams messages read, Copilot-accessed resources
#   Low                  : previews / thumbnails, SharePoint page or list views
Write-Step 'Computing the data exposure bottom line...'
$ExpRank = @{
    'Downloaded' = 1; 'Mail folder synced (all items)' = 1; 'Read by script/API' = 2; 'Mail read by script/API' = 2
    'Opened in desktop/sync client' = 3; 'Mail read by mail client' = 3; 'Shared via link/invite' = 4
    'Opened in browser' = 5; 'Mail read in browser (OWA)' = 5; 'Teams messages read' = 5; 'Accessed via Copilot' = 5
    'Previewed' = 6; 'Page/list viewed' = 7
}
function Get-Confidence([int]$rank) { if ($rank -le 4) { 'Likely taken (High)' } elseif ($rank -eq 5) { 'Viewed (Medium)' } else { 'Low (preview/page view)' } }
$ReBrowser   = '(?i)Mozilla/\d.*(Chrome|Safari|Firefox|Edg|Trident|Gecko)'
$ReOfficeApp = '(?i)OneDrive|SkyDrive|MSOffice|Microsoft Office|Microsoft Word|Microsoft Excel|Microsoft PowerPoint|ms-office|Teams/'
$ReMailApp   = '(?i)Outlook|eM Client|Thunderbird|Apple-?Mail|ExchangeServicesClient|MacOutlook|Mail/'
$ExpFiles  = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)
$ExpMail   = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)
$ExpFolder = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)
$ExpOther  = [Collections.Generic.Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)
$ExpEvents = [Collections.Generic.List[object]]::new()
$MailNoId = [Collections.Generic.Dictionary[string, long]]::new([StringComparer]::OrdinalIgnoreCase)   # folder -> items accessed without message ids
$Throttled = [Collections.Generic.List[object]]::new()

function Update-Exp($dict, [string]$key, [string]$kind, $e, [string]$cls) {
    $o = $null
    if (-not $dict.TryGetValue($key, [ref]$o)) {
        $o = [ExpObj]::new(); $o.Kind = $kind; $o.Key = $key; $o.First = $e.TimeUtc
        $dict[$key] = $o
    }
    $o.Last = $e.TimeUtc; $o.Events++
    $r = $ExpRank[$cls]; if ($r -lt $o.BestRank) { $o.BestRank = $r; $o.Best = $cls }
    $o.Classes[$cls] = 1 + [int]$o.Classes[$cls]
    if ($e.IP -and -not $o.IPs.Contains(";$($e.IP);")) { $o.IPs += "$($e.IP);" }
    if ($e.UserAgent -and $o.UaCount -lt 3 -and -not $o.UAs.Contains(";$($e.UserAgent);")) { $o.UAs += "$($e.UserAgent);"; $o.UaCount++ }
    if ($e.User -and -not $o.Users.Contains(";$($e.User);")) { $o.Users += "$($e.User);" }
    $lt = $e.X['LogonType']; if ($lt -and -not $o.Logon.Contains(";$lt;")) { $o.Logon += "$lt;" }
    return $o
}

foreach ($e in $TA) {
    if ($e.Kind -ne 'UAL') { continue }
    $op = $e.Operation; $ua = [string]$e.UserAgent; $cls = $null
    $scripted = (-not $ua) -or ($ua -match $ReSuspUA)
    if ($OpDownload.Contains($op)) { $cls = 'Downloaded' }
    elseif ($op -eq 'FileAccessed' -or $op -eq 'FileAccessedExtended') {
        $cls = if ($scripted) { 'Read by script/API' }
               elseif ($ua -match $ReOfficeApp) { 'Opened in desktop/sync client' }
               elseif ($ua -match $ReBrowser) { 'Opened in browser' }
               else { 'Read by script/API' }
    }
    elseif ($op -eq 'FilePreviewed') { $cls = 'Previewed' }
    elseif ($op -match '^(PageViewed|PageViewedExtended|ListViewed|ListItemViewed)$') { $cls = 'Page/list viewed' }
    elseif ($e.Category -eq 'Sharing' -and $op -match '(?i)LinkCreated|SharingSet|SharingInvitationCreated|AddedToSecureLink|LinkUsed|CompanyLinkCreated') { $cls = 'Shared via link/invite' }
    elseif ($op -eq 'MailItemsAccessed' -or $op -eq 'MessageBind') {
        $cls = if ($e.X['MailAccessType'] -eq 'Sync') { 'Mail folder synced (all items)' }
               elseif ($scripted) { 'Mail read by script/API' }
               elseif ($ua -match 'OWA' -or $ua -match $ReBrowser) { 'Mail read in browser (OWA)' }
               elseif ($ua -match $ReMailApp) { 'Mail read by mail client' }
               else { 'Mail read by script/API' }
        if ($e.X['Throttled']) { $Throttled.Add($e) }
    }
    elseif ($op -match '^(ChatRetrieved|MessagesListed|MessageRead|MessageHostedContentsListed)$') { $cls = 'Teams messages read' }
    elseif ($op -eq 'CopilotInteraction') { $cls = 'Accessed via Copilot' }
    if (-not $cls) { continue }
    $e.Exposure = $cls; $ExpEvents.Add($e)

    $mbx = if ($e.X['MailboxOwner']) { [string]$e.X['MailboxOwner'] } else { [string]$e.User }
    if ($cls -eq 'Mail folder synced (all items)') {
        foreach ($fp in ([string]$e.X['Folders'] -split '; ')) { if ($fp) { $o = Update-Exp $ExpFolder "$mbx|$fp" 'MailFolder' $e $cls; $o.Name = $fp; $o.Folder = $fp; $o.Site = $mbx } }
    }
    elseif ($cls -like 'Mail *') {
        $msgs = $e.X['Msgs']
        if ($msgs) {
            foreach ($m in $msgs) {
                $parts = $m.Split("`t"); $o = Update-Exp $ExpMail "$mbx|$($parts[1])" 'Email' $e $cls
                if (-not $o.Name) { $o.Name = $parts[1]; $o.Folder = $parts[0]; $o.Size = [long]$parts[2]; $o.Site = $mbx }
            }
        } else {
            $fk = "$mbx|" + $(if ($e.X['Folders']) { [string]$e.X['Folders'] } else { '(folder not recorded)' })
            $cur = 0L; [void]$MailNoId.TryGetValue($fk, [ref]$cur); $MailNoId[$fk] = $cur + [long]$e.ItemCount
        }
    }
    elseif ($cls -eq 'Teams messages read' -or $cls -eq 'Accessed via Copilot') {
        $o = Update-Exp $ExpOther "$cls|$($e.Object)" 'Other' $e $cls; $o.Name = $(if ($e.Object) { $e.Object } else { $cls }); $o.Items += [long]$e.ItemCount
    }
    else {
        $key = if ($e.Path) { $e.Path } elseif ($e.Object) { $e.Object } else { $null }
        if (-not $key) { continue }
        $kind = if ($cls -eq 'Page/list viewed' -or $key -match '(?i)\.aspx($|\?)') { 'Page' } else { 'File' }
        $o = Update-Exp $(if ($kind -eq 'Page') { $ExpOther } else { $ExpFiles }) $key $kind $e $cls
        if (-not $o.Name) {
            $o.Name = if ($e.Object) { $e.Object } else { Split-Path $key -Leaf }
            $o.Path = $key; $o.Site = Get-SiteFromUrl $key; $o.Folder = $e.X['Folder']
            $o.Ext = if ($e.X['FileExt']) { ([string]$e.X['FileExt']).ToLowerInvariant() } elseif ($o.Name -match '\.(\w{1,6})$') { $Matches[1].ToLowerInvariant() } else { '' }
        }
    }
}
$ExpEventsArr = $ExpEvents.ToArray()   # array so .ForEach() is PowerShell's
$fileObjs  = @($ExpFiles.Values)
$mailObjs  = @($ExpMail.Values)
$folderObj = @($ExpFolder.Values)
$otherObjs = @($ExpOther.Values)
$filesTaken  = @($fileObjs.Where({ $_.BestRank -le 4 }))
$filesViewed = @($fileObjs.Where({ $_.BestRank -eq 5 }))
$filesLow    = @($fileObjs.Where({ $_.BestRank -ge 6 }))
$mailTaken   = @($mailObjs.Where({ $_.BestRank -le 4 }))
$uniqMsg      = Get-UniqueCount $mailObjs.ForEach('Name')
$uniqMsgTaken = Get-UniqueCount $mailTaken.ForEach('Name')
$mailNoIdTotal = 0L; foreach ($v in $MailNoId.Values) { $mailNoIdTotal += $v }
$mailBytes = 0L; foreach ($m in $mailObjs) { $mailBytes += $m.Size }
$sitesExposed = Get-UniqueCount $fileObjs.ForEach('Site')
function Get-BestBreakdown($objs) { $h = [ordered]@{}; foreach ($o in ($objs | Sort-Object BestRank)) { $h[$o.Best] = 1 + [int]$h[$o.Best] }; (($h.Keys | ForEach-Object { "$_ $('{0:N0}' -f $h[$_])" }) -join '; ') }
$expFirst = if ($ExpEvents.Count) { $ExpEvents[0].TimeUtc } else { $null }; $expLast = if ($ExpEvents.Count) { $ExpEvents[$ExpEvents.Count - 1].TimeUtc } else { $null }
$peakHour = $null
if ($ExpEvents.Count) {
    $hb = @{}; foreach ($e in $ExpEvents) { $k = $e.LocalTime.ToString('yyyy-MM-dd HH:00'); $hb[$k] = [long]$hb[$k] + [long]$e.ItemCount }
    $peakHour = $hb.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 1
}
$BottomLine = "Threat actor exposure: {0:N0} unique files ({1:N0} likely taken, {2:N0} viewed only, {3:N0} preview-only) across {4:N0} sites, and {5:N0} unique emails{6}{7}." -f `
    $fileObjs.Count, $filesTaken.Count, $filesViewed.Count, $filesLow.Count, $sitesExposed, $uniqMsg,
    $(if ($folderObj.Count) { ", plus $($folderObj.Count) mail folder(s) synced in full (every item in them)" } else { '' }),
    $(if ($mailNoIdTotal) { ", plus {0:N0} mail item accesses with no message id recorded" -f $mailNoIdTotal } else { '' })

$blRows = [Collections.Generic.List[object]]::new()
function Add-BL([string]$m, $v, [string]$d = '') { $blRows.Add([pscustomobject]@{ Metric = $m; Value = $v; Detail = $d }) }
Add-BL 'BOTTOM LINE' $BottomLine 'Deduplicated across every source and operation. Each object counted once at its strongest exposure.'
Add-BL "Exposure window ($TzLabel)" $(if ($expFirst) { "$(Format-Local $expFirst) -> $(Format-Local $expLast)" } else { 'none' }) 'First to last TA content access of any kind'
Add-BL 'Unique files exposed (any)' $fileObjs.Count (Get-BestBreakdown $fileObjs)
Add-BL '  Files likely taken (High)' $filesTaken.Count 'Downloaded, read by script/API (FileAccessed from non-browser agent), opened in desktop/sync client, or shared by link'
Add-BL '  Files viewed only (Medium)' $filesViewed.Count 'Opened in a browser; content was displayed to the TA'
Add-BL '  Files preview-only (Low)' $filesLow.Count 'FilePreviewed only - thumbnails / hover previews'
Add-BL 'SharePoint / OneDrive sites touched' $sitesExposed (Get-Top $fileObjs.ForEach('Site') 5)
Add-BL 'File types exposed' (Get-UniqueCount $fileObjs.ForEach('Ext')) (Get-Top $fileObjs.ForEach('Ext') 12)
Add-BL 'Unique emails exposed (by InternetMessageId)' $uniqMsg ("$(Get-BestBreakdown $mailObjs) | $($mailObjs.Count) mailbox copies")
Add-BL '  Emails likely taken (High)' $uniqMsgTaken 'Read by script/API or a mail client (content transferred to the TA)'
Add-BL '  Email volume (known sizes)' ('{0:N1} MB' -f ($mailBytes / 1MB)) 'Sum of SizeInBytes on identified messages'
Add-BL 'Mail folders synced in full' $folderObj.Count ((($folderObj | ForEach-Object { $_.Name }) | Select-Object -First 15) -join '; ')
Add-BL 'Mail item accesses without message id' $mailNoIdTotal ((($MailNoId.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 8) | ForEach-Object { "$($_.Key) ($($_.Value))" }) -join '; ')
Add-BL 'MailItemsAccessed throttling events' $Throttled.Count $(if ($Throttled.Count) { 'Mailbox auditing was THROTTLED - later mail access in the next 24h is not logged. Treat the whole mailbox as exposed for that period.' } else { 'None seen' })
Add-BL 'Teams / Copilot / page exposures' $otherObjs.Count (Get-BestBreakdown $otherObjs)
Add-BL 'Peak exposure hour' $(if ($peakHour) { "$($peakHour.Key) $TzLabel - $('{0:N0}' -f $peakHour.Value) items" } else { '' }) 'Items (files + mail items) touched in the busiest hour'
Add-BL 'Exposure by IP' (Get-UniqueCount $ExpEventsArr.ForEach('IP')) (Get-Top $ExpEventsArr.ForEach('IP') 6)
Add-BL 'Exposure by user agent' (Get-UniqueCount $ExpEventsArr.ForEach('UserAgent')) (Get-Top $ExpEventsArr.ForEach('UserAgent') 4)

# per-object detail (fast writer - can be hundreds of thousands of rows)
function Write-ExpCsv([string]$Name, [string[]]$Cols, $Objs, [scriptblock]$Line) {
    $w = [IO.StreamWriter]::new((Join-Path $OutputPath "$Name.csv"), $false, [Text.UTF8Encoding]::new($true)); $sep = [string][char]1
    try {
        $w.WriteLine('"' + ($Cols -join '","') + '"')
        foreach ($o in $Objs) { $w.WriteLine('"' + ([string]::Join($sep, [string[]](& $Line $o))).Replace('"', '""').Replace($sep, '","') + '"') }
    } finally { $w.Dispose() }
    $Reports[$Name] = @($Objs | Select-Object -First 2000 | ForEach-Object { $v = & $Line $_; $r = [ordered]@{}; for ($i = 0; $i -lt $Cols.Count; $i++) { $r[$Cols[$i]] = $v[$i] }; [pscustomobject]$r })
}
function Format-Classes($o) { (($o.Classes.GetEnumerator() | Sort-Object { $ExpRank[$_.Key] }) | ForEach-Object { "$($_.Key) ($($_.Value))" }) -join '; ' }
Write-ExpCsv '21_Data_Exposed_Files' @('File', 'Extension', 'Exposure', 'Confidence', 'AllExposureTypes', 'Events', 'FirstExposed_UTC', "FirstExposed_$TzLabel", "LastExposed_$TzLabel", 'Site', 'Folder', 'Path', 'IPs', 'UserAgents', 'Users') $fileObjs {
    param($o) @($o.Name, $o.Ext, $o.Best, (Get-Confidence $o.BestRank), (Format-Classes $o), $o.Events, $o.First.ToString($Fmt), (Format-Local $o.First), (Format-Local $o.Last), $o.Site, $o.Folder, $o.Path, $o.IPs.Trim(';'), $o.UAs.Trim(';'), $o.Users.Trim(';')) }
Write-ExpCsv '22_Data_Exposed_Emails' @('Mailbox', 'InternetMessageId', 'Folder', 'SizeBytes', 'Exposure', 'Confidence', 'AllExposureTypes', 'Events', 'FirstExposed_UTC', "FirstExposed_$TzLabel", "LastExposed_$TzLabel", 'IPs', 'Clients', 'AccessedByAccount') $mailObjs {
    param($o) @($o.Site, $o.Name, $o.Folder, $o.Size, $o.Best, (Get-Confidence $o.BestRank), (Format-Classes $o), $o.Events, $o.First.ToString($Fmt), (Format-Local $o.First), (Format-Local $o.Last), $o.IPs.Trim(';'), $o.UAs.Trim(';'), $o.Users.Trim(';')) }
Write-ExpCsv '23_Data_Exposed_MailFolders_Synced' @('Mailbox', 'Folder', 'Meaning', 'Syncs', "FirstSync_$TzLabel", "LastSync_$TzLabel", 'IPs', 'Clients') $folderObj {
    param($o) @($o.Site, $o.Name, 'Entire folder downloaded to a client - every item in it is exposed', $o.Events, (Format-Local $o.First), (Format-Local $o.Last), $o.IPs.Trim(';'), $o.UAs.Trim(';')) }
Write-ExpCsv '24_Data_Exposed_Other' @('Kind', 'Object', 'Exposure', 'Confidence', 'Events', 'Items', "First_$TzLabel", "Last_$TzLabel", 'IPs', 'UserAgents') $otherObjs {
    param($o) @($o.Kind, $o.Name, $o.Best, (Get-Confidence $o.BestRank), $o.Events, $o.Items, (Format-Local $o.First), (Format-Local $o.Last), $o.IPs.Trim(';'), $o.UAs.Trim(';')) }
Add-Report '23_Mail_Accessed_Without_MessageId' ($MailNoId.GetEnumerator() | Sort-Object Value -Descending | ForEach-Object { $kp = $_.Key.Split('|', 2); [pscustomobject]@{ Mailbox = $kp[0]; Folder = $kp[1]; ItemsAccessed = $_.Value; Note = 'MailItemsAccessed record carried no InternetMessageId (aggregated or truncated record). Count only.' } })

# by day: events per class + NEW unique objects first exposed that day + running totals
$ExpClassOrder = @('Downloaded', 'Read by script/API', 'Opened in desktop/sync client', 'Shared via link/invite', 'Opened in browser', 'Previewed',
                   'Mail folder synced (all items)', 'Mail read by script/API', 'Mail read by mail client', 'Mail read in browser (OWA)', 'Teams messages read', 'Accessed via Copilot', 'Page/list viewed')
$dayEv = @{}; $dayNewF = @{}; $dayNewFT = @{}; $dayNewM = @{}
foreach ($e in $ExpEvents) { $d = $e.LocalTime.ToString('yyyy-MM-dd'); $k = "$d|$($e.Exposure)"; $dayEv[$k] = [long]$dayEv[$k] + [long]$e.ItemCount; $dayEv[$d] = 1 }
foreach ($o in $fileObjs) { $d = (ConvertTo-Local $o.First).ToString('yyyy-MM-dd'); $dayNewF[$d] = 1 + [int]$dayNewF[$d]; if ($o.BestRank -le 4) { $dayNewFT[$d] = 1 + [int]$dayNewFT[$d] } }
$idFirst = @{}; foreach ($o in $mailObjs) { $f0 = $idFirst[$o.Name]; if ($null -eq $f0 -or $o.First -lt $f0) { $idFirst[$o.Name] = $o.First } }
foreach ($f0 in $idFirst.Values) { $d = (ConvertTo-Local $f0).ToString('yyyy-MM-dd'); $dayNewM[$d] = 1 + [int]$dayNewM[$d] }
$expDays = @(($dayEv.Keys + $dayNewF.Keys + $dayNewM.Keys) | Where-Object { $_ -notmatch '\|' } | Sort-Object -Unique)
$cumF = 0; $cumM = 0
$expDayRows = foreach ($d in $expDays) {
    $cumF += [int]$dayNewF[$d]; $cumM += [int]$dayNewM[$d]
    $o = [ordered]@{ "Date_$TzLabel" = $d; NewUniqueFiles = [int]$dayNewF[$d]; NewUniqueFiles_LikelyTaken = [int]$dayNewFT[$d]; NewUniqueEmails = [int]$dayNewM[$d]
                     CumulativeUniqueFiles = $cumF; CumulativeUniqueEmails = $cumM }
    foreach ($c in $ExpClassOrder) { $o["Items: $c"] = [long]$dayEv["$d|$c"] }
    [pscustomobject]$o
}
Add-Report '25_Data_Exposed_ByDay' $expDayRows

# bursts (these drive the timeline)
$ExpBursts = Get-Bursts $ExpEvents $BurstGapMinutes
$expBurstRows = foreach ($b in $ExpBursts) {
    $mins = [Math]::Max(1, ($b.End - $b.Start).TotalMinutes)
    $fe = $b.Events.Where({ $_.Exposure -notlike 'Mail*' -and $_.Exposure -notin 'Teams messages read', 'Accessed via Copilot' })
    $me = $b.Events.Where({ $_.Exposure -like 'Mail*' })
    $mi = 0L; foreach ($m in $me) { $mi += $m.ItemCount }
    [pscustomobject]@{ "Start_$TzLabel" = Format-Local $b.Start; "End_$TzLabel" = Format-Local $b.End; Start_UTC = Format-Utc $b.Start; End_UTC = Format-Utc $b.End
        Minutes = [Math]::Round($mins, 1); Events = $b.Count; UniqueFiles = (Get-UniqueCount $fe.ForEach('Path')); MailItems = $mi
        ItemsPerHour = [Math]::Round($b.Items / $mins * 60); Breakdown = (Get-Top $b.Events.ForEach('Exposure') 8)
        Sites = (Get-Top $fe.ForEach({ Get-SiteFromUrl $_.Path }) 4); MailFolders = (Get-Top $me.ForEach({ $_.X['Folders'] -split '; ' }) 5)
        IPs = (Get-Top $b.Events.ForEach('IP') 3); UserAgents = (Get-Top $b.Events.ForEach('UserAgent') 2) }
}
Add-Report '26_Data_Exposure_Bursts' $expBurstRows

# by location and by file type
Add-Report '27_Data_Exposed_ByLocation' (Group-Fast $fileObjs { $o = $args[0]; if ($o.Folder) { "$($o.Site) | $($o.Folder)" } else { $o.Site } } | ForEach-Object {
    $g = $_.Group
    [pscustomobject]@{ Location = $_.Name; UniqueFiles = $_.Count; LikelyTaken = $g.Where({ $_.BestRank -le 4 }).Count; ViewedOnly = $g.Where({ $_.BestRank -eq 5 }).Count
                       PreviewOnly = $g.Where({ $_.BestRank -ge 6 }).Count; FileTypes = (Get-Top $g.ForEach('Ext') 6) }
} | Sort-Object UniqueFiles -Descending)
Add-Report '28_Data_Exposed_ByFileType' (Group-Fast $fileObjs { $args[0].Ext } | ForEach-Object {
    $g = $_.Group
    [pscustomobject]@{ Extension = $(if ($_.Name) { $_.Name } else { '(none)' }); UniqueFiles = $_.Count; LikelyTaken = $g.Where({ $_.BestRank -le 4 }).Count; ViewedOnly = $g.Where({ $_.BestRank -eq 5 }).Count; PreviewOnly = $g.Where({ $_.BestRank -ge 6 }).Count }
} | Sort-Object UniqueFiles -Descending)
# ---------------- by container: each OneDrive, SharePoint site and mailbox the exposed data came from
$PersonalMap = @{}   # OneDrive personal-url id (jdoe_contoso_com) -> UPN
$knownUpn = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($e in $All) {
    if ($e.User -match '@') { [void]$knownUpn.Add($e.User) }
    if ($e.Kind -eq 'UAL' -and $e.X['MailboxOwner']) { [void]$knownUpn.Add($e.X['MailboxOwner']) }
    if ($e.Kind -eq 'Audit') { foreach ($t in $e.X.TargetUpns) { [void]$knownUpn.Add($t) } }
}
foreach ($u in $knownUpn) { $PersonalMap[($u.ToLowerInvariant() -replace '[^a-z0-9]', '_')] = $u.ToLowerInvariant() }
$TenantDomU = @($knownUpn | ForEach-Object { if ($_ -match '@(.+)$') { $Matches[1].ToLowerInvariant() } } | Sort-Object -Unique | ForEach-Object { [pscustomobject]@{ Dom = $_; U = ($_ -replace '[^a-z0-9]', '_') } } | Sort-Object { $_.U.Length } -Descending)
function Get-Container([string]$site) {
    if ($site -match '(?i)-my\.sharepoint\.[a-z.]+/personal/([^/]+)') {
        $id = $Matches[1].ToLowerInvariant(); $own = $PersonalMap[$id]
        if ($own) { return [pscustomobject]@{ Type = 'OneDrive'; Name = $own; Owner = $own; Url = $site } }
        foreach ($d in $TenantDomU) { if ($id.EndsWith("_$($d.U)")) { $g = ($id.Substring(0, $id.Length - $d.U.Length - 1) -replace '_', '.') + "@$($d.Dom)"; return [pscustomobject]@{ Type = 'OneDrive'; Name = $g; Owner = "$g (guessed from OneDrive URL)"; Url = $site } } }
        return [pscustomobject]@{ Type = 'OneDrive'; Name = $id; Owner = "$id (owner not resolved)"; Url = $site }
    }
    if ($site -match '(?i)/teams/([^/]+)') { return [pscustomobject]@{ Type = 'SharePoint site (Teams)'; Name = [uri]::UnescapeDataString($Matches[1]); Owner = ''; Url = $site } }
    if ($site -match '(?i)/sites/([^/]+)') { return [pscustomobject]@{ Type = 'SharePoint site'; Name = [uri]::UnescapeDataString($Matches[1]); Owner = ''; Url = $site } }
    if ($site -match '(?i)^https?://[^/]+$') { return [pscustomobject]@{ Type = 'SharePoint root site'; Name = $site; Owner = ''; Url = $site } }
    return [pscustomobject]@{ Type = 'Other'; Name = $site; Owner = ''; Url = $site }
}
$contCache = @{}
$Cont = [ordered]@{}
function Get-ContAgg($c) {
    $k = "$($c.Type)|$($c.Name)"; $a = $Cont[$k]
    if (-not $a) {
        $own = [bool]($c.Owner -and $Compromised.Contains(($c.Owner -split ' ')[0]))
        $a = [pscustomobject]@{ ContainerType = $c.Type; Container = $c.Name; Owner = $c.Owner; OwnedByCompromisedAccount = $own; Url = $c.Url
            UniqueFiles = 0; UniqueEmails = 0; LikelyTaken = 0; ViewedOnly = 0; PreviewOnly = 0; FoldersSyncedInFull = 0; MailItemsNoId = 0L
            First = [datetime]::MaxValue; Last = [datetime]::MinValue; Folders = [Collections.Generic.List[string]]::new(); Exts = [Collections.Generic.List[string]]::new()
            IPs = [Collections.Generic.HashSet[string]]::new(); AccessedAs = [Collections.Generic.HashSet[string]]::new(); SyncedFolders = [Collections.Generic.List[string]]::new() }
        $Cont[$k] = $a
    }
    return $a
}
function Add-ContObj($a, $o, [string]$folderLabel, [switch]$NoCount) {
    if (-not $NoCount) { if ($o.BestRank -le 4) { $a.LikelyTaken++ } elseif ($o.BestRank -eq 5) { $a.ViewedOnly++ } else { $a.PreviewOnly++ } }
    if ($o.First -lt $a.First) { $a.First = $o.First }; if ($o.Last -gt $a.Last) { $a.Last = $o.Last }
    if ($folderLabel) { $a.Folders.Add($folderLabel) }
    foreach ($ip in $o.IPs.Split(';')) { if ($ip) { [void]$a.IPs.Add($ip) } }
    foreach ($l in $o.Logon.Split(';')) { if ($l) { [void]$a.AccessedAs.Add($l) } }
}
$folderAgg = @{}
function Add-FolderAgg([string]$ctype, [string]$cname, [string]$owner, [string]$folder, $o, [string]$note = '', [switch]$NoCount) {
    $k = "$ctype|$cname|$folder"; $f = $folderAgg[$k]
    if (-not $f) { $f = [pscustomobject]@{ ContainerType = $ctype; Container = $cname; Owner = $owner; Folder = $folder; UniqueItems = 0; LikelyTaken = 0; ViewedOnly = 0; PreviewOnly = 0; First = [datetime]::MaxValue; Last = [datetime]::MinValue; Note = $note }; $folderAgg[$k] = $f }
    if ($note) { $f.Note = $note }
    if (-not $NoCount) { $f.UniqueItems++; if ($o.BestRank -le 4) { $f.LikelyTaken++ } elseif ($o.BestRank -eq 5) { $f.ViewedOnly++ } else { $f.PreviewOnly++ } }
    if ($o.First -lt $f.First) { $f.First = $o.First }; if ($o.Last -gt $f.Last) { $f.Last = $o.Last }
}
foreach ($o in $fileObjs) {
    $c = $contCache[$o.Site]; if (-not $c) { $c = Get-Container $o.Site; $contCache[$o.Site] = $c }
    $fl = (($o.Folder -split '/') | Where-Object { $_ } | Select-Object -First 3) -join '/'
    $a = Get-ContAgg $c; $a.UniqueFiles++; $a.Exts.Add($o.Ext); Add-ContObj $a $o $fl
    Add-FolderAgg $c.Type $c.Name $c.Owner $(if ($fl) { $fl } else { '(root)' }) $o
}
foreach ($o in $mailObjs) {
    $m = [pscustomobject]@{ Type = 'Mailbox'; Name = $o.Site; Owner = $o.Site; Url = '' }
    $a = Get-ContAgg $m; $a.UniqueEmails++; Add-ContObj $a $o $o.Folder
    Add-FolderAgg 'Mailbox' $o.Site $o.Site $o.Folder $o
}
foreach ($o in $folderObj) {
    $a = Get-ContAgg ([pscustomobject]@{ Type = 'Mailbox'; Name = $o.Site; Owner = $o.Site; Url = '' }); $a.FoldersSyncedInFull++; $a.SyncedFolders.Add($o.Name); Add-ContObj $a $o $null -NoCount
    Add-FolderAgg 'Mailbox' $o.Site $o.Site $o.Name $o 'ENTIRE FOLDER SYNCED - every item exposed (item count unknown)' -NoCount
}
foreach ($kv in $MailNoId.GetEnumerator()) {
    $kp = $kv.Key.Split('|', 2)
    $a = Get-ContAgg ([pscustomobject]@{ Type = 'Mailbox'; Name = $kp[0]; Owner = $kp[0]; Url = '' }); $a.MailItemsNoId += $kv.Value
}
$contRows = foreach ($a in $Cont.Values) {
    [pscustomobject]@{
        ContainerType = $a.ContainerType; Container = $a.Container; Owner = $a.Owner
        Whose = $(if ($a.ContainerType -in 'OneDrive', 'Mailbox') { if ($a.OwnedByCompromisedAccount) { "Compromised account's own" } else { 'ANOTHER USER' } } else { 'Shared site' })
        AccessedAs = (@($a.AccessedAs) -join ', '); UniqueItems = $a.UniqueFiles + $a.UniqueEmails; UniqueFiles = $a.UniqueFiles; UniqueEmails = $a.UniqueEmails
        LikelyTaken = $a.LikelyTaken; ViewedOnly = $a.ViewedOnly; PreviewOnly = $a.PreviewOnly; FoldersSyncedInFull = $a.FoldersSyncedInFull
        SyncedFolders = (@($a.SyncedFolders) -join '; '); MailItemsWithoutMessageId = $a.MailItemsNoId
        "FirstExposed_$TzLabel" = $(if ($a.First -ne [datetime]::MaxValue) { Format-Local $a.First }); "LastExposed_$TzLabel" = $(if ($a.Last -ne [datetime]::MinValue) { Format-Local $a.Last })
        TopFolders = (Get-Top $a.Folders 6); FileTypes = (Get-Top $a.Exts 6); IPs = (@($a.IPs) -join '; '); Url = $a.Url
    }
}
$contRows = @($contRows | Sort-Object @{ e = 'LikelyTaken'; Descending = $true }, @{ e = 'UniqueItems'; Descending = $true })
Add-Report '29_Data_Exposed_ByContainer' $contRows
Add-Report '29_Data_Exposed_ByContainer_Folder' ($folderAgg.Values | Sort-Object ContainerType, Container, @{ e = 'UniqueItems'; Descending = $true } | ForEach-Object {
    [pscustomobject]@{ ContainerType = $_.ContainerType; Container = $_.Container; Owner = $_.Owner; Folder = $_.Folder; UniqueItems = $_.UniqueItems; LikelyTaken = $_.LikelyTaken
                       ViewedOnly = $_.ViewedOnly; PreviewOnly = $_.PreviewOnly; "FirstExposed_$TzLabel" = Format-Local $_.First; "LastExposed_$TzLabel" = Format-Local $_.Last; Note = $_.Note } })
$cOD = @($contRows | Where-Object ContainerType -eq 'OneDrive'); $cSP = @($contRows | Where-Object ContainerType -like 'SharePoint*'); $cMB = @($contRows | Where-Object ContainerType -eq 'Mailbox')
$ContSummary = "{0} OneDrive(s) ({1} belonging to other users), {2} SharePoint site(s), {3} mailbox(es) ({4} other than the compromised account)" -f `
    $cOD.Count, @($cOD | Where-Object Whose -eq 'ANOTHER USER').Count, $cSP.Count, $cMB.Count, @($cMB | Where-Object Whose -eq 'ANOTHER USER').Count
$blRows.Insert(1, [pscustomobject]@{ Metric = 'Where it came from'; Value = $Cont.Count; Detail = "$ContSummary. See 29_Data_Exposed_ByContainer." })
Add-Report '00_BOTTOM_LINE_Data_Exposed' $blRows
Write-Step "Containers: $ContSummary"
Write-Step ("Exposure: {0:N0} unique files ({1:N0} likely taken), {2:N0} unique emails, {3} folders synced" -f $fileObjs.Count, $filesTaken.Count, $uniqMsg, $folderObj.Count)
#endregion

#region ---------------------------------------------------------------- Key events (dfir_timeline_generator format)
Write-Step 'Building key events timeline...'
$Key = [Collections.Generic.List[object]]::new()
function Add-Key([datetime]$utc, [string]$header, [System.Collections.Specialized.OrderedDictionary]$fields, [string[]]$tags) {
    $lines = [Collections.Generic.List[string]]::new()
    foreach ($k in $fields.Keys) { $v = [string]$fields[$k]; if ($v -and $v.Trim()) { if ($v.Length -gt 900) { $v = $v.Substring(0, 900) + '...' }; $lines.Add("$($k): $($v.Trim())") } }
    $lines.Add("Time (UTC): $(Format-Utc $utc)")
    $Key.Add([pscustomobject]@{ UtcSort = $utc; DateTime = Format-Local $utc; EventHeader = $header.ToUpperInvariant(); EventDescription = ($lines -join "`n"); Tags = (($tags | Where-Object { $_ } | Select-Object -Unique -First 5) -join ';') })
}
function Get-Who([string]$u) { $u }   # dfir_timeline_generator expands emails to "Name <email>" via Entities.csv
function Get-SignInFields($s) {
    [ordered]@{ User = Get-Who $s.User; 'Source IP' = $s.IP; Location = $s.Location; ASN = $s.X['Autonomous system number']; Application = $s.Application; Resource = $s.Resource
        'Client App' = $s.X['Client app']; 'User Agent' = $s.UserAgent; 'Auth Protocol' = $s.X['Authentication Protocol']; 'Transfer Method' = $s.X['Original transfer method']
        'Incoming Token' = $s.X['Incoming token type']; MFA = "$($s.X['Multifactor authentication result']) $($s.X['Multifactor authentication auth method'])"
        'Auth Methods' = (Get-AuthText $s.RequestId); Status = "$($s.Status) $($s.X['Sign-in error code']) $($s.X['Failure reason'])"; 'Session ID' = $s.SessionId; Attribution = $s.Attribution; 'Log Source' = $s.Source }
}
$userSign = @($taSign.Where({ $_.Kind -eq 'SignIn' }))
$succ = @($userSign.Where({ $_.Status -match '(?i)success' }))
$firstInteractive = $succ.Where({ $_.Source -eq 'SignIn-Interactive' }) | Select-Object -First 1
$initial = if ($firstInteractive) { $firstInteractive } else { $succ | Select-Object -First 1 }
if (-not $initial) { $initial = $TA.Where({ $_.Category -in 'SignIn', 'SignIn-UAL' }) | Select-Object -First 1 }
$firstAttempt = $userSign | Select-Object -First 1
if ($firstAttempt -and $initial -and $firstAttempt.TimeUtc -lt $initial.TimeUtc) {
    $f = Get-SignInFields $firstAttempt; $f.Insert(0, 'Description', 'First sign-in attempt from threat actor infrastructure (before first success).')
    Add-Key $firstAttempt.TimeUtc 'First TA Sign-in Attempt' $f @('Threat Actor', 'Sign-in Attempt')
}
$deviceCodeSeen = $false
if ($initial) {
    $f = if ($initial.Kind -eq 'SignIn') { Get-SignInFields $initial } else { [ordered]@{ User = $initial.User; 'Source IP' = $initial.IP; 'Log Source' = $initial.Source } }
    $tags = @('Initial Access', 'Threat Actor')
    $hint = "$($initial.X['Authentication Protocol']) $($initial.X['Original transfer method'])"
    if ($hint -match '(?i)deviceCode') { $tags += 'Device Code Phishing'; $deviceCodeSeen = $true }
    elseif ($initial.X['Incoming token type'] -match '(?i)refresh|primary') { $tags += 'Token Replay' }
    else { $tags += 'Suspicious Login' }
    $f.Insert(0, 'Description', 'First successful sign-in from threat actor infrastructure. Treat as initial account access unless earlier evidence exists.')
    Add-Key $initial.TimeUtc 'Initial Account Access' $f $tags
}
# new TA IPs over time
$seenIp = @{}
foreach ($e in $TA) {
    if (-not $e.IP -or $seenIp.ContainsKey($e.IP)) { continue }
    $seenIp[$e.IP] = $true
    if ($initial -and $e.IP -eq $initial.IP) { continue }
    $f = [ordered]@{ Description = "First activity seen from this IP ($($e.Attribution))."; User = Get-Who $e.User; 'Source IP' = $e.IP; Location = $e.Location
                     'First Action' = "$($e.Category) / $($e.Operation)"; 'User Agent' = $e.UserAgent; 'Log Source' = $e.Source }
    $tg = if ($e.Attribution -eq 'TA-IP') { @('Threat Actor', 'New TA IP') } else { @('Threat Actor', 'Session Reuse', 'New IP') }
    Add-Key $e.TimeUtc $(if ($e.Attribution -eq 'TA-IP') { 'New Threat Actor IP Observed' } else { 'TA Session Reused From New IP' }) $f $tg
}
# device code / auth transfer / token broker / graph / automation
$dcSeen = @{}
foreach ($s in $userSign) {
    $hint = "$($s.X['Authentication Protocol']) $($s.X['Original transfer method'])"
    if ($hint -match '(?i)deviceCode|transfer' -and $hint.Trim()) {
        $k = "$($s.User)|$($s.Application)"; if ($dcSeen.ContainsKey($k)) { continue }; $dcSeen[$k] = $true; $deviceCodeSeen = $true
        $f = Get-SignInFields $s; $f.Insert(0, 'Description', 'Device code / authentication transfer flow used by threat actor (consistent with device-code phishing).')
        Add-Key $s.TimeUtc 'Device Code Authentication' $f @('Threat Actor', 'Device Code Phishing', 'Initial Access')
    }
}
$graph = @($taSign.Where({ $_.Status -match '(?i)success' }) | Where-Object { $_.Resource -match '(?i)Microsoft Graph|Windows Azure Active Directory' -or $_.X['Resource ID'] -eq '00000003-0000-0000-c000-000000000000' })
if ($graph) {
    $g0 = $graph[0]
    $f = [ordered]@{ Description = "Threat actor obtained tokens for Microsoft Graph / Azure AD Graph ($($graph.Count) sign-ins). Microsoft reports Graph enumeration of users, groups, roles, auth methods and apps in this campaign; Graph activity logs are needed to see the queries."
                     User = Get-Who $g0.User; 'Source IP' = Get-Top ($graph.IP) 3; Application = Get-Top ($graph.Application) 3; 'User Agent' = Get-Top ($graph.UserAgent) 3
                     'Last Seen' = Format-Local $graph[-1].TimeUtc; 'Log Source' = 'Entra sign-ins' }
    Add-Key $g0.TimeUtc 'Microsoft Graph Access (Possible Recon)' $f @('Threat Actor', 'Discovery', 'Graph API')
}
$auto = @($TA.Where({ $_.UserAgent -match $ReSuspUA }))
if ($auto) {
    $f = [ordered]@{ Description = "Scripted / automation user agent used by threat actor ($($auto.Count) events)."; 'User Agent' = Get-Top ($auto.UserAgent) 3; 'Source IP' = Get-Top ($auto.IP) 3
                     Actions = Get-Top ($auto.Category) 6; 'Last Seen' = Format-Local $auto[-1].TimeUtc }
    Add-Key $auto[0].TimeUtc 'Automation Tooling Observed' $f @('Threat Actor', 'Automation', 'python-httpx')
}
foreach ($s in ($drs | Select-Object -First 5)) {
    $f = Get-SignInFields $s; $f.Insert(0, 'Description', 'Threat actor sign-in to Device Registration Service / Authentication Broker (device join or PRT abuse).')
    Add-Key $s.TimeUtc 'TA Device Registration Sign-in' $f @('Threat Actor', 'Persistence', 'Device Registration')
}
# changes
$majorCnt = 0
foreach ($e in $changes) {
    $hdr = $null; $tags = @()
    switch ($e.Category) {
        'MFA' {
            $hdr = if ($e.Operation -match '(?i)delete|remove') { 'MFA Method Removed' } elseif ($e.Operation -match '(?i)^Update user') { 'MFA Properties Updated On User' } elseif ($e.Operation -match '(?i)default|changed|update') { 'MFA Method Changed' } else { 'MFA Method Registered' }
            $tags = @('MFA', 'Persistence'); if ($e.X.AdminRemoval) { $hdr = 'Remediation: MFA Method Removed By Admin'; $tags = @('Remediation') }
        }
        'Device'      { $hdr = "Device Change: $($e.Operation)"; $tags = @('Device', 'Persistence') }
        'App'         { $hdr = "Application Change: $($e.Operation)"; $tags = @('Application', 'Persistence') }
        'Role'        { $hdr = "Role Change: $($e.Operation)"; $tags = @('Privilege Escalation') }
        'Remediation' { $hdr = "Remediation: $($e.Operation)"; $tags = @('Remediation') }
        'MailRule'    { $hdr = "Mailbox Rule / Forwarding: $($e.Operation)"; $tags = @('Inbox Rule', 'Defense Evasion') }
        'MailboxPerm' { $hdr = "Mailbox Permission: $($e.Operation)"; $tags = @('Persistence') }
        'AccountChange' { if ($e.Operation -match $ReMajor -or $e.Attribution -like 'TA-*') { $hdr = "Account Change: $($e.Operation)"; $tags = @('Account Change') } }
    }
    if (-not $hdr) { continue }
    if ($e.Attribution -like 'TA-*') { $tags = @('Threat Actor') + $tags }
    $majorCnt++
    $f = [ordered]@{ Description = "$($e.Operation) - $($e.Status)"; Actor = Get-Who $e.User; Target = $(if ($e.X.Targets) { $e.X.Targets } else { $e.Object }); 'Source IP' = $e.IP
                     Attribution = $(if ($e.Attribution) { $e.Attribution } else { 'Unattributed (in window, in-scope account)' }); Reason = $e.X.ResultReason; 'Actions Taken' = $e.Detail
                     'User Agent' = $e.UserAgent; 'Log Source' = $e.Source }
    Add-Key $e.TimeUtc $hdr $f $tags
}
# activity bursts
function Add-BurstKeys($events, [string]$label, [string[]]$tags, [switch]$StartStop, [scriptblock]$Extra) {
    foreach ($b in (Get-Bursts $events $BurstGapMinutes)) {
        $mins = [Math]::Max(1, ($b.End - $b.Start).TotalMinutes)
        $f = [ordered]@{ Description = "$label - $($b.Count) events / $($b.Items) items between $(Format-Local $b.Start) and $(Format-Local $b.End) $TzLabel ($([Math]::Round($mins)) min, ~$([Math]::Round($b.Items / $mins * 60)) items/hour)."
                         User = Get-Top ($b.Events.User) 3; 'Source IP' = Get-Top ($b.Events.IP) 3; 'User Agent' = Get-Top ($b.Events.UserAgent) 2 }
        if ($Extra) { $more = & $Extra $b; foreach ($k in $more.Keys) { $f[$k] = $more[$k] } }
        $f['Log Source'] = 'Purview UAL'
        if ($StartStop -and $b.Count -gt 1) {
            Add-Key $b.Start "$label Started" $f ($tags + 'Start')
            $f2 = [ordered]@{ Description = "$label ended. $($b.Count) events / $($b.Items) items since $(Format-Local $b.Start) $TzLabel."; 'Source IP' = Get-Top ($b.Events.IP) 3 }
            Add-Key $b.End "$label Ended" $f2 ($tags + 'Stop')
        } else { Add-Key $b.Start $label $f $tags }
    }
}
# DATA EXPOSURE start/stop (all content access: downloads, API/script reads, opens, mail, sync, Teams, Copilot)
foreach ($br in $ExpBursts) {
    $row = $expBurstRows | Where-Object { $_.Start_UTC -eq (Format-Utc $br.Start) } | Select-Object -First 1
    $taken = $br.Events.Where({ $ExpRank[$_.Exposure] -le 4 }).Count
    $tags = @('Threat Actor', 'Data Exposure', $(if ($taken) { 'Exfiltration' } else { 'Collection' }))
    $f = [ordered]@{ Description = "Threat actor content access began: $($row.UniqueFiles) unique files and $($row.MailItems) mail items in $($br.Count) events over $($row.Minutes) min (~$($row.ItemsPerHour) items/hour). $taken events are likely-taken class."
                     'Exposure Breakdown' = $row.Breakdown; Sites = $row.Sites; 'Mail Folders' = $row.MailFolders; 'Source IP' = $row.IPs; 'User Agent' = $row.UserAgents
                     'Sample Files' = ((Get-UniqueFirst $br.Events.Where({ $_.Exposure -notlike 'Mail*' }).ForEach('Object') 8) -join '; '); 'Log Source' = 'Purview UAL' }
    if ($br.Count -gt 1) {
        Add-Key $br.Start 'Data Exposure Started' $f ($tags + 'Start')
        Add-Key $br.End 'Data Exposure Ended' ([ordered]@{ Description = "Content access burst ended: $($row.UniqueFiles) unique files, $($row.MailItems) mail items since $(Format-Local $br.Start) $TzLabel."; 'Exposure Breakdown' = $row.Breakdown; 'Source IP' = $row.IPs }) ($tags + 'Stop')
    } else { Add-Key $br.Start 'Data Exposure' $f $tags }
}
$siteRows = @($contRows | Where-Object ContainerType -like 'SharePoint*')
foreach ($c in (@($contRows | Where-Object Whose -eq 'ANOTHER USER') + $(if ($siteRows.Count -le 30) { $siteRows } else { @() }) | Select-Object -First 60)) {
    $first = ConvertTo-UtcTime $c."FirstExposed_$TzLabel" $Tz
    if (-not $first) { continue }
    $hdr = if ($c.Whose -eq 'ANOTHER USER') { "Access To Another User's $($c.ContainerType)" } else { "First Access: $($c.ContainerType)" }
    Add-Key $first $hdr ([ordered]@{ Description = "First threat actor exposure in $($c.ContainerType) '$(if ($c.ContainerType -like 'SharePoint*') { $c.Url } else { $c.Container })': $($c.UniqueItems) unique items exposed in total ($($c.LikelyTaken) likely taken, $($c.ViewedOnly) viewed, $($c.PreviewOnly) preview)."
        Owner = $c.Owner; 'Accessed As' = $c.AccessedAs; 'Top Folders' = $c.TopFolders; 'Synced Folders' = $c.SyncedFolders; 'Source IP' = $c.IPs; 'Last Exposure' = $c."LastExposed_$TzLabel"; 'Log Source' = 'Purview UAL' }) @('Threat Actor', 'Data Exposure', $(if ($c.Whose -eq 'ANOTHER USER') { 'Lateral Access' } else { 'SharePoint' }))
}
foreach ($t in ($Throttled | Select-Object -First 5)) {
    Add-Key $t.TimeUtc 'Mailbox Audit Throttled' ([ordered]@{ Description = 'MailItemsAccessed throttling hit (more than ~1,000 events/24h). Further mail access for the next 24 hours is NOT logged - treat the full mailbox as exposed.'; User = $t.User; 'Source IP' = $t.IP; 'Log Source' = 'Purview UAL' }) @('Threat Actor', 'Data Exposure', 'Logging Gap')
}
Add-BurstKeys @($TA.Where({ $_.Category -eq 'Search' })) 'Search Activity' @('Threat Actor', 'Discovery') -Extra {
    param($b) [ordered]@{ Queries = ((Get-UniqueFirst $b.Events.ForEach({ $_.X.Query }) 10) -join ' | ') } }
Add-BurstKeys @($TA.Where({ $_.Category -eq 'MailSent' })) 'Messages Sent By Threat Actor' @('Threat Actor', 'Lateral Phishing') -Extra {
    param($b) [ordered]@{ Operations = Get-Top ($b.Events.Operation) 4; Subjects = ((Get-UniqueFirst $b.Events.ForEach({ $_.X.Subject }) 8) -join ' | ') } }
Add-BurstKeys @($TA.Where({ $_.Category -eq 'Deletion' })) 'Deletion Activity' @('Threat Actor', 'Defense Evasion') -Extra {
    param($b) [ordered]@{ Operations = Get-Top ($b.Events.Operation) 4; Subjects = ((Get-UniqueFirst $b.Events.Object 8) -join ' | ') } }
foreach ($s in (@($TA.Where({ $_.Category -eq 'Sharing' })) | Select-Object -First 25)) {
    Add-Key $s.TimeUtc "Sharing: $($s.Operation)" ([ordered]@{ Description = $s.Detail; Object = $s.Path; 'Source IP' = $s.IP; User = Get-Who $s.User; 'Log Source' = 'Purview UAL' }) @('Threat Actor', 'Exfiltration', 'Sharing')
}
foreach ($a in ($All.Where({ $_.Kind -eq 'Identity' -and $_.Category -eq 'Alert' -and $_.X.Severity -match '(?i)high|medium' -and ($_.InWindow -or $_.Attribution) }))) {
    Add-Key $a.TimeUtc "Defender Alert: $($a.X.Severity)" ([ordered]@{ Description = $a.Detail; User = $a.User; 'Source IP' = $a.IP; Device = $a.DeviceId; 'Log Source' = 'Identity timeline' }) @('Alert')
}
$dvSeen = @{}
foreach ($d in ($All.Where({ $_.Kind -eq 'Device' -and $_.Attribution }))) {
    $k = "$($d.Attribution)|$($d.IP)|$($d.X['Remote Url'])"; if ($dvSeen.ContainsKey($k)) { continue }; $dvSeen[$k] = $true
    Add-Key $d.TimeUtc $(if ($d.Attribution -eq 'IOC') { 'Endpoint: Phishing Domain Contact' } else { 'Endpoint: Connection To TA IP' }) ([ordered]@{ Description = "$($d.Operation) on $($d.DeviceId)"; 'Remote IP' = $d.IP; Detail = $d.Detail; User = $d.User; 'Log Source' = 'Device timeline' }) @('Endpoint', 'Threat Actor')
}
if ($TA.Count) {
    $last = $TA[$TA.Count - 1]
    Add-Key $last.TimeUtc 'Last Observed Threat Actor Activity' ([ordered]@{ Description = "Last TA-attributed event in the supplied logs: $($last.Category) / $($last.Operation)"; User = Get-Who $last.User; 'Source IP' = $last.IP; 'Log Source' = $last.Source }) @('Threat Actor', 'End of Activity')
}
$KeySorted = @($Key | Sort-Object UtcSort)
$KeySorted | Select-Object DateTime, EventHeader, EventDescription, Tags | Export-Csv -LiteralPath (Join-Path $OutputPath 'KeyEvents_Timeline.csv') -NoTypeInformation -Encoding utf8BOM
$Reports['KeyEvents_Timeline'] = @($KeySorted | Select-Object DateTime, EventHeader, EventDescription, Tags)
$ent = foreach ($u in $Compromised) { [pscustomobject]@{ Entity = $(if ($DisplayNames[$u]) { $DisplayNames[$u] } else { $u }); RealEmail = $u; SpoofedEmails = 'THREAT_ACTOR' } }
@($ent) | Export-Csv -LiteralPath (Join-Path $OutputPath 'Entities.csv') -NoTypeInformation -Encoding utf8BOM
#endregion

#region ---------------------------------------------------------------- Critical findings
$Findings = [Collections.Generic.List[object]]::new()
function Add-Finding([string]$sev, [string]$title, [string]$detail) { $Findings.Add([pscustomobject]@{ Severity = $sev; Finding = $title; Detail = $detail }) }
Add-Finding 'HIGH' 'BOTTOM LINE - data exposed' ("$BottomLine Sources: $ContSummary. Window: $(if ($expFirst) { "$(Format-Local $expFirst) -> $(Format-Local $expLast) $TzLabel" } else { 'n/a' }). See 00_BOTTOM_LINE_Data_Exposed.csv, 29_Data_Exposed_ByContainer.csv and 21-28_Data_Exposed_*.")
$others = @($contRows | Where-Object Whose -eq 'ANOTHER USER')
if ($others) { Add-Finding 'HIGH' "Data from $($others.Count) OTHER users' OneDrive / mailbox exposed" ((($others | Select-Object -First 8) | ForEach-Object { "$($_.ContainerType) $($_.Container): $($_.UniqueItems) items ($($_.LikelyTaken) likely taken)$(if ($_.AccessedAs) { " as $($_.AccessedAs)" })" }) -join ' || ') }
if ($Throttled.Count) { Add-Finding 'HIGH' "Mailbox auditing THROTTLED ($($Throttled.Count) events)" 'MailItemsAccessed stops logging for 24h after throttling. Email exposure counts are a floor - treat the whole mailbox as exposed for those periods.' }
if ($mailNoIdTotal) { Add-Finding 'MEDIUM' ("{0:N0} mail item accesses had no message id" -f $mailNoIdTotal) 'Counted in the bottom line as a separate number, not deduplicated. See 23_Mail_Accessed_Without_MessageId.' }
if ($initial) { Add-Finding 'HIGH' 'Initial access' "$(Format-Local $initial.TimeUtc) $TzLabel - $($initial.User) from $($initial.IP) ($($initial.Location)) via $($initial.Application). Auth: $(Get-AuthText $initial.RequestId)" }
else { Add-Finding 'INFO' 'No successful TA sign-in found' 'No successful sign-in from the supplied TA IPs. Check the IP list and that the sign-in exports cover the incident window.' }
if ($deviceCodeSeen) { Add-Finding 'HIGH' 'Device code / auth transfer flow used' 'Consistent with device-code phishing. Consider a Conditional Access policy blocking device code flow and authentication transfer.' }
$mfaAdd = @($changes.Where({ $_.Category -eq 'MFA' -and $_.Operation -notmatch '(?i)delete|remove' }))
if ($mfaAdd) { Add-Finding 'HIGH' "MFA / security info changes: $($mfaAdd.Count)" (($mfaAdd | Select-Object -First 6 | ForEach-Object { "$(Format-Local $_.TimeUtc) $($_.Operation) [$(if ($_.Attribution) { $_.Attribution } else { 'Unattributed' })] $($_.X.ResultReason)" }) -join ' || ') }
$newMethods = @($amRows | Where-Object { $_.FirstUsedByTA -or ($_.FirstSeenInsideWindow -and $_.BaselineAvailable) })
if ($newMethods) { Add-Finding 'HIGH' "Auth methods first used by TA or first seen during the incident: $($newMethods.Count)" (($newMethods | Select-Object -First 6 | ForEach-Object { "$($_.Method) $($_.MethodDetail) first $($_."FirstUsed_$TzLabel")" }) -join ' || ') }
if ($devAudit) { Add-Finding 'HIGH' "Device registration / changes: $($devAudit.Count)" (($devAudit | Select-Object -First 6 | ForEach-Object { "$(Format-Local $_.TimeUtc) $($_.Operation) $($_.X.Targets)" }) -join ' || ') }
if ($drs) { Add-Finding 'HIGH' "TA sign-ins to Device Registration Service / Auth Broker: $($drs.Count)" 'Possible device join / Primary Refresh Token persistence.' }
if ($appAudit) { Add-Finding 'HIGH' "Application consent / app changes: $($appAudit.Count)" (($appAudit | Select-Object -First 6 | ForEach-Object { "$(Format-Local $_.TimeUtc) $($_.Operation) $($_.X.Targets)" }) -join ' || ') }
$rules = @($changes.Where({ $_.Category -in 'MailRule', 'MailboxPerm' }))
if ($rules) { Add-Finding 'HIGH' "Inbox rules / forwarding / mailbox permissions: $($rules.Count)" (($rules | Select-Object -First 6 | ForEach-Object { "$(Format-Local $_.TimeUtc) $($_.Operation) $($_.X.Params)" }) -join ' || ') }
if ($dl) {
    $peakSet = @($dlBursts | Where-Object Count -ge 10); if (-not $peakSet) { $peakSet = @($dlBursts) }
    $peak = $peakSet | Sort-Object { $_.Count / [Math]::Max(1, ($_.End - $_.Start).TotalMinutes) } -Descending | Select-Object -First 1
    Add-Finding 'INFO' "Cut-out - FileDownloaded events only: $($dl.Count) events, $((Get-UniqueCount $dl.Path)) unique files" "$($dlBursts.Count) download bursts, $(Format-Local $dl[0].TimeUtc) to $(Format-Local $dl[-1].TimeUtc) $TzLabel. Peak burst ~$([Math]::Round($peak.Count / [Math]::Max(1, ($peak.End - $peak.Start).TotalMinutes) * 60))/hour (Microsoft reports this campaign throttles below ~1,000/hour to blend in)."
}
$sync = @($TA.Where({ $_.Category -eq 'MailSync' }))
if ($sync) { Add-Finding 'HIGH' "Mailbox SYNC by TA: $($sync.Count) events" 'MailItemsAccessed Sync = entire folders downloaded to a client. Treat every message in the listed folders as exfiltrated.' }
$mailAcc = @($acc.Where({ $_.Operation -eq 'MailItemsAccessed' }))
if ($mailAcc) { Add-Finding 'INFO' "Cut-out - mail items accessed: $(Get-Sum $mailAcc) items in $($mailAcc.Count) events" 'See 05_Data_Accessed / 05_Data_Accessed_Summary.' }
$fileAcc = @($acc.Where({ $_.Operation -ne 'MailItemsAccessed' -and $_.Category -eq 'Access' }))
if ($fileAcc) { Add-Finding 'INFO' "Cut-out - files/pages accessed: $($fileAcc.Count) events, $((Get-UniqueCount $fileAcc.Path)) unique objects" 'See 05_Data_Accessed_Summary.' }
$sent = @($TA.Where({ $_.Category -eq 'MailSent' }))
if ($sent) { Add-Finding 'HIGH' "Messages / Teams chats sent by TA: $($sent.Count)" "Check for internal phishing - Microsoft reports Teams lures sent from already-compromised accounts. Ops: $(Get-Top ($sent.Operation) 4)" }
if ($graph) { Add-Finding 'MEDIUM' "TA tokens for Microsoft Graph: $($graph.Count) sign-ins" 'Possible directory / auth-method enumeration. Pull MicrosoftGraphActivityLogs for the TA session IDs to see the queries.' }
if ($auto) { Add-Finding 'MEDIUM' "Automation user agents: $(Get-Top ($auto.UserAgent) 2)" "$($auto.Count) TA events." }
if ($pivotIps) { Add-Finding 'HIGH' "TA session/token reused from $(@($pivotIps).Count) IP(s) not on the TA list" ((@($pivotIps) | Select-Object -First 5 | ForEach-Object { "$($_.IP) ($($_.Events))" }) -join ', ') }
$remed = @($changes.Where({ $_.Category -eq 'Remediation' }))
if ($remed -and $TA.Count) {
    $lastRem = $remed[-1].TimeUtc; $after = @($TA.Where({ $_.TimeUtc -gt $lastRem }))
    if ($after) { Add-Finding 'HIGH' 'TA activity AFTER the last remediation action' "$($after.Count) TA events after $(Format-Local $lastRem) $TzLabel - remediation may be incomplete (MFA methods / devices / app consents / refresh tokens)." }
    else { Add-Finding 'INFO' "Remediation actions observed: $($remed.Count)" "Last: $(Format-Local $lastRem) $TzLabel $($remed[-1].Operation). No TA activity after it." }
} elseif ($TA.Count) { Add-Finding 'MEDIUM' 'No remediation actions found in the audit logs' 'No password reset, session revoke or account disable seen for in-scope accounts in the window.' }
# coverage of the incident window: main sources only (UAL AuditData + flat combined)
$covCheck = [ordered]@{ 'Entra interactive sign-ins' = @('SignIn-Interactive'); 'Entra non-interactive sign-ins' = @('SignIn-NonInteractive'); 'Entra audit' = @('EntraAudit'); 'Purview UAL' = @('UAL-AuditData', 'UAL-Flat') }
foreach ($cc in $covCheck.Keys) {
    $tt = @($typeStats.Values | Where-Object { $_.Type -in $covCheck[$cc] } | ForEach-Object { $_.Times })
    if (-not $tt) { Add-Finding 'WARN' "$cc not supplied" 'No files of this type were recognised - findings that depend on it will be missing.'; continue }
    $mn = [datetime]::new(($tt | Measure-Object -Minimum).Minimum, 'Utc'); $mx = [datetime]::new(($tt | Measure-Object -Maximum).Maximum, 'Utc')
    if ($IncidentStart -and $mn -gt $WinStartUtc) { Add-Finding 'WARN' "$cc start after the incident start" "Earliest record $(Format-Local $mn) $TzLabel. Earlier activity is not visible in this source." }
    if ($IncidentEnd -and $mx -lt $WinEndUtc.AddHours(-24)) { Add-Finding 'WARN' "$cc end more than 24h before the incident end" "Latest record $(Format-Local $mx) $TzLabel." }
}
foreach ($cv in $covRows) {
    if ($cv.LogType -match 'Unknown') { continue }
    if ($cv.LowPrecisionRows -gt 0) { Add-Finding 'WARN' "$($cv.LogType): $($cv.LowPrecisionRows) rows without seconds" 'Usually caused by an Excel re-save. Ordering within a minute is approximate.' }
    if ($cv.JsonSalvagedRows -gt 0) { Add-Finding 'WARN' "$($cv.LogType): $($cv.JsonSalvagedRows) AuditData cells not valid JSON" 'Likely truncated by Excel at 32,767 characters. Key fields were salvaged; folder/item lists may be incomplete.' }
}
foreach ($pf in ($parsed | Where-Object Type -eq 'Unknown')) { Add-Finding 'WARN' "File not recognised: $($pf.File)" ($pf.Issues -join ' ') }
Add-Report '00_Critical_Findings' $Findings
#endregion

#region ---------------------------------------------------------------- Dashboard (self-contained HTML + SVG)
Write-Step 'Rendering dashboard...'
function HE([string]$s) { [System.Net.WebUtility]::HtmlEncode($s) }
function Get-NiceMax([double]$v) {
    if ($v -le 0) { return 1 }
    $exp = [Math]::Pow(10, [Math]::Floor([Math]::Log10($v))); $f = $v / $exp
    $nf = if ($f -le 1) { 1 } elseif ($f -le 2) { 2 } elseif ($f -le 2.5) { 2.5 } elseif ($f -le 5) { 5 } else { 10 }
    return $nf * $exp
}
$SeriesVars = '--s1', '--s2', '--s3', '--s4', '--s5', '--s6', '--s7', '--s8'
function New-SvgBars {
    param([string[]]$Labels, [object[]]$Series, [int]$Width = 1100, [int]$Height = 300, [string]$YTitle = 'Events')
    $n = $Labels.Count
    if ($n -eq 0) { return '<p class="muted">No data.</p>' }
    $ml = 60; $mr = 12; $mt = 12; $mb = 46; $pw = $Width - $ml - $mr; $ph = $Height - $mt - $mb
    $tot = [double[]]::new($n); foreach ($s in $Series) { for ($i = 0; $i -lt $n; $i++) { $tot[$i] += [double]$s.Values[$i] } }
    $max = Get-NiceMax (($tot | Measure-Object -Maximum).Maximum)
    $sb = [Text.StringBuilder]::new()
    [void]$sb.Append("<svg viewBox='0 0 $Width $Height' role='img' class='chart'>")
    $nt = if ($max -le 5) { [int]$max } elseif ((($max / 5) % 1) -eq 0) { 5 } elseif ((($max / 4) % 1) -eq 0) { 4 } else { 5 }
    for ($g = 0; $g -le $nt; $g++) {
        $y = $mt + $ph - ($ph * $g / $nt); $val = $max * $g / $nt
        [void]$sb.Append("<line x1='$ml' x2='$($Width-$mr)' y1='$y' y2='$y' class='grid'/><text x='$($ml-8)' y='$($y+4)' class='axis' text-anchor='end'>$('{0:N0}' -f $val)</text>")
    }
    [void]$sb.Append("<text x='14' y='$($mt+$ph/2)' class='axis' transform='rotate(-90 14 $($mt+$ph/2))' text-anchor='middle'>$(HE $YTitle)</text>")
    $slot = $pw / $n; $bw = [Math]::Max(2, [Math]::Min(40, $slot * 0.72))
    $every = [Math]::Max(1, [Math]::Ceiling($n / 16))
    for ($i = 0; $i -lt $n; $i++) {
        $x = $ml + $slot * $i + ($slot - $bw) / 2; $yCur = $mt + $ph
        $tip = "$($Labels[$i]): " + (($Series | ForEach-Object { "$($_.Name) $('{0:N0}' -f [double]$_.Values[$i])" }) -join ', ')
        [void]$sb.Append("<g class='bar'><title>$(HE $tip)</title><rect x='$($ml + $slot*$i)' y='$mt' width='$slot' height='$ph' fill='transparent'/>")
        foreach ($s in $Series) {
            $v = [double]$s.Values[$i]; if ($v -le 0) { continue }
            $h = [Math]::Max(1, $ph * $v / $max); $yTop = $yCur - $h
            $hh = if ($Series.Count -gt 1) { [Math]::Max(1, $h - 2) } else { $h }
            [void]$sb.Append("<rect x='$([Math]::Round($x,1))' y='$([Math]::Round($yTop,1))' width='$([Math]::Round($bw,1))' height='$([Math]::Round($hh,1))' rx='2' style='fill:var($($s.Var))'/>")
            $yCur = $yTop
        }
        [void]$sb.Append('</g>')
        if ($i % $every -eq 0) { [void]$sb.Append("<text x='$([Math]::Round($ml + $slot*$i + $slot/2,1))' y='$($mt+$ph+16)' class='axis' text-anchor='middle'>$(HE $Labels[$i])</text>") }
    }
    if ($n -le 40 -and $Series.Count -eq 1) {
        for ($i = 0; $i -lt $n; $i++) { if ($tot[$i] -gt 0 -and $tot[$i] -eq ($tot | Measure-Object -Maximum).Maximum) {
            $x = $ml + $slot * $i + $slot / 2; $y = $mt + $ph - $ph * $tot[$i] / $max - 5
            [void]$sb.Append("<text x='$x' y='$y' class='lbl' text-anchor='middle'>$('{0:N0}' -f $tot[$i])</text>") } }
    }
    [void]$sb.Append('</svg>')
    $legend = if ($Series.Count -gt 1) { "<div class='legend'>" + (($Series | ForEach-Object { "<span><i style='background:var($($_.Var))'></i>$(HE $_.Name)</span>" }) -join '') + '</div>' } else { '' }
    return $legend + $sb.ToString()
}
function New-SvgHBars {
    param([string[]]$Labels, [double[]]$Values, [string[]]$Notes, [int]$Width = 1100, [string]$Var = '--s2')
    $n = $Labels.Count; if ($n -eq 0) { return '<p class="muted">No data.</p>' }
    $row = 24; $ml = 300; $mr = 70; $H = $n * $row + 10; $max = Get-NiceMax (($Values | Measure-Object -Maximum).Maximum); $pw = $Width - $ml - $mr
    $sb = [Text.StringBuilder]::new(); [void]$sb.Append("<svg viewBox='0 0 $Width $H' class='chart'>")
    for ($i = 0; $i -lt $n; $i++) {
        $y = 5 + $i * $row; $w = [Math]::Max(2, $pw * $Values[$i] / $max)
        [void]$sb.Append("<g class='bar'><title>$(HE "$($Labels[$i]) - $($Values[$i]) events $($Notes[$i])")</title><text x='$($ml-8)' y='$($y+15)' class='axis' text-anchor='end'>$(HE $Labels[$i])</text>")
        [void]$sb.Append("<rect x='$ml' y='$($y+3)' width='$([Math]::Round($w,1))' height='16' rx='2' style='fill:var($Var)'/><text x='$($ml+$w+6)' y='$($y+15)' class='lbl'>$('{0:N0}' -f $Values[$i])</text></g>")
    }
    [void]$sb.Append('</svg>'); return $sb.ToString()
}
$SeqVars = '--q1', '--q2', '--q3', '--q4', '--q5', '--q6', '--q7'
function New-SvgHeatmap($events) {
    if (-not $events) { return '<p class="muted">No data.</p>' }
    $cells = @{}; $days = [Collections.Generic.SortedSet[string]]::new()
    foreach ($e in $events) { $l = $e.LocalTime; $d = $l.ToString('yyyy-MM-dd'); [void]$days.Add($d); $k = "$d|$($l.Hour)"; $cells[$k] = 1 + [int]$cells[$k] }
    $max = ($cells.Values | Measure-Object -Maximum).Maximum
    $W = 1100; $ml = 92; $cw = ($W - $ml - 10) / 24; $ch = 18; $svgH = 24 + $days.Count * ($ch + 2) + 4
    $sb = [Text.StringBuilder]::new(); [void]$sb.Append("<svg viewBox='0 0 $W $svgH' class='chart'>")
    for ($h = 0; $h -lt 24; $h++) { [void]$sb.Append("<text x='$([Math]::Round($ml + $cw*$h + $cw/2,1))' y='14' class='axis' text-anchor='middle'>$('{0:D2}' -f $h)</text>") }
    $r = 0
    foreach ($d in $days) {
        $y = 22 + $r * ($ch + 2)
        [void]$sb.Append("<text x='$($ml-8)' y='$($y+13)' class='axis' text-anchor='end'>$d</text>")
        for ($h = 0; $h -lt 24; $h++) {
            $v = [int]$cells["$d|$h"]
            $fill = if ($v -eq 0) { 'var(--empty)' } else { "var($($SeqVars[[Math]::Min(6, [Math]::Floor([Math]::Log($v) / [Math]::Log([Math]::Max(2,$max)) * 6.999))]))" }
            [void]$sb.Append("<rect x='$([Math]::Round($ml + $cw*$h + 1,1))' y='$y' width='$([Math]::Round($cw-2,1))' height='$ch' rx='2' style='fill:$fill'><title>$d $('{0:D2}' -f $h):00 $TzLabel - $v events</title></rect>")
        }
        $r++
    }
    [void]$sb.Append('</svg>')
    $leg = "<div class='legend'><span>fewer</span>" + (($SeqVars | ForEach-Object { "<i style='background:var($_)'></i>" }) -join '') + "<span>more (max $max per hour)</span></div>"
    return $leg + $sb.ToString()
}
function New-SvgSwimlane($events, $keys) {
    if (-not $events) { return '<p class="muted">No data.</p>' }
    $lanes = @('DATA EXPOSED', 'SignIn', 'Access', 'Search', 'Download', 'MailSync', 'Sharing', 'MailSent', 'Deletion', 'Modify', 'MFA', 'Device', 'App', 'MailRule', 'MailboxPerm', 'AccountChange', 'Role', 'Remediation', 'Endpoint')
    $t0 = $events[0].TimeUtc; $t1 = $events[-1].TimeUtc
    if ($WinStartUtc -lt $t0) { $t0 = $WinStartUtc }; if ($WinEndUtc -gt $t1) { $t1 = $WinEndUtc }
    $span = [Math]::Max(3600, ($t1 - $t0).TotalSeconds)
    $binsPre = [Math]::Min(500, [Math]::Max(24, [Math]::Ceiling($span / 3600))); $bsecPre = $span / $binsPre
    $laneCnt = @{}   # one pass over the events: lane -> bin -> count
    foreach ($e in $events) {
        $lc = $laneCnt[$e.Category]; if ($null -eq $lc) { $lc = @{}; $laneCnt[$e.Category] = $lc }
        $b = [int][Math]::Min($binsPre - 1, [Math]::Floor(($e.TimeUtc - $t0).TotalSeconds / $bsecPre)); $lc[$b] = 1 + [int]$lc[$b]
        if ($e.Exposure) { $lx = $laneCnt['DATA EXPOSED']; if ($null -eq $lx) { $lx = @{}; $laneCnt['DATA EXPOSED'] = $lx }; $lx[$b] = 1 + [int]$lx[$b] }
    }
    $present = @($lanes | Where-Object { $laneCnt.ContainsKey($_) })
    $W = 1100; $ml = 120; $mr = 10; $pw = $W - $ml - $mr; $lh = 22; $top = 26; $H = $top + $present.Count * $lh + 34
    $bins = [Math]::Min(500, [Math]::Max(24, [Math]::Ceiling($span / 3600))); $bsec = $span / $bins; $bw = $pw / $bins
    $sb = [Text.StringBuilder]::new(); [void]$sb.Append("<svg viewBox='0 0 $W $H' class='chart'>")
    $wx0 = $ml + $pw * (($WinStartUtc - $t0).TotalSeconds / $span); $wx1 = $ml + $pw * (($WinEndUtc - $t0).TotalSeconds / $span)
    [void]$sb.Append("<rect x='$([Math]::Round($wx0,1))' y='$($top-4)' width='$([Math]::Round([Math]::Max(1,$wx1-$wx0),1))' height='$($present.Count*$lh+4)' class='window'><title>Incident window</title></rect>")
    $ticks = 8
    for ($k = 0; $k -le $ticks; $k++) {
        $x = $ml + $pw * $k / $ticks; $lt = ConvertTo-Local ($t0.AddSeconds($span * $k / $ticks))
        [void]$sb.Append("<line x1='$x' x2='$x' y1='$($top-4)' y2='$($top + $present.Count*$lh)' class='grid'/><text x='$x' y='$($top + $present.Count*$lh + 16)' class='axis' text-anchor='middle'>$($lt.ToString('MMM d HH:mm'))</text>")
    }
    $li = 0
    foreach ($lane in $present) {
        $y = $top + $li * $lh
        [void]$sb.Append("<text x='$($ml-8)' y='$($y+14)' class='axis' text-anchor='end'>$lane</text><line x1='$ml' x2='$($W-$mr)' y1='$($y+$lh-1)' y2='$($y+$lh-1)' class='grid'/>")
        $cnt = $laneCnt[$lane]
        $mx = [Math]::Max(1, ($cnt.Values | Measure-Object -Maximum).Maximum)
        foreach ($b in $cnt.Keys) {
            $v = $cnt[$b]; $q = $SeqVars[[Math]::Min(6, 2 + [Math]::Floor($v / $mx * 4.999))]
            $bs = ConvertTo-Local ($t0.AddSeconds($b * $bsec))
            [void]$sb.Append("<rect x='$([Math]::Round($ml + $b*$bw,1))' y='$($y+3)' width='$([Math]::Round([Math]::Max(2,$bw),1))' height='$($lh-8)' rx='1' style='fill:var($q)'><title>$lane - $v events from $($bs.ToString('yyyy-MM-dd HH:mm')) $TzLabel</title></rect>")
        }
        $li++
    }
    foreach ($k in $keys) {
        if ($k.EventHeader -notmatch 'INITIAL|MFA|DEVICE|APPLICATION|REMEDIATION|STARTED|LAST OBSERVED') { continue }
        $x = $ml + $pw * (($k.UtcSort - $t0).TotalSeconds / $span)
        [void]$sb.Append("<g class='km'><title>$(HE "$($k.DateTime) $TzLabel - $($k.EventHeader)")</title><line x1='$([Math]::Round($x,1))' x2='$([Math]::Round($x,1))' y1='$($top-8)' y2='$($top + $present.Count*$lh)' class='keyline'/><circle cx='$([Math]::Round($x,1))' cy='$($top-10)' r='4' class='keydot'/></g>")
    }
    [void]$sb.Append('</svg>')
    return "<div class='legend'><span><i class='win'></i>Incident window</span><span><i class='kd'></i>Key event (hover)</span><span>Cell shade = events per $([Math]::Round($bsec/3600,1)) h</span></div>" + $sb.ToString()
}
function New-HtmlTable($rows, [string[]]$cols, [int]$max = 200) {
    $rows = @($rows); if (-not $rows) { return '<p class="muted">None.</p>' }
    if (-not $cols) { $cols = $rows[0].PSObject.Properties.Name }
    $sb = [Text.StringBuilder]::new(); [void]$sb.Append('<div class="tw"><table><thead><tr>')
    foreach ($c in $cols) { [void]$sb.Append("<th>$(HE $c)</th>") }
    [void]$sb.Append('</tr></thead><tbody>')
    foreach ($r in ($rows | Select-Object -First $max)) { [void]$sb.Append('<tr>'); foreach ($c in $cols) { [void]$sb.Append("<td>$((HE ([string]$r.$c)) -replace "`n", '<br>')</td>") }; [void]$sb.Append('</tr>') }
    [void]$sb.Append('</tbody></table></div>')
    if ($rows.Count -gt $max) { [void]$sb.Append("<p class='muted'>Showing $max of $($rows.Count). Full list in the CSV.</p>") }
    return $sb.ToString()
}

# data for charts (local days, continuous range)
$taDays = @()
if ($TA.Count) {
    $d0 = (ConvertTo-Local ([datetime]::new([Math]::Min($TA[0].TimeUtc.Ticks, $WinStartUtc.Ticks), 'Utc'))).Date
    $d1 = (ConvertTo-Local ([datetime]::new([Math]::Max($TA[-1].TimeUtc.Ticks, $WinEndUtc.Ticks), 'Utc'))).Date
    for ($d = $d0; $d -le $d1 -and $taDays.Count -lt 400; $d = $d.AddDays(1)) { $taDays += $d.ToString('yyyy-MM-dd') }
}
function Get-DayCounts($events, [switch]$Items) {
    $m = @{}; foreach ($e in $events) { $k = $e.LocalTime.ToString('yyyy-MM-dd'); $m[$k] = [double]$m[$k] + $(if ($Items) { [double]$e.ItemCount } else { 1 }) }
    return [double[]]@($taDays | ForEach-Object { [double]$m[$_] })
}
$dayLabels = @($taDays | ForEach-Object { ([datetime]$_).ToString('MMM d') })
$chartDl = New-SvgBars -Labels $dayLabels -Series @(@{ Name = 'Downloads'; Values = (Get-DayCounts $dl); Var = '--s2' }) -YTitle 'Download events'
$catOrder = @(@('Access', '--s1'), @('Download', '--s2'), @('MailSync', '--s3'), @('Search', '--s4'), @('Sharing', '--s5'), @('MailSent', '--s6'), @('Deletion', '--s7'))
$catSeries = foreach ($co in $catOrder) { $ev = @($TA | Where-Object Category -eq $co[0]); if ($ev) { @{ Name = $co[0]; Values = (Get-DayCounts $ev); Var = $co[1] } } }
$chartCat = New-SvgBars -Labels $dayLabels -Series @($catSeries) -YTitle 'TA events'
$scopeSignWin = @($sign.Where({ $_.Kind -eq 'SignIn' -and ($_.InScope -or $_.Attribution) }))
$chartSign = New-SvgBars -Labels $dayLabels -Series @(
    @{ Name = 'Threat actor'; Values = (Get-DayCounts @($scopeSignWin.Where({ $_.Attribution -like 'TA-*' }))); Var = '--s2' },
    @{ Name = 'Other (user / unknown)'; Values = (Get-DayCounts @($scopeSignWin.Where({ -not $_.Attribution }))); Var = '--s1' }) -YTitle 'Sign-ins'
$chartHeat = New-SvgHeatmap $TA
$chartLane = New-SvgSwimlane $TA $KeySorted
$topIp = @(Group-Fast ($TA.Where({ $_.IP })) { $args[0].IP } | Sort-Object Count -Descending | Select-Object -First 15)
$chartIp = New-SvgHBars -Labels @($topIp | ForEach-Object { "$($_.Name)  $(($_.Group | Where-Object Location | Select-Object -First 1).Location)" }) -Values @($topIp | ForEach-Object { [double]$_.Count }) -Notes @($topIp | ForEach-Object { $_.Group[0].Attribution })

# data exposure charts
$expGroups = [ordered]@{
    'Downloaded' = @('Downloaded'); 'Read by script/API' = @('Read by script/API'); 'Desktop client / shared' = @('Opened in desktop/sync client', 'Shared via link/invite')
    'Opened in browser' = @('Opened in browser'); 'Preview / page view' = @('Previewed', 'Page/list viewed')
    'Mail items' = @('Mail folder synced (all items)', 'Mail read by script/API', 'Mail read by mail client', 'Mail read in browser (OWA)'); 'Teams / Copilot' = @('Teams messages read', 'Accessed via Copilot') }
$gi = 0
$expSeries = foreach ($gname in $expGroups.Keys) {
    $gi++; $vals = [double[]]@($taDays | ForEach-Object { $d = $_; $t = 0.0; foreach ($c in $expGroups[$gname]) { $t += [double]$dayEv["$d|$c"] }; $t })
    if (($vals | Measure-Object -Sum).Sum -gt 0) { @{ Name = $gname; Values = $vals; Var = "--s$gi" } }
}
$chartExp = New-SvgBars -Labels $dayLabels -Series @($expSeries) -YTitle 'Items exposed'
$chartExpNew = New-SvgBars -Labels $dayLabels -Series @(
    @{ Name = 'New files - likely taken'; Values = [double[]]@($taDays | ForEach-Object { [double]$dayNewFT[$_] }); Var = '--s1' },
    @{ Name = 'New files - viewed/preview'; Values = [double[]]@($taDays | ForEach-Object { [double]$dayNewF[$_] - [double]$dayNewFT[$_] }); Var = '--s2' },
    @{ Name = 'New emails'; Values = [double[]]@($taDays | ForEach-Object { [double]$dayNewM[$_] }); Var = '--s3' }) -YTitle 'New unique objects'
$topC = @($contRows | Sort-Object UniqueItems -Descending | Select-Object -First 20)
$chartCont = New-SvgHBars -Labels @($topC | ForEach-Object { $n = "$($_.ContainerType): $($_.Container)"; if ($n.Length -gt 44) { $n.Substring(0, 43) + '...' } else { $n } }) -Values @($topC | ForEach-Object { [double]$_.UniqueItems }) -Notes @($topC | ForEach-Object { "- $($_.LikelyTaken) likely taken, $($_.Whose)" }) -Var '--s1'
$blTable = New-HtmlTable ($blRows | Select-Object -Skip 1) @('Metric', 'Value', 'Detail')

$tiles = @(
    @('Unique files exposed', ('{0:N0}' -f $fileObjs.Count)), @('Files likely taken', ('{0:N0}' -f $filesTaken.Count)), @('Unique emails exposed', ('{0:N0}' -f $uniqMsg)),
    @('Mail folders synced in full', $folderObj.Count), @('Sites touched', $sitesExposed),
    @('Compromised accounts', $Compromised.Count), @('TA IPs seen', (Get-UniqueCount $TA.IP)),
    @("Initial access ($TzLabel)", $(if ($initial) { Format-Local $initial.TimeUtc } else { 'n/a' })), @("Last TA activity ($TzLabel)", $(if ($TA.Count) { Format-Local $TA[-1].TimeUtc } else { 'n/a' })),
    @('MFA changes', $mfaAdd.Count), @('Device changes', $devAudit.Count), @('App changes', $appAudit.Count))
$sevClass = @{ HIGH = 'crit'; MEDIUM = 'warn'; WARN = 'warn'; INFO = 'info' }
$findHtml = ($Findings | ForEach-Object { "<li class='$($sevClass[$_.Severity])'><b class='pill'>$($_.Severity)</b> <b>$(HE $_.Finding)</b><br><span>$(HE $_.Detail)</span></li>" }) -join ''

$css = @'
.viz-root{color-scheme:light;--bg:#f7f7f5;--surface:#ffffff;--text:#191919;--text2:#666666;--grid:#e6e6e6;--empty:#f0f0f0;
--s1:#257de0;--s2:#f47230;--s3:#00b894;--s4:#f2a600;--s5:#ee7fac;--s6:#008a17;--s7:#6a4ce2;--s8:#ec4647;
--q1:#cce3fd;--q2:#9dc8f7;--q3:#6aabf1;--q4:#338ced;--q5:#2370cd;--q6:#1757ac;--q7:#0e3d7e;
--crit:#d03b3b;--warnc:#c77700;--infoc:#257de0;--win:rgba(244,114,48,.08)}
@media (prefers-color-scheme:dark){:root:where(:not([data-theme="light"])) .viz-root{color-scheme:dark;--bg:#111111;--surface:#191919;--text:#efefef;--text2:#9c9c9c;--grid:#2e2e2e;--empty:#242424;
--s1:#338ced;--s2:#e76624;--s3:#00a888;--s4:#d28e05;--s5:#e24d8b;--s6:#0aac23;--s7:#9887ef;--s8:#eb6263;
--q1:#0e3d7e;--q2:#0f4a96;--q3:#1757ac;--q4:#2370cd;--q5:#338ced;--q6:#6aabf1;--q7:#b6d5f8;--win:rgba(231,102,36,.12)}}
*{box-sizing:border-box}body{margin:0}
.viz-root{background:var(--bg);color:var(--text);font:14px/1.45 "Segoe UI",system-ui,-apple-system,sans-serif;padding:24px 32px;min-height:100vh}
h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:0 0 10px}.muted{color:var(--text2)}
.card{background:var(--surface);border-radius:10px;padding:18px 20px;margin:16px 0;box-shadow:0 1px 2px rgba(0,0,0,.06)}
.tiles{display:grid;grid-template-columns:repeat(auto-fill,minmax(190px,1fr));gap:12px;margin:16px 0}
.tile{background:var(--surface);border-radius:10px;padding:14px 16px}.tile .v{font-size:22px;font-weight:600;font-variant-numeric:tabular-nums}.tile .k{color:var(--text2);font-size:12px}
.chart{width:100%;height:auto;display:block}.grid{stroke:var(--grid);stroke-width:1}.axis{fill:var(--text2);font-size:11px}.lbl{fill:var(--text);font-size:11px;font-weight:600}
.bar:hover rect{opacity:.85}.window{fill:var(--win)}.keyline{stroke:var(--s2);stroke-width:1.5;stroke-dasharray:3 3}.keydot{fill:var(--s2);stroke:var(--surface);stroke-width:2}
.legend{display:flex;flex-wrap:wrap;gap:14px;font-size:12px;color:var(--text2);margin:0 0 8px;align-items:center}.legend i{display:inline-block;width:12px;height:12px;border-radius:3px;margin-right:5px;vertical-align:-2px}
.legend i.win{background:var(--win);outline:1px solid var(--s2)}.legend i.kd{background:var(--s2);border-radius:50%}
ul.find{list-style:none;padding:0;margin:0}ul.find li{padding:8px 10px;border-left:4px solid var(--grid);margin:6px 0;background:var(--bg);border-radius:4px}
li.crit{border-color:var(--crit)!important}li.warn{border-color:var(--warnc)!important}li.info{border-color:var(--infoc)!important}
.pill{font-size:11px;letter-spacing:.04em}li.crit .pill{color:var(--crit)}li.warn .pill{color:var(--warnc)}li.info .pill{color:var(--infoc)}
.tw{overflow:auto;max-height:560px}table{border-collapse:collapse;width:100%;font-size:12px}th{position:sticky;top:0;background:var(--surface);text-align:left;border-bottom:2px solid var(--grid);padding:6px}
td{border-bottom:1px solid var(--grid);padding:6px;vertical-align:top}.bl{border-left:6px solid var(--crit)}.blt{font-size:17px;font-weight:600;margin:4px 0 6px}details summary{cursor:pointer;color:var(--text2);font-size:12px;margin-top:8px}
'@
$taDayTable = @(for ($i = 0; $i -lt $taDays.Count; $i++) { $o = [ordered]@{ Date = $taDays[$i] }; foreach ($s in $catSeries) { $o[$s.Name] = $s.Values[$i] }; [pscustomobject]$o })
$html = @"
<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Cloud Compromise Triage</title><style>$css</style></head>
<body><div class="viz-root">
<h1>Cloud Compromise Triage</h1>
<div class="muted">Accounts: $(HE (($Compromised | Sort-Object) -join ', ')) &middot; Window: $(Format-Local $WinStartUtc) &rarr; $(Format-Local $WinEndUtc) $TzLabel &middot; Data: $(Format-Local $DataStartUtc) &rarr; $(Format-Local $DataEndUtc) $TzLabel &middot; Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm') &middot; Times in $(HE $Tz.Id)</div>
<div class="tiles">$(($tiles | ForEach-Object { "<div class='tile'><div class='v'>$(HE ([string]$_[1]))</div><div class='k'>$(HE $_[0])</div></div>" }) -join '')</div>
<div class="card bl"><h2>Bottom line: data exposed</h2><p class="blt">$(HE $BottomLine)</p><p class="muted">Each file / email counted once, at its strongest exposure, deduplicated across every log source and operation. Window: $(if ($expFirst) { "$(Format-Local $expFirst) &rarr; $(Format-Local $expLast) $TzLabel" } else { 'n/a' })</p>$blTable</div>
<div class="card"><h2>Where the exposed data came from</h2><p class="muted">$(HE $ContSummary)</p>$chartCont$(New-HtmlTable $contRows @('ContainerType','Container','Whose','AccessedAs','UniqueItems','LikelyTaken','ViewedOnly','PreviewOnly','FoldersSyncedInFull',"FirstExposed_$TzLabel","LastExposed_$TzLabel",'TopFolders','FileTypes') 200)<details><summary>Drill-down by folder</summary>$(New-HtmlTable $Reports['29_Data_Exposed_ByContainer_Folder'] $null 300)</details></div>
<div class="card"><h2>Data exposed by day: items touched, by exposure type ($TzLabel)</h2>$chartExp<details><summary>Table</summary>$(New-HtmlTable $expDayRows)</details></div>
<div class="card"><h2>New unique objects exposed per day ($TzLabel)</h2>$chartExpNew</div>
<div class="card"><h2>Critical findings</h2><ul class="find">$findHtml</ul></div>
<div class="card"><h2>Threat actor activity timeline</h2>$chartLane</div>
<div class="card"><h2>Cut-out: FileDownloaded events only, by day ($TzLabel)</h2>$chartDl<details><summary>Table</summary>$(New-HtmlTable $dlDay)</details></div>
<div class="card"><h2>Threat actor data activity by day and category ($TzLabel)</h2>$chartCat<details><summary>Table</summary>$(New-HtmlTable $taDayTable)</details></div>
<div class="card"><h2>Sign-ins by day: threat actor vs other ($TzLabel)</h2>$chartSign</div>
<div class="card"><h2>When the threat actor worked: events by hour ($TzLabel)</h2>$chartHeat</div>
<div class="card"><h2>Top threat actor IPs</h2>$chartIp<details><summary>Table</summary>$(New-HtmlTable ($ipRows | Select-Object -First 50))</details></div>
<div class="card"><h2>Data exposure bursts</h2>$(New-HtmlTable $expBurstRows)</div>
<div class="card"><h2>Where the exposed files live</h2>$(New-HtmlTable ($Reports['27_Data_Exposed_ByLocation'] | Select-Object -First 40))<details><summary>By file type</summary>$(New-HtmlTable $Reports['28_Data_Exposed_ByFileType'])</details></div>
<div class="card"><h2>Key events</h2>$(New-HtmlTable $KeySorted @('DateTime','EventHeader','EventDescription','Tags') 500)</div>
<div class="card"><h2>MFA / security info changes</h2>$(New-HtmlTable $Reports['11_MFA_Changes'])</div>
<div class="card"><h2>Authentication methods first seen</h2>$(New-HtmlTable $amRows)</div>
<div class="card"><h2>Device changes</h2>$(New-HtmlTable $Reports['13_Devices_Registered_Audit'])</div>
<div class="card"><h2>Application changes</h2>$(New-HtmlTable $Reports['14_Apps_Consented_Added_Audit'])</div>
<div class="card"><h2>Log coverage</h2>$(New-HtmlTable $covRows)$(if ($gapRows.Count) { "<details><summary>Gaps over $GapThresholdHours h</summary>$(New-HtmlTable $gapRows)</details>" })</div>
</div></body></html>
"@
Set-Content -LiteralPath (Join-Path $OutputPath 'Dashboard.html') -Value $html -Encoding utf8
#endregion

#region ---------------------------------------------------------------- Summary, Excel, timeline generator
$sum = [Collections.Generic.List[string]]::new()
$sum.Add('CLOUD COMPROMISE TRIAGE SUMMARY'); $sum.Add(('=' * 60))
$sum.Add("Evidence      : $EvidencePath"); $sum.Add("Accounts      : $(($Compromised | Sort-Object) -join ', ')")
$sum.Add("TA indicators : $(@($TaExact).Count) IPs, $($TaCidr.Count) CIDRs | TA sessions pivoted: $($TaSessions.Count)")
$sum.Add("Window ($TzLabel): $(Format-Local $WinStartUtc) -> $(Format-Local $WinEndUtc)"); $sum.Add('')
$sum.Add('BOTTOM LINE - DATA EXPOSED'); foreach ($b in $blRows) { $sum.Add(("  {0,-46} {1}" -f $b.Metric, $b.Value)); if ($b.Detail -and $b.Metric -ne 'BOTTOM LINE') { $sum.Add(("  {0,-46} {1}" -f '', $b.Detail)) } }; $sum.Add('')
$sum.Add('CRITICAL FINDINGS'); foreach ($f in $Findings) { $sum.Add("[$($f.Severity)] $($f.Finding)"); $sum.Add("        $($f.Detail)") }
$sum.Add(''); $sum.Add('LOG COVERAGE'); foreach ($cv in $covRows) { $sum.Add(("{0,-28} {1,8:N0} unique ({2:N0} dup)  {3} -> {4} {5}" -f $cv.LogType, $cv.UniqueRecords, $cv.DuplicatesRemoved, $cv."Earliest_$TzLabel", $cv."Latest_$TzLabel", $TzLabel)) }
$sum.Add(''); $sum.Add("Identity timeline: $($idStats.Duplicate) matched primary logs (dropped), $($idStats.Unique) unique (kept as supplemental), $($idStats.NoIP) without IP (not used), $($idStats.Alert) alerts")
$sum.Add("Runtime: $([Math]::Round($ScriptStart.Elapsed.TotalSeconds,1)) s")
$sum | Set-Content -LiteralPath (Join-Path $OutputPath 'Summary.txt') -Encoding utf8

#region ---------------------------------------------------------------- Redacted LLM briefing
# A markdown briefing safe(r) to hand to an LLM: identities, internal IPs, hosts, URLs, file names, subjects and ids are
# replaced with stable tokens (USER_1, PERSON_1, SITE_1, FILE_7.xlsx ...). TA IPs are kept - they are the IOCs.
# The token map is written separately (LLM_Redaction_Map_DO_NOT_SHARE.csv) so answers can be translated back.
Write-Step 'Writing redacted LLM briefing...'
$RedMap = [ordered]@{}; $RedCnt = @{}
function Get-Token([string]$kind, [string]$value) {
    $k = "$kind|$($value.ToLowerInvariant())"
    $t = $RedMap[$k]
    if (-not $t) { $RedCnt[$kind] = 1 + [int]$RedCnt[$kind]; $t = "$($kind)_$($RedCnt[$kind])"; $RedMap[$k] = $t }
    return $t
}
# people / hosts / domains we know about
$nameSet = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($v in $DisplayNames.Values) { [void]$nameSet.Add($v) }
foreach ($e in $All) {
    if ($e.Kind -eq 'Audit') { if ($e.X.ActorDisplayName) { [void]$nameSet.Add($e.X.ActorDisplayName) }; foreach ($t in ([string]$e.X.Targets -split '; ')) { if ($t -match '^User:(.+)$' -and $Matches[1] -notmatch '@') { [void]$nameSet.Add($Matches[1]) } } }
    elseif ($e.Kind -eq 'Identity' -and $e.User) { [void]$nameSet.Add($e.User) }
}
$names = @($nameSet | Where-Object { $_ -match '^[^\d@]{3,}$' -and $_ -match '\s' } | Sort-Object Length -Descending)
$ReNames = if ($names) { '(?i)\b(' + (($names | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')\b' } else { $null }
$hostSet = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($e in $All) { if ($e.Kind -in 'Device', 'Identity' -and $e.DeviceId -and $e.DeviceId.Length -ge 3) { [void]$hostSet.Add($e.DeviceId) }; if ($e.Kind -eq 'Device' -and $e.User -and $e.User -notmatch '@') { [void]$nameSet.Add($e.User) } }
foreach ($e in $All) { if ($e.Kind -eq 'Audit' -and $e.X.Targets) { foreach ($t in ([string]$e.X.Targets -split '; ')) { if ($t -match '^Device:(.+)$') { [void]$hostSet.Add($Matches[1]) } } } }
$hosts = @($hostSet | Sort-Object Length -Descending)
$ReHosts = if ($hosts) { '(?i)\b(' + (($hosts | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')\b' } else { $null }
$acctNames = @($All.Where({ $_.Kind -eq 'Device' -and $_.User -and $_.User -notmatch '@' }).ForEach('User') | Sort-Object -Unique)
$domSet = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($u in $Compromised) { if ($u -match '@(.+)$') { [void]$domSet.Add($Matches[1]) } }
foreach ($fo in $fileObjs) { if ($fo.Site -match '^https?://([^/]+)') { [void]$domSet.Add($Matches[1]); if ($Matches[1] -match '^([^.]+)\.sharepoint\.com$') { [void]$domSet.Add($Matches[1]) } } }
$doms = @($domSet | Sort-Object Length -Descending)
$ReDoms = if ($doms) { '(?i)(?<![\w-])(' + (($doms | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')(?![\w-])' } else { $null }
$ReAcct = if ($acctNames) { '(?i)\b(' + (($acctNames | ForEach-Object { [regex]::Escape($_) }) -join '|') + ')\b' } else { $null }
$FileExtRe = 'xlsx?|xlsm|docx?|pptx?|pdf|csv|txt|rtf|zip|7z|rar|msg|eml|pst|ost|one|vsdx?|json|xml|key|pem|pfx|p12|kdbx|sql|bak|png|jpe?g|gif|mp4|mov|ps1|py|sh|bat|exe|dll|config|ini|yaml|yml|md|html?'

$StdMailFolder = '(?i)^(Inbox|Sent Items|Drafts|Deleted Items|Archive|Junk Email|Outbox|Conversation History|Calendar|Contacts|RSS Feeds|Notes|Tasks|Recoverable Items|Purges|Deletions|Versions|Sync Issues|Conflicts|Local Failures|Server Failures|Clutter|Scheduled|Top of Information Store|Users|Windows|Program Files|Program Files \(x86\)|AppData|Local|Roaming|Temp|Downloads|Desktop|Documents|ProgramData|System32)$'
function Protect-Text([string]$s) {
    if ([string]::IsNullOrEmpty($s)) { return $s }
    if (-not $LlmKeepSubjects) { $s = [regex]::Replace($s, '(?i)(Subjects?\s*[=:]\s*)[^\n|]*', '${1}[redacted]') }
    $s = [regex]::Replace($s, 'https?://[^\n;|,"<>]+?(?=\s\(\d+\)|\s/\s|\s\||[\n;|,"<>]|$)', [Text.RegularExpressions.MatchEvaluator]{ param($m)
        $u = $m.Value.TrimEnd('.'); $site = Get-SiteFromUrl $u; $tok = Get-Token 'SITE' $site; $rest = $u.Substring([Math]::Min($u.Length, $site.Length))
        if ($rest -match "(?i)\.($FileExtRe)$") { if ($LlmKeepFileNames) { "$tok/.../$(Split-Path $u -Leaf)" } else { "$tok/.../$(Get-Token 'FILE' (Split-Path $u -Leaf)).$($Matches[1])" } }
        elseif ($rest.Trim('/')) { "$tok/..." } else { $tok } })
    $s = [regex]::Replace($s, '[A-Za-z0-9._%+''-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}', [Text.RegularExpressions.MatchEvaluator]{ param($m) Get-Token 'USER' $m.Value })
    if ($ReNames) { $s = [regex]::Replace($s, $ReNames, [Text.RegularExpressions.MatchEvaluator]{ param($m) Get-Token 'PERSON' $m.Value }) }
    if ($ReHosts) { $s = [regex]::Replace($s, $ReHosts, [Text.RegularExpressions.MatchEvaluator]{ param($m) Get-Token 'HOST' $m.Value }) }
    if ($ReAcct)  { $s = [regex]::Replace($s, $ReAcct, [Text.RegularExpressions.MatchEvaluator]{ param($m) Get-Token 'ACCOUNT' $m.Value }) }
    if (-not $LlmKeepFileNames) {
        $s = [regex]::Replace($s, "(?i)(?<![\w/.-])[^\s;|,<>`"\\/:*?]{1,150}?\.($FileExtRe)\b", [Text.RegularExpressions.MatchEvaluator]{ param($m)
            if ($m.Value -match '^(FILE|SITE|USER|PERSON|HOST|FOLDER)_\d+') { return $m.Value }
            "$(Get-Token 'FILE' $m.Value).$($m.Groups[1].Value.ToLowerInvariant())" })
    }
    $s = [regex]::Replace($s, '<[^<>\s]+@[^<>\s]+>', '[message-id]')
    $s = [regex]::Replace($s, '\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b', '[id]')
    $s = [regex]::Replace($s, '(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])', [Text.RegularExpressions.MatchEvaluator]{ param($m) if (Test-TAIp $m.Value) { $m.Value } else { Get-Token 'IP' $m.Value } })
    $s = [regex]::Replace($s, '(?<![\w:])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![\w:])', [Text.RegularExpressions.MatchEvaluator]{ param($m)
        $v = $m.Value; $ip = $null
        if (($v -notmatch '::' -and $v.Split(':').Count -lt 4) -or -not [System.Net.IPAddress]::TryParse($v, [ref]$ip)) { return $v }
        if (Test-TAIp (ConvertTo-NormIp $v)) { $v } else { Get-Token 'IP' $v } })
    if (-not $LlmKeepFileNames) {
        $s = [regex]::Replace($s, '\\[^;|()\n<>"]+', [Text.RegularExpressions.MatchEvaluator]{ param($m)
            $v = $m.Value.TrimEnd(); $tail = $m.Value.Substring($v.Length)
            ((($v -split '\\') | ForEach-Object { if (-not $_ -or $_ -match $StdMailFolder -or $_ -match '^(FOLDER|USER|FILE|SITE)_\d+') { $_ } else { Get-Token 'FOLDER' $_ } }) -join '\') + $tail })
    }
    if ($TenantDomU) { $s = [regex]::Replace($s, '(?i)\b[a-z0-9_.-]+_(' + (($TenantDomU | ForEach-Object { [regex]::Escape($_.U) }) -join '|') + ')\b', [Text.RegularExpressions.MatchEvaluator]{ param($m) Get-Token 'USER' $m.Value }) }
    if ($ReDoms) { $s = [regex]::Replace($s, $ReDoms, [Text.RegularExpressions.MatchEvaluator]{ param($m) Get-Token 'DOMAIN' $m.Value }) }
    $s = [regex]::Replace($s, '\+\d[\dXx\s().-]{6,}[\dXx]', '[phone]')
    $s = [regex]::Replace($s, '(?<!\d)(\(\d{3}\)\s?|\d{3}[.-])\d{3}[.-]\d{4}(?!\d)', '[phone]')
    return $s
}
function ConvertTo-MdTable($rows, [string[]]$cols, [int]$max = 40, [int]$cell = 160) {
    $rows = @($rows | Where-Object { $null -ne $_ }); if (-not $rows) { return "_none_`n" }
    if (-not $cols) { $cols = $rows[0].PSObject.Properties.Name }
    $sb = [Text.StringBuilder]::new()
    [void]$sb.AppendLine('| ' + ($cols -join ' | ') + ' |'); [void]$sb.AppendLine('|' + (($cols | ForEach-Object { '---' }) -join '|') + '|')
    foreach ($r in ($rows | Select-Object -First $max)) {
        $vals = foreach ($c in $cols) { $v = Protect-Text ([string]$r.$c); $v = ($v -replace '\r?\n', ' / ' -replace '\|', '/'); if ($v.Length -gt $cell) { $v.Substring(0, $cell) + '...' } else { $v } }
        [void]$sb.AppendLine('| ' + ($vals -join ' | ') + ' |')
    }
    if ($rows.Count -gt $max) { [void]$sb.AppendLine("`n_($($rows.Count - $max) more rows not shown)_") }
    return $sb.ToString()
}
$hm = [ordered]@{}
foreach ($e in $TA) { $d = $e.LocalTime.ToString('yyyy-MM-dd'); $hc = $hm[$d]; if ($null -eq $hc) { $hc = [int[]]::new(24); $hm[$d] = $hc }; $hc[$e.LocalTime.Hour]++ }
$heatRows = foreach ($d in $hm.Keys) { $hc = $hm[$d]; [pscustomobject]@{ Date = $d; ActiveHours = (@(for ($i = 0; $i -lt 24; $i++) { if ($hc[$i]) { '{0:D2}h:{1}' -f $i, $hc[$i] } }) -join ' ') } }
$md = [Text.StringBuilder]::new()
$A = { param($t) [void]$md.AppendLine($t) }
& $A "# Microsoft 365 account compromise - analyst briefing (REDACTED)"
& $A ""
& $A "> **Instructions for the model.** You are assisting a DFIR analyst. The data below was produced by an automated triage of Entra ID sign-in/audit logs, the Purview unified audit log and Defender XDR timelines for a suspected account compromise. Identifiers are redacted into stable tokens (USER_n, PERSON_n, HOST_n, ACCOUNT_n, DOMAIN_n, SITE_n, FILE_n.ext, IP_n). Keep tokens exactly as written - never guess the real values. Threat-actor IP addresses are NOT redacted. Times are $($Tz.Id) unless marked UTC."
& $A ">"
& $A "> Produce: (1) a one-paragraph executive summary with the bottom-line impact; (2) an attack narrative from initial access to last activity, mapped to MITRE ATT&CK; (3) an impact statement for data exposure, separating 'likely taken' from 'viewed' and stating the confidence and its basis; (4) anything inconsistent, surprising or missing (logging gaps, coverage holes, throttling, activity after remediation, IPs or sessions that do not fit); (5) prioritised containment / eradication / follow-up investigation steps; (6) questions the analyst should answer before finalising. Base every statement on the data below and say when something is inference."
& $A ""
& $A "## Case parameters"
& $A "- Compromised account(s): $(Protect-Text (($Compromised | Sort-Object) -join ', '))"
& $A "- Incident window: $(Format-Local $WinStartUtc) -> $(Format-Local $WinEndUtc) $TzLabel | Log data spans $(Format-Local $DataStartUtc) -> $(Format-Local $DataEndUtc) $TzLabel"
& $A "- Threat actor indicators supplied: $($TaExact.Count) IPs, $($TaCidr.Count) CIDR ranges: $((@($TaExact) + @($TaCidr.Text)) -join ', ')"
& $A "- Attribution method: TA IP/CIDR match, plus session-ID and token-ID pivot (activity sharing a session or token with a TA sign-in is attributed even from other IPs)."
& $A "- TA-attributed events: $('{0:N0}' -f $TA.Count) | TA sessions: $($TaSessions.Count) | Session-pivot IPs not on the TA list: $(@($pivotIps).Count)"
& $A ""
& $A "## Bottom line - data exposed"
& $A (Protect-Text $BottomLine)
& $A ""
& $A (ConvertTo-MdTable ($blRows | Select-Object -Skip 1) @('Metric', 'Value', 'Detail') 40 300)
& $A "Exposure classes: Likely taken = FileDownloaded/sync, FileAccessed from a non-browser agent (Graph/API pulls only log FileAccessed), opened in a desktop/sync client, shared by link, mail read by script/API or a mail client, mail folder synced. Viewed = opened in a browser, OWA, Teams, Copilot. Low = previews, page views."
& $A ""
& $A "### Where the exposed data came from"
& $A (Protect-Text $ContSummary)
& $A ""
function Protect-Folder([string]$f) { (($f -split '/') | ForEach-Object { if ($LlmKeepFileNames -or -not $_ -or $_ -match $StdLib -or $_ -match '^\\' -or $_ -match '^\(\d+\)$') { $_ } else { Get-Token 'FOLDER' $_ } }) -join '/' }
$StdLib = '^(Shared Documents|Documents|Freigegebene Dokumente|Documentos compartidos|Documents partages|SiteAssets|Site Assets|SitePages|Site Pages|Forms|Lists|Shared%20Documents)$'
$contLlm = foreach ($c in ($contRows | Select-Object -First 60)) {
    $name = switch -Wildcard ($c.ContainerType) { 'SharePoint*' { Get-Token 'SITE' $c.Url } default { if ($c.Container -match '@') { Get-Token 'USER' $c.Container } else { Get-Token 'USER' $c.Container } } }
    $folders = (($c.TopFolders -split '; ') | ForEach-Object { if ($_ -match '^(.*) (\(\d+\))$') { "$(Protect-Folder $Matches[1]) $($Matches[2])" } else { Protect-Folder $_ } }) -join '; '
    [pscustomobject]@{ Type = $c.ContainerType; Container = $name; Whose = $c.Whose; AccessedAs = $c.AccessedAs; UniqueItems = $c.UniqueItems; LikelyTaken = $c.LikelyTaken; ViewedOnly = $c.ViewedOnly
                       PreviewOnly = $c.PreviewOnly; FoldersSyncedInFull = $c.FoldersSyncedInFull; First = $c."FirstExposed_$TzLabel"; Last = $c."LastExposed_$TzLabel"; TopFolders = $folders; FileTypes = $c.FileTypes }
}
& $A (ConvertTo-MdTable $contLlm $null 60 200)
& $A "### Exposure by day"
& $A (ConvertTo-MdTable $expDayRows $null 60 80)
& $A "### Exposure bursts"
& $A (ConvertTo-MdTable $expBurstRows @("Start_$TzLabel", "End_$TzLabel", 'Minutes', 'Events', 'UniqueFiles', 'MailItems', 'ItemsPerHour', 'Breakdown', 'Sites', 'MailFolders', 'IPs', 'UserAgents') 40 200)
& $A "### Exposed files by type"
& $A (ConvertTo-MdTable $Reports['28_Data_Exposed_ByFileType'] $null 30)
& $A "### Exposed files by location (top 25)"
$StdLib = '^(Shared Documents|Documents|Freigegebene Dokumente|Documentos compartidos|Documents partages|SiteAssets|Site Assets|SitePages|Site Pages|Forms|Lists|Shared%20Documents)$'
$locLlm = foreach ($r in ($Reports['27_Data_Exposed_ByLocation'] | Select-Object -First 25)) {
    $parts = $r.Location -split ' \| ', 2
    $site = if ($parts[0]) { Get-Token 'SITE' $parts[0] } else { '' }
    $folder = if ($parts.Count -gt 1) { (($parts[1] -split '/') | ForEach-Object { if ($LlmKeepFileNames -or $_ -match $StdLib -or -not $_) { $_ } else { Get-Token 'FOLDER' $_ } }) -join '/' } else { '' }
    $r | Select-Object @{ n = 'Location'; e = { "$site | $folder" } }, UniqueFiles, LikelyTaken, ViewedOnly, PreviewOnly, FileTypes
}
& $A (ConvertTo-MdTable $locLlm $null 25)
& $A "## Critical findings (automated)"
& $A (ConvertTo-MdTable $Findings @('Severity', 'Finding', 'Detail') 60 400)
& $A "## Key events timeline ($TzLabel)"
& $A (ConvertTo-MdTable $KeySorted @('DateTime', 'EventHeader', 'EventDescription', 'Tags') 400 700)
& $A "## Threat actor sign-ins (first 60)"
& $A (ConvertTo-MdTable $Reports['01_TA_SignIns'] @("Time_$TzLabel", 'Type', 'IP', 'Location', 'ASN', 'Status', 'ErrorCode', 'Application', 'Resource', 'ClientApp', 'UserAgent', 'OS', 'AuthProtocol', 'OriginalTransferMethod', 'IncomingTokenType', 'MfaResult', 'AuthMethodsUsed', 'TA_Attribution') 60 120)
& $A "## IP summary"
& $A (ConvertTo-MdTable $ipRows @('IP', 'IsThreatActorIP', 'Attribution', 'Events', "FirstSeen_$TzLabel", "LastSeen_$TzLabel", 'SignInSuccess', 'SignInFailure', 'Locations', 'ASN', 'Categories', 'UserAgents', 'Applications') 40 150)
& $A "## Session-pivot IPs (TA session/token seen from IPs not on the list)"
& $A (ConvertTo-MdTable $pivotIps @('IP', 'Events', "FirstSeen_$TzLabel", 'Locations', 'Categories', 'UserAgents') 20)
& $A "## Authentication methods first seen"
& $A (ConvertTo-MdTable $amRows $null 30)
& $A "## Account / MFA / device / app / mailbox changes"
& $A (ConvertTo-MdTable $Reports['10_Account_Changes_All'] @("Time_$TzLabel", 'Category', 'Activity', 'Result', 'Actor', 'IP', 'TA_Attribution', 'Targets', 'Reason', 'Details', 'UserAgent') 80 250)
& $A "## Devices seen in sign-ins"
& $A (ConvertTo-MdTable $devFirst @('OS', 'Browser', 'JoinType', 'Compliant', 'Managed', "FirstSeen_$TzLabel", 'SignIns', 'UsedByTA', 'FirstSeenInsideWindow', 'IPs') 25)
& $A "## Applications used in sign-ins"
& $A (ConvertTo-MdTable $appUse @('Application', 'Note', 'SignIns', 'TA_SignIns', "FirstSeen_$TzLabel", 'FirstSeenInsideWindow', 'BaselineAvailable', 'Resources', 'TA_UserAgents') 30)
& $A "## TA search queries"
& $A (ConvertTo-MdTable $Reports['05_Search_Queries'] @("Time_$TzLabel", 'Operation', 'Query') 40)
& $A "## When the TA worked (events per local hour)"
& $A (ConvertTo-MdTable $heatRows @('Date', 'ActiveHours') 60 400)
& $A "## TA activity by day and category"
& $A (ConvertTo-MdTable $Reports['20_TA_Activity_ByDay_Category'] $null 60)
& $A "## Defender alerts"
& $A (ConvertTo-MdTable $Reports['16_Identity_Alerts'] @("Time_$TzLabel", 'Severity', 'Operation', 'Detail', 'IP') 30)
& $A "## Log coverage and data quality"
& $A (ConvertTo-MdTable $covRows @('LogType', 'Role', 'Files', 'UniqueRecords', 'DuplicatesRemoved', "Earliest_$TzLabel", "Latest_$TzLabel", 'CoversIncidentStart', 'CoversIncidentEnd', 'GapsOverThreshold', 'LargestGapHours', 'LowPrecisionRows', 'JsonSalvagedRows') 30)
& $A (ConvertTo-MdTable $gapRows @('LogType', "GapStart_$TzLabel", "GapEnd_$TzLabel", 'Hours') 30)
& $A "- Identity timeline used as supplemental only: $($idStats.Duplicate) rows matched primary logs (dropped), $($idStats.Unique) unique rows kept, $($idStats.NoIP) without IP ignored, $($idStats.Alert) alerts."
$llmText = $md.ToString()
Set-Content -LiteralPath (Join-Path $OutputPath 'LLM_Briefing_Redacted.md') -Value $llmText -Encoding utf8
$RedMap.GetEnumerator() | ForEach-Object { $kv = $_.Key.Split('|', 2); [pscustomobject]@{ Token = $_.Value; Type = $kv[0]; RealValue = $kv[1] } } |
    Export-Csv -LiteralPath (Join-Path $OutputPath 'LLM_Redaction_Map_DO_NOT_SHARE.csv') -NoTypeInformation -Encoding utf8BOM
# leak check: any known identity still present?
$leaks = [Collections.Generic.List[string]]::new()
foreach ($v in (@($Compromised) + $names + $hosts + $doms + @($PersonalMap.Keys | Where-Object { $_.Length -ge 6 }) + @($contRows | Where-Object { $_.ContainerType -like 'SharePoint*' -and $_.Container.Length -ge 6 } | ForEach-Object Container))) { if ($v -and $v.Length -ge 4 -and $llmText.IndexOf($v, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $leaks.Add($v) } }
if ($leaks.Count) { Write-Warning "LLM briefing still contains $($leaks.Count) known identifier(s): $(($leaks | Select-Object -First 5) -join ', ') - review before sharing." }
else { Write-Host "  LLM briefing: $([Math]::Round($llmText.Length / 1KB)) KB, $($RedMap.Count) values redacted, no known identifiers left." -ForegroundColor DarkGray }
#endregion

if (Get-Module -ListAvailable -Name ImportExcel) {
    Write-Step 'Writing Triage.xlsx (ImportExcel)...'
    Import-Module ImportExcel
    $xl = Join-Path $OutputPath 'Triage.xlsx'
    foreach ($name in $Reports.Keys) {
        $rows = @($Reports[$name]); if (-not $rows) { continue }
        $ws = if ($name.Length -gt 31) { $name.Substring(0, 31) } else { $name }
        $p = @{ Path = $xl; WorksheetName = $ws; FreezeTopRow = $true; BoldTopRow = $true; AutoFilter = $true }
        if ($rows.Count -lt 20000) { $p.AutoSize = $true }
        $rows | Export-Excel @p
        if ($Truncated.ContainsKey($name)) { Write-Warning "Workbook tab '$ws' holds the first $KeepRows of $($Truncated[$name]) rows - the CSV has all of them." }
    }
} else { Write-Host '  (Install-Module ImportExcel for a single Triage.xlsx workbook - CSVs written instead)' -ForegroundColor DarkGray }

if ($TimelineGeneratorPath -and -not (Test-Path -LiteralPath $TimelineGeneratorPath -PathType Container)) {
    Write-Warning "TimelineGeneratorPath '$TimelineGeneratorPath' does not exist - skipping the HTML timeline. Clone https://github.com/informalsecurity/dfir_timeline_generator there, or run Generate-Timeline.ps1 later on KeyEvents_Timeline.csv + Entities.csv."
} elseif ($TimelineGeneratorPath) {
    $gen =Get-ChildItem -LiteralPath $TimelineGeneratorPath -Filter 'Generate-Timeline.ps1' -Recurse | Select-Object -First 1
    $tpl = Get-ChildItem -LiteralPath $TimelineGeneratorPath -Recurse -File | Where-Object { $_.Name -in 'timeline_template.html', 'timeline.template' } | Select-Object -First 1
    if ($gen -and $tpl) {
        Write-Step 'Running dfir_timeline_generator...'
        & $gen.FullName -CsvPath (Join-Path $OutputPath 'KeyEvents_Timeline.csv') -TemplatePath $tpl.FullName -EntityCsvPath (Join-Path $OutputPath 'Entities.csv') -OutputPath (Join-Path $OutputPath 'KeyEvents_Timeline.html')
    } else { Write-Warning "Generate-Timeline.ps1 or its template not found under $TimelineGeneratorPath" }
}

Write-Host ''
$Findings | Where-Object Severity -in 'HIGH', 'WARN' | ForEach-Object { Write-Host ("[{0}] {1}" -f $_.Severity, $_.Finding) -ForegroundColor $(if ($_.Severity -eq 'HIGH') { 'Red' } else { 'Yellow' }) }
Write-Step "Done. Output: $OutputPath"
#endregion
