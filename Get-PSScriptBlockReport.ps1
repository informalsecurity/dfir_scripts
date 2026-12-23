#Requires -Version 5.1
<#
.SYNOPSIS
    Rebuilds PowerShell code from Script Block Logging events (Event ID 4104) and
    writes a deduplicated HTML report. It can also write defanged .ps1.txt files.

.DESCRIPTION
    Large script blocks are split across several 4104 events ("1 of 20", "2 of 20", ...).
    This script:
      * Reads 4104 events from one or more .evtx files or folders, or from the live log(s)
      * Joins the parts of each script block back together by ScriptBlockId, across all
        supplied log files (rolled-over / archived logs are merged)
      * Marks script blocks with missing parts as PARTIAL and inserts a visible gap marker
        where each missing part should be
      * Deduplicates identical code (SHA256 of the reconstructed text): each unique script
        is listed once, with every time it was logged in an execution table
      * Tags scripts that PowerShell itself logged at Warning level (built-in suspicious
        content detection) and scripts that match simple keyword indicators
      * Writes:
          report.html          - expandable report (search / filter / sort)
          executions.csv       - one row per script block instance (timeline friendly)
          scripts\*.ps1.txt    - (with -ExportText) one defanged file per unique script
          scripts_index.csv    - (with -ExportText) listing of the text files

    All attacker-controlled text is HTML-encoded in the report and CSV cells are guarded
    against formula injection. Nothing from the logs is ever executed.

.PARAMETER Path
    One or more .evtx files and/or folders (searched recursively for *.evtx).
    Typical file: Microsoft-Windows-PowerShell%4Operational.evtx

.PARAMETER LogName
    Live log(s) to read when -Path is not used. Defaults to the Windows PowerShell and
    PowerShell 7 operational logs. Reading them usually requires an elevated prompt.

.PARAMETER ComputerName
    Remote computer to read the live log(s) from.

.PARAMETER OutputDirectory
    Where to write the output. Default: .\PSScriptBlockReport_<yyyyMMdd_HHmmss>

.PARAMETER StartTime
    Only include events at or after this time.

.PARAMETER EndTime
    Only include events at or before this time.

.PARAMETER ExportText
    Also write one defanged text file per unique script, named <FirstSeen yyyyMMddHHmmss>.ps1.txt
    (with _2, _3 ... added when two scripts share the same second), plus scripts_index.csv.

.PARAMETER DefangIndicators
    Also defang URLs and IPv4 addresses in the report and text files
    (http:// -> hxxp[://], 1.2.3.4 -> 1[.]2[.]3[.]4). Hashes are always of the original text.

.PARAMETER LocalTime
    Show times in the local time zone of the analysis machine instead of UTC.

.PARAMETER IncludeNoiseInText
    With -ExportText, also write files for PowerShell's built-in noise blocks
    (prompt, Set-StrictMode ... $_.PSMessageDetails, etc.). Skipped by default.

.PARAMETER OpenReport
    Open report.html when finished.

.EXAMPLE
    .\Get-PSScriptBlockReport.ps1 -Path 'C:\Case\HOST01\Microsoft-Windows-PowerShell%4Operational.evtx'

.EXAMPLE
    .\Get-PSScriptBlockReport.ps1 -Path C:\Case\HOST01\Logs -ExportText -DefangIndicators -OpenReport

.EXAMPLE
    # Live log on this machine, last 7 days (run elevated)
    .\Get-PSScriptBlockReport.ps1 -StartTime (Get-Date).AddDays(-7)
#>
[CmdletBinding(DefaultParameterSetName = 'Live')]
param(
    [Parameter(Mandatory = $true, ParameterSetName = 'File', Position = 0)]
    [string[]]$Path,

    [Parameter(ParameterSetName = 'Live')]
    [string[]]$LogName = @('Microsoft-Windows-PowerShell/Operational', 'PowerShellCore/Operational'),

    [Parameter(ParameterSetName = 'Live')]
    [string]$ComputerName,

    [string]$OutputDirectory,
    [datetime]$StartTime,
    [datetime]$EndTime,
    [switch]$ExportText,
    [switch]$DefangIndicators,
    [switch]$LocalTime,
    [switch]$IncludeNoiseInText,
    [switch]$OpenReport
)

# =====================================================================================
# Configuration - edit freely. Indicator tags are triage hints, not verdicts.
# =====================================================================================
$Indicators = [ordered]@{
    'Download cradle'        = 'DownloadString|DownloadFile|DownloadData|Net\.WebClient|Invoke-WebRequest|Invoke-RestMethod|\biwr\b|\birm\b|Start-BitsTransfer|bitsadmin|curl\.exe|wget\s'
    'Invoke-Expression'      = 'Invoke-Expression|\biex\b'
    'Base64 / encoded'       = 'FromBase64String|\s-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{40,}|[A-Za-z0-9+/]{200,}={0,2}'
    'Compression'            = 'IO\.Compression|GzipStream|DeflateStream'
    'Obfuscation'            = '-bxor|(\[char\]\s*\d+.{0,12}){5,}|\[string\]::join|-join\s*\(\s*\[char|\.Replace\([^)]{1,20}\)\.Replace\('
    'AMSI / logging tamper'  = 'AmsiUtils|amsiInitFailed|AmsiScanBuffer|amsi\.dll|ScriptBlockLogging|PSEtwLogProvider|etwProvider|cachedGroupPolicySettings'
    'Reflection / injection' = 'Reflection\.Assembly|::Load\(|VirtualAlloc|VirtualProtect|GetProcAddress|GetDelegateForFunctionPointer|DefineDynamicAssembly|CreateThread|WriteProcessMemory|Marshal\]::Copy'
    'Credential access'      = 'mimikatz|sekurlsa|lsass|kerberoast|Get-GPPPassword|ntds\.dit|DPAPI|vaultcmd|Get-Credential'
    'Defense evasion'        = 'Set-MpPreference|Add-MpPreference|DisableRealtimeMonitoring|ExclusionPath|ExecutionPolicy\s+Bypass|-ep\s+bypass|WindowStyle\s+Hidden|-w\s+hidden|Clear-EventLog|wevtutil(\.exe)?\s+cl|Remove-EventLog'
    'Persistence'            = 'Register-ScheduledTask|New-ScheduledTask|schtasks|CurrentVersion\\Run|New-Service|sc(\.exe)?\s+create|__EventFilter|CommandLineEventConsumer|Set-WmiInstance'
    'Remote execution'       = 'Invoke-Command|Enter-PSSession|New-PSSession|Invoke-WmiMethod|Invoke-CimMethod|Win32_Process|psexec|winrs'
    'Recon'                  = 'Get-AD(User|Computer|Group)|Get-Domain\w+|Get-Net(User|Computer|Group|Session|Share)|PowerView|SharpHound|BloodHound|nltest|net(\.exe)?\s+(user|group|localgroup)\s'
}

# Blocks PowerShell logs constantly on its own (matched against the trimmed text).
$NoisePatterns = @(
    '^\{?\s*Set-StrictMode\s+-Version\s+1;\s*\$(_|this)(\.\w+)+\s*\}?$'
    '^\{?\s*\$_(\.\w+)+\s*\}?$'
    '^prompt$'
    '^\$global:\?$'
)

$MaxRunRowsInHtml   = 1000   # executions shown per script in the HTML (all of them go to executions.csv)
$MaxRunLinesInText  = 250    # executions listed in each .ps1.txt header

# =====================================================================================
# Setup
# =====================================================================================
$ReportStart = Get-Date
if (-not $OutputDirectory) {
    $OutputDirectory = Join-Path (Get-Location).Path ('PSScriptBlockReport_' + $ReportStart.ToString('yyyyMMdd_HHmmss'))
}
$OutputDirectory = (New-Item -ItemType Directory -Path $OutputDirectory -Force).FullName

$rxOpts    = [System.Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant'
$rxTimeout = [TimeSpan]::FromSeconds(5)
$IndicatorRegex = [ordered]@{}
foreach ($k in $Indicators.Keys) {
    $IndicatorRegex[$k] = [System.Text.RegularExpressions.Regex]::new($Indicators[$k], $rxOpts, $rxTimeout)
}
$NoiseRegex = @($NoisePatterns | ForEach-Object { [System.Text.RegularExpressions.Regex]::new($_, $rxOpts, $rxTimeout) })

$Sha       = [System.Security.Cryptography.SHA256]::Create()
$Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$SidCache  = @{}

$Blocks          = @{}   # "computer|scriptblockid" -> @{ partNumber -> part }
$EventCount      = 0
$DuplicateCount  = 0
$MalformedCount  = 0
$SourcesRead     = New-Object System.Collections.Generic.List[string]

# =====================================================================================
# Helpers
# =====================================================================================
function HtmlEnc([string]$s) { [System.Net.WebUtility]::HtmlEncode($s) }

function Format-Ts($t) {
    if ($null -eq $t) { return '' }
    $d = [datetime]$t
    if ($LocalTime) { return $d.ToString('yyyy-MM-dd HH:mm:ss.fff zzz') }
    return $d.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss.fff') + 'Z'
}

function Format-FileTs([datetime]$t) {
    if ($LocalTime) { return $t.ToString('yyyyMMddHHmmss') }
    return $t.ToUniversalTime().ToString('yyyyMMddHHmmss')
}

function Get-SortKey([datetime]$t) { $t.ToUniversalTime().ToString('yyyyMMddHHmmssfff') }

function Get-Sha256Hex([string]$Text) {
    $hash = $script:Sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Text))
    ([BitConverter]::ToString($hash) -replace '-', '').ToLowerInvariant()
}

function Resolve-Sid([string]$Sid) {
    if ([string]::IsNullOrEmpty($Sid)) { return '' }
    if ($script:SidCache.ContainsKey($Sid)) { return $script:SidCache[$Sid] }
    $name = $Sid
    try {
        $acct = (New-Object System.Security.Principal.SecurityIdentifier($Sid)).Translate([System.Security.Principal.NTAccount]).Value
        if ($acct) { $name = "$acct ($Sid)" }
    } catch { }
    $script:SidCache[$Sid] = $name
    return $name
}

function Invoke-Defang([string]$s) {
    if (-not $DefangIndicators -or [string]::IsNullOrEmpty($s)) { return $s }
    $s = [regex]::Replace($s, '(?i)\bhttp(s?)://', 'hxxp$1[://]')
    $s = [regex]::Replace($s, '(?i)\bftp://', 'fxp[://]')
    $s = [regex]::Replace($s, '\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b', '$1[.]$2[.]$3[.]$4')
    return $s
}

function Format-Ranges([int[]]$Numbers) {
    if ($null -eq $Numbers -or $Numbers.Count -eq 0) { return '' }
    $out   = New-Object System.Collections.Generic.List[string]
    $start = $Numbers[0]; $prev = $Numbers[0]
    for ($i = 1; $i -le $Numbers.Count; $i++) {
        if ($i -lt $Numbers.Count -and $Numbers[$i] -eq ($prev + 1)) { $prev = $Numbers[$i]; continue }
        if ($start -eq $prev) { $out.Add("$start") } else { $out.Add("$start-$prev") }
        if ($i -lt $Numbers.Count) { $start = $Numbers[$i]; $prev = $start }
    }
    return ($out -join ', ')
}

function Protect-CsvCell([string]$s) {
    # Stop spreadsheet formula injection from attacker-controlled text
    if ([string]::IsNullOrEmpty($s)) { return $s }
    if ('=+-@'.Contains($s.Substring(0, 1)) -or $s[0] -eq [char]9 -or $s[0] -eq [char]13) { return "'" + $s }
    return $s
}

function Add-ScriptBlockEvent($Ev, [string]$Source) {
    $script:EventCount++
    $props = $Ev.Properties
    if ($null -eq $props -or $props.Count -lt 4) { $script:MalformedCount++; return }

    $num   = [int]$props[0].Value          # MessageNumber
    $total = [int]$props[1].Value          # MessageTotal
    $text  = [string]$props[2].Value       # ScriptBlockText
    $sbid  = [string]$props[3].Value       # ScriptBlockId
    $sPath = ''
    if ($props.Count -ge 5) { $sPath = [string]$props[4].Value }   # Path
    $computer = [string]$Ev.MachineName

    $key = "$computer|$sbid"
    if (-not $script:Blocks.ContainsKey($key)) { $script:Blocks[$key] = @{} }
    $blk = $script:Blocks[$key]
    if ($blk.ContainsKey($num)) { $script:DuplicateCount++; return }   # same event in overlapping log files

    $sid = ''
    if ($null -ne $Ev.UserId) { $sid = $Ev.UserId.Value }

    $blk[$num] = [pscustomobject]@{
        Number     = $num
        Total      = $total
        Text       = $text
        ScriptPath = $sPath
        Computer   = $computer
        ScriptBlockId = $sbid
        Time       = $Ev.TimeCreated
        RecordId   = $Ev.RecordId
        ProcessId  = $Ev.ProcessId
        ThreadId   = $Ev.ThreadId
        UserSid    = $sid
        Level      = [int]$Ev.Level
        Source     = $Source
    }
}

# =====================================================================================
# 1. Read events
# =====================================================================================
$targets = @()
if ($PSCmdlet.ParameterSetName -eq 'File') {
    foreach ($p in $Path) {
        if (-not (Test-Path -LiteralPath $p)) { Write-Warning "Not found: $p"; continue }
        $item = Get-Item -LiteralPath $p
        if ($item.PSIsContainer) {
            $files = @(Get-ChildItem -LiteralPath $item.FullName -Filter '*PowerShell*.evtx' -Recurse -File)
        } else {
            $files = @($item)
        }
        foreach ($f in $files) { $targets += [pscustomobject]@{ Label = $f.FullName; Key = 'Path'; Value = $f.FullName } }
    }
} else {
    foreach ($ln in $LogName) {
        $label = $ln
        if ($ComputerName) { $label = "$ComputerName : $ln" }
        $targets += [pscustomobject]@{ Label = $label; Key = 'LogName'; Value = $ln }
    }
}
if ($targets.Count -eq 0) { throw 'No input event logs found.' }

foreach ($t in $targets) {
    $fh = @{ Id = 4104 }
    $fh[$t.Key] = $t.Value
    if ($PSBoundParameters.ContainsKey('StartTime')) { $fh['StartTime'] = $StartTime }
    if ($PSBoundParameters.ContainsKey('EndTime'))   { $fh['EndTime']   = $EndTime }
    $gwe = @{ FilterHashtable = $fh; ErrorAction = 'Stop' }
    if ($ComputerName) { $gwe['ComputerName'] = $ComputerName }

    Write-Host "[*] Reading $($t.Label)"
    $before = $EventCount
    try {
        Get-WinEvent @gwe | ForEach-Object {
            Add-ScriptBlockEvent -Ev $_ -Source $t.Label
            if (($script:EventCount % 500) -eq 0) {
                Write-Progress -Activity 'Reading Event ID 4104' -Status ("{0:N0} events read" -f $script:EventCount)
            }
        }
    } catch {
        $fq = [string]$_.FullyQualifiedErrorId
        if ($fq -like 'NoMatchingEventsFound*') {
            # no 4104 events in this source - fine
        } elseif ($fq -like 'NoMatchingLogsFound*') {
            Write-Warning "    Log not present: $($t.Label)"; continue
        } else {
            Write-Warning "    Failed to read $($t.Label): $($_.Exception.Message)"; continue
        }
    }
    Write-Host ("    {0:N0} script block events" -f ($EventCount - $before))
    $SourcesRead.Add($t.Label)
}
Write-Progress -Activity 'Reading Event ID 4104' -Completed

# =====================================================================================
# 2. Reassemble script block instances (one per Computer + ScriptBlockId)
# =====================================================================================
Write-Host '[*] Reassembling multi-part script blocks'
$Instances = New-Object System.Collections.Generic.List[object]
foreach ($key in $Blocks.Keys) {
    $blk = $Blocks[$key]
    $total = 1; $firstTime = $null; $first = $null; $warn = $false
    $srcs = New-Object System.Collections.Generic.HashSet[string]
    foreach ($pt in $blk.Values) {
        if ($pt.Total -gt $total) { $total = $pt.Total }
        if ($null -eq $firstTime -or $pt.Time -lt $firstTime) { $firstTime = $pt.Time }
        if ($null -eq $first -or $pt.Number -lt $first.Number) { $first = $pt }
        if ($pt.Level -eq 3) { $warn = $true }
        [void]$srcs.Add($pt.Source)
    }

    $sb = New-Object System.Text.StringBuilder
    $missing = New-Object System.Collections.Generic.List[int]
    $i = 1
    while ($i -le $total) {
        if ($blk.ContainsKey($i)) { [void]$sb.Append($blk[$i].Text); $i++; continue }
        $gapStart = $i
        while ($i -le $total -and -not $blk.ContainsKey($i)) { $missing.Add($i); $i++ }
        $gapEnd = $i - 1
        if ($gapStart -eq $gapEnd) { $range = "PART $gapStart" } else { $range = "PARTS $gapStart-$gapEnd" }
        [void]$sb.Append("`r`n##### [$range OF $total MISSING - not present in the supplied log(s)] #####`r`n")
    }

    $present = 0
    foreach ($n in $blk.Keys) { if ($n -ge 1 -and $n -le $total) { $present++ } }

    $Instances.Add([pscustomobject]@{
        Computer      = $first.Computer
        ScriptBlockId = $first.ScriptBlockId
        Time          = $firstTime
        Total         = $total
        Present       = $present
        Missing       = $missing.ToArray()
        MissingText   = Format-Ranges $missing.ToArray()
        Text          = $sb.ToString()
        ScriptPath    = $first.ScriptPath
        User          = Resolve-Sid $first.UserSid
        ProcessId     = $first.ProcessId
        ThreadId      = $first.ThreadId
        Warning       = $warn
        RecordId      = $first.RecordId
        Source        = (@($srcs) -join '; ')
    })
}

# =====================================================================================
# 3. Deduplicate by reconstructed text
# =====================================================================================
Write-Host '[*] Deduplicating'
$Unique = @{}
foreach ($inst in $Instances) {
    $h = Get-Sha256Hex $inst.Text
    if (-not $Unique.ContainsKey($h)) {
        $Unique[$h] = [pscustomobject]@{ Hash = $h; Text = $inst.Text; Runs = (New-Object System.Collections.Generic.List[object]) }
    }
    $Unique[$h].Runs.Add($inst)
}

$Scripts = foreach ($h in $Unique.Keys) {
    $u    = $Unique[$h]
    $text = $u.Text
    $runs = @($u.Runs | Sort-Object Time)
    $r0   = $runs[0]

    $flags = @(foreach ($k in $IndicatorRegex.Keys) {
        try { if ($IndicatorRegex[$k].IsMatch($text)) { $k } } catch { }
    })

    $trim  = $text.Trim()
    $noise = ($trim.Length -eq 0)
    if (-not $noise) { foreach ($rx in $NoiseRegex) { try { if ($rx.IsMatch($trim)) { $noise = $true; break } } catch { } } }

    $preview = ''
    foreach ($line in ($text -split "`r?`n")) { if ($line.Trim()) { $preview = $line.Trim(); break } }
    if ($preview.Length -gt 180) { $preview = $preview.Substring(0, 180) + '...' }

    [pscustomobject]@{
        Index       = 0
        Hash        = $h
        Text        = $text
        Partial     = ($r0.Missing.Count -gt 0)
        Total       = $r0.Total
        Present     = $r0.Present
        MissingText = $r0.MissingText
        Runs        = $runs
        Count       = $runs.Count
        FirstSeen   = $r0.Time
        LastSeen    = $runs[-1].Time
        Computers   = @($runs | ForEach-Object { $_.Computer } | Sort-Object -Unique)
        Users       = @($runs | ForEach-Object { $_.User } | Where-Object { $_ } | Sort-Object -Unique)
        Paths       = @($runs | ForEach-Object { $_.ScriptPath } | Where-Object { $_ } | Sort-Object -Unique)
        Warning     = (@($runs | Where-Object { $_.Warning }).Count -gt 0)
        Flags       = $flags
        Noise       = $noise
        Length      = $text.Length
        Lines       = ($text -split "`n").Count
        Preview     = $preview
        FileName    = $null
    }
}
$Scripts = @($Scripts | Sort-Object FirstSeen, Hash)
$n = 0; foreach ($s in $Scripts) { $n++; $s.Index = $n }

# =====================================================================================
# 4. Optional defanged text files
# =====================================================================================
if ($ExportText) {
    Write-Host '[*] Writing defanged text files'
    $scriptDir = (New-Item -ItemType Directory -Path (Join-Path $OutputDirectory 'scripts') -Force).FullName
    $used  = @{}
    $index = New-Object System.Collections.Generic.List[object]
    foreach ($s in $Scripts) {
        if ($s.Noise -and -not $IncludeNoiseInText) { continue }
        $base = Format-FileTs $s.FirstSeen
        $name = "$base.ps1.txt"; $k = 1
        while ($used.ContainsKey($name)) { $k++; $name = "${base}_$k.ps1.txt" }
        $used[$name] = $true
        $s.FileName = $name

        if ($s.Partial) {
            $status = "PARTIAL - $($s.Present) of $($s.Total) parts recovered; missing part(s): $($s.MissingText)"
        } else {
            $status = "COMPLETE ($($s.Total) of $($s.Total) parts)"
        }
        $hdr = New-Object System.Text.StringBuilder
        [void]$hdr.AppendLine('# ==============================================================================')
        [void]$hdr.AppendLine('# DEFANGED COPY - reconstructed from PowerShell Script Block Logging (Event 4104)')
        [void]$hdr.AppendLine('# For analysis only. Do NOT rename to .ps1 or execute.')
        [void]$hdr.AppendLine('# ------------------------------------------------------------------------------')
        [void]$hdr.AppendLine("# Report index  : #$($s.Index)")
        [void]$hdr.AppendLine("# SHA256        : $($s.Hash)  (of the original reconstructed text, before defanging)")
        [void]$hdr.AppendLine("# Status        : $status")
        [void]$hdr.AppendLine("# First seen    : $(Format-Ts $s.FirstSeen)")
        [void]$hdr.AppendLine("# Last seen     : $(Format-Ts $s.LastSeen)")
        [void]$hdr.AppendLine("# Executions    : $($s.Count)")
        [void]$hdr.AppendLine("# Host(s)       : $($s.Computers -join ', ')")
        [void]$hdr.AppendLine("# User(s)       : $($s.Users -join ', ')")
        [void]$hdr.AppendLine("# Script path(s): $(if ($s.Paths.Count) { $s.Paths -join ', ' } else { '(none - interactive / dynamic code)' })")
        [void]$hdr.AppendLine("# PS warning    : $(if ($s.Warning) { 'YES - PowerShell logged this block at Warning level (suspicious content)' } else { 'no' })")
        [void]$hdr.AppendLine("# Indicators    : $(if ($s.Flags.Count) { $s.Flags -join ', ' } else { 'none' })")
        [void]$hdr.AppendLine("# Defanged URLs/IPs: $(if ($DefangIndicators) { 'yes' } else { 'no' })")
        [void]$hdr.AppendLine('# Execution log :')
        $j = 0
        foreach ($r in $s.Runs) {
            $j++
            if ($j -gt $MaxRunLinesInText) { [void]$hdr.AppendLine("#   ... $($s.Count - $MaxRunLinesInText) more - see executions.csv"); break }
            [void]$hdr.AppendLine(("#   {0} | {1} | {2} | PID {3} | SBID {4}" -f (Format-Ts $r.Time), $r.Computer, $r.User, $r.ProcessId, $r.ScriptBlockId))
        }
        [void]$hdr.AppendLine('# ==============================================================================')
        [void]$hdr.AppendLine()

        [System.IO.File]::WriteAllText((Join-Path $scriptDir $name), $hdr.ToString() + (Invoke-Defang $s.Text), $Utf8NoBom)

        $index.Add([pscustomobject]@{
            FileName       = $name
            ReportIndex    = $s.Index
            SHA256         = $s.Hash
            FirstSeen      = Format-Ts $s.FirstSeen
            LastSeen       = Format-Ts $s.LastSeen
            Executions     = $s.Count
            Partial        = $s.Partial
            PartsRecovered = "$($s.Present)/$($s.Total)"
            MissingParts   = $s.MissingText
            PSWarning      = $s.Warning
            Indicators     = $s.Flags -join '; '
            Hosts          = $s.Computers -join '; '
            Users          = Protect-CsvCell ($s.Users -join '; ')
            ScriptPaths    = Protect-CsvCell ($s.Paths -join '; ')
            Characters     = $s.Length
            Preview        = Protect-CsvCell (Invoke-Defang $s.Preview)
        })
    }
    $index | Export-Csv -LiteralPath (Join-Path $OutputDirectory 'scripts_index.csv') -NoTypeInformation -Encoding UTF8
}

# =====================================================================================
# 5. executions.csv (one row per script block instance)
# =====================================================================================
$execRows = foreach ($s in $Scripts) {
    foreach ($r in $s.Runs) {
        [pscustomobject]@{
            Time          = Format-Ts $r.Time
            Host          = $r.Computer
            User          = Protect-CsvCell $r.User
            ProcessId     = $r.ProcessId
            ThreadId      = $r.ThreadId
            ScriptBlockId = $r.ScriptBlockId
            ReportIndex   = $s.Index
            SHA256        = $s.Hash
            Parts         = "$($r.Present)/$($r.Total)"
            Partial       = ($r.Missing.Count -gt 0)
            PSWarning     = $r.Warning
            Indicators    = $s.Flags -join '; '
            Noise         = $s.Noise
            ScriptPath    = Protect-CsvCell $r.ScriptPath
            TextFile      = $s.FileName
            FirstRecordId = $r.RecordId
            Source        = $r.Source
            Preview       = Protect-CsvCell (Invoke-Defang $s.Preview)
        }
    }
}
@($execRows) | Sort-Object Time | Export-Csv -LiteralPath (Join-Path $OutputDirectory 'executions.csv') -NoTypeInformation -Encoding UTF8

# =====================================================================================
# 6. HTML report
# =====================================================================================
Write-Host '[*] Building HTML report'
$Html = New-Object System.Text.StringBuilder
function Add-Html([string]$s) { [void]$script:Html.Append($s) }

$css = @'
:root{--bg:#0f1218;--panel:#171b23;--panel2:#1f2430;--line:#2a3140;--fg:#d8dee9;--mut:#8b95a7;--acc:#5aa9ff;--bad:#ff6b6b;--warn:#f5b041;--flag:#c39bff;--ok:#5fd38d}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.45 "Segoe UI",system-ui,-apple-system,sans-serif}
header{padding:20px 24px 6px}
h1{margin:0;font-size:22px;font-weight:600}
.sub{color:var(--mut);font-size:12.5px;margin-top:4px}
.cards{display:grid;grid-template-columns:repeat(auto-fill,minmax(160px,1fr));gap:10px;padding:12px 24px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:10px 12px}
.card .v{font-size:20px;font-weight:600}
.card .l{color:var(--mut);font-size:12px}
.card.bad .v{color:var(--bad)}.card.warn .v{color:var(--warn)}.card.flag .v{color:var(--flag)}
.card .v.small{font-size:13px;font-weight:500;font-family:Consolas,monospace}
.notes{margin:0 24px 10px;color:var(--mut);font-size:12.5px}
.notes summary{cursor:pointer;color:var(--acc)}
.notes ul{margin:6px 0;padding-left:20px}
.notes code{color:var(--fg)}
.toolbar{position:sticky;top:0;z-index:5;display:flex;flex-wrap:wrap;gap:10px;align-items:center;padding:10px 24px;background:rgba(15,18,24,.97);border-bottom:1px solid var(--line)}
input,select,button{background:var(--panel2);color:var(--fg);border:1px solid var(--line);border-radius:6px;padding:6px 8px;font:inherit;font-size:13px}
#q{flex:1 1 280px}
button{cursor:pointer}button:hover{border-color:var(--acc)}
label{color:var(--mut);font-size:13px;white-space:nowrap;cursor:pointer}
#shown{color:var(--mut);font-size:12.5px;margin-left:auto}
main{padding:12px 24px 48px}
.empty{color:var(--mut);padding:30px;text-align:center}
details.script{background:var(--panel);border:1px solid var(--line);border-left:4px solid var(--line);border-radius:8px;margin-bottom:8px}
details.script.flagged{border-left-color:var(--flag)}
details.script.warned{border-left-color:var(--warn)}
details.script>summary{cursor:pointer;padding:9px 12px;display:flex;gap:10px;align-items:center;flex-wrap:wrap;list-style:none}
details.script>summary::-webkit-details-marker{display:none}
details.script>summary::before{content:"\25B8";color:var(--mut);width:10px}
details.script[open]>summary::before{content:"\25BE"}
.idx{color:var(--mut);font-variant-numeric:tabular-nums;min-width:40px}
.ts{font-family:Consolas,monospace;font-size:12.5px}
.b{font-size:11px;font-weight:600;padding:1px 8px;border-radius:10px;border:1px solid;white-space:nowrap}
.b.count{color:var(--acc);border-color:var(--acc)}
.b.partial{color:var(--bad);border-color:var(--bad)}
.b.complete{color:var(--ok);border-color:#2f6b4a}
.b.warn{color:var(--warn);border-color:var(--warn)}
.b.flag{color:var(--flag);border-color:#5b4a80}
.b.noise{color:var(--mut);border-color:var(--line)}
.pv{font-family:Consolas,monospace;font-size:12.5px;color:var(--mut);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;flex:1 1 320px;min-width:0}
.body{padding:8px 14px 14px;border-top:1px solid var(--line)}
table{border-collapse:collapse;font-size:12.5px}
table.meta th{text-align:left;color:var(--mut);font-weight:500;padding:3px 16px 3px 0;vertical-align:top;white-space:nowrap}
table.meta td{padding:3px 0;word-break:break-word}
table.meta code{font-size:12px}
.badtxt{color:var(--bad);font-weight:600}.oktxt{color:var(--ok)}.warntxt{color:var(--warn);font-weight:600}
details.exec{margin:10px 0}
details.exec>summary{cursor:pointer;color:var(--acc);font-size:13px}
.tw{overflow:auto;max-height:360px;margin-top:6px;border:1px solid var(--line);border-radius:6px}
table.runs th,table.runs td{padding:4px 10px;border-bottom:1px solid var(--line);text-align:left;white-space:nowrap}
table.runs thead th{position:sticky;top:0;background:var(--panel2);color:var(--mut);font-weight:500}
table.runs td.mono{font-family:Consolas,monospace}
pre.code{margin:10px 0 0;background:#0a0d12;border:1px solid var(--line);border-radius:6px;padding:12px;max-height:680px;overflow:auto;font:12.5px/1.5 Consolas,"Cascadia Mono",monospace;white-space:pre;tab-size:4}
body.wrap pre.code{white-space:pre-wrap;word-break:break-all}
.gap{display:inline-block;background:rgba(255,107,107,.15);color:var(--bad);font-weight:700;padding:2px 6px;border-radius:4px;margin:4px 0}
a{color:var(--acc)}
'@

$js = @'
(function(){
  var $=function(id){return document.getElementById(id);};
  var list=$('list'); if(!list) return;
  var items=Array.prototype.slice.call(list.querySelectorAll('details.script'));
  function apply(){
    var q=$('q').value.trim().toLowerCase(), fl=$('flag').value, n=0;
    items.forEach(function(d){
      var ds=d.dataset, ok=true;
      if($('fNoise').checked && ds.noise==='1') ok=false;
      if(ok && $('fPartial').checked && ds.partial!=='1') ok=false;
      if(ok && $('fWarn').checked && ds.warn!=='1') ok=false;
      if(ok && $('fFlag').checked && !ds.flags) ok=false;
      if(ok && fl && ds.flags.indexOf('|'+fl+'|')<0) ok=false;
      if(ok && q){ if(d._t===undefined) d._t=d.textContent.toLowerCase(); ok=d._t.indexOf(q)>=0; }
      d.style.display=ok?'':'none'; if(ok) n++;
    });
    $('shown').textContent=n+' of '+items.length+' scripts shown';
  }
  function sortList(){
    var k=$('sort').value, cmp={
      first:function(a,b){return a.dataset.first.localeCompare(b.dataset.first);},
      last:function(a,b){return b.dataset.last.localeCompare(a.dataset.last);},
      count:function(a,b){return b.dataset.count-a.dataset.count;},
      size:function(a,b){return b.dataset.size-a.dataset.size;}
    }[k];
    items.slice().sort(cmp).forEach(function(d){list.appendChild(d);});
  }
  var t; $('q').addEventListener('input',function(){clearTimeout(t);t=setTimeout(apply,200);});
  ['flag','fPartial','fWarn','fFlag','fNoise'].forEach(function(id){$(id).addEventListener('change',apply);});
  $('sort').addEventListener('change',sortList);
  $('fWrap').addEventListener('change',function(){document.body.classList.toggle('wrap',this.checked);});
  $('expand').onclick=function(){items.forEach(function(d){if(d.style.display!=='none') d.open=true;});};
  $('collapse').onclick=function(){list.querySelectorAll('details').forEach(function(d){d.open=false;});};
  apply();
})();
'@

# ---- summary numbers
$instCount     = $Instances.Count
$partialCount  = @($Scripts | Where-Object { $_.Partial }).Count
$warnCount     = @($Scripts | Where-Object { $_.Warning }).Count
$flagCount     = @($Scripts | Where-Object { $_.Flags.Count -gt 0 }).Count
$noiseCount    = @($Scripts | Where-Object { $_.Noise }).Count
$hostList      = @($Scripts | ForEach-Object { $_.Computers } | Sort-Object -Unique)
$tzLabel       = if ($LocalTime) { 'local time of the analysis machine' } else { 'UTC' }
$spanText      = 'n/a'
if ($Scripts.Count) {
    $minT = ($Scripts | Sort-Object FirstSeen | Select-Object -First 1).FirstSeen
    $maxT = ($Scripts | Sort-Object LastSeen  | Select-Object -Last 1).LastSeen
    $spanText = (Format-Ts $minT) + '<br>' + (Format-Ts $maxT)
}

Add-Html '<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
Add-Html '<title>PowerShell Script Block Report</title><style>'
Add-Html $css
Add-Html '</style></head><body>'
Add-Html ('<header><h1>PowerShell Script Block Report</h1><div class="sub">Rebuilt from Event ID 4104 (Script Block Logging) &middot; generated {0} on {1} &middot; times in {2}{3}</div></header>' -f
    (HtmlEnc (Format-Ts $ReportStart)), (HtmlEnc $env:COMPUTERNAME), $tzLabel, $(if ($DefangIndicators) { ' &middot; URLs/IPs defanged' } else { '' }))

function Add-Card($value, $label, $cls = '', $small = $false) {
    $vc = 'v'; if ($small) { $vc = 'v small' }
    Add-Html ('<div class="card {0}"><div class="{1}">{2}</div><div class="l">{3}</div></div>' -f $cls, $vc, $value, $label)
}
Add-Html '<section class="cards">'
Add-Card ('{0:N0}' -f $Scripts.Count) 'Unique scripts'
Add-Card ('{0:N0}' -f $instCount) 'Script block executions'
Add-Card ('{0:N0}' -f $EventCount) '4104 events read'
Add-Card ('{0:N0}' -f $partialCount) 'Partial scripts' $(if ($partialCount) { 'bad' } else { '' })
Add-Card ('{0:N0}' -f $warnCount) 'Logged at Warning by PowerShell' $(if ($warnCount) { 'warn' } else { '' })
Add-Card ('{0:N0}' -f $flagCount) 'Indicator hits' $(if ($flagCount) { 'flag' } else { '' })
$hostText = HtmlEnc (($hostList | Select-Object -First 3) -join ', ')
if ($hostList.Count -gt 3) { $hostText += " +$($hostList.Count - 3)" }
Add-Card $hostText 'Host(s)' '' $true
Add-Card $spanText 'First / last activity' '' $true
Add-Html '</section>'

# ---- sources & notes
Add-Html '<details class="notes"><summary>Sources and how to read this report</summary><ul>'
foreach ($src in $SourcesRead) { Add-Html ('<li>Source: <code>{0}</code></li>' -f (HtmlEnc $src)) }
if ($PSBoundParameters.ContainsKey('StartTime') -or $PSBoundParameters.ContainsKey('EndTime')) {
    $fs = 'beginning'; if ($PSBoundParameters.ContainsKey('StartTime')) { $fs = Format-Ts $StartTime }
    $fe = 'end';       if ($PSBoundParameters.ContainsKey('EndTime'))   { $fe = Format-Ts $EndTime }
    Add-Html ('<li>Time filter: {0} to {1}</li>' -f (HtmlEnc $fs), (HtmlEnc $fe))
}
Add-Html ('<li>{0:N0} duplicate events skipped (the same part found in overlapping log files); {1:N0} malformed events skipped; {2:N0} built-in PowerShell noise blocks (hidden by default).</li>' -f $DuplicateCount, $MalformedCount, $noiseCount)
Add-Html '<li>Each <b>unique script</b> is listed once (identical reconstructed text, SHA256). Every time it was logged is in its execution log. Times are when PowerShell compiled/logged the block, which is effectively when it ran.</li>'
Add-Html '<li><b>PARTIAL</b> means some of the numbered parts (MessageNumber of MessageTotal) were not in the supplied logs, usually because the log rolled over or was cleared, or only some .evtx files were provided. Each gap is marked in the code where the missing text belongs. The SHA256 of a partial script is of the text with gap markers, so it will not match the original file.</li>'
Add-Html '<li><b>PS WARNING</b> means PowerShell itself logged the block at Warning level because its built-in list of suspicious terms matched. This happens even when Script Block Logging is not turned on.</li>'
Add-Html '<li>Indicator tags are simple keyword matches for triage only; edit them at the top of the script.</li>'
Add-Html '<li>All script text is HTML-encoded and shown as text; nothing in this page runs it.</li>'
Add-Html '</ul></details>'

# ---- toolbar
Add-Html '<div class="toolbar"><input id="q" type="search" placeholder="Search code, host, user, ScriptBlockId, hash...">'
Add-Html '<select id="flag"><option value="">All indicators</option>'
foreach ($k in $Indicators.Keys) {
    $c = @($Scripts | Where-Object { $_.Flags -contains $k }).Count
    if ($c) { Add-Html ('<option value="{0}">{0} ({1})</option>' -f (HtmlEnc $k), $c) }
}
Add-Html '</select>'
Add-Html '<label><input type="checkbox" id="fPartial"> Partial only</label>'
Add-Html '<label><input type="checkbox" id="fWarn"> PS warning only</label>'
Add-Html '<label><input type="checkbox" id="fFlag"> Indicator hits only</label>'
Add-Html '<label><input type="checkbox" id="fNoise" checked> Hide built-in noise</label>'
Add-Html '<label><input type="checkbox" id="fWrap"> Wrap long lines</label>'
Add-Html '<select id="sort"><option value="first">Sort: first seen (oldest)</option><option value="last">Sort: last seen (newest)</option><option value="count">Sort: most executions</option><option value="size">Sort: largest</option></select>'
Add-Html '<button id="expand" type="button">Expand all</button><button id="collapse" type="button">Collapse all</button><span id="shown"></span></div>'

# ---- scripts
Add-Html '<main id="list">'
if ($Scripts.Count -eq 0) {
    Add-Html '<div class="empty">No Event ID 4104 script blocks were found in the supplied log(s). Check that Script Block Logging was enabled, the time filter, and that the correct log was supplied.</div>'
}
foreach ($s in $Scripts) {
    $cls = 'script'
    if ($s.Flags.Count) { $cls += ' flagged' }
    if ($s.Warning)     { $cls += ' warned' }
    if ($s.Partial)     { $cls += ' partial' }
    $flagAttr = ''
    if ($s.Flags.Count) { $flagAttr = '|' + ($s.Flags -join '|') + '|' }

    Add-Html ('<details class="{0}" data-first="{1}" data-last="{2}" data-count="{3}" data-size="{4}" data-flags="{5}" data-partial="{6}" data-warn="{7}" data-noise="{8}">' -f
        $cls, (Get-SortKey $s.FirstSeen), (Get-SortKey $s.LastSeen), $s.Count, $s.Length, (HtmlEnc $flagAttr), [int]$s.Partial, [int]$s.Warning, [int]$s.Noise)

    # summary line
    Add-Html ('<summary><span class="idx">#{0}</span><span class="ts">{1}</span>' -f $s.Index, (HtmlEnc (Format-Ts $s.FirstSeen)))
    Add-Html ('<span class="b count">{0:N0}&times; run</span>' -f $s.Count)
    if ($s.Partial) { Add-Html ('<span class="b partial">PARTIAL {0}/{1}</span>' -f $s.Present, $s.Total) }
    elseif ($s.Total -gt 1) { Add-Html ('<span class="b complete">{0} parts</span>' -f $s.Total) }
    if ($s.Warning) { Add-Html '<span class="b warn">PS WARNING</span>' }
    foreach ($f in $s.Flags) { Add-Html ('<span class="b flag">{0}</span>' -f (HtmlEnc $f)) }
    if ($s.Noise) { Add-Html '<span class="b noise">noise</span>' }
    Add-Html ('<span class="pv">{0}</span></summary>' -f (HtmlEnc (Invoke-Defang $s.Preview)))

    # metadata
    Add-Html '<div class="body"><table class="meta">'
    Add-Html ('<tr><th>SHA256</th><td><code>{0}</code></td></tr>' -f $s.Hash)
    if ($s.Partial) {
        Add-Html ('<tr><th>Status</th><td><span class="badtxt">PARTIAL</span> &mdash; {0} of {1} parts recovered; missing part(s): {2}</td></tr>' -f $s.Present, $s.Total, (HtmlEnc $s.MissingText))
    } else {
        Add-Html ('<tr><th>Status</th><td><span class="oktxt">Complete</span> ({0} of {0} part{1})</td></tr>' -f $s.Total, $(if ($s.Total -ne 1) { 's' } else { '' }))
    }
    Add-Html ('<tr><th>First seen</th><td>{0}</td></tr><tr><th>Last seen</th><td>{1}</td></tr>' -f (HtmlEnc (Format-Ts $s.FirstSeen)), (HtmlEnc (Format-Ts $s.LastSeen)))
    Add-Html ('<tr><th>Executions</th><td>{0:N0}</td></tr>' -f $s.Count)
    Add-Html ('<tr><th>Host(s)</th><td>{0}</td></tr>' -f (HtmlEnc ($s.Computers -join ', ')))
    Add-Html ('<tr><th>User(s)</th><td>{0}</td></tr>' -f (HtmlEnc ($s.Users -join ', ')))
    if ($s.Paths.Count) { $pathsHtml = (HtmlEnc ($s.Paths -join "`n")) -replace "`n", '<br>' } else { $pathsHtml = '<span style="color:var(--mut)">(none &mdash; interactive, -Command/-EncodedCommand, or dynamically created code)</span>' }
    Add-Html ('<tr><th>Script path(s)</th><td>{0}</td></tr>' -f $pathsHtml)
    Add-Html ('<tr><th>Size</th><td>{0:N0} characters &middot; {1:N0} lines</td></tr>' -f $s.Length, $s.Lines)
    if ($s.Warning) { Add-Html '<tr><th>PowerShell warning</th><td><span class="warntxt">Yes</span> &mdash; logged at Warning level by PowerShell&#39;s suspicious-content check</td></tr>' }
    if ($s.Flags.Count) { Add-Html ('<tr><th>Indicators</th><td>{0}</td></tr>' -f (HtmlEnc ($s.Flags -join ', '))) }
    if ($s.FileName) { Add-Html ('<tr><th>Text file</th><td><a href="scripts/{0}">scripts/{0}</a></td></tr>' -f (HtmlEnc $s.FileName)) }
    Add-Html '</table>'

    # execution log
    Add-Html ('<details class="exec"{0}><summary>Execution log ({1:N0})</summary><div class="tw"><table class="runs"><thead><tr><th>Time</th><th>Host</th><th>User</th><th>PID</th><th>TID</th><th>ScriptBlockId</th><th>Parts</th><th>Level</th><th>Record ID</th><th>Source</th></tr></thead><tbody>' -f $(if ($s.Count -le 5) { ' open' } else { '' }), $s.Count)
    $row = 0
    foreach ($r in $s.Runs) {
        $row++
        if ($row -gt $MaxRunRowsInHtml) {
            Add-Html ('<tr><td colspan="10">... {0:N0} more &mdash; see executions.csv</td></tr>' -f ($s.Count - $MaxRunRowsInHtml)); break
        }
        $partsCell = '{0}/{1}' -f $r.Present, $r.Total
        if ($r.Missing.Count) { $partsCell = '<span class="badtxt">' + $partsCell + '</span>' }
        $srcShort = ($r.Source -split '; ')[0]
        if ($srcShort -match '\\') { $srcShort = [System.IO.Path]::GetFileName($srcShort) }
        $lvl = 'Verbose'; if ($r.Warning) { $lvl = '<span class="warntxt">Warning</span>' }
        Add-Html ('<tr><td class="mono">{0}</td><td>{1}</td><td>{2}</td><td>{3}</td><td>{4}</td><td class="mono">{5}</td><td>{6}</td><td>{7}</td><td>{8}</td><td title="{9}">{10}</td></tr>' -f
            (HtmlEnc (Format-Ts $r.Time)), (HtmlEnc $r.Computer), (HtmlEnc $r.User), $r.ProcessId, $r.ThreadId,
            (HtmlEnc $r.ScriptBlockId), $partsCell, $lvl, $r.RecordId, (HtmlEnc $r.Source), (HtmlEnc $srcShort))
    }
    Add-Html '</tbody></table></div></details>'

    # code
    $codeHtml = HtmlEnc (Invoke-Defang $s.Text)
    $codeHtml = [regex]::Replace($codeHtml, '##### \[PARTS? [0-9\-]+ OF [0-9]+ MISSING - not present in the supplied log\(s\)\] #####', '<span class="gap">$0</span>')
    Add-Html '<pre class="code"><code>'
    Add-Html $codeHtml
    Add-Html '</code></pre></div></details>'
}
Add-Html '</main><script>'
Add-Html $js
Add-Html '</script></body></html>'

$reportPath = Join-Path $OutputDirectory 'report.html'
[System.IO.File]::WriteAllText($reportPath, $Html.ToString(), $Utf8NoBom)

# =====================================================================================
# Done
# =====================================================================================
Write-Host ''
Write-Host ('[+] {0:N0} events -> {1:N0} script block executions -> {2:N0} unique scripts ({3:N0} partial, {4:N0} PS warning, {5:N0} indicator hits)' -f $EventCount, $instCount, $Scripts.Count, $partialCount, $warnCount, $flagCount)
Write-Host "[+] Report        : $reportPath"
Write-Host "[+] Executions CSV: $(Join-Path $OutputDirectory 'executions.csv')"
if ($ExportText) {
    Write-Host "[+] Text files    : $(Join-Path $OutputDirectory 'scripts')"
    Write-Host "[+] Text index    : $(Join-Path $OutputDirectory 'scripts_index.csv')"
}
if ($EventCount -eq 0) {
    Write-Warning 'No 4104 events found. Script Block Logging may be off (only Warning-level blocks are logged by default), or the log may have rolled over.'
}
if ($OpenReport) { Invoke-Item $reportPath }
