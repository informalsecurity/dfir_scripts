<#
.SYNOPSIS
    Config-driven file collector. Run from a thumb drive. Finds files by path + EXACT
    extension and copies them out, keeping the folder structure. Writes a log and a CSV
    manifest with SHA256 hashes. Requires Windows PowerShell 5.1 (or later).

.DESCRIPTION
    - Reads Collect-Config.psd1 from the script folder (or -ConfigPath).
    - Output goes to <OutputPath>\<COMPUTERNAME>_<yyyyMMdd_HHmmss>\
      If OutputPath is blank in the config and not passed as a parameter, the folder the
      script runs from (the thumb drive) is used.
    - Extension matching is exact: "mailbox.ost" matches 'ost', "mailbox.ost.locked" does NOT.
    - Checks free space (and the FAT32 4 GB file-size limit) BEFORE copying and shows a red
      alert if the files won't fit.
    - Files locked by a running process (Outlook OST, SQL MDF/LDF) can be copied from a
      Volume Shadow Copy if UseVssForLockedFiles = $true and the script runs as admin.

    Speed:
    - Each file is read ONCE. The SHA256 is calculated from the source bytes while they are
      being written, so nothing is read back from the thumb drive.
    - Reading the next 4 MB block + hashing overlaps with writing the previous block, so the
      thumb drive (the bottleneck) is kept busy continuously.
    - Optional gzip compression (Compress = $true) writes fewer bytes to the drive.

.EXAMPLE
    .\Collect-Files.ps1
.EXAMPLE
    .\Collect-Files.ps1 -OutputPath E:\Cases -ConfigPath E:\Collect-Config.psd1
#>
[CmdletBinding()]
param(
    [string]$ConfigPath,
    [string]$OutputPath
)

$ErrorActionPreference = 'Stop'
$ScriptVersion = '2.0'
$ScriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Path }
$StartTime = Get-Date
$Stamp = $StartTime.ToString('yyyyMMdd_HHmmss')
$BufferSize = 4MB

# ----------------------------------------------------------------------------------------
# Helpers
# ----------------------------------------------------------------------------------------
$script:LogFile = $null

function Write-Log {
    param([string]$Message, [ValidateSet('INFO', 'WARN', 'ERROR', 'OK')][string]$Level = 'INFO')
    $line = '{0} [{1,-5}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    $color = @{ INFO = 'Gray'; WARN = 'Yellow'; ERROR = 'Red'; OK = 'Green' }[$Level]
    Write-Host $line -ForegroundColor $color
    if ($script:LogFile) { Add-Content -LiteralPath $script:LogFile -Value $line -Encoding UTF8 }
}

function Write-Alert {
    # Big bright-red banner + beep. Also written to the log.
    param([string[]]$Lines)
    $width = [int](($Lines | Measure-Object -Property Length -Maximum).Maximum) + 6
    $blank = ' ' * $width
    Write-Host ''
    Write-Host $blank -ForegroundColor White -BackgroundColor Red
    foreach ($l in $Lines) {
        Write-Host ('   ' + $l.PadRight($width - 3)) -ForegroundColor White -BackgroundColor Red
    }
    Write-Host $blank -ForegroundColor White -BackgroundColor Red
    Write-Host ''
    try { [Console]::Beep(1000, 250); [Console]::Beep(1000, 250); [Console]::Beep(1000, 250) } catch {}
    if ($script:LogFile) {
        foreach ($l in $Lines) {
            Add-Content -LiteralPath $script:LogFile -Value ('{0} [ALERT] {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $l) -Encoding UTF8
        }
    }
}

function Format-Size([double]$Bytes) {
    if ($Bytes -ge 1TB) { return '{0:N2} TB' -f ($Bytes / 1TB) }
    if ($Bytes -ge 1GB) { return '{0:N2} GB' -f ($Bytes / 1GB) }
    if ($Bytes -ge 1MB) { return '{0:N1} MB' -f ($Bytes / 1MB) }
    return '{0:N0} KB' -f ($Bytes / 1KB)
}

function Get-FreeBytes {
    if (-not $script:DriveRoot) { return [int64]::MaxValue }
    return [int64](New-Object System.IO.DriveInfo ($script:DriveRoot)).AvailableFreeSpace
}

function Get-InnermostException($ex) {
    while ($ex.InnerException) { $ex = $ex.InnerException }
    return $ex
}

function Test-DiskFull($ex) {
    # 0x80070070 ERROR_DISK_FULL, 0x80070027 ERROR_HANDLE_DISK_FULL, 0x800700DF ERROR_FILE_TOO_LARGE (FAT32)
    $codes = @(-2147024784, -2147024857, -2147024673)
    while ($ex) {
        if ($codes -contains $ex.HResult) { return $true }
        $ex = $ex.InnerException
    }
    return $false
}

# --- Progress (throttled: Write-Progress is slow in 5.1 if called too often) ------------
$script:ProgSw       = New-Object System.Diagnostics.Stopwatch
$script:CopySw       = New-Object System.Diagnostics.Stopwatch
$script:CopiedBytes  = [int64]0
$script:TotalBytes   = [int64]0
$script:ProgLabel    = ''

function Update-CopyProgress([int64]$FileBytesDone) {
    if ($script:ProgSw.ElapsedMilliseconds -lt 500) { return }
    $script:ProgSw.Restart()
    $done = $script:CopiedBytes + $FileBytesDone
    $secs = [math]::Max($script:CopySw.Elapsed.TotalSeconds, 0.001)
    $rate = $done / $secs
    $pct  = if ($script:TotalBytes -gt 0) { [math]::Min(100, [int](100 * $done / $script:TotalBytes)) } else { 0 }
    $eta  = if ($rate -gt 0) { [int](($script:TotalBytes - $done) / $rate) } else { -1 }
    Write-Progress -Activity ('Collecting  {0} of {1}  @ {2}/s' -f (Format-Size $done), (Format-Size $script:TotalBytes), (Format-Size $rate)) `
                   -Status $script:ProgLabel -PercentComplete $pct -SecondsRemaining $eta
}

# --- Fast copy: single read, overlapped write, inline SHA256, optional gzip -------------
function Copy-FileFast {
    param(
        [string]$Source,
        [string]$Dest,
        [bool]$Hash,
        [bool]$Compress
    )
    $bufA = New-Object byte[] $BufferSize
    $bufB = New-Object byte[] $BufferSize
    $sha = $null; $in = $null; $fs = $null; $out = $null; $task = $null
    $hashHex = ''
    if ($Hash) {
        # SHA256Cng is several times faster than the default SHA256Managed on .NET Framework
        try { $sha = New-Object System.Security.Cryptography.SHA256Cng } catch { $sha = [System.Security.Cryptography.SHA256]::Create() }
    }
    try {
        $in = New-Object System.IO.FileStream($Source, [IO.FileMode]::Open, [IO.FileAccess]::Read,
                                              [IO.FileShare]'ReadWrite, Delete', 4096, [IO.FileOptions]::SequentialScan)
        $fs = New-Object System.IO.FileStream($Dest, [IO.FileMode]::Create, [IO.FileAccess]::Write,
                                              [IO.FileShare]::None, 4096, [IO.FileOptions]::None)
        if ($Compress) {
            $out = New-Object System.IO.Compression.GZipStream($fs, [System.IO.Compression.CompressionLevel]::Fastest, $true)
        } else {
            $out = $fs
        }

        $cur = $bufA; $next = $bufB
        $done = [int64]0
        $n = $in.Read($cur, 0, $BufferSize)
        while ($n -gt 0) {
            $task = $out.WriteAsync($cur, 0, $n)                          # write block N (background)
            if ($sha) { [void]$sha.TransformBlock($cur, 0, $n, $null, 0) } # hash block N
            $m = $in.Read($next, 0, $BufferSize)                          # read block N+1
            $task.Wait(); $task = $null
            $done += $n
            Update-CopyProgress $done
            $tmp = $cur; $cur = $next; $next = $tmp; $n = $m
        }

        if ($sha) {
            [void]$sha.TransformFinalBlock((New-Object byte[] 0), 0, 0)
            $hashHex = ([BitConverter]::ToString($sha.Hash)) -replace '-', ''
        }
        if ($Compress) { $out.Dispose(); $out = $null }   # writes the gzip footer
        $fs.Flush($true)                                    # make sure it's really on the drive
        $stored = $fs.Length
    }
    finally {
        if ($task) { try { $task.Wait() } catch {} }
        if ($out -and -not [object]::ReferenceEquals($out, $fs)) { try { $out.Dispose() } catch {} }
        if ($fs)  { $fs.Dispose() }
        if ($in)  { $in.Dispose() }
        if ($sha) { $sha.Dispose() }
    }

    # Keep original timestamps on the copy
    try {
        $srcInfo = New-Object System.IO.FileInfo $Source
        [IO.File]::SetCreationTimeUtc($Dest, $srcInfo.CreationTimeUtc)
        [IO.File]::SetLastWriteTimeUtc($Dest, $srcInfo.LastWriteTimeUtc)
    } catch {}

    return [pscustomobject]@{ Hash = $hashHex; StoredBytes = [int64]$stored }
}

# --- Volume Shadow Copy support for locked files ---------------------------------------
$script:Shadows = @{}

function Get-ShadowRoot([string]$Volume) {
    if ($script:Shadows.ContainsKey($Volume)) { return $script:Shadows[$Volume].Link }

    Write-Log "Creating Volume Shadow Copy of $Volume for locked files..."
    $r = Invoke-CimMethod -ClassName Win32_ShadowCopy -MethodName Create `
         -Arguments @{ Volume = $Volume; Context = 'ClientAccessible' }
    if ($r.ReturnValue -ne 0) { throw "Shadow copy creation failed (WMI return code $($r.ReturnValue))" }

    $sc = Get-CimInstance -ClassName Win32_ShadowCopy -Filter "ID='$($r.ShadowID)'"
    $link = Join-Path $env:SystemDrive ('_collect_vss_{0}_{1}' -f $Volume.Substring(0, 1), $Stamp)
    & cmd.exe /c mklink /d $link ($sc.DeviceObject + '\') | Out-Null
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $link)) {
        Get-CimInstance -ClassName Win32_ShadowCopy -Filter "ID='$($r.ShadowID)'" | Remove-CimInstance
        throw "Could not link to shadow copy $($sc.DeviceObject)"
    }
    $script:Shadows[$Volume] = @{ Id = $r.ShadowID; Link = $link }
    Write-Log "Shadow copy ready: $link" OK
    return $link
}

function Remove-Shadows {
    foreach ($vol in @($script:Shadows.Keys)) {
        $s = $script:Shadows[$vol]
        try { & cmd.exe /c rmdir $s.Link | Out-Null } catch {}
        try { Get-CimInstance -ClassName Win32_ShadowCopy -Filter "ID='$($s.Id)'" | Remove-CimInstance } catch {}
        Write-Log "Removed shadow copy for $vol"
    }
    $script:Shadows = @{}
}

# ----------------------------------------------------------------------------------------
# Load config
# ----------------------------------------------------------------------------------------
if (-not $ConfigPath) { $ConfigPath = Join-Path $ScriptDir 'Collect-Config.psd1' }
if (-not (Test-Path -LiteralPath $ConfigPath)) {
    Write-Alert @('CONFIG FILE NOT FOUND', $ConfigPath)
    exit 1
}
$ConfigPath = (Resolve-Path -LiteralPath $ConfigPath).ProviderPath

try {
    $Config = Import-PowerShellDataFile -LiteralPath $ConfigPath
} catch {
    Write-Alert @('CONFIG FILE COULD NOT BE READ', $ConfigPath, $_.Exception.Message)
    exit 1
}

if (-not $Config.Targets -or @($Config.Targets).Count -eq 0) {
    Write-Alert @('CONFIG HAS NO TARGETS', 'Add at least one entry under Targets = @( ... )')
    exit 1
}

$UseVss      = [bool]$Config.UseVssForLockedFiles
$ComputeHash = if ($null -ne $Config.ComputeHash) { [bool]$Config.ComputeHash } else { $true }
$Compress    = [bool]$Config.Compress
$SpareBytes  = 50MB   # headroom kept free on the output drive for log/manifest

# ----------------------------------------------------------------------------------------
# Output folder
# ----------------------------------------------------------------------------------------
if (-not $OutputPath) { $OutputPath = $Config.OutputPath }
if ([string]::IsNullOrWhiteSpace($OutputPath)) { $OutputPath = $ScriptDir }
$OutputPath = [Environment]::ExpandEnvironmentVariables($OutputPath)

try {
    if (-not (Test-Path -LiteralPath $OutputPath)) { New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null }
    $OutputPath = (Resolve-Path -LiteralPath $OutputPath).ProviderPath
    $CaseDir  = Join-Path $OutputPath ('{0}_{1}' -f $env:COMPUTERNAME, $Stamp)
    $FilesDir = Join-Path $CaseDir 'Files'
    New-Item -ItemType Directory -Path $FilesDir -Force | Out-Null
} catch {
    Write-Alert @('CANNOT CREATE OUTPUT FOLDER', $OutputPath, $_.Exception.Message)
    exit 1
}

$script:LogFile = Join-Path $CaseDir 'collection.log'
$ManifestFile   = Join-Path $CaseDir 'manifest.csv'

# Output drive info (free space + file system)
$Drive = $null
$script:DriveRoot = $null
try {
    $Drive = New-Object System.IO.DriveInfo ([System.IO.Path]::GetPathRoot($CaseDir))
    $null = $Drive.AvailableFreeSpace
    $script:DriveRoot = $Drive.Name
} catch { $Drive = $null }

$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator)

# ----------------------------------------------------------------------------------------
# Header
# ----------------------------------------------------------------------------------------
Write-Host ''
Write-Host '=== File Collector ===' -ForegroundColor Cyan
Write-Log "Collector v$ScriptVersion  (PowerShell $($PSVersionTable.PSVersion))"
Write-Log "Computer : $env:COMPUTERNAME   User: $env:USERDOMAIN\$env:USERNAME   Admin: $IsAdmin"
try { Write-Log ("OS       : " + (Get-CimInstance Win32_OperatingSystem).Caption) } catch {}
Write-Log "Config   : $ConfigPath"
Write-Log "Output   : $CaseDir"
Write-Log "Options  : Hash=$ComputeHash  Compress=$Compress  VSS=$UseVss"
if ($Drive) {
    Write-Log ("Out drive: {0} {1}  free {2} of {3}" -f $Drive.Name, $Drive.DriveFormat,
               (Format-Size $Drive.AvailableFreeSpace), (Format-Size $Drive.TotalSize))
} else {
    Write-Log 'Out drive: could not read drive info (network path?) - free space check skipped' WARN
}
if (-not $IsAdmin) {
    Write-Log 'Not running as administrator: other users'' profiles may be unreadable and VSS is unavailable.' WARN
}

# ----------------------------------------------------------------------------------------
# Scan
# ----------------------------------------------------------------------------------------
$Found = New-Object System.Collections.Generic.List[object]
$Seen  = @{}

foreach ($t in $Config.Targets) {
    $name    = if ($t.Name) { $t.Name } else { $t.Path }
    $exts    = @($t.Extensions | ForEach-Object { '.' + ([string]$_).Trim().TrimStart('.').ToLowerInvariant() })
    $recurse = if ($null -ne $t.Recurse) { [bool]$t.Recurse } else { $true }

    Write-Log "Scanning [$name] $($t.Path)  (extensions: $($exts -join ', '); recurse: $recurse)"

    $roots = @(Get-Item -Path $t.Path -Force -ErrorAction SilentlyContinue | Where-Object { $_.PSIsContainer })
    if ($roots.Count -eq 0) { Write-Log "  Not found or no access: $($t.Path)" WARN; continue }

    $countBefore = $Found.Count
    $bytesBefore = [int64]0
    foreach ($x in $Found) { $bytesBefore += $x.Size }

    foreach ($root in $roots) {
        $scanErrors = $null
        $files = Get-ChildItem -LiteralPath $root.FullName -File -Force -Recurse:$recurse `
                 -ErrorAction SilentlyContinue -ErrorVariable scanErrors
        foreach ($e in $scanErrors) { Write-Log "  Access issue: $($e.TargetObject)" WARN }

        foreach ($f in $files) {
            # EXACT extension match. FileInfo.Extension is only the LAST extension, so
            # "x.ost.ransomext" -> ".ransomext" and is excluded.
            if ($exts -notcontains $f.Extension.ToLowerInvariant()) { continue }
            if ($f.FullName.StartsWith($CaseDir, [StringComparison]::OrdinalIgnoreCase)) { continue }
            if ($Seen.ContainsKey($f.FullName)) { continue }
            $Seen[$f.FullName] = $true

            $rel  = $f.FullName -replace '^([A-Za-z]):\\', '$1\' -replace '^\\\\', 'UNC\'
            $dest = Join-Path $FilesDir $rel
            if ($Compress) { $dest += '.gz' }
            $Found.Add([pscustomobject]@{
                Target = $name
                File   = $f
                Size   = [int64]$f.Length
                Dest   = $dest
                Status = 'PENDING'
            })
        }
    }
    $bytesAfter = [int64]0
    foreach ($x in $Found) { $bytesAfter += $x.Size }
    Write-Log ("  Found {0} file(s), {1}" -f ($Found.Count - $countBefore), (Format-Size ($bytesAfter - $bytesBefore)))
}

if ($Found.Count -eq 0) {
    Write-Log 'No matching files found. Nothing to copy.' WARN
    exit 0
}

$TotalAll = [int64]0
foreach ($x in $Found) { $TotalAll += $x.Size }
Write-Log ("TOTAL: {0} file(s), {1}" -f $Found.Count, (Format-Size $TotalAll))

# ----------------------------------------------------------------------------------------
# Pre-flight: FAT32 limit + free space
# ----------------------------------------------------------------------------------------
if ($Drive -and $Drive.DriveFormat -match '^FAT') {
    $tooBig = @($Found | Where-Object { $_.Size -gt 4294967295 })
    if ($tooBig.Count -gt 0) {
        $lines = @("OUTPUT DRIVE IS $($Drive.DriveFormat) - FILES OVER 4 GB CANNOT BE STORED", '')
        $lines += $tooBig | ForEach-Object { '{0}  ({1})' -f $_.File.FullName, (Format-Size $_.Size) }
        $lines += ''
        $lines += 'Reformat the thumb drive as exFAT or NTFS to collect these.'
        if ($Compress) {
            $lines += 'Compression is on: these will be TRIED and skipped if still over 4 GB.'
        } else {
            $lines += 'These files will be SKIPPED.'
            foreach ($x in $tooBig) { $x.Status = 'SKIPPED-FAT32-4GB-LIMIT' }
        }
        Write-Alert $lines
    }
}

if ($Drive) {
    $needed = [int64]0
    foreach ($x in $Found) { if ($x.Status -eq 'PENDING') { $needed += $x.Size } }
    $free = (Get-FreeBytes) - $SpareBytes
    if ($needed -gt $free) {
        $lines = @(
            '!!!  NOT ENOUGH SPACE ON OUTPUT DRIVE  !!!',
            '',
            ('Needed    : {0}' -f (Format-Size $needed)),
            ('Available : {0}' -f (Format-Size ([math]::Max($free, 0)))),
            ('Short by  : {0}' -f (Format-Size ($needed - $free))),
            '',
            "Output    : $CaseDir"
        )
        if ($Compress) { $lines += @('', 'Compression is on: "Needed" is the uncompressed size, it may still fit.') }
        Write-Alert $lines
        Write-Host 'Files are copied in config order (first target = highest priority).' -ForegroundColor Yellow
        $answer = Read-Host '[C]ontinue and copy what fits, or [A]bort? (default: A)'
        if ($answer -notmatch '^[Cc]') {
            Write-Log 'Aborted by user: insufficient space.' ERROR
            exit 2
        }
        Write-Log 'User chose to continue and copy what fits.' WARN
    } else {
        Write-Log ("Space check OK: need {0}, have {1}" -f (Format-Size $needed), (Format-Size $free)) OK
    }
}

# ----------------------------------------------------------------------------------------
# Copy
# ----------------------------------------------------------------------------------------
$Manifest     = New-Object System.Collections.Generic.List[object]
$StoredTotal  = [int64]0
$spaceAlerted = $false
$i            = 0

foreach ($x in $Found) { if ($x.Status -eq 'PENDING') { $script:TotalBytes += $x.Size } }
$script:CopySw.Start()
$script:ProgSw.Start()

try {
    foreach ($item in $Found) {
        $i++
        $src = $item.File.FullName
        $script:ProgLabel = '{0}/{1}  {2}  ({3})' -f $i, $Found.Count, $item.File.Name, (Format-Size $item.Size)
        $hash = ''; $stored = [int64]0

        # Live free-space check (skipped when compressing: real size isn't known in advance)
        if ($item.Status -eq 'PENDING' -and $Drive -and -not $Compress) {
            if ($item.Size + $SpareBytes -gt (Get-FreeBytes)) { $item.Status = 'SKIPPED-NO-SPACE' }
        }

        if ($item.Status -eq 'PENDING') {
            $destDir = Split-Path -Parent $item.Dest
            if (-not (Test-Path -LiteralPath $destDir)) { New-Item -ItemType Directory -Path $destDir -Force | Out-Null }

            $result = $null
            try {
                $result = Copy-FileFast -Source $src -Dest $item.Dest -Hash $ComputeHash -Compress $Compress
                $item.Status = 'COPIED'
            } catch {
                $err = $_.Exception
                if (Test-Path -LiteralPath $item.Dest) { Remove-Item -LiteralPath $item.Dest -Force -ErrorAction SilentlyContinue }

                if (Test-DiskFull $err) {
                    $item.Status = 'SKIPPED-NO-SPACE'
                } elseif ($UseVss -and $IsAdmin -and $src -match '^[A-Za-z]:\\') {
                    try {
                        $shadowRoot = Get-ShadowRoot $src.Substring(0, 3)
                        $shadowSrc  = Join-Path $shadowRoot $src.Substring(3)
                        $result = Copy-FileFast -Source $shadowSrc -Dest $item.Dest -Hash $ComputeHash -Compress $Compress
                        $item.Status = 'COPIED-VSS'
                    } catch {
                        $err2 = $_.Exception
                        if (Test-Path -LiteralPath $item.Dest) { Remove-Item -LiteralPath $item.Dest -Force -ErrorAction SilentlyContinue }
                        if (Test-DiskFull $err2) {
                            $item.Status = 'SKIPPED-NO-SPACE'
                        } else {
                            $item.Status = "FAILED: $((Get-InnermostException $err).Message) | VSS: $((Get-InnermostException $err2).Message)"
                        }
                    }
                } else {
                    $item.Status = "FAILED: $((Get-InnermostException $err).Message)"
                }
            }
            if ($result) { $hash = $result.Hash; $stored = $result.StoredBytes }
        }

        if ($item.Status -eq 'SKIPPED-NO-SPACE' -and -not $spaceAlerted) {
            Write-Alert @('OUTPUT DRIVE IS FULL', 'Files that do not fit will be skipped.', 'See manifest.csv for the list.')
            $spaceAlerted = $true
        }

        if ($item.Status -like 'COPIED*') {
            $script:CopiedBytes += $item.Size
            $StoredTotal += $stored
            $msg = '{0,-10} {1}  ({2})' -f $item.Status, $src, (Format-Size $item.Size)
            if ($Compress) { $msg += ' -> {0}' -f (Format-Size $stored) }
            Write-Log $msg OK
        } else {
            if ($item.Status -eq 'PENDING') { $item.Status = 'FAILED: unknown' }
            Write-Log ("{0}  {1}" -f $item.Status, $src) ERROR
        }

        $Manifest.Add([pscustomobject]@{
            Target           = $item.Target
            Status           = $item.Status
            SourcePath       = $src
            CollectedPath    = if ($item.Status -like 'COPIED*') { $item.Dest.Substring($CaseDir.Length + 1) } else { '' }
            SizeBytes        = $item.Size
            StoredBytes      = $stored
            LastWriteTimeUtc = $item.File.LastWriteTimeUtc.ToString('yyyy-MM-dd HH:mm:ss')
            CreationTimeUtc  = $item.File.CreationTimeUtc.ToString('yyyy-MM-dd HH:mm:ss')
            SHA256_Original  = $hash
        })
    }
}
finally {
    $script:CopySw.Stop()
    Write-Progress -Activity 'Collecting' -Completed
    Remove-Shadows
    if ($Manifest.Count -gt 0) { $Manifest | Export-Csv -LiteralPath $ManifestFile -NoTypeInformation -Encoding UTF8 }
}

# ----------------------------------------------------------------------------------------
# Summary
# ----------------------------------------------------------------------------------------
$ok      = @($Manifest | Where-Object { $_.Status -like 'COPIED*' })
$bad     = @($Manifest | Where-Object { $_.Status -notlike 'COPIED*' })
$elapsed = (Get-Date) - $StartTime
$rate    = $script:CopiedBytes / [math]::Max($script:CopySw.Elapsed.TotalSeconds, 0.001)

Write-Host ''
Write-Log ('Done in {0:hh\:mm\:ss}. Copied {1} of {2} file(s), {3} at {4}/s average.' -f `
           $elapsed, $ok.Count, $Manifest.Count, (Format-Size $script:CopiedBytes), (Format-Size $rate))
if ($Compress) { Write-Log ('Stored on drive: {0} (compressed .gz - open with 7-Zip)' -f (Format-Size $StoredTotal)) }
Write-Log "Log      : $script:LogFile"
Write-Log "Manifest : $ManifestFile"

if ($bad.Count -gt 0) {
    $lines = @("$($bad.Count) FILE(S) WERE NOT COLLECTED", '')
    $lines += $bad | Select-Object -First 15 | ForEach-Object { '{0}  ->  {1}' -f $_.SourcePath, ($_.Status -replace '\|.*$', '') }
    if ($bad.Count -gt 15) { $lines += "... and $($bad.Count - 15) more (see manifest.csv)" }
    Write-Alert $lines
    exit 3
} else {
    Write-Host ''
    Write-Host '  ALL FILES COLLECTED SUCCESSFULLY - eject the drive before unplugging  ' -ForegroundColor Black -BackgroundColor Green
    Write-Host ''
    exit 0
}
