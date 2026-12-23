<#
.SYNOPSIS
  Entropy triage for Veeam VBK / VIB files hit by ransomware. Read-only: never writes to the backup file.

.DESCRIPTION
  1. Checks whether the file size is a multiple of 4 KiB and decodes any appended CryptoAPI key blob
     (01 02 00 00 10 66 00 00 00 A4 00 00 = AES-256 key wrapped with RSA).
  2. Scans the whole file in blocks (default 1 MB), computes Shannon entropy and % zero bytes per block,
     and groups consecutive blocks into runs: HIGH (random-looking), mid (normal Veeam data), zero.
  3. Lists every HIGH run with size and alignment - in your environment, healthy backups never
     go above 7.9, so HIGH runs are the suspected encrypted regions.

  The byte counting runs in compiled C# (Add-Type), so speed is limited by the disk, not PowerShell.

.EXAMPLE
  .\vib_triage.ps1 -Path 'D:\Backups\Job\server.vbk'

.EXAMPLE
  # Per-block CSV for Excel / graphing
  .\vib_triage.ps1 -Path 'D:\Backups\Job\server.vbk' -CsvOut 'D:\triage\server_blocks.csv'

.EXAMPLE
  # Zoom: every 64 KB block in a range, with its first 16 bytes
  .\vib_triage.ps1 -Path 'D:\Backups\Job\server.vbk' -ZoomStart 0x1BF00000 -ZoomEnd 0x1C100000 -BlockMB 0.0625

.NOTES
  If script execution is blocked:  powershell -ExecutionPolicy Bypass -File .\vib_triage.ps1 -Path ...
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Path,
    [double]$BlockMB = 1,
    [double]$HighThreshold = 7.9,
    [string]$ZoomStart,
    [string]$ZoomEnd,
    [string]$CsvOut,
    [switch]$ShowAllRuns
)

$ErrorActionPreference = 'Stop'

if (-not ('VtScan' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.IO;
using System.Collections.Generic;

public class VtBlock {
    public long Offset;
    public int Length;
    public double Entropy;
    public double ZeroPct;
    public string Head;
}

public class VtRun {
    public string Class;
    public long Start;
    public long End;
    public int Blocks;
    public double MinH;
    public double MaxH;
}

public static class VtScan {
    public static VtBlock[] Scan(string path, long start, long end, int blockSize, bool wantHead) {
        List<VtBlock> list = new List<VtBlock>();
        using (FileStream fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite,
                                              1 << 20, FileOptions.SequentialScan)) {
            if (end > fs.Length) end = fs.Length;
            fs.Seek(start, SeekOrigin.Begin);
            byte[] buf = new byte[blockSize];
            long[] counts = new long[256];
            long off = start;
            while (off < end) {
                int want = (int)Math.Min((long)blockSize, end - off);
                int got = 0;
                while (got < want) {
                    int r = fs.Read(buf, got, want - got);
                    if (r <= 0) break;
                    got += r;
                }
                if (got == 0) break;
                Array.Clear(counts, 0, 256);
                for (int i = 0; i < got; i++) counts[buf[i]]++;
                double h = 0.0;
                for (int b = 0; b < 256; b++) {
                    if (counts[b] > 0) {
                        double p = (double)counts[b] / got;
                        h -= p * Math.Log(p, 2.0);
                    }
                }
                VtBlock s = new VtBlock();
                s.Offset = off;
                s.Length = got;
                s.Entropy = Math.Abs(h);
                s.ZeroPct = 100.0 * counts[0] / got;
                if (wantHead) s.Head = BitConverter.ToString(buf, 0, Math.Min(16, got)).Replace("-", " ");
                list.Add(s);
                off += got;
                if (got < want) break;
            }
        }
        return list.ToArray();
    }

    public static VtRun[] BuildRuns(VtBlock[] blocks, double hi) {
        List<VtRun> runs = new List<VtRun>();
        VtRun cur = null;
        foreach (VtBlock b in blocks) {
            string c = b.Entropy > hi ? "HIGH" : (b.ZeroPct > 99.0 ? "zero" : "mid");
            if (cur != null && cur.Class == c) {
                cur.End = b.Offset + b.Length;
                cur.Blocks++;
                if (b.Entropy < cur.MinH) cur.MinH = b.Entropy;
                if (b.Entropy > cur.MaxH) cur.MaxH = b.Entropy;
            } else {
                cur = new VtRun();
                cur.Class = c; cur.Start = b.Offset; cur.End = b.Offset + b.Length;
                cur.Blocks = 1; cur.MinH = b.Entropy; cur.MaxH = b.Entropy;
                runs.Add(cur);
            }
        }
        return runs.ToArray();
    }
}
'@
}

function ConvertFrom-Hex([string]$s) {
    $t = $s.Trim()
    if ($t.StartsWith('0x') -or $t.StartsWith('0X')) { $t = $t.Substring(2) }
    return [Convert]::ToInt64($t, 16)
}

$file = Get-Item -LiteralPath $Path
$Path = $file.FullName
$size = [long]$file.Length
$bs = [int][math]::Round($BlockMB * 1MB)
if ($bs -lt 4096) { throw "BlockMB too small (minimum 4 KB = 0.00390625)." }

Write-Host ""
Write-Host ("File      : {0}" -f $Path)
Write-Host ("Size      : {0:N0} bytes (0x{0:X}) = {1:N2} GB" -f $size, ($size / 1GB))

# ---------------- Zoom mode ----------------
if ($ZoomStart -or $ZoomEnd) {
    if (-not ($ZoomStart -and $ZoomEnd)) { throw "Give both -ZoomStart and -ZoomEnd (hex)." }
    $zs = ConvertFrom-Hex $ZoomStart
    $ze = ConvertFrom-Hex $ZoomEnd
    $blocks = [VtScan]::Scan($Path, $zs, $ze, $bs, $true)
    $blocks | ForEach-Object {
        '0x{0:X12}  {1,6:N3}  {2,6:N1}%  {3}' -f $_.Offset, $_.Entropy, $_.ZeroPct, $_.Head
    }
    return
}

# ---------------- Footer / alignment check ----------------
$tail = [int]($size % 4096)
if ($tail -eq 0) {
    Write-Host "Alignment : multiple of 4096 - no appended footer" -ForegroundColor Green
} else {
    Write-Host ("Alignment : NOT a multiple of 4096 - {0} extra bytes at 0x{1:X}" -f $tail, ($size - $tail)) -ForegroundColor Yellow
    $fs = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
    try {
        [void]$fs.Seek($size - $tail, [IO.SeekOrigin]::Begin)
        $fb = New-Object byte[] $tail
        [void]$fs.Read($fb, 0, $tail)
    } finally { $fs.Close() }
    $algNames = @{ '6610' = 'CALG_AES_256'; '660E' = 'CALG_AES_128'; '660F' = 'CALG_AES_192'; '6801' = 'CALG_RC4'; 'A400' = 'CALG_RSA_KEYX' }
    if ($tail -ge 12 -and $fb[0] -eq 1 -and $fb[1] -eq 2) {
        $alg = '{0:X}' -f [BitConverter]::ToUInt32($fb, 4)
        $kx  = '{0:X}' -f [BitConverter]::ToUInt32($fb, 8)
        $an = if ($algNames.ContainsKey($alg)) { $algNames[$alg] } else { '0x' + $alg }
        $kn = if ($algNames.ContainsKey($kx))  { $algNames[$kx] }  else { '0x' + $kx }
        Write-Host ("Footer    : CryptoAPI SIMPLEBLOB - {0} key wrapped with {1} ({2} bytes after header)" -f $an, $kn, ($tail - 12)) -ForegroundColor Red
    }
    Write-Host "Footer hex:"
    for ($i = 0; $i -lt $tail; $i += 16) {
        $n = [math]::Min(16, $tail - $i)
        Write-Host ('  0x{0:X12}  {1}' -f ($size - $tail + $i), ([BitConverter]::ToString($fb, $i, $n).Replace('-', ' ')))
    }
}

# ---------------- Full entropy scan ----------------
$chunk = [long]$bs * [long][math]::Max(1, [math]::Floor(1GB / $bs))
$all = New-Object 'System.Collections.Generic.List[VtBlock]'
$sw = [Diagnostics.Stopwatch]::StartNew()
for ($off = [long]0; $off -lt $size; $off += $chunk) {
    $done = $off / 1GB
    $rate = if ($sw.Elapsed.TotalSeconds -gt 1) { $done / $sw.Elapsed.TotalSeconds } else { 0 }
    $eta  = if ($rate -gt 0) { [int](($size / 1GB - $done) / $rate) } else { -1 }
    Write-Progress -Activity ("Scanning {0}" -f $file.Name) `
        -Status ("{0:N1} / {1:N1} GB  ({2:N2} GB/s)" -f $done, ($size / 1GB), $rate) `
        -PercentComplete ([int](100 * $off / $size)) -SecondsRemaining $eta
    $end = [math]::Min($size, $off + $chunk)
    $all.AddRange([VtScan]::Scan($Path, $off, $end, $bs, $false))
}
Write-Progress -Activity "Scanning" -Completed
$sw.Stop()
Write-Host ("Scanned   : {0:N0} blocks of {1:N0} bytes in {2:N1} s" -f $all.Count, $bs, $sw.Elapsed.TotalSeconds)

$blocksArr = $all.ToArray()
$runs = [VtScan]::BuildRuns($blocksArr, $HighThreshold)

$fmt = {
    $_ | Select-Object `
        @{ n = 'Start';  e = { '0x{0:X12}' -f $_.Start } },
        @{ n = 'End';    e = { '0x{0:X12}' -f $_.End } },
        @{ n = 'SizeMB'; e = { [math]::Round(($_.End - $_.Start) / 1MB, 2) } },
        @{ n = 'Class';  e = { $_.Class } },
        @{ n = 'MinH';   e = { [math]::Round($_.MinH, 3) } },
        @{ n = 'MaxH';   e = { [math]::Round($_.MaxH, 3) } },
        @{ n = 'Start%32MB'; e = { if ($_.Start % 32MB -eq 0) { 'aligned' } else { '' } } }
}

if ($ShowAllRuns -or $runs.Count -le 200) {
    Write-Host ""
    Write-Host "All runs (consecutive blocks of the same class):" -ForegroundColor Cyan
    $runs | ForEach-Object $fmt | Format-Table -AutoSize | Out-String -Width 200 | Write-Host
} else {
    Write-Host ("`n{0} runs - too many to list; use -ShowAllRuns or -CsvOut." -f $runs.Count)
}

$high = @($runs | Where-Object { $_.Class -eq 'HIGH' })
$highBytes = [long]0
foreach ($r in $high) { $highBytes += ($r.End - $r.Start) }
$pct = if ($size -gt 0) { 100.0 * $highBytes / $size } else { 0 }

Write-Host ("HIGH-entropy runs (> {0}):" -f $HighThreshold) -ForegroundColor Cyan
if ($high.Count -eq 0) {
    Write-Host "  None. No random-looking regions at this block size." -ForegroundColor Green
} else {
    $high | ForEach-Object $fmt | Format-Table -AutoSize | Out-String -Width 200 | Write-Host
    Write-Host ("  {0} run(s), {1:N1} MB total = {2:N2}% of the file" -f $high.Count, ($highBytes / 1MB), $pct) -ForegroundColor Yellow
    if ($pct -gt 80) {
        Write-Host "  NOTE: almost the whole file is random-looking. Either it is fully encrypted, or the job uses" -ForegroundColor Yellow
        Write-Host "  Veeam encryption / high compression, where entropy alone cannot tell good from bad." -ForegroundColor Yellow
        Write-Host "  Scan a known-good file from the same job to compare." -ForegroundColor Yellow
    }
}

if ($CsvOut) {
    $blocksArr | Select-Object `
        @{ n = 'OffsetHex'; e = { '0x{0:X12}' -f $_.Offset } },
        Offset, Length,
        @{ n = 'Entropy'; e = { [math]::Round($_.Entropy, 4) } },
        @{ n = 'ZeroPct'; e = { [math]::Round($_.ZeroPct, 2) } } |
        Export-Csv -LiteralPath $CsvOut -NoTypeInformation
    Write-Host ("Per-block CSV written to {0}" -f $CsvOut)
}
