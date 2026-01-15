# Parse threat actor directory listing
param(
    [Parameter(Mandatory=$true)]
    [string]$FilePath
)

$lines = Get-Content $FilePath
$files = @()
$folders = @()
$level1 = @{}
$level2 = @{}
$level3 = @{}

# Sensitive keywords to flag
$sensitiveKeywords = @('password','passwd','pwd','credential','secret','confidential','private','ssn','tax','bank','account','login','auth','token','key','pii','personal')

# Worrisome extensions
$riskyExtensions = @('.msg','.pst','.cer','.pfx','.p12','.key','.pem','.crt','.kdb','.kdbx','.wallet','.dat','.sql','.mdf','.bak')

$sensitiveFiles = @()
$riskyFiles = @()

foreach ($line in $lines) {
    $line = $line.Trim()
    if ([string]::IsNullOrWhiteSpace($line)) { continue }
    
    # Determine if file or folder (simple heuristic: has extension = file)
    if ($line -match '\.[a-zA-Z0-9]{1,10}$') {
        $files += $line
        
        # Check for sensitive filenames
        $fileName = Split-Path $line -Leaf
        foreach ($keyword in $sensitiveKeywords) {
            if ($fileName -match $keyword) {
                $sensitiveFiles += $line
                break
            }
        }
        
        # Check for risky extensions
        $ext = [System.IO.Path]::GetExtension($line).ToLower()
        if ($riskyExtensions -contains $ext) {
            $riskyFiles += $line
        }
    } else {
        $folders += $line
    }
    
    # Count by folder levels
    $parts = $line -split '[/\\]'
    if ($parts.Count -ge 1 -and $parts[0]) { $level1[$parts[0]]++ }
    if ($parts.Count -ge 2 -and $parts[1]) { $level2[$parts[0..1] -join '\']++ }
    if ($parts.Count -ge 3 -and $parts[2]) { $level3[$parts[0..2] -join '\']++ }
}

# Output results
Write-Host "`n=== DIRECTORY LISTING ANALYSIS ===" -ForegroundColor Cyan
Write-Host "`nTotal Files: $($files.Count)" -ForegroundColor Yellow
Write-Host "Total Folders: $($folders.Count)" -ForegroundColor Yellow

Write-Host "`n--- Top 10 Level 1 Folders ---" -ForegroundColor Green
$level1.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 10 | ForEach-Object { 
    Write-Host "$($_.Key): $($_.Value)"
}

Write-Host "`n--- Top 10 Level 2 Folders ---" -ForegroundColor Green
$level2.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 10 | ForEach-Object { 
    Write-Host "$($_.Key): $($_.Value)"
}

Write-Host "`n--- Top 10 Level 3 Folders ---" -ForegroundColor Green
$level3.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 10 | ForEach-Object { 
    Write-Host "$($_.Key): $($_.Value)"
}

Write-Host "`n--- Potentially Sensitive Files ($($sensitiveFiles.Count)) ---" -ForegroundColor Red
$sensitiveFiles | Select-Object -First 20 | ForEach-Object { Write-Host $_ }
if ($sensitiveFiles.Count -gt 20) { Write-Host "... and $($sensitiveFiles.Count - 20) more" }

Write-Host "`n--- Worrisome File Extensions ($($riskyFiles.Count)) ---" -ForegroundColor Red
$riskyFiles | Select-Object -First 20 | ForEach-Object { Write-Host $_ }
if ($riskyFiles.Count -gt 20) { Write-Host "... and $($riskyFiles.Count - 20) more" }

Write-Host "`n=== END ANALYSIS ===`n" -ForegroundColor Cyan
