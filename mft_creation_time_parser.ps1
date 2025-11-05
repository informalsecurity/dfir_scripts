#!/usr/bin/env pwsh
<#
.SYNOPSIS
    Parses MFT CSV output and visualizes file creation timeline
.DESCRIPTION
    Analyzes mftcmd.exe CSV output to show files created by year with a colorful chart
.PARAMETER CsvPath
    Path to the CSV file from mftcmd.exe
.EXAMPLE
    .\mft-analysis.ps1 -CsvPath "mft_output.csv"
#>

param(
    [Parameter(Mandatory=$true)]
    [string]$CsvPath
)

# Check if file exists
if (-not (Test-Path $CsvPath)) {
    Write-Host "Error: CSV file not found at $CsvPath" -ForegroundColor Red
    exit 1
}

Write-Host "`n=== MFT File Creation Analysis ===" -ForegroundColor Cyan
Write-Host "Processing: $CsvPath`n" -ForegroundColor Gray

# Import CSV
try {
    $data = Import-Csv -Path $CsvPath
} catch {
    Write-Host "Error reading CSV file: $_" -ForegroundColor Red
    exit 1
}

# Check if Created0x10 column exists
if (-not ($data | Get-Member -Name "Created0x10" -MemberType NoteProperty)) {
    Write-Host "Error: 'Created0x10' column not found in CSV" -ForegroundColor Red
    Write-Host "Available columns: $($data[0].PSObject.Properties.Name -join ', ')" -ForegroundColor Yellow
    exit 1
}

# Parse dates and filter valid entries
$validEntries = $data | Where-Object { 
    $_.Created0x10 -and $_.Created0x10 -ne "" -and $_.Created0x10 -notmatch "^\s*$"
} | ForEach-Object {
    try {
        $dateValue = [DateTime]::Parse($_.Created0x10)
        # Filter out unrealistic dates (before 1980 or future dates)
        if ($dateValue.Year -ge 1980 -and $dateValue -le (Get-Date)) {
            [PSCustomObject]@{
                Created = $dateValue
                Year = $dateValue.Year
            }
        }
    } catch {
        # Skip invalid dates
    }
}

if ($validEntries.Count -eq 0) {
    Write-Host "Error: No valid dates found in 'Created0x10' column" -ForegroundColor Red
    exit 1
}

# Calculate statistics
$sortedDates = $validEntries.Created | Sort-Object
$firstDate = $sortedDates[0]
$lastDate = $sortedDates[-1]

Write-Host "📊 Statistics" -ForegroundColor Green
Write-Host ("=" * 50) -ForegroundColor DarkGray
Write-Host "Total Valid Entries: " -NoNewline
Write-Host $validEntries.Count -ForegroundColor Yellow
Write-Host "First File Creation: " -NoNewline
Write-Host $firstDate.ToString("yyyy-MM-dd HH:mm:ss") -ForegroundColor Cyan
Write-Host "Last File Creation:  " -NoNewline
Write-Host $lastDate.ToString("yyyy-MM-dd HH:mm:ss") -ForegroundColor Cyan
Write-Host "Time Span:           " -NoNewline
Write-Host "$([math]::Round(($lastDate - $firstDate).TotalDays, 1)) days" -ForegroundColor Magenta
Write-Host ""

# Group by year and count
$yearCounts = $validEntries | Group-Object -Property Year | 
    Select-Object @{Name='Year';Expression={[int]$_.Name}}, Count | 
    Sort-Object Year

# Display year counts table
Write-Host "📅 Files Created by Year" -ForegroundColor Green
Write-Host ("=" * 50) -ForegroundColor DarkGray
$yearCounts | ForEach-Object {
    $barLength = [math]::Min([math]::Round(($_.Count / ($yearCounts | Measure-Object -Property Count -Maximum).Maximum) * 40), 40)
    $bar = "█" * $barLength
    
    # Color gradient based on count
    $color = if ($_.Count -gt ($yearCounts | Measure-Object -Property Count -Average).Average) {
        "Green"
    } elseif ($_.Count -gt ($yearCounts | Measure-Object -Property Count -Minimum).Minimum) {
        "Yellow"
    } else {
        "Red"
    }
    
    Write-Host ("{0,4}: {1,8:N0} " -f $_.Year, $_.Count) -NoNewline
    Write-Host $bar -ForegroundColor $color
}

Write-Host ""

# Create ASCII line chart
Write-Host "📈 File Creation Timeline (Line Chart)" -ForegroundColor Green
Write-Host ("=" * 50) -ForegroundColor DarkGray

$maxCount = ($yearCounts | Measure-Object -Property Count -Maximum).Maximum
$minYear = ($yearCounts | Measure-Object -Property Year -Minimum).Minimum
$maxYear = ($yearCounts | Measure-Object -Property Year -Maximum).Maximum
$chartHeight = 20
$chartWidth = 70

# Create a hashtable for quick lookup
$yearHash = @{}
$yearCounts | ForEach-Object { $yearHash[$_.Year] = $_.Count }

# Fill in missing years with 0
$allYears = $minYear..$maxYear
$completeData = $allYears | ForEach-Object {
    [PSCustomObject]@{
        Year = $_
        Count = if ($yearHash.ContainsKey($_)) { $yearHash[$_] } else { 0 }
    }
}

# Normalize data for chart height
$normalizedData = $completeData | ForEach-Object {
    [PSCustomObject]@{
        Year = $_.Year
        Count = $_.Count
        Normalized = if ($maxCount -gt 0) { 
            [math]::Round(($_.Count / $maxCount) * ($chartHeight - 1))
        } else { 0 }
    }
}

# Build chart array - create proper 2D array
$chart = New-Object 'object[,]' $chartHeight, $completeData.Count
for ($row = 0; $row -lt $chartHeight; $row++) {
    for ($col = 0; $col -lt $completeData.Count; $col++) {
        $chart[$row, $col] = " "
    }
}

# Plot points and lines
for ($i = 0; $i -lt $normalizedData.Count; $i++) {
    $height = $normalizedData[$i].Normalized
    $row = $chartHeight - 1 - $height
    
    # Determine color based on value
    $value = $normalizedData[$i].Count
    $color = if ($value -gt $maxCount * 0.66) {
        "Green"
    } elseif ($value -gt $maxCount * 0.33) {
        "Yellow"
    } else {
        "Red"
    }
    
    # Plot point
    $chart[$row, $i] = "●"
    
    # Draw line to next point
    if ($i -lt $normalizedData.Count - 1) {
        $nextHeight = $normalizedData[$i + 1].Normalized
        $nextRow = $chartHeight - 1 - $nextHeight
        
        if ($nextRow -lt $row) {
            # Going up
            for ($r = $row - 1; $r -gt $nextRow; $r--) {
                $chart[$r, $i] = "│"
            }
        } elseif ($nextRow -gt $row) {
            # Going down
            for ($r = $row + 1; $r -lt $nextRow; $r++) {
                $chart[$r, $i] = "│"
            }
        }
    }
}

# Display chart
$scale = $maxCount / 5
for ($i = 0; $i -lt $chartHeight; $i++) {
    $value = [math]::Round(($chartHeight - 1 - $i) * $maxCount / ($chartHeight - 1))
    Write-Host ("{0,8:N0} │" -f $value) -NoNewline -ForegroundColor DarkGray
    
    for ($j = 0; $j -lt $normalizedData.Count; $j++) {
        $char = $chart[$i, $j]
        if ($char -eq "●") {
            $dataPoint = $normalizedData[$j]
            $color = if ($dataPoint.Count -gt $maxCount * 0.66) {
                "Green"
            } elseif ($dataPoint.Count -gt $maxCount * 0.33) {
                "Yellow"
            } else {
                "Cyan"
            }
            Write-Host $char -NoNewline -ForegroundColor $color
        } elseif ($char -eq "│") {
            Write-Host $char -NoNewline -ForegroundColor DarkGray
        } else {
            Write-Host " " -NoNewline
        }
    }
    Write-Host ""
}

# X-axis
Write-Host ("{0,8}  " -f " ") -NoNewline -ForegroundColor DarkGray
Write-Host ("─" * $normalizedData.Count) -ForegroundColor DarkGray

# Year labels (show every few years to avoid crowding)
$yearStep = [math]::Max([math]::Ceiling(($maxYear - $minYear) / 10), 1)
Write-Host ("{0,8}  " -f " ") -NoNewline
for ($i = 0; $i -lt $completeData.Count; $i++) {
    $year = $completeData[$i].Year
    if (($year - $minYear) % $yearStep -eq 0 -or $year -eq $maxYear) {
        $label = $year.ToString()
        Write-Host $label -NoNewline -ForegroundColor DarkGray
        $i += $label.Length - 1
    } else {
        Write-Host " " -NoNewline
    }
}

Write-Host "`n"
Write-Host "Legend: " -NoNewline -ForegroundColor DarkGray
Write-Host "● " -NoNewline -ForegroundColor Green
Write-Host "High  " -NoNewline
Write-Host "● " -NoNewline -ForegroundColor Yellow
Write-Host "Medium  " -NoNewline
Write-Host "● " -NoNewline -ForegroundColor Cyan
Write-Host "Low" -NoNewline
Write-Host "`n"
