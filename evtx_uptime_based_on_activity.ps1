# 1. Define the path to your exported .evtx file
$evtxPath = Read-Host "Please provide a full path to Sysmon evtx"

# 2. Get all events from the file
$allEvents = Get-WinEvent -Path $evtxPath -ErrorAction SilentlyContinue

# 3. Determine the start and end hour of the log
$start = ($allEvents | Measure-Object -Property TimeCreated -Minimum).Minimum
$end = ($allEvents | Measure-Object -Property TimeCreated -Maximum).Maximum

# Round start/end to the beginning of the hour
$currentHour = Get-Date -Date $start -Format "yyyy-MM-dd HH:00:00" | Get-Date
$lastHour = Get-Date -Date $end -Format "yyyy-MM-dd HH:00:00" | Get-Date

# 4. Group actual event counts by hour
$eventCounts = $allEvents | Group-Object { Get-Date $_.TimeCreated -Format "yyyy-MM-dd HH:00:00" } `
               | Select-Object Name, Count

# 5. Build the complete timeline and fill in the counts
$fullTimeline = while ($currentHour -le $lastHour) {
    $timestampString = $currentHour.ToString("yyyy-MM-dd HH:00:00")
    $match = $eventCounts | Where-Object { $_.Name -eq $timestampString }
    
    [PSCustomObject]@{
        TimeStamp     = $timestampString
        CountofEvents = if ($match) { $match.Count } else { 0 }
    }
    
    $currentHour = $currentHour.AddHours(1)
}

# 6. Output the final result
$fullTimeline |  Export-csv .\timeline.csv -NoTypeInformation

   
