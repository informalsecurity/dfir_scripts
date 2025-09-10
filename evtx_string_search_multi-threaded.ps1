function Search-EVTXFiles {
    param(
        [Parameter(Mandatory=$true)]
        [string]$DirectoryPath,
        
        [Parameter(Mandatory=$true)]
        [string]$SearchString,
        
        [Parameter(Mandatory=$true)]
        [datetime]$StartDate,
        
        [Parameter(Mandatory=$true)]
        [datetime]$EndDate,
        
        [Parameter(Mandatory=$false)]
        $LogName,

        [Parameter(Mandatory=$false)]
        $Provider,

        [switch]$CaseSensitive,
        
        [int]$MaxThreads = [Environment]::ProcessorCount
    )
    
    # Get all EVTX files in the directory
    if ($LogName) {
        $LN = "*" + $LogName
    } else {
        $LN = "*.evtx"
    }
    $evtxFiles = Get-ChildItem -Path $DirectoryPath -Filter $LN -File
    
    if ($evtxFiles.Count -eq 0) {
        Write-Warning "No EVTX files found in $DirectoryPath"
        return
    }
    
    Write-Host "Searching $($evtxFiles.Count) EVTX files using $MaxThreads threads for '$SearchString' between $StartDate and $EndDate..." -ForegroundColor Green
    
    # Create runspace pool
    $runspacePool = [runspacefactory]::CreateRunspacePool(1, $MaxThreads)
    $runspacePool.Open()
    
    # Script block to execute in each thread
    $scriptBlock = {
        param($FilePath, $SearchString, $StartDate, $EndDate, $CaseSensitive, $Provider)
        
        $results = @()
        $fileName = Split-Path $FilePath -Leaf
        
        try {
            # Try different approaches to read events based on what works
            $events = $null
            
            # First, try with FilterHashtable (fastest when it works)
            try {
                # Build the base filter hashtable
                $filterHashtable = @{
                    StartTime = $StartDate
                    EndTime = $EndDate
                }
                # Add Provider if it's not "NA"
                if ($provider -ne "NA") {
                    $filterHashtable.Add("ProviderName", $provider)
                }
                 $events = Get-WinEvent -Path $FilePath -FilterHashtable $filterHashtable -ErrorAction Stop
            }
            catch {
                # If FilterHashtable fails, try getting all events and filter manually
                try {
                    $allEvents = Get-WinEvent -Path $FilePath -ErrorAction Stop
                    $events = $allEvents | Where-Object { 
                        $_.TimeCreated -ge $StartDate -and $_.TimeCreated -le $EndDate 
                    }
                    if ($provider -ne "NA") {
                        $events = $events | Where-Object { $_.ProviderName -eq $provider }
                    }
                }
                catch {
                    # If both fail, the log might be empty or corrupted
                    $events = $null
                }
            }
            
            if ($events) {
                foreach ($event in $events) {
                    # Convert event to XML to search all properties
                    $eventXML = [xml]$event.ToXml()
                    $eventText = $eventXML.OuterXml
                    
                    # Also check the Message property specifically
                    $message = $event.Message
                    
                    # Perform search (case sensitive or insensitive)
                    $found = $false
                    if ($CaseSensitive) {
                        $found = ($eventText -cmatch [regex]::Escape($SearchString)) -or ($message -cmatch [regex]::Escape($SearchString))
                    } else {
                        $found = ($eventText -imatch [regex]::Escape($SearchString)) -or ($message -imatch [regex]::Escape($SearchString))
                    }
                    
                    if ($found) {
                        $result = [PSCustomObject]@{
                            FileName = $fileName
                            TimeCreated = $event.TimeCreated
                            Id = $event.Id
                            LevelDisplayName = $event.LevelDisplayName
                            LogName = $event.LogName
                            ProviderName = $event.ProviderName
                            Message = $event.Message
                            FullXML = $eventXML.OuterXml
                        }
                        
                        $results += $result
                    }
                }
            }
            
            return @{
                Success = $true
                FileName = $fileName
                Results = $results
                Error = $null
                EventCount = if ($events) { $events.Count } else { 0 }
            }
        }
        catch {
            return @{
                Success = $false
                FileName = $fileName
                Results = @()
                Error = $_.Exception.Message
            }
        }
    }
    
    # Create jobs for each file
    $jobs = @()
    foreach ($file in $evtxFiles) {
        $powershell = [powershell]::Create()
        $powershell.RunspacePool = $runspacePool
        if (!($Provider) ) {
            $Provider = "NA"
        }
        $null = $powershell.AddScript($scriptBlock)
        $null = $powershell.AddParameter("FilePath", $file.FullName)
        $null = $powershell.AddParameter("SearchString", $SearchString)
        $null = $powershell.AddParameter("StartDate", $StartDate)
        $null = $powershell.AddParameter("EndDate", $EndDate)
        $null = $powershell.AddParameter("CaseSensitive", $CaseSensitive.IsPresent)
        $null = $powershell.AddParameter("Provider", $Provider)
        
        $jobs += [PSCustomObject]@{
            PowerShell = $powershell
            Handle = $powershell.BeginInvoke()
            FileName = $file.Name
        }
    }
    
    # Monitor progress and collect results
    $allResults = @()
    $completedJobs = 0
    $totalJobs = $jobs.Count
    
    Write-Host "Processing files..." -ForegroundColor Yellow
    
    while ($completedJobs -lt $totalJobs) {
        Start-Sleep -Milliseconds 500
        
        for ($i = 0; $i -lt $jobs.Count; $i++) {
            $job = $jobs[$i]
            
            if ($job.Handle.IsCompleted -and $job.PowerShell) {
                try {
                    $result = $job.PowerShell.EndInvoke($job.Handle)
                    
                    if ($result.Success) {
                        if ($result.Results.Count -gt 0) {
                            Write-Host "MATCHES FOUND in $($result.FileName): $($result.Results.Count) matches from $($result.EventCount) events" -ForegroundColor Red
                            $allResults += $result.Results
                        } elseif ($result.EventCount -eq 0) {
                            Write-Host "Skipped $($result.FileName): No events in date range" -ForegroundColor DarkGray
                        }
                    } else {
                        Write-Warning "Error processing $($result.FileName): $($result.Error)"
                    }
                }
                catch {
                    Write-Warning "Error retrieving results from $($job.FileName): $($_.Exception.Message)"
                }
                finally {
                    $job.PowerShell.Dispose()
                    $jobs[$i].PowerShell = $null
                    $completedJobs++
                }
            }
        }
        
        # Show progress
        $progressPercent = [math]::Round(($completedJobs / $totalJobs) * 100, 1)
        Write-Progress -Activity "Searching EVTX Files" -Status "$completedJobs of $totalJobs files processed ($progressPercent%)" -PercentComplete $progressPercent
    }
    
    # Cleanup
    $runspacePool.Close()
    $runspacePool.Dispose()
    Write-Progress -Activity "Searching EVTX Files" -Completed
    
    # Sort results by time
    $allResults = $allResults | Sort-Object TimeCreated
    
    Write-Host "`nSearch complete. Found $($allResults.Count) matching events across $totalJobs files." -ForegroundColor Green
    return $allResults
}

# Performance comparison function
function Measure-SearchPerformance {
    param(
        [string]$DirectoryPath,
        [string]$SearchString,
        [datetime]$StartDate,
        [datetime]$EndDate,
        $LogName,
        $Provider
    )
    
    Write-Host "Running performance comparison..." -ForegroundColor Cyan
    
    # Single-threaded test
    #Write-Host "Single-threaded test..." -ForegroundColor Yellow
    #$singleTime = Measure-Command {
    #    $singleResults = Search-EVTXFiles -DirectoryPath $DirectoryPath -SearchString $SearchString -StartDate $StartDate -EndDate $EndDate -MaxThreads 1 -LogName $LogName -Provider $Provider
    #}
    
    # Multi-threaded test
    Write-Host "Multi-threaded test..." -ForegroundColor Yellow
    $multiTime = Measure-Command {
        $multiResults = Search-EVTXFiles -DirectoryPath $DirectoryPath -SearchString $SearchString -StartDate $StartDate -EndDate $EndDate -LogName $LogName -Provider $Provider
    }
    
    Write-Host "`nPerformance Results:" -ForegroundColor Green
    Write-Host "Single-threaded: $($singleTime.TotalSeconds) seconds"
    Write-Host "Multi-threaded:  $($multiTime.TotalSeconds) seconds"
    Write-Host "Speedup: $([math]::Round($singleTime.TotalSeconds / $multiTime.TotalSeconds, 2))x faster"
}

# Example usage:
# $results = Search-EVTXFiles -DirectoryPath "C:\Path\To\EVTX\Files" -SearchString "rclone.exe" -StartDate "2024-01-01" -EndDate "2024-12-31" -MaxThreads 8
# $results | Format-Table FileName, TimeCreated, Id, ProviderName -AutoSize
# $results | Export-Csv -Path "rclone_search_results.csv" -NoTypeInformation

# Performance test:
# Measure-SearchPerformance -DirectoryPath "C:\Windows\System32\winevt\Logs" -SearchString "rclone.exe" -StartDate "2024-08-01" -EndDate "2024-09-02" -LogName Application.evtx -Provider ScreenConnect
 Measure-SearchPerformance -DirectoryPath "D:\Autopsy\2025-08-22.SHS\Export" -SearchString "Connected" -StartDate "2025-07-01" -EndDate "2025-08-06" -LogName "Application.evtx" -Provider "ScreenConnect"
