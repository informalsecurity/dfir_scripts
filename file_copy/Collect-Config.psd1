@{
    # Where to write the collection.
    # Leave '' to use the folder the script runs from (the thumb drive).
    # A subfolder named <COMPUTERNAME>_<yyyyMMdd_HHmmss> is always created inside it.
    # Examples: 'E:\Cases'   '\\server\share\Collections'   '%USERPROFILE%\Desktop'
    OutputPath = ''

    # Copy files that are locked (Outlook running, SQL Server running) from a
    # Volume Shadow Copy. Needs admin. The snapshot is deleted when the script ends.
    UseVssForLockedFiles = $true

    # SHA256 every collected file (written to manifest.csv). Slower on big files.
    ComputeHash = $true

    # Targets are copied in this order: put the most important first,
    # so they get the space if the drive runs short.
    #  Path       : folder to search. Wildcards OK (C:\Users\*\...)
    #  Extensions : exact extensions, no dot. 'ost' will NOT match 'file.ost.encrypted'
    #  Recurse    : search subfolders (default $true)
    Targets = @(
        @{
            Name       = 'Outlook OST'
            Path       = 'C:\Users\*\AppData\Local\Microsoft\Outlook'
            Extensions = @('ost')
            Recurse    = $true
        }
        @{
            Name       = 'SQL MDF'
            Path       = 'C:\Program Files (x86)\MSSQL'
            Extensions = @('mdf', 'ldf')
            Recurse    = $true
        }
    )
}
