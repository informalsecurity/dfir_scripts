<#
.SYNOPSIS
    Read-only sweep of AD for account-level backdoors that survive a password
    reset, with the time each one was last written.

.DESCRIPTION
    Run on the restored DC. Lists every object that has:
      sIDHistory, msDS-KeyCredentialLink (shadow credentials), altSecurityIdentities,
      resource-based delegation, constrained delegation, unconstrained delegation
      (non-DC), "no Kerberos pre-auth", SPNs on user accounts, an unusual
      primaryGroupID, or adminCount=1.
    For each one it reads the replication metadata to show WHEN that attribute was
    last written, by which DC, and how many times (version). Anything written
    inside your attack window deserves a close look.
    Changes nothing.

.PARAMETER Since
    Optional start of the attack window. Rows whose attribute was written on or
    after this time are marked in the InWindow column.

.EXAMPLE
    .\Find-ADPersistence.ps1 -Since '2026-11-12'
#>
#Requires -Modules ActiveDirectory
[CmdletBinding()]
param(
    [datetime]$Since,
    [string]$OutputCsv = ".\ADPersistence-$(Get-Date -Format 'yyyyMMdd-HHmmss').csv"
)
$ErrorActionPreference = 'Stop'

$server   = $env:COMPUTERNAME
$domain   = Get-ADDomain -Server $server
$domainDN = $domain.DistinguishedName
$dsid     = $domain.DomainSID.Value
$privRids    = '500', '502', '512', '516', '518', '519', '520', '526', '527'
$privBuiltin = 'S-1-5-32-544', 'S-1-5-32-548', 'S-1-5-32-549', 'S-1-5-32-550', 'S-1-5-32-551'
$SevOrder = @{ Critical = 0; High = 1; Medium = 2; Review = 3; Info = 4 }

$checks = @(
    @{ Name = 'SID history';                      Attr = 'sIDHistory';                               Filter = '(sIDHistory=*)' }
    @{ Name = 'Shadow credentials (key credential)'; Attr = 'msDS-KeyCredentialLink';                Filter = '(msDS-KeyCredentialLink=*)' }
    @{ Name = 'Explicit certificate mapping';     Attr = 'altSecurityIdentities';                    Filter = '(altSecurityIdentities=*)' }
    @{ Name = 'Resource-based delegation (RBCD)'; Attr = 'msDS-AllowedToActOnBehalfOfOtherIdentity'; Filter = '(msDS-AllowedToActOnBehalfOfOtherIdentity=*)' }
    @{ Name = 'Constrained delegation';           Attr = 'msDS-AllowedToDelegateTo';                 Filter = '(msDS-AllowedToDelegateTo=*)' }
    @{ Name = 'Unconstrained delegation (non-DC)'; Attr = 'userAccountControl';                      Filter = '(&(userAccountControl:1.2.840.113556.1.4.803:=524288)(!(primaryGroupID=516))(!(primaryGroupID=521)))' }
    @{ Name = 'No Kerberos pre-auth (AS-REP roastable)'; Attr = 'userAccountControl';                Filter = '(userAccountControl:1.2.840.113556.1.4.803:=4194304)' }
    @{ Name = 'User account with SPN';            Attr = 'servicePrincipalName';                     Filter = '(&(objectCategory=person)(objectClass=user)(servicePrincipalName=*)(!(sAMAccountName=krbtgt)))' }
    @{ Name = 'Unusual primary group';            Attr = 'primaryGroupID';                           Filter = '(&(objectCategory=person)(objectClass=user)(!(primaryGroupID=513))(!(primaryGroupID=514)))' }
    @{ Name = 'adminCount=1 user';                Attr = 'adminCount';                               Filter = '(&(objectCategory=person)(objectClass=user)(adminCount=1))' }
)

function Resolve-Sid([string]$Sid) {
    try { return (New-Object System.Security.Principal.SecurityIdentifier $Sid).Translate([System.Security.Principal.NTAccount]).Value } catch { return $Sid }
}

$results = foreach ($c in $checks) {
    Write-Host "Checking: $($c.Name)"
    $objs = @(Get-ADObject -LDAPFilter $c.Filter -SearchBase $domainDN -Server $server `
        -Properties $c.Attr, sAMAccountName, objectClass, userAccountControl, adminCount, whenCreated)
    foreach ($o in $objs) {
        $vals  = @($o.($c.Attr))
        $uac   = [int]$o.userAccountControl
        $class = @($o.objectClass)[-1]
        $risk  = 'Review'; $value = ''

        switch ($c.Attr) {
            'sIDHistory' {
                $sids  = @($vals | ForEach-Object { "$_" })
                $bad   = @($sids | Where-Object { $_.StartsWith("$dsid-") -or $privBuiltin -contains $_ -or ($_ -match '-(\d+)$' -and $privRids -contains $Matches[1]) })
                $risk  = if ($bad.Count) { 'Critical' } else { 'High' }
                $value = ($sids | ForEach-Object { "$(Resolve-Sid $_) ($_)" }) -join '; '
                if ($bad.Count) { $value += '  <-- same-domain or privileged SID: backdoor' } else { $value += '  (legit only if left over from a domain migration)' }
            }
            'msDS-KeyCredentialLink' {
                $risk  = if ($class -eq 'computer') { 'Review' } else { 'High' }
                $value = "$($vals.Count) key(s). " + $(if ($class -eq 'computer') { 'Hybrid-joined devices have these legitimately.' } else { 'Legit only with Windows Hello for Business key trust.' })
            }
            'altSecurityIdentities' { $risk = 'High'; $value = ($vals -join '; ') }
            'msDS-AllowedToActOnBehalfOfOtherIdentity' {
                $risk = 'High'
                $sd = $vals[0]
                if ($sd -is [byte[]]) { $tmp = New-Object System.DirectoryServices.ActiveDirectorySecurity; $tmp.SetSecurityDescriptorBinaryForm($sd); $sd = $tmp }
                $who = try { @($sd.Access | ForEach-Object { "$($_.IdentityReference)" }) -join ', ' } catch { '(could not decode)' }
                $value = "Can impersonate any user to this object: $who"
            }
            'msDS-AllowedToDelegateTo' {
                $pt = ($uac -band 0x1000000) -ne 0
                $risk  = if ($pt) { 'High' } else { 'Medium' }
                $value = $(if ($pt) { 'PROTOCOL TRANSITION; ' } else { '' }) + 'targets: ' + ($vals -join ', ')
            }
            'servicePrincipalName' {
                $risk  = if ($o.adminCount -eq 1) { 'High' } else { 'Medium' }
                $value = 'Kerberoastable: ' + ($vals -join ', ')
            }
            'primaryGroupID' {
                $pg = "$($vals[0])"
                $risk  = if ($pg -in '512', '516', '518', '519') { 'Critical' } else { 'High' }
                $value = "primaryGroupID=$pg (membership hidden from the group's member list)"
            }
            'adminCount' { $risk = 'Info'; $value = 'Protected (or once-protected) account: check it is still meant to be privileged' }
            default {
                $risk  = 'High'
                $value = if ($c.Name -like 'Unconstrained*') { 'TRUSTED_FOR_DELEGATION set' } else { 'DONT_REQ_PREAUTH set' }
            }
        }

        # When was this attribute last written, and by which DC?
        $md = $null
        try { $md = Get-ADReplicationAttributeMetadata -Object $o.DistinguishedName -Server $server -Attribute $c.Attr | Select-Object -First 1 } catch { }
        $changed = if ($md) { $md.LastOriginatingChangeTime } else { $null }
        $origDC  = if ($md -and $md.LastOriginatingChangeDirectoryServerIdentity -match 'CN=NTDS Settings,CN=([^,]+)') { $Matches[1] } elseif ($md) { "$($md.LastOriginatingChangeDirectoryServerInvocationId)" } else { '' }

        [pscustomobject][ordered]@{
            Risk           = $risk
            Check          = $c.Name
            Account        = $(if ($o.sAMAccountName) { $o.sAMAccountName } else { $o.Name })
            Class          = $class
            Enabled        = $(if ($class -in 'user', 'computer', 'inetOrgPerson') { -not ($uac -band 2) } else { '' })
            Detail         = $value
            AttrLastWritten = $changed
            InWindow       = $(if ($Since -and $changed -and $changed -ge $Since) { 'YES' } else { '' })
            WrittenOnDC    = $origDC
            Version        = $(if ($md) { $md.Version } else { '' })
            WhenCreated    = $o.whenCreated
            DN             = $o.DistinguishedName
        }
    }
}

$results = @($results | Sort-Object @{ e = { if ($_.InWindow) { 0 } else { 1 } } }, @{ e = { $SevOrder[$_.Risk] } }, Check, Account)
$results | Export-Csv -LiteralPath $OutputCsv -NoTypeInformation -Encoding UTF8

$results | Group-Object Check | Sort-Object Name | Format-Table @{ n = 'Count'; e = { $_.Count } }, Name -AutoSize | Out-Host
$results | Where-Object { $_.InWindow -or $_.Risk -in 'Critical', 'High' } |
    Format-Table Risk, InWindow, Check, Account, AttrLastWritten, WrittenOnDC, Detail -AutoSize -Wrap | Out-Host
Write-Host "Full results: $OutputCsv"
