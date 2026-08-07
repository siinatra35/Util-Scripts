<#
.SYNOPSIS
    Domain enumeration wrapper around PowerView.

.DESCRIPTION
    Loads PowerView (if not already loaded) and runs a set of enumeration
    routines against the current (or a specified) Active Directory domain:
    domain/forest info, DNS, users, computers, key privileged groups,
    GPOs, trusts, and unconstrained/constrained delegation.

    Output is written to the console and mirrored to a timestamped
    directory of .txt files for later review / diffing.

.PARAMETER PowerViewPath
    Path to PowerView.ps1. If omitted, the script assumes PowerView is
    already dot-sourced/imported in the current session.

.PARAMETER Domain
    Target domain (FQDN). Defaults to the current user's domain.

.PARAMETER Server
    Specific DC / LDAP server to bind to (optional).

.PARAMETER Credential
    PSCredential to use for LDAP binds (optional, for cross-creds / RUNAS-less auth).

.PARAMETER OutputDir
    Directory to write output files into. Defaults to .\DomainEnum_<domain>_<timestamp>

.EXAMPLE
    . .\PowerView.ps1
    .\Invoke-DomainEnum.ps1

.EXAMPLE
    .\Invoke-DomainEnum.ps1 -PowerViewPath .\PowerView.ps1 -Domain secura.local -OutputDir C:\Temp\enum

.EXAMPLE
    $cred = Get-Credential
    .\Invoke-DomainEnum.ps1 -Domain secura.local -Server dc01.secura.local -Credential $cred
#>

[CmdletBinding()]
param(
    [string]$PowerViewPath,
    [string]$Domain,
    [string]$Server,
    [System.Management.Automation.PSCredential]$Credential,
    [string]$OutputDir
)

$ErrorActionPreference = 'Continue'

function Write-Section {
    param([string]$Title)
    $line = '=' * 70
    Write-Host "`n$line" -ForegroundColor Cyan
    Write-Host " $Title" -ForegroundColor Cyan
    Write-Host "$line" -ForegroundColor Cyan
}

function Save-Section {
    param(
        [string]$Name,
        [Parameter(ValueFromPipeline = $true)]$InputObject
    )
    process {
        $all = $Input
    }
    end {
        $path = Join-Path $script:OutputDir "$Name.txt"
        if ($all) {
            $all | Out-File -FilePath $path -Encoding utf8
        }
        else {
            "" | Out-File -FilePath $path -Encoding utf8
        }
    }
}

# ---------------------------------------------------------------------------
# Setup
# ---------------------------------------------------------------------------

if ($PowerViewPath) {
    if (-not (Test-Path $PowerViewPath)) {
        Write-Error "PowerView not found at $PowerViewPath"
        return
    }
    . $PowerViewPath
}

if (-not (Get-Command Get-Domain -ErrorAction SilentlyContinue)) {
    Write-Error "PowerView does not appear to be loaded. Dot-source PowerView.ps1 first, or pass -PowerViewPath."
    return
}

# Common splat of args passed to most PowerView cmdlets when specified
$commonArgs = @{}
if ($Domain)     { $commonArgs['Domain'] = $Domain }
if ($Server)     { $commonArgs['Server'] = $Server }
if ($Credential) { $commonArgs['Credential'] = $Credential }

if (-not $OutputDir) {
    $stamp   = Get-Date -Format 'yyyyMMdd_HHmmss'
    $domTag  = if ($Domain) { $Domain } else { 'currentdomain' }
    $OutputDir = ".\DomainEnum_${domTag}_${stamp}"
}
New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
Write-Host "[*] Output directory: $OutputDir" -ForegroundColor Yellow

# ---------------------------------------------------------------------------
# 1. Domain / Forest info
# ---------------------------------------------------------------------------

Write-Section "Domain & Forest Info"
try {
    $domainInfo = Get-Domain @commonArgs
    $domainInfo | Format-List | Tee-Object -Variable out | Out-Host
    $out | Save-Section -Name '01_DomainInfo'

    $domainSid = Get-DomainSID @commonArgs
    Write-Host "Domain SID: $domainSid"
    "Domain SID: $domainSid" | Out-File (Join-Path $OutputDir '01_DomainSID.txt')

    $forestInfo = Get-Forest @commonArgs
    $forestInfo | Format-List | Tee-Object -Variable outF | Out-Host
    $outF | Save-Section -Name '01_ForestInfo'

    Get-ForestDomain @commonArgs | Format-Table -AutoSize | Tee-Object -Variable outFD | Out-Host
    $outFD | Save-Section -Name '01_ForestDomains'
}
catch {
    Write-Warning "Domain/Forest enumeration failed: $_"
}

# ---------------------------------------------------------------------------
# 2. Domain Controllers & DNS
# ---------------------------------------------------------------------------

Write-Section "Domain Controllers"
try {
    Get-DomainController @commonArgs |
        Select-Object Name, IPAddress, OSVersion, Roles |
        Format-Table -AutoSize | Tee-Object -Variable outDC | Out-Host
    $outDC | Save-Section -Name '02_DomainControllers'
}
catch {
    Write-Warning "DC enumeration failed: $_"
}

Write-Section "DNS Zones & Records"
try {
    $dnsZones = Get-DomainDNSZone @commonArgs
    $dnsZones | Format-Table -AutoSize | Tee-Object -Variable outZones | Out-Host
    $outZones | Save-Section -Name '03_DNSZones'

    $dnsRecordsAll = foreach ($zone in $dnsZones) {
        try {
            Get-DomainDNSRecord -ZoneName $zone.name @commonArgs
        }
        catch {}
    }
    $dnsRecordsAll | Select-Object Name, Data, RecordType, Timestamp |
        Format-Table -AutoSize | Tee-Object -Variable outRec | Out-Host
    $outRec | Save-Section -Name '03_DNSRecords'
}
catch {
    Write-Warning "DNS enumeration failed (Get-DomainDNSZone/Record may require adjusted PowerView version): $_"
}

# ---------------------------------------------------------------------------
# 3. Users
# ---------------------------------------------------------------------------

Write-Section "Domain Users (summary)"
try {
    $users = Get-DomainUser @commonArgs
    $users | Select-Object samaccountname, displayname, description, admincount,
        useraccountcontrol, pwdlastset, lastlogontimestamp |
        Sort-Object samaccountname |
        Format-Table -AutoSize | Tee-Object -Variable outUsers | Out-Host
    $outUsers | Save-Section -Name '04_Users'
    Write-Host "[*] Total users: $($users.Count)"
}
catch {
    Write-Warning "User enumeration failed: $_"
}

Write-Section "Privileged Users (AdminCount=1)"
try {
    Get-DomainUser -AdminCount @commonArgs |
        Select-Object samaccountname, description, useraccountcontrol |
        Format-Table -AutoSize | Tee-Object -Variable outPrivUsers | Out-Host
    $outPrivUsers | Save-Section -Name '04_PrivilegedUsers'
}
catch {
    Write-Warning "Privileged user enumeration failed: $_"
}

Write-Section "Users with SPNs (Kerberoastable)"
try {
    Get-DomainUser -SPN @commonArgs |
        Select-Object samaccountname, serviceprincipalname |
        Format-Table -AutoSize | Tee-Object -Variable outSpn | Out-Host
    $outSpn | Save-Section -Name '04_KerberoastableUsers'
}
catch {
    Write-Warning "SPN user enumeration failed: $_"
}

Write-Section "Users with 'Do not require Kerberos preauth' (AS-REP roastable)"
try {
    Get-DomainUser -PreauthNotRequired @commonArgs |
        Select-Object samaccountname, useraccountcontrol |
        Format-Table -AutoSize | Tee-Object -Variable outAsrep | Out-Host
    $outAsrep | Save-Section -Name '04_ASREPRoastableUsers'
}
catch {
    Write-Warning "AS-REP roastable user enumeration failed: $_"
}

Write-Section "Users with non-expiring passwords / description field secrets check"
try {
    Get-DomainUser @commonArgs |
        Where-Object { $_.description } |
        Select-Object samaccountname, description |
        Format-Table -AutoSize -Wrap | Tee-Object -Variable outDesc | Out-Host
    $outDesc | Save-Section -Name '04_UsersWithDescriptions'
}
catch {
    Write-Warning "Description field enumeration failed: $_"
}

# ---------------------------------------------------------------------------
# 4. Key AD Groups
# ---------------------------------------------------------------------------

Write-Section "Key Privileged Group Membership"
$keyGroups = @(
    'Domain Admins',
    'Enterprise Admins',
    'Schema Admins',
    'Administrators',
    'Account Operators',
    'Backup Operators',
    'Server Operators',
    'Print Operators',
    'DnsAdmins',
    'Group Policy Creator Owners',
    'Remote Desktop Users',
    'Protected Users'
)

$groupMembership = foreach ($g in $keyGroups) {
    try {
        $members = Get-DomainGroupMember -Identity $g @commonArgs -Recurse
        foreach ($m in $members) {
            [pscustomobject]@{
                Group      = $g
                Member     = $m.MemberName
                MemberSID  = $m.MemberSID
                ObjectType = $m.MemberObjectClass
            }
        }
    }
    catch {
        Write-Warning "Could not enumerate group '$g': $_"
    }
}
$groupMembership | Format-Table -AutoSize | Tee-Object -Variable outGroups | Out-Host
$outGroups | Save-Section -Name '05_KeyGroupMembership'

Write-Section "All Domain Groups (summary)"
try {
    Get-DomainGroup @commonArgs |
        Select-Object samaccountname, description |
        Sort-Object samaccountname |
        Format-Table -AutoSize | Tee-Object -Variable outAllGroups | Out-Host
    $outAllGroups | Save-Section -Name '05_AllGroups'
}
catch {
    Write-Warning "Group enumeration failed: $_"
}

# ---------------------------------------------------------------------------
# 5. Computers
# ---------------------------------------------------------------------------

Write-Section "Domain Computers"
try {
    $computers = Get-DomainComputer @commonArgs
    $computers | Select-Object samaccountname, dnshostname, operatingsystem,
        operatingsystemversion, lastlogontimestamp |
        Sort-Object dnshostname |
        Format-Table -AutoSize | Tee-Object -Variable outComp | Out-Host
    $outComp | Save-Section -Name '06_Computers'
    Write-Host "[*] Total computers: $($computers.Count)"
}
catch {
    Write-Warning "Computer enumeration failed: $_"
}

Write-Section "Computers with Unconstrained Delegation"
try {
    Get-DomainComputer -Unconstrained @commonArgs |
        Select-Object samaccountname, dnshostname |
        Format-Table -AutoSize | Tee-Object -Variable outUnconst | Out-Host
    $outUnconst | Save-Section -Name '06_UnconstrainedDelegationComputers'
}
catch {
    Write-Warning "Unconstrained delegation enumeration failed: $_"
}

Write-Section "Objects with Constrained Delegation (TrustedToAuth)"
try {
    Get-DomainUser -TrustedToAuth @commonArgs |
        Select-Object samaccountname, msds-allowedtodelegateto |
        Format-Table -AutoSize -Wrap | Tee-Object -Variable outConstU | Out-Host
    $outConstU | Save-Section -Name '06_ConstrainedDelegationUsers'

    Get-DomainComputer -TrustedToAuth @commonArgs |
        Select-Object samaccountname, msds-allowedtodelegateto |
        Format-Table -AutoSize -Wrap | Tee-Object -Variable outConstC | Out-Host
    $outConstC | Save-Section -Name '06_ConstrainedDelegationComputers'
}
catch {
    Write-Warning "Constrained delegation enumeration failed: $_"
}

# ---------------------------------------------------------------------------
# 6. GPOs
# ---------------------------------------------------------------------------

Write-Section "Group Policy Objects"
try {
    Get-DomainGPO @commonArgs |
        Select-Object displayname, name, gpcfilesyspath |
        Format-Table -AutoSize | Tee-Object -Variable outGPO | Out-Host
    $outGPO | Save-Section -Name '07_GPOs'
}
catch {
    Write-Warning "GPO enumeration failed: $_"
}

# ---------------------------------------------------------------------------
# 7. Trusts
# ---------------------------------------------------------------------------

Write-Section "Domain Trusts"
try {
    Get-DomainTrust @commonArgs |
        Format-Table -AutoSize | Tee-Object -Variable outTrust | Out-Host
    $outTrust | Save-Section -Name '08_DomainTrusts'
}
catch {
    Write-Warning "Trust enumeration failed: $_"
}

# ---------------------------------------------------------------------------
# 8. OUs
# ---------------------------------------------------------------------------

Write-Section "Organizational Units"
try {
    Get-DomainOU @commonArgs |
        Select-Object name, distinguishedname |
        Format-Table -AutoSize | Tee-Object -Variable outOU | Out-Host
    $outOU | Save-Section -Name '09_OUs'
}
catch {
    Write-Warning "OU enumeration failed: $_"
}

# ---------------------------------------------------------------------------
# Done
# ---------------------------------------------------------------------------

Write-Section "Enumeration Complete"
Write-Host "[*] All output saved under: $((Resolve-Path $OutputDir).Path)" -ForegroundColor Green
Get-ChildItem $OutputDir | Format-Table Name, Length -AutoSize
