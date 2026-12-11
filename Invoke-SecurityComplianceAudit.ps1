<#
.SYNOPSIS
    Audits Windows endpoint hardening controls and Microsoft 365 / Entra ID MFA hygiene.
.DESCRIPTION
    Runs isolated Windows local security checks (Defender, Firewall, UAC, SMBv1, Guest account, local Admins)
    and Entra ID / Microsoft Graph MFA and stale-account checks. Supports -SimulateM365 for offline validation.
#>
[CmdletBinding()]
param(
    [string]$OutputDirectory,
    [int]$StaleAccountDays = 90,
    [switch]$SimulateM365
)

$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
    $scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path $MyInvocation.MyCommand.Path -Parent }
    $OutputDirectory = Join-Path $scriptDir "Reports"
}

if (-not (Test-Path -LiteralPath $OutputDirectory)) {
    New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
}

$timestamp = Get-Date -Format 'yyyyMMdd_HHmmss'

# PART 1: WINDOWS ENDPOINT HARDENING AUDIT (ISOLATED)
try {
    Write-Host "Running Windows endpoint security checks on $env:COMPUTERNAME..." -ForegroundColor Cyan
    $endpointChecks = [System.Collections.Generic.List[object]]::new()

    $mpStatus = Get-MpComputerStatus -ErrorAction SilentlyContinue
    if ($null -ne $mpStatus) {
        $endpointChecks.Add([PSCustomObject]@{
            ComputerName = $env:COMPUTERNAME
            Control      = 'Defender Real-Time Protection'
            CurrentValue = $mpStatus.RealTimeProtectionEnabled
            Status       = if ($mpStatus.RealTimeProtectionEnabled) { 'PASS' } else { 'FAIL' }
        })
        $sigAge = $mpStatus.AntivirusSignatureAge
        $endpointChecks.Add([PSCustomObject]@{
            ComputerName = $env:COMPUTERNAME
            Control      = 'Defender Signature Age (Days)'
            CurrentValue = $sigAge
            Status       = if ($sigAge -le 7) { 'PASS' } else { 'FAIL' }
        })
    }

    $fwProfiles = Get-NetFirewallProfile -ErrorAction SilentlyContinue
    foreach ($fw in $fwProfiles) {
        $endpointChecks.Add([PSCustomObject]@{
            ComputerName = $env:COMPUTERNAME
            Control      = "Firewall Profile ($($fw.Name))"
            CurrentValue = $fw.Enabled
            Status       = if ($fw.Enabled) { 'PASS' } else { 'FAIL' }
        })
    }

    $uacVal = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name 'EnableLUA' -ErrorAction SilentlyContinue).EnableLUA
    $endpointChecks.Add([PSCustomObject]@{
        ComputerName = $env:COMPUTERNAME
        Control      = 'UAC Enabled (EnableLUA)'
        CurrentValue = $uacVal
        Status       = if ($uacVal -eq 1) { 'PASS' } else { 'FAIL' }
    })

    $smb1Enabled = $null
    try {
        $smb1Enabled = (Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol
    }
    catch {
        $optFeature = Get-WindowsOptionalFeature -Online -FeatureName 'SMB1Protocol' -ErrorAction SilentlyContinue
        if ($null -ne $optFeature) {
            $smb1Enabled = ($optFeature.State -eq 'Enabled')
        }
    }
    $endpointChecks.Add([PSCustomObject]@{
        ComputerName = $env:COMPUTERNAME
        Control      = 'SMBv1 Protocol Disabled'
        CurrentValue = if ($null -eq $smb1Enabled) { 'Unknown (Requires Elevation)' } else { "EnableSMB1Protocol=$smb1Enabled" }
        Status       = if ($smb1Enabled -eq $false) { 'PASS' } elseif ($null -eq $smb1Enabled) { 'REVIEW' } else { 'FAIL' }
    })

    $guestUser = Get-LocalUser -Name 'Guest' -ErrorAction SilentlyContinue
    $endpointChecks.Add([PSCustomObject]@{
        ComputerName = $env:COMPUTERNAME
        Control      = 'Built-in Guest Account Disabled'
        CurrentValue = if ($guestUser) { "Enabled=$($guestUser.Enabled)" } else { 'NotFound' }
        Status       = if ($null -eq $guestUser -or -not $guestUser.Enabled) { 'PASS' } else { 'FAIL' }
    })

    $localAdmins = @(Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue)
    $endpointChecks.Add([PSCustomObject]@{
        ComputerName = $env:COMPUTERNAME
        Control      = 'Local Administrators Count'
        CurrentValue = $localAdmins.Count
        Status       = if ($localAdmins.Count -le 3) { 'PASS' } else { 'REVIEW' }
    })

    $endpointChecks | Format-Table -AutoSize
    $endpointCsv = Join-Path $OutputDirectory "EndpointSecurity_$($env:COMPUTERNAME)_$timestamp.csv"
    $endpointChecks | Export-Csv -LiteralPath $endpointCsv -NoTypeInformation -Encoding UTF8
    Write-Host "Endpoint security report saved to: $endpointCsv" -ForegroundColor Green
}
catch {
    Write-Warning "Endpoint security audit encountered an error (continuing to M365 audit): $($_.Exception.Message)"
}

# PART 2: M365 / ENTRA ID MFA & HYGIENE AUDIT (ISOLATED)
try {
    $m365Results = [System.Collections.Generic.List[object]]::new()

    if ($SimulateM365) {
        Write-Warning "Running M365 audit in explicit SIMULATION mode (-SimulateM365)."
        $simUsers = @(
            @{ UPN = 'jsmith@corp.local';     Enabled = $true;  Admin = $true;  StrongMFA = $false; WeakMFA = $true;  DaysInactive = 2 },
            @{ UPN = 'mlin@corp.local';       Enabled = $true;  Admin = $false; StrongMFA = $true;  WeakMFA = $false; DaysInactive = 5 },
            @{ UPN = 'edubois@corp.local';    Enabled = $true;  Admin = $false; StrongMFA = $false; WeakMFA = $false; DaysInactive = 1 },
            @{ UPN = 'contractor@corp.local'; Enabled = $true;  Admin = $false; StrongMFA = $true;  WeakMFA = $false; DaysInactive = ($StaleAccountDays + 15) },
            @{ UPN = 'mvance2@corp.local';    Enabled = $false; Admin = $false; StrongMFA = $false; WeakMFA = $false; DaysInactive = 140 }
        )

        foreach ($u in $simUsers) {
            $isStale = ($u.DaysInactive -ge $StaleAccountDays)
            $status = if (-not $u.Enabled) { 'INFO - Disabled' }
                      elseif ($u.Admin -and -not $u.StrongMFA) { 'FAIL - Admin Weak/Missing MFA' }
                      elseif (-not $u.StrongMFA -and -not $u.WeakMFA) { 'FAIL - No MFA Registered' }
                      elseif ($isStale) { "REVIEW - Stale (>$StaleAccountDays Days)" }
                      else { 'PASS' }

            $m365Results.Add([PSCustomObject]@{
                TenantMode          = 'SIMULATED'
                UserPrincipalName   = $u.UPN
                AccountEnabled      = $u.Enabled
                IsPrivilegedAdmin   = $u.Admin
                StrongMFARegistered = $u.StrongMFA
                SMSOrPhoneMFAOnly   = ($u.WeakMFA -and -not $u.StrongMFA)
                DaysSinceSignIn     = $u.DaysInactive
                StaleAccount        = $isStale
                ComplianceStatus    = $status
            })
        }
    }
    else {
        $mgContextCmd = Get-Command -Name 'Get-MgContext' -ErrorAction SilentlyContinue
        $mgContext = if ($mgContextCmd) { Get-MgContext } else { $null }

        if ($null -eq $mgContext -or [string]::IsNullOrWhiteSpace($mgContext.TenantId)) {
            throw "No active Microsoft Graph session found. Run 'Connect-MgGraph -Scopes `"User.Read.All`",`"UserAuthenticationMethod.Read.All`",`"AuditLog.Read.All`",`"Directory.Read.All`"' first, or pass -SimulateM365 for offline testing."
        }

        $requiredScopes = @('User.Read.All', 'UserAuthenticationMethod.Read.All', 'AuditLog.Read.All', 'Directory.Read.All')
        $grantedScopes  = @($mgContext.Scopes)
        $missingScopes  = @($requiredScopes | Where-Object { $_ -notin $grantedScopes })
        if ($missingScopes.Count -gt 0) {
            throw "Connected Graph session is missing required scopes: $($missingScopes -join ', '). Reconnect with all four required scopes."
        }

        Write-Host "Querying live Entra ID / M365 tenant ($($mgContext.TenantId))..." -ForegroundColor Cyan

        $adminIds = [System.Collections.Generic.HashSet[string]]::new()
        $roles = Get-MgDirectoryRole -All -ErrorAction Stop
        foreach ($role in $roles) {
            $members = Get-MgDirectoryRoleMember -DirectoryRoleId $role.Id -All -ErrorAction SilentlyContinue
            foreach ($m in $members) { [void]$adminIds.Add($m.Id) }
        }

        $strongODataTypes = @(
            '#microsoft.graph.microsoftAuthenticatorAuthenticationMethod',
            '#microsoft.graph.fido2AuthenticationMethod',
            '#microsoft.graph.windowsHelloForBusinessAuthenticationMethod',
            '#microsoft.graph.softwareOathAuthenticationMethod'
        )

        $users = Get-MgUser -All -Property 'Id,DisplayName,UserPrincipalName,AccountEnabled,SignInActivity' -ErrorAction Stop
        foreach ($user in $users) {
            $methods = Get-MgUserAuthenticationMethod -UserId $user.Id -ErrorAction SilentlyContinue
            $methodTypes = @($methods | ForEach-Object { $_.AdditionalProperties['@odata.type'] })

            $hasStrong = ($methodTypes | Where-Object { $_ -in $strongODataTypes }).Count -gt 0
            $hasPhone  = ('#microsoft.graph.phoneAuthenticationMethod' -in $methodTypes)
            $isAdmin   = $adminIds.Contains($user.Id)

            $lastSignIn = $user.SignInActivity.LastSignInDateTime
            $daysInactive = if ($null -ne $lastSignIn) {
                [math]::Round(((Get-Date) - [datetime]$lastSignIn).TotalDays, 0)
            }
            else { -1 }

            $isStale = ($daysInactive -eq -1 -or $daysInactive -ge $StaleAccountDays)

            $status = if (-not $user.AccountEnabled) { 'INFO - Disabled' }
                      elseif ($isAdmin -and -not $hasStrong) { 'FAIL - Admin Weak/Missing MFA (SMS/Phone Not Allowed)' }
                      elseif (-not $hasStrong -and -not $hasPhone) { 'FAIL - No MFA Registered' }
                      elseif ($isStale) { "REVIEW - Stale (>$StaleAccountDays Days)" }
                      else { 'PASS' }

            $m365Results.Add([PSCustomObject]@{
                TenantMode          = 'LIVE'
                UserPrincipalName   = $user.UserPrincipalName
                AccountEnabled      = $user.AccountEnabled
                IsPrivilegedAdmin   = $isAdmin
                StrongMFARegistered = $hasStrong
                SMSOrPhoneMFAOnly   = ($hasPhone -and -not $hasStrong)
                DaysSinceSignIn     = if ($daysInactive -eq -1) { 'Never' } else { $daysInactive }
                StaleAccount        = $isStale
                ComplianceStatus    = $status
            })
        }
    }

    $m365Results | Format-Table -AutoSize
    $m365Csv = Join-Path $OutputDirectory "M365_MFA_Audit_$timestamp.csv"
    $m365Results | Export-Csv -LiteralPath $m365Csv -NoTypeInformation -Encoding UTF8
    Write-Host "M365 MFA compliance report saved to: $m365Csv" -ForegroundColor Green
}
catch {
    Write-Warning "M365 compliance audit failed (Endpoint report was still preserved): $($_.Exception.Message)"
}
