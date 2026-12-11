# PS-SecurityComplianceAudit

Dual-layer Windows endpoint hardening and Microsoft 365 / Entra ID MFA compliance auditor with isolated report generation.

## Prerequisites & Permissions
- **Windows Endpoint Checks:** Built-in Windows cmdlets (`Get-MpComputerStatus`, `Get-NetFirewallProfile`, `Get-SmbServerConfiguration`). Run elevated for full local administrator group inspection.
- **Microsoft 365 / Entra ID Checks:** `Microsoft.Graph` PowerShell SDK (`Install-Module Microsoft.Graph -Scope CurrentUser`) connected with least-privilege read scopes:

    Connect-MgGraph -Scopes "User.Read.All", "UserAuthenticationMethod.Read.All", "AuditLog.Read.All", "Directory.Read.All"

## Usage

    # Live M365 tenant audit (fails safely if no active Graph session exists):
    .\Invoke-SecurityComplianceAudit.ps1 -StaleAccountDays 90

    # Local Windows endpoint audit + explicit offline M365 simulation:
    .\Invoke-SecurityComplianceAudit.ps1 -SimulateM365

## Sample Output (`Reports\EndpointSecurity_*.csv` & `Reports\M365_MFA_Audit_*.csv`)

    ComputerName Control                         CurrentValue             Status
    ------------ -------                         ------------             ------
    6IXTECH      Defender Real-Time Protection   True                     PASS
    6IXTECH      SMBv1 Protocol Disabled         EnableSMB1Protocol=False PASS
    6IXTECH      Built-in Guest Account Disabled Enabled=False            PASS

    TenantMode UserPrincipalName     IsPrivilegedAdmin StrongMFARegistered DaysSinceSignIn ComplianceStatus
    ---------- -----------------     ----------------- ------------------- --------------- ----------------
    SIMULATED  jsmith@corp.local     True              False               2               FAIL - Admin Weak/Missing MFA
    SIMULATED  mlin@corp.local       False             True                5               PASS
    SIMULATED  contractor@corp.local False             True                105             REVIEW - Stale (>90 Days)
