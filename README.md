# PS-SecurityComplianceAudit

Dual-layer Windows endpoint hardening and Microsoft 365 / Entra ID MFA compliance auditor with isolated report generation.

## Prerequisites & Permissions
- **OS & PowerShell:** Windows 10 / 11 or Windows Server 2016+ running Windows PowerShell 5.1 or PowerShell 7+.
- **Windows Endpoint Checks:** Built-in Windows cmdlets (`Get-MpComputerStatus`, `Get-NetFirewallProfile`, `Get-SmbServerConfiguration`). Run in an **elevated (Administrator)** session so SMBv1 configuration and full local Administrators membership can be queried (unelevated runs report SMBv1 as `REVIEW`).
- **Microsoft 365 / Entra ID Checks:**
  - `Microsoft.Graph` PowerShell SDK (`Install-Module Microsoft.Graph -Scope CurrentUser`).
  - **Microsoft Entra ID P1 or P2** license on the tenant to query `SignInActivity` for `-StaleAccountDays`.
  - *Note:* Role checks inspect currently **active** directory role assignments via `Get-MgDirectoryRole` (inactive PIM-eligible assignments are not flagged).
  - Connect with all four least-privilege read scopes before running live:

    Connect-MgGraph -Scopes "User.Read.All", "UserAuthenticationMethod.Read.All", "AuditLog.Read.All", "Directory.Read.All"

## Usage

    # Live M365 tenant audit (validates active Graph session and required scopes):
    .\Invoke-SecurityComplianceAudit.ps1 -StaleAccountDays 90

    # Local Windows endpoint audit + explicit offline M365 simulation:
    .\Invoke-SecurityComplianceAudit.ps1 -SimulateM365

## Sample Output (`Reports\EndpointSecurity_*.csv` & `Reports\M365_MFA_Audit_*.csv`)

<img width="1917" height="977" alt="Security compliance Audit" src="https://github.com/user-attachments/assets/daed7ebb-eb43-4685-be0d-7014ed464bb7" />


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
