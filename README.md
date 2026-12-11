# PS-SecurityComplianceAudit

Dual-layer Windows endpoint hardening and Microsoft 365 / Entra ID MFA compliance auditor.

## Prerequisites (Live M365 Tenant Mode)
Before running against a live tenant, connect with least-privilege read scopes (`AuditLog.Read.All` is required to read `SignInActivity` for `-StaleAccountDays`):

    Connect-MgGraph -Scopes "User.Read.All", "UserAuthenticationMethod.Read.All", "AuditLog.Read.All", "Directory.Read.All"

## Usage

    # Run against a live M365 tenant (stops with an error if not connected to Graph):
    .\Invoke-SecurityComplianceAudit.ps1 -StaleAccountDays 90

    # Run local Windows endpoint checks + explicit offline M365 simulation:
    .\Invoke-SecurityComplianceAudit.ps1 -SimulateM365
