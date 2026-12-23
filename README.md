# Tenant review access

PowerShell setup for granting an existing reviewer account configuration-read access across Entra ID, Intune, Exchange Online, Purview, Teams, SharePoint and Defender.

The administrator supplies the tenant and reviewer identities at runtime. The script verifies those identities, checks published permissions, grants reviewer-specific delegated consent, assigns reader roles and creates workload reader-group memberships. Each stage records its changes and verification results in JSON.

## Requirements

- Windows and PowerShell 7.4 or later.
- A commercial-cloud tenant and an existing, enabled reviewer account in its directory.
- An administrator with active Global Administrator and the Role Management role in Exchange Online and Security and Compliance PowerShell.
- Microsoft Graph Command Line Tools and WindowsDefenderATP service principals already present in the tenant.

Install the setup modules:

```powershell
Install-Module Microsoft.Graph.Authentication -MinimumVersion 2.41.2 -Scope CurrentUser -Repository PSGallery
Install-Module ExchangeOnlineManagement -MinimumVersion 3.10.1 -Scope CurrentUser -Repository PSGallery
```

The administrator's Graph connection requests `DelegatedPermissionGrant.ReadWrite.All` and `RoleManagement.ReadWrite.Directory`, together with directory, organisation, application and user read scopes for verification.

## Run

Find the tenant ID and initial domain in Entra ID. For an external reviewer, use the object ID and UPN of their account in the target tenant.

Replace the example identities below with the values from that directory:

```powershell
$review = @{
    TenantId         = '11111111-1111-1111-1111-111111111111'
    InitialDomain    = 'example.onmicrosoft.com'
    ReviewerObjectId = '22222222-2222-2222-2222-222222222222'
    ReviewerUpn      = 'reviewer@example.onmicrosoft.com'
    AdministratorUpn = 'admin@example.onmicrosoft.com'
}

# Display the permission profile.
.\Grant-TenantReviewAccess.ps1 @review

# Preview the operation.
.\Grant-TenantReviewAccess.ps1 @review -Apply -WhatIf

# Confirm the grants and complete the sign-in prompts.
.\Grant-TenantReviewAccess.ps1 @review -Apply
```

The setup runs Directory, Exchange and Purview stages in separate PowerShell processes. Existing matching consent, reader roles and memberships are reused. Existing workload groups with different roles or descriptions produce an error for administrator review.

Results are saved in a new `Review-access-results-<timestamp>` directory beside the script. `-OutputDirectory` accepts an alternative new directory. Keep these receipts in the tenant's assessment records; they contain the runtime identities and grants.

## Access profile

Run the script without arguments to print the complete scope and role manifest as JSON. It defines 49 Microsoft Graph delegated read scopes and six Defender for Endpoint delegated read scopes.

| Area | Access |
|---|---|
| Entra ID | Global Reader, Security Reader and Teams Reader at tenant scope |
| Graph | Directory and targeting relationships, applications and consent, policies, PIM, governance, Intune, Windows 365, Global Secure Access, SharePoint settings, records, Teams, Secure Score and selected Defender configuration APIs |
| Defender for Endpoint | Machine inventory, security-configuration and baseline assessments, vulnerabilities, recommendations and scores |
| Exchange | `Assessment-Exchange-Readers`: View-Only Configuration, View-Only Recipients, Security Reader and View-Only Audit Logs |
| Purview | `Assessment-Purview-Readers`: Sensitivity Label Reader, View-Only Retention Management, View-Only DLP Compliance Management, View-Only Record Management, View-Only IB Compliance Management, View-Only Device Management, View-Only Recipients, Compliance Manager Reader and View-Only Audit Logs |

Delegated API consent applies to the reviewer through Microsoft Graph Command Line Tools. Workload PowerShell connections use their native clients and the assigned workload roles.

The administrator should check configuration reads using fresh reviewer sessions after setup. API availability, licensing, workload RBAC and support for external accounts affect collection coverage. Teams Reader documents admin-centre access; individual Teams PowerShell commands require verification in the target tenant. Review the required command set before using this profile for an assessment.

Azure configuration collection requires a separately managed Azure Reader assignment at the assessment scope.

## Lifecycle

### Setup update (version 1.0.1)

Version 1.0.1 removes the organisation and initial-domain lookup. Setup uses the supplied tenant ID and reviewer object ID to target the grants. The initial domain is used to connect to Exchange and Purview.

Replace the script with the current version and rerun the same setup command. The new run writes a fresh results directory.

The Entra assignments and workload memberships remain active until removed. Use the JSON receipts to review and remove assessment-specific assignments and consent when the engagement ends. Preserve grants and memberships used by other work.

If a stage fails, inspect its JSON receipt, correct the reported prerequisite and rerun the setup command. Earlier completed stages are retained and checked on the next run.

## Tests

Tests use mocks for cloud operations:

```powershell
Import-Module Pester -MinimumVersion 5.7.1
$result = Invoke-Pester -Path .\tests -PassThru
if ($result.FailedCount) { throw "$($result.FailedCount) tests failed" }
```

## References

- [Entra reader-role permissions](https://learn.microsoft.com/entra/identity/role-based-access-control/permissions-reference)
- [Graph permissions reference](https://learn.microsoft.com/graph/permissions-reference)
- [Delegated consent grants](https://learn.microsoft.com/graph/api/oauth2permissiongrant-post)
- [Exchange and Purview role groups](https://learn.microsoft.com/powershell/module/exchangepowershell/new-rolegroup)
- [Purview and Defender for Office 365 permissions](https://learn.microsoft.com/defender-office-365/scc-permissions)
- [Teams administrator roles](https://learn.microsoft.com/microsoftteams/using-admin-roles)
