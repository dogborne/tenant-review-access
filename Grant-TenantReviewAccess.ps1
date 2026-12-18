#requires -Version 7.4
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [switch]$Apply,
    [guid]$TenantId = [guid]::Empty,
    [string]$InitialDomain,
    [guid]$ReviewerObjectId = [guid]::Empty,
    [string]$ReviewerUpn,
    [string]$AdministratorUpn,
    [string]$OutputDirectory,
    [Parameter(DontShow)][ValidateSet('All', 'Directory', 'Exchange', 'Purview')]
    [string]$Stage = 'All'
)

$ErrorActionPreference = 'Stop'

function Get-ReviewAccessProfile {
    [pscustomobject]@{
        Version = '1.0'
        TenantId = $TenantId.ToString()
        InitialDomain = $InitialDomain
        ReviewerObjectId = $ReviewerObjectId.ToString()
        ReviewerUpn = $ReviewerUpn
        ClientAppId = '14d82eec-204b-4c2f-b7e8-296a70dab67e'
        ClientName = 'Microsoft Graph Command Line Tools'
        Resources = @(
            [pscustomobject]@{
                AppId = '00000003-0000-0000-c000-000000000000'
                Name = 'Microsoft Graph'
                Scopes = @(
                    'User.Read', 'Organization.Read.All', 'Domain.Read.All',
                    'Directory.Read.All', 'User.Read.All', 'Group.Read.All',
                    'GroupMember.Read.All', 'Member.Read.Hidden', 'Device.Read.All',
                    'Application.Read.All', 'DelegatedPermissionGrant.Read.All',
                    'Policy.Read.All', 'RoleManagement.Read.Directory',
                    'RoleManagementPolicy.Read.Directory',
                    'RoleEligibilitySchedule.Read.Directory', 'RoleAssignmentSchedule.Read.Directory',
                    'PrivilegedAccess.Read.AzureADGroup',
                    'PrivilegedEligibilitySchedule.Read.AzureADGroup',
                    'PrivilegedAssignmentSchedule.Read.AzureADGroup',
                    'RoleManagementPolicy.Read.AzureADGroup',
                    'AccessReview.Read.All', 'EntitlementManagement.Read.All',
                    'LifecycleWorkflows.Read.All', 'Synchronization.Read.All',
                    'DeviceManagementConfiguration.Read.All', 'DeviceManagementApps.Read.All',
                    'DeviceManagementRBAC.Read.All', 'DeviceManagementManagedDevices.Read.All',
                    'DeviceManagementServiceConfig.Read.All', 'DeviceManagementScripts.Read.All',
                    'DeviceManagementCloudCA.Read.All', 'DeviceManagementDeploymentPlans.Read.All',
                    'CloudPC.Read.All', 'NetworkAccess.Read.All', 'NetworkAccessPolicy.Read.All',
                    'SharePointTenantSettings.Read.All', 'RecordsManagement.Read.All', 'SecurityEvents.Read.All',
                    'Team.ReadBasic.All', 'TeamSettings.Read.All', 'TeamMember.Read.All',
                    'TeamsAppInstallation.ReadForTeam', 'AppCatalog.Read.All',
                    'TeamworkAppSettings.Read.All', 'TeamworkDevice.Read.All',
                    'TeamsUserConfiguration.Read.All', 'RoleManagement.Read.Defender',
                    'SecurityIdentitiesSensors.Read.All', 'SecurityIdentitiesHealth.Read.All'
                )
            }
            [pscustomobject]@{
                AppId = 'fc780465-2017-40d4-a0c5-307022471b92'
                Name = 'WindowsDefenderATP'
                Scopes = @(
                    'Machine.Read', 'SecurityConfiguration.Read',
                    'SecurityBaselinesAssessment.Read', 'Vulnerability.Read',
                    'SecurityRecommendation.Read', 'Score.Read'
                )
            }
        )
        DirectoryRoles = @(
            [pscustomobject]@{ Name = 'Global Reader'; TemplateId = 'f2ef992c-3afb-46b9-b7cf-a126ee74c451' }
            [pscustomobject]@{ Name = 'Security Reader'; TemplateId = '5d6b6bb7-de71-4623-b4af-96380a352509' }
            [pscustomobject]@{ Name = 'Teams Reader'; TemplateId = '1076ac91-f3d9-41a7-a339-dcdf5f480acc' }
        )
        ExchangeGroup = 'Assessment-Exchange-Readers'
        ExchangeRoles = @('View-Only Configuration', 'View-Only Recipients', 'Security Reader', 'View-Only Audit Logs')
        PurviewGroup = 'Assessment-Purview-Readers'
        PurviewRoles = @(
            'Sensitivity Label Reader', 'View-Only Retention Management',
            'View-Only DLP Compliance Management', 'View-Only Record Management',
            'View-Only IB Compliance Management', 'View-Only Device Management',
            'View-Only Recipients', 'Compliance Manager Reader', 'View-Only Audit Logs'
        )
    }
}

function Get-ReviewGraphCollection {
    param([Parameter(Mandatory)][string]$Uri)
    if ($Uri.StartsWith('/v1.0/')) { $Uri = "https://graph.microsoft.com$Uri" }
    $initial = [uri]$Uri
    $visited = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $items = [Collections.Generic.List[object]]::new()
    do {
        $page = [uri]$Uri
        if ($page.Scheme -cne 'https' -or $page.Host -cne 'graph.microsoft.com' -or
            -not $page.IsDefaultPort -or $page.UserInfo -or $page.Fragment -or
            $page.AbsolutePath -cne $initial.AbsolutePath -or
            -not $page.AbsolutePath.StartsWith('/v1.0/') -or
            -not $visited.Add($Uri) -or $visited.Count -gt 1000) {
            throw 'Graph pagination URL failed validation.'
        }
        $response = Invoke-MgGraphRequest -Method GET -Uri $Uri -OutputType PSObject
        if ($null -eq $response -or $null -eq $response.PSObject.Properties['value']) {
            throw "Expected a Graph collection: $Uri"
        }
        foreach ($item in $response.value) { $items.Add($item) }
        $Uri = [string]$response.'@odata.nextLink'
    } while ($Uri)
    $items.ToArray()
}

function Get-ReviewServicePrincipal {
    param([Parameter(Mandatory)][guid]$AppId)
    $filter = [uri]::EscapeDataString("appId eq '$AppId'")
    $items = @(Get-ReviewGraphCollection "/v1.0/servicePrincipals?`$filter=$filter&`$select=id,appId,displayName,accountEnabled,oauth2PermissionScopes")
    if ($items.Count -ne 1 -or $items[0].appId -ne $AppId.ToString() -or -not $items[0].accountEnabled) {
        throw "Expected one enabled service principal for application $AppId."
    }
    $items[0]
}

function Assert-ReviewGraphIdentity {
    param([Parameter(Mandatory)]$Profile, [Parameter(Mandatory)][string]$ExpectedAdministratorUpn)
    $context = Get-MgContext
    if ($context.TenantId -ne $Profile.TenantId -or $context.AuthType -ne 'Delegated' -or
        $context.ClientId -ne $Profile.ClientAppId) {
        throw 'Sign in to the target tenant using the delegated Microsoft Graph Command Line Tools client.'
    }
    $organisation = @(Get-ReviewGraphCollection '/v1.0/organization?$select=id,verifiedDomains')
    if ($organisation.Count -ne 1 -or $organisation[0].id -ne $Profile.TenantId -or
        @($organisation[0].verifiedDomains | Where-Object {
            $_.name -eq $Profile.InitialDomain -and $_.isInitial -and $_.isVerified
        }).Count -ne 1) {
        throw 'Target tenant and initial-domain verification failed.'
    }
    $reviewer = Invoke-MgGraphRequest -Method GET -OutputType PSObject `
        -Uri "https://graph.microsoft.com/v1.0/users/$($Profile.ReviewerObjectId)?`$select=id,userPrincipalName,accountEnabled"
    if ($reviewer.id -ne $Profile.ReviewerObjectId -or
        $reviewer.userPrincipalName -ine $Profile.ReviewerUpn -or -not $reviewer.accountEnabled) {
        throw 'The target user differs from the specified reviewer.'
    }
    $administrator = Invoke-MgGraphRequest -Method GET -OutputType PSObject `
        -Uri 'https://graph.microsoft.com/v1.0/me?$select=id,userPrincipalName'
    if ($administrator.id -eq $Profile.ReviewerObjectId -or
        $administrator.userPrincipalName -ine $ExpectedAdministratorUpn) {
        throw 'Sign in with the specified tenant administrator account.'
    }
    $roles = @(Get-ReviewGraphCollection '/v1.0/me/transitiveMemberOf/microsoft.graph.directoryRole?$select=roleTemplateId')
    if ('62e90394-69f5-4237-9190-012177145e10' -notin @($roles.roleTemplateId)) {
        throw 'Activate Global Administrator for the customer setup session.'
    }
}

function Get-ReviewConsentPlan {
    param(
        [Parameter(Mandatory)]$Profile,
        [Parameter(Mandatory)]$Client,
        [Parameter(Mandatory)]$Resource
    )
    $published = Get-ReviewServicePrincipal $Resource.AppId
    foreach ($scope in $Resource.Scopes) {
        if ($scope -notmatch '\.Read(?:\.|$|For|Basic)' -or $scope -match '\.(?:ReadWrite|Write|Manage|Send|Delete)') {
            throw "Reviewer permission must be a read scope: $scope"
        }
        if (@($published.oauth2PermissionScopes | Where-Object {
            $_.value -ceq $scope -and $_.isEnabled
        }).Count -ne 1) {
            throw "Published delegated permission is unavailable: $($Resource.Name)/$scope"
        }
    }
    $filter = [uri]::EscapeDataString("clientId eq '$($Client.id)' and resourceId eq '$($published.id)'")
    $grants = @(Get-ReviewGraphCollection "/v1.0/oauth2PermissionGrants?`$filter=$filter")
    $personal = @($grants | Where-Object {
        $_.consentType -eq 'Principal' -and $_.principalId -eq $Profile.ReviewerObjectId
    })
    if ($personal.Count -gt 1) { throw 'Duplicate reviewer-specific consent grants require reconciliation.' }
    $effective = @($grants | Where-Object {
        $_.consentType -eq 'AllPrincipals' -or
        ($_.consentType -eq 'Principal' -and $_.principalId -eq $Profile.ReviewerObjectId)
    } | ForEach-Object { $_.scope -split '\s+' } | Where-Object { $_ } | Sort-Object -Unique)
    [pscustomobject]@{
        ResourceName = $Resource.Name
        ResourceId = $published.id
        ClientId = $Client.id
        Grant = $(if ($personal.Count) { $personal[0] } else { $null })
        RequiredScopes = @($Resource.Scopes)
        MissingScopes = @($Resource.Scopes | Where-Object { $_ -notin $effective })
    }
}

function Add-ReviewReceipt {
    param([Parameter(Mandatory)][string]$Action, [Parameter(Mandatory)]$Details)
    $script:ReviewReceipts.Add([pscustomobject]@{
        TimeUtc = [datetime]::UtcNow.ToString('o')
        Stage = $script:ReviewStage
        Action = $Action
        Details = $Details
    })
    $script:ReviewReceipts.ToArray() | ConvertTo-Json -Depth 15 |
        Set-Content -LiteralPath $script:ReviewReceiptPath -Encoding utf8
}

function Set-ReviewConsent {
    param([Parameter(Mandatory)]$Profile, [Parameter(Mandatory)]$Plan)
    if ($Plan.MissingScopes.Count -eq 0) {
        Add-ReviewReceipt 'Consent already available' @{ Resource = $Plan.ResourceName }
        return
    }
    if ($null -eq $Plan.Grant) {
        $body = @{
            clientId = $Plan.ClientId
            resourceId = $Plan.ResourceId
            consentType = 'Principal'
            principalId = $Profile.ReviewerObjectId
            scope = ($Plan.MissingScopes -join ' ')
        }
        $grant = Invoke-MgGraphRequest -Method POST -OutputType PSObject `
            -Uri 'https://graph.microsoft.com/v1.0/oauth2PermissionGrants' `
            -ContentType 'application/json' -Body ($body | ConvertTo-Json)
    } else {
        $uri = "https://graph.microsoft.com/v1.0/oauth2PermissionGrants/$($Plan.Grant.id)"
        $current = Invoke-MgGraphRequest -Method GET -Uri $uri -OutputType PSObject
        if ($current.clientId -ne $Plan.ClientId -or $current.resourceId -ne $Plan.ResourceId -or
            $current.consentType -ne 'Principal' -or $current.principalId -ne $Profile.ReviewerObjectId) {
            throw 'The existing consent grant changed identity.'
        }
        $scopes = @(@($current.scope -split '\s+') + $Plan.MissingScopes |
            Where-Object { $_ } | Sort-Object -Unique)
        $null = Invoke-MgGraphRequest -Method PATCH -Uri $uri `
            -ContentType 'application/json' -Body (@{ scope = $scopes -join ' ' } | ConvertTo-Json)
        $grant = Invoke-MgGraphRequest -Method GET -Uri $uri -OutputType PSObject
    }
    if ($grant.consentType -ne 'Principal' -or $grant.principalId -ne $Profile.ReviewerObjectId -or
        $grant.clientId -ne $Plan.ClientId -or $grant.resourceId -ne $Plan.ResourceId -or
        @($Plan.MissingScopes | Where-Object { $_ -notin ($grant.scope -split '\s+') }).Count) {
        throw "Consent verification failed for $($Plan.ResourceName)."
    }
    Add-ReviewReceipt 'Granted reviewer consent' @{
        Resource = $Plan.ResourceName; GrantId = $grant.id
        ReviewerObjectId = $Profile.ReviewerObjectId; AddedScopes = $Plan.MissingScopes
    }
}

function Set-ReviewDirectoryRoles {
    param([Parameter(Mandatory)]$Profile, [Parameter(Mandatory)][object[]]$Definitions)
    $filter = [uri]::EscapeDataString("principalId eq '$($Profile.ReviewerObjectId)'")
    $assignments = @(Get-ReviewGraphCollection "/v1.0/roleManagement/directory/roleAssignments?`$filter=$filter")
    $inherited = @(Get-ReviewGraphCollection "/v1.0/users/$($Profile.ReviewerObjectId)/transitiveMemberOf/microsoft.graph.directoryRole?`$select=roleTemplateId")
    foreach ($definition in $Definitions) {
        $existing = @($assignments | Where-Object {
            $_.roleDefinitionId -eq $definition.id -and $_.directoryScopeId -eq '/'
        })
        if ($existing.Count -or $definition.templateId -in @($inherited.roleTemplateId)) {
            Add-ReviewReceipt 'Directory role already available' @{ Role = $definition.displayName }
            continue
        }
        $body = @{
            principalId = $Profile.ReviewerObjectId
            roleDefinitionId = $definition.id
            directoryScopeId = '/'
        }
        $assignment = Invoke-MgGraphRequest -Method POST -OutputType PSObject `
            -Uri 'https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignments' `
            -ContentType 'application/json' -Body ($body | ConvertTo-Json)
        $verified = Invoke-MgGraphRequest -Method GET -OutputType PSObject `
            -Uri "https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignments/$($assignment.id)"
        if ($verified.principalId -ne $Profile.ReviewerObjectId -or
            $verified.roleDefinitionId -ne $definition.id -or $verified.directoryScopeId -ne '/') {
            throw "Directory role verification failed: $($definition.displayName)"
        }
        Add-ReviewReceipt 'Assigned directory role' @{
            Role = $definition.displayName; AssignmentId = $assignment.id
            ReviewerObjectId = $Profile.ReviewerObjectId; Scope = '/'
        }
    }
}

function Invoke-ReviewDirectorySetup {
    param([Parameter(Mandatory)]$Profile, [Parameter(Mandatory)][string]$AdminUpn)
    Import-Module Microsoft.Graph.Authentication -MinimumVersion 2.41.2
    $null = Connect-MgGraph -TenantId $Profile.TenantId -ClientId $Profile.ClientAppId `
        -ContextScope Process -NoWelcome -Scopes @(
            'User.Read', 'User.Read.All', 'Directory.Read.All', 'Organization.Read.All', 'Application.Read.All',
            'DelegatedPermissionGrant.ReadWrite.All', 'RoleManagement.ReadWrite.Directory'
        )
    try {
        Assert-ReviewGraphIdentity $Profile $AdminUpn
        $client = Get-ReviewServicePrincipal $Profile.ClientAppId
        $plans = @($Profile.Resources | ForEach-Object { Get-ReviewConsentPlan $Profile $client $_ })
        $definitions = @(
            foreach ($role in $Profile.DirectoryRoles) {
                $definition = Invoke-MgGraphRequest -Method GET -OutputType PSObject `
                    -Uri "https://graph.microsoft.com/v1.0/roleManagement/directory/roleDefinitions/$($role.TemplateId)"
                if (-not $definition.isBuiltIn -or $definition.templateId -ne $role.TemplateId -or
                    $definition.displayName -cne $role.Name) {
                    throw "Built-in reader role validation failed: $($role.Name)"
                }
                $definition
            }
        )
        foreach ($plan in $plans) { Set-ReviewConsent $Profile $plan }
        Set-ReviewDirectoryRoles $Profile $definitions
        foreach ($resource in $Profile.Resources) {
            $verified = Get-ReviewConsentPlan $Profile $client $resource
            if ($verified.MissingScopes.Count) { throw "Final consent verification failed: $($resource.Name)" }
        }
        Add-ReviewReceipt 'Directory setup verified' @{
            TenantId = $Profile.TenantId; ReviewerObjectId = $Profile.ReviewerObjectId
        }
    } finally { $null = Disconnect-MgGraph }
}

function Assert-ReviewExchangeIdentity {
    param(
        [Parameter(Mandatory)]$Profile,
        [Parameter(Mandatory)][string]$AdminUpn,
        [Parameter(Mandatory)][ValidateSet('Exchange', 'Purview')][string]$Workload
    )
    $connections = @(Get-ConnectionInformation -ErrorAction Stop | Where-Object State -eq 'Connected')
    if ($connections.Count -ne 1 -or [string]$connections[0].TenantID -ne $Profile.TenantId -or
        $connections[0].UserPrincipalName -ine $AdminUpn) {
        throw 'Exchange/Purview connection differs from the specified administrator and tenant.'
    }
    if ($Workload -eq 'Exchange') {
        $reviewer = Get-User -Identity $Profile.ReviewerObjectId -ErrorAction Stop
        if ([string]$reviewer.ExternalDirectoryObjectId -ne $Profile.ReviewerObjectId) {
            throw 'Exchange resolved a different reviewer.'
        }
    }
}

function Set-ReviewRoleGroup {
    param(
        [Parameter(Mandatory)]$Profile,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string[]]$Roles
    )
    $description = "Tenant configuration review; tenant=$($Profile.TenantId); reviewer=$($Profile.ReviewerObjectId)"
    foreach ($role in $Roles) {
        $resolved = Get-ManagementRole -Identity $role -ErrorAction Stop
        if ([string]$resolved.Name -cne $role) { throw "Workload role validation failed: $role" }
    }
    $groups = @(Get-RoleGroup -Filter "Name -eq '$Name'" -ErrorAction Stop)
    if ($groups.Count -gt 1) { throw "Ambiguous role group: $Name" }
    if ($groups.Count) {
        $group = $groups[0]
        if ([string]$group.Description -cne $description -or
            @(Compare-Object @($Roles | Sort-Object) @($group.Roles | ForEach-Object { [string]$_ } | Sort-Object)).Count) {
            throw "Existing role group differs from this access profile: $Name"
        }
    } else {
        $group = New-RoleGroup -Name $Name -Description $description -Roles $Roles -ErrorAction Stop
        Add-ReviewReceipt 'Created configuration-reader role group' @{ Name = $Name; Roles = $Roles }
    }
    $members = @(Get-RoleGroupMember -Identity $group.Identity -ResultSize Unlimited -ErrorAction Stop)
    if ($Profile.ReviewerObjectId -notin @($members | ForEach-Object { [string]$_.ExternalDirectoryObjectId })) {
        Add-RoleGroupMember -Identity $group.Identity -Member $Profile.ReviewerObjectId -ErrorAction Stop
        Add-ReviewReceipt 'Added reviewer to role group' @{
            Group = $Name; ReviewerObjectId = $Profile.ReviewerObjectId
        }
    }
    $verifiedGroup = Get-RoleGroup -Identity $group.Identity -ErrorAction Stop
    $verifiedMembers = @(Get-RoleGroupMember -Identity $group.Identity -ResultSize Unlimited -ErrorAction Stop)
    if (@(Compare-Object @($Roles | Sort-Object) @($verifiedGroup.Roles | ForEach-Object { [string]$_ } | Sort-Object)).Count -or
        $Profile.ReviewerObjectId -notin @($verifiedMembers | ForEach-Object { [string]$_.ExternalDirectoryObjectId })) {
        throw "Role group verification failed: $Name"
    }
    Add-ReviewReceipt 'Workload role group verified' @{ Group = $Name; Roles = $Roles }
}

function Invoke-ReviewWorkloadSetup {
    param(
        [Parameter(Mandatory)]$Profile,
        [Parameter(Mandatory)][string]$AdminUpn,
        [Parameter(Mandatory)][ValidateSet('Exchange', 'Purview')][string]$Workload
    )
    Import-Module ExchangeOnlineManagement -MinimumVersion 3.10.1
    $connection = @{
        UserPrincipalName = $AdminUpn
        Organization = $Profile.InitialDomain
        AzureADAuthorizationEndpointUri = "https://login.microsoftonline.com/$($Profile.TenantId)"
        ShowBanner = $false
        ErrorAction = 'Stop'
    }
    if ($Workload -eq 'Exchange') { Connect-ExchangeOnline @connection } else { Connect-IPPSSession @connection }
    try {
        Assert-ReviewExchangeIdentity $Profile $AdminUpn $Workload
        if ($Workload -eq 'Exchange') {
            Set-ReviewRoleGroup $Profile $Profile.ExchangeGroup $Profile.ExchangeRoles
        } else {
            Set-ReviewRoleGroup $Profile $Profile.PurviewGroup $Profile.PurviewRoles
        }
    } finally { Disconnect-ExchangeOnline -Confirm:$false -ErrorAction Stop }
}

function Invoke-ReviewAccessSetup {
    param(
        [Parameter(Mandatory)]$Profile,
        [Parameter(Mandatory)][string]$AdminUpn,
        [Parameter(Mandatory)][string]$SetupStage,
        [Parameter(Mandatory)][string]$ResultDirectory
    )
    $script:ReviewStage = $SetupStage
    $script:ReviewReceipts = [Collections.Generic.List[object]]::new()
    $script:ReviewReceiptPath = Join-Path $ResultDirectory "$SetupStage.json"
    try {
        Add-ReviewReceipt 'Starting setup' @{
            TenantId = $Profile.TenantId; ReviewerObjectId = $Profile.ReviewerObjectId
            AdministratorUpn = $AdminUpn; ProfileVersion = $Profile.Version
        }
        switch ($SetupStage) {
            'Directory' { Invoke-ReviewDirectorySetup $Profile $AdminUpn }
            'Exchange' { Invoke-ReviewWorkloadSetup $Profile $AdminUpn 'Exchange' }
            'Purview' { Invoke-ReviewWorkloadSetup $Profile $AdminUpn 'Purview' }
            default { throw "Unknown setup stage: $SetupStage" }
        }
        Add-ReviewReceipt 'Stage completed' @{ Stage = $SetupStage }
    } catch {
        Add-ReviewReceipt 'Setup failed' @{
            Message = $_.Exception.Message; ErrorId = $_.FullyQualifiedErrorId
        }
        throw
    }
}

if ($MyInvocation.InvocationName -ne '.') {
    $profile = Get-ReviewAccessProfile
    if (-not $Apply) {
        $profile | ConvertTo-Json -Depth 12
        return
    }
    if ($TenantId -eq [guid]::Empty -or $ReviewerObjectId -eq [guid]::Empty) {
        throw 'Specify TenantId and ReviewerObjectId as non-empty GUIDs.'
    }
    if ($InitialDomain -notmatch '^[a-z0-9][a-z0-9-]*\.onmicrosoft\.com$') {
        throw 'Specify the tenant initial domain, for example example.onmicrosoft.com.'
    }
    if ($ReviewerUpn -notmatch '^[^@\s]+@[^@\s]+$') {
        throw 'Specify the reviewer UPN from the target tenant directory.'
    }
    if (-not $AdministratorUpn) { $AdministratorUpn = Read-Host 'Tenant administrator UPN' }
    if ($AdministratorUpn -notmatch '^[^@\s]+@[^@\s]+$') { throw 'Enter the tenant administrator UPN.' }
    if (-not $OutputDirectory) {
        $OutputDirectory = Join-Path $PSScriptRoot "Review-access-results-$([datetime]::UtcNow.ToString('yyyyMMddTHHmmssfffffffZ'))"
    }
    $OutputDirectory = [IO.Path]::GetFullPath($OutputDirectory)
    if ($Stage -eq 'All') {
        Write-Host "Tenant: $($profile.TenantId); reviewer: $($profile.ReviewerUpn)"
        Write-Host "Directory roles: $($profile.DirectoryRoles.Name -join ', ')"
        foreach ($resource in $profile.Resources) {
            Write-Host "$($resource.Name) delegated read scopes:"
            $resource.Scopes | ForEach-Object { Write-Host "  $_" }
        }
        Write-Host "Exchange reader roles: $($profile.ExchangeRoles -join ', ')"
        Write-Host "Purview reader roles: $($profile.PurviewRoles -join ', ')"
        if (-not $PSCmdlet.ShouldProcess(
            "$($profile.TenantId)/$($profile.ReviewerUpn)",
            'Grant the displayed reader roles, reviewer-specific delegated consent and workload reader-group memberships'
        )) { return }
        foreach ($module in @(
            @{ Name = 'Microsoft.Graph.Authentication'; Version = [version]'2.41.2' }
            @{ Name = 'ExchangeOnlineManagement'; Version = [version]'3.10.1' }
        )) {
            if (@(Get-Module -ListAvailable -Name $module.Name |
                Where-Object Version -GE $module.Version).Count -eq 0) {
                throw "Install the prerequisite, then rerun: Install-Module $($module.Name) -MinimumVersion $($module.Version) -Scope CurrentUser -Repository PSGallery"
            }
        }
        if (Test-Path -LiteralPath $OutputDirectory) { throw 'Choose a new results directory for this run.' }
        $null = New-Item -ItemType Directory -Path $OutputDirectory
        $profile | ConvertTo-Json -Depth 12 |
            Set-Content -LiteralPath (Join-Path $OutputDirectory 'access-profile.json') -Encoding utf8
        foreach ($setupStage in @('Directory', 'Exchange', 'Purview')) {
            & (Join-Path $PSHOME 'pwsh.exe') -NoLogo -NoProfile -File $PSCommandPath `
                -Apply -Stage $setupStage -AdministratorUpn $AdministratorUpn `
                -TenantId $TenantId -InitialDomain $InitialDomain `
                -ReviewerObjectId $ReviewerObjectId -ReviewerUpn $ReviewerUpn `
                -OutputDirectory $OutputDirectory -Confirm:$false
            if ($LASTEXITCODE -ne 0) {
                throw "$setupStage setup failed. Results: $OutputDirectory. Resolve the reported error and rerun the script."
            }
        }
        Write-Host "Reader grants verified. Results: $OutputDirectory"
        Write-Host 'The reviewer can now sign in with fresh workload sessions and verify configuration-read access.'
    } else {
        if (-not (Test-Path -LiteralPath $OutputDirectory -PathType Container)) {
            throw 'The parent setup must create the results directory.'
        }
        if ($PSCmdlet.ShouldProcess("$($profile.TenantId)/$($profile.ReviewerUpn)", "Apply $Stage reader access")) {
            Invoke-ReviewAccessSetup $profile $AdministratorUpn $Stage $OutputDirectory
        }
    }
}
