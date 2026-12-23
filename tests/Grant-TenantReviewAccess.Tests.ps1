BeforeAll {
    $script:accessScript = Join-Path (Split-Path $PSScriptRoot -Parent) 'Grant-TenantReviewAccess.ps1'
    . $script:accessScript

    function Invoke-MgGraphRequest { param($Method, $Uri, $OutputType, $Body, $ContentType) throw 'Unexpected live Graph call.' }
    function Get-MgContext { throw 'Unexpected live Graph context.' }
    function Get-ManagementRole { param($Identity) throw 'Unexpected live workload role call.' }
    function Get-RoleGroup { param($Identity, $Filter) throw 'Unexpected live role-group call.' }
    function New-RoleGroup { param($Name, $Description, $Roles) throw 'Unexpected live role-group creation.' }
    function Get-RoleGroupMember { param($Identity, $ResultSize) throw 'Unexpected live membership read.' }
    function Add-RoleGroupMember { param($Identity, $Member) throw 'Unexpected live membership write.' }

    $script:profile = Get-ReviewAccessProfile
    $script:profile.TenantId = '11111111-1111-1111-1111-111111111111'
    $script:profile.InitialDomain = 'example.onmicrosoft.com'
    $script:profile.ReviewerObjectId = '22222222-2222-2222-2222-222222222222'
    $script:profile.ReviewerUpn = 'reviewer@example.onmicrosoft.com'
}

Describe 'Administrator-run script entry points' {
    It 'prints a plan without connecting or creating a results directory' {
        $directory = Join-Path $TestDrive 'preview'
        $result = & $script:accessScript -OutputDirectory $directory | ConvertFrom-Json
        $result.Resources.Scopes.Count | Should -BeGreaterThan 0
        Test-Path -LiteralPath $directory | Should -BeFalse
    }

    It 'honours WhatIf before creating output or starting a setup stage' {
        $directory = Join-Path $TestDrive 'whatif'
        & $script:accessScript -Apply -AdministratorUpn 'admin@example.onmicrosoft.com' `
            -TenantId $script:profile.TenantId -InitialDomain $script:profile.InitialDomain `
            -ReviewerObjectId $script:profile.ReviewerObjectId -ReviewerUpn $script:profile.ReviewerUpn `
            -OutputDirectory $directory -WhatIf
        Test-Path -LiteralPath $directory | Should -BeFalse
    }

    It 'uses the supplied tenant and reviewer identities in the preview' {
        $result = & $script:accessScript -TenantId $script:profile.TenantId `
            -InitialDomain $script:profile.InitialDomain `
            -ReviewerObjectId $script:profile.ReviewerObjectId `
            -ReviewerUpn $script:profile.ReviewerUpn | ConvertFrom-Json
        $result.TenantId | Should -Be $script:profile.TenantId
        $result.InitialDomain | Should -Be $script:profile.InitialDomain
        $result.ReviewerObjectId | Should -Be $script:profile.ReviewerObjectId
        $result.ReviewerUpn | Should -Be $script:profile.ReviewerUpn
    }

    It 'requires explicit identities before applying any grants' {
        $directory = Join-Path $TestDrive 'missing-identities'
        { & $script:accessScript -Apply -OutputDirectory $directory -Confirm:$false } |
            Should -Throw '*Specify TenantId and ReviewerObjectId*'
        Test-Path -LiteralPath $directory | Should -BeFalse
    }

    It 'rejects a malformed initial domain before starting setup' {
        $directory = Join-Path $TestDrive 'invalid-domain'
        { & $script:accessScript -Apply -TenantId $script:profile.TenantId `
            -ReviewerObjectId $script:profile.ReviewerObjectId `
            -ReviewerUpn $script:profile.ReviewerUpn -InitialDomain 'invalid.example' `
            -OutputDirectory $directory -Confirm:$false } |
            Should -Throw '*Specify the tenant initial domain*'
        Test-Path -LiteralPath $directory | Should -BeFalse
    }
}

Describe 'Graph pagination boundary' {
    It 'follows complete same-path pagination' {
        Mock Invoke-MgGraphRequest {
            if ($Uri -match 'skiptoken') {
                [pscustomobject]@{ value = @([pscustomobject]@{ id = 'second' }) }
            } else {
                [pscustomobject]@{
                    value = @([pscustomobject]@{ id = 'first' })
                    '@odata.nextLink' = 'https://graph.microsoft.com/v1.0/groups?$skiptoken=next'
                }
            }
        }
        $items = @(Get-ReviewGraphCollection '/v1.0/groups')
        $items.id | Should -Be @('first', 'second')
        Should -Invoke Invoke-MgGraphRequest -Times 2 -Exactly
    }

    It 'rejects a pagination link to another host before requesting it' {
        Mock Invoke-MgGraphRequest {
            [pscustomobject]@{
                value = @()
                '@odata.nextLink' = 'https://example.invalid/v1.0/groups'
            }
        }
        { Get-ReviewGraphCollection '/v1.0/groups' } | Should -Throw '*pagination URL failed*'
        Should -Invoke Invoke-MgGraphRequest -Times 1 -Exactly
    }
}

Describe 'Reviewer consent planning' {
    BeforeEach {
        $script:testResource = [pscustomobject]@{
            AppId = '00000003-0000-0000-c000-000000000000'
            Name = 'Microsoft Graph'
            Scopes = @('RoleManagement.Read.Directory', 'Team.ReadBasic.All', 'TeamsAppInstallation.ReadForTeam')
        }
        Mock Get-ReviewServicePrincipal {
            [pscustomobject]@{
                id = 'resource-object-id'
                oauth2PermissionScopes = @(
                    $script:testResource.Scopes | ForEach-Object {
                        [pscustomobject]@{ value = $_; isEnabled = $true }
                    }
                )
            }
        }
    }

    It 'recognises inherited tenant consent and ignores another users personal consent' {
        Mock Get-ReviewGraphCollection {
            @(
                [pscustomobject]@{
                    consentType = 'AllPrincipals'; scope = 'RoleManagement.Read.Directory'
                }
                [pscustomobject]@{
                    consentType = 'Principal'; principalId = 'another-user'
                    scope = 'Team.ReadBasic.All TeamsAppInstallation.ReadForTeam'
                }
            )
        }
        $plan = Get-ReviewConsentPlan $script:profile ([pscustomobject]@{ id = 'client-id' }) $script:testResource
        $plan.MissingScopes | Should -Be @('Team.ReadBasic.All', 'TeamsAppInstallation.ReadForTeam')
        $plan.Grant | Should -BeNullOrEmpty
    }

    It 'rejects a requested write scope before creating a grant' {
        $script:testResource.Scopes = @('DeviceManagementConfiguration.ReadWrite.All')
        Mock Get-ReviewGraphCollection { throw 'Consent query should not run.' }
        { Get-ReviewConsentPlan $script:profile ([pscustomobject]@{ id = 'client-id' }) $script:testResource } |
            Should -Throw '*must be a read scope*'
    }

    It 'rejects an unpublished scope instead of replacing it with a broader permission' {
        Mock Get-ReviewServicePrincipal {
            [pscustomobject]@{ id = 'resource-id'; oauth2PermissionScopes = @() }
        }
        { Get-ReviewConsentPlan $script:profile ([pscustomobject]@{ id = 'client-id' }) $script:testResource } |
            Should -Throw '*permission is unavailable*'
    }
}

Describe 'Reviewer consent writes' {
    BeforeEach {
        Mock Add-ReviewReceipt {}
        $script:plan = [pscustomobject]@{
            ResourceName = 'Microsoft Graph'; ClientId = 'client-id'; ResourceId = 'resource-id'
            Grant = $null; MissingScopes = @('DeviceManagementConfiguration.Read.All')
        }
    }

    It 'creates a grant scoped to the verified reviewer only' {
        Mock Invoke-MgGraphRequest { $Body | ConvertFrom-Json }
        Set-ReviewConsent $script:profile $script:plan
        Should -Invoke Invoke-MgGraphRequest -Times 1 -Exactly -ParameterFilter {
            $b = $Body | ConvertFrom-Json
            $Method -eq 'POST' -and $b.consentType -eq 'Principal' -and
            $b.principalId -eq $script:profile.ReviewerObjectId -and
            $b.clientId -eq 'client-id' -and $b.resourceId -eq 'resource-id' -and
            $b.scope -eq 'DeviceManagementConfiguration.Read.All'
        }
    }

    It 'preserves existing personal consent when adding a read permission' {
        $script:plan.Grant = [pscustomobject]@{ id = 'existing-grant' }
        $script:grant = [pscustomobject]@{
            id = 'existing-grant'; clientId = 'client-id'; resourceId = 'resource-id'
            consentType = 'Principal'; principalId = $script:profile.ReviewerObjectId
            scope = 'User.Read User.ReadWrite.All'
        }
        Mock Invoke-MgGraphRequest {
            if ($Method -eq 'PATCH') {
                $script:grant.scope = ($Body | ConvertFrom-Json).scope
            } else {
                $script:grant
            }
        }
        Set-ReviewConsent $script:profile $script:plan
        ($script:grant.scope -split ' ') | Should -Contain 'User.Read'
        ($script:grant.scope -split ' ') | Should -Contain 'User.ReadWrite.All'
        ($script:grant.scope -split ' ') | Should -Contain 'DeviceManagementConfiguration.Read.All'
        Should -Invoke Invoke-MgGraphRequest -Times 1 -Exactly -ParameterFilter { $Method -eq 'PATCH' }
    }

    It 'stops when an existing grant belongs to another principal' {
        $script:plan.Grant = [pscustomobject]@{ id = 'existing-grant' }
        Mock Invoke-MgGraphRequest {
            [pscustomobject]@{
                clientId = 'client-id'; resourceId = 'resource-id'
                consentType = 'Principal'; principalId = 'another-user'
            }
        }
        { Set-ReviewConsent $script:profile $script:plan } | Should -Throw '*changed identity*'
        Should -Invoke Invoke-MgGraphRequest -Times 0 -Exactly -ParameterFilter { $Method -eq 'PATCH' }
    }
}

Describe 'Directory identity and role boundaries' {
    It 'stops before tenant reads when the administrator is connected to another tenant' {
        Mock Get-MgContext {
            [pscustomobject]@{ TenantId = 'another-tenant'; AuthType = 'Delegated'; ClientId = $script:profile.ClientAppId }
        }
        Mock Get-ReviewGraphCollection { throw 'Should not query another tenant.' }
        { Assert-ReviewGraphIdentity $script:profile 'admin@example.onmicrosoft.com' } |
            Should -Throw '*Sign in to the target tenant*'
        Should -Invoke Get-ReviewGraphCollection -Times 0 -Exactly
    }

    It 'reuses a reader role inherited through a group' {
        Mock Add-ReviewReceipt {}
        Mock Get-ReviewGraphCollection {
            if ($Uri -match 'transitiveMemberOf') {
                [pscustomobject]@{ roleTemplateId = 'reader-template' }
            }
        }
        Mock Invoke-MgGraphRequest { throw 'Should not add a duplicate role.' }
        Set-ReviewDirectoryRoles $script:profile @(
            [pscustomobject]@{ id = 'reader-definition'; templateId = 'reader-template'; displayName = 'Reader' }
        )
        Should -Invoke Invoke-MgGraphRequest -Times 0 -Exactly
    }
}

Describe 'Directory setup without domain discovery' {
    BeforeEach {
        Mock Get-MgContext {
            [pscustomobject]@{
                TenantId = $script:profile.TenantId
                AuthType = 'Delegated'
                ClientId = $script:profile.ClientAppId
            }
        }
        Mock Get-ReviewGraphCollection {
            if ($Uri -like '/v1.0/me/transitiveMemberOf/*') {
                [pscustomobject]@{ roleTemplateId = '62e90394-69f5-4237-9190-012177145e10' }
            } else { throw "Unexpected collection: $Uri" }
        }
        Mock Invoke-MgGraphRequest {
            if ($Method -ne 'GET') { throw 'Identity validation must use GET.' }
            if ($Uri -like '*/users/*') {
                [pscustomobject]@{
                    id = $script:profile.ReviewerObjectId
                    userPrincipalName = $script:profile.ReviewerUpn
                    accountEnabled = $true
                }
            } elseif ($Uri -like '*/me?*') {
                [pscustomobject]@{ id = 'administrator'; userPrincipalName = 'admin@example.onmicrosoft.com' }
            } else { throw "Unexpected identity request: $Uri" }
        }
    }

    It 'uses the connected tenant and reviewer identity without requesting organisation domains' {
        { Assert-ReviewGraphIdentity $script:profile 'admin@example.onmicrosoft.com' } | Should -Not -Throw
        Should -Invoke Invoke-MgGraphRequest -Times 2 -Exactly
        Should -Invoke Get-ReviewGraphCollection -Times 0 -Exactly -ParameterFilter {
            $Uri -like '/v1.0/organization*'
        }
    }

    It 'rejects a reviewer object that differs from the grant target' {
        Mock Invoke-MgGraphRequest {
            [pscustomobject]@{
                id = 'different-reviewer'
                userPrincipalName = $script:profile.ReviewerUpn
                accountEnabled = $true
            }
        }
        { Assert-ReviewGraphIdentity $script:profile 'admin@example.onmicrosoft.com' } |
            Should -Throw '*differs from the specified*'
        Should -Invoke Invoke-MgGraphRequest -Times 1 -Exactly
    }
}

Describe 'Workload reader groups' {
    BeforeEach {
        Mock Add-ReviewReceipt {}
        Mock Get-ManagementRole { [pscustomobject]@{ Name = $Identity } }
        $script:createdGroup = $null
        $script:members = @()
        Mock Get-RoleGroup {
            if ($null -ne $script:createdGroup) { $script:createdGroup }
        }
        Mock New-RoleGroup {
            $script:createdGroup = [pscustomobject]@{
                Identity = $Name; Description = $Description; Roles = $Roles
            }
            $script:createdGroup
        }
        Mock Get-RoleGroupMember { $script:members }
        Mock Add-RoleGroupMember {
            $script:members = @([pscustomobject]@{ ExternalDirectoryObjectId = $Member })
        }
    }

    It 'creates and verifies the reader group and reruns without duplicate changes' {
        Set-ReviewRoleGroup $script:profile 'Assessment-Test-Readers' @('View-Only Configuration')
        $script:createdGroup.Description |
            Should -Be "Tenant configuration review; tenant=$($script:profile.TenantId); reviewer=$($script:profile.ReviewerObjectId)"
        @($script:createdGroup.Roles) | Should -Be @('View-Only Configuration')
        Set-ReviewRoleGroup $script:profile 'Assessment-Test-Readers' @('View-Only Configuration')
        Should -Invoke New-RoleGroup -Times 1 -Exactly
        Should -Invoke Add-RoleGroupMember -Times 1 -Exactly -ParameterFilter {
            $Member -eq $script:profile.ReviewerObjectId
        }
    }

    It 'stops when an existing group has a different permission set' {
        $script:createdGroup = [pscustomobject]@{
            Identity = 'Assessment-Test-Readers'
            Description = "Tenant configuration review; tenant=$($script:profile.TenantId); reviewer=$($script:profile.ReviewerObjectId)"
            Roles = @('Organization Management')
        }
        { Set-ReviewRoleGroup $script:profile 'Assessment-Test-Readers' @('View-Only Configuration') } |
            Should -Throw '*differs from this access profile*'
        Should -Invoke New-RoleGroup -Times 0 -Exactly
        Should -Invoke Add-RoleGroupMember -Times 0 -Exactly
    }
}
