# Pester 5 tests for install.ps1. A fake "az" function stands in for the Azure
# CLI: it simulates an empty subscription, records every call, and keeps the
# objects that the script creates. No network access, no Azure account.
#   pwsh -c "Invoke-Pester -Path tests/install.Tests.ps1 -Output Detailed"

BeforeAll {
    . (Join-Path $PSScriptRoot '..' 'install.ps1')
    $ErrorActionPreference = 'Stop'
    # The saved installations go to a temporary folder, not to ~/.m365-ato-monitor.
    $env:M365_ATO_MONITOR_HOME = Join-Path ([System.IO.Path]::GetTempPath()) "m365atomon-tests-$([guid]::NewGuid().ToString('N'))"
    $global:FabrikamId = '22222222-2222-4222-8222-222222222222'

    function New-FakeAzure {
        $global:Fake = [ordered]@{
            Calls = [System.Collections.Generic.List[object]]::new()
            Created = @{}
            AppCount = 0
            RoleCreates = 0
        }
    }

    function global:az {
        # install.ps1 turns on strict mode; the fake reads missing hashtable keys on purpose.
        Set-StrictMode -Off
        $ErrorActionPreference = 'Continue'
        $a = @($args | ForEach-Object { "$_" })
        $line = $a -join ' '
        $body = $null
        $i = [array]::IndexOf($a, '--body')
        if ($i -ge 0 -and $a[$i + 1].StartsWith('@')) { $body = Get-Content -Raw -LiteralPath $a[$i + 1].Substring(1) | ConvertFrom-Json -Depth 50 }
        $global:Fake.Calls.Add([pscustomobject]@{ Args = $a; Line = $line; Body = $body })
        $global:LASTEXITCODE = 0
        $c = $global:Fake.Created
        function NotFound { $global:LASTEXITCODE = 3; Write-Error 'ERROR: (ResourceNotFound) The resource was not found.' }
        function Fail([string]$Text) { $global:LASTEXITCODE = 1; Write-Error $Text }
        function Out([object]$o) { $o | ConvertTo-Json -Depth 20 -Compress }
        # The values after an option, up to the next option (Invoke-Az adds --only-show-errors).
        function Values([string]$Option) {
            $k = [array]::IndexOf($a, $Option)
            if ($k -lt 0) { return @() }
            @($a[($k + 1)..($a.Count - 1)] | ForEach-Object -Begin { $stop = $false } -Process {
                if ($stop -or $_ -like '--*') { $stop = $true } else { $_ } })
        }
        function Value([string]$Option) { @(Values $Option)[0] }
        foreach ($k in 'fics', 'assignments', 'grants', 'roles') { if ($null -eq $c[$k]) { $c[$k] = [System.Collections.Generic.List[object]]::new() } }
        # Two tenants. The CLI starts signed in to Contoso (tenant-1); "az login --tenant tenant-2" adds Fabrikam.
        if ($null -eq $c['accounts']) {
            $c.accounts = [System.Collections.Generic.List[object]]::new()
            if (-not $c.signedOut) { $c.accounts.Add(@{ id = 'sub-1'; name = 'Test subscription'; tenantId = 'tenant-1'; state = 'Enabled'; isDefault = $true }) }
        }
        $tenants = @{
            'tenant-1' = @{ name = 'Contoso'; domains = @('contoso.com', 'contoso.onmicrosoft.com')
                            subs = @(@{ id = 'sub-1'; name = 'Test subscription'; tenantId = 'tenant-1'; state = 'Enabled' }) }
            '22222222-2222-4222-8222-222222222222' = @{ name = 'Fabrikam'; domains = @('fabrikam.com', 'fabrikam.onmicrosoft.com')
                            subs = @(@{ id = 'sub-2'; name = 'Fabrikam subscription'; tenantId = '22222222-2222-4222-8222-222222222222'; state = 'Enabled' }) + @($c.extraFabrikamSubs | Where-Object { $_ }) }
        }
        $default = @($c.accounts | Where-Object { $_.isDefault }) | Select-Object -First 1
        function Use-Sub([string]$Id) { foreach ($x in $c.accounts) { $x.isDefault = ($x.id -eq $Id) } }

        $graphSp = @{ id = 'graph-sp'; appId = '00000003-0000-0000-c000-000000000000'
            appRoles = @('Mail.Send', 'User.ReadBasic.All', 'MailboxSettings.Read', 'MailboxSettings.ReadWrite',
                         'User.RevokeSessions.All', 'User.EnableDisableAccount.All', 'User.Read.All',
                         'AuditLogsQuery.Read.All', 'RoleManagement.Read.Directory', 'Application.Read.All') | ForEach-Object {
                @{ id = "role-$_"; value = $_; allowedMemberTypes = @('Application') } }
            oauth2PermissionScopes = @(@{ id = 'scope-user-read'; value = 'User.Read' }) }
        $o365Sp = @{ id = 'o365-sp'; appId = 'c5393580-f805-4401-95e8-94b7a6ef2fc2'
            appRoles = @(@{ id = 'role-ActivityFeed.Read'; value = 'ActivityFeed.Read'; allowedMemberTypes = @('Application') }) }

        switch -Regex ($line) {
            '^version' { return Out @{ 'azure-cli' = $(if ($c.azVersion) { $c.azVersion } else { '2.70.0' }) } }
            '^login' {
                $c.loggedIn = $true
                $t = Value '--tenant'
                $t = if (-not $t) { 'tenant-1' } elseif ($t -match 'fabrikam') { '22222222-2222-4222-8222-222222222222' } elseif ($t -match 'contoso') { 'tenant-1' } else { $t }
                $c.loginTenants = @($c.loginTenants) + $t
                foreach ($sub in @($tenants[$t].subs)) {
                    if (-not ($c.accounts | Where-Object { $_.id -eq $sub.id })) { $c.accounts.Add(@{} + $sub + @{ isDefault = $false }) }
                }
                Use-Sub @($tenants[$t].subs)[0].id
                return
            }
            '^account show' {
                if (-not $default) { return Fail "ERROR: Please run 'az login' to setup account." }
                return Out @{ tenantId = $default.tenantId; id = $default.id; name = $default.name; user = @{ name = 'admin@contoso.com'; type = 'user' } }
            }
            '^logout' { if ($c.logoutFails) { return Fail 'ERROR: logout failed' }; $c.loggedOut = Value '--username'; return }
            '^account list' { return Out @($c.accounts) }
            '^account set' {
                $want = Value '--subscription'
                if (-not ($c.accounts | Where-Object { $_.id -eq $want })) { return Fail "ERROR: The subscription of '$want' doesn't exist in cloud 'AzureCloud'." }
                Use-Sub $want
                return
            }
            # providerPolls: namespace -> the number of "provider show" calls after the registration
            # that still answer Registering.
            '^provider show' {
                $ns = Value '--namespace'
                if ($c.webUnregistered -and $ns -eq 'Microsoft.Web') { return Out 'NotRegistered' }
                if ($c.providerPolls -and $c.providerPolls.ContainsKey($ns)) {
                    if (-not $c.providerStarted -or $c.providerStarted -notcontains $ns) { return Out 'NotRegistered' }
                    if ($c.providerPolls[$ns] -gt 0) { $c.providerPolls[$ns]--; return Out 'Registering' }
                }
                return Out 'Registered'
            }
            '^provider register' {
                $ns = Value '--namespace'
                if ($ns -eq 'Microsoft.Web') { $c.webUnregistered = $false }
                $c.providerStarted = @($c.providerStarted | Where-Object { $_ }) + $ns
                return
            }
            '^functionapp list-flexconsumption-locations' {
                if ($c.webUnregistered) { return Fail "ERROR: (MissingSubscriptionRegistration) The subscription is not registered to use namespace 'Microsoft.Web'." }
                if ($c.manyRegions) { return Out @('eastus', 'westeurope', 'eastus2euap', 'newregion') }
                return Out @('eastus', 'westeurope')
            }
            '^group show' { if ($c.rg) { return Out @{ location = 'eastus' } } else { return NotFound } }
            '^group create' { $c.rg = $true; return Out @{} }
            '^group delete' { return }
            '^identity show' { if ($c.uami) { return Out $c.uami } else { return NotFound } }
            '^identity create' {
                $principal = if ($c.uamiPrincipal) { $c.uamiPrincipal } else { 'uami-principal' }
                $c.uami = @{ id = '/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.ManagedIdentity/userAssignedIdentities/id'; clientId = 'uami-client'; principalId = $principal }
                return Out $c.uami
            }
            '^storage account show .*--query allowSharedKeyAccess' { return Out ([bool]$c.sharedKey) }
            '^storage account show' { if ($c.st) { return Out @{} } else { return NotFound } }
            '^storage account create' { $c.st = $true; $c.sharedKey = $line -match '--allow-shared-key-access true'; return Out @{} }
            '^storage account update' { $c.sharedKey = $line -match '--allow-shared-key-access true'; return Out @{} }
            '^role assignment list' {
                if ((Value '--scope') -in @($c.missingScopes)) { return NotFound }
                $want = if ((Value '--query') -match "principalId=='([^']+)'") { $Matches[1] } else { '' }
                return Out @($c.roles | Where-Object { $_.scope -eq (Value '--scope') -and $_.role -eq (Value '--role') -and $_.principalId -eq $want } |
                    ForEach-Object { $_.id })
            }
            '^role assignment create' {
                $global:Fake.RoleCreates++
                if ($c.roleError -and $global:Fake.RoleCreates -le $c.roleErrorTimes) { return Fail $c.roleError }
                $c.roles.Add(@{ id = "ra-$($c.roles.Count)"; scope = (Value '--scope'); role = (Value '--role'); principalId = (Value '--assignee-object-id') })
                return Out @{}
            }
            '^monitor log-analytics workspace show' { if ($c.ws) { return Out @{ id = '/subscriptions/sub-1/ws' } } else { return NotFound } }
            '^monitor log-analytics workspace create' { $c.ws = $true; return Out @{ id = '/subscriptions/sub-1/ws' } }
            '^functionapp create' {
                # Like az: the container that --deployment-storage-container-name names must exist.
                if (-not $c.container) { return Fail 'ERROR: (ContainerNotFound) The specified container does not exist.' }
                $c.func = $true
                $c.settings = [ordered]@{ AzureWebJobsStorage = 'DefaultEndpointsProtocol=x' }
                return Out @{}
            }
            '^functionapp start' { return Out @{} }
            '^functionapp config appsettings set' {
                foreach ($kv in (Values '--settings')) { $k, $v = $kv -split '=', 2; $c.settings[$k] = $v }
                return Out @()
            }
            '^functionapp config appsettings list .*--query \[\]\.name' { return Out @($c.settings.Keys) }
            '^functionapp config appsettings list' { return Out @($c.settings.GetEnumerator() | ForEach-Object { @{ name = $_.Key; value = $_.Value } }) }
            '^functionapp config appsettings delete' { foreach ($k in (Values '--setting-names')) { $c.settings.Remove($k) }; return Out @() }
            '^functionapp deployment source config-zip' { if ($c.zipError) { return Fail $c.zipError }; return Out @{} }
            '^functionapp keys list .*--query functionKeys\.default' { return Out 'fkey' }
            '^ad app delete' { return }
            '^rest' {
                $m = Value '--method'
                $u = Value '--url'
                $f = @($a | Where-Object { $_ -like '$filter=*' })[0]
                if ($u -match '/me$') {
                    # Like az after 90 days without use: account show works, a token request fails.
                    if ($c.signinExpired -and -not $c.loggedIn) {
                        return Fail ('ERROR: AADSTS700082: The refresh token has expired due to inactivity. Run the command ' +
                                     'below to authenticate interactively: az logout az login --tenant "tenant-1"')
                    }
                    # meNoMail: an admin account with no mailbox (Entra ID has no email address for it).
                    return Out @{ id = 'me-id'; userPrincipalName = 'admin@contoso.com'; mail = $(if ($c.meNoMail) { $null } else { 'admin@contoso.com' }) }
                }
                # Preflight: the Azure permissions and the directory roles of the signed-in account.
                # Default: Owner and Global Administrator. permissions / directoryRoles: other values. 'error': the read fails.
                if ($u -match '/providers/Microsoft\.Authorization/permissions$') {
                    if ($c.permissions -eq 'error') { return Fail 'ERROR: (AuthorizationFailed) no read' }
                    return Out @{ value = @($(if ($c.ContainsKey('permissions')) { $c.permissions } else { @{ actions = @('*'); notActions = @() } })) }
                }
                if ($u -match '/me/transitiveMemberOf/microsoft\.graph\.directoryRole$') {
                    if ($c.directoryRoles -eq 'error') { return Fail 'ERROR: (Authorization_RequestDenied) no read' }
                    $ids = if ($c.ContainsKey('directoryRoles')) { @($c.directoryRoles) } else { @('62e90394-69f5-4237-9190-012177145e10') }
                    return Out @{ value = @($ids | ForEach-Object { @{ displayName = 'role'; roleTemplateId = $_ } }) }
                }
                # usersCannotRegisterApps: the tenant does not let users register applications. 'error': the read fails.
                if ($u -match '/policies/authorizationPolicy$') {
                    if ("$($c.usersCannotRegisterApps)" -eq 'error') { return Fail 'ERROR: (Authorization_RequestDenied) no read' }
                    return Out @{ defaultUserRolePermissions = @{ allowedToCreateApps = ($c.usersCannotRegisterApps -ne $true) } }
                }
                if ($u -match '/subscriptions/[^/]+/locations$') {
                    return Out @{ value = @(@{ name = 'eastus'; regionalDisplayName = '(US) East US' }, @{ name = 'westeurope'; regionalDisplayName = '(Europe) West Europe' }) }
                }
                if ($u -match '/organization$') {
                    $t = $tenants[$default.tenantId]
                    return Out @{ value = @(@{ displayName = $t.name
                        verifiedDomains = @($t.domains | ForEach-Object { @{ name = $_; isDefault = ($_ -notlike '*.onmicrosoft.com'); isInitial = ($_ -like '*.onmicrosoft.com') } }) }) }
                }
                if ($u -match '/users$' -and $m -eq 'GET') {
                    $mail = if ($f -match "mail eq '([^']+)'") { $Matches[1] } else { '' }
                    $domainOk = $tenants[$default.tenantId].domains -contains ($mail -split '@')[-1]
                    # nomail@: an account with no mailbox (no email address, no proxy address, no license).
                    # nosync@: a licensed account for which Entra ID has no email address.
                    if ($domainOk -and $mail -like 'nomail@*') { return Out @{ value = @(@{ id = 'u-1'; mail = $null; userPrincipalName = $mail; proxyAddresses = @(); assignedPlans = @() }) } }
                    if ($domainOk -and $mail -like 'nosync@*') {
                        return Out @{ value = @(@{ id = 'u-1'; mail = $null; userPrincipalName = $mail; proxyAddresses = @()
                            assignedPlans = @(@{ service = 'exchange'; capabilityStatus = 'Enabled' }, @{ service = 'SharePoint'; capabilityStatus = 'Enabled' }) }) }
                    }
                    if ($domainOk -and $mail -notlike 'nobody@*') { return Out @{ value = @(@{ id = 'u-1'; mail = $mail; userPrincipalName = $mail }) } }
                    return Out @{ value = @() }
                }
                if ($u -match '/servicePrincipals$' -and $m -eq 'GET') {
                    if ($f -match "appId eq '00000003") { return Out @{ value = @($graphSp) } }
                    if ($f -match "appId eq 'c5393580") { return Out @{ value = @($o365Sp) } }
                    if ($f -match "appId eq '(app-\d)'" -and $c[$Matches[1]]) {
                        return Out @{ value = @(@{ id = "sp-$($Matches[1])"; appRoleAssignmentRequired = $c[$Matches[1]] -eq 'req'
                                                    tags = @('WindowsAzureActiveDirectoryIntegratedApp', 'm365-ato-monitor') }) }
                    }
                    return Out @{ value = @() }
                }
                if ($u -match '/servicePrincipals$' -and $m -eq 'POST') { $c[$body.appId] = $(if ($body.appRoleAssignmentRequired) { 'req' } else { 'opt' }); return Out @{ id = "sp-$($body.appId)" } }
                if ($u -match '/applications$' -and $m -eq 'GET') {
                    $want = if ($f -match "displayName eq '([^']+)'") { $Matches[1] } else { '' }
                    return Out @{ value = @(@($c.apps) | Where-Object { $_ -and $_.displayName -eq $want }) }
                }
                if ($u -match '/applications$' -and $m -eq 'POST') { $global:Fake.AppCount++; $n = $global:Fake.AppCount; $app = @{ id = "obj-$n"; appId = "app-$n"; displayName = $body.displayName; tags = $body.tags }; $c.apps = @($c.apps) + $app; return Out $app }
                if ($u -match '/applications/([^/]+)/federatedIdentityCredentials$') {
                    $obj = $Matches[1]
                    if ($m -eq 'GET') { return Out @{ value = @($c.fics | Where-Object { $_.app -eq $obj }) } }
                    $c.fics.Add(@{ id = "fic-$($c.fics.Count)"; app = $obj; name = $body.name; subject = $body.subject; issuer = $body.issuer })
                    return Out @{}
                }
                if ($u -match '/federatedIdentityCredentials/([^/]+)$' -and $m -eq 'PATCH') {
                    $id = $Matches[1]
                    foreach ($x in $c.fics) { if ($x.id -eq $id) { $x.subject = $body.subject; $x.issuer = $body.issuer } }
                    return Out @{}
                }
                if ($m -eq 'GET' -and $u -match '/applications/obj-\d$') { return Out @{ passwordCredentials = @() } }
                if ($u -match '/servicePrincipals/([^/]+)/appRoleAssignedTo$') {
                    $res = $Matches[1]
                    if ($m -eq 'GET') { return Out @{ value = @($c.assignments | Where-Object { $_.resourceId -eq $res }) } }
                    $c.assignments.Add(@{ id = "asg-$($c.assignments.Count)"; principalId = $body.principalId; resourceId = $body.resourceId; appRoleId = $body.appRoleId })
                    return Out @{}
                }
                if ($m -eq 'DELETE' -and $u -match '/servicePrincipals/[^/]+/appRoleAssignments/([^/]+)$') {
                    $gone = $Matches[1]
                    foreach ($x in @($c.assignments | Where-Object { $_.id -eq $gone })) { [void]$c.assignments.Remove($x) }
                    return Out @{}
                }
                if ($m -eq 'GET' -and $u -match '/servicePrincipals/([^/]+)/appRoleAssignments$') {
                    $sp = $Matches[1]
                    return Out @{ value = @($c.assignments | Where-Object { $_.principalId -eq $sp }) }
                }
                if ($u -match '/oauth2PermissionGrants$') {
                    if ($m -eq 'GET') {
                        $client = if ($f -match "clientId eq '([^']+)'") { $Matches[1] } else { '' }
                        return Out @{ value = @($c.grants | Where-Object { $_.clientId -eq $client }) }
                    }
                    $c.grants.Add(@{ clientId = $body.clientId; resourceId = $body.resourceId; consentType = $body.consentType })
                    return Out @{}
                }
                if ($u -match '/blobServices/default/containers/deployments$') {
                    if ($m -eq 'PUT') { $c.container = $true; return Out @{} }
                    if ($c.container) { return Out @{ name = 'deployments' } } else { return NotFound }
                }
                if ($u -match '/providers/Microsoft\.Web/sites/[^/]+$' -and $m -eq 'GET') {
                    # The raw ARM object, like az functionapp show for a Flex app.
                    if ($c.func) { return Out @{ properties = @{ defaultHostName = 'func-test.azurewebsites.net'; state = 'Running' } } }
                    return NotFound
                }
                if ($u -match '/components/[^/]+$') {
                    if ($m -eq 'PUT') { $c.ai = $true; if ($body.properties.DisableLocalAuth) { $c.aiEntraOnly = $true } }
                    $props = @{ ConnectionString = 'InstrumentationKey=k'; AppId = 'ai-app'; Application_Type = 'web'; WorkspaceResourceId = '/subscriptions/sub-1/ws' }
                    if ($c.aiEntraOnly) { $props.DisableLocalAuth = $true }
                    $ai = @{ id = '/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Insights/components/appi'; location = 'eastus'; properties = $props }
                    if ($c.ai) { return Out $ai } else { return NotFound }
                }
                if ($u -match '/actionGroups/[^/]+$') {
                    if ($m -eq 'PUT') { $c.ag = $body; return Out @{} }
                    if ($c.ag) { return Out $c.ag } else { return NotFound }
                }
                # Resources that install.ps1 writes only when they differ (Set-ArmResource): keep what was written.
                if ($u -match '/(scheduledQueryRules|activityLogAlerts|diagnosticSettings|dataCollectionRules|basicPublishingCredentialsPolicies)/[^/]+$|/config/authsettingsV2$|/ws$') {
                    if ($null -eq $c['arm']) { $c.arm = @{} }
                    $key = $u.ToLowerInvariant()
                    if ($m -in 'PUT', 'PATCH') { $c.arm[$key] = $body; return Out $body }
                    if ($c.arm.ContainsKey($key)) { return Out $c.arm[$key] }
                    if ($u -match 'basicPublishingCredentialsPolicies') { return Out @{ properties = @{ allow = $true } } }   # the Azure default
                    if ($u -match '/ws$') { return Out @{ properties = @{} } }
                    return NotFound
                }
                if ($u -match '/config/web$') {
                    if ($m -eq 'PATCH') { $c.cors = @($body.properties.cors.allowedOrigins); return Out @{} }
                    return Out @{ properties = @{ cors = @{ allowedOrigins = @($c.cors | Where-Object { $_ }) } } }
                }
                if ($m -eq 'GET' -and $u -match 'management\.azure\.com') { return NotFound }
                if ($m -in 'POST', 'PUT', 'PATCH', 'DELETE') { return Out @{} }
                return Out @{ value = @() }
            }
            default { throw "fake az: no rule for: $line" }
        }
    }

    function Get-Calls([string]$Pattern) { @($global:Fake.Calls | Where-Object { $_.Line -match $Pattern }) }

    # A fake Exchange Online PowerShell: the cmdlets that install.ps1 uses for -MailSendScope mailbox.
    # Assignments: name -> service principal. Test-ServicePrincipalAuthorization is in scope only for an
    # assignment of that service principal and a member of the group.
    function New-FakeExchange([bool]$InScope = $true, [bool]$OldObjects = $false, [string]$OldAppAssignment = '') {
        $global:Exo = [ordered]@{ Calls = [System.Collections.Generic.List[string]]::new(); Group = $null
            Members = @(); Sp = $false; Scope = $null; Assignments = @{}; InScope = $InScope; OldScope = $OldObjects
            TenantId = 'tenant-1'; NoMailbox = @(); CommandName = @() }
        if ($OldObjects) { $global:Exo.Assignments['M365 ATO Monitor Mail.Send'] = 'sp-old' }
        if ($OldAppAssignment) { $global:Exo.Assignments[$OldAppAssignment] = 'sp-deleted-app' }
    }
    function global:Connect-ExchangeOnline { [CmdletBinding()] param([switch]$ShowBanner, [string]$UserPrincipalName, [switch]$Device, [string[]]$CommandName)
        $global:Exo.CommandName = @($CommandName)
        $global:Exo.Calls.Add("Connect-ExchangeOnline device=$Device $UserPrincipalName".TrimEnd()) }
    function global:Disconnect-ExchangeOnline { [CmdletBinding(SupportsShouldProcess)] param() $global:Exo.Calls.Add('Disconnect-ExchangeOnline') }
    function global:Get-ConnectionInformation { [CmdletBinding()] param() [pscustomobject]@{ TenantID = $global:Exo.TenantId } }
    function global:Get-Recipient { [CmdletBinding()] param([string]$Identity)
        if ($Identity -notin $global:Exo.NoMailbox) { [pscustomobject]@{ PrimarySmtpAddress = $Identity } } }
    function global:Get-DistributionGroup { [CmdletBinding()] param([string]$Identity) $global:Exo.Group }
    function global:New-DistributionGroup { [CmdletBinding()] param($Name, $Alias, $Type, $Members, $MemberJoinRestriction, $MemberDepartRestriction, $Notes)
        $global:Exo.Calls.Add("New-DistributionGroup $Name $Type")
        $global:Exo.Group = [pscustomobject]@{ Name = $Name; HiddenFromAddressListsEnabled = $false
            DistinguishedName = "CN=$Name,OU=contoso.onmicrosoft.com,DC=prod,DC=outlook,DC=com" }
        $global:Exo.Members = @($Members)
        $global:Exo.Group }
    function global:Set-DistributionGroup { [CmdletBinding()] param($Identity, $HiddenFromAddressListsEnabled)
        $global:Exo.Calls.Add("Set-DistributionGroup $Identity hidden=$HiddenFromAddressListsEnabled")
        $global:Exo.Group.HiddenFromAddressListsEnabled = $HiddenFromAddressListsEnabled }
    function global:Get-DistributionGroupMember { [CmdletBinding()] param($Identity, $ResultSize)
        $global:Exo.Members | ForEach-Object { [pscustomobject]@{ PrimarySmtpAddress = $_ } } }
    function global:Add-DistributionGroupMember { [CmdletBinding()] param($Identity, $Member, [switch]$BypassSecurityGroupManagerCheck)
        $global:Exo.Calls.Add("Add-DistributionGroupMember $Member"); $global:Exo.Members += $Member }
    function global:Get-ServicePrincipal { [CmdletBinding()] param($Identity) if ($global:Exo.Sp) { [pscustomobject]@{ Identity = $Identity } } }
    function global:New-ServicePrincipal { [CmdletBinding()] param($AppId, $ObjectId, $DisplayName)
        $global:Exo.Calls.Add("New-ServicePrincipal $AppId $ObjectId"); $global:Exo.Sp = $true }
    function global:Get-ManagementScope { [CmdletBinding()] param($Identity)
        if ($Identity -eq 'M365 ATO Monitor alert mailbox') { if ($global:Exo.OldScope) { [pscustomobject]@{ RecipientFilter = "PrimarySmtpAddress -eq 'old@contoso.com'" } } }
        elseif ($global:Exo.Scope) { [pscustomobject]@{ RecipientFilter = $global:Exo.Scope } } }
    function global:New-ManagementScope { [CmdletBinding()] param($Name, $RecipientRestrictionFilter)
        $global:Exo.Calls.Add("New-ManagementScope $Name | $RecipientRestrictionFilter"); $global:Exo.Scope = $RecipientRestrictionFilter }
    function global:Set-ManagementScope { [CmdletBinding()] param($Identity, $RecipientRestrictionFilter)
        $global:Exo.Calls.Add("Set-ManagementScope $Identity"); $global:Exo.Scope = $RecipientRestrictionFilter }
    function global:Get-ManagementRoleAssignment { [CmdletBinding()] param($Identity, $Role)
        foreach ($k in @($global:Exo.Assignments.Keys)) {
            if ((-not $Identity -or $k -eq $Identity) -and $global:Exo.Assignments[$k]) {
                [pscustomobject]@{ Name = $k; App = $global:Exo.Assignments[$k] } } } }
    function global:New-ManagementRoleAssignment { [CmdletBinding()] param($Name, $App, $Role, $CustomResourceScope)
        $global:Exo.Calls.Add("New-ManagementRoleAssignment $Name | $App | $Role | $CustomResourceScope"); $global:Exo.Assignments[$Name] = $App }
    function global:Remove-ManagementRoleAssignment { [CmdletBinding(SupportsShouldProcess)] param($Identity)
        $global:Exo.Calls.Add("Remove-ManagementRoleAssignment $Identity"); $global:Exo.Assignments.Remove($Identity) }
    function global:Remove-ManagementScope { [CmdletBinding(SupportsShouldProcess)] param($Identity)
        $global:Exo.Calls.Add("Remove-ManagementScope $Identity"); $global:Exo.OldScope = $false }
    function global:Test-ServicePrincipalAuthorization { [CmdletBinding()] param($Identity, $Resource)
        $assigned = @($global:Exo.Assignments.Values) -contains $Identity
        $member = @($global:Exo.Members) -contains $Resource
        [pscustomobject]@{ RoleName = 'Application Mail.Send'; InScope = ($global:Exo.InScope -and $assigned -and $member) } }
    function Get-ExoCalls([string]$Pattern) { @($global:Exo.Calls | Where-Object { $_ -match $Pattern }) }
    function Get-GraphRoles([string]$SpId) {
        @($global:Fake.Created.assignments | Where-Object { $_.principalId -eq $SpId -and $_.resourceId -eq 'graph-sp' } |
            ForEach-Object { $_.appRoleId -replace '^role-', '' })
    }
}

Describe 'Get-Names' {
    It 'is stable and valid for Azure' {
        $a = Get-Names 'sub-1' 'm365-ato-monitor'
        $b = Get-Names 'sub-1' 'm365-ato-monitor'
        $a.Storage | Should -Be $b.Storage
        $a.Storage | Should -Match '^[a-z0-9]{3,24}$'
        $a.FunctionApp | Should -Match '^func-m365-ato-monitor-[0-9a-f]{6}$'
        (Get-Names 'sub-2' 'm365-ato-monitor').Storage | Should -Not -Be $a.Storage
    }
}

Describe 'Invoke-Rest' {
    It 'refuses a URL with an ampersand (it breaks az.cmd on Windows)' {
        { Invoke-Rest -Method GET -Url 'https://graph.microsoft.com/v1.0/x?a=1&b=2' } | Should -Throw '*-Query*'
    }
}

Describe 'New-CodePackage' {
    It 'packs the function code without local settings or caches' {
        $zip = New-CodePackage
        try {
            Add-Type -AssemblyName System.IO.Compression.FileSystem
            $names = [System.IO.Compression.ZipFile]::OpenRead($zip).Entries.FullName
            $names | Should -Contain 'function_app.py'
            $names | Should -Contain 'host.json'
            $names | Should -Contain 'requirements.txt'
            $names | Should -Contain 'ui/app.js'
            ($names | Where-Object { $_ -match '__pycache__|local\.settings\.json$|\.pyc$' }) | Should -BeNullOrEmpty
        }
        finally { Remove-Item $zip -ErrorAction SilentlyContinue }
    }

    It 'writes host.json unchanged by default, and with host warnings only for -HostLogs warnings' {
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $read = {
            param($zip)
            $archive = [System.IO.Compression.ZipFile]::OpenRead($zip)
            try {
                $reader = [System.IO.StreamReader]::new(($archive.Entries | Where-Object FullName -eq 'host.json').Open())
                try { $reader.ReadToEnd() | ConvertFrom-Json -AsHashtable } finally { $reader.Dispose() }
            }
            finally { $archive.Dispose() }
        }
        $full = New-CodePackage
        $quiet = New-CodePackage 'warnings'
        try {
            $f = & $read $full
            $f.logging.ContainsKey('logLevel') | Should -BeFalse
            $q = & $read $quiet
            $q.logging.logLevel['Host.Startup'] | Should -Be 'Warning'
            $q.logging.logLevel['Host.Aggregator'] | Should -Be 'Warning'
            $q.logging.logLevel['Microsoft'] | Should -Be 'Warning'
            $q.logging.logLevel['default'] | Should -Be 'Information'    # the monitor's own logs (reports, no-runs alert)
            $q.logging.applicationInsights.enablePerformanceCountersCollection | Should -BeFalse
            $q.logging.applicationInsights.samplingSettings.excludedTypes | Should -Be 'Request;Trace'   # kept
            $q.functionTimeout | Should -Be $f.functionTimeout
        }
        finally { Remove-Item $full, $quiet -ErrorAction SilentlyContinue }
    }
}

Describe 'Help' {
    It 'lists every option of the script' {
        $common = [System.Management.Automation.PSCmdlet]::CommonParameters + [System.Management.Automation.PSCmdlet]::OptionalCommonParameters
        $names = (Get-Command (Join-Path $PSScriptRoot '..' 'install.ps1')).Parameters.Keys | Where-Object { $_ -notin $common -and $_ -ne 'Rest' }
        $text = Show-Usage
        foreach ($n in $names) { $text | Should -Match "-$n\b" -Because "-$n must be in the usage text" }
    }
    It 'shows the usage for -Help, --help, and an unknown option' {
        $script = Join-Path $PSScriptRoot '..' 'install.ps1'
        $out = pwsh -NoProfile -Command "& '$script' --help" 2>&1 | Out-String
        $LASTEXITCODE | Should -Be 0
        $out | Should -Match 'Install, or repair'
        $out = pwsh -NoProfile -Command "& '$script' -AdminEmial x@contoso.com" 2>&1 | Out-String
        $LASTEXITCODE | Should -Be 1
        $out | Should -Match 'Unknown option or value: -AdminEmial x@contoso.com'
    }
}

Describe 'INSTALL_GRANTS' {
    It 'keeps the 2 newest earlier entries of the last 7 days' {
        $script:MeUpn = 'admin@contoso.com'
        $recent = (Get-Date).ToUniversalTime().AddDays(-1).ToString('yyyy-MM-ddTHH:mm:ssZ')
        $old = (Get-Date).ToUniversalTime().AddDays(-9).ToString('yyyy-MM-ddTHH:mm:ssZ')
        $prev = "$recent;a@contoso.com;Mail.Send/$old;b@contoso.com;Mail.Send/$recent;c@contoso.com;X/$recent;d@contoso.com;Y"
        $v = New-InstallGrantsSetting $prev @('Mail.Send', 'User.Read.All')
        $parts = $v -split '/'
        $parts.Count | Should -Be 3
        $parts[0] | Should -Match ';admin@contoso\.com;Mail\.Send,User\.Read\.All$'
        $v | Should -Not -Match 'b@contoso'
        $v | Should -Match 'a@contoso.*c@contoso'
        New-InstallGrantsSetting '' @('Mail.Send') | Should -Not -Match '/'
    }
}

Describe '-MailSendScope takes a word, not an address' {
    It 'names -AdminEmail when an address is given' {
        Mock Write-Host {}
        $MailSendScope = 'root@contoso.onmicrosoft.com'
        { Test-MailSendScope } | Should -Throw '*not an address. Give the alert mailbox with -AdminEmail*'
        Should -Invoke Write-Host -ParameterFilter { "$Object" -eq 'Fix:   ./install.ps1 -MailSendScope mailbox -AdminEmail root@contoso.onmicrosoft.com' }
    }
    It 'refuses another word and accepts mailbox and tenant in any case' {
        Mock Write-Host {}
        $MailSendScope = 'group'
        { Test-MailSendScope } | Should -Throw "*takes the word 'mailbox'*"
        foreach ($ok in 'mailbox', 'tenant', 'Mailbox') { $MailSendScope = $ok; { Test-MailSendScope } | Should -Not -Throw }
    }
}

Describe 'Install on an empty subscription' {
    BeforeAll {
        New-FakeAzure
        Mock Start-Sleep {}
        Mock Read-Host { 'y' }
        Mock Invoke-WebRequest { [pscustomobject]@{ StatusCode = 200; Content = '{"status":"healthy","checks":{"azure_ad_token":"ok"}}' } }
        $DryRun = $false; $Yes = $true; $Update = $false
        $AdminEmail = 'security@contoso.com'; $Location = 'eastus'; $Name = 'm365-ato-monitor'
        $ResponsePermissions = 'yes'; $MailSendScope = 'tenant'; $UiAdmins = @(); $SubscriptionId = ''
        Install-Monitor
    }

    It 'passes no short option and no cmd.exe special character to az (PowerShell binding, Windows az.cmd)' {
        foreach ($call in $global:Fake.Calls) {
            $call.Args | Where-Object { $_ -match '^-[A-Za-z]$' } | Should -BeNullOrEmpty -Because $call.Line
            $call.Args | Where-Object { $_ -notmatch '\s' -and $_ -match '[()&|<>^]' } | Should -BeNullOrEmpty -Because $call.Line
        }
    }

    It 'names the subscription of the run in each az call that works on a subscription' {
        $scoped = @($global:Fake.Calls | Where-Object { $_.Args[0] -notin $script:AzNoSubscription })
        $scoped.Count | Should -BeGreaterThan 10
        foreach ($call in $scoped) { $call.Line | Should -Match ' --subscription sub-1( |$)' }
    }

    It 'adds no subscription to Entra ID and REST calls' {
        $calls = @($global:Fake.Calls | Where-Object { $_.Args[0] -in 'ad', 'rest' })
        $calls.Count | Should -BeGreaterThan 10
        foreach ($call in $calls) { $call.Args | Should -Not -Contain '--subscription' -Because $call.Line }
    }

    It 'creates the deployment container before the Function App' {
        $order = [string[]]@($global:Fake.Calls.Line)
        $container = [array]::FindIndex($order, [Predicate[string]]{ param($l) $l -match '^rest --method PUT .*containers/deployments' })
        $create = [array]::FindIndex($order, [Predicate[string]]{ param($l) $l -match '^functionapp create' })
        $container | Should -BeGreaterOrEqual 0
        $create | Should -BeGreaterThan $container
    }

    It 'lists role assignments without --assignee (no Graph lookup of a new principal)' {
        $calls = @(Get-Calls '^role assignment list')
        $calls.Count | Should -BeGreaterThan 3
        foreach ($call in $calls) {
            $call.Args | Should -Not -Contain '--assignee'
            $call.Line | Should -Match "--query \[\?principalId=='[^']+'\]\.id"
        }
    }

    It 'tags the service principals for the Enterprise applications list' {
        $calls = @(Get-Calls '^rest --method POST --url \S+/servicePrincipals ')
        $calls.Count | Should -Be 2
        foreach ($call in $calls) {
            $call.Body.tags | Should -Contain 'WindowsAzureActiveDirectoryIntegratedApp'
        }
    }

    It 'turns shared keys off after the app uses the managed identity' {
        $st = Get-Calls '^storage account create'
        $st.Count | Should -Be 1
        $st[0].Line | Should -Match '--allow-blob-public-access false'
        $order = [string[]]@($global:Fake.Calls.Line)
        $off = [array]::FindLastIndex($order, [Predicate[string]]{ param($l) $l -match '^storage account update .*--allow-shared-key-access false' })
        $settings = [array]::FindIndex($order, [Predicate[string]]{ param($l) $l -match '^functionapp config appsettings set' })
        $create = [array]::FindIndex($order, [Predicate[string]]{ param($l) $l -match '^functionapp create' })
        $off | Should -BeGreaterThan $settings
        $settings | Should -BeGreaterThan $create
    }

    It 'gives the managed identity data roles on the storage account' {
        $roles = (Get-Calls '^role assignment create .*uami-principal').Line
        $roles -join "`n" | Should -Match 'Storage Blob Data Owner'
        $roles -join "`n" | Should -Match 'Storage Table Data Contributor'
        $roles -join "`n" | Should -Not -Match 'Queue'
    }

    It 'creates a Flex Consumption Python 3.12 app with the identity for deployment storage' {
        $f = Get-Calls '^functionapp create'
        $f.Count | Should -Be 1
        $f[0].Line | Should -Match '--flexconsumption-location eastus'
        $f[0].Line | Should -Match '--runtime python --runtime-version 3.12'
        $f[0].Line | Should -Match '--deployment-storage-auth-type UserAssignedIdentity'
    }

    It 'adds the managed identity as the only credential of the monitor app' {
        $fic = Get-Calls '^rest --method POST .*federatedIdentityCredentials'
        $fic.Count | Should -Be 1
        $fic[0].Body.subject | Should -Be 'uami-principal'
        $fic[0].Body.audiences | Should -Be @('api://AzureADTokenExchange')
        $fic[0].Body.issuer | Should -Be 'https://login.microsoftonline.com/tenant-1/v2.0'
        Get-Calls 'addPassword|credential reset' | Should -BeNullOrEmpty
    }

    It 'grants admin consent for each permission' {
        $grants = Get-Calls '^rest --method POST .*appRoleAssignedTo' | Where-Object { $_.Body.appRoleId -like 'role-*' }
        $roles = $grants.Body.appRoleId | ForEach-Object { $_ -replace '^role-', '' } | Sort-Object
        $roles | Should -Be (@('ActivityFeed.Read', 'Application.Read.All', 'AuditLogsQuery.Read.All', 'Mail.Send', 'MailboxSettings.ReadWrite',
                              'RoleManagement.Read.Directory', 'User.EnableDisableAccount.All', 'User.Read.All',
                              'User.ReadBasic.All', 'User.RevokeSessions.All') | Sort-Object)
    }

    It 'gives you the Monitor.Admin role; the function, not assignment, decides UI access' {
        $admin = Get-Calls '^rest --method POST .*appRoleAssignedTo' | Where-Object { $_.Body.appRoleId -eq '6c5d6f3e-2b1a-4c8e-9a7d-3f2e1b0c9d8a' }
        $admin.Body.principalId | Should -Be 'me-id'
        $created = Get-Calls '^rest --method POST --url \S+/servicePrincipals '
        @($created).Count | Should -Be 2
        @($created | Where-Object { $_.Body.appRoleAssignmentRequired }).Count | Should -Be 0
    }

    It 'allows the management UI origin in CORS (POST from the UI got HTTP 403 without it)' {
        $patch = @(Get-Calls '^rest --method PATCH --url \S+/config/web ')
        $patch.Count | Should -Be 1
        $patch[0].Body.properties.cors.allowedOrigins | Should -Contain 'https://func-test.azurewebsites.net'
    }

    It 'gives the function the service principal ID of the monitor app' {
        (Get-Calls '^functionapp config appsettings set')[0].Line | Should -Match 'MONITOR_SP_ID=sp-app-1'
    }

    It 'sets keyless app settings and removes the key-based connection string' {
        $set = (Get-Calls '^functionapp config appsettings set')[0].Line
        $set | Should -Match 'MANAGED_IDENTITY_CLIENT_ID=uami-client'
        $set | Should -Match 'AzureWebJobsStorage__credential=managedidentity'
        $set | Should -Match 'STORAGE_ACCOUNT_NAME='
        $set | Should -Match 'ADMIN_EMAIL=security@contoso.com'
        $set | Should -Match 'MONITOR_HOSTNAME=func-test.azurewebsites.net'
        $set | Should -Not -Match 'CLIENT_SECRET'
        (Get-Calls '^functionapp config appsettings delete')[0].Line | Should -Match 'AzureWebJobsStorage'
    }

    It 'turns on App Service Authentication with the script endpoints excluded' {
        $auth = Get-Calls '^rest --method PUT .*authsettingsV2'
        $auth.Count | Should -Be 1
        $auth[0].Body.properties.globalValidation.excludedPaths | Should -Contain '/api/status'
        $auth[0].Body.properties.globalValidation.excludedPaths | Should -Contain '/admin/*'
        $auth[0].Body.properties.globalValidation.requireAuthentication | Should -BeTrue
    }

    It 'creates the health alerts and deploys the code' {
        (Get-Calls '^rest --method PUT .*actionGroups').Count | Should -Be 1
        (Get-Calls '^rest --method PUT .*scheduledQueryRules').Count | Should -Be 3     # no runs, errors, code deployed
        (Get-Calls '^functionapp deployment source config-zip').Count | Should -Be 1
    }

    It 'writes the verified domains (TENANT_DOMAINS), so a second domain is internal' {
        $global:Fake.Created.settings['TENANT_DOMAINS'] -split ',' | Should -Contain 'contoso.com'
    }

    It 'records the grants of this run for the monitor (INSTALL_GRANTS)' {
        $v = $global:Fake.Created.settings['INSTALL_GRANTS']
        $v | Should -Match '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ;admin@contoso\.com;'
        ($v -split ';')[2] -split ',' | Should -Contain 'Mail.Send'
        ($v -split ';')[2] -split ',' | Should -Contain 'ActivityFeed.Read'
        $v | Should -Not -Match 'User\.Read$'      # the admin UI app's delegated permission is not a grant to the monitor
    }

    It 'sends telemetry with the managed identity only, after its role applies' {
        $role = @(Get-Calls '^role assignment create .*uami-principal.*Monitoring Metrics Publisher')
        $role.Count | Should -Be 1
        $role[0].Line | Should -Match '--scope \S+/components/appi'
        Should -Invoke Start-Sleep -Scope Describe -ParameterFilter { $Seconds -ge 250 }
        $global:Fake.Created.settings['APPLICATIONINSIGHTS_AUTHENTICATION_STRING'] | Should -Be 'Authorization=AAD;ClientId=uami-client'
        $put = @(Get-Calls '^rest --method PUT --url \S+/components/appi ' | Where-Object { $_.Body.properties.DisableLocalAuth })
        $put.Count | Should -Be 1
        $put[0].Body.properties.WorkspaceResourceId | Should -Be '/subscriptions/sub-1/ws'
        $calls = @($global:Fake.Calls)
        $settings = [array]::FindIndex([string[]]$calls.Line, [Predicate[string]]{ param($l) $l -match '^functionapp config appsettings set' })
        $roleAt = [array]::FindIndex([string[]]$calls.Line, [Predicate[string]]{ param($l) $l -match '^role assignment create .*Monitoring Metrics Publisher' })
        $off = [array]::FindIndex($calls, [Predicate[object]]{ param($c) $c.Line -match '/components/' -and $c.Body -and $c.Body.properties.PSObject.Properties['DisableLocalAuth'] })
        $roleAt | Should -BeLessThan $settings
        $off | Should -BeGreaterThan $settings -Because 'local auth goes off after the app has the identity setting'
    }

    It 'turns off deployment with a user name and password' {
        foreach ($kind in 'scm', 'ftp') {
            $put = @(Get-Calls "^rest --method PUT --url \S+/basicPublishingCredentialsPolicies/$kind ")
            $put.Count | Should -Be 1
            $put[0].Body.properties.allow | Should -BeFalse
        }
    }

    It 'alerts on Azure changes to the monitor, set after the configuration changes' {
        $alert = @(Get-Calls '^rest --method PUT --url \S+/activityLogAlerts/alert-m365-ato-monitor-azure-change ')
        $alert.Count | Should -Be 1
        $p = $alert[0].Body.properties
        $p.scopes | Should -Be @('/subscriptions/sub-1/resourceGroups/rg-m365-ato-monitor')
        $p.actions.actionGroups[0].actionGroupId | Should -Match '/actionGroups/ag-m365-ato-monitor$'
        $ops = @(@($p.condition.allOf | Where-Object { $_.PSObject.Properties['anyOf'] })[0].anyOf | ForEach-Object { $_.equals })
        $ops | Should -Contain 'Microsoft.Web/sites/config/write'
        $ops | Should -Contain 'Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials/write'
        $ops | Should -Contain 'Microsoft.Authorization/roleAssignments/write'
        $ops | Should -Not -Contain 'Microsoft.Insights/actionGroups/write'   # the app changes it with the alert mailbox
        $order = [string[]]@($global:Fake.Calls.Line)
        $at = [array]::FindIndex($order, [Predicate[string]]{ param($l) $l -match 'activityLogAlerts' -and $l -match '--method PUT' })
        $lastConfig = [array]::FindLastIndex($order, [Predicate[string]]{ param($l)
            $l -match '^functionapp config appsettings|^storage account update|--method (PUT|PATCH) --url \S+/(config/|components/|basicPublishing)' })
        $deploy = [array]::FindIndex($order, [Predicate[string]]{ param($l) $l -match '^functionapp deployment source config-zip' })
        $at | Should -BeGreaterThan $lastConfig
        $deploy | Should -BeGreaterThan $at
    }

    It 'alerts on a code deployment from the storage logs of the deployments container only' {
        $dcr = @(Get-Calls '^rest --method PUT --url \S+/dataCollectionRules/dcr-m365-ato-monitor-deploy-logs ')
        $dcr.Count | Should -Be 1
        $dcr[0].Body.kind | Should -Be 'WorkspaceTransforms'
        $dcr[0].Body.properties.dataFlows[0].streams | Should -Be @('Microsoft-Table-StorageBlobLogs')
        $dcr[0].Body.properties.dataFlows[0].transformKql | Should -Match "ObjectKey contains '/deployments/'"
        $link = @(Get-Calls '^rest --method PATCH --url \S+/sub-1/ws ')
        $link[0].Body.properties.defaultDataCollectionRuleResourceId | Should -Match '/dataCollectionRules/dcr-m365-ato-monitor-deploy-logs$'
        $diag = @(Get-Calls '^rest --method PUT --url \S+/blobServices/default/providers/Microsoft.Insights/diagnosticSettings/')
        $diag[0].Body.properties.logs.category | Should -Be @('StorageWrite')
        $rule = @(Get-Calls '^rest --method PUT --url \S+/scheduledQueryRules/alert-m365-ato-monitor-code-deployed ')
        $rule[0].Body.properties.criteria.allOf[0].query | Should -Match 'StorageBlobLogs'
        $rule[0].Body.properties.autoMitigate | Should -BeFalse        # no "resolved" email
        $rule[0].Body.properties.scopes | Should -Be @('/subscriptions/sub-1/ws')
    }
}

Describe 'Mail.Send for the alert mailbox only (-MailSendScope mailbox)' {
    BeforeAll {
        New-FakeAzure
        New-FakeExchange
        Mock Start-Sleep {}
        Mock Read-Host { 'y' }
        Mock Invoke-WebRequest { [pscustomobject]@{ StatusCode = 200; Content = '{"status":"healthy","checks":{"azure_ad_token":"ok"}}' } }
        Mock Get-Module { [pscustomobject]@{ Name = 'ExchangeOnlineManagement' } } -ParameterFilter { $Name -eq 'ExchangeOnlineManagement' }
        Mock Import-Module {} -ParameterFilter { $Name -eq 'ExchangeOnlineManagement' }
        Mock Install-Module {}
        Mock Test-Bound { $false }
        $DryRun = $false; $Yes = $true; $Update = $false
        $AdminEmail = 'security@contoso.com'; $Location = 'eastus'; $Name = 'm365-ato-monitor'
        $ResponsePermissions = 'no'; $MailSendScope = 'mailbox'; $UiAdmins = @(); $SubscriptionId = ''
        Install-Monitor
    }

    It 'signs in to Exchange Online with a device code (a URL and a code; no browser opens)' {
        Get-ExoCalls '^Connect-ExchangeOnline device=True$' | Should -HaveCount 1
    }

    It 'loads only the Exchange Online cmdlets that the script uses (-CommandName)' {
        $global:Exo.CommandName | Should -Be $script:ExchangeCmdlets
    }

    It 'makes a hidden mail-enabled security group with the alert mailbox as the member' {
        Get-ExoCalls '^New-DistributionGroup m365-ato-monitor-senders Security$' | Should -HaveCount 1
        Get-ExoCalls '^Set-DistributionGroup m365-ato-monitor-senders hidden=True$' | Should -HaveCount 1
        $global:Exo.Members | Should -Be @('security@contoso.com')
    }

    It 'gives the app Application Mail.Send for the members of the group only' {
        Get-ExoCalls '^New-ServicePrincipal app-1 sp-app-1$' | Should -HaveCount 1
        Get-ExoCalls "^New-ManagementScope m365-ato-monitor-senders scope \| MemberOfGroup -eq 'CN=m365-ato-monitor-senders," | Should -HaveCount 1
        Get-ExoCalls '^New-ManagementRoleAssignment m365-ato-monitor-senders Mail.Send app-1 \| sp-app-1 \| Application Mail.Send \| m365-ato-monitor-senders scope$' |
            Should -HaveCount 1
        Get-ExoCalls '^Disconnect-ExchangeOnline$' | Should -HaveCount 1
    }

    It 'grants no tenant-wide Graph Mail.Send' {
        $roles = Get-GraphRoles 'sp-app-1'
        $roles | Should -Contain 'User.ReadBasic.All'       # the list is read
        $roles | Should -Not -Contain 'Mail.Send'
    }

    It 'tells the function the scope and the group' {
        $global:Fake.Created.settings['MAIL_SEND_SCOPE'] | Should -Be 'mailbox'
        $global:Fake.Created.settings['MAIL_SEND_GROUP'] | Should -Be 'm365-ato-monitor-senders'
    }

    It 'does not sign in to Exchange Online with -Update' {
        $global:Exo.Calls.Clear()
        $Update = $true; $AdminEmail = ''
        Install-Monitor
        $global:Exo.Calls | Should -BeNullOrEmpty
        $global:Fake.Created.settings['MAIL_SEND_GROUP'] | Should -Be 'm365-ato-monitor-senders'
    }
}

Describe 'The Mail.Send question of a first install' {
    BeforeAll {
        Mock Start-Sleep {}
        Mock Write-Host {}
        Mock Invoke-WebRequest { [pscustomobject]@{ StatusCode = 200; Content = '{"status":"healthy","checks":{"azure_ad_token":"ok"}}' } }
        Mock Get-Module { [pscustomobject]@{ Name = 'ExchangeOnlineManagement' } } -ParameterFilter { $Name -eq 'ExchangeOnlineManagement' }
        Mock Import-Module {} -ParameterFilter { $Name -eq 'ExchangeOnlineManagement' }
        Mock Install-Module {}
        Mock Complete-Install {}
        Mock Test-Bound { $false }
        # Each question, and the answer to "Choice" (the Mail.Send question). Every other answer is y.
        Mock Read-Host { $global:Asked.Add("$Prompt"); if ("$Prompt" -like 'Choice*') { $global:Choice } else { 'y' } }
    }

    BeforeEach {
        New-FakeAzure
        New-FakeExchange
        $global:Asked = [System.Collections.Generic.List[string]]::new()
        $global:Choice = ''
        $DryRun = $false; $Yes = $false; $Update = $false; $Tenant = ''
        $AdminEmail = 'security@contoso.com'; $Location = 'eastus'; $Name = 'm365-ato-monitor'
        $ResponsePermissions = 'no'; $MailSendScope = 'tenant'; $UiAdmins = @(); $SubscriptionId = ''
    }

    It 'has tenant as the default of -MailSendScope' {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '..' 'install.ps1'), [ref]$null, [ref]$null)
        $p = $ast.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq 'MailSendScope' }
        $p.DefaultValue.Value | Should -Be 'tenant'
    }

    It 'asks one time, and Enter gives Mail.Send for every mailbox with no Exchange Online sign-in' {
        Install-Monitor
        @($global:Asked | Where-Object { $_ -like 'Choice*' }) | Should -Be @('Choice [1]')
        $global:Exo.Calls | Should -BeNullOrEmpty
        Get-GraphRoles 'sp-app-1' | Should -Contain 'Mail.Send'
        $global:Fake.Created.settings['MAIL_SEND_SCOPE'] | Should -Be 'tenant'
    }

    It 'limits Mail.Send to the alert mailbox for the answer <_>' -ForEach '2', 'mailbox' {
        $global:Choice = $_
        Install-Monitor
        Get-ExoCalls '^Connect-ExchangeOnline device=True$' | Should -HaveCount 1
        Get-GraphRoles 'sp-app-1' | Should -Not -Contain 'Mail.Send'
        $global:Fake.Created.settings['MAIL_SEND_SCOPE'] | Should -Be 'mailbox'
    }

    It 'does not ask on a rerun: the installation keeps its scope' {
        $global:Choice = '2'
        Install-Monitor
        $global:Asked.Clear()
        $global:Choice = 'not asked'
        Install-Monitor
        @($global:Asked | Where-Object { $_ -like 'Choice*' }) | Should -BeNullOrEmpty
        $global:Fake.Created.settings['MAIL_SEND_SCOPE'] | Should -Be 'mailbox'
    }

    It 'does not ask with -Yes: every mailbox' {
        $Yes = $true
        Install-Monitor
        $global:Asked | Should -BeNullOrEmpty
        $global:Exo.Calls | Should -BeNullOrEmpty
        $global:Fake.Created.settings['MAIL_SEND_SCOPE'] | Should -Be 'tenant'
    }

    It 'does not ask with -MailSendScope' {
        $MailSendScope = 'mailbox'
        Mock Test-Bound { $true } -ParameterFilter { $Name -eq 'MailSendScope' }
        Install-Monitor
        @($global:Asked | Where-Object { $_ -like 'Choice*' }) | Should -BeNullOrEmpty
        $global:Fake.Created.settings['MAIL_SEND_SCOPE'] | Should -Be 'mailbox'
    }

    It 'stops before any change for an answer that is not a choice' {
        $global:Choice = 'y'
        { Install-Monitor } | Should -Throw "*'y' is not a choice*"
        Get-Calls ' create|appsettings set|provider register|^rest --method (POST|PUT|PATCH|DELETE)' | Should -BeNullOrEmpty
        $global:Exo.Calls | Should -BeNullOrEmpty
    }
}

Describe 'An account with no mailbox as the alert mailbox' {
    BeforeEach {
        New-FakeAzure
        $global:Said = [System.Collections.Generic.List[string]]::new()
        Mock Write-Host { $global:Said.Add("$Object") }
        $DryRun = $false; $Yes = $false; $Update = $false; $Tenant = ''; $SubscriptionId = ''; $AdminEmail = ''
    }

    It 'offers your own account as the default when it has a mailbox' {
        Mock Read-Host { '' }
        Test-Prerequisites
        Read-AlertMailbox | Should -Be 'admin@contoso.com'
        Should -Invoke Read-Host -Times 1 -Exactly -ParameterFilter { "$Prompt" -like '*`[admin@contoso.com`]' }
    }

    It 'does not offer your own account when it has no mailbox, and says why' {
        $global:Fake.Created.meNoMail = $true
        Mock Read-Host { 'shared@contoso.com' }
        Test-Prerequisites
        Read-AlertMailbox | Should -Be 'shared@contoso.com'
        Should -Invoke Read-Host -Times 1 -Exactly -ParameterFilter { "$Prompt" -notlike '*admin@contoso.com*' }
        ($global:Said -join "`n") | Should -Match 'Your sign-in admin@contoso\.com has no email address, so it has no mailbox'
    }

    It 'stops before any change with -Yes and no -AdminEmail when your account has no mailbox' {
        $global:Fake.Created.meNoMail = $true
        $Yes = $true; $Location = 'eastus'; $Name = 'm365-ato-monitor'
        $ResponsePermissions = 'no'; $MailSendScope = 'tenant'; $UiAdmins = @()
        { Install-Monitor } | Should -Throw '*alert mailbox is missing*'
        Get-Calls ' create|appsettings set|provider register|^rest --method (POST|PUT|PATCH|DELETE)' | Should -BeNullOrEmpty
    }

    It 'stops before any change when the alert mailbox is an account with no mailbox' {
        $Yes = $true; $Location = 'eastus'; $Name = 'm365-ato-monitor'; $AdminEmail = 'nomail@contoso.com'
        $ResponsePermissions = 'no'; $MailSendScope = 'tenant'; $UiAdmins = @()
        { Install-Monitor } | Should -Throw '*nomail@contoso.com has no mailbox*'
        ($global:Said -join "`n") | Should -Match 'Fix:.*shared mailbox \(free, no license\)'
        Get-Calls ' create|appsettings set|provider register|^rest --method (POST|PUT|PATCH|DELETE)' | Should -BeNullOrEmpty
    }

    It 'only warns on an update, which cannot take another alert mailbox' {
        Test-Prerequisites
        { Test-AlertMailbox 'nomail@contoso.com' -WarnOnly } | Should -Not -Throw
        ($global:Said -join "`n") | Should -Match 'WARN  nomail@contoso\.com has no email address in Entra ID'
    }

    It 'only warns when a licensed account has no email address in Entra ID' {
        Test-Prerequisites
        Test-AlertMailbox 'nosync@contoso.com'
        ($global:Said -join "`n") | Should -Match 'WARN  nosync@contoso\.com has no email address in Entra ID'
    }

    It 'does not warn for a mailbox' {
        Test-Prerequisites
        Test-AlertMailbox 'security@contoso.com'
        ($global:Said -join "`n") | Should -Not -Match 'has no email address'
    }
}

Describe 'Change an install from tenant-wide to the alert mailbox' {
    BeforeAll {
        Mock Start-Sleep {}
        Mock Read-Host { 'y' }
        Mock Invoke-WebRequest { [pscustomobject]@{ StatusCode = 200; Content = '{"status":"healthy","checks":{"azure_ad_token":"ok"}}' } }
        Mock Get-Module { [pscustomobject]@{ Name = 'ExchangeOnlineManagement' } } -ParameterFilter { $Name -eq 'ExchangeOnlineManagement' }
        Mock Import-Module {} -ParameterFilter { $Name -eq 'ExchangeOnlineManagement' }
        Mock Install-Module {}
        $DryRun = $false; $Yes = $true; $Update = $false
        $AdminEmail = 'security@contoso.com'; $Location = 'eastus'; $Name = 'm365-ato-monitor'
        $ResponsePermissions = 'no'; $UiAdmins = @(); $SubscriptionId = ''
    }

    BeforeEach {
        New-FakeAzure
        $MailSendScope = 'tenant'
        Mock Test-Bound { $false }
        $AdminEmail = 'security@contoso.com'
    }

    It 'keeps the tenant-wide scope on a rerun without -MailSendScope' {
        New-FakeExchange
        Install-Monitor
        $MailSendScope = 'mailbox'          # not given on the command line; the stored choice wins
        $AdminEmail = ''
        Install-Monitor
        $global:Exo.Calls | Should -BeNullOrEmpty
        Get-GraphRoles 'sp-app-1' | Should -Contain 'Mail.Send'
        $global:Fake.Created.settings['MAIL_SEND_SCOPE'] | Should -Be 'tenant'
    }

    It 'removes the Graph Mail.Send and the old one-address grant after Exchange shows the new grant' {
        New-FakeExchange -OldObjects $true
        Install-Monitor
        Get-GraphRoles 'sp-app-1' | Should -Contain 'Mail.Send'
        $MailSendScope = 'mailbox'
        Mock Test-Bound { $true } -ParameterFilter { $Name -eq 'MailSendScope' }
        Install-Monitor
        Get-GraphRoles 'sp-app-1' | Should -Not -Contain 'Mail.Send'
        Get-GraphRoles 'sp-app-1' | Should -Contain 'User.ReadBasic.All'
        $global:Fake.Created.settings['MAIL_SEND_SCOPE'] | Should -Be 'mailbox'
        Get-ExoCalls '^Remove-ManagementRoleAssignment M365 ATO Monitor Mail.Send$' | Should -HaveCount 1
        Get-ExoCalls '^Remove-ManagementScope M365 ATO Monitor alert mailbox$' | Should -HaveCount 1
    }

    It 'keeps the Graph Mail.Send, the old grant, and the tenant scope when Exchange does not show the grant' {
        New-FakeExchange -InScope $false -OldObjects $true
        Install-Monitor
        $MailSendScope = 'mailbox'
        Mock Test-Bound { $true } -ParameterFilter { $Name -eq 'MailSendScope' }
        Install-Monitor
        Get-GraphRoles 'sp-app-1' | Should -Contain 'Mail.Send'
        Get-ExoCalls '^Remove-' | Should -BeNullOrEmpty
        $global:Fake.Created.settings['MAIL_SEND_SCOPE'] | Should -Be 'tenant'
        $global:Fake.Created.settings['MAIL_SEND_GROUP'] | Should -BeNullOrEmpty
    }

    It 'puts the alert mailbox set in the management UI into the group' {
        New-FakeExchange
        Install-Monitor
        Mock Invoke-WebRequest { [pscustomobject]@{ StatusCode = 200
            Content = '{"status":"healthy","checks":{"azure_ad_token":"ok"},"config":{"admin_email":"alerts@contoso.com"}}' } }
        $MailSendScope = 'mailbox'; $AdminEmail = ''
        Mock Test-Bound { $true } -ParameterFilter { $Name -eq 'MailSendScope' }
        Install-Monitor
        $global:Exo.Members | Should -Contain 'alerts@contoso.com'
        Get-GraphRoles 'sp-app-1' | Should -Not -Contain 'Mail.Send'
    }

    It 'leaves out an earlier alert mailbox that has no mailbox, and moves the health alerts with -AdminEmail' {
        New-FakeExchange
        Install-Monitor
        $global:Exo.NoMailbox = @('root@contoso.onmicrosoft.com')
        Mock Invoke-WebRequest { [pscustomobject]@{ StatusCode = 200
            Content = '{"status":"healthy","checks":{"azure_ad_token":"ok"},"config":{"admin_email":"root@contoso.onmicrosoft.com"}}' } }
        $MailSendScope = 'mailbox'; $AdminEmail = 'alerts@contoso.com'
        Mock Test-Bound { $true } -ParameterFilter { $Name -in 'MailSendScope', 'AdminEmail' }
        $global:Fake.Calls.Clear()
        { Install-Monitor } | Should -Not -Throw
        $global:Exo.Members | Should -Be @('alerts@contoso.com')
        $global:Fake.Created.settings['ADMIN_EMAIL'] | Should -Be 'alerts@contoso.com'
        $ag = @(Get-Calls '^rest --method PUT --url \S+/actionGroups/')
        $ag.Count | Should -Be 1
        $ag[0].Body.properties.emailReceivers[0].emailAddress | Should -Be 'alerts@contoso.com'
    }

    It 'stops when the new alert mailbox has no mailbox' {
        New-FakeExchange
        Install-Monitor
        $global:Exo.NoMailbox = @('nobox@contoso.com')
        $MailSendScope = 'mailbox'; $AdminEmail = 'nobox@contoso.com'
        Mock Test-Bound { $true } -ParameterFilter { $Name -in 'MailSendScope', 'AdminEmail' }
        { Install-Monitor } | Should -Throw '*Exchange Online has no mailbox nobox@contoso.com*'
    }
}

Describe 'Alert mailbox set in the management UI' {
    BeforeAll {
        Mock Start-Sleep {}
        Mock Read-Host { 'y' }
        $DryRun = $false; $Yes = $true; $Update = $false
        $Location = 'eastus'; $Name = 'm365-ato-monitor'
        $ResponsePermissions = 'no'; $MailSendScope = 'tenant'; $UiAdmins = @(); $SubscriptionId = ''
    }

    BeforeEach {
        New-FakeAzure
        $AdminEmail = 'security@contoso.com'
        Mock Invoke-WebRequest { [pscustomobject]@{ StatusCode = 200; Content = '{"status":"healthy","checks":{"azure_ad_token":"ok"}}' } }
        Install-Monitor
        Mock Invoke-WebRequest { [pscustomobject]@{ StatusCode = 200
            Content = '{"status":"healthy","checks":{"azure_ad_token":"ok"},"config":{"admin_email":"alerts@contoso.com"}}' } }
        $global:Said = [System.Collections.Generic.List[string]]::new()
        Mock Write-Info { $global:Said.Add($Text) }
        Mock Write-Warn2 { $global:Said.Add("WARN $Text") }
    }

    It 'shows the UI value in the plan of -Update and keeps it' {
        $Update = $true; $AdminEmail = ''
        Install-Monitor
        $global:Said | Should -Contain 'Alert mailbox:   alerts@contoso.com (set in the management UI; it stays)'
        $global:Said | Where-Object { $_ -like 'WARN*management UI set*' } | Should -BeNullOrEmpty
        $global:Fake.Created.settings['ADMIN_EMAIL'] | Should -Be 'security@contoso.com'
    }

    It 'warns that the UI value wins over -AdminEmail' {
        $AdminEmail = 'soc@contoso.com'
        Mock Test-Bound { $true } -ParameterFilter { $Name -eq 'AdminEmail' }
        Install-Monitor
        $global:Said | Should -Contain 'Alert mailbox:   alerts@contoso.com (set in the management UI; it stays)'
        $global:Said | Where-Object { $_ -like 'WARN The management UI set the alert mailbox to alerts@contoso.com.*' } | Should -HaveCount 1
        $global:Fake.Created.settings['ADMIN_EMAIL'] | Should -Be 'soc@contoso.com'
    }

    It 'shows the new address of -AdminEmail when the UI did not change the mailbox' {
        Mock Invoke-WebRequest { [pscustomobject]@{ StatusCode = 200
            Content = '{"status":"healthy","checks":{"azure_ad_token":"ok"},"config":{"admin_email":"security@contoso.com"}}' } }
        $AdminEmail = 'soc@contoso.com'
        Mock Test-Bound { $true } -ParameterFilter { $Name -eq 'AdminEmail' }
        Install-Monitor
        $global:Said | Should -Contain 'Alert mailbox:   soc@contoso.com'
        $global:Said | Where-Object { $_ -like 'WARN*management UI set*' } | Should -BeNullOrEmpty
    }
}

Describe 'Health alert receivers on a mailbox change' {
    It 'keeps the other receivers, tags, and enabled state' {
        New-FakeAzure
        Mock Start-Sleep {}
        Mock Read-Host { 'y' }
        Mock Invoke-WebRequest { [pscustomobject]@{ StatusCode = 200; Content = '{"status":"healthy","checks":{"azure_ad_token":"ok"}}' } }
        $DryRun = $false; $Yes = $true; $Update = $false; $Tenant = ''
        $AdminEmail = 'security@contoso.com'; $Location = 'eastus'; $Name = 'm365-ato-monitor'
        $ResponsePermissions = 'no'; $MailSendScope = 'tenant'; $UiAdmins = @(); $SubscriptionId = ''
        Install-Monitor
        $ag = $global:Fake.Created.ag
        $ag.tags | Add-Member -NotePropertyName owner -NotePropertyValue 'on-call team'
        $ag.properties.enabled = $false
        $ag.properties.emailReceivers += [pscustomobject]@{ name = 'other'; emailAddress = 'other@contoso.com'; useCommonAlertSchema = $false }
        $ag.properties | Add-Member -NotePropertyName smsReceivers -NotePropertyValue @(
            [pscustomobject]@{ name = 'oncall'; countryCode = '1'; phoneNumber = '5550100' })
        $ag.properties | Add-Member -NotePropertyName webhookReceivers -NotePropertyValue @(
            [pscustomobject]@{ name = 'tickets'; serviceUri = 'https://tickets.example.test/hook'; useCommonAlertSchema = $true })
        $global:Fake.Calls.Clear()
        Mock Test-Bound { $true } -ParameterFilter { $Name -eq 'AdminEmail' }
        Set-HealthAlerts 'new@contoso.com' 'eastus'
        $put = @(Get-Calls '^rest --method PUT --url \S+/actionGroups/')
        $put | Should -HaveCount 1
        $body = $put[0].Body
        $body.properties.emailReceivers[0].emailAddress | Should -Be 'new@contoso.com'
        $body.properties.emailReceivers[1].emailAddress | Should -Be 'other@contoso.com'
        $body.properties.smsReceivers[0].phoneNumber | Should -Be '5550100'
        $body.properties.webhookReceivers[0].serviceUri | Should -Be 'https://tickets.example.test/hook'
        $body.properties.enabled | Should -BeFalse
        $body.tags.owner | Should -Be 'on-call team'
    }
}

Describe 'Management UI session length (-UiSessionHours)' {
    BeforeAll {
        New-FakeAzure
        Mock Start-Sleep {}
        Mock Read-Host { 'y' }
        Mock Invoke-WebRequest { [pscustomobject]@{ StatusCode = 200; Content = '{"status":"healthy","checks":{"azure_ad_token":"ok"}}' } }
        $DryRun = $false; $Yes = $true; $Update = $false; $Tenant = ''
        $AdminEmail = 'security@contoso.com'; $Location = 'eastus'; $Name = 'm365-ato-monitor'
        $ResponsePermissions = 'no'; $MailSendScope = 'tenant'; $UiAdmins = @(); $SubscriptionId = ''
        $UiSessionHours = 0
        Install-Monitor
    }

    It 'sets no length by default (the App Service default of 8 hours)' {
        $auth = @(Get-Calls '^rest --method PUT .*authsettingsV2')
        $auth | Should -HaveCount 1
        $auth[0].Body.properties.login.PSObject.Properties['cookieExpiration'] | Should -BeNullOrEmpty
    }

    It 'sets the length, and a later run without the option keeps it' {
        $global:Fake.Calls.Clear()
        $UiSessionHours = 1
        Set-EasyAuth 'ui-client'
        $auth = @(Get-Calls '^rest --method PUT .*authsettingsV2')
        $auth | Should -HaveCount 1
        $auth[0].Body.properties.login.cookieExpiration.timeToExpiration | Should -Be '01:00:00'
        $auth[0].Body.properties.login.cookieExpiration.convention | Should -Be 'FixedTime'

        $global:Fake.Calls.Clear()
        $UiSessionHours = 0
        Set-EasyAuth 'ui-client'
        # Unchanged: no PUT. A PUT would have to carry the same length.
        $put = @(Get-Calls '^rest --method PUT .*authsettingsV2')
        if ($put.Count) { $put[0].Body.properties.login.cookieExpiration.timeToExpiration | Should -Be '01:00:00' }
    }
}

Describe 'Organization metadata across tenants' {
    BeforeEach {
        $script:TenantId = 'next-tenant'
        $script:TenantName = 'Previous tenant'
        $script:TenantDomain = 'previous.example'
        $script:TenantDomains = @('previous.example')
    }

    It 'clears previous metadata when Graph refuses, and still checks the next mailbox' {
        Mock Invoke-Rest { throw 'Mock Graph 403' } -ParameterFilter { $Url -like '*/organization' }
        Mock Invoke-Rest { [pscustomobject]@{ value = @([pscustomobject]@{ userPrincipalName = 'security@next.example' }) } } `
            -ParameterFilter { $Url -like '*/users' }
        Read-Organization
        $script:TenantName | Should -BeNullOrEmpty
        $script:TenantDomain | Should -BeNullOrEmpty
        $script:TenantDomains | Should -BeNullOrEmpty
        { Test-AlertMailbox 'security@next.example' } | Should -Not -Throw
        Should -Invoke Invoke-Rest -Times 1 -Exactly -ParameterFilter { $Url -like '*/users' }
    }

    It 'clears previous metadata when the organization list is empty' {
        Mock Invoke-Rest { [pscustomobject]@{ value = @() } }
        Read-Organization
        $script:TenantName | Should -BeNullOrEmpty
        $script:TenantDomain | Should -BeNullOrEmpty
        $script:TenantDomains | Should -BeNullOrEmpty
    }

    It 'loads only the next organization after clearing the previous metadata' {
        Mock Invoke-Rest { [pscustomobject]@{ value = @([pscustomobject]@{
            displayName = 'Next tenant'; verifiedDomains = @([pscustomobject]@{
                name = 'next.example'; isDefault = $true; isInitial = $false }) }) } }
        Read-Organization
        $script:TenantName | Should -Be 'Next tenant'
        $script:TenantDomain | Should -Be 'next.example'
        $script:TenantDomains | Should -Be @('next.example')
    }
}

Describe 'Management UI sign-in app on a rerun' {
    BeforeAll {
        Mock Start-Sleep {}
        Mock Read-Host { 'y' }
        Mock Invoke-WebRequest { [pscustomobject]@{ StatusCode = 200; Content = '{"status":"healthy","checks":{"azure_ad_token":"ok"}}' } }
        $DryRun = $false; $Yes = $true; $Update = $false
        $AdminEmail = 'security@contoso.com'; $Location = 'eastus'; $Name = 'm365-ato-monitor'
        $ResponsePermissions = 'no'; $MailSendScope = 'tenant'; $UiAdmins = @(); $SubscriptionId = ''
    }

    It 'keeps a redirect URI that someone added, for example for a custom domain' {
        New-FakeAzure
        Install-Monitor
        $ui = @($global:Fake.Created.apps) | Where-Object { $_ -and $_.displayName -eq 'm365-ato-monitor-admin-ui' }
        $ui.web = @{ redirectUris = @('https://func-test.azurewebsites.net/.auth/login/aad/callback',
                                      'https://monitor.contoso.com/.auth/login/aad/callback') }
        $global:Fake.Calls.Clear()
        $AdminEmail = ''
        Install-Monitor
        $patch = @(Get-Calls '^rest --method PATCH --url \S+/applications/' | Where-Object { ($_.Body | ConvertTo-Json -Depth 6 -Compress) -match '"displayName":"m365-ato-monitor-admin-ui"' })
        $patch.Count | Should -Be 1
        $patch[0].Body.web.redirectUris | Should -Be @('https://func-test.azurewebsites.net/.auth/login/aad/callback',
                                                       'https://monitor.contoso.com/.auth/login/aad/callback')
    }
}

Describe 'Reinstall after an uninstall left the Exchange objects' {
    It 'gives the new app its own assignment and removes the one of the deleted app' {
        New-FakeAzure
        New-FakeExchange -OldAppAssignment 'm365-ato-monitor-senders Mail.Send oldapp00'
        Mock Start-Sleep {}
        Mock Read-Host { 'y' }
        Mock Invoke-WebRequest { [pscustomobject]@{ StatusCode = 200; Content = '{"status":"healthy","checks":{"azure_ad_token":"ok"}}' } }
        Mock Get-Module { [pscustomobject]@{ Name = 'ExchangeOnlineManagement' } } -ParameterFilter { $Name -eq 'ExchangeOnlineManagement' }
        Mock Import-Module {} -ParameterFilter { $Name -eq 'ExchangeOnlineManagement' }
        Mock Install-Module {}
        Mock Test-Bound { $false }
        $DryRun = $false; $Yes = $true; $Update = $false
        $AdminEmail = 'security@contoso.com'; $Location = 'eastus'; $Name = 'm365-ato-monitor'
        $ResponsePermissions = 'no'; $MailSendScope = 'mailbox'; $UiAdmins = @(); $SubscriptionId = ''
        Install-Monitor
        Get-ExoCalls '^New-ManagementRoleAssignment m365-ato-monitor-senders Mail.Send app-1 ' | Should -HaveCount 1
        Get-ExoCalls '^Remove-ManagementRoleAssignment m365-ato-monitor-senders Mail.Send oldapp00$' | Should -HaveCount 1
        $global:Fake.Created.settings['MAIL_SEND_GROUP'] | Should -Be 'm365-ato-monitor-senders'
    }
}

Describe 'The alert mailbox must be in the tenant' {
    BeforeEach {
        New-FakeAzure
        Mock Start-Sleep {}
        Mock Read-Host { 'y' }
        $DryRun = $false; $Yes = $true; $Update = $false; $Tenant = ''
        $Location = 'eastus'; $Name = 'm365-ato-monitor'
        $ResponsePermissions = 'no'; $MailSendScope = 'tenant'; $UiAdmins = @(); $SubscriptionId = ''
    }

    It 'stops before any change for a mailbox of another tenant, and names the -Tenant command' {
        $AdminEmail = 'security@fabrikam.com'
        { Install-Monitor } | Should -Throw '*security@fabrikam.com is not in the tenant*Contoso*'
        Get-Calls '^(group|identity|storage account|functionapp) create' | Should -BeNullOrEmpty
        Get-Calls '^rest --method (POST|PUT|PATCH)' | Should -BeNullOrEmpty
    }

    It 'stops for an address of the tenant that is not a mailbox' {
        $AdminEmail = 'nobody@contoso.com'
        { Install-Monitor } | Should -Throw '*has no user or shared mailbox nobody@contoso.com*'
    }

    It 'signs in to the tenant of the alert mailbox when the Azure CLI is not signed in' {
        $global:Fake.Created.signedOut = $true
        $AdminEmail = 'security@contoso.com'
        $Yes = $false
        Test-Prerequisites
        Get-Calls '^login --tenant contoso.com' | Should -HaveCount 1
        $script:TenantName | Should -Be 'Contoso'
    }
}

Describe 'A second tenant (-Tenant)' {
    BeforeAll {
        Mock Start-Sleep {}
        Mock Read-Host { 'y' }
        Mock Invoke-WebRequest { [pscustomobject]@{ StatusCode = 200; Content = '{"status":"healthy","checks":{"azure_ad_token":"ok"}}' } }
        Mock Invoke-RestMethod { [pscustomobject]@{ issuer = "https://login.microsoftonline.com/$($global:FabrikamId)/v2.0" } }
        Mock Test-Bound { $false }
        if (Test-Path $env:M365_ATO_MONITOR_HOME) { Remove-Item -Recurse -Force $env:M365_ATO_MONITOR_HOME }
        New-FakeAzure
        $DryRun = $false; $Yes = $true; $Update = $false
        $Location = 'eastus'; $Name = 'm365-ato-monitor'
        $ResponsePermissions = 'no'; $MailSendScope = 'tenant'; $UiAdmins = @(); $SubscriptionId = ''
        # The first tenant, as a single-tenant install: it is saved too.
        $Tenant = ''; $AdminEmail = 'security@contoso.com'
        Install-Monitor
        $global:Fake.Calls.Clear()
        $Tenant = 'fabrikam.com'; $AdminEmail = 'security@fabrikam.com'
        $Yes = $false                      # the sign-in to the new tenant asks (a browser window)
        Mock Complete-Install {}
        Install-Monitor
        $script:subDuring = (Invoke-Az account show).id
        Restore-AzSubscription
    }

    It 'signs in to the tenant, selects its subscription, and installs there' {
        Get-Calls "^login --tenant $($global:FabrikamId)" | Should -HaveCount 1
        $script:subDuring | Should -Be 'sub-2'
        $script:TenantId | Should -Be $global:FabrikamId
    }

    It 'names the subscription of the second tenant in each az call of that install' {
        $scoped = @($global:Fake.Calls | Where-Object { $_.Args[0] -notin $script:AzNoSubscription })
        $scoped.Count | Should -BeGreaterThan 10
        foreach ($call in $scoped) { $call.Line | Should -Match ' --subscription sub-2( |$)' }
    }

    It 'sets the Azure CLI back to the earlier subscription' {
        (Invoke-Az account show).id | Should -Be 'sub-1'
    }

    It 'puts the organization name in the alert subjects' {
        $global:Fake.Created.settings['TENANT_LABEL'] | Should -Be 'Fabrikam'
    }

    It 'saves both installations, and -List shows them' {
        $records = @(Read-TenantRecords)
        @($records.tenantName) | Should -Be @('Contoso', 'Fabrikam')
        ($records | Where-Object tenantName -eq 'Fabrikam').subscriptionId | Should -Be 'sub-2'
        $out = Show-Installations 6>&1 | Out-String
        $out | Should -Match 'Fabrikam'
        $out | Should -Match 'Contoso'
        $out | Should -Match ([regex]::Escape('https://func-test.azurewebsites.net/api/manage'))
    }

    It 'finds a saved tenant by a short name, without a lookup' {
        Resolve-TenantId 'fabrikam' | Should -Be $global:FabrikamId
        Should -Invoke Invoke-RestMethod -Times 1 -Exactly -Scope Describe     # only the first install looked it up
    }

    It 'asks for the subscription when the tenant has more than one (-Yes: stops with the list)' {
        Remove-Item -Recurse -Force $env:M365_ATO_MONITOR_HOME
        New-FakeAzure
        $global:Fake.Created.extraFabrikamSubs = @(@{ id = 'sub-3'; name = 'Fabrikam dev'; tenantId = $global:FabrikamId; state = 'Enabled' })
        $null = Invoke-AzLogin 'fabrikam.com'                 # signed in to both tenants before
        & az account set --subscription sub-1
        $Tenant = 'fabrikam.com'; $Yes = $true
        { Test-Prerequisites } | Should -Throw '*more than one subscription*'
        Restore-AzSubscription
    }
}

Describe 'Update all installations' {
    It 'runs -Update for each saved installation and continues after a failure' {
        New-FakeAzure   # the Azure CLI check before the loop
        if (Test-Path $env:M365_ATO_MONITOR_HOME) { Remove-Item -Recurse -Force $env:M365_ATO_MONITOR_HOME }
        foreach ($r in @(@{ tenantId = 'tenant-1'; tenantName = 'Contoso'; domain = 'contoso.com'; subscriptionId = 'sub-1'; name = 'm365-ato-monitor' },
                         @{ tenantId = $global:FabrikamId; tenantName = 'Fabrikam'; domain = 'fabrikam.com'; subscriptionId = 'sub-2'; name = 'm365-ato-monitor' })) {
            Save-TenantRecord ([pscustomobject]$r)
        }
        $global:Updated = @()
        Mock Install-Monitor {
            $global:Updated += "$Tenant|$SubscriptionId|$([bool]$Update)"
            if ($Tenant -eq 'tenant-1') { throw 'install.ps1 stopped: The Azure sign-in has expired.' }
        }
        $DryRun = $false; $Yes = $true
        $out = Update-AllInstallations 6>&1 | Out-String
        $global:Updated | Should -Be @("tenant-1|sub-1|True", "$($global:FabrikamId)|sub-2|True")
        $out | Should -Match 'FAILED: The Azure sign-in has expired'
        $out | Should -Match 'updated'
        $script:Confirmed | Should -BeFalse
        $script:Batch | Should -BeFalse
    }
}

Describe 'Exchange Online sign-in in another tenant' {
    It 'stops before it changes anything in Exchange Online' {
        New-FakeAzure
        New-FakeExchange
        $global:Exo.TenantId = '99999999-9999-4999-8999-999999999999'
        Mock Start-Sleep {}
        Mock Read-Host { 'y' }
        Mock Get-Module { [pscustomobject]@{ Name = 'ExchangeOnlineManagement' } } -ParameterFilter { $Name -eq 'ExchangeOnlineManagement' }
        Mock Import-Module {} -ParameterFilter { $Name -eq 'ExchangeOnlineManagement' }
        Mock Test-Bound { $false }
        $DryRun = $false; $Yes = $true; $Update = $false; $Tenant = ''
        $AdminEmail = 'security@contoso.com'; $Location = 'eastus'; $Name = 'm365-ato-monitor'
        $ResponsePermissions = 'no'; $MailSendScope = 'mailbox'; $UiAdmins = @(); $SubscriptionId = ''
        { Install-Monitor } | Should -Throw '*sign-in went to another tenant*'
        Get-ExoCalls '^New-' | Should -BeNullOrEmpty
        Get-ExoCalls '^Disconnect-ExchangeOnline$' | Should -HaveCount 1
    }
}

Describe 'Dry run with the alert mailbox scope' {
    It 'does not sign in to Exchange Online and changes nothing there' {
        New-FakeAzure
        New-FakeExchange
        Mock Start-Sleep {}
        Mock Read-Host { 'y' }
        Mock Get-Module {} -ParameterFilter { $Name -eq 'ExchangeOnlineManagement' }
        Mock Install-Module {}
        $DryRun = $true; $Yes = $true; $Update = $false
        $AdminEmail = 'security@contoso.com'; $Location = 'eastus'; $Name = 'm365-ato-monitor'
        $ResponsePermissions = 'no'; $MailSendScope = 'mailbox'; $UiAdmins = @(); $SubscriptionId = ''
        Install-Monitor
        $global:Exo.Calls | Should -BeNullOrEmpty
        Should -Invoke Install-Module -Times 0
    }
}

Describe 'Dry run' {
    It 'makes no change' {
        New-FakeAzure
        Mock Start-Sleep {}
        $DryRun = $true; $Yes = $true; $Update = $false
        $AdminEmail = 'security@contoso.com'; $Location = 'eastus'; $Name = 'm365-ato-monitor'
        $ResponsePermissions = 'no'; $MailSendScope = 'tenant'; $UiAdmins = @(); $SubscriptionId = ''
        Install-Monitor
        $writes = $global:Fake.Calls | Where-Object {
            $_.Line -match ' create|delete|appsettings set|config-zip|provider register' -or
            $_.Line -match '^rest --method (POST|PUT|PATCH|DELETE)' }
        $writes | Should -BeNullOrEmpty
    }
}

Describe 'Uninstall' {
    It 'deletes both app registrations and the resource group after confirmation' {
        New-FakeAzure
        $global:Fake.Created.rg = $true
        $global:Fake.Created.apps = @(@{ id = 'obj-1'; appId = 'app-1'; displayName = 'm365-ato-monitor'; tags = @('m365-ato-monitor') },
                                       @{ id = 'obj-2'; appId = 'app-2'; displayName = 'm365-ato-monitor-admin-ui'; tags = @('m365-ato-monitor') })
        Mock Read-Host { 'rg-m365-ato-monitor' }
        $DryRun = $false; $Yes = $false; $Name = 'm365-ato-monitor'; $SubscriptionId = ''
        Remove-Monitor
        (Get-Calls '^ad app delete').Count | Should -Be 2
        (Get-Calls '^group delete --name rg-m365-ato-monitor .*--subscription sub-1( |$)').Count | Should -Be 1
    }

    It 'stops when the typed name does not match' {
        New-FakeAzure
        $global:Fake.Created.rg = $true
        Mock Read-Host { 'wrong' }
        $DryRun = $false; $Yes = $false; $Name = 'm365-ato-monitor'; $SubscriptionId = ''
        { Remove-Monitor } | Should -Throw '*did not match*'
        Get-Calls '^group delete' | Should -BeNullOrEmpty
    }
}

Describe 'Exchange Online cmdlets' {
    BeforeAll {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $PSScriptRoot '..' 'install.ps1'), [ref]$null, [ref]$null)
        $defined = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] }, $true) | ForEach-Object { $_.Name })
        $called = @($ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) |
            ForEach-Object { $_.GetCommandName() } | Where-Object { $_ -match '^[A-Za-z]+-[A-Za-z0-9]+$' } | Sort-Object -Unique)
        # Not a function of the script and not a command of a PowerShell module: a command that
        # Exchange Online gives. The fake cmdlets of this file have no module.
        $external = @($called | Where-Object { $_ -notin $defined } | Where-Object {
                $cmd = Get-Command -Name $_ -ErrorAction SilentlyContinue | Select-Object -First 1
                -not $cmd -or -not $cmd.ModuleName })
    }

    It 'loads each Exchange Online cmdlet that the script calls, and no other' {
        # These three are in the module ExchangeOnlineManagement. The session gives the others.
        $module = 'Connect-ExchangeOnline', 'Disconnect-ExchangeOnline', 'Get-ConnectionInformation'
        @($external | Where-Object { $_ -notin $module }) | Should -Be @($script:ExchangeCmdlets | Sort-Object)
    }

    It 'has no function with the name of an Exchange Online cmdlet that it loads' {
        @($defined | Where-Object { $_ -in $script:ExchangeCmdlets }) | Should -BeNullOrEmpty
    }
}

Describe 'Role assignments in a dry run' {
    BeforeEach { New-FakeAzure }

    It 'plans the role when the scope does not exist yet' {
        $global:Fake.Created.missingScopes = @('/subscriptions/sub-1/ag')
        $DryRun = $true
        $out = Set-RoleAssignment 'existing-sp' 'Monitoring Contributor' '/subscriptions/sub-1/ag' 'the monitor app' 6>&1
        "$out" | Should -Match 'PLAN  Give the monitor app the role Monitoring Contributor'
    }

    It 'still fails on a missing scope in a real run' {
        $global:Fake.Created.missingScopes = @('/subscriptions/sub-1/ag')
        $DryRun = $false
        { Set-RoleAssignment 'existing-sp' 'Monitoring Contributor' '/subscriptions/sub-1/ag' 'the monitor app' } | Should -Throw '*ResourceNotFound*'
    }
}

Describe 'Retry while new objects replicate' {
    BeforeEach { New-FakeAzure; Mock Start-Sleep {}; $DryRun = $false }

    It 'retries a role assignment while the new principal is not found' {
        $global:Fake.Created.roleError = "ERROR: (PrincipalNotFound) Principal p1 does not exist in the directory"
        $global:Fake.Created.roleErrorTimes = 2
        Set-RoleAssignment 'p1' 'Storage Table Data Contributor' '/subscriptions/sub-1/x' 'the managed identity'
        $global:Fake.RoleCreates | Should -Be 3
        Should -Invoke Start-Sleep -Times 2
    }

    It 'does not retry another error or a permission error of the person' {
        $global:Fake.Created.roleError = "ERROR: (InvalidRoleDefinitionName) The role is not valid"
        $global:Fake.Created.roleErrorTimes = 5
        { Set-RoleAssignment 'p1' 'Nope' '/subscriptions/sub-1/x' 'the managed identity' } | Should -Throw '*InvalidRoleDefinitionName*'
        $global:Fake.RoleCreates | Should -Be 1
        New-FakeAzure
        $global:Fake.Created.roleError = "ERROR: (AuthorizationFailed) The client does not have authorization (403 Forbidden)"
        $global:Fake.Created.roleErrorTimes = 5
        { Set-RoleAssignment 'p1' 'Storage Table Data Contributor' '/subscriptions/sub-1/x' 'the managed identity' } | Should -Throw '*AuthorizationFailed*'
        $global:Fake.RoleCreates | Should -Be 1
    }
}

Describe 'Invoke-Az' {
    It 'adds the subscription of the run only to calls that work on a subscription' {
        New-FakeAzure
        $script:SubId = 'sub-1'
        foreach ($call in @(@('group', 'show', '--name', 'rg'), @('ad', 'app', 'list', '--display-name', 'x'),
                            @('rest', '--method', 'GET', '--url', 'https://graph.microsoft.com/v1.0/me'),
                            @('group', 'show', '--name', 'rg', '--subscription', 'sub-9'))) {
            try { $null = Invoke-Az @call } catch { }
        }
        $script:SubId = ''
        try { $null = Invoke-Az group show --name rg } catch { }
        $lines = @($global:Fake.Calls.Line)
        $lines[0] | Should -Match '^group show --name rg --subscription sub-1 '
        $lines[1] | Should -Not -Match '--subscription'
        $lines[2] | Should -Not -Match '--subscription'
        $lines[3] | Should -Match '^group show --name rg --subscription sub-9 --only-show-errors'
        $lines[4] | Should -Not -Match '--subscription'
    }

    It 'refuses an argument that az.cmd on Windows cannot take' {
        New-FakeAzure
        { Invoke-Az rest --method GET --url "https://graph.microsoft.com/v1.0/servicePrincipals(appId='x')" } | Should -Throw '*az.cmd*'
        $global:Fake.Calls.Count | Should -Be 0
    }
}

Describe 'The Azure CLI is missing or too old' {
    BeforeEach {
        New-FakeAzure
        $global:Said = [System.Collections.Generic.List[string]]::new()
        Mock Write-Host { $global:Said.Add("$Object") }
        $DryRun = $false; $Yes = $false
        $global:AzPresent = $false
        Mock Test-Tool { $global:AzPresent } -ParameterFilter { $Name -eq 'az' }
        Mock Test-Tool { $true } -ParameterFilter { $Name -in 'winget', 'brew' }
        Mock Get-Platform { 'Windows' }
        Mock Update-SessionPath {}
        # The package manager puts az on the computer.
        Mock Invoke-Tool { $global:AzPresent = $true; $global:LASTEXITCODE = 0 }
    }

    It 'installs it with winget after a yes' {
        Mock Read-Host { 'y' }
        Initialize-AzureCli
        Should -Invoke Invoke-Tool -Times 1 -Exactly -ParameterFilter {
            ($Command -join ' ') -eq 'winget install --id Microsoft.AzureCLI --source winget' }
        Should -Invoke Update-SessionPath -Times 1 -Exactly
        $script:AzVersion | Should -Be ([version]'2.70.0')
    }

    It 'installs it with Homebrew on macOS' {
        Mock Get-Platform { 'macOS' }
        Mock Read-Host { 'y' }
        Initialize-AzureCli
        Should -Invoke Invoke-Tool -Times 1 -Exactly -ParameterFilter { ($Command -join ' ') -eq 'brew install azure-cli' }
    }

    It 'does not install it without a yes' -ForEach @(@{ Answer = 'n' }, @{ Answer = '' }) {
        Mock Read-Host { $Answer }
        { Initialize-AzureCli } | Should -Throw '*Azure CLI (az) is not installed*'
        Should -Invoke Invoke-Tool -Times 0 -Exactly
        ($global:Said -join "`n") | Should -Match 'Fix:\s+winget install --id Microsoft\.AzureCLI --source winget'
    }

    It 'installs it with no question for -Yes' {
        $Yes = $true
        Mock Read-Host { throw 'The script asked a question.' }
        Initialize-AzureCli
        Should -Invoke Invoke-Tool -Times 1 -Exactly
    }

    It 'does not install it in a dry run, also with -Yes' {
        $DryRun = $true; $Yes = $true
        Mock Read-Host { throw 'The script asked a question.' }
        { Initialize-AzureCli } | Should -Throw '*Azure CLI (az) is not installed*'
        Should -Invoke Invoke-Tool -Times 0 -Exactly
    }

    It 'shows the instructions when the computer has no package manager for it' -ForEach @(
        @{ Platform = 'Linux'; Help = 'install-azure-cli-linux' }
        @{ Platform = 'Windows'; Help = 'install-azure-cli-windows' }
    ) {
        Mock Get-Platform { $Platform }
        Mock Test-Tool { $false } -ParameterFilter { $Name -in 'winget', 'brew' }
        Mock Read-Host { throw 'The script asked a question.' }
        { Initialize-AzureCli } | Should -Throw '*Azure CLI (az) is not installed*'
        Should -Invoke Invoke-Tool -Times 0 -Exactly
        ($global:Said -join "`n") | Should -Match $Help
    }

    It 'stops when the package manager fails' {
        Mock Read-Host { 'y' }
        Mock Invoke-Tool { $global:LASTEXITCODE = 1 }
        { Initialize-AzureCli } | Should -Throw '*did not install (winget exit code 1)*'
    }

    It 'asks for a new window when az is installed but not on PATH' {
        Mock Read-Host { 'y' }
        Mock Invoke-Tool { $global:LASTEXITCODE = 0 }
        { Initialize-AzureCli } | Should -Throw '*this PowerShell window does not find it*'
    }

    Context 'an old Azure CLI' {
        BeforeEach {
            $global:AzPresent = $true
            $global:Fake.Created.azVersion = '2.50.0'
            Mock Invoke-Tool { $global:Fake.Created.azVersion = '2.75.0'; $global:LASTEXITCODE = 0 }
        }

        It 'upgrades it after a yes' {
            Mock Read-Host { 'y' }
            Initialize-AzureCli
            Should -Invoke Invoke-Tool -Times 1 -Exactly -ParameterFilter { ($Command -join ' ') -eq 'az upgrade --yes' }
            $script:AzVersion | Should -Be ([version]'2.75.0')
        }

        It 'does not upgrade it without a yes' {
            Mock Read-Host { '' }
            { Initialize-AzureCli } | Should -Throw '*Azure CLI 2.50.0 is too old*'
            Should -Invoke Invoke-Tool -Times 0 -Exactly
        }

        It 'does not upgrade it in a dry run, also with -Yes' {
            $DryRun = $true; $Yes = $true
            { Initialize-AzureCli } | Should -Throw '*Azure CLI 2.50.0 is too old*'
            Should -Invoke Invoke-Tool -Times 0 -Exactly
        }

        It 'stops when the upgrade leaves the old version' {
            $Yes = $true
            Mock Invoke-Tool { $global:LASTEXITCODE = 1 }
            { Initialize-AzureCli } | Should -Throw '*did not install a newer version*'
        }
    }

    It 'does not start a package manager when az is present and current' {
        $global:AzPresent = $true
        Mock Read-Host { throw 'The script asked a question.' }
        Initialize-AzureCli
        Should -Invoke Invoke-Tool -Times 0 -Exactly
    }
}

Describe 'Expired Azure sign-in' {
    BeforeEach {
        New-FakeAzure
        $global:Fake.Created.signinExpired = $true
        $DryRun = $false; $SubscriptionId = ''
    }

    It 'signs in again in the browser and continues' {
        $Yes = $false
        Test-Prerequisites
        @(Get-Calls '^login --tenant tenant-1').Count | Should -Be 1
        $script:MeUpn | Should -Be 'admin@contoso.com'
    }

    It 'stops with the az login command when it cannot ask (-Yes)' {
        $Yes = $true
        { Test-Prerequisites } | Should -Throw '*sign-in has expired*'
        @(Get-Calls '^login').Count | Should -Be 0
    }

    It 'names the failed call by method and URL' {
        { Get-Me } | Should -Throw 'az rest GET https://graph.microsoft.com/v1.0/me failed: *AADSTS700082*'
    }

    It 'matches the sign-in errors of az' {
        'ERROR: User ''a@b.com'' does not exist in MSAL token cache. Run `az login`.' | Should -Match $script:SignInPattern
        'ERROR: (ResourceNotFound) The resource was not found.' | Should -Not -Match $script:SignInPattern
    }
}

Describe 'After the install' {
    BeforeAll {
        $script:Pending = [pscustomobject]@{ status = 'unhealthy'; checks = [pscustomobject]@{
            azure_ad_token = 'ok'
            o365_api_aad = 'FAILED: RuntimeError: Listing Audit.AzureActiveDirectory content failed: HTTP 400 AF20023: The subscription was disabled.' } }
        $script:Healthy = [pscustomobject]@{ status = 'healthy'; checks = [pscustomobject]@{
            azure_ad_token = 'ok'; o365_api_aad = 'ok (0 content blobs in last 60 min)' } }
        $script:Broken = [pscustomobject]@{ status = 'unhealthy'; checks = [pscustomobject]@{
            graph_api_token = 'FAILED: no consent' } }
    }
    BeforeEach {
        Mock Start-Sleep {}; $DryRun = $false
        $global:Said = [System.Collections.Generic.List[string]]::new()
        Mock Write-Host { $global:Said.Add("$Object") }
        Mock Invoke-SelfTest { [pscustomobject]@{ Ran = $true; Detected = $true; EmailSent = $null } }
        Mock Send-TestEmail { $true }
    }

    It 'knows when the audit subscriptions are not started' {
        Test-FeedStarting $script:Pending | Should -BeTrue
        Test-FeedStarting $script:Healthy | Should -BeFalse
        Test-FeedStarting $null | Should -BeFalse
    }

    It 'waits until the first monitor run starts the subscriptions' {
        $script:StatusCalls = 0
        Mock Get-Status { $script:StatusCalls++; if ($script:StatusCalls -lt 3) { $script:Pending } else { $script:Healthy } }
        $result = Wait-AuditFeed $script:Pending
        $result.status | Should -Be 'healthy'
        $script:StatusCalls | Should -Be 3
    }

    It 'does not wait when the subscriptions run' {
        Mock Get-Status { $script:Healthy }
        (Wait-AuditFeed $script:Healthy).status | Should -Be 'healthy'
        Should -Invoke Get-Status -Times 0 -Exactly
    }

    It 'tests the detections, then asks before it sends one test email' {
        $Yes = $false
        Mock Wait-AuditFeed { $script:Healthy }
        Mock Read-Host { 'y' }
        Complete-Install $script:Pending 'security@contoso.com'
        Should -Invoke Read-Host -Times 1 -Exactly -ParameterFilter { "$Prompt" -like 'Send one test email to security@contoso.com now?*' }
        Should -Invoke Invoke-SelfTest -Times 1 -Exactly -ParameterFilter { -not $Send }
        Should -Invoke Invoke-SelfTest -Times 0 -Exactly -ParameterFilter { $Send }
        Should -Invoke Send-TestEmail -Times 1 -Exactly
        ($global:Said -join "`n") | Should -Match 'Email\s+submitted'
    }

    It 'sends no email when the answer is no' {
        $Yes = $false
        Mock Wait-AuditFeed { $script:Healthy }
        Mock Read-Host { '' }
        Complete-Install $script:Healthy 'security@contoso.com'
        Should -Invoke Send-TestEmail -Times 0 -Exactly
        ($global:Said -join "`n") | Should -Match 'Email\s+not tested'
    }

    It 'does not offer a test email when a check fails' {
        $Yes = $false
        Mock Wait-AuditFeed { $script:Broken }
        Mock Read-Host { 'y' }
        Complete-Install $script:Broken 'security@contoso.com'
        Should -Invoke Read-Host -Times 0 -Exactly
        ($global:Said -join "`n") | Should -Match 'Result: Not ready'
    }

    It 'does not offer a test email right after a new Exchange Mail.Send scope' {
        $Yes = $false
        $script:MailScopeNew = $true
        try {
            Mock Wait-AuditFeed { $script:Healthy }
            Mock Read-Host { 'y' }
            Complete-Install $script:Healthy 'security@contoso.com'
        } finally { $script:MailScopeNew = $false }
        Should -Invoke Read-Host -Times 0 -Exactly
        ($global:Said -join "`n") | Should -Match 'Email\s+pending\s+Exchange applies a new Mail\.Send permission'
    }

    It 'does not wait or ask with -Yes, and does not call the self-test passed' {
        $Yes = $true
        Mock Wait-AuditFeed { $script:Healthy }
        Mock Read-Host { 'y' }
        Complete-Install $script:Pending 'security@contoso.com'
        Should -Invoke Wait-AuditFeed -Times 0 -Exactly
        Should -Invoke Read-Host -Times 0 -Exactly
        Should -Invoke Invoke-SelfTest -Times 0 -Exactly
        ($global:Said -join "`n") | Should -Match 'Detection self-test\s+not run'
    }

    It 'shows the readiness as pending when the new Function App does not answer yet' {
        $Yes = $false
        Mock Read-Host { 'y' }
        Complete-Install $null 'security@contoso.com'
        Should -Invoke Invoke-SelfTest -Times 0 -Exactly
        ($global:Said -join "`n") | Should -Match 'Infrastructure\s+pending'
        ($global:Said -join "`n") | Should -Match 'Result: Configuration complete\. Verification pending\.'
    }
}

Describe 'Preflight of a first install' {
    BeforeAll {
        Mock Start-Sleep {}
        Mock Invoke-WebRequest { [pscustomobject]@{ StatusCode = 200; Content = '{"status":"healthy","checks":{"azure_ad_token":"ok"}}' } }
        Mock Complete-Install {}
        Mock Test-Bound { $true }
        $script:Owner = @{ actions = @('*'); notActions = @() }
        $script:Contributor = @{ actions = @('*'); notActions = @('Microsoft.Authorization/*/Delete', 'Microsoft.Authorization/*/Write', 'Microsoft.Authorization/elevateAccess/Action') }
        $script:AccessAdmin = @{ actions = @('*/read', 'Microsoft.Authorization/*', 'Microsoft.Support/*'); notActions = @() }
        $script:Reader = @{ actions = @('*/read'); notActions = @() }
        $script:PrivilegedRoleAdmin = 'e8611ab8-c189-46e8-94e1-60213ab1f814'
        $script:ExchangeAdmin = '29232cdf-9323-42fd-ade2-1d097af3e4de'
        function Get-Line($Rows, [string]$Name) { @($Rows | Where-Object { $_.Name -eq $Name })[0] }
    }
    BeforeEach {
        New-FakeAzure
        $global:Said = [System.Collections.Generic.List[string]]::new()
        Mock Write-Host { $global:Said.Add("$Object") }
        $global:Asked = [System.Collections.Generic.List[string]]::new()
        $global:Answer = 'y'
        Mock Read-Host { $global:Asked.Add("$Prompt"); $global:Answer }
        $DryRun = $false; $Yes = $false; $Update = $false; $Tenant = ''
        $AdminEmail = 'security@contoso.com'; $Location = 'eastus'; $Name = 'm365-ato-monitor'
        $ResponsePermissions = 'no'; $MailSendScope = 'tenant'; $UiAdmins = @(); $SubscriptionId = ''
    }

    It 'reads Azure permissions like Azure does: notActions take away from their own role only' {
        $rg = 'Microsoft.Resources/subscriptions/resourceGroups/write'
        $ra = 'Microsoft.Authorization/roleAssignments/write'
        # The sets as the Azure CLI gives them: objects from JSON.
        function Sets($List) { , @(ConvertTo-Json -InputObject @($List) -Depth 5 | ConvertFrom-Json) }
        Test-AzureAction (Sets $script:Owner) $rg | Should -BeTrue
        Test-AzureAction (Sets $script:Owner) $ra | Should -BeTrue
        Test-AzureAction (Sets $script:Contributor) $rg | Should -BeTrue
        Test-AzureAction (Sets $script:Contributor) $ra | Should -BeFalse
        Test-AzureAction (Sets $script:Contributor, $script:AccessAdmin) $ra | Should -BeTrue
        Test-AzureAction (Sets $script:Reader) $rg | Should -BeFalse
        Test-AzureAction @() $rg | Should -BeFalse
    }

    It 'passes for Owner and Global Administrator, and does not call audit logging passed' {
        Test-Prerequisites
        $rows = Get-Preflight $false
        (Get-Line $rows 'Azure role').Label | Should -Be 'passed'
        (Get-Line $rows 'Entra ID role').Label | Should -Be 'passed'
        (Get-Line $rows 'Audit logging').Label | Should -Be 'not verified'
        @($rows | Where-Object { $_.Name -eq 'Exchange role' }) | Should -BeNullOrEmpty
    }

    It 'fails the Azure line for Contributor alone, and passes with User Access Administrator' {
        Test-Prerequisites
        $global:Fake.Created.permissions = @($script:Contributor)
        $line = Get-Line (Get-Preflight $false) 'Azure role'
        $line.State | Should -Be 'failed'
        $line.Text | Should -Match 'you cannot create role assignments\. You need Owner, or Contributor plus User Access Administrator'
        $global:Fake.Created.permissions = @($script:Contributor, $script:AccessAdmin)
        (Get-Line (Get-Preflight $false) 'Azure role').Label | Should -Be 'passed'
    }

    It 'fails the Entra ID line with no admin role, and passes for Privileged Role Administrator' {
        Test-Prerequisites
        $global:Fake.Created.directoryRoles = @()
        $line = Get-Line (Get-Preflight $false) 'Entra ID role'
        $line.State | Should -Be 'failed'
        $line.Text | Should -Match 'admin@contoso\.com has no active Global Administrator or Privileged Role Administrator role'
        $global:Fake.Created.directoryRoles = @($script:PrivilegedRoleAdmin)
        (Get-Line (Get-Preflight $false) 'Entra ID role').Label | Should -Be 'passed'
    }

    It 'checks the Exchange role only for the alert mailbox scope, and does not fail it' {
        Test-Prerequisites
        $global:Fake.Created.directoryRoles = @($script:PrivilegedRoleAdmin)
        $line = Get-Line (Get-Preflight $true) 'Exchange role'
        $line.Label | Should -Be 'not verified'
        $line.Text | Should -Match 'use an account that has one\. Or use -MailSendScope tenant'
        $global:Fake.Created.directoryRoles = @($script:PrivilegedRoleAdmin, $script:ExchangeAdmin)
        (Get-Line (Get-Preflight $true) 'Exchange role').Label | Should -Be 'passed'
    }

    It 'says not verified, not passed, when a read fails' {
        Test-Prerequisites
        $global:Fake.Created.permissions = 'error'; $global:Fake.Created.directoryRoles = 'error'
        $global:Fake.Created.usersCannotRegisterApps = 'error'
        $rows = Get-Preflight $true
        ($rows | ForEach-Object { $_.Label }) | Should -Be @('not verified', 'not verified', 'not verified', 'not verified', 'not verified')
    }

    It 'fails the app registration line when the tenant does not let users register applications' {
        Test-Prerequisites
        $global:Fake.Created.usersCannotRegisterApps = $true
        $global:Fake.Created.directoryRoles = @($script:PrivilegedRoleAdmin)
        $line = Get-Line (Get-Preflight $false) 'App registration'
        $line.State | Should -Be 'failed'
        $line.Text | Should -Match 'does not let users register applications, and admin@contoso\.com has no Application Developer'
        # Application Developer, or Global Administrator: the tenant setting does not apply.
        $global:Fake.Created.directoryRoles = @($script:PrivilegedRoleAdmin, 'cf1c38e5-3621-4004-a7cb-879624dced7c')
        (Get-Line (Get-Preflight $false) 'App registration').Label | Should -Be 'passed'
        $global:Fake.Created.directoryRoles = @('62e90394-69f5-4237-9190-012177145e10')
        (Get-Line (Get-Preflight $false) 'App registration').Label | Should -Be 'passed'
    }

    It 'passes the app registration line for a user when the tenant lets users register applications' {
        Test-Prerequisites
        $global:Fake.Created.directoryRoles = @($script:PrivilegedRoleAdmin)
        (Get-Line (Get-Preflight $false) 'App registration').Label | Should -Be 'passed'
        $global:Fake.Created.usersCannotRegisterApps = 'error'
        (Get-Line (Get-Preflight $false) 'App registration').Label | Should -Be 'not verified'
    }

    It 'asks before any change when a line failed, and stops on no' {
        $global:Fake.Created.permissions = @($script:Contributor)
        $global:Answer = 'n'
        { Install-Monitor } | Should -Throw 'Stopped by the user.'
        @($global:Asked | Where-Object { $_ -like 'Continue with the install?*' }).Count | Should -Be 1
        ($global:Said -join "`n") | Should -Match 'Azure role\s+failed'
        ($global:Said -join "`n") | Should -Match 'eligible in Privileged Identity Management, activate it'
        Get-Calls ' create|appsettings set|provider register|^rest --method (POST|PUT|PATCH|DELETE)' | Should -BeNullOrEmpty
    }

    It 'continues when the person says yes' {
        $global:Fake.Created.directoryRoles = @()
        Install-Monitor
        @($global:Asked | Where-Object { $_ -like 'Continue with the install?*' }).Count | Should -Be 1
        Get-Calls '^functionapp create' | Should -Not -BeNullOrEmpty
    }

    It 'does not ask when no line failed' {
        Install-Monitor
        @($global:Asked | Where-Object { $_ -like 'Continue with the install?*' }) | Should -BeNullOrEmpty
        ($global:Said -join "`n") | Should -Match 'Preflight'
    }

    It 'does not ask with -Yes: the install continues' {
        $Yes = $true
        $global:Fake.Created.permissions = @($script:Reader)
        Install-Monitor
        $global:Asked | Should -BeNullOrEmpty
        ($global:Said -join "`n") | Should -Match 'With -Yes, the install continues'
    }

    It 'shows the preflight in a dry run and asks nothing about it' {
        $DryRun = $true; $Yes = $true
        $global:Fake.Created.permissions = @($script:Reader)
        Install-Monitor
        ($global:Said -join "`n") | Should -Match 'Azure role\s+failed'
        Get-Calls ' create|appsettings set|^rest --method (POST|PUT|PATCH|DELETE)' | Should -BeNullOrEmpty
    }

    It 'does not run on a rerun' {
        $Yes = $true
        Install-Monitor
        $global:Said.Clear()
        $global:Fake.Calls.Clear()
        Install-Monitor
        ($global:Said -join "`n") | Should -Not -Match 'Preflight'
        Get-Calls 'Microsoft\.Authorization/permissions|transitiveMemberOf' | Should -BeNullOrEmpty
    }
}

Describe 'The region question' {
    BeforeAll {
        Mock Start-Sleep {}
        Mock Invoke-WebRequest { [pscustomobject]@{ StatusCode = 200; Content = '{"status":"healthy","checks":{"azure_ad_token":"ok"}}' } }
        Mock Complete-Install {}
        Mock Test-Bound { $true }
    }
    BeforeEach {
        New-FakeAzure
        $global:Said = [System.Collections.Generic.List[string]]::new()
        Mock Write-Host { $global:Said.Add("$Object") }
        $global:Asked = [System.Collections.Generic.List[string]]::new()
        Mock Read-Host { $global:Asked.Add("$Prompt"); if ("$Prompt" -like 'Azure region*') { 'West Europe' } else { 'y' } }
        $DryRun = $false; $Yes = $false; $Update = $false; $Tenant = ''
        $AdminEmail = 'security@contoso.com'; $Location = ''; $Name = 'm365-ato-monitor'
        $ResponsePermissions = 'no'; $MailSendScope = 'tenant'; $UiAdmins = @(); $SubscriptionId = ''
    }

    It 'shows the regions in groups, and takes a name with spaces' {
        $global:Fake.Created.manyRegions = $true
        Install-Monitor
        ($global:Said -join "`n") | Should -Match 'Europe\s+westeurope'
        ($global:Said -join "`n") | Should -Match 'US\s+eastus'
        ($global:Said -join "`n") | Should -Match 'Other\s+newregion'
        ($global:Said -join "`n") | Should -Not -Match 'euap'
        @($global:Asked | Where-Object { $_ -like 'Azure region*' }).Count | Should -Be 1
        (Get-Calls '^group create')[0].Line | Should -Match '--location westeurope'
    }

    It 'shows no list with -Location or with -Yes' {
        $Location = 'eastus'
        Install-Monitor
        ($global:Said -join "`n") | Should -Not -Match 'Regions that you can use'
        New-FakeAzure
        $global:Said.Clear(); $Location = ''; $Yes = $true
        Install-Monitor
        ($global:Said -join "`n") | Should -Not -Match 'Regions that you can use'
    }

    It 'asks with no list in a new subscription, where the list is not available yet' {
        $global:Fake.Created.webUnregistered = $true
        Install-Monitor
        ($global:Said -join "`n") | Should -Not -Match 'Regions that you can use'
        @($global:Asked | Where-Object { $_ -like 'Azure region*' }).Count | Should -Be 1
    }
}

Describe 'The questions and the summary of an install' {
    BeforeAll {
        Mock Start-Sleep {}
        Mock Invoke-WebRequest { [pscustomobject]@{ StatusCode = 200; Content = $global:StatusJson } }
        Mock Complete-Install {}
        Mock Test-Bound { $false }
        function Get-Said { $global:Said -join "`n" }
    }
    BeforeEach {
        New-FakeAzure
        Remove-Item Env:ACC_CLOUD -ErrorAction SilentlyContinue
        # /api/status of a new monitor: no proxycheck.io key, the automatic response off.
        $global:StatusJson = '{"status":"healthy","checks":{"azure_ad_token":"ok"},"config":{"proxycheck_key_configured":false,' +
            '"automatic_response":{"new_country":"none","account_takeover":"none","inbox_rules":false}}}'
        $global:Said = [System.Collections.Generic.List[string]]::new()
        Mock Write-Host { $global:Said.Add("$Object") }
        # Each question. $global:Answers: the answer to a question that starts with the key. Each other answer is Enter.
        $global:Asked = [System.Collections.Generic.List[string]]::new()
        $global:Answers = @{}
        Mock Read-Host {
            $global:Asked.Add("$Prompt")
            foreach ($k in $global:Answers.Keys) { if ("$Prompt" -like "$k*") { return $global:Answers[$k] } }
            ''
        }
        $DryRun = $false; $Yes = $false; $Update = $false; $Tenant = ''
        $AdminEmail = 'security@contoso.com'; $Location = 'eastus'; $Name = 'm365-ato-monitor'
        $ResponsePermissions = 'ask'; $MailSendScope = 'tenant'; $UiAdmins = @(); $SubscriptionId = ''
    }
    AfterEach { Remove-Item Env:ACC_CLOUD -ErrorAction SilentlyContinue }

    It 'gives the default for Enter, and no for an answer that is not yes' {
        $global:Answers = @{ 'Empty' = ''; 'Spaces' = ' N '; 'Word' = 'yes'; 'Other' = 'maybe' }
        Read-YesNo 'Empty?' $true | Should -BeTrue
        Read-YesNo 'Empty?' $false | Should -BeFalse
        Read-YesNo 'Spaces?' $true | Should -BeFalse
        Read-YesNo 'Word?' $false | Should -BeTrue
        Read-YesNo 'Other?' $true | Should -BeFalse
        $global:Asked[0] | Should -Be 'Empty? [Y/n]'
        $global:Asked[1] | Should -Be 'Empty? [y/N]'
    }

    It 'installs with the defaults when the person presses Enter at each question' {
        Install-Monitor
        $global:Asked | Should -Contain 'Continue? [Y/n]'
        $global:Asked | Should -Contain 'Allow response actions (revoke sessions, block sign-in, turn off inbox rules)? Automatic response is off by default. [Y/n]'
        Get-Calls '^functionapp create' | Should -Not -BeNullOrEmpty
        Get-GraphRoles 'sp-app-1' | Should -Contain 'Mail.Send'
        Get-GraphRoles 'sp-app-1' | Should -Contain 'User.RevokeSessions.All'
    }

    It 'stops before any change for n at the plan' {
        $global:Answers = @{ 'Continue?' = 'n' }
        { Install-Monitor } | Should -Throw 'Stopped by the user.'
        Get-Calls ' create|appsettings set|provider register|^logout|^rest --method (POST|PUT|PATCH|DELETE)' | Should -BeNullOrEmpty
    }

    It 'says the result of each Mail.Send choice in few words' {
        Install-Monitor
        Get-Said | Should -Match '1\. As any mailbox in the tenant\. Fastest\. Higher risk: the app can send as any user\.'
        Get-Said | Should -Match '2\. As security@contoso\.com only\. Tightly scoped\. Adds one Exchange Online sign-in'
    }

    It 'grants no response permission for n, and says so in the summary' {
        $global:Answers = @{ 'Allow response actions' = 'n' }
        Install-Monitor
        Get-GraphRoles 'sp-app-1' | Should -Not -Contain 'User.RevokeSessions.All'
        Get-Said | Should -Match 'Response actions:\s+not allowed \(email only\)\. To allow them: \./install\.ps1 -ResponsePermissions yes'
    }

    It 'ends with a summary: the URL, the email scope, the response, and the key' {
        Install-Monitor
        $text = Get-Said
        $text | Should -Match 'Management UI:\s+https://\S+\.azurewebsites\.net/api/manage'
        $text | Should -Match 'Alert mailbox:\s+security@contoso\.com'
        $text | Should -Match 'Sends email as:\s+any mailbox in the tenant \(higher risk\)\. To limit it: \./install\.ps1 -MailSendScope mailbox'
        $text | Should -Match 'Response actions:\s+allowed'
        $text | Should -Match 'Automatic response:\s+off \(the default\)\. To turn it on: management UI > Settings > Automatic response'
        $text | Should -Match 'proxycheck\.io key:\s+not set: 100 IP lookups per day'
        # After the sign-out, the command names the tenant: it then signs in to that tenant.
        $text | Should -Match 'To check the monitor later, also from a new session: \./install\.ps1 -Verify -Tenant contoso\.com -SubscriptionId sub-1'
        # The summary is the last section: after the sign-out.
        $global:Said.IndexOf('Summary') | Should -BeGreaterThan $global:Said.IndexOf('Azure CLI sign-in')
    }

    It 'signs out of the Azure CLI for Enter' {
        Install-Monitor
        $global:Asked | Should -Contain 'Sign out of the Azure CLI now? [Y/n]'
        $global:Fake.Created.loggedOut | Should -Be 'admin@contoso.com'
        Get-Said | Should -Match 'Azure CLI:\s+signed out on this computer'
    }

    It 'keeps the sign-in for n, and shows the sign-out command' {
        $global:Answers = @{ 'Sign out of the Azure CLI now?' = 'n' }
        Install-Monitor
        Get-Calls '^logout' | Should -BeNullOrEmpty
        Get-Said | Should -Match 'Azure CLI:\s+signed in on this computer as admin@contoso\.com\. To sign out: az logout --username admin@contoso\.com'
        Get-Said | Should -Match 'also from a new session: \./install\.ps1 -Verify -SubscriptionId sub-1'
    }

    It 'says that the sign-in stays when the sign-out fails' {
        $global:Fake.Created.logoutFails = $true
        Install-Monitor
        Get-Said | Should -Match 'The sign-out failed'
        Get-Said | Should -Match 'Azure CLI:\s+signed in on this computer'
    }

    It 'does not ask to sign out in Azure Cloud Shell' {
        $env:ACC_CLOUD = 'PROD'
        Install-Monitor
        @($global:Asked | Where-Object { $_ -like 'Sign out*' }) | Should -BeNullOrEmpty
        Get-Calls '^logout' | Should -BeNullOrEmpty
        Get-Said | Should -Not -Match 'Azure CLI:'
        Get-Said | Should -Match 'Summary'
    }

    It 'does not sign out with -Yes, and shows the sign-out command' {
        $Yes = $true
        Install-Monitor
        $global:Asked | Should -BeNullOrEmpty
        Get-Calls '^logout' | Should -BeNullOrEmpty
        Get-Said | Should -Match 'To sign out: az logout --username admin@contoso\.com'
    }

    It 'shows an automatic response that is on and a key that is set (a rerun)' {
        $Yes = $true
        Install-Monitor
        $global:StatusJson = '{"status":"healthy","checks":{"azure_ad_token":"ok"},"config":{"proxycheck_key_configured":true,' +
            '"automatic_response":{"new_country":"revoke","account_takeover":"disable","inbox_rules":true}}}'
        $global:Said.Clear()
        Install-Monitor
        Get-Said | Should -Match 'Automatic response:\s+ON \(new-country sign-in: revoke sessions, account takeover: block sign-in, malicious inbox rules: turn off\)'
        Get-Said | Should -Match 'proxycheck\.io key:\s+set'
    }

    It 'does not guess on a rerun when the status does not have the settings' {
        $Yes = $true
        Install-Monitor
        $global:StatusJson = '{"status":"healthy","checks":{"azure_ad_token":"ok"}}'
        $global:Said.Clear()
        Install-Monitor
        Get-Said | Should -Match 'Automatic response:\s+not read\. See management UI > Settings > Automatic response'
        Get-Said | Should -Match 'proxycheck\.io key:\s+not read'
    }

    It 'shows no summary and does not sign out in a dry run' {
        $DryRun = $true
        Install-Monitor
        Get-Said | Should -Not -Match 'Summary'
        Get-Calls '^logout' | Should -BeNullOrEmpty
        @($global:Asked | Where-Object { $_ -like 'Sign out*' }) | Should -BeNullOrEmpty
    }
}

Describe 'Readiness' {
    BeforeAll {
        $script:GoodJson = @{
            status = 'healthy'
            checks = [ordered]@{ azure_ad_token = 'ok'; o365_api_aad = 'ok (0 content blobs in last 60 min)'
                o365_api_exchange = 'ok (2 content blobs in last 60 min)'; graph_api_token = 'ok'
                table_storage = 'ok (3 events processed in last 24h)' }
            last_complete_fetch = @{ 'Audit.AzureActiveDirectory' = '2026-12-04 10:00:00'; 'Audit.Exchange' = '2026-12-04 10:02:00' }
            queues = @{ outbox = 0; outbox_error = '' }
            config = @{ admin_email = 'security@contoso.com' }
        } | ConvertTo-Json -Depth 5
        function New-Good { $script:GoodJson | ConvertFrom-Json }
        function New-Test($EmailSent = $null, [bool]$Detected = $true) { [pscustomobject]@{ Ran = $true; Detected = $Detected; EmailSent = $EmailSent } }
        function Get-Line($Rows, [string]$Name) { @($Rows | Where-Object { $_.Name -eq $Name })[0] }
    }
    BeforeEach {
        $Tenant = ''; $Name = 'm365-ato-monitor'; $script:SubId = 'sub-1'
        $global:Said = [System.Collections.Generic.List[string]]::new()
        Mock Write-Host { $global:Said.Add("$Object") }
    }

    It 'calls a line ready only when a check showed it' {
        $rows = Get-Readiness (New-Good) (New-Test) -MailGrant 'tenant'
        ($rows | ForEach-Object { $_.State }) -join ',' | Should -Be 'ready,ready,ready,ready,unknown'
        (Get-Line $rows 'Monitor').Text | Should -Match 'Last complete run: 2026-12-04 10:02:00'
        (Get-Line $rows 'Email').Label | Should -Be 'not tested'
        (Get-Line $rows 'Email').Text | Should -Match '\./install\.ps1 -Verify -SubscriptionId sub-1 -SendTestEmail'
        Get-ReadinessResult $rows | Should -Be 'unverified'
        Write-Readiness $rows
        ($global:Said -join "`n") | Should -Not -Match 'Result: Ready'
    }

    It 'calls an accepted test email submitted, because the script cannot see the mailbox' {
        $rows = Get-Readiness (New-Good) (New-Test $true) -MailGrant 'tenant'
        (Get-Line $rows 'Email').State | Should -Be 'submitted'
        (Get-Line $rows 'Email').Text | Should -Match 'arrived at security@contoso\.com\. The script cannot see the mailbox'
        Get-ReadinessResult $rows | Should -Be 'ready'
    }

    It 'does not show a ready result when the test email fails' {
        $rows = Get-Readiness (New-Good) (New-Test $false) -MailGrant 'tenant'
        (Get-Line $rows 'Email').State | Should -Be 'failed'
        Get-ReadinessResult $rows | Should -Be 'failed'
        Write-Readiness $rows
        ($global:Said -join "`n") | Should -Match 'Result: Not ready'
        ($global:Said -join "`n") | Should -Not -Match 'Result: Ready'
    }

    It 'fails when alert emails wait in the outbox' {
        $s = New-Good; $s.queues.outbox = 2; $s.queues.outbox_error = 'MailboxNotEnabledForRESTAPI'
        $line = Get-Line (Get-Readiness $s (New-Test) -MailGrant 'tenant') 'Email'
        $line.State | Should -Be 'failed'
        $line.Text | Should -Match '2 alert email\(s\) wait in the outbox: MailboxNotEnabledForRESTAPI'
    }

    It 'is pending when emails wait and Mail.Send is for the alert mailbox only' {
        $s = New-Good; $s.queues.outbox = 1; $s.queues.outbox_error = 'ErrorAccessDenied'
        $line = Get-Line (Get-Readiness $s (New-Test) -MailGrant 'limited') 'Email'
        $line.State | Should -Be 'pending'
        $line.Text | Should -Match '1 alert email\(s\) wait in the outbox: ErrorAccessDenied\. Exchange applies .* more than 2 hours ago, this is a failure'
    }

    It 'waits for Exchange after a new mailbox scope' {
        $s = New-Good; $s.queues.outbox = 1; $s.queues.outbox_error = 'ErrorAccessDenied'
        $rows = Get-Readiness $s (New-Test) -MailGrant 'limited' -MailPending $true
        (Get-Line $rows 'Email').State | Should -Be 'pending'
        Get-ReadinessResult $rows | Should -Be 'pending'
    }

    It 'is pending, not failed, while the audit subscriptions start' {
        $s = New-Good
        $s.checks.o365_api_aad = 'FAILED: RuntimeError: Listing Audit.AzureActiveDirectory content failed: HTTP 400 AF20023: The subscription was disabled.'
        $rows = Get-Readiness $s (New-Test) -MailGrant 'tenant'
        (Get-Line $rows 'Monitor').State | Should -Be 'pending'
        Write-Readiness $rows
        ($global:Said -join "`n") | Should -Match 'Result: Configuration complete\. Verification pending\.'
    }

    It 'fails when the audit log refuses the app' {
        $s = New-Good; $s.checks.o365_api_exchange = 'FAILED: RuntimeError: HTTP 401'
        $line = Get-Line (Get-Readiness $s (New-Test) -MailGrant 'tenant') 'Monitor'
        $line.State | Should -Be 'failed'
        $line.Text | Should -Match 'o365_api_exchange: FAILED: RuntimeError: HTTP 401'
    }

    It 'is pending until one monitor run is complete' {
        $s = New-Good; $s.last_complete_fetch.'Audit.AzureActiveDirectory' = $null; $s.last_complete_fetch.'Audit.Exchange' = $null
        (Get-Line (Get-Readiness $s (New-Test) -MailGrant 'tenant') 'Monitor').State | Should -Be 'pending'
    }

    It 'fails when a token check fails' {
        $s = New-Good; $s.checks.graph_api_token = 'FAILED: no consent'
        $line = Get-Line (Get-Readiness $s (New-Test) -MailGrant 'tenant') 'Authorization'
        $line.State | Should -Be 'failed'
        $line.Text | Should -Be 'graph_api_token: FAILED: no consent'
    }

    It 'fails when the app has Graph Mail.Send next to the mailbox limit' {
        $line = Get-Line (Get-Readiness (New-Good) (New-Test) -MailGrant 'open') 'Authorization'
        $line.State | Should -Be 'failed'
        $line.Text | Should -Match 'also has Graph Mail\.Send for every mailbox'
    }

    It 'does not call the Mail.Send limit ready when it was not checked' {
        $line = Get-Line (Get-Readiness (New-Good) (New-Test) -MailGrant 'unverified') 'Authorization'
        $line.State | Should -Be 'unknown'
        $line.Label | Should -Be 'not verified'
    }

    It 'does not call a missing check ready' {
        $s = [pscustomobject]@{ status = 'healthy'; checks = [pscustomobject]@{ azure_ad_token = 'ok' } }
        $rows = Get-Readiness $s $null
        ($rows | ForEach-Object { $_.State }) -join ',' | Should -Be 'unknown,unknown,unknown,unknown,unknown'
        (Get-Line $rows 'Detection self-test').Label | Should -Be 'not run'
    }

    It 'fails with -Verify when the Function App does not answer, and waits after an install' {
        (Get-Line (Get-Readiness $null $null) 'Infrastructure').State | Should -Be 'failed'
        $rows = Get-Readiness $null $null -Installing
        (Get-Line $rows 'Infrastructure').State | Should -Be 'pending'
        (Get-Line $rows 'Authorization').State | Should -Be 'unknown'
    }

    It 'fails when a detector does not detect its record' {
        (Get-Line (Get-Readiness (New-Good) (New-Test $null $false) -MailGrant 'tenant') 'Detection self-test').State | Should -Be 'failed'
    }

    It 'gives a command that finds the installation from a new session' {
        Get-VerifyCommand | Should -Be './install.ps1 -Verify -SubscriptionId sub-1'
        $Name = 'ato-test'; $Tenant = 'fabrikam.com'
        Get-VerifyCommand | Should -Be './install.ps1 -Verify -Tenant fabrikam.com -SubscriptionId sub-1 -Name ato-test'
    }
}

Describe 'Check an installation (-Verify)' {
    BeforeAll {
        New-FakeAzure
        Mock Start-Sleep {}
        Mock Read-Host { 'y' }
        Mock Write-Host {}
        Mock Invoke-WebRequest { [pscustomobject]@{ StatusCode = 200; Content = '{"status":"healthy","checks":{"azure_ad_token":"ok"}}' } }
        $DryRun = $false; $Yes = $true; $Update = $false; $Tenant = ''
        $AdminEmail = 'security@contoso.com'; $Location = 'eastus'; $Name = 'm365-ato-monitor'
        $ResponsePermissions = 'yes'; $MailSendScope = 'tenant'; $UiAdmins = @(); $SubscriptionId = ''
        Install-Monitor
        $global:StatusJson = @{
            status = 'healthy'
            checks = [ordered]@{ azure_ad_token = 'ok'; o365_api_aad = 'ok (0 content blobs in last 60 min)'
                o365_api_exchange = 'ok (2 content blobs in last 60 min)'; graph_api_token = 'ok'
                table_storage = 'ok (3 events processed in last 24h)' }
            last_complete_fetch = @{ 'Audit.AzureActiveDirectory' = '2026-12-04 10:00:00'; 'Audit.Exchange' = '2026-12-04 10:02:00' }
            queues = @{ outbox = 0; outbox_error = '' }
            config = @{ admin_email = 'security@contoso.com' }
        } | ConvertTo-Json -Depth 5
    }
    BeforeEach {
        $global:Web = [System.Collections.Generic.List[string]]::new()
        $global:MailWorks = $true
        $global:Said = [System.Collections.Generic.List[string]]::new()
        Mock Write-Host { $global:Said.Add("$Object") }
        Mock Invoke-WebRequest {
            $global:Web.Add("$Uri")
            if ("$Uri" -like '*/api/status') { return [pscustomobject]@{ StatusCode = 200; Content = $global:StatusJson } }
            $send = "$Uri" -like '*alert=true*'
            $body = @{ passed = (-not $send -or $global:MailWorks)
                results = @(@{ type = 'inbox_rule'; detected = $true; email_sent = ($send -and $global:MailWorks) }) }
            return [pscustomobject]@{ StatusCode = 200; Content = ($body | ConvertTo-Json -Depth 4) }
        }
        $DryRun = $false; $SendTestAlerts = $false; $SendTestEmail = $false; $script:ExitCode = 0
        $global:Fake.Created.settings['MAIL_SEND_SCOPE'] = 'tenant'
    }

    It 'sends no email, and the email line says not tested' {
        Test-Monitor
        @($global:Web | Where-Object { $_ -like '*alert=true*' }) | Should -BeNullOrEmpty
        @($global:Web | Where-Object { $_ -like '*/api/selftest?type=all' }).Count | Should -Be 1
        ($global:Said -join "`n") | Should -Match 'Email\s+not tested'
        ($global:Said -join "`n") | Should -Match 'Result: No failure found'
        $script:ExitCode | Should -Be 0
    }

    It 'sends one test email with -SendTestEmail' {
        $SendTestEmail = $true
        Test-Monitor
        @($global:Web | Where-Object { $_ -like '*/api/selftest?type=all' }).Count | Should -Be 1
        @($global:Web | Where-Object { $_ -like '*/api/selftest?alert=true' }).Count | Should -Be 1
        ($global:Said -join "`n") | Should -Match 'Email\s+submitted'
        ($global:Said -join "`n") | Should -Match 'Result: Ready'
        $script:ExitCode | Should -Be 0
    }

    It 'sends one email for each alert type with -SendTestAlerts' {
        $SendTestAlerts = $true
        Test-Monitor
        @($global:Web | Where-Object { $_ -like '*/api/selftest?type=all&alert=true' }).Count | Should -Be 1
        @($global:Web | Where-Object { $_ -like '*/api/selftest?alert=true' }) | Should -BeNullOrEmpty
    }

    It 'sets the exit code 1 when the test email fails' {
        $SendTestEmail = $true; $global:MailWorks = $false
        Test-Monitor
        ($global:Said -join "`n") | Should -Match 'Email\s+failed'
        ($global:Said -join "`n") | Should -Not -Match 'Result: Ready'
        $script:ExitCode | Should -Be 1
    }

    It 'fails when the app has Graph Mail.Send but the setting says alert mailbox only' {
        $global:Fake.Created.settings['MAIL_SEND_SCOPE'] = 'mailbox'
        Get-MailGrantState 'mailbox' | Should -Be 'open'
        Test-Monitor
        ($global:Said -join "`n") | Should -Match 'Authorization\s+failed\s+Mail\.Send is set to the alert mailbox only'
        $script:ExitCode | Should -Be 1
    }

    It 'sends nothing and makes no write in a dry run' {
        $DryRun = $true; $SendTestEmail = $true
        $before = $global:Fake.Calls.Count
        Test-Monitor
        @($global:Web | Where-Object { $_ -like '*alert=true*' }) | Should -BeNullOrEmpty
        @($global:Fake.Calls | Select-Object -Skip $before | Where-Object { $_.Line -match ' create| set |^rest --method (POST|PUT|PATCH|DELETE)' }) | Should -BeNullOrEmpty
    }
}

Describe 'Rerun after an install' {
    BeforeAll {
        New-FakeAzure
        Mock Start-Sleep {}
        Mock Read-Host { 'y' }
        Mock Invoke-WebRequest { [pscustomobject]@{ StatusCode = 200; Content = '{"status":"healthy","checks":{"azure_ad_token":"ok"}}' } }
        $DryRun = $false; $Yes = $true; $Update = $false
        $AdminEmail = 'security@contoso.com'; $Location = 'eastus'; $Name = 'm365-ato-monitor'
        $ResponsePermissions = 'yes'; $MailSendScope = 'tenant'; $UiAdmins = @(); $SubscriptionId = ''
        Install-Monitor
        $global:Fake.Calls.Clear()
        $AdminEmail = ''; $ResponsePermissions = 'ask'
        Install-Monitor
    }

    It 'creates nothing a second time' {
        Get-Calls '^(group|identity|storage account|monitor log-analytics workspace|functionapp) create' | Should -BeNullOrEmpty
        Get-Calls '^role assignment create' | Should -BeNullOrEmpty
        Get-Calls ('^rest --method (POST|PUT) --url \S*(/applications|/servicePrincipals|federatedIdentityCredentials|' +
                   'appRoleAssignedTo|oauth2PermissionGrants|containers/deployments|/components/|/actionGroups/)') | Should -BeNullOrEmpty
        Get-Calls '^rest --method DELETE' | Should -BeNullOrEmpty
        Get-Calls '^rest --method PATCH --url \S+/config/web ' | Should -BeNullOrEmpty   # CORS is already set
    }

    It 'changes nothing in Azure, so the Azure change alert sends no email' {
        Get-Calls ('^rest --method (PUT|PATCH) --url \S*(scheduledQueryRules|activityLogAlerts|diagnosticSettings|' +
                   'dataCollectionRules|basicPublishingCredentialsPolicies|authsettingsV2|/ws )') | Should -BeNullOrEmpty
        Get-Calls '^functionapp config appsettings (set|delete)' | Should -BeNullOrEmpty
        Get-Calls '^storage account update' | Should -BeNullOrEmpty
        Should -Invoke Start-Sleep -Scope Describe -ParameterFilter { $Seconds -ge 250 } -Times 1 -Exactly   # the first install only
    }

    It 'keeps the alert mailbox and the response permissions' {
        $global:Fake.Created.settings['RESPONSE_PERMISSIONS'] | Should -Be 'true'
        $global:Fake.Created.settings['ADMIN_EMAIL'] | Should -Be 'security@contoso.com'
    }
}

Describe 'Rerun after the managed identity was made again' {
    It 'points the federated credential at the new identity' {
        New-FakeAzure
        Mock Start-Sleep {}
        Mock Read-Host { 'y' }
        Mock Invoke-WebRequest { [pscustomobject]@{ StatusCode = 200; Content = '{"status":"healthy","checks":{"azure_ad_token":"ok"}}' } }
        $DryRun = $false; $Yes = $true; $Update = $false
        $AdminEmail = 'security@contoso.com'; $Location = 'eastus'; $Name = 'm365-ato-monitor'
        $ResponsePermissions = 'yes'; $MailSendScope = 'tenant'; $UiAdmins = @(); $SubscriptionId = ''
        Install-Monitor
        $global:Fake.Created.uami = $null
        $global:Fake.Created.uamiPrincipal = 'uami-principal-2'
        $global:Fake.Calls.Clear()
        Install-Monitor
        $patch = @(Get-Calls '^rest --method PATCH --url \S+/federatedIdentityCredentials/fic-0 ')
        $patch.Count | Should -Be 1
        $patch[0].Body.subject | Should -Be 'uami-principal-2'
        Get-Calls '^rest --method POST --url \S+/federatedIdentityCredentials ' | Should -BeNullOrEmpty
    }
}

Describe 'New subscription' {
    It 'checks the region after it registers Microsoft.Web' {
        New-FakeAzure
        $global:Fake.Created.webUnregistered = $true
        Mock Start-Sleep {}
        Mock Read-Host { 'y' }
        Mock Invoke-WebRequest { [pscustomobject]@{ StatusCode = 200; Content = '{"status":"healthy","checks":{"azure_ad_token":"ok"}}' } }
        $DryRun = $false; $Yes = $true; $Update = $false
        $AdminEmail = 'security@contoso.com'; $Location = 'eastus'; $Name = 'm365-ato-monitor'
        $ResponsePermissions = 'no'; $MailSendScope = 'tenant'; $UiAdmins = @(); $SubscriptionId = ''
        Install-Monitor
        $order = [string[]]@($global:Fake.Calls.Line)
        $register = [array]::FindIndex($order, [Predicate[string]]{ param($l) $l -match '^provider register --namespace Microsoft\.Web' })
        $check = [array]::FindLastIndex($order, [Predicate[string]]{ param($l) $l -match '^functionapp list-flexconsumption-locations' })
        $register | Should -BeGreaterOrEqual 0
        $check | Should -BeGreaterThan $register
        @(Get-Calls '^functionapp create').Count | Should -Be 1
    }
}

Describe 'Resource provider registration' {
    BeforeEach {
        New-FakeAzure
        Mock Start-Sleep {}
        Mock Write-Host {}
        $DryRun = $false
    }

    It 'starts every registration before it waits, and waits for the slowest one' {
        $global:Fake.Created.providerPolls = @{ 'Microsoft.Web' = 3; 'Microsoft.Storage' = 1 }
        Register-Providers
        $lines = [string[]]@($global:Fake.Calls.Line)
        $registers = @($lines | Where-Object { $_ -match '^provider register' })
        $registers.Count | Should -Be 2
        $registers | Should -Not -Match '--wait'
        # The script reads the state of all five, starts the two registrations, and only then waits.
        $lastRegister = [array]::FindLastIndex($lines, [Predicate[string]]{ param($l) $l -match '^provider register' })
        $lastRegister | Should -BeLessThan 7
        Should -Invoke Start-Sleep -Times 3 -Exactly
        Invoke-Az provider show --namespace Microsoft.Web --query registrationState | Should -Be 'Registered'
    }

    It 'does not wait when every provider is registered' {
        Register-Providers
        @(Get-Calls '^provider register').Count | Should -Be 0
        Should -Invoke Start-Sleep -Times 0 -Exactly
    }

    It 'stops after 15 minutes and names the providers that are not registered' {
        $global:Fake.Created.providerPolls = @{ 'Microsoft.Web' = 1000 }
        $global:Clock = Get-Date
        Mock Get-Date { $global:Clock }
        Mock Start-Sleep { $global:Clock = $global:Clock.AddSeconds($Seconds) }
        { Register-Providers } | Should -Throw '*did not register these resource providers in 15 minutes: Microsoft.Web*'
    }

    It 'only shows the plan in a dry run' {
        $DryRun = $true
        $global:Fake.Created.providerPolls = @{ 'Microsoft.Web' = 3 }
        Register-Providers
        @(Get-Calls '^provider register').Count | Should -Be 0
        Should -Invoke Start-Sleep -Times 0 -Exactly
    }
}

Describe 'Deploy and status' {
    It 'warns, and does not stop, when the host check fails after a good deployment' {
        New-FakeAzure
        $global:Fake.Created.zipError = 'ERROR: Deployment was successful but the app appears to be unhealthy. Please check the app logs.'
        Mock Start-Sleep {}
        Mock Read-Host { 'y' }
        Mock Invoke-WebRequest { [pscustomobject]@{ StatusCode = 200; Content = '{"status":"healthy","checks":{"azure_ad_token":"ok"}}' } }
        $DryRun = $false; $Yes = $true; $Update = $false
        $AdminEmail = 'security@contoso.com'; $Location = 'eastus'; $Name = 'm365-ato-monitor'
        $ResponsePermissions = 'no'; $MailSendScope = 'tenant'; $UiAdmins = @(); $SubscriptionId = ''
        { Install-Monitor } | Should -Not -Throw
        @(Get-Calls '^functionapp deployment source config-zip').Count | Should -Be 1
        Should -Invoke Invoke-WebRequest -Times 1
    }

    It 'stops for another deployment error' {
        New-FakeAzure
        $global:Fake.Created.zipError = 'ERROR: Remote build failed: pip install exited with code 1'
        Mock Start-Sleep {}
        Mock Read-Host { 'y' }
        $DryRun = $false; $Yes = $true; $Update = $false
        $AdminEmail = 'security@contoso.com'; $Location = 'eastus'; $Name = 'm365-ato-monitor'
        $ResponsePermissions = 'no'; $MailSendScope = 'tenant'; $UiAdmins = @(); $SubscriptionId = ''
        { Install-Monitor } | Should -Throw '*Remote build failed*'
    }

    It 'waits while the platform answers with a 503 page that is not JSON' {
        New-FakeAzure
        Mock Start-Sleep {}
        $global:WebCalls = 0
        Mock Invoke-WebRequest {
            $global:WebCalls++
            if ($global:WebCalls -eq 1) { return [pscustomobject]@{ StatusCode = 503; Content = '<html>Service Unavailable</html>' } }
            [pscustomobject]@{ StatusCode = 503; Content = '{"status":"unhealthy","checks":{"o365_api_audit_general":"FAILED: AF20022"}}' }
        }
        $DryRun = $false
        $script:N = Get-Names 'sub-1' 'm365-ato-monitor'
        $script:HostName = 'func-test.azurewebsites.net'
        { Show-Status 240 } | Should -Not -Throw
        $global:WebCalls | Should -Be 2
        Should -Invoke Start-Sleep -Times 1
    }
}

AfterAll {
    if ($env:M365_ATO_MONITOR_HOME -and (Test-Path $env:M365_ATO_MONITOR_HOME)) { Remove-Item -Recurse -Force $env:M365_ATO_MONITOR_HOME }
    $env:M365_ATO_MONITOR_HOME = $null
}
